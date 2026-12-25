package state

import (
	"context"
	"errors"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// Call makes a command or query of the State from its own process, for
// peer: a caller the application vouches for that has no connection, such
// as one it authenticated on another transport. Only a registration whose
// Access has Local may be called so. The request goes as it would from a
// connection: Authorize is asked for peer, kind and name, then the
// registration's Admit, payload limit and deadline apply. A command runs
// once per peer.Key and id, its outcome kept and answered again as for a
// peer's; a query runs within QueryTimeout.
//
// It answers the result, a *Rejection for one the handler or source
// rejected, or a *Failure for a request the State refused or could not
// answer, with the code a peer would be told.
func (s *State) Call(ctx context.Context, peer keywire.Peer, kind Kind, id [16]byte, name string, payload []byte) ([]byte, error) {
	switch kind {
	case KindCommand:
		return s.callCommand(ctx, peer, id, name, payload)
	case KindQuery:
		return s.callQuery(ctx, peer, name, payload)
	}
	return nil, &Failure{Code: "invalid", Message: "only commands and queries are called locally"}
}

func (s *State) callCommand(ctx context.Context, peer keywire.Peer, id [16]byte, name string, payload []byte) ([]byte, error) {
	reg, out, err := s.commandFor(Local, name, func(Access) error {
		return s.authorizeCall(ctx, peer, KindCommand, name)
	})
	if err == nil && reg != nil {
		var release func()
		var due time.Time
		release, due, err = s.admitCall(ctx, reg.admission, peer, name, len(payload))
		if err == nil {
			defer release()
			out, err = s.runRegistered(ctx, peer, reg, id, name, payload, due)
		}
	}
	if err != nil {
		return nil, callFailure(err)
	}
	if out.Rejected {
		return nil, &Rejection{Code: out.Code, Message: out.Message}
	}
	return out.result, nil
}

func (s *State) callQuery(ctx context.Context, peer keywire.Peer, name string, args []byte) ([]byte, error) {
	reg := s.reg.queries[name]
	if reg == nil {
		return nil, callFailure(notFound("no query named " + name))
	}
	if reg.access&Local == 0 {
		return nil, callFailure(errForbidden)
	}
	if err := s.authorizeCall(ctx, peer, KindQuery, name); err != nil {
		return nil, callFailure(err)
	}
	release, due, err := s.admitCall(ctx, reg.admission, peer, name, len(args))
	if err != nil {
		return nil, callFailure(err)
	}
	defer release()
	select {
	case s.querying <- struct{}{}:
		defer func() { <-s.querying }()
	default:
		return nil, callFailure(errBusy)
	}
	dctx, cancelDue := withDue(ctx, due)
	defer cancelDue()
	qctx, cancel := context.WithTimeout(dctx, s.opts.QueryTimeout)
	defer cancel()
	data, err := s.queryHandler(qctx, reg.src, peer, args)
	if pastDue(dctx) {
		return nil, callFailure(errQueryTimeout)
	}
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return nil, rej
	}
	if err == nil && len(data) > s.limits.MaxQueryResult {
		err = errors.New("keywire: a query answer past MaxQueryResult")
	}
	if err != nil {
		if qctx.Err() != nil {
			return nil, callFailure(errQueryTimeout)
		}
		return nil, callFailure(nil)
	}
	return data, nil
}

// authorizeCall asks Authorize, as for a request from a connection.
func (s *State) authorizeCall(ctx context.Context, peer keywire.Peer, kind Kind, name string) error {
	if err := s.auth.ask(ctx, AuthRequest{Peer: peer, Kind: kind, Name: name}); err != nil {
		return forbidden(err)
	}
	return nil
}

// admitCall admits a local request of n payload bytes to route under a:
// its length within the cap, then Admit. It answers the release to call
// once the handler returned, and the request's deadline, zero without
// one.
func (s *State) admitCall(ctx context.Context, a admission, peer keywire.Peer, route string, n int) (func(), time.Time, error) {
	if n > a.maxPayload {
		return nil, time.Time{}, errTooLarge
	}
	release := func() {}
	if a.admit != nil {
		rel, err := s.callAdmit(ctx, a, peer, route, n)
		if rel != nil {
			release = sync.OnceFunc(rel)
		}
		if err != nil {
			release()
			return nil, time.Time{}, admitFailure(err)
		}
	}
	var due time.Time
	if a.deadline > 0 {
		due = time.Now().Add(a.deadline)
	}
	return release, due, nil
}

// callFailure is the Failure a caller is told for err, as a peer would be.
func callFailure(err error) error {
	var f *failure
	if !errors.As(failInternal(err), &f) {
		return &Failure{Code: "internal", Message: "the request failed"}
	}
	return &Failure{Code: f.code, Message: f.msg}
}
