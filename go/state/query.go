package state

import (
	"context"
	"errors"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// serveQuery serves a query from its head h: Access and Authorize, then
// its admission, before its args are read.
func (s *State) serveQuery(ctx context.Context, c *keywire.Conn, x *conv, peer keywire.Peer, role Access, h *statewire.Head) error {
	name := h.Name
	reg := s.reg.queries[name]
	if reg == nil {
		if role == Guests {
			return errForbidden
		}
		return notFound("no query named " + name)
	}
	if reg.access&role == 0 {
		return errForbidden
	}
	// A refusal while the query runs ends it: its answer would not go.
	ctx, err := s.guardRequest(ctx, c, x, peer, KindQuery, name, reg.access)
	if err != nil {
		return err
	}
	env, release, due, err := s.admitted(ctx, x, h, reg.admission, peer, name)
	if err != nil {
		return err
	}
	defer release()
	req := env.GetQuery()
	x.st.SetWriteCompression(reg.compress)
	select {
	case s.querying <- struct{}{}:
		defer func() { <-s.querying }()
	default:
		if s.opts.Observer != nil {
			s.busy(ctx, "querying", "query")
		}
		return errBusy
	}
	// A refusal before the source starts ends the query, nothing run, as
	// does its deadline.
	if ctx.Err() != nil {
		return errCancelled
	}
	dctx, cancelDue := withDue(ctx, due)
	defer cancelDue()
	if pastDue(dctx) {
		return errQueryTimeout
	}
	// The source runs within QueryTimeout and the deadline, whichever
	// ends first.
	ctx, cancel := context.WithTimeout(dctx, s.opts.QueryTimeout)
	defer cancel()
	data, err := s.queryHandler(ctx, reg.src, peer, req.GetArgs())
	// A source returning past the deadline, a rejection included, is
	// answered timeout.
	if pastDue(dctx) {
		return errQueryTimeout
	}
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return &failure{code: rej.Code, msg: rej.Message}
	}
	if err == nil && len(data) > s.limits.MaxQueryResult {
		err = errors.New("keywire: a query answer past MaxQueryResult")
	}
	if err != nil {
		if ctx.Err() != nil {
			return errQueryTimeout
		}
		return failInternal(nil)
	}
	// An answer is sent by the deadline, or not at all: timeout instead.
	return overdue(dctx, x.sendBy(dctx, due, &statepb.Envelope{Body: &statepb.Envelope_QueryResult{QueryResult: &statepb.QueryResult{Data: data}}}), errQueryTimeout)
}

// errQueryTimeout answers a query QueryTimeout or its deadline ended.
var errQueryTimeout = &failure{code: "timeout", msg: "the query took too long"}
