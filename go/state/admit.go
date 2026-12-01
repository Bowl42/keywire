package state

import (
	"context"
	"errors"
	"sync"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/internal/statepb"
	"github.com/Bowl42/keywire/go/internal/statewire"
)

// errTooLarge answers a request whose payload declares more than its
// registration's cap.
var errTooLarge = &failure{code: "too_large", msg: "the payload is too large for this request"}

// admitted admits a command, query or channel open read up to its payload
// (h), which passed Access and Authorize, to route under a: its declared
// length within the cap, then Admit; only then it reads the payload, and
// returns the whole message with the release the caller defers until its
// handler returned. A request it refuses, or whose payload fails to
// arrive or decode, it releases itself; none of a refused request's
// payload is read.
func (s *State) admitted(ctx context.Context, x *conv, h *statewire.Head, a admission, peer keywire.Peer, route string) (*statepb.Envelope, func(), error) {
	if h.Payload > a.maxPayload {
		return nil, nil, errTooLarge
	}
	release := func() {}
	if a.admit != nil {
		rel, err := a.admit(ctx, peer, route, h.Payload)
		if rel != nil {
			release = sync.OnceFunc(rel)
		}
		if err != nil {
			release()
			return nil, nil, admitFailure(err)
		}
	}
	// The payload is bounded in time as the head was.
	_ = x.st.SetReadDeadline(time.Now().Add(s.opts.RequestTimeout))
	env, err := h.Rest()
	_ = x.st.SetReadDeadline(time.Time{})
	if err != nil {
		release()
		return nil, nil, errInvalid
	}
	if x.read != nil {
		x.read()
	}
	return env, release, nil
}

// admitFailure is what an Admit's refusal tells the peer: a *Rejection's
// code and message, anything else internal; observers learn err.
func admitFailure(err error) error {
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return &failure{code: rej.Code, msg: rej.Message, reason: err}
	}
	return &failure{code: "internal", msg: "the request failed", reason: err}
}
