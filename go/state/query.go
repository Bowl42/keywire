package state

import (
	"context"
	"errors"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/internal/statepb"
	"github.com/Bowl42/keywire/go/internal/statewire"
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
	env, release, err := s.admitted(ctx, x, h, reg.admission, peer, name)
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
		return errBusy
	}
	// A refusal before the source starts ends the query, nothing run.
	if ctx.Err() != nil {
		return errCancelled
	}
	ctx, cancel := context.WithTimeout(ctx, s.opts.QueryTimeout)
	defer cancel()
	data, err := reg.src.Query(ctx, peer, req.GetArgs())
	var rej *Rejection
	if errors.As(err, &rej) && validCode(rej.Code) && validMessage(rej.Message) {
		return &failure{code: rej.Code, msg: rej.Message}
	}
	if err == nil && len(data) > s.limits.MaxQueryResult {
		err = errors.New("keywire: a query answer past MaxQueryResult")
	}
	if err != nil {
		if ctx.Err() != nil {
			return &failure{code: "timeout", msg: "the query took too long"}
		}
		return failInternal(nil)
	}
	return x.send(&statepb.Envelope{Body: &statepb.Envelope_QueryResult{QueryResult: &statepb.QueryResult{Data: data}}})
}
