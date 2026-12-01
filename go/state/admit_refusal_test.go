package state

import (
	"context"
	"errors"
	"testing"

	keywire "github.com/Bowl42/keywire/go"
)

// These tests hold Reauthorize's guard over a request's admission: a
// refusal while Admit runs ends the request forbidden, telling the peer
// nothing an Admit returned.

// secret is a rejection an Admit returns that a refused peer must never
// see.
var secret = &Rejection{Code: "secret_code", Message: "the secret"}

// A request refused while its Admit runs is told only the State's
// forbidden, whatever the Admit then returns: a channel open, a query and
// a command.
func TestAdmitRejectionAfterRefusalIsForbidden(t *testing.T) {
	for _, kind := range []string{"channel", "query", "command"} {
		t.Run(kind, func(t *testing.T) {
			a := newAuthz()
			g := newGate()
			admit := func(context.Context, keywire.Peer, string, int) (func(), error) {
				_ = g.wait(context.Background())
				return nil, secret
			}
			node := nodeWith(t, Options{Authorize: a.authorize}, func(s *State) {
				must(s.HandleChannel("r", func(context.Context, keywire.Peer, []byte, Channel) error { return nil }, Members, WithAdmit(admit)))
				must(s.HandleQuery("r", echo{}, Members, WithAdmit(admit)))
				must(s.Handle("r", func(context.Context, Call) error { return nil }, Members, WithAdmit(admit)))
			})
			p := newPair(t, node)
			got := later(func() ([]byte, error) {
				ctx := testCtx(t)
				switch kind {
				case "channel":
					return openRecv(ctx, p.cl, "r", []byte("x"))
				case "query":
					return p.cl.Query(ctx, "r", []byte("x"))
				}
				return nil, p.cl.Command(ctx, newID(), "r", []byte("x"))
			})
			revokeDuring(t, node, a, "r", g)
			r := got.get(t)
			var f *Failure
			if !errors.As(r.err, &f) || f.Code != "forbidden" || f.Message != errForbidden.msg {
				t.Fatalf("told %v; want only forbidden", r.err)
			}
		})
	}
}
