package state

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// These tests hold Reauthorize's guard over a request's admission: a
// refusal while Admit runs, or while the payload is still to come, ends
// the request forbidden, telling the peer nothing an Admit returned and
// running no handler.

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

// refusedMidPayload is a Node serving a channel, a query and a command
// named "r", each admitted by q, under a's Authorize, counting the
// handlers that start and committing a row for a command.
func refusedMidPayload(t *testing.T, q *quota, a *authz, started *atomic.Int32) *State {
	return nodeWith(t, Options{Authorize: a.authorize}, func(s *State) {
		must(s.HandleChannel("r", func(context.Context, keywire.Peer, []byte, Channel) error {
			started.Add(1)
			return nil
		}, Members, WithAdmit(q.admit)))
		must(s.HandleQuery("r", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) {
			started.Add(1)
			return []byte("answer"), nil
		}), Members, WithAdmit(q.admit)))
		must(s.Handle("r", func(_ context.Context, c Call) error {
			started.Add(1)
			return c.Tx.Put("s", "committed", c.Payload)
		}, Members, WithAdmit(q.admit)))
	})
}

// A request refused after its head and before its payload has the
// payload's read interrupted at once, well before RequestTimeout: it is
// told forbidden, released once, and its handler never starts, even
// once the rest of the payload arrives; a command commits nothing. The
// read waits for no payload that never comes.
func TestRefusalInterruptsThePayloadRead(t *testing.T) {
	for _, c := range []struct {
		kind string
		late bool
	}{{"channel", false}, {"query", false}, {"command", false}, {"channel", true}, {"query", true}, {"command", true}} {
		kind := c.kind
		name := kind
		if c.late {
			name += " then its payload"
		}
		t.Run(name, func(t *testing.T) {
			q := &quota{}
			a := newAuthz()
			var started atomic.Int32
			node := refusedMidPayload(t, q, a, &started)
			p := newPair(t, node)
			id := newID()
			const size = 1000
			var h []byte
			switch kind {
			case "channel":
				h = channelHead("r", size)
			case "query":
				h = queryHead("r", size)
			default:
				h = head(statewire.BodyCommand, append(lenField(1, id[:]), lenField(2, []byte("r"))...), 3, size)
			}
			x := raw(t, p.member, p.node, nil)
			if _, err := x.st.Write(append(h, make([]byte, size/2)...)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := q.counts(); return n == 1 })
			start := time.Now()
			a.setDeny("r", true)
			if err := node.Reauthorize(testCtx(t)); err != nil {
				t.Fatal(err)
			}
			// What the refusal cancels is cancelled by now; the rest of the
			// payload, if it follows, comes too late.
			if c.late {
				time.Sleep(50 * time.Millisecond)
				_, _ = x.st.Write(make([]byte, size-size/2))
			}
			env, _, err := x.r.Read()
			if err != nil || env.GetFailure().GetCode() != "forbidden" {
				t.Fatalf("answer %v %v; want forbidden", env, err)
			}
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("answered after %v", took)
			}
			q.settled(t, 1)
			time.Sleep(50 * time.Millisecond)
			if n := started.Load(); n != 0 {
				t.Fatalf("%d handlers started", n)
			}
			if _, ok, err := node.Get(testCtx(t), "s", "committed"); err != nil || ok {
				t.Fatalf("a command committed: %v %v", ok, err)
			}
			if _, ok, _ := node.store.Outcome(testCtx(t), CommandKey{Peer: p.member.key.Public, ID: id}); ok {
				t.Fatal("a command's outcome recorded")
			}
		})
	}
}
