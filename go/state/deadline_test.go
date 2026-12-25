package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// These tests hold a route's deadline (spec/state.md, 5.1): WithDeadline
// bounds a command, query or channel from its admission to its release,
// the payload's read, the waits before the handler, the handler and the
// answer's sending included.

// stamps records when each admission was made and each release called.
type stamps struct {
	q        *quota
	mu       sync.Mutex
	admitted []time.Time
	released []time.Time
}

func newStamps() *stamps {
	s := &stamps{q: &quota{}}
	s.q.onRelease = func() {
		s.mu.Lock()
		s.released = append(s.released, time.Now())
		s.mu.Unlock()
	}
	return s
}

func (s *stamps) admit(ctx context.Context, peer keywire.Peer, route string, n int) (func(), error) {
	release, err := s.q.admit(ctx, peer, route, n)
	s.mu.Lock()
	s.admitted = append(s.admitted, time.Now())
	s.mu.Unlock()
	return release, err
}

// held is how long after admission i release j came.
func (s *stamps) held(t *testing.T, i, j int) time.Duration {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if i >= len(s.admitted) || j >= len(s.released) {
		t.Fatalf("%d admitted, %d released", len(s.admitted), len(s.released))
	}
	return s.released[j].Sub(s.admitted[i])
}

func (s *stamps) at(i int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.admitted[i]
}

// routes are the handlers of a deadlineNode's query, channel and command.
type routes struct {
	query   func(ctx context.Context, args []byte) ([]byte, error)
	channel func(ctx context.Context, ch Channel) error
	command func(ctx context.Context, c Call) error
}

// deadlineNode is a Node with Authorize a, if set, serving a query, a
// channel and a command named "r" with rs, each admitted by s with opts,
// counting the handlers that start.
func deadlineNode(t *testing.T, o Options, a *authz, s *stamps, started *atomic.Int32, rs routes, opts ...HandleOption) *State {
	t.Helper()
	if a != nil {
		o.Authorize = a.authorize
	}
	opts = append([]HandleOption{WithAdmit(s.admit)}, opts...)
	return nodeWith(t, o, func(st *State) {
		must(st.HandleQuery("r", queryFunc(func(ctx context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
			started.Add(1)
			if rs.query != nil {
				return rs.query(ctx, args)
			}
			return args, nil
		}), Members, opts...))
		must(st.HandleChannel("r", func(ctx context.Context, _ keywire.Peer, _ []byte, ch Channel) error {
			started.Add(1)
			if rs.channel != nil {
				return rs.channel(ctx, ch)
			}
			return nil
		}, Members, opts...))
		must(st.Handle("r", func(ctx context.Context, c Call) error {
			started.Add(1)
			if rs.command != nil {
				return rs.command(ctx, c)
			}
			return c.Tx.Put("s", "r", c.Payload)
		}, Members, opts...))
	})
}

func kindOf(kind string) Kind {
	switch kind {
	case "query":
		return KindQuery
	case "channel":
		return KindOpenChannel
	}
	return KindCommand
}

// WithDeadline takes 1 s to 24 h, inclusive, and applies to commands,
// queries and channels only.
func TestDeadlineIsChecked(t *testing.T) {
	s := openState(t, Options{})
	src, h := echo{}, func(context.Context, keywire.Peer, []byte, Channel) error { return nil }
	cmd := func(context.Context, Call) error { return nil }
	const lo, hi = time.Second, 24 * time.Hour
	for i, err := range []error{
		s.HandleQuery("q0", src, Members, WithDeadline(lo-1)),
		s.HandleQuery("q1", src, Members, WithDeadline(hi+1)),
		s.HandleQuery("q2", src, Members, WithDeadline(0)),
		s.HandleChannel("c0", h, Members, WithDeadline(lo-1)),
		s.HandleChannel("c1", h, Members, WithDeadline(hi+1)),
		s.Handle("x0", cmd, Members, WithDeadline(lo-1)),
		s.Handle("x1", cmd, Members, WithDeadline(hi+1)),
		s.Handle("x2", cmd, Members, WithDeadline(-time.Second)),
		s.HandleLogs("l", logSourceFunc(nil), Members, WithDeadline(time.Second)),
		s.HandleBlobs("b", blobSourceFunc(nil), Members, WithDeadline(time.Second)),
	} {
		if err == nil {
			t.Errorf("option %d taken", i)
		}
	}
	for i, err := range []error{
		s.HandleQuery("q", src, Members, WithDeadline(lo)),
		s.HandleQuery("qq", src, Members, WithDeadline(hi)),
		s.HandleChannel("c", h, Members, WithDeadline(lo)),
		s.HandleChannel("cc", h, Members, WithDeadline(hi)),
		s.Handle("x", cmd, Members, WithDeadline(lo)),
		s.Handle("xx", cmd, Members, WithDeadline(hi)),
		s.Handle("y", cmd, Members),
	} {
		if err != nil {
			t.Errorf("option %d: %v", i, err)
		}
	}
	r := &s.reg
	if r.queries["q"].deadline != lo || r.queries["qq"].deadline != hi ||
		r.channels["c"].deadline != lo || r.channels["cc"].deadline != hi ||
		r.commands["x"].deadline != lo || r.commands["xx"].deadline != hi ||
		r.commands["y"].deadline != 0 {
		t.Fatal("deadlines not as registered")
	}
}

// holdCheck sends the head of a request of kind declaring size bytes on
// x, and once it is admitted has Reauthorize ask its check again, held at
// Authorize, before sending the payload: the request's guard stays
// unchecked until the returned release. reauthorized ends as Reauthorize
// returns.
func holdCheck(t *testing.T, node *State, a *authz, x *conv, s *stamps, kind string, size int) (release func(), reauthorized chan error) {
	t.Helper()
	if _, err := x.st.Write(headOf(kind, size)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, n, _, _, _ := s.q.counts(); return n == 1 })
	before := a.count(kindOf(kind), "r")
	release = a.holdName("r")
	t.Cleanup(release)
	reauthorized = make(chan error, 1)
	go func() { reauthorized <- node.Reauthorize(testCtx(t)) }()
	waitFor(t, func() bool { return a.count(kindOf(kind), "r") > before })
	if _, err := x.st.Write(make([]byte, size)); err != nil {
		t.Fatal(err)
	}
	return release, reauthorized
}

// A request whose payload is read but which then waits for its guard,
// held by a Reauthorize check, is released at its deadline, well before
// RequestTimeout, its read timeout or AuthorizeTimeout, and answered
// timeout once the guard lets anything go. A channel open waits before
// its handler, which never starts. A query's source and a command's
// handler do not wait for the guard: their answers do, which the deadline
// ends alike; a query is answered timeout, never its data, and a command,
// which committed, has its answer withheld, its stream reset with code 1.
func TestDeadlineBoundsTheWaitForTheGuard(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			a := newAuthz()
			s := newStamps()
			var started atomic.Int32
			o := Options{RequestTimeout: 30 * time.Second, AuthorizeTimeout: 30 * time.Second}
			node := deadlineNode(t, o, a, s, &started, routes{}, WithDeadline(time.Second))
			p := newPair(t, node)
			x := raw(t, p.member, p.node, nil)
			const size = 10
			release, reauthorized := holdCheck(t, node, a, x, s, kind, size)
			// Released at the deadline while the check is still held.
			waitFor(t, func() bool { _, _, r, _, _ := s.q.counts(); return r == 1 })
			if held := s.held(t, 0, 0); held < 900*time.Millisecond || held > 3*time.Second {
				t.Fatalf("released after %v; want about 1s", held)
			}
			release()
			if err := <-reauthorized; err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "command":
				if code := resetCode(t, x); code != codeRefused {
					t.Fatalf("reset %d; want refused", code)
				}
				if row, ok, err := node.Get(testCtx(t), "s", "r"); err != nil || !ok || len(row.Data) != size {
					t.Fatalf("the command's row: %+v %v %v", row, ok, err)
				}
			default:
				env, _, err := x.r.Read()
				if err != nil || env.GetFailure().GetCode() != "timeout" {
					t.Fatalf("answer %v %v; want timeout", env, err)
				}
			}
			s.q.settled(t, 1)
			want := int32(1)
			if kind == "channel" {
				want = 0
			}
			if n := started.Load(); n != want {
				t.Fatalf("%d handlers started; want %d", n, want)
			}
		})
	}
}

// Without WithDeadline, the same wait lasts until the guard is checked,
// and the request goes on as before.
func TestNoDeadlineWaitsForTheGuard(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			a := newAuthz()
			s := newStamps()
			var started atomic.Int32
			o := Options{RequestTimeout: 30 * time.Second, AuthorizeTimeout: 30 * time.Second}
			node := deadlineNode(t, o, a, s, &started, routes{})
			p := newPair(t, node)
			x := raw(t, p.member, p.node, nil)
			release, reauthorized := holdCheck(t, node, a, x, s, kind, 10)
			time.Sleep(1500 * time.Millisecond)
			if _, _, r, _, _ := s.q.counts(); r != 0 {
				t.Fatal("released while the check was held")
			}
			release()
			if err := <-reauthorized; err != nil {
				t.Fatal(err)
			}
			env, _, err := x.r.Read()
			if err != nil || env.GetFailure() != nil {
				t.Fatalf("answer %v %v", env, err)
			}
			if kind == "channel" {
				x.st.Reset(keywire.CodeCancel)
			}
			s.q.settled(t, 1)
			if n := started.Load(); n != 1 {
				t.Fatalf("%d handlers started", n)
			}
		})
	}
}

// A command waiting for another in flight under its key is released at
// its deadline, its handler never started, and its stream reset: the one
// in flight may still commit, so its outcome is unknown, never timeout.
// The one in flight, whose handler ignores its ctx and returns nil past
// the deadline, commits: the commit is not cut, but its answer, not sent
// by the deadline, is withheld, and a resend finds the outcome.
func TestDeadlineBoundsTheWaitForTheKey(t *testing.T) {
	s := newStamps()
	var started atomic.Int32
	g := newGate()
	var opened sync.Once
	open := func() { opened.Do(g.open) }
	node := deadlineNode(t, Options{RequestTimeout: 30 * time.Second}, nil, s, &started, routes{
		command: func(_ context.Context, c Call) error {
			_ = g.wait(context.Background())
			return c.Tx.Put("s", "r", c.Payload)
		},
	}, WithDeadline(time.Second))
	p := newPair(t, node)
	// Opened before the Node closes, whatever fails.
	t.Cleanup(open)
	ctx := testCtx(t)
	id := newID()
	first := later(func() ([]byte, error) { return nil, p.cl.Command(ctx, id, "r", []byte("v")) })
	g.await(t)
	start := time.Now()
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	second := p.cl.Command(bounded, id, "r", []byte("v"))
	if !errors.Is(second, ErrOutcomeUnknown) || failureCode(second) != "" {
		t.Fatalf("the second: %v; want its outcome unknown", second)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("answered after %v", took)
	}
	waitFor(t, func() bool { _, _, r, _, _ := s.q.counts(); return r == 1 })
	if held := s.held(t, 1, 0); held < 900*time.Millisecond || held > 3*time.Second {
		t.Fatalf("the second released after %v; want about 1s", held)
	}
	if n := started.Load(); n != 1 {
		t.Fatalf("%d handlers started", n)
	}
	time.Sleep(200 * time.Millisecond)
	open()
	if r := first.get(t); !errors.Is(r.err, ErrOutcomeUnknown) {
		t.Fatalf("the first: %v; want its outcome unknown", r.err)
	}
	if row, ok, err := node.Get(ctx, "s", "r"); err != nil || !ok || string(row.Data) != "v" {
		t.Fatalf("the first's row: %+v %v %v", row, ok, err)
	}
	s.q.settled(t, 2)
	if err := p.cl.Command(ctx, id, "r", []byte("v")); err != nil {
		t.Fatalf("the resend: %v", err)
	}
	if n := started.Load(); n != 1 {
		t.Fatalf("%d handlers started", n)
	}
}

// Every handler's ctx carries the deadline, admission plus d: a query's
// with QueryTimeout, whichever ends first. Without WithDeadline a command
// and a channel have none, and a query QueryTimeout's.
func TestDeadlineReachesTheHandler(t *testing.T) {
	const d = 5 * time.Second
	for _, with := range []bool{true, false} {
		for _, kind := range kinds {
			name := kind
			if !with {
				name += "/none"
			}
			t.Run(name, func(t *testing.T) {
				s := newStamps()
				var started atomic.Int32
				var mu sync.Mutex
				var seen time.Time
				var has bool
				var ran time.Time
				see := func(ctx context.Context) {
					mu.Lock()
					defer mu.Unlock()
					seen, has = ctx.Deadline()
					ran = time.Now()
				}
				var opts []HandleOption
				if with {
					opts = append(opts, WithDeadline(d))
				}
				node := deadlineNode(t, Options{QueryTimeout: 20 * time.Second}, nil, s, &started, routes{
					query:   func(ctx context.Context, args []byte) ([]byte, error) { see(ctx); return args, nil },
					channel: func(ctx context.Context, _ Channel) error { see(ctx); return nil },
					command: func(ctx context.Context, _ Call) error { see(ctx); return nil },
				}, opts...)
				p := newPair(t, node)
				ctx := testCtx(t)
				switch kind {
				case "query":
					if _, err := p.cl.Query(ctx, "r", []byte("a")); err != nil {
						t.Fatal(err)
					}
				case "channel":
					ch, err := p.cl.OpenChannel(ctx, "r", nil)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = ch.Recv(ctx)
				case "command":
					if err := p.cl.Command(ctx, newID(), "r", nil); err != nil {
						t.Fatal(err)
					}
				}
				waitFor(t, func() bool { return started.Load() == 1 })
				mu.Lock()
				defer mu.Unlock()
				var want time.Time
				switch {
				case with:
					want = s.at(0).Add(d)
				case kind == "query":
					want = ran.Add(20 * time.Second)
				}
				if has != !want.IsZero() {
					t.Fatalf("deadline %v %v; want %v", seen, has, want)
				}
				if diff := seen.Sub(want).Abs(); diff > 200*time.Millisecond {
					t.Fatalf("deadline %v off by %v", seen, diff)
				}
			})
		}
	}
	// QueryTimeout, if shorter, bounds the query's ctx instead.
	s := newStamps()
	var started atomic.Int32
	var seen, ran time.Time
	node := deadlineNode(t, Options{QueryTimeout: 1500 * time.Millisecond}, nil, s, &started, routes{
		query: func(ctx context.Context, args []byte) ([]byte, error) {
			seen, _ = ctx.Deadline()
			ran = time.Now()
			return args, nil
		},
	}, WithDeadline(d))
	p := newPair(t, node)
	if _, err := p.cl.Query(testCtx(t), "r", nil); err != nil {
		t.Fatal(err)
	}
	if diff := seen.Sub(ran.Add(1500 * time.Millisecond)).Abs(); diff > 200*time.Millisecond {
		t.Fatalf("deadline %v off by %v", seen, diff)
	}
}

// A query whose source is still running at the deadline has its ctx ended
// and is answered timeout, as QueryTimeout answers, and released once.
func TestDeadlineEndsAQuery(t *testing.T) {
	s := newStamps()
	var started atomic.Int32
	node := deadlineNode(t, Options{RequestTimeout: 30 * time.Second}, nil, s, &started, routes{
		query: func(ctx context.Context, _ []byte) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}, WithDeadline(time.Second))
	p := newPair(t, node)
	start := time.Now()
	_, err := p.cl.Query(testCtx(t), "r", nil)
	if failureCode(err) != "timeout" {
		t.Fatalf("%v; want timeout", err)
	}
	if took := time.Since(start); took < 900*time.Millisecond || took > 3*time.Second {
		t.Fatalf("answered after %v; want about 1s", took)
	}
	s.q.settled(t, 1)
}

// A command handler that ends with its ctx at the deadline commits
// nothing, is answered timeout, and released once; one returning nil
// before the deadline commits as without it.
func TestDeadlineEndsACommand(t *testing.T) {
	s := newStamps()
	var started atomic.Int32
	node := deadlineNode(t, Options{RequestTimeout: 30 * time.Second}, nil, s, &started, routes{
		command: func(ctx context.Context, c Call) error {
			if err := c.Tx.Put("s", string(c.Payload), c.Payload); err != nil {
				return err
			}
			if string(c.Payload) == "late" {
				<-ctx.Done()
				return ctx.Err()
			}
			// Just before the deadline.
			dl, _ := ctx.Deadline()
			time.Sleep(time.Until(dl) - 300*time.Millisecond)
			return nil
		},
	}, WithDeadline(time.Second))
	p := newPair(t, node)
	ctx := testCtx(t)
	late := newID()
	start := time.Now()
	if err := p.cl.Command(ctx, late, "r", []byte("late")); failureCode(err) != "timeout" {
		t.Fatalf("%v; want timeout", err)
	}
	if took := time.Since(start); took < 900*time.Millisecond || took > 3*time.Second {
		t.Fatalf("answered after %v; want about 1s", took)
	}
	if _, ok, err := node.Get(ctx, "s", "late"); err != nil || ok {
		t.Fatalf("the late command's row: %v %v", ok, err)
	}
	if _, ok, err := node.store.Outcome(ctx, CommandKey{Peer: p.member.key.Public, ID: late}); err != nil || ok {
		t.Fatalf("the late command's outcome: %v %v", ok, err)
	}
	s.q.settled(t, 1)

	if err := p.cl.Command(ctx, newID(), "r", []byte("soon")); err != nil {
		t.Fatal(err)
	}
	if row, ok, err := node.Get(ctx, "s", "soon"); err != nil || !ok || string(row.Data) != "soon" {
		t.Fatalf("the command's row: %+v %v %v", row, ok, err)
	}
	s.q.settled(t, 2)
}

// A channel's handler has its ctx ended at the deadline, and the channel
// ends timeout; it is released once, after its handler returned.
func TestDeadlineEndsAChannel(t *testing.T) {
	s := newStamps()
	var started atomic.Int32
	var returned atomic.Bool
	var early atomic.Bool
	s.q.onRelease = func() {
		if !returned.Load() {
			early.Store(true)
		}
	}
	node := deadlineNode(t, Options{RequestTimeout: 30 * time.Second}, nil, s, &started, routes{
		channel: func(ctx context.Context, ch Channel) error {
			if err := ch.Send(ctx, []byte("hello")); err != nil {
				return err
			}
			<-ctx.Done()
			time.Sleep(100 * time.Millisecond)
			returned.Store(true)
			return ctx.Err()
		},
	}, WithDeadline(time.Second))
	p := newPair(t, node)
	ctx := testCtx(t)
	start := time.Now()
	ch, err := p.cl.OpenChannel(ctx, "r", nil)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := ch.Recv(ctx); err != nil || string(data) != "hello" {
		t.Fatalf("%q %v", data, err)
	}
	_, err = ch.Recv(ctx)
	if failureCode(err) != "timeout" {
		t.Fatalf("%v; want timeout", err)
	}
	if took := time.Since(start); took < 900*time.Millisecond || took > 3*time.Second {
		t.Fatalf("ended after %v; want about 1s", took)
	}
	s.q.settled(t, 1)
	if early.Load() {
		t.Fatal("released before the handler returned")
	}
}

// A deadline shorter than the read timeout bounds the payload's read: one
// still coming at the deadline is answered timeout, a command's stream
// reset with code 1 instead, as it cannot tell whether another under its
// key commits; it is released once, and no handler starts.
func TestDeadlineBoundsThePayloadRead(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			s := newStamps()
			var started atomic.Int32
			node := deadlineNode(t, Options{RequestTimeout: 30 * time.Second}, nil, s, &started, routes{},
				WithReadTimeout(10*time.Second), WithDeadline(time.Second))
			p := newPair(t, node)
			const size = 1000
			x := raw(t, p.member, p.node, nil)
			if _, err := x.st.Write(headOf(kind, size)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := s.q.counts(); return n == 1 })
			start := time.Now()
			dribble(t, x, size, 100*time.Millisecond)
			if kind == "command" {
				if code := resetCode(t, x); code != codeRefused {
					t.Fatalf("reset %d; want refused", code)
				}
			} else if env, _, err := x.r.Read(); err != nil || env.GetFailure().GetCode() != "timeout" {
				t.Fatalf("answer %v %v; want timeout", env, err)
			}
			if took := time.Since(start); took < 800*time.Millisecond || took > 5*time.Second {
				t.Fatalf("answered after %v; want about 1s", took)
			}
			s.q.settled(t, 1)
			time.Sleep(50 * time.Millisecond)
			if n := started.Load(); n != 0 {
				t.Fatalf("%d handlers started", n)
			}
		})
	}
}

// A query source's rejection returned past the deadline is answered
// timeout, never the rejection, as a channel handler's is.
func TestDeadlineReplacesALateRejection(t *testing.T) {
	for _, kind := range []string{"query", "channel"} {
		t.Run(kind, func(t *testing.T) {
			s := newStamps()
			var started atomic.Int32
			late := func(ctx context.Context) error {
				<-ctx.Done()
				time.Sleep(100 * time.Millisecond)
				return &Rejection{Code: "late", Message: "after the deadline"}
			}
			node := deadlineNode(t, Options{RequestTimeout: 30 * time.Second}, nil, s, &started, routes{
				query:   func(ctx context.Context, _ []byte) ([]byte, error) { return nil, late(ctx) },
				channel: func(ctx context.Context, _ Channel) error { return late(ctx) },
			}, WithDeadline(time.Second))
			p := newPair(t, node)
			ctx := testCtx(t)
			var err error
			if kind == "query" {
				_, err = p.cl.Query(ctx, "r", nil)
			} else {
				var ch Channel
				if ch, err = p.cl.OpenChannel(ctx, "r", nil); err == nil {
					_, err = ch.Recv(ctx)
				}
			}
			if failureCode(err) != "timeout" {
				t.Fatalf("%v; want timeout", err)
			}
			s.q.settled(t, 1)
		})
	}
}

// A failure of a request's own, returned before the deadline but held
// for a Reauthorize check past it, is answered timeout once the check
// passes, never the failure: a query's and a channel handler's rejection
// and a command handler's error, which commits nothing. A peer the check
// refuses is told only forbidden.
func TestDeadlineBoundsAHeldFailure(t *testing.T) {
	for _, deny := range []bool{false, true} {
		for _, kind := range kinds {
			name := kind
			if deny {
				name += "/refused"
			}
			t.Run(name, func(t *testing.T) {
				a := newAuthz()
				s := newStamps()
				var started atomic.Int32
				g := newGate()
				var opened sync.Once
				open := func() { opened.Do(g.open) }
				fail := func(ctx context.Context) error {
					_ = g.wait(ctx)
					return &Rejection{Code: "early", Message: "before the deadline"}
				}
				o := Options{RequestTimeout: 30 * time.Second, AuthorizeTimeout: 30 * time.Second}
				node := deadlineNode(t, o, a, s, &started, routes{
					query:   func(ctx context.Context, _ []byte) ([]byte, error) { return nil, fail(ctx) },
					channel: func(ctx context.Context, _ Channel) error { return fail(ctx) },
					command: func(ctx context.Context, c Call) error {
						if err := c.Tx.Put("s", "r", c.Payload); err != nil {
							return err
						}
						_ = g.wait(ctx)
						return errors.New("failed before the deadline")
					},
				}, WithDeadline(time.Second))
				p := newPair(t, node)
				t.Cleanup(open)
				ctx := testCtx(t)
				got := later(func() ([]byte, error) {
					switch kind {
					case "query":
						return p.cl.Query(ctx, "r", nil)
					case "channel":
						ch, err := p.cl.OpenChannel(ctx, "r", nil)
						if err != nil {
							return nil, err
						}
						return ch.Recv(ctx)
					}
					return nil, p.cl.Command(ctx, newID(), "r", []byte("v"))
				})
				g.await(t)
				before := a.count(kindOf(kind), "r")
				release := a.holdName("r")
				t.Cleanup(release)
				a.setDeny("r", deny)
				reauthorized := make(chan error, 1)
				go func() { reauthorized <- node.Reauthorize(ctx) }()
				waitFor(t, func() bool { return a.count(kindOf(kind), "r") > before })
				// The failure, returned well before the deadline, waits
				// for the check past it.
				open()
				time.Sleep(time.Until(s.at(0).Add(1300 * time.Millisecond)))
				release()
				if err := <-reauthorized; err != nil {
					t.Fatal(err)
				}
				r := got.get(t)
				want := "timeout"
				if deny {
					want = "forbidden"
				}
				if failureCode(r.err) != want {
					t.Fatalf("%q %v; want %s", r.data, r.err, want)
				}
				s.q.settled(t, 1)
				if kind == "command" {
					if _, ok, err := node.Get(ctx, "s", "r"); err != nil || ok {
						t.Fatalf("the command's row: %v %v", ok, err)
					}
				}
			})
		}
	}
}

// A command's own failure held by a Reauthorize check past its deadline
// becomes timeout only when it is known to have committed nothing under
// its key (TestDeadlineBoundsAHeldFailure). A replay of a committed
// command refused busy, every in-flight slot taken, and a request
// conflicting with another in flight under its key cannot tell: each has
// its stream reset with code 1 at the deadline, its outcome unknown, and
// a later resend gets the recorded outcome.
func TestDeadlineResetsAHeldFailureOfUnknownOutcome(t *testing.T) {
	for _, kind := range []string{"busy", "conflict"} {
		t.Run(kind, func(t *testing.T) {
			a := newAuthz()
			s := newStamps()
			var started atomic.Int32
			g := newGate()
			var opened sync.Once
			open := func() { opened.Do(g.open) }
			var runs sync.Map
			o := Options{RequestTimeout: 30 * time.Second, AuthorizeTimeout: 30 * time.Second}
			if kind == "busy" {
				o.Limits.Commanding = 1
			}
			node := deadlineNode(t, o, a, s, &started, routes{
				command: func(_ context.Context, c Call) error {
					n, _ := runs.LoadOrStore(c.ID, new(atomic.Int32))
					n.(*atomic.Int32).Add(1)
					if string(c.Payload) == "hold" {
						_ = g.wait(context.Background())
					}
					return c.Tx.Put("s", string(c.Payload), c.Payload)
				},
			}, WithDeadline(time.Second))
			p := newPair(t, node)
			t.Cleanup(open)
			ctx := testCtx(t)
			x, y := newID(), newID()
			admitted := 0
			var payload []byte
			switch kind {
			case "busy":
				// x committed; y, in flight, takes the only slot.
				if err := p.cl.Command(ctx, x, "r", []byte("v")); err != nil {
					t.Fatal(err)
				}
				later(func() ([]byte, error) { return nil, p.cl.Command(ctx, y, "r", []byte("hold")) })
				admitted, payload = 2, []byte("v")
			case "conflict":
				// x in flight, with another payload.
				later(func() ([]byte, error) { return nil, p.cl.Command(ctx, x, "r", []byte("hold")) })
				admitted, payload = 1, []byte("w")
			}
			g.await(t)
			raw := raw(t, p.member, p.node, nil)
			if _, err := raw.st.Write(head(statewire.BodyCommand, append(lenField(1, x[:]), lenField(2, []byte("r"))...), 3, len(payload))); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := s.q.counts(); return n == admitted+1 })
			before := a.count(KindCommand, "r")
			release := a.holdName("r")
			t.Cleanup(release)
			reauthorized := make(chan error, 1)
			go func() { reauthorized <- node.Reauthorize(ctx) }()
			waitFor(t, func() bool { return a.count(KindCommand, "r") > before })
			if _, err := raw.st.Write(payload); err != nil {
				t.Fatal(err)
			}
			// Held until 300 ms past the deadline.
			time.Sleep(time.Until(s.at(admitted).Add(1300 * time.Millisecond)))
			release()
			if err := <-reauthorized; err != nil {
				t.Fatal(err)
			}
			if code := resetCode(t, raw); code != codeRefused {
				t.Fatalf("reset %d; want refused", code)
			}
			open()
			waitFor(t, func() bool { _, n, r, _, _ := s.q.counts(); return r == n })
			// A resend gets x's outcome, committed once.
			if err := p.cl.Command(ctx, x, "r", []byte(map[string]string{"busy": "v", "conflict": "hold"}[kind])); err != nil {
				t.Fatalf("the resend: %v", err)
			}
			n, _ := runs.Load(x)
			if got := n.(*atomic.Int32).Load(); got != 1 {
				t.Fatalf("x ran %d times", got)
			}
		})
	}
}

// A peer that never reads holds an answer's write on flow control: the
// deadline ends that write too, and the request is released at about
// its deadline, once, its stream reset. A query's 2 MiB answer and a
// channel's 2 MiB message outgrow the stream's window; a command's
// answer waits for the connection's window, which unread answers of
// another query, served without a deadline, fill. The command, which
// committed, is reset with code 1, and a resend gets its outcome.
func TestDeadlineBoundsABlockedAnswer(t *testing.T) {
	const big = 2 << 20
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			s := newStamps()
			var started atomic.Int32
			o := Options{RequestTimeout: 30 * time.Second, Limits: Limits{MaxQueryResult: big, MaxChannelMessage: big}}
			data := make([]byte, big)
			node := deadlineNode(t, o, nil, s, &started, routes{
				query: func(context.Context, []byte) ([]byte, error) { return data, nil },
				channel: func(ctx context.Context, ch Channel) error {
					return ch.Send(ctx, data)
				},
			}, WithDeadline(time.Second))
			must(node.HandleQuery("big", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) {
				return data, nil
			}), Members))
			p := newPair(t, node)
			ctx := testCtx(t)
			var fill []*conv
			if kind == "command" {
				// Five answers of 2 MiB, never read, take more than the
				// connection's 4 MiB window.
				for range 5 {
					x := raw(t, p.member, p.node, nil)
					if _, err := x.st.Write(append(queryHead("big", 1), 'a')); err != nil {
						t.Fatal(err)
					}
					fill = append(fill, x)
				}
				time.Sleep(500 * time.Millisecond)
			}
			id := newID()
			x := raw(t, p.member, p.node, nil)
			req := append(headOf(kind, 1), 'a')
			if kind == "command" {
				req = append(head(statewire.BodyCommand, append(lenField(1, id[:]), lenField(2, []byte("r"))...), 3, 1), 'a')
			}
			if _, err := x.st.Write(req); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, _, r, _, _ := s.q.counts(); return r == 1 })
			if held := s.held(t, 0, 0); held < 900*time.Millisecond || held > 3*time.Second {
				t.Fatalf("released after %v; want about 1s", held)
			}
			s.q.settled(t, 1)
			if code := resetCode(t, x); code != codeRefused {
				t.Fatalf("reset %d; want refused", code)
			}
			if kind == "command" {
				if row, ok, err := node.Get(ctx, "s", "r"); err != nil || !ok || string(row.Data) != "a" {
					t.Fatalf("the command's row: %+v %v %v", row, ok, err)
				}
				if out, ok, err := node.store.Outcome(ctx, CommandKey{Peer: p.member.key.Public, ID: id}); err != nil || !ok || out.Rejected {
					t.Fatalf("the outcome: %+v %v %v", out, ok, err)
				}
				// The window freed, a resend gets the outcome, the
				// command run once.
				for _, f := range fill {
					f.st.Reset(keywire.CodeCancel)
				}
				if err := p.cl.Command(ctx, id, "r", []byte("a")); err != nil {
					t.Fatalf("the resend: %v", err)
				}
				if n := started.Load(); n != 1 {
					t.Fatalf("%d handlers started", n)
				}
			}
		})
	}
}

// rawCompressed opens a stream of the service from a to b's State asking
// for compression, as a Client opens those whose answers may be.
func rawCompressed(t *testing.T, a, b *device) *conv {
	t.Helper()
	c, ok := a.st.connTo(b.key.Public)
	if !ok {
		t.Fatal("not connected")
	}
	st, err := c.OpenExtensionStream(testCtx(t), DefaultService, keywire.WithCompression())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Reset(keywire.CodeCancel) })
	st.SetWriteCompression(false)
	return newConv(st, 1<<24, statewire.NewDecoder(statewire.Counts{PageEntries: 65536, MaxCollections: 1024}))
}

// compressedDeadlineNode is a Node with Authorize a, if set, serving a
// compressed query and channel "r", each bounded by WithDeadline(d) and
// admitted by s, on connections that compress, and a member connected to
// it.
func compressedDeadlineNode(t *testing.T, s *stamps, rs routes, a *authz, d time.Duration) (*State, *pair) {
	t.Helper()
	opts := []HandleOption{WithAdmit(s.admit), WithDeadline(d), Compressed()}
	o := Options{RequestTimeout: 30 * time.Second, Limits: Limits{MaxQueryResult: 2 << 20}}
	if a != nil {
		o.Authorize = a.authorize
	}
	node := nodeWith(t, o, func(st *State) {
		must(st.HandleQuery("r", queryFunc(func(ctx context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
			return rs.query(ctx, args)
		}), Members, opts...))
		must(st.HandleChannel("r", func(ctx context.Context, _ keywire.Peer, _ []byte, ch Channel) error {
			return rs.channel(ctx, ch)
		}, Members, opts...))
	})
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	force := keywire.Config{Compression: keywire.CompressForce}
	p := &pair{w: w, node: w.start(nk, node, force), member: w.start(mk, openState(t, Options{}), force)}
	connect(t, p.member, p.node)
	p.cl = client(t, p.member, p.node)
	return node, p
}

// noise is n bytes that do not compress.
func noise(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// On a compressed stream, a write may return with its last bytes still
// queued for the encoder, which sends them whatever the write deadline: a
// reply is sent only once the encoder has handed it all over, by the
// deadline, or its stream is reset with code 1. A peer that never reads a
// channel's burst of 1 MiB and 80 KiB, a query's answer as large, holds
// it: each is released once at about its deadline, never before, and
// reset with code 1. Replies that fit complete as usual.
func TestDeadlineDrainsACompressedReply(t *testing.T) {
	burst := make([][]byte, 0, 1080/4)
	for range cap(burst) {
		burst = append(burst, noise(4<<10))
	}
	answer := noise(1<<20 + 80<<10)
	for _, kind := range []string{"query", "channel"} {
		t.Run(kind, func(t *testing.T) {
			s := newStamps()
			_, p := compressedDeadlineNode(t, s, routes{
				query: func(context.Context, []byte) ([]byte, error) { return answer, nil },
				channel: func(ctx context.Context, ch Channel) error {
					for _, m := range burst {
						if err := ch.Send(ctx, m); err != nil {
							return err
						}
					}
					return nil
				},
			}, nil, time.Second)
			x := rawCompressed(t, p.member, p.node)
			if _, err := x.st.Write(append(headOf(kind, 1), 'a')); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, _, r, _, _ := s.q.counts(); return r == 1 })
			if held := s.held(t, 0, 0); held < 900*time.Millisecond || held > 3*time.Second {
				t.Fatalf("released after %v; want about 1s", held)
			}
			s.q.settled(t, 1)
			if code := resetCode(t, x); code != codeRefused {
				t.Fatalf("reset %d; want refused", code)
			}
		})
	}
	t.Run("fits", func(t *testing.T) {
		s := newStamps()
		small := noise(64 << 10)
		_, p := compressedDeadlineNode(t, s, routes{
			query: func(context.Context, []byte) ([]byte, error) { return small, nil },
			channel: func(ctx context.Context, ch Channel) error {
				for _, m := range burst[:16] {
					if err := ch.Send(ctx, m); err != nil {
						return err
					}
				}
				return nil
			},
		}, nil, time.Second)
		ctx := testCtx(t)
		if got, err := p.cl.Query(ctx, "r", nil); err != nil || !bytes.Equal(got, small) {
			t.Fatalf("query: %d bytes, %v", len(got), err)
		}
		ch, err := p.cl.OpenChannel(ctx, "r", nil)
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range burst[:16] {
			if got, err := ch.Recv(ctx); err != nil || !bytes.Equal(got, m) {
				t.Fatalf("message %d: %d bytes, %v", i, len(got), err)
			}
		}
		if _, err := ch.Recv(ctx); !errors.Is(err, io.EOF) {
			t.Fatalf("the end: %v", err)
		}
		s.q.settled(t, 2)
	})
}

// A compressed channel whose tail the encoder still holds once its
// handler returned, a peer no longer reading, waits for that tail by its
// deadline: a refusal, just before that wait or during it, resets the
// stream at once, and the channel is released once, well before its
// deadline of 20 s.
func TestRefusalEndsAChannelDrain(t *testing.T) {
	tail := noise(2 << 20)
	for _, when := range []string{"before", "during"} {
		t.Run(when, func(t *testing.T) {
			a := newAuthz()
			s := newStamps()
			var node *State
			var returned atomic.Bool
			writing := make(chan struct{})
			writeDone := make(chan error, 1)
			var refusedAt atomic.Int64
			refuse := func() {
				a.setDeny("r", true)
				refusedAt.Store(time.Now().UnixNano())
				if err := node.Reauthorize(testCtx(t)); err != nil {
					t.Error(err)
				}
			}
			node, p := compressedDeadlineNode(t, s, routes{
				query: func(context.Context, []byte) ([]byte, error) { return nil, nil },
				channel: func(ctx context.Context, ch Channel) error {
					// Inject an encoder tail directly: ordinary Send calls
					// can switch to synchronous writes between messages and
					// block the handler before it ever reaches Drain. The
					// peer only reads a byte to acknowledge this raw tail.
					st := ch.(*channel).x.st
					if err := st.Drain(); err != nil {
						return err
					}
					// Establish a quiet encoder (its quiet gap is 20 us), so
					// this write runs synchronously. It exceeds the stream
					// window and cannot finish once the peer stops reading.
					time.Sleep(time.Millisecond)
					go func() {
						_, err := st.Write(tail)
						writeDone <- err
					}()
					// The peer has read the first byte of that write: the
					// encoder is running, with a tail larger than its credit.
					select {
					case <-writing:
					case <-ctx.Done():
						return ctx.Err()
					}
					// A small message queues behind the blocked encoder,
					// regardless of how long the scheduler pauses here.
					if err := ch.Send(ctx, []byte("tail")); err != nil {
						return err
					}
					if when == "before" {
						refuse()
					}
					returned.Store(true)
					return nil
				},
			}, a, 20*time.Second)
			x := rawCompressed(t, p.member, p.node)
			if _, err := x.st.Write(append(headOf("channel", 1), 'a')); err != nil {
				t.Fatal(err)
			}
			if env, err := x.recv(true); err != nil || env.GetChannelOpened() == nil {
				t.Fatalf("channel opened: %v, %v", env, err)
			}
			if _, err := io.ReadFull(x.st, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			close(writing)
			waitFor(t, returned.Load)
			if when == "during" {
				time.Sleep(300 * time.Millisecond)
				if _, _, r, _, _ := s.q.counts(); r != 0 {
					t.Fatal("released before the tail was sent")
				}
				refuse()
			}
			waitFor(t, func() bool { _, _, r, _, _ := s.q.counts(); return r == 1 })
			s.mu.Lock()
			took := s.released[0].Sub(time.Unix(0, refusedAt.Load()))
			s.mu.Unlock()
			if took > 3*time.Second {
				t.Fatalf("released %v after the refusal", took)
			}
			select {
			case err := <-writeDone:
				if err == nil {
					t.Fatal("blocked write completed without a reset")
				}
			case <-testCtx(t).Done():
				t.Fatal("blocked write did not end")
			}
			s.q.settled(t, 1)
			if code := resetCode(t, x); code != codeRefused {
				t.Fatalf("reset %d; want refused", code)
			}
		})
	}
}
