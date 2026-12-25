package state

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// These tests hold a route's read timeout (spec/state.md, 5.1): the read
// of an admitted request's payload is bounded by its registration's
// WithReadTimeout, RequestTimeout by default, and a payload not read in
// time ends the request as one cut short.

var kinds = []string{"query", "channel", "command"}

// timedNode is a Node serving a query, a channel and a command named
// "r", each admitted by q with opts, counting the handlers that start.
func timedNode(t *testing.T, o Options, q *quota, started *atomic.Int32, opts ...HandleOption) *State {
	t.Helper()
	opts = append([]HandleOption{WithAdmit(q.admit)}, opts...)
	return nodeWith(t, o, func(s *State) {
		must(s.HandleQuery("r", queryFunc(func(_ context.Context, _ keywire.Peer, args []byte) ([]byte, error) {
			started.Add(1)
			return args, nil
		}), Members, opts...))
		must(s.HandleChannel("r", func(context.Context, keywire.Peer, []byte, Channel) error {
			started.Add(1)
			return nil
		}, Members, opts...))
		must(s.Handle("r", func(context.Context, Call) error {
			started.Add(1)
			return nil
		}, Members, opts...))
	})
}

// headOf is the head of a request of kind to "r" declaring size bytes.
func headOf(kind string, size int) []byte {
	switch kind {
	case "query":
		return queryHead("r", size)
	case "channel":
		return channelHead("r", size)
	}
	return commandHead("r", size)
}

// dribble sends n bytes on x one at a time, every gap, until they are
// sent, the stream fails or the test ends.
func dribble(t *testing.T, x *conv, n int, gap time.Duration) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for range n {
			select {
			case <-done:
				return
			case <-time.After(gap):
			}
			if _, err := x.st.Write([]byte{'a'}); err != nil {
				return
			}
		}
	}()
}

// A peer sending its payload slower than the route's read timeout has
// the read interrupted at about that timeout, well before RequestTimeout:
// its stream is reset as a payload cut short, it is released once and no
// handler starts.
func TestReadTimeoutBoundsASlowPayload(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			q := &quota{}
			var started atomic.Int32
			node := timedNode(t, Options{RequestTimeout: 30 * time.Second}, q, &started, WithReadTimeout(time.Second))
			p := newPair(t, node)
			const size = 1000
			x := raw(t, p.member, p.node, nil)
			if _, err := x.st.Write(headOf(kind, size)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := q.counts(); return n == 1 })
			start := time.Now()
			dribble(t, x, size, 100*time.Millisecond)
			if code := resetCode(t, x); code != codeInvalid {
				t.Fatalf("reset %d; want invalid", code)
			}
			if took := time.Since(start); took < 800*time.Millisecond || took > 5*time.Second {
				t.Fatalf("interrupted after %v; want about 1s", took)
			}
			q.settled(t, 1)
			time.Sleep(50 * time.Millisecond)
			if n := started.Load(); n != 0 {
				t.Fatalf("%d handlers started", n)
			}
		})
	}
}

// Without WithReadTimeout, a payload's read is bounded by RequestTimeout
// as before: a slow payload that ends in time is delivered, and one that
// does not is cut short at about RequestTimeout.
func TestReadTimeoutDefaultsToRequestTimeout(t *testing.T) {
	const timeout = 2 * time.Second
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			q := &quota{}
			var started atomic.Int32
			node := timedNode(t, Options{RequestTimeout: timeout}, q, &started)
			if got := node.reg.queries["r"].readTimeout; got != timeout {
				t.Fatalf("read timeout %v; want %v", got, timeout)
			}
			p := newPair(t, node)
			// 10 bytes over about 1.5 s: longer than the least read
			// timeout, within RequestTimeout.
			const size = 10
			x := raw(t, p.member, p.node, nil)
			if _, err := x.st.Write(headOf(kind, size)); err != nil {
				t.Fatal(err)
			}
			dribble(t, x, size, 150*time.Millisecond)
			waitFor(t, func() bool { return started.Load() == 1 })
			q.settled(t, 1)
			x.st.Reset(keywire.CodeCancel)

			// One that never ends is cut short at RequestTimeout.
			x = raw(t, p.member, p.node, nil)
			if _, err := x.st.Write(headOf(kind, 1000)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := q.counts(); return n == 2 })
			start := time.Now()
			dribble(t, x, 1000, 100*time.Millisecond)
			if code := resetCode(t, x); code != codeInvalid {
				t.Fatalf("reset %d; want invalid", code)
			}
			if took := time.Since(start); took < timeout-200*time.Millisecond || took > timeout+3*time.Second {
				t.Fatalf("interrupted after %v; want about %v", took, timeout)
			}
			q.settled(t, 2)
			if n := started.Load(); n != 1 {
				t.Fatalf("%d handlers started; want 1", n)
			}
		})
	}
}

// WithReadTimeout takes 1 s to the State's RequestTimeout, inclusive, and
// applies to commands, queries and channels only.
func TestReadTimeoutIsChecked(t *testing.T) {
	const timeout = 20 * time.Second
	s := openState(t, Options{RequestTimeout: timeout})
	src, h := echo{}, func(context.Context, keywire.Peer, []byte, Channel) error { return nil }
	cmd := func(context.Context, Call) error { return nil }
	for i, err := range []error{
		s.HandleQuery("q0", src, Members, WithReadTimeout(time.Second-1)),
		s.HandleQuery("q1", src, Members, WithReadTimeout(timeout+1)),
		s.HandleQuery("q2", src, Members, WithReadTimeout(0)),
		s.HandleChannel("c0", h, Members, WithReadTimeout(time.Second-1)),
		s.HandleChannel("c1", h, Members, WithReadTimeout(timeout+1)),
		s.Handle("x0", cmd, Members, WithReadTimeout(time.Second-1)),
		s.Handle("x1", cmd, Members, WithReadTimeout(timeout+1)),
		s.Handle("x2", cmd, Members, WithReadTimeout(-time.Second)),
		s.HandleLogs("l", logSourceFunc(nil), Members, WithReadTimeout(time.Second)),
		s.HandleBlobs("b", blobSourceFunc(nil), Members, WithReadTimeout(time.Second)),
	} {
		if err == nil {
			t.Errorf("option %d taken", i)
		}
	}
	for i, err := range []error{
		s.HandleQuery("q", src, Members, WithReadTimeout(time.Second)),
		s.HandleQuery("qq", src, Members, WithReadTimeout(timeout)),
		s.HandleChannel("c", h, Members, WithReadTimeout(time.Second)),
		s.HandleChannel("cc", h, Members, WithReadTimeout(timeout)),
		s.Handle("x", cmd, Members, WithReadTimeout(time.Second)),
		s.Handle("xx", cmd, Members, WithReadTimeout(timeout)),
		s.Handle("y", cmd, Members),
	} {
		if err != nil {
			t.Errorf("option %d: %v", i, err)
		}
	}
	r := &s.reg
	if r.queries["q"].readTimeout != time.Second || r.queries["qq"].readTimeout != timeout ||
		r.channels["c"].readTimeout != time.Second || r.channels["cc"].readTimeout != timeout ||
		r.commands["x"].readTimeout != time.Second || r.commands["xx"].readTimeout != timeout ||
		r.commands["y"].readTimeout != timeout {
		t.Fatal("read timeouts not as registered")
	}
}

// A request refused while its payload's read, bounded by WithReadTimeout,
// is still to end has the read interrupted at once: it is told forbidden,
// released once, and no handler starts.
func TestRefusalInterruptsAReadTimeout(t *testing.T) {
	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			q := &quota{}
			a := newAuthz()
			var started atomic.Int32
			node := timedNode(t, Options{Authorize: a.authorize, RequestTimeout: 30 * time.Second}, q, &started, WithReadTimeout(10*time.Second))
			p := newPair(t, node)
			const size = 1000
			x := raw(t, p.member, p.node, nil)
			if _, err := x.st.Write(append(headOf(kind, size), make([]byte, size/2)...)); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, n, _, _, _ := q.counts(); return n == 1 })
			start := time.Now()
			a.setDeny("r", true)
			if err := node.Reauthorize(testCtx(t)); err != nil {
				t.Fatal(err)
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
		})
	}
}
