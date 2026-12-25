package state

import (
	"context"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
)

type panicObservedOpener struct{}

func (panicObservedOpener) OpenExtensionStream(context.Context, byte, ...keywire.StreamOption) (*keywire.Stream, error) {
	panic("opener")
}

type panicBlobIO struct{}

func (panicBlobIO) Write([]byte) (int, error)         { panic("writer") }
func (panicBlobIO) ReadAt([]byte, int64) (int, error) { panic("reader") }
func expectObservationPanic(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		if got := recover(); got != want {
			t.Errorf("panic %v, want %s", got, want)
		}
	}()
	fn()
	t.Error("panic swallowed")
}
func checkPanicRequest(t *testing.T, r *observetest.Recorder) {
	t.Helper()
	sp := r.Spans("state.request")
	if len(sp) != 1 || sp[0].End.Class != observe.ClassError || sp[0].End.Detail != "panic" {
		t.Fatalf("request %+v", sp)
	}
	if p := r.Problems(false); len(p) != 0 {
		t.Fatal(p)
	}
}
func TestObservePanickingOpeners(t *testing.T) {
	for _, name := range []string{"info", "command", "outcome", "query", "log", "subscribe", "subscribe_log", "channel"} {
		t.Run(name, func(t *testing.T) {
			r := new(observetest.Recorder)
			cl, e := NewClient(panicObservedOpener{}, ClientOptions{Observer: r})
			if e != nil {
				t.Fatal(e)
			}
			expectObservationPanic(t, "opener", func() {
				switch name {
				case "info":
					ignore(cl.Info(t.Context()))
				case "command":
					ignore(cl.Command(t.Context(), newID(), "run", nil))
				case "outcome":
					ignore(cl.Outcome(t.Context(), newID()))
				case "query":
					ignore(cl.Query(t.Context(), "q", nil))
				case "log":
					ignore(cl.ReadLog(t.Context(), "l", [16]byte{}, 1, 1))
				case "subscribe":
					ignore(cl.Subscribe(t.Context(), "kv", nil))
				case "subscribe_log":
					ignore(cl.SubscribeLog(t.Context(), "l", LogFrom{}))
				case "channel":
					ignore(cl.OpenChannel(t.Context(), "c", nil))
				}
			})
			checkPanicRequest(t, r)
		})
	}
}
func TestObservePanickingBlobIO(t *testing.T) {
	t.Run("reader", func(t *testing.T) {
		r := new(observetest.Recorder)
		cl, _ := NewClient(panicObservedOpener{}, ClientOptions{Observer: r})
		expectObservationPanic(t, "reader", func() { ignore(cl.WriteBlob(t.Context(), "u/", panicBlobIO{}, 1)) })
		checkPanicRequest(t, r)
	})
	t.Run("writer", func(t *testing.T) {
		r := new(observetest.Recorder)
		src := newSource(small, "b/x", pattern(small))
		_, cl := smallPair(t, Options{}, func(s *State) { must(s.HandleBlobs("b/", src, Members)) })
		cl.observer = r
		expectObservationPanic(t, "writer", func() { ignore(cl.ReadBlob(t.Context(), "b/x", panicBlobIO{}, BlobRead{})) })
		checkPanicRequest(t, r)
	})
}
func TestObserveAuthorizationStateLifetime(t *testing.T) {
	type valueKey struct{}
	for _, enabled := range []bool{false, true} {
		base, cancel := context.WithCancel(context.WithValue(context.Background(), valueKey{}, "state"))
		request, stop := context.WithDeadline(context.WithValue(base, valueKey{}, "request"), time.Now().Add(-time.Second))
		s := &State{ctx: base}
		if enabled {
			s.opts.Observer = new(observetest.Recorder)
		}
		g := &guard{s: s, ctx: request}
		ctx := g.authorizationContext()
		if ctx.Err() != nil || ctx.Value(valueKey{}) != "state" {
			t.Fatalf("inherited request: %v %v", ctx.Err(), ctx.Value(valueKey{}))
		}
		if _, ok := ctx.Deadline(); ok {
			t.Fatal("request deadline inherited")
		}
		cancel()
		if ctx.Err() != context.Canceled {
			t.Fatal("state cancellation lost")
		}
		stop()
	}
}
func TestObserveDebouncedChangeTrigger(t *testing.T) {
	r := new(observetest.Recorder)
	o := Options{Observer: r, Collections: []Collection{kvCol}, Debounce: time.Millisecond}
	node := openState(t, o)
	p := newPair(t, node, o)
	put(t, p.member.st, "kv", "changed", "value")
	waitValue(t, node, "kv", "changed", "value")
	waitFor(t, func() bool {
		for _, s := range r.Spans("state.sync") {
			v, _ := s.Attr("trigger")
			if v.AsString() == "change" {
				return true
			}
		}
		return false
	})
}

func TestObservePanickingServerHandler(t *testing.T) {
	r := new(observetest.Recorder)
	s := openState(t, Options{Observer: r})
	must(s.Handle("run", func(context.Context, Call) error { panic("handler") }, Members))
	ext := s.Extension()
	serve := ext.Serve
	panics := make(chan any, 1)
	ext.Serve = func(c *keywire.Conn, st *keywire.Stream) {
		defer func() {
			if p := recover(); p != nil {
				panics <- p
				st.Reset(keywire.CodeCancel)
			}
		}()
		serve(c, st)
	}
	w := newWorld(t)
	node := w.startExts(w.owner("Node"), s, keywire.Config{}, ext)
	member := w.start(w.member("Member"), openState(t, Options{}))
	connect(t, member, node)
	cl := client(t, member, node)
	_ = cl.Command(t.Context(), newID(), "run", nil)
	select {
	case p := <-panics:
		if p != "handler" {
			t.Fatalf("panic replaced: %v", p)
		}
	case <-time.After(time.Second):
		t.Fatal("panic swallowed")
	}
	for _, name := range []string{"state.handler", "state.serve"} {
		sp := r.Spans(name)
		if len(sp) != 1 || sp[0].End.Class != observe.ClassError || sp[0].End.Detail != "panic" {
			t.Fatalf("%s: %+v", name, sp)
		}
	}
	if p := r.Problems(false); len(p) != 0 {
		t.Fatal(p)
	}
}

// ignore drops a call's results: the call panics before it returns.
func ignore(...any) {}
