package state

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"

	keywire "github.com/Bowl42/keywire/go"
	"github.com/Bowl42/keywire/go/observe"
	"github.com/Bowl42/keywire/go/observe/observetest"
)

func TestObserveUpdateOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		class observe.Class
	}{
		{"ok", nil, observe.ClassOK}, {"replay", errRecorded, observe.ClassOK},
		{"busy", errNoRoom, observe.ClassBusy}, {"rejected", &Rejection{Code: "no"}, observe.ClassRejected},
		{"error", errors.New("private error text"), observe.ClassError},
		{"canceled", context.Canceled, observe.ClassCanceled},
		{"terminal", fmt.Errorf("%w: %w", ErrIndeterminate, errRecorded), observe.ClassUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := new(observetest.Recorder)
			s := openState(t, Options{Observer: r})
			err := s.updatePurpose(t.Context(), "command", func(*stateTx) error { return tc.err })
			if !errors.Is(err, tc.err) {
				t.Fatalf("error = %v", err)
			}
			spans := r.Spans("state.update")
			if len(spans) != 1 || spans[0].End.Class != tc.class {
				t.Fatalf("spans = %+v", spans)
			}
			if tc.class == observe.ClassOK && spans[0].End.Err != nil {
				t.Fatal("ok carries error")
			}
			if v, ok := spans[0].Attr("wait"); !ok || v.AsDuration() < 0 {
				t.Fatal("missing wait")
			}
			if problems := r.Problems(false); len(problems) > 0 {
				t.Fatal(problems)
			}
		})
	}
}

func TestObserveHandlerContext(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, deadline := range []bool{false, true} {
			t.Run(fmt.Sprintf("observer=%v/deadline=%v", enabled, deadline), func(t *testing.T) {
				r := new(observetest.Recorder)
				o := Options{}
				if enabled {
					o.Observer = r
				}
				s := openState(t, o)
				parent, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				due := time.Now().Add(30 * time.Millisecond)
				route := parent
				var stop context.CancelFunc = func() {}
				if deadline {
					route, stop = withDue(parent, due)
				}
				defer stop()
				cause := errors.New("caller cause")
				err := s.updatePurpose(parent, "command", func(tx *stateTx) error {
					return s.commandHandler(tx.ctx, route, func(ctx context.Context, _ Call) error {
						if got, ok := ctx.Deadline(); deadline && (!ok || !got.Equal(due)) {
							t.Errorf("deadline = %v %v", got, ok)
						}
						child, done := context.WithCancel(ctx)
						defer done()
						if !deadline {
							cancel(cause)
						}
						<-child.Done()
						want := cause
						if deadline {
							want = errDeadline
						}
						wantErr := context.Canceled
						if deadline {
							wantErr = context.DeadlineExceeded
						}
						if ctx.Err() != wantErr || child.Err() != wantErr {
							t.Errorf("errors: %v / %v", ctx.Err(), child.Err())
						}
						if !errors.Is(context.Cause(ctx), want) || !errors.Is(context.Cause(child), want) {
							t.Errorf("causes: %v / %v", context.Cause(ctx), context.Cause(child))
						}
						return ctx.Err()
					}, Call{})
				})
				if err == nil {
					t.Fatal("missing cancellation")
				}
				if enabled {
					spans := r.Spans("state.handler")
					if len(spans) != 1 || spans[0].Parent == nil || spans[0].Parent.Op.Name != "state.update" {
						t.Fatal("handler is not update child")
					}
				}
				if p := r.Problems(false); len(p) > 0 {
					t.Fatal(p)
				}
			})
		}
	}
}

func TestObserveNilHandlerAllocations(t *testing.T) {
	s := &State{}
	ctx := context.Background()
	h := func(context.Context, Call) error { return nil }
	baseline := testing.AllocsPerRun(1000, func() { _ = h(ctx, Call{}) })
	disabled := testing.AllocsPerRun(1000, func() { _ = s.commandHandler(ctx, ctx, h, Call{}) })
	if disabled != baseline {
		t.Fatalf("nil observer allocations %v, baseline %v", disabled, baseline)
	}
}

func TestObserveClientAndServerCommand(t *testing.T) {
	r := new(observetest.Recorder)
	var calls int32
	s := counterNode(t, &calls, Options{Observer: r})
	p := newPair(t, s)
	p.cl.observer = r
	if err := p.cl.Command(t.Context(), newID(), "incr", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return s.serving.Load() == 0 })
	for _, name := range []string{"state.request", "state.receive", "state.serve", "state.payload", "state.update", "state.handler", "state.answer"} {
		if len(r.Spans(name)) == 0 {
			t.Errorf("missing %s", name)
		}
	}
	if p := r.Problems(false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestObserveSubscriptionSetup(t *testing.T) {
	r := new(observetest.Recorder)
	p := newPair(t, nodeWith(t, Options{}))
	p.cl.observer = r
	sub, err := p.cl.Subscribe(t.Context(), "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	if spans := r.Spans("state.request"); len(spans) != 1 || spans[0].Ended != 0 {
		t.Fatal("setup ended before Next")
	}
	if _, err := sub.Next(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r.Spans("state.request")[0].Ended != 1 {
		t.Fatal("setup did not end")
	}
	if err := sub.Close(); err != nil {
		t.Fatal(err)
	}
	if p := r.Problems(false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestObserveSyncTriggers(t *testing.T) {
	for mask := uint8(1); mask < 8; mask++ {
		trigger, set := syncTriggers(mask)
		want := "round"
		if mask&2 != 0 {
			want = "change"
		}
		if mask&1 != 0 {
			want = "connect"
		}
		if trigger != want || set == "" {
			t.Fatal(mask, trigger, set)
		}
	}
}

func TestObserveAuthorizationOutlivesWait(t *testing.T) {
	r := new(observetest.Recorder)
	started, release, finished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	a := newAuthorizer(&Options{Observer: r, AuthorizeTimeout: 20 * time.Millisecond, Authorize: func(context.Context, AuthRequest) error { close(started); <-release; defer close(finished); return nil }}, Limits{Authorizing: 1, AuthorizeQueue: 1})
	done := make(chan error, 1)
	go func() { done <- a.ask(t.Context(), AuthRequest{Kind: KindQuery}) }()
	<-started
	if err := <-done; !errors.Is(err, ErrTimeout) {
		t.Fatal(err)
	}
	if spans := r.Spans("state.authorize"); len(spans) != 1 || spans[0].End.Class != observe.ClassTimeout {
		t.Fatal("wait not timed out")
	}
	if spans := r.Spans("state.authorize.callback"); len(spans) != 1 || !spans[0].Op.Root || len(spans[0].Op.Links) != 1 || spans[0].Ended != 0 {
		t.Fatal("callback ended with waiter")
	}
	close(release)
	<-finished
	waitFor(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.running == 0 })
	if p := r.Problems(false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestObserveCallbackPanic(t *testing.T) {
	r := new(observetest.Recorder)
	s := openState(t, Options{Observer: r})
	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic swallowed")
			}
		}()
		_ = s.commandHandler(t.Context(), t.Context(), func(context.Context, Call) error { panic("private") }, Call{})
	}()
	spans := r.Spans("state.handler")
	if len(spans) != 1 || spans[0].End.Class != observe.ClassError {
		t.Fatal("panic not error")
	}
	if p := r.Problems(false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestObserveServerSubscription(t *testing.T) {
	r := new(observetest.Recorder)
	r.Want = map[string]bool{"state.batch": true}
	s := nodeWith(t, Options{Observer: r})
	p := newPair(t, s)
	sub, err := p.cl.Subscribe(t.Context(), "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Next(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := sub.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return s.serving.Load() == 0 })
	if len(r.Spans("state.stream")) != 1 || len(r.Events("state.batch")) != 1 {
		t.Fatal("missing stream/batch")
	}
	if p := r.Problems(false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestObserveClassification(t *testing.T) {
	for _, tc := range []struct {
		err   error
		class observe.Class
	}{
		{nil, observe.ClassOK}, {errForbidden, observe.ClassRefused}, {errBusy, observe.ClassBusy},
		{errTimedOut, observe.ClassTimeout}, {errInvalid, observe.ClassProtocol}, {ErrOutcomeUnknown, observe.ClassUnknown},
		{context.Canceled, observe.ClassCanceled}, {errAuthQueueFull, observe.ClassBusy},
		{&Rejection{Code: "private_code"}, observe.ClassRejected},
	} {
		e := observationEnd(t.Context(), tc.err)
		if e.Class != tc.class {
			t.Fatalf("%v: %v", tc.err, e.Class)
		}
	}
}

type observingStore struct {
	Store
	observer observe.Observer
}

func (s *observingStore) Update(ctx context.Context, fn func(StoreTx) error) (err error) {
	ctx, end := s.observer.Start(ctx, observe.Op{Name: "store.update"})
	defer func() { end(observationEnd(ctx, err)) }()
	return s.Store.Update(ctx, fn)
}
func TestObserveHandlerAndStoreAreSiblings(t *testing.T) {
	r := new(observetest.Recorder)
	s := openState(t, Options{Observer: r, Store: &observingStore{Store: memStore(t), observer: r}})
	err := s.updatePurpose(t.Context(), "command", func(tx *stateTx) error {
		return s.commandHandler(tx.ctx, t.Context(), func(context.Context, Call) error { return nil }, Call{})
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := r.Spans("state.handler")[0]
	stores := r.Spans("store.update")
	store := stores[len(stores)-1]
	if handler.Parent == nil || handler.Parent != store.Parent || handler.Parent.Op.Name != "state.update" {
		t.Fatal("handler and store must be update children")
	}
	if p := r.Problems(false); len(p) > 0 {
		t.Fatal(p)
	}
}

type failingObservedOpener struct{}

func (failingObservedOpener) OpenExtensionStream(context.Context, byte, ...keywire.StreamOption) (*keywire.Stream, error) {
	return nil, context.Canceled
}
func TestObserveNilClientAllocations(t *testing.T) {
	cl, err := NewClient(failingObservedOpener{}, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	baseline := testing.AllocsPerRun(1000, func() { _, _ = cl.observedInfo(ctx) })
	disabled := testing.AllocsPerRun(1000, func() { _, _ = cl.Info(ctx) })
	if baseline != disabled {
		t.Fatalf("nil observer allocations %v, baseline %v", disabled, baseline)
	}
}

func TestObserveBlobCounters(t *testing.T) {
	r := new(observetest.Recorder)
	data := pattern(2*small + 3)
	src := newSource(small, "b/x", data)
	sink := newSink(0)
	sink.chunk = small
	p, cl := smallPair(t, Options{Observer: r}, func(s *State) { must(s.HandleBlobs("b/", src, Members)); must(s.HandleBlobWrites("u/", sink, Members)) })
	cl.observer = r
	if _, err := cl.ReadBlob(t.Context(), "b/x", io.Discard, BlobRead{}); err != nil {
		t.Fatal(err)
	}
	if _, err := writeBytes(t.Context(), cl, "u/", data); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return p.node.st.serving.Load() == 0 && len(r.Problems(false)) == 0 })
	for _, span := range r.Spans("state.request") {
		if v, ok := span.Attr("bytes"); !ok || v.AsInt() != int64(len(data)) {
			t.Fatalf("bytes %v %v", v, ok)
		}
		if v, ok := span.Attr("chunks"); !ok || v.AsInt() != 3 {
			t.Fatalf("chunks %v %v", v, ok)
		}
	}
}

func TestObserveChannelLifecycle(t *testing.T) {
	r := new(observetest.Recorder)
	node := openState(t, Options{Observer: r, Collections: []Collection{owned}})
	must(node.HandleChannel("echo", echoChannel, Nodes))
	p := newNodePair(t, node)
	p.cl.observer = r
	ch, err := p.cl.OpenChannel(t.Context(), "echo", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Recv(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ch.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Recv(t.Context()); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return node.serving.Load() == 0 && len(r.Problems(false)) == 0 })
	if len(r.Spans("state.stream")) != 2 {
		t.Fatal("client and server streams missing")
	}
}

func TestObserveInheritedDeadlineCause(t *testing.T) {
	cause := errors.New("caller deadline cause")
	parent, cancel := context.WithDeadlineCause(t.Context(), time.Now().Add(20*time.Millisecond), cause)
	defer cancel()
	route, stop := withDue(parent, time.Time{})
	defer stop()
	ctx, done := handlerContext(parent, route)
	defer done()
	child, cancelChild := context.WithCancel(ctx)
	defer cancelChild()
	<-child.Done()
	if ctx.Err() != context.DeadlineExceeded || child.Err() != context.DeadlineExceeded || !errors.Is(context.Cause(ctx), cause) || !errors.Is(context.Cause(child), cause) {
		t.Fatalf("errors %v/%v, causes %v/%v", ctx.Err(), child.Err(), context.Cause(ctx), context.Cause(child))
	}
}

func TestObserveRouteCancellationKeepsParentValues(t *testing.T) {
	type key struct{}
	parent := context.WithValue(t.Context(), key{}, "transaction")
	route, cancel := context.WithCancelCause(context.WithValue(t.Context(), key{}, "route"))
	ctx, stop := handlerContext(parent, route)
	defer stop()
	cause := errors.New("route cancellation")
	cancel(cause)
	<-ctx.Done()
	if ctx.Value(key{}) != "transaction" || ctx.Err() != context.Canceled || !errors.Is(context.Cause(ctx), cause) {
		t.Fatal("route replaced values or lost cancellation")
	}
}

func TestObserveSyncLifecycle(t *testing.T) {
	r := new(observetest.Recorder)
	o := Options{Observer: r, Collections: []Collection{kvCol}, Debounce: time.Millisecond}
	node := openState(t, o)
	p := newPair(t, node, o)
	put(t, p.member.st, "kv", "key", "value")
	waitValue(t, node, "kv", "key", "value")
	_ = p.member.st.Close()
	_ = node.Close()
	waitFor(t, func() bool { return len(r.Problems(false)) == 0 })
	if len(r.Spans("state.sync")) < 2 {
		t.Fatal("missing both sync sides")
	}
	found := false
	for _, span := range r.Spans("state.update") {
		if v, _ := span.Attr("purpose"); v.AsString() == "merge" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing merge update")
	}
}

func TestObserveLogLifecycle(t *testing.T) {
	r := new(observetest.Recorder)
	r.Want = map[string]bool{"state.batch": true}
	node, logs := logNode(t, 10, Options{Observer: r})
	appendLog(t, logs, "t", []byte("entry"))
	p := newPair(t, node)
	p.cl.observer = r
	p.cl.batch = true
	sub, err := p.cl.SubscribeLog(t.Context(), "t", LogFrom{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Next(t.Context()); err != nil {
		t.Fatal(err)
	}
	_ = sub.Close()
	waitFor(t, func() bool { return node.serving.Load() == 0 && len(r.Problems(false)) == 0 })
	if len(r.Spans("state.stream")) != 2 || len(r.Events("state.batch")) != 2 {
		t.Fatal("missing log stream/batch")
	}
}
