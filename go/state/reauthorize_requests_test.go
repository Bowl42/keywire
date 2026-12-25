package state

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// These tests hold Reauthorize's guard over requests (spec/state.md,
// section 6): a request whose answer is still to go when the application
// revokes its peer, and calls Reauthorize, sends nothing more and ends
// forbidden; Reauthorize returns once it was checked again or ended.

// gate is a point a handler or source waits at: reached is closed as the
// first caller comes, which then waits for open.
type gate struct {
	once    sync.Once
	reached chan struct{}
	opened  chan struct{}
}

func newGate() *gate { return &gate{reached: make(chan struct{}), opened: make(chan struct{})} }

func (g *gate) wait(ctx context.Context) error {
	g.once.Do(func() { close(g.reached) })
	select {
	case <-g.opened:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gate) await(t *testing.T) {
	t.Helper()
	select {
	case <-g.reached:
	case <-testCtx(t).Done():
		t.Fatal("the gate was not reached")
	}
}

func (g *gate) open() { close(g.opened) }

// revokeDuring revokes, for Authorize, requests about name, and calls
// Reauthorize, while a request waits at g; then lets the request on. It
// returns once Reauthorize did.
func revokeDuring(t *testing.T, node *State, a *authz, name string, g *gate) {
	t.Helper()
	g.await(t)
	a.setDeny(name, true)
	reauthorized := make(chan error, 1)
	go func() { reauthorized <- node.Reauthorize(testCtx(t)) }()
	select {
	case err := <-reauthorized:
		if err != nil {
			t.Fatal(err)
		}
	case <-testCtx(t).Done():
		t.Fatal("Reauthorize did not return")
	}
	// What the refusal cancels is cancelled by now: a handler that a
	// refusal would stop sees it before it goes on.
	time.Sleep(50 * time.Millisecond)
	g.open()
}

// holdDuring holds the request's own check about name, at Authorize, while
// the application revokes the peer (deny) or not and calls Reauthorize;
// then lets the check pass, as it was decided before. It returns once
// Reauthorize did.
func holdDuring(t *testing.T, node *State, a *authz, kind Kind, name string, deny bool, start func()) {
	t.Helper()
	before := a.count(kind, name)
	release := a.holdName(name)
	defer release()
	start()
	waitFor(t, func() bool { return a.count(kind, name) > before })
	a.setDeny(name, deny)
	reauthorized := make(chan error, 1)
	go func() { reauthorized <- node.Reauthorize(testCtx(t)) }()
	select {
	case err := <-reauthorized:
		t.Fatalf("Reauthorize returned before the request was checked again: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case err := <-reauthorized:
		if err != nil {
			t.Fatal(err)
		}
	case <-testCtx(t).Done():
		t.Fatal("Reauthorize did not return")
	}
}

// result is a request's answer, as it ends.
type result struct {
	data []byte
	err  error
}

// answer is a request's result to come.
type answer chan result

func later(f func() ([]byte, error)) answer {
	ch := make(chan result, 1)
	go func() {
		data, err := f()
		ch <- result{data, err}
	}()
	return ch
}

func (ch answer) get(t *testing.T) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-testCtx(t).Done():
		t.Fatal("the request did not end")
		return result{}
	}
}

func requireForbidden(t *testing.T, what string, r result) {
	t.Helper()
	if failureCode(r.err) != "forbidden" {
		t.Fatalf("%s: %q, %v; want forbidden and no answer", what, r.data, r.err)
	}
}

// A query whose handler runs while its peer is revoked is not answered.
func TestReauthorizeWithholdsAQueryAnswer(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	g := newGate()
	must(node.HandleQuery("slow", queryFunc(func(ctx context.Context, _ keywire.Peer, _ []byte) ([]byte, error) {
		_ = g.wait(ctx)
		return []byte("answer"), nil
	}), Members))
	p := newPair(t, node)
	got := later(func() ([]byte, error) { return p.cl.Query(testCtx(t), "slow", nil) })
	revokeDuring(t, node, a, "slow", g)
	requireForbidden(t, "query", got.get(t))
}

// A command whose handler runs while its peer is revoked commits, as it
// would have, but its answer is not sent.
func TestReauthorizeWithholdsACommandAnswer(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	g := newGate()
	var runs atomic.Int32
	must(node.Handle("slow", func(ctx context.Context, c Call) error {
		runs.Add(1)
		if err := g.wait(ctx); err != nil {
			return err
		}
		return c.Tx.Put("s", "slow", c.Payload)
	}, Members))
	p := newPair(t, node)
	id := [16]byte{7}
	got := later(func() ([]byte, error) { return nil, p.cl.Command(testCtx(t), id, "slow", []byte("v")) })
	revokeDuring(t, node, a, "slow", g)
	requireForbidden(t, "command", got.get(t))
	// It committed: its row and its accepted outcome.
	ctx := testCtx(t)
	if row, ok, err := node.Get(ctx, "s", "slow"); err != nil || !ok || string(row.Data) != "v" {
		t.Fatalf("the command's row: %+v %v %v", row, ok, err)
	}
	out, ok, err := node.store.Outcome(ctx, CommandKey{Peer: p.member.key.Public, ID: id})
	if err != nil || !ok || out.Rejected || out.Name != "slow" {
		t.Fatalf("the command's outcome: %+v %v %v", out, ok, err)
	}
	// Authorized again, a resend gets the recorded outcome, without the
	// handler running again.
	a.setDeny("slow", false)
	if err := p.cl.Command(ctx, id, "slow", []byte("v")); err != nil {
		t.Fatalf("the resend: %v", err)
	}
	if st, err := p.cl.Outcome(ctx, id); err != nil || st.State != OutcomeAccepted || st.Digest != out.Digest {
		t.Fatalf("the read-back: %+v %v", st, err)
	}
	if n := runs.Load(); n != 1 {
		t.Fatalf("the handler ran %d times", n)
	}
}

// A handler's own rejection coded forbidden is withheld too once its peer
// is refused: the peer gets the State's refusal, never the handler's
// message.
func TestReauthorizeWithholdsARejectionCodedForbidden(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	g := newGate()
	const secret = "a message only an authorized peer may read"
	must(node.HandleQuery("leak", queryFunc(func(ctx context.Context, _ keywire.Peer, _ []byte) ([]byte, error) {
		_ = g.wait(context.WithoutCancel(ctx))
		return nil, &Rejection{Code: "forbidden", Message: secret}
	}), Members))
	p := newPair(t, node)
	got := later(func() ([]byte, error) { return p.cl.Query(testCtx(t), "leak", nil) })
	revokeDuring(t, node, a, "leak", g)
	res := got.get(t)
	requireForbidden(t, "rejection", res)
	var f *Failure
	if !errors.As(res.err, &f) || f.Message != errForbidden.msg {
		t.Fatalf("the peer was told %v", res.err)
	}
}

// A read-back whose check was asked before its peer was revoked answers
// nothing once it passes: it is asked again, and refused.
func TestReauthorizeWithholdsAnOutcome(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	id := [16]byte{9}
	if err := p.cl.Command(testCtx(t), id, "go", []byte("v")); err != nil {
		t.Fatal(err)
	}
	var got answer
	holdDuring(t, node, a, KindReadOutcome, "go", true, func() {
		got = later(func() ([]byte, error) {
			st, err := p.cl.Outcome(testCtx(t), id)
			return []byte(st.State.String()), err
		})
	})
	requireForbidden(t, "outcome", got.get(t))
}

// gatedLogs serves a log whose reads for entries before below wait at g.
type gatedLogs struct {
	*MemLogs
	below uint64
	g     *gate
}

func (l *gatedLogs) ReadLog(ctx context.Context, peer keywire.Peer, log string, from uint64, limit, maxBytes int) (LogPage, error) {
	if from+uint64(limit) <= l.below {
		if err := l.g.wait(ctx); err != nil {
			return LogPage{}, err
		}
	}
	return l.MemLogs.ReadLog(ctx, peer, log, from, limit, maxBytes)
}

// A log read whose peer is revoked between its pages sends no further
// page.
func TestReauthorizeEndsALogReadBetweenPages(t *testing.T) {
	a := newAuthz()
	// One entry to a page.
	node, _ := authNode(t, a, Options{Limits: Limits{PageBytes: 1 << 10}})
	mem, err := NewMemLogs(MemLogsLimits{Logs: 4, Entries: 16, Bytes: 1 << 16}, node.LogChanged)
	if err != nil {
		t.Fatal(err)
	}
	entry := bytes.Repeat([]byte("e"), 700)
	appendLog(t, mem, "g", entry, entry, entry)
	g := newGate()
	must(node.HandleLogs("g", &gatedLogs{MemLogs: mem, below: 2, g: g}, Members))
	page, err := mem.ReadLog(t.Context(), keywire.Peer{}, "g", 0, 1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	p := newPair(t, node)
	got := later(func() ([]byte, error) {
		b, err := p.cl.ReadLog(testCtx(t), "g", page.Epoch, 3, 3)
		return bytes.Join(b.Entries, nil), err
	})
	revokeDuring(t, node, a, "g", g)
	requireForbidden(t, "log read", got.get(t))
}

// gatedBlobs serves blobs whose reads past their first chunk wait at g.
type gatedBlobs struct {
	data map[string][]byte
	g    *gate
}

func (b gatedBlobs) OpenBlob(_ context.Context, _ keywire.Peer, name string, _ []byte) (BlobReader, bool, error) {
	data, ok := b.data[name]
	if !ok {
		return nil, false, nil
	}
	return &gatedBlob{memBlob: newBlob(data, small), data: data, g: b.g}, true, nil
}

type gatedBlob struct {
	*memBlob
	data []byte
	g    *gate
}

func (b *gatedBlob) ReadAt(p []byte, off int64) (int, error) {
	if off >= small {
		_ = b.g.wait(context.Background())
	}
	return bytes.NewReader(b.data).ReadAt(p, off)
}

// A blob read whose peer is revoked between its chunks sends no further
// chunk.
func TestReauthorizeEndsABlobReadBetweenChunks(t *testing.T) {
	a := newAuthz()
	g := newGate()
	data := pattern(3 * small)
	p, cl := smallPair(t, Options{Authorize: a.authorize}, func(s *State) {
		must(s.HandleBlobs("b/", gatedBlobs{data: map[string][]byte{"b/x": data}, g: g}, Members))
	})
	node := p.node.st
	w := &chunkWriter{}
	got := later(func() ([]byte, error) {
		_, err := cl.ReadBlob(testCtx(t), "b/x", w, BlobRead{})
		return nil, err
	})
	revokeDuring(t, node, a, "b/x", g)
	requireForbidden(t, "blob read", got.get(t))
	if len(w.chunks) > 1 {
		t.Fatalf("%d chunks delivered after the revocation", len(w.chunks)-1)
	}
}

// gatedSink is a sink whose uploads wait at g before their first chunk.
type gatedSink struct {
	*sink
	g *gate
}

func (s gatedSink) BeginBlob(ctx context.Context, peer keywire.Peer, prefix string, size uint64, digest [32]byte) (BlobUpload, error) {
	up, err := s.sink.BeginBlob(ctx, peer, prefix, size, digest)
	if err != nil {
		return nil, err
	}
	return gatedUpload{up, s.g}, nil
}

type gatedUpload struct {
	BlobUpload
	g *gate
}

func (u gatedUpload) WriteChunk(ctx context.Context, index uint64, data []byte) error {
	if err := u.g.wait(ctx); err != nil {
		return err
	}
	return u.BlobUpload.WriteChunk(ctx, index, data)
}

// A blob write whose peer is revoked while it uploads commits nothing and
// answers nothing.
func TestReauthorizeEndsABlobWrite(t *testing.T) {
	a := newAuthz()
	g := newGate()
	s := newSink(1 << 30)
	s.chunk = small
	p, cl := smallPair(t, Options{Authorize: a.authorize}, func(st *State) {
		must(st.HandleBlobWrites("u/", gatedSink{s, g}, Members))
	})
	got := later(func() ([]byte, error) {
		name, err := writeBytes(testCtx(t), cl, "u/", pattern(2*small))
		return []byte(name), err
	})
	revokeDuring(t, p.node.st, a, "u/", g)
	requireForbidden(t, "blob write", got.get(t))
	if _, commits, _, _ := s.counts(); commits != 0 {
		t.Fatal("a revoked peer's blob committed")
	}
}

// blockingWriter takes the first chunk, then waits until released: the
// client stops reading, and the Node's writes wait on flow control.
type blockingWriter struct {
	took    chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *blockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.took) })
	<-w.release
	return len(p), nil
}

// A response that passed its check and waits mid-write on the peer's flow
// control holds no lock Reauthorize needs: Reauthorize returns.
func TestReauthorizeDuringABlockedWrite(t *testing.T) {
	a := newAuthz()
	data := pattern(64 * small)
	p, cl := smallPair(t, Options{Authorize: a.authorize}, func(s *State) {
		must(s.HandleBlobs("b/", blobsAt(small, "b/x", data), Members))
	})
	w := &blockingWriter{took: make(chan struct{}), release: make(chan struct{})}
	defer close(w.release)
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	go func() { _, _ = cl.ReadBlob(ctx, "b/x", w, BlobRead{}) }()
	<-w.took
	// The windows fill, and the Node's next write waits.
	time.Sleep(200 * time.Millisecond)
	rctx, rcancel := context.WithTimeout(testCtx(t), 5*time.Second)
	defer rcancel()
	if err := p.node.st.Reauthorize(rctx); err != nil {
		t.Fatalf("Reauthorize with a write held up: %v", err)
	}
}

// blobsAt serves fixed blobs at chunk size chunk.
func blobsAt(chunk int, kv ...any) BlobSource { return newSource(chunk, kv...) }

// A peer still authorized is unaffected: each kind of request checked
// again while its check runs is answered.
func TestReauthorizeKeepsAuthorizedRequests(t *testing.T) {
	a := newAuthz()
	data := pattern(2 * small)
	s := newSink(1 << 30)
	s.chunk = small
	var mem *MemLogs
	p, cl := smallPair(t, Options{Authorize: a.authorize, Collections: []Collection{{Name: "s", Mode: Owned, Access: Members}}}, func(st *State) {
		must(st.HandleQuery("q", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { return []byte("answer"), nil }), Members))
		must(st.Handle("go", func(_ context.Context, c Call) error { return c.Tx.Put("s", "x", c.Payload) }, Members))
		must(st.HandleBlobs("b/", blobsAt(small, "b/x", data), Members))
		must(st.HandleBlobWrites("u/", s, Members))
		var err error
		if mem, err = NewMemLogs(MemLogsLimits{Logs: 4, Entries: 16, Bytes: 1 << 16}, st.LogChanged); err != nil {
			t.Fatal(err)
		}
		must(st.HandleLogs("t", mem, Members))
	})
	node := p.node.st
	appendLog(t, mem, "t", []byte("one"), []byte("two"))
	page, err := mem.ReadLog(t.Context(), keywire.Peer{}, "t", 0, 1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	for _, k := range []struct {
		kind Kind
		name string
		run  func() ([]byte, error)
		want string
	}{
		{KindQuery, "q", func() ([]byte, error) { return cl.Query(ctx, "q", nil) }, "answer"},
		{KindCommand, "go", func() ([]byte, error) { return nil, cl.Command(ctx, [16]byte{1}, "go", []byte("v")) }, ""},
		{KindReadOutcome, "go", func() ([]byte, error) {
			st, err := cl.Outcome(ctx, [16]byte{1})
			return []byte(st.State.String()), err
		}, "accepted"},
		{KindReadLog, "t", func() ([]byte, error) {
			b, err := cl.ReadLog(ctx, "t", page.Epoch, 2, 2)
			return bytes.Join(b.Entries, []byte(",")), err
		}, "one,two"},
		{KindReadBlob, "b/x", func() ([]byte, error) { return readBytes(ctx, cl, "b/x", nil, 1<<30) }, string(data)},
		{KindWriteBlob, "u/", func() ([]byte, error) {
			name, err := writeBytes(ctx, cl, "u/", data)
			if err == nil && name == "" {
				err = errors.New("no name")
			}
			return nil, err
		}, ""},
	} {
		var got answer
		holdDuring(t, node, a, k.kind, k.name, false, func() { got = later(k.run) })
		if r := got.get(t); r.err != nil || string(r.data) != k.want {
			t.Fatalf("%v %s: %.40q, %v", k.kind, k.name, r.data, r.err)
		}
	}
}
