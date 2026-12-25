package state

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
)

// logNode is a Node serving MemLogs under "t", bounded to entries each.
func logNode(t testing.TB, entries int, opts Options, setup ...func(*State)) (*State, *MemLogs) {
	t.Helper()
	if opts.Collections == nil {
		opts.Collections = []Collection{owned}
	}
	st := openState(t, opts)
	logs, err := NewMemLogs(MemLogsLimits{Logs: 16, Entries: entries, Bytes: 1 << 24}, st.LogChanged)
	if err != nil {
		t.Fatal(err)
	}
	must(st.HandleLogs("t", logs, Members))
	for _, f := range setup {
		f(st)
	}
	return st, logs
}

func appendLog(t *testing.T, l *MemLogs, log string, entries ...[]byte) {
	t.Helper()
	if err := l.Append(log, entries...); err != nil {
		t.Fatal(err)
	}
}

func subscribeLog(t *testing.T, cl *Client, log string, from LogFrom) *LogSubscription {
	t.Helper()
	s, err := cl.SubscribeLog(testCtx(t), log, from)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nextLog(t *testing.T, s *LogSubscription) (LogBatch, error) {
	t.Helper()
	return s.Next(testCtx(t))
}

func mustLog(t *testing.T, s *LogSubscription) LogBatch {
	t.Helper()
	b, err := nextLog(t, s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLogTailThenResume(t *testing.T) {
	node, logs := logNode(t, 1000, Options{})
	for i := range 10 {
		appendLog(t, logs, "t", []byte{byte(i)})
	}
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "t", LogFrom{Tail: 3})
	b := mustLog(t, s)
	if !b.Reset || b.Offset != 7 || len(b.Entries) != 3 || b.Entries[0][0] != 7 {
		t.Fatalf("tail batch %+v", b)
	}
	epoch := b.Epoch
	appendLog(t, logs, "t", []byte{10}, []byte{11})
	if b := mustLog(t, s); b.Reset || b.Offset != 10 || len(b.Entries) != 2 {
		t.Fatalf("live batch %+v", b)
	}
	_ = s.Close()
	appendLog(t, logs, "t", []byte{12})
	s = subscribeLog(t, p.cl, "t", LogFrom{Epoch: &epoch, Offset: 12})
	if b := mustLog(t, s); b.Reset || b.Offset != 12 || len(b.Entries) != 1 || b.Entries[0][0] != 12 {
		t.Fatalf("resumed batch %+v", b)
	}
}

// A catch-up longer than a page comes in several batches; only the last
// says it reached the head, and a client caught up is told so even with
// nothing to send.
func TestLogSyncedOnlyAtTheHead(t *testing.T) {
	node, logs := logNode(t, 1000, Options{Limits: Limits{PageEntries: 4}})
	p := newPair(t, node)
	empty := subscribeLog(t, p.cl, "t", LogFrom{})
	if b := mustLog(t, empty); !b.Reset || !b.Synced || len(b.Entries) != 0 {
		t.Fatalf("empty log %+v", b)
	}
	for i := range 10 {
		appendLog(t, logs, "t", []byte{byte(i)})
	}
	s := subscribeLog(t, p.cl, "t", LogFrom{})
	var synced []bool
	for at := uint64(0); at < 10; {
		b := mustLog(t, s)
		if b.Offset != at {
			t.Fatalf("batch at %d, want %d", b.Offset, at)
		}
		at += uint64(len(b.Entries))
		synced = append(synced, b.Synced)
	}
	if !slices.Equal(synced, []bool{false, false, true}) {
		t.Fatalf("synced %v", synced)
	}
	epoch := epochOf(t, logs, "t")
	resumed := subscribeLog(t, p.cl, "t", LogFrom{Epoch: &epoch, Offset: 10})
	if b := mustLog(t, resumed); b.Reset || !b.Synced || b.Offset != 10 || len(b.Entries) != 0 {
		t.Fatalf("resumed at the head %+v", b)
	}
}

// A tail subscription resuming far behind starts over from its tail; one
// resuming within it catches up.
func TestLogTailResumedFarBehindStartsOver(t *testing.T) {
	node, logs := logNode(t, 1000, Options{})
	for i := range 100 {
		appendLog(t, logs, "t", []byte{byte(i)})
	}
	p := newPair(t, node)
	epoch := epochOf(t, logs, "t")
	far := subscribeLog(t, p.cl, "t", LogFrom{Epoch: &epoch, Offset: 10, Tail: 5})
	if b := mustLog(t, far); !b.Reset || b.Offset != 95 || len(b.Entries) != 5 || !b.Synced {
		t.Fatalf("far behind %+v", b)
	}
	near := subscribeLog(t, p.cl, "t", LogFrom{Epoch: &epoch, Offset: 96, Tail: 5})
	if b := mustLog(t, near); b.Reset || b.Offset != 96 || len(b.Entries) != 4 {
		t.Fatalf("near %+v", b)
	}
}

func TestLogResetWhenTrimmed(t *testing.T) {
	node, logs := logNode(t, 2, Options{})
	appendLog(t, logs, "t", []byte{0}, []byte{1}, []byte{2}, []byte{3})
	page, _ := logs.ReadLog(t.Context(), keywire.Peer{}, "t", 2, 10, 1<<20)
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "t", LogFrom{Epoch: &page.Epoch, Offset: 1})
	if b := mustLog(t, s); !b.Reset || b.Offset != 2 || len(b.Entries) != 2 {
		t.Fatalf("batch %+v", b)
	}
}

// rewritable is a log source whose history can be replaced.
type rewritable struct {
	mu      sync.Mutex
	epoch   [16]byte
	entries [][]byte
}

func (l *rewritable) set(epoch byte, entries ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.epoch, l.entries = [16]byte{epoch}, nil
	for _, e := range entries {
		l.entries = append(l.entries, []byte(e))
	}
}

func (l *rewritable) ReadLog(_ context.Context, _ keywire.Peer, _ string, from uint64, limit, _ int) (LogPage, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	page := LogPage{Epoch: l.epoch, Head: uint64(len(l.entries))}
	if from < page.Head {
		page.Entries = l.entries[from:min(page.Head, from+uint64(limit))]
	}
	return page, nil
}

func TestLogResetWhenRewrittenWhileFollowing(t *testing.T) {
	src := &rewritable{}
	src.set(1, "a", "b", "c")
	node, _ := logNode(t, 10, Options{}, func(s *State) { must(s.HandleLogs("r", src, Members)) })
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "r", LogFrom{})
	if b := mustLog(t, s); !b.Reset || len(b.Entries) != 3 {
		t.Fatalf("first batch %+v", b)
	}
	src.set(2, "x", "y", "z", "w")
	node.LogChanged("r")
	if b := mustLog(t, s); !b.Reset || b.Epoch != ([16]byte{2}) || b.Offset != 0 || len(b.Entries) != 4 {
		t.Fatalf("after rewrite %+v", b)
	}
}

func TestLogOfEmptyNameRejected(t *testing.T) {
	node, _ := logNode(t, 10, Options{})
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "", LogFrom{})
	if _, err := nextLog(t, s); failureCode(err) != "bad_request" {
		t.Fatalf("got %v", err)
	}
}

func TestLogWithoutSourceNotFound(t *testing.T) {
	node, _ := logNode(t, 10, Options{})
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "other", LogFrom{})
	if _, err := nextLog(t, s); failureCode(err) != "not_found" {
		t.Fatalf("got %v", err)
	}
}

func TestLogLongestPrefixWins(t *testing.T) {
	var inner *MemLogs
	node, outer := logNode(t, 10, Options{}, func(s *State) {
		inner, _ = NewMemLogs(MemLogsLimits{Logs: 1, Entries: 10, Bytes: 100}, s.LogChanged)
		must(s.HandleLogs("tx/", inner, Members))
	})
	appendLog(t, outer, "tx/a", []byte("outer"))
	appendLog(t, inner, "tx/a", []byte("inner"))
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "tx/a", LogFrom{})
	if b := mustLog(t, s); len(b.Entries) != 1 || string(b.Entries[0]) != "inner" {
		t.Fatalf("batch %+v", b)
	}
}

func readLogEntries(b LogBatch) []byte {
	var out []byte
	for _, e := range b.Entries {
		out = append(out, e[0])
	}
	return out
}

func epochOf(t *testing.T, l *MemLogs, log string) [16]byte {
	page, err := l.ReadLog(t.Context(), keywire.Peer{}, log, 0, 1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	return page.Epoch
}

func TestReadLogGivesTheEntriesBefore(t *testing.T) {
	node, logs := logNode(t, 1000, Options{})
	for i := range 10 {
		appendLog(t, logs, "t", []byte{byte(i)})
	}
	p := newPair(t, node)
	epoch := epochOf(t, logs, "t")
	for _, c := range []struct {
		before, limit, offset uint64
		want                  []byte
	}{
		{7, 3, 4, []byte{4, 5, 6}},
		{2, 5, 0, []byte{0, 1}},
		{0, 5, 0, nil},
	} {
		b, err := p.cl.ReadLog(testCtx(t), "t", epoch, c.before, c.limit)
		if err != nil || b.Reset || b.Offset != c.offset || !bytes.Equal(readLogEntries(b), c.want) {
			t.Errorf("before %d limit %d: %+v %v", c.before, c.limit, b, err)
		}
	}
}

// A read over more than a page of bytes is answered in one ask: pages,
// the latest first, each ending where the one before starts.
func TestReadLogAnswersInPagesLatestFirst(t *testing.T) {
	node, logs := logNode(t, 1000, Options{Limits: Limits{PageBytes: 1024}})
	for i := range 6 {
		appendLog(t, logs, "t", bytes.Repeat([]byte{byte(i)}, 400))
	}
	p := newPair(t, node)
	epoch := epochOf(t, logs, "t")
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadLog{ReadLog: &statepb.ReadLog{Log: "t", Epoch: epoch[:], Before: 6, Limit: 6}}})
	var offsets []uint64
	for {
		env, _, err := x.r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b := env.GetLog()
		if len(b.GetEntries()) != 2 || b.GetEntries()[0][0] != byte(b.GetOffset()) {
			t.Fatalf("page %+v", b)
		}
		offsets = append(offsets, b.GetOffset())
	}
	if !slices.Equal(offsets, []uint64{4, 2, 0}) {
		t.Fatalf("pages at %v", offsets)
	}
	b, err := p.cl.ReadLog(testCtx(t), "t", epoch, 6, 6)
	if err != nil || b.Offset != 0 || !bytes.Equal(readLogEntries(b), []byte{0, 1, 2, 3, 4, 5}) {
		t.Fatalf("%+v %v", b, err)
	}
}

// trimming trims its log once, as a read first reaches below below.
type trimming struct {
	*MemLogs
	below uint64
	once  sync.Once
	trim  func()
}

func (l *trimming) ReadLog(ctx context.Context, peer keywire.Peer, log string, from uint64, limit, maxBytes int) (LogPage, error) {
	if from < l.below {
		l.once.Do(l.trim)
	}
	return l.MemLogs.ReadLog(ctx, peer, log, from, limit, maxBytes)
}

// A log trimmed while it is read back ends the answer at its new start.
func TestReadLogTrimmedMidReadEndsAtTheStart(t *testing.T) {
	var src *trimming
	node, _ := logNode(t, 10, Options{Limits: Limits{PageBytes: 1024}}, func(s *State) {
		logs, _ := NewMemLogs(MemLogsLimits{Logs: 1, Entries: 10, Bytes: 1 << 20}, s.LogChanged)
		src = &trimming{MemLogs: logs, below: 8}
		must(s.HandleLogs("trim", src, Members))
	})
	for i := range 10 {
		appendLog(t, src.MemLogs, "trim", bytes.Repeat([]byte{byte(i)}, 400))
	}
	// The first page is 8 and 9; reading the next trims the log to 6.
	src.trim = func() {
		// On the Node's goroutine: an append that failed fails the read.
		for range 6 {
			_ = src.Append("trim", []byte{0xff})
		}
	}
	p := newPair(t, node)
	b, err := p.cl.ReadLog(testCtx(t), "trim", epochOf(t, src.MemLogs, "trim"), 10, 10)
	if err != nil || b.Offset != 6 || !bytes.Equal(readLogEntries(b), []byte{6, 7, 8, 9}) {
		t.Fatalf("%+v %v", b, err)
	}
}

func TestReadLogIsBounded(t *testing.T) {
	node, logs := logNode(t, 1000, Options{Limits: Limits{PageEntries: 4}})
	for i := range 10 {
		appendLog(t, logs, "t", []byte{byte(i)})
	}
	p := newPair(t, node)
	if b, err := p.cl.ReadLog(testCtx(t), "t", epochOf(t, logs, "t"), 10, 4); err != nil || b.Offset != 6 || len(b.Entries) != 4 {
		t.Fatalf("%+v %v", b, err)
	}
	// A limit past PageEntries, or 0, breaks the protocol.
	for _, limit := range []uint64{0, 5} {
		e := epochOf(t, logs, "t")
		x := raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadLog{ReadLog: &statepb.ReadLog{Log: "t", Epoch: e[:], Before: 10, Limit: limit}}})
		if code := resetCode(t, x); code != codeInvalid {
			t.Fatalf("limit %d: reset %d", limit, code)
		}
	}
}

func TestReadLogOfAnotherEpochIsStale(t *testing.T) {
	node, logs := logNode(t, 2, Options{})
	appendLog(t, logs, "t", []byte{0}, []byte{1}, []byte{2}, []byte{3})
	p := newPair(t, node)
	epoch := epochOf(t, logs, "t")
	for name, c := range map[string]struct {
		epoch         [16]byte
		before, limit uint64
	}{
		"other epoch":  {[16]byte{1}, 3, 1},
		"trimmed":      {epoch, 1, 1},
		"past the end": {epoch, 5, 1},
	} {
		if _, err := p.cl.ReadLog(testCtx(t), "t", c.epoch, c.before, c.limit); failureCode(err) != "stale" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMemLogsBounded(t *testing.T) {
	logs, err := NewMemLogs(MemLogsLimits{Logs: 1, Entries: 3, Bytes: 10}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := logs.Append("a", []byte("1"), []byte("2"), []byte("3"), []byte("4")); err != nil {
		t.Fatal(err)
	}
	if p, _ := logs.ReadLog(t.Context(), keywire.Peer{}, "a", 0, 10, 100); p.Start != 1 || p.Head != 4 || len(p.Entries) != 0 {
		t.Fatalf("by entries: %+v", p)
	}
	if err := logs.Append("a", []byte("123456789")); err != nil {
		t.Fatal(err)
	}
	if p, _ := logs.ReadLog(t.Context(), keywire.Peer{}, "a", 4, 10, 100); p.Start != 3 || len(p.Entries) != 1 {
		t.Fatalf("by bytes: %+v", p)
	}
	if err := logs.Append("b", []byte("x")); !errors.Is(err, ErrFull) {
		t.Fatalf("a log past Logs: %v", err)
	}
	if err := logs.Append("a", make([]byte, 11)); !errors.Is(err, ErrFull) {
		t.Fatalf("an entry past Bytes: %v", err)
	}
	if _, err := NewMemLogs(MemLogsLimits{}, nil); err == nil {
		t.Fatal("zero limits taken")
	}
}

// badLogs returns a page breaking the LogSource contract.
type badLogs struct{}

func (badLogs) ReadLog(context.Context, keywire.Peer, string, uint64, int, int) (LogPage, error) {
	return LogPage{Start: 0, Head: 1, Entries: [][]byte{{1}, {2}}}, nil
}

func TestLogPagesChecked(t *testing.T) {
	node, _ := logNode(t, 10, Options{}, func(s *State) { must(s.HandleLogs("bad", badLogs{}, Members)) })
	p := newPair(t, node)
	s := subscribeLog(t, p.cl, "bad", LogFrom{})
	if _, err := nextLog(t, s); failureCode(err) != "internal" {
		t.Fatalf("got %v", err)
	}
}

// bigLogs gives one entry of size bytes per page, counting those it gives.
type bigLogs struct {
	head, size int
	read       atomic.Int64
}

func (b *bigLogs) ReadLog(_ context.Context, _ keywire.Peer, _ string, _ uint64, _, _ int) (LogPage, error) {
	b.read.Add(1)
	return LogPage{Start: 0, Head: uint64(b.head), Entries: [][]byte{make([]byte, b.size)}}, nil
}

// Reading back over many pages reads little more than it sends, not every
// entry asked for once per page.
func TestReadLogReadsLittleMoreThanItSends(t *testing.T) {
	src := &bigLogs{head: 1000, size: 16 << 10}
	node, _ := logNode(t, 10, Options{}, func(s *State) { must(s.HandleLogs("big", src, Members)) })
	p := newPair(t, node)
	b, err := p.cl.ReadLog(testCtx(t), "big", [16]byte{}, 1000, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Entries) != 1000 || b.Offset != 0 {
		t.Fatalf("got %d entries from %d", len(b.Entries), b.Offset)
	}
	if read := src.read.Load(); read > 3*1000 {
		t.Fatalf("read %d entries to send 1000", read)
	}
}
