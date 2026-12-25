package state

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
)

// readBack reads id's outcome back through cl, failing the test on error.
func readBack(t *testing.T, cl *Client, id [16]byte) OutcomeStatus {
	t.Helper()
	st, err := cl.Outcome(testCtx(t), id)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestOutcomeReadBackAccepted(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "incr", []byte("p")); err != nil {
		t.Fatal(err)
	}
	st := readBack(t, p.cl, id)
	if st.State != OutcomeAccepted || st.Digest != commandDigest("incr", []byte("p")) || st.Epoch != p.node.st.cmd.epoch {
		t.Fatalf("read back %+v", st)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("read-back ran the command: %d calls", calls)
	}
}

func TestOutcomeReadBackRejected(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	id := newID()
	var rej *Rejection
	if err := p.cl.Command(testCtx(t), id, "refuse", nil); !errors.As(err, &rej) {
		t.Fatal(err)
	}
	st := readBack(t, p.cl, id)
	if st.State != OutcomeRejected || st.Code != "no" || st.Message != "refused" || st.Digest != commandDigest("refuse", nil) {
		t.Fatalf("read back %+v", st)
	}
}

func TestOutcomeReadBackUnknown(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	if st := readBack(t, p.cl, newID()); st.State != OutcomeUnknown || st.Digest != ([32]byte{}) {
		t.Fatalf("read back %+v", st)
	}
}

func TestOutcomeReadBackOwnKeyOnly(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	other := p.w.start(p.w.member("Tablet"), openState(t, Options{}))
	connect(t, other, p.node)
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "incr", nil); err != nil {
		t.Fatal(err)
	}
	if st := readBack(t, client(t, other, p.node), id); st.State != OutcomeUnknown {
		t.Fatalf("another device read %+v", st)
	}
}

func TestOutcomeReadBackForbidden(t *testing.T) {
	// No command registration admits a member.
	node := openState(t, Options{Collections: []Collection{owned}})
	must(node.Handle("nodes-only", func(context.Context, Call) error { return nil }, Nodes))
	p := newPair(t, node)
	if _, err := p.cl.Outcome(testCtx(t), newID()); failureCode(err) != "forbidden" {
		t.Fatalf("no registration admits the member: %v", err)
	}
	// Authorize refuses.
	a := newAuthz()
	a.setDeny("", true)
	an, _ := authNode(t, a, Options{})
	ap := newPair(t, an)
	if _, err := ap.cl.Outcome(testCtx(t), newID()); failureCode(err) != "forbidden" {
		t.Fatalf("Authorize refused: %v", err)
	}
}

func TestOutcomeReadBackNamedCommand(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	must(node.Handle("other", func(_ context.Context, c Call) error { return c.Tx.Put("other", "x", nil) }, Members))
	p := newPair(t, node)
	ida, idb := newID(), newID()
	if err := p.cl.Command(testCtx(t), ida, "go", nil); err != nil {
		t.Fatal(err)
	}
	if err := p.cl.Command(testCtx(t), idb, "other", nil); err != nil {
		t.Fatal(err)
	}
	a.setDeny("go", true)
	if _, err := p.cl.Outcome(testCtx(t), ida); failureCode(err) != "forbidden" {
		t.Fatalf("command go revoked: %v", err)
	}
	if a.count(KindReadOutcome, "go") != 1 {
		t.Fatalf("Authorize asked %+v", a.asked)
	}
	if st := readBack(t, p.cl, idb); st.State != OutcomeAccepted {
		t.Fatalf("command other still allowed: %+v", st)
	}
}

// slowNode is a Node whose command "slow" blocks until release, signalling
// started once it holds the update lock.
// release is safe to call more than once, and runs when the test ends
// so a failing test leaves no handler blocked.
func slowNode(t *testing.T, opts Options) (node *State, started chan struct{}, release func()) {
	opts.Collections = append(opts.Collections, owned)
	node = openState(t, opts)
	started = make(chan struct{})
	gate := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(gate) }) }
	t.Cleanup(release)
	must(node.Handle("slow", func(ctx context.Context, c Call) error {
		close(started)
		<-gate
		return c.Tx.Put("tasks", "x", c.Payload)
	}, Members))
	return node, started, release
}

func TestOutcomeReadBackPendingWhileBlocked(t *testing.T) {
	node, started, release := slowNode(t, Options{})
	p := newPair(t, node)
	id := newID()
	done := make(chan error, 1)
	go func() { done <- p.cl.Command(testCtx(t), id, "slow", []byte("v")) }()
	<-started
	ctx, cancel := context.WithTimeout(testCtx(t), 2*time.Second)
	defer cancel()
	st, err := p.cl.Outcome(ctx, id)
	if err != nil || st.State != OutcomePending || st.Digest != ([32]byte{}) {
		t.Fatalf("while the handler holds the update lock: %+v %v", st, err)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := readBack(t, p.cl, id); st.State != OutcomeAccepted {
		t.Fatalf("after: %+v", st)
	}
}

func TestOutcomeReadBackPendingToCommitted(t *testing.T) {
	node, started, release := slowNode(t, Options{})
	p := newPair(t, node)
	id := newID()
	done := make(chan error, 1)
	go func() { done <- p.cl.Command(testCtx(t), id, "slow", []byte("v")) }()
	<-started
	var seen []OutcomeState
	go func() {
		time.Sleep(20 * time.Millisecond)
		release()
	}()
	for {
		st := readBack(t, p.cl, id)
		seen = append(seen, st.State)
		if st.State == OutcomeUnknown {
			t.Fatalf("unknown while committing: %v", seen)
		}
		if st.State == OutcomeAccepted {
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if seen[0] != OutcomePending {
		t.Fatalf("seen %v", seen)
	}
}

func TestOutcomeReadBackDenyAll(t *testing.T) {
	deny := Options{Authorize: func(_ context.Context, r AuthRequest) error {
		if r.Kind == KindReadOutcome {
			return errDenied
		}
		return nil
	}}
	node, started, release := slowNode(t, deny)
	must(node.Handle("quick", func(_ context.Context, c Call) error { return c.Tx.Put("tasks", "q", nil) }, Members))
	p := newPair(t, node)
	known, pending := newID(), newID()
	if err := p.cl.Command(testCtx(t), known, "quick", nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.cl.Command(testCtx(t), pending, "slow", nil) }()
	<-started
	var answers []string
	for _, id := range [][16]byte{known, pending, newID()} {
		_, err := p.cl.Outcome(testCtx(t), id)
		var f *Failure
		if !errors.As(err, &f) || f.Code != "forbidden" {
			t.Fatalf("read-back refused by Authorize: %v", err)
		}
		answers = append(answers, f.Code+"|"+f.Message)
	}
	if answers[0] != answers[1] || answers[1] != answers[2] {
		t.Fatalf("refusals differ: %q", answers)
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestOutcomeReadBackUnknownAsksEmptyName(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	if st := readBack(t, p.cl, newID()); st.State != OutcomeUnknown {
		t.Fatalf("read back %+v", st)
	}
	if a.count(KindReadOutcome, "") != 1 {
		t.Fatalf("Authorize asked %+v", a.asked)
	}
}

func TestOutcomeReadBackStoreSnapshot(t *testing.T) {
	for _, tc := range []struct {
		name  string
		store func(t *testing.T) Store
	}{
		{"mem", func(t *testing.T) Store { return memStore(t) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := openState(t, Options{Store: tc.store(t), Collections: []Collection{owned}})
			must(node.Handle("quick", func(_ context.Context, c Call) error { return c.Tx.Put("tasks", "q", nil) }, Members))
			p := newPair(t, node)
			id := newID()
			if err := p.cl.Command(testCtx(t), id, "quick", nil); err != nil {
				t.Fatal(err)
			}
			// An Update in progress, holding the store's write transaction.
			inside, gate := make(chan struct{}), make(chan struct{})
			var once sync.Once
			release := func() { once.Do(func() { close(gate) }) }
			t.Cleanup(release)
			done := make(chan error, 1)
			go func() {
				done <- node.Update(testCtx(t), func(tx Tx) error {
					close(inside)
					<-gate
					return tx.Put("tasks", "u", nil)
				})
			}()
			<-inside
			ctx, cancel := context.WithTimeout(testCtx(t), 2*time.Second)
			defer cancel()
			st, err := p.cl.Outcome(ctx, id)
			if err != nil || st.State != OutcomeAccepted {
				t.Fatalf("during an Update: %+v %v", st, err)
			}
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOutcomeIDMustBe16Bytes(t *testing.T) {
	p := newPair(t, counterNode(t, new(int32)))
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadOutcome{ReadOutcome: &statepb.ReadOutcome{Id: []byte{1}}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("reset %d", code)
	}
}

// fakeNode is a Node that answers every request with answer.
func fakeNode(t *testing.T, answer func() *statepb.Envelope) *Client {
	t.Helper()
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	ext := keywire.Extension{Service: DefaultService, Serve: func(_ *keywire.Conn, st *keywire.Stream) {
		x := newConv(st, 1<<20, statewire.NewDecoder(statewire.Counts{PageEntries: 16, MaxCollections: 16}))
		if _, err := x.recv(true); err != nil {
			st.Reset(codeInvalid)
			return
		}
		_ = x.send(answer())
		_ = st.Close()
	}}
	node := w.startExts(nk, nil, keywire.Config{}, ext)
	member := w.start(mk, openState(t, Options{}))
	connect(t, member, node)
	return client(t, member, node)
}

// TestAnswerBounds: a code or message out of the bounds a Node keeps to
// breaks the protocol, in a Failure, a rejection and a read-back; a
// command's outcome is then unknown.
func TestAnswerBounds(t *testing.T) {
	ok := [][2]string{
		{"a", ""},
		{strings.Repeat("z", 64), strings.Repeat("m", 256)},
		{"no_room_9", strings.Repeat("é", 128)}, // 256 bytes of UTF-8
	}
	bad := [][2]string{
		{"", "m"},
		{"A", "m"},
		{"a-b", "m"},
		{strings.Repeat("z", 65), "m"},
		{"no", strings.Repeat("m", 257)},
		{"no", strings.Repeat("é", 129)},         // 258 bytes
		{"no", strings.Repeat("\U0001F600", 65)}, // 260 bytes
	}
	var answer atomic.Pointer[statepb.Envelope]
	cl := fakeNode(t, func() *statepb.Envelope { return answer.Load() })
	ctx := testCtx(t)
	digest := bytes.Repeat([]byte{9}, 32)
	epoch := bytes.Repeat([]byte{7}, 16)
	for i, c := range append(ok, bad...) {
		valid := i < len(ok)
		// A rejected command.
		answer.Store(&statepb.Envelope{Body: &statepb.Envelope_CommandResult{CommandResult: &statepb.CommandResult{Outcome: &statepb.CommandResult_Rejected{Rejected: &statepb.Rejected{Code: c[0], Message: c[1]}}}}})
		err := cl.Command(ctx, newID(), "x", nil)
		var rej *Rejection
		if valid != (errors.As(err, &rej) && rej.Code == c[0] && rej.Message == c[1]) {
			t.Fatalf("rejection %q %q: %v", c[0], c[1], err)
		}
		if !valid && (!errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, ErrInvalidExchange)) {
			t.Fatalf("rejection %q %q: %v", c[0], c[1], err)
		}
		// A Failure: of a command, the outcome is unknown; of a query, it fails.
		answer.Store(failureEnv(c[0], c[1]))
		err = cl.Command(ctx, newID(), "x", nil)
		var f *Failure
		if valid != (errors.As(err, &f) && f.Code == c[0]) || !valid && !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatalf("command failure %q %q: %v", c[0], c[1], err)
		}
		_, err = cl.Query(ctx, "q", nil)
		if valid != errors.As(err, &f) || !valid && !errors.Is(err, ErrInvalidExchange) {
			t.Fatalf("query failure %q %q: %v", c[0], c[1], err)
		}
		// A read-back.
		answer.Store(&statepb.Envelope{Body: &statepb.Envelope_OutcomeResult{OutcomeResult: &statepb.OutcomeResult{OutcomeEpoch: epoch, Digest: digest, Outcome: &statepb.OutcomeResult_Rejected{Rejected: &statepb.Rejected{Code: c[0], Message: c[1]}}}}})
		st, err := cl.Outcome(ctx, newID())
		if valid != (err == nil && st.State == OutcomeRejected && st.Code == c[0] && st.Message == c[1]) || !valid && !errors.Is(err, ErrInvalidExchange) {
			t.Fatalf("read-back %q %q: %+v %v", c[0], c[1], st, err)
		}
	}
}
