package state

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
)

// counterCommands registers incr, refuse and flaky, counting calls.
func counterCommands(calls *int32) func(*State) {
	return func(s *State) {
		must(s.Handle("incr", func(ctx context.Context, c Call) error {
			return c.Tx.Put("counter", "n", []byte{byte(atomic.AddInt32(calls, 1))})
		}, Members|Nodes))
		must(s.Handle("refuse", func(ctx context.Context, c Call) error {
			atomic.AddInt32(calls, 1)
			if err := c.Tx.Put("counter", "refused", nil); err != nil {
				return err
			}
			return &Rejection{Code: "no", Message: "refused"}
		}, Members))
		must(s.Handle("flaky", func(ctx context.Context, c Call) error {
			if atomic.AddInt32(calls, 1) == 1 {
				return errors.New("disk full")
			}
			return nil
		}, Members))
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func counterNode(t *testing.T, calls *int32, opts ...Options) *State {
	o := Options{Collections: []Collection{{Name: "counter", Mode: Owned, Access: Members}}}
	if len(opts) > 0 {
		o = opts[0]
		o.Collections = append(o.Collections, Collection{Name: "counter", Mode: Owned, Access: Members})
	}
	return nodeWith(t, o, counterCommands(calls))
}

func TestCommandRunsOnce(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	id := newID()
	for range 2 {
		if err := p.cl.Command(testCtx(t), id, "incr", nil); err != nil {
			t.Fatal(err)
		}
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
}

func TestCommandIDsAreScopedToPeer(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	other := p.w.start(p.w.member("Tablet"), openState(t, Options{}))
	connect(t, other, p.node)
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "incr", nil); err != nil {
		t.Fatal(err)
	}
	if err := client(t, other, p.node).Command(testCtx(t), id, "incr", nil); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
}

func TestRejectionDiscardsWritesAndIsRecorded(t *testing.T) {
	var calls int32
	node := counterNode(t, &calls)
	p := newPair(t, node)
	id := newID()
	for range 2 {
		var rej *Rejection
		if err := p.cl.Command(testCtx(t), id, "refuse", nil); !errors.As(err, &rej) || rej.Code != "no" || rej.Message != "refused" {
			t.Fatalf("got %v", err)
		}
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
	if page, _ := node.Read(t.Context(), "counter", 0, 10, 1<<20); len(page.Rows) != 0 {
		t.Fatalf("a rejected command wrote %v", page.Rows)
	}
}

func TestFailedCommandRunsAgain(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	id := newID()
	err := p.cl.Command(testCtx(t), id, "flaky", nil)
	if failureCode(err) != "internal" || strings.Contains(err.Error(), "disk") {
		t.Fatalf("got %v", err)
	}
	if err := p.cl.Command(testCtx(t), id, "flaky", nil); err != nil {
		t.Fatal(err)
	}
}

func TestUnknownCommandRejected(t *testing.T) {
	node := counterNode(t, new(int32))
	p := newPair(t, node)
	var rej *Rejection
	if err := p.cl.Command(testCtx(t), newID(), "nope", nil); !errors.As(err, &rej) || rej.Code != "unknown_command" {
		t.Fatalf("got %v", err)
	}
	// UnknownNameNotRecorded.
	if node.cmd.stored != 0 {
		t.Fatalf("%d outcomes recorded", node.cmd.stored)
	}
}

func TestCommandIDMustBe16Bytes(t *testing.T) {
	p := newPair(t, counterNode(t, new(int32)))
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: []byte{1}, Name: "incr"}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("reset %d", code)
	}
}

func TestReusedCommandIDConflicts(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls))
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "incr", nil); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, payload string }{{"refuse", ""}, {"incr", "other payload"}} {
		if err := p.cl.Command(testCtx(t), id, c.name, []byte(c.payload)); failureCode(err) != "conflict" {
			t.Fatalf("got %v", err)
		}
	}
	rejected := newID()
	_ = p.cl.Command(testCtx(t), rejected, "refuse", nil)
	if err := p.cl.Command(testCtx(t), rejected, "incr", nil); failureCode(err) != "conflict" {
		t.Fatalf("reusing a rejected id: got %v", err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
}

func TestCallCarriesKey(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	got := make(chan Call, 1)
	must(node.Handle("see", func(ctx context.Context, c Call) error { got <- c; return nil }, Members))
	p := newPair(t, node)
	id := newID()
	if err := p.cl.Command(testCtx(t), id, "see", []byte("p")); err != nil {
		t.Fatal(err)
	}
	c := <-got
	if c.ID != id || c.Peer.Key != p.member.key.Public || c.Name != "see" || string(c.Payload) != "p" {
		t.Fatalf("call %+v", c)
	}
}

// A full outcome store answers busy, and the handler is not run.
func TestBusyRunsNothing(t *testing.T) {
	var calls int32
	p := newPair(t, counterNode(t, &calls, Options{Limits: Limits{MaxOutcomes: 2}}))
	for range 2 {
		if err := p.cl.Command(testCtx(t), newID(), "incr", nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.cl.Command(testCtx(t), newID(), "incr", nil); failureCode(err) != "busy" {
		t.Fatalf("got %v", err)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
}

// Outcomes expire by the outcome clock, making room.
func TestOutcomesExpireByAge(t *testing.T) {
	var calls int32
	node := counterNode(t, &calls, Options{Limits: Limits{MaxOutcomes: 2}})
	var advance atomic.Int64
	node.cmd.elapsed = func() time.Duration { return time.Duration(advance.Load()) }
	p := newPair(t, node)
	first := newID()
	_ = p.cl.Command(testCtx(t), first, "incr", nil)
	_ = p.cl.Command(testCtx(t), newID(), "incr", nil)
	advance.Store(int64(7*24*time.Hour + time.Second))
	if err := p.cl.Command(testCtx(t), newID(), "incr", nil); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	// The first expired: sent again, it runs again.
	_ = p.cl.Command(testCtx(t), first, "incr", nil)
	if atomic.LoadInt32(&calls) != 4 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
}

// A duplicate arriving while its command runs waits for it and gets its
// answer; another command under the id conflicts at once.
func TestDuplicateWaitsForInFlight(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	must(node.Handle("slow", func(ctx context.Context, c Call) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return c.Tx.Put("tasks", "x", c.Payload)
	}, Members))
	p := newPair(t, node)
	id := newID()
	errs := make(chan error, 2)
	go func() { errs <- p.cl.Command(testCtx(t), id, "slow", []byte("a")) }()
	<-started
	go func() { errs <- p.cl.Command(testCtx(t), id, "slow", []byte("a")) }()
	// ConcurrentOtherDigestConflicts.
	if err := p.cl.Command(testCtx(t), id, "slow", []byte("b")); failureCode(err) != "conflict" {
		t.Fatalf("another digest: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
}

// A duplicate waiting on a flight that ended without an outcome (its
// requester went away mid-handler) runs the command itself rather than
// take that flight's failure.
func TestDuplicateRunsWhenFlightRecordsNothing(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	started := make(chan struct{})
	var calls atomic.Int32
	must(node.Handle("slow", func(ctx context.Context, c Call) error {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}
		return c.Tx.Put("tasks", "x", c.Payload)
	}, Members))
	peer := keywire.Peer{Key: keywire.Key{9}, Role: keywire.RoleMember}
	id := newID()
	first, cancel := context.WithCancel(testCtx(t))
	errs := make(chan error, 1)
	go func() {
		_, err := node.command(first, peer, Members, id, "slow", []byte("a"))
		errs <- err
	}()
	<-started
	type result struct {
		out Outcome
		err error
	}
	second := make(chan result, 1)
	go func() {
		out, err := node.command(testCtx(t), peer, Members, id, "slow", []byte("a"))
		second <- result{out.Outcome, err}
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	if err := <-errs; err == nil {
		t.Fatal("the cancelled request succeeded")
	}
	if r := <-second; r.err != nil || r.out.Rejected {
		t.Fatalf("the duplicate took the flight's failure: %+v %v", r.out, r.err)
	}
	if calls.Load() != 2 {
		t.Fatalf("executed %d times", calls.Load())
	}
	if v := value(node, "tasks", "x"); v != "a" {
		t.Fatalf("tasks/x = %q", v)
	}
}

// RejectionGapAdmitsNoDuplicate: the key stays locked from transaction A
// through B, so a duplicate arriving while a rejection is recorded gets
// that rejection, and the handler runs once.
func TestRejectionGapAdmitsNoDuplicate(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	must(node.Handle("no", func(context.Context, Call) error {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return &Rejection{Code: "refused", Message: "no"}
	}, Members))
	p := newPair(t, node)
	id := newID()
	errs := make(chan error, 2)
	go func() { errs <- p.cl.Command(testCtx(t), id, "no", nil) }()
	<-started
	go func() { errs <- p.cl.Command(testCtx(t), id, "no", nil) }()
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 2 {
		var r *Rejection
		if err := <-errs; !errors.As(err, &r) || r.Code != "refused" {
			t.Fatalf("got %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("executed %d times", calls.Load())
	}
}

// Past Commanding commands in flight, another is busy.
func TestCommandingCapBusy(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}, Limits: Limits{Commanding: 1}})
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	must(node.Handle("slow", func(ctx context.Context, c Call) error {
		once.Do(func() { close(started); <-release })
		return nil
	}, Members))
	p := newPair(t, node)
	done := make(chan error, 1)
	go func() { done <- p.cl.Command(testCtx(t), newID(), "slow", nil) }()
	<-started
	if err := p.cl.Command(testCtx(t), newID(), "slow", nil); failureCode(err) != "busy" {
		t.Fatalf("got %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A rejection records within the reservation A took, even when the store
// was full of expired outcomes A's expiry made room among.
func TestExpiryNotUndoneByRejection(t *testing.T) {
	var calls int32
	node := counterNode(t, &calls, Options{Limits: Limits{MaxOutcomes: 1}})
	var advance atomic.Int64
	node.cmd.elapsed = func() time.Duration { return time.Duration(advance.Load()) }
	p := newPair(t, node)
	_ = p.cl.Command(testCtx(t), newID(), "incr", nil)
	advance.Store(int64(8 * 24 * time.Hour))
	id := newID()
	var rej *Rejection
	if err := p.cl.Command(testCtx(t), id, "refuse", nil); !errors.As(err, &rej) {
		t.Fatalf("got %v", err)
	}
	// Recorded: sent again it is not run.
	_ = p.cl.Command(testCtx(t), id, "refuse", nil)
	node.cmd.mu.Lock()
	defer node.cmd.mu.Unlock()
	if atomic.LoadInt32(&calls) != 2 || node.cmd.stored != 1 || node.cmd.reserved != 0 {
		t.Fatalf("calls %d, stored %d, reserved %d", atomic.LoadInt32(&calls), node.cmd.stored, node.cmd.reserved)
	}
}

// switchStore fails commits as told: mode 1 the next commit, mode 2
// every commit recording an outcome without writing a row (transaction B).
type switchStore struct {
	Store
	mode atomic.Int32
}

func (f *switchStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	return f.Store.Update(ctx, func(tx StoreTx) error {
		w := &watchTx{StoreTx: tx}
		if err := fn(w); err != nil {
			return err
		}
		switch f.mode.Load() {
		case 1:
			f.mode.Store(0)
			return errors.New("commit failed")
		case 2:
			if w.outcome && !w.row {
				return errors.New("B failed")
			}
		}
		return nil
	})
}

type watchTx struct {
	StoreTx
	outcome, row bool
}

func (w *watchTx) Put(c string, r Row) (uint64, error) { w.row = true; return w.StoreTx.Put(c, r) }
func (w *watchTx) PutOutcome(k CommandKey, o Outcome) error {
	w.outcome = true
	return w.StoreTx.PutOutcome(k, o)
}

// Every way a command ends releases its reservation.
func TestReservationReleasedOnEveryPath(t *testing.T) {
	fs := &switchStore{Store: memStore(t)}
	node := counterNode(t, new(int32), Options{Store: fs})
	must(node.Handle("fails", func(context.Context, Call) error { return errors.New("no") }, Members))
	p := newPair(t, node)
	check := func(why string, stored int) {
		t.Helper()
		node.cmd.mu.Lock()
		defer node.cmd.mu.Unlock()
		if node.cmd.reserved != 0 || node.cmd.stored != stored {
			t.Fatalf("%s: reserved %d, stored %d", why, node.cmd.reserved, node.cmd.stored)
		}
	}
	_ = p.cl.Command(testCtx(t), newID(), "incr", nil)
	check("success", 1)
	_ = p.cl.Command(testCtx(t), newID(), "refuse", nil)
	check("rejection", 2)
	_ = p.cl.Command(testCtx(t), newID(), "fails", nil)
	check("error", 2)
	fs.mode.Store(1)
	if err := p.cl.Command(testCtx(t), newID(), "incr", nil); failureCode(err) != "internal" {
		t.Fatalf("a failed commit of A: %v", err)
	}
	check("failed commit of A", 2)
	fs.mode.Store(2)
	if err := p.cl.Command(testCtx(t), newID(), "refuse", nil); failureCode(err) != "internal" {
		t.Fatalf("a failed commit of B: %v", err)
	}
	check("failed commit of B", 2)
}

// A replay is checked against the registration's Access again.
func TestReplayChecksAccess(t *testing.T) {
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	node := counterNode(t, new(int32))
	nd := w.start(nk, node)
	md := w.start(mk, openState(t, Options{}))
	connect(t, md, nd)
	id := newID()
	if err := client(t, md, nd).Command(testCtx(t), id, "refuse", nil); err == nil {
		t.Fatal("not rejected")
	}
	// The same device as an owner: refuse admits members only.
	key := CommandKey{Peer: md.key.Public, ID: id}
	if _, err := node.command(testCtx(t), keywire.Peer{Key: key.Peer}, Nodes, id, "refuse", nil); !errors.Is(err, errForbidden) {
		t.Fatalf("a replay by a role not admitted: %v", err)
	}
}

func TestUnknownNameForbiddenToGuests(t *testing.T) {
	node := counterNode(t, new(int32))
	if _, err := node.command(testCtx(t), keywire.Peer{}, Guests, newID(), "nope", nil); !errors.Is(err, errForbidden) {
		t.Fatalf("got %v", err)
	}
	if _, err := node.command(testCtx(t), keywire.Peer{}, Guests, newID(), "incr", nil); !errors.Is(err, errForbidden) {
		t.Fatalf("a registration without Guests: %v", err)
	}
}

// The outcome clock runs on the State's running time: a wall clock step
// leaves outcomes alone, and it resumes from where it was at Open.
func TestWallClockStepKeepsOutcomes(t *testing.T) {
	var calls int32
	wall := time.Now()
	node := counterNode(t, &calls, Options{Now: func() time.Time { return wall }, Limits: Limits{MaxOutcomes: 1}})
	p := newPair(t, node)
	id := newID()
	_ = p.cl.Command(testCtx(t), id, "incr", nil)
	wall = wall.Add(365 * 24 * time.Hour)
	if err := p.cl.Command(testCtx(t), newID(), "incr", nil); failureCode(err) != "busy" {
		t.Fatalf("after a wall clock step: %v", err)
	}
	_ = p.cl.Command(testCtx(t), id, "incr", nil)
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("executed %d times", atomic.LoadInt32(&calls))
	}
}

func TestOutcomeClockResumesAtOpen(t *testing.T) {
	store := memStore(t)
	s := openState(t, Options{Store: store, Collections: []Collection{owned}})
	s.cmd.elapsed = func() time.Duration { return 90 * time.Minute }
	if err := s.expire(t.Context()); err != nil {
		t.Fatal(err)
	}
	epoch := s.cmd.epoch
	_ = s.Close()
	r := openState(t, Options{Store: store, Collections: []Collection{owned}})
	if r.cmd.base != uint64((90*time.Minute).Milliseconds()) || r.cmd.epoch != epoch {
		t.Fatalf("clock %d, epoch kept %v", r.cmd.base, r.cmd.epoch == epoch)
	}
}

func TestShorterAgeNewOutcomeEpoch(t *testing.T) {
	store := memStore(t)
	s := openState(t, Options{Store: store, Collections: []Collection{owned}})
	must(s.Handle("x", func(context.Context, Call) error { return nil }, Members))
	if _, err := s.command(t.Context(), keywire.Peer{}, Members, newID(), "x", nil); err != nil {
		t.Fatal(err)
	}
	epoch := s.cmd.epoch
	_ = s.Close()
	same := openState(t, Options{Store: store, Collections: []Collection{owned}, Limits: Limits{OutcomeAge: 8 * 24 * time.Hour}})
	if same.cmd.epoch != epoch || same.cmd.stored != 1 {
		t.Fatal("a longer age dropped the outcomes")
	}
	_ = same.Close()
	shorter := openState(t, Options{Store: store, Collections: []Collection{owned}, Limits: Limits{OutcomeAge: time.Hour}})
	if shorter.cmd.epoch == epoch || shorter.cmd.stored != 0 {
		t.Fatal("a shorter age kept the outcome epoch")
	}
}

// restoredStore opens with another epoch, as a store restored from a copy.
type restoredStore struct {
	Store
	epoch [16]byte
}

func (r *restoredStore) Open(context.Context) ([16]byte, error) { return r.epoch, nil }

func TestRestoredStoreNewOutcomeEpoch(t *testing.T) {
	store := memStore(t)
	s := openState(t, Options{Store: store, Collections: []Collection{owned}})
	must(s.Handle("x", func(context.Context, Call) error { return nil }, Members))
	_, _ = s.command(t.Context(), keywire.Peer{}, Members, newID(), "x", nil)
	epoch := s.cmd.epoch
	_ = s.Close()
	r := openState(t, Options{Store: &restoredStore{Store: store, epoch: [16]byte{5}}, Collections: []Collection{owned}})
	if r.cmd.epoch == epoch || r.cmd.stored != 0 {
		t.Fatal("a restored store kept its outcomes")
	}
}

// The connection ending after the command was sent leaves its outcome
// unknown.
func TestCancelAfterSendOutcomeUnknown(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}})
	started := make(chan struct{})
	must(node.Handle("hang", func(ctx context.Context, c Call) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}, Members))
	p := newPair(t, node)
	ctx, cancel := context.WithCancel(testCtx(t))
	go func() { <-started; cancel() }()
	if err := p.cl.Command(ctx, newID(), "hang", nil); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("got %v", err)
	}
}

// armedIndeterminate fails commits as indeterminate, after keeping them,
// while armed.
type armedIndeterminate struct {
	Store
	armed atomic.Bool
}

func (s *armedIndeterminate) Update(ctx context.Context, fn func(StoreTx) error) error {
	if err := s.Store.Update(ctx, fn); err != nil {
		return err
	}
	if s.armed.Load() {
		return ErrIndeterminate
	}
	return nil
}

// A command whose commit is indeterminate may have run: the client learns
// its outcome is unknown, not that nothing was recorded.
func TestIndeterminateCommandOutcomeUnknown(t *testing.T) {
	var calls int32
	store := &armedIndeterminate{Store: memStore(t)}
	node := counterNode(t, &calls, Options{Store: store})
	p := newPair(t, node)
	store.armed.Store(true)
	err := p.cl.Command(testCtx(t), newID(), "incr", nil)
	if !errors.Is(err, ErrOutcomeUnknown) || failureCode(err) != "indeterminate" {
		t.Fatalf("an indeterminate command: %v", err)
	}
}

// A command still being sent when its ctx ends gives up at once, its
// outcome unknown: some or all of it may have reached the Node.
func TestCommandSendHonorsCtx(t *testing.T) {
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	// The Node reads nothing, so a large request waits on flow control.
	deaf := keywire.Extension{Service: DefaultService, Serve: func(_ *keywire.Conn, st *keywire.Stream) {
		<-release
		st.Reset(keywire.CodeCancel)
	}}
	node := w.startExts(nk, nil, keywire.Config{}, deaf)
	member := w.start(mk, openState(t, Options{}))
	connect(t, member, node)
	cl, err := NewClient(ForPeer(member.net, nk.Public), ClientOptions{Limits: Limits{MaxPayload: 4 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(testCtx(t), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = cl.Command(ctx, newID(), "incr", make([]byte, 3<<20))
	if !errors.Is(err, ErrOutcomeUnknown) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a command cut off while sent: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the send waited %v past its ctx", d)
	}
}
