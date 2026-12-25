package state

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/statepb"
	"google.golang.org/protobuf/proto"
)

// authz is an Authorize for tests: it notes each request, refuses names
// in deny, and holds those in hold until released. Its answer is decided
// as the call starts.
type authz struct {
	mu    sync.Mutex
	asked []AuthRequest
	deny  map[string]bool
	hold  map[string]chan struct{}
}

func newAuthz() *authz { return &authz{deny: map[string]bool{}, hold: map[string]chan struct{}{}} }

func (a *authz) authorize(ctx context.Context, r AuthRequest) error {
	a.mu.Lock()
	a.asked = append(a.asked, r)
	denied := a.deny[r.Name]
	hold := a.hold[r.Name]
	a.mu.Unlock()
	if hold != nil {
		<-hold
	}
	if denied {
		return errDenied
	}
	return nil
}

var errDenied = errors.New("denied by the test")

func (a *authz) setDeny(name string, deny bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.deny[name] = deny
}

// holdName makes calls about name wait until the returned release.
func (a *authz) holdName(name string) func() {
	a.mu.Lock()
	defer a.mu.Unlock()
	ch := make(chan struct{})
	a.hold[name] = ch
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			if a.hold[name] == ch {
				delete(a.hold, name)
			}
			a.mu.Unlock()
			close(ch)
		})
	}
}

func (a *authz) count(kind Kind, name string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, r := range a.asked {
		if r.Kind == kind && r.Name == name {
			n++
		}
	}
	return n
}

// refusals collects what OnRefused observes.
type refusals struct {
	mu  sync.Mutex
	got []string
	why []error
}

func (r *refusals) observe(_ keywire.Peer, request, code string, reason error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, request+":"+code)
	r.why = append(r.why, reason)
}

func (r *refusals) reasons() []error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.why)
}

// authNode is a Node State with Authorize set to a, a collection "s" and
// log "t" members subscribe to, a channel "echo", a query "q", blobs and a
// blob sink under "b/", and a command "go" that writes s.
func authNode(t *testing.T, a *authz, opts Options) (*State, *MemLogs) {
	t.Helper()
	opts.Authorize = a.authorize
	if opts.Collections == nil {
		opts.Collections = []Collection{{Name: "s", Mode: Owned, Access: Members}, {Name: "other", Mode: Owned, Access: Members}}
	}
	st := openState(t, opts)
	logs, err := NewMemLogs(MemLogsLimits{Logs: 16, Entries: 1 << 12, Bytes: 1 << 24}, st.LogChanged)
	if err != nil {
		t.Fatal(err)
	}
	must(st.HandleLogs("t", logs, Members))
	must(st.HandleChannel("echo", echoChannel, Members))
	must(st.HandleQuery("q", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { return []byte("answer"), nil }), Members))
	must(st.HandleBlobs("b/", blobs{"b/x": []byte("blob")}, Members))
	must(st.HandleBlobWrites("b/", newSink(1<<20), Members))
	must(st.Handle("go", func(_ context.Context, c Call) error { return c.Tx.Put("s", "x", c.Payload) }, Members))
	return st, logs
}

type queryFunc func(ctx context.Context, peer keywire.Peer, args []byte) ([]byte, error)

func (f queryFunc) Query(ctx context.Context, peer keywire.Peer, args []byte) ([]byte, error) {
	return f(ctx, peer, args)
}

// pending is a Next in flight.
type pending struct {
	b   chan Batch
	err chan error
}

// nextLater starts a Next, which nothingFor and get look at.
func nextLater(t *testing.T, s *Subscription) *pending {
	p := &pending{b: make(chan Batch, 1), err: make(chan error, 1)}
	ctx := testCtx(t)
	go func() {
		b, err := s.Next(ctx)
		if err != nil {
			p.err <- err
			return
		}
		p.b <- b
	}()
	return p
}

// nothingFor checks that the Next brings nothing for d.
func (p *pending) nothingFor(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case b := <-p.b:
		t.Fatalf("a batch while unchecked: %+v", b)
	case err := <-p.err:
		t.Fatalf("an error while unchecked: %v", err)
	case <-time.After(d):
	}
}

func (p *pending) get(t *testing.T) (Batch, error) {
	t.Helper()
	select {
	case b := <-p.b:
		return b, nil
	case err := <-p.err:
		return Batch{}, err
	case <-time.After(15 * time.Second):
		t.Fatal("no batch")
		return Batch{}, nil
	}
}

// subscribeErr is the error subscribing to collection ends with.
func subscribeErr(t *testing.T, cl *Client, collection string) error {
	t.Helper()
	s, err := cl.Subscribe(testCtx(t), collection, nil)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	return nextErr(t, s)
}

// nextErr is the subscription's next error, within a deadline.
func nextErr(t *testing.T, s *Subscription) error {
	t.Helper()
	ctx := testCtx(t)
	for {
		if _, err := s.Next(ctx); err != nil {
			return err
		}
	}
}

func TestZeroAccessRefused(t *testing.T) {
	if _, err := Open(t.Context(), Options{Store: memStore(t), Collections: []Collection{{Name: "s", Mode: Owned}}}); err == nil {
		t.Fatal("an owned collection without Access opened")
	}
	st := openState(t, Options{})
	for name, err := range map[string]error{
		"Handle":           st.Handle("c", func(context.Context, Call) error { return nil }, 0),
		"HandleQuery":      st.HandleQuery("q", queryFunc(nil), 0),
		"HandleChannel":    st.HandleChannel("ch", echoChannel, 0),
		"HandleLogs":       st.HandleLogs("l", badLogs{}, 0),
		"HandleBlobs":      st.HandleBlobs("b/", blobs{}, 0),
		"HandleBlobWrites": st.HandleBlobWrites("w/", newSink(0), 0),
	} {
		if err == nil {
			t.Errorf("%s took Access 0", name)
		}
	}
}

func TestNoPeersRefusesEveryone(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{{Name: "local", Mode: Owned, Access: NoPeers}}})
	put(t, node, "local", "a", "1")
	p := newPair(t, node)
	if code := failureCode(subscribeErr(t, p.cl, "local")); code != "forbidden" {
		t.Fatalf("a member subscribed to a local collection: %q", code)
	}
	w, err := node.Watch(t.Context(), "local", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if b := next(t, w); rowsOf(b) != "a=1" {
		t.Fatalf("local watch %q", rowsOf(b))
	}
}

func TestNoPeersAloneOnly(t *testing.T) {
	if _, err := Open(t.Context(), Options{Store: memStore(t), Collections: []Collection{{Name: "s", Mode: Owned, Access: NoPeers | Members}}}); err == nil {
		t.Fatal("NoPeers with Members opened")
	}
	st := openState(t, Options{})
	if err := st.Handle("c", func(context.Context, Call) error { return nil }, NoPeers); err == nil {
		t.Fatal("a command nobody may call registered")
	}
	if err := st.HandleQuery("q", queryFunc(nil), 1<<5); err == nil {
		t.Fatal("an unknown Access bit taken")
	}
}

func TestSharedCollectionAccessMustBeZero(t *testing.T) {
	if _, err := Open(t.Context(), Options{Store: memStore(t), Collections: []Collection{{Name: "s", Mode: Shared, Access: Members}}}); err == nil {
		t.Fatal("a shared collection took an Access")
	}
}

// A State serves guests when any registration or collection's Access
// says Guests, and only then.
func TestGuestsFromAccess(t *testing.T) {
	st := openState(t, Options{})
	must(st.HandleLogs("m", &peerSource{allow: true}, Members))
	if st.Extension().Guests {
		t.Fatal("a State without guest registrations serves guests")
	}
	for _, reg := range []func(*State){
		func(s *State) { must(s.HandleLogs("g", &peerSource{allow: true}, Guests)) },
		func(s *State) { must(s.HandleBlobs("g", &peerSource{allow: true}, Members|Guests)) },
		func(s *State) { must(s.HandleBlobWrites("g", &peerSource{allow: true}, Guests)) },
	} {
		other := openState(t, Options{})
		reg(other)
		if !other.Extension().Guests {
			t.Fatal("a guest registration does not serve guests")
		}
	}
	col := openState(t, Options{Collections: []Collection{{Name: "c", Mode: Owned, Access: Guests}}})
	if !col.Extension().Guests {
		t.Fatal("a guest collection does not serve guests")
	}
}

func TestOnRefusedGetsReason(t *testing.T) {
	a := newAuthz()
	a.setDeny("q", true)
	var r refusals
	node, _ := authNode(t, a, Options{OnRefused: r.observe})
	must(node.HandleQuery("nodes", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { return nil, nil }), Nodes))
	p := newPair(t, node)
	if _, err := p.cl.Query(testCtx(t), "q", []byte("x")); failureCode(err) != "forbidden" {
		t.Fatalf("refused by Authorize: %v", err)
	}
	if _, err := p.cl.Query(testCtx(t), "nodes", nil); failureCode(err) != "forbidden" {
		t.Fatalf("refused by Access: %v", err)
	}
	waitFor(t, func() bool { return len(r.reasons()) == 2 })
	why := r.reasons()
	if !errors.Is(why[0], errDenied) {
		t.Fatalf("reason %v, want the Authorize error", why[0])
	}
	var f *failure
	if !errors.As(why[1], &f) || f.code != "forbidden" {
		t.Fatalf("reason %v for an Access refusal", why[1])
	}
}

// AuthorizeAskedForEveryKind: each kind with its name, for members, Nodes
// and guests.
func TestAuthorizeAskedForEveryKind(t *testing.T) {
	a := newAuthz()
	node, logs := authNode(t, a, Options{})
	appendLog(t, logs, "t1", []byte("e"))
	p := newPair(t, node)
	ctx := testCtx(t)
	sub := subscribe(t, p.cl, "s", nil)
	next(t, sub)
	ls := subscribeLog(t, p.cl, "t1", LogFrom{})
	mustLog(t, ls)
	mustLogRead(t, p.cl, logs, "t1")
	if err := p.cl.Command(ctx, [16]byte{1}, "go", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.cl.Query(ctx, "q", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := readBytes(ctx, p.cl, "b/x", nil, 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := writeBytes(ctx, p.cl, "b/", []byte("data")); err != nil {
		t.Fatal(err)
	}
	ch, err := p.cl.OpenChannel(ctx, "echo", []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ch.Recv(ctx); err != nil || string(got) != "hi" {
		t.Fatalf("channel %q %v", got, err)
	}
	_ = ch.Close()
	for _, want := range []AuthRequest{
		{Kind: KindSubscribe, Name: "s"}, {Kind: KindSubscribeLog, Name: "t1"}, {Kind: KindReadLog, Name: "t1"},
		{Kind: KindCommand, Name: "go"}, {Kind: KindQuery, Name: "q"}, {Kind: KindReadBlob, Name: "b/x"},
		{Kind: KindWriteBlob, Name: "b/"}, {Kind: KindOpenChannel, Name: "echo"},
	} {
		a.mu.Lock()
		found := false
		for _, r := range a.asked {
			found = found || r.Kind == want.Kind && r.Name == want.Name && r.Peer.Key == p.member.key.Public && r.Peer.Role == keywire.RoleMember
		}
		a.mu.Unlock()
		if !found {
			t.Errorf("not asked %v %q of the member", want.Kind, want.Name)
		}
	}
	// A Node, and a guest.
	b := newAuthz()
	nodes := openState(t, Options{Authorize: b.authorize})
	must(nodes.HandleQuery("q", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { return nil, nil }), Nodes))
	np := newNodePair(t, nodes)
	if _, err := np.cl.Query(ctx, "q", nil); err != nil {
		t.Fatal(err)
	}
	if b.count(KindQuery, "q") != 1 || b.asked[0].Peer.Role != keywire.RoleOwner {
		t.Fatalf("a Node's query asked %+v", b.asked)
	}
	c := newAuthz()
	src := &peerSource{allow: true}
	gst := openState(t, Options{Authorize: c.authorize})
	must(gst.HandleBlobs("share/", src, Guests))
	g := newGuestWorld(t, gst)
	_, _ = readBytes(ctx, g.cl, "share/one", nil, 1<<20)
	if c.count(KindReadBlob, "share/one") != 1 || c.asked[0].Peer.Role != keywire.RoleGuest {
		t.Fatalf("a guest's blob read asked %+v", c.asked)
	}
}

func mustLogRead(t *testing.T, cl *Client, logs *MemLogs, log string) LogBatch {
	t.Helper()
	page, err := logs.ReadLog(t.Context(), keywire.Peer{}, log, 0, 1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	b, err := cl.ReadLog(testCtx(t), log, page.Epoch, page.Head, 1)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// AuthorizeDeniesBeforeHandler: no handler, source or store is reached.
func TestAuthorizeDeniesBeforeHandler(t *testing.T) {
	a := newAuthz()
	var ran atomic.Int32
	st := openState(t, Options{Authorize: a.authorize, Collections: []Collection{owned}})
	must(st.Handle("go", func(context.Context, Call) error { ran.Add(1); return nil }, Members))
	must(st.HandleQuery("q", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { ran.Add(1); return nil, nil }), Members))
	must(st.HandleBlobs("b/", countingBlobs{&ran}, Members))
	a.setDeny("go", true)
	a.setDeny("q", true)
	a.setDeny("b/x", true)
	a.setDeny("tasks", true)
	put(t, st, "tasks", "a", "1")
	p := newPair(t, st)
	ctx := testCtx(t)
	if err := p.cl.Command(ctx, [16]byte{1}, "go", nil); failureCode(err) != "forbidden" {
		t.Fatalf("command %v", err)
	}
	if _, err := p.cl.Query(ctx, "q", nil); failureCode(err) != "forbidden" {
		t.Fatalf("query %v", err)
	}
	if _, err := readBytes(ctx, p.cl, "b/x", nil, 1<<20); failureCode(err) != "forbidden" {
		t.Fatalf("blob %v", err)
	}
	if err := subscribeErr(t, p.cl, "tasks"); failureCode(err) != "forbidden" {
		t.Fatalf("subscription %v", err)
	}
	if ran.Load() != 0 {
		t.Fatalf("%d handlers or sources ran", ran.Load())
	}
}

type countingBlobs struct{ n *atomic.Int32 }

func (b countingBlobs) OpenBlob(context.Context, keywire.Peer, string, []byte) (BlobReader, bool, error) {
	b.n.Add(1)
	return newBlob([]byte("x"), DefaultLimits().ChunkSize), true, nil
}

func TestAuthorizeErrorAndTimeoutDeny(t *testing.T) {
	a := newAuthz()
	var r refusals
	node, _ := authNode(t, a, Options{AuthorizeTimeout: 50 * time.Millisecond, OnRefused: r.observe})
	p := newPair(t, node)
	a.setDeny("q", true)
	if _, err := p.cl.Query(testCtx(t), "q", nil); failureCode(err) != "forbidden" {
		t.Fatalf("an error: %v", err)
	}
	a.setDeny("q", false)
	release := a.holdName("q")
	defer release()
	start := time.Now()
	if _, err := p.cl.Query(testCtx(t), "q", nil); failureCode(err) != "forbidden" {
		t.Fatalf("a timeout: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("refused after %v", d)
	}
	waitFor(t, func() bool { return len(r.reasons()) == 2 })
	if why := r.reasons(); !errors.Is(why[0], errDenied) || !errors.Is(why[1], ErrTimeout) {
		t.Fatalf("reasons %v", why)
	}
}

// AuthorizeBounded: at most Authorizing callbacks at once; a callback that
// reads the State does not deadlock.
func TestAuthorizeBounded(t *testing.T) {
	var st *State
	var running, most atomic.Int32
	authorize := func(ctx context.Context, r AuthRequest) error {
		n := running.Add(1)
		defer running.Add(-1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		// Reading the State, even a persistent row in a store
		// transaction, does not deadlock.
		_, _, err := st.Get(ctx, "s", "x")
		return err
	}
	st = openState(t, Options{Authorize: authorize, Limits: Limits{Authorizing: 2}, Collections: []Collection{{Name: "s", Mode: Owned, Access: Members}}})
	must(st.HandleQuery("q", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { return []byte("ok"), nil }), Members))
	must(st.Handle("go", func(_ context.Context, c Call) error { return c.Tx.Put("s", "x", nil) }, Members))
	p := newPair(t, st)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if i%2 == 0 {
				if _, err := p.cl.Query(testCtx(t), "q", nil); err != nil {
					t.Error(err)
				}
				return
			}
			if err := p.cl.Command(testCtx(t), [16]byte{byte(i)}, "go", nil); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if m := most.Load(); m > 2 || m < 1 {
		t.Fatalf("%d callbacks at once, Authorizing 2", m)
	}
}

// AuthorizeIgnoringCancellation: callbacks that never return keep their
// slots; each check is refused at its deadline, waiting checks stay within
// AuthorizeQueue, more are refused at once, and no goroutine starts past
// those bounds.
func TestAuthorizeIgnoringCancellation(t *testing.T) {
	stuck := make(chan struct{})
	defer close(stuck)
	var calls atomic.Int32
	authorize := func(context.Context, AuthRequest) error {
		calls.Add(1)
		<-stuck // ignores its context
		return nil
	}
	var r refusals
	st := openState(t, Options{Authorize: authorize, AuthorizeTimeout: 200 * time.Millisecond, OnRefused: r.observe,
		Limits: Limits{Authorizing: 2, AuthorizeQueue: 2, Querying: 64}, Collections: []Collection{owned}})
	must(st.HandleQuery("q", queryFunc(func(context.Context, keywire.Peer, []byte) ([]byte, error) { return nil, nil }), Members))
	p := newPair(t, st)
	start := time.Now()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := p.cl.Query(testCtx(t), "q", nil); failureCode(err) != "forbidden" {
				t.Errorf("query %v", err)
			}
		})
	}
	wg.Wait()
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("refused after %v", d)
	}
	st.auth.mu.Lock()
	running, waiting := st.auth.running, st.auth.waiting
	st.auth.mu.Unlock()
	if running != 2 || waiting != 0 || calls.Load() != 2 {
		t.Fatalf("running %d, waiting %d, calls %d", running, waiting, calls.Load())
	}
	full, timeouts := 0, 0
	for _, why := range r.reasons() {
		switch {
		case errors.Is(why, errAuthQueueFull):
			full++
		case errors.Is(why, ErrTimeout):
			timeouts++
		}
	}
	// 2 ran, 2 waited and timed out; the rest found the queue full, unless
	// they came after a waiter left it.
	if full+timeouts != 8 || timeouts < 4 {
		t.Fatalf("%d refused full, %d timed out", full, timeouts)
	}
	// Slots stay held: a new check is refused too, no callback started.
	if _, err := p.cl.Query(testCtx(t), "q", nil); failureCode(err) != "forbidden" || calls.Load() != 2 {
		t.Fatalf("with every slot held: %v, %d calls", err, calls.Load())
	}
}

func TestAuthorizeQueueFullRefuses(t *testing.T) {
	stuck := make(chan struct{})
	defer close(stuck)
	a := &authorizer{fn: func(context.Context, AuthRequest) error { <-stuck; return nil }, timeout: time.Minute, slots: make(chan struct{}, 1), queue: 1}
	go func() { _ = a.ask(context.Background(), AuthRequest{}) }()
	go func() { _ = a.ask(context.Background(), AuthRequest{}) }()
	waitFor(t, func() bool { a.mu.Lock(); defer a.mu.Unlock(); return a.running == 1 && a.waiting == 1 })
	start := time.Now()
	if err := a.ask(context.Background(), AuthRequest{}); !errors.Is(err, errAuthQueueFull) || time.Since(start) > time.Second {
		t.Fatalf("a third check: %v after %v", err, time.Since(start))
	}
}

// ReplayAskedAgain: a recorded command's resend is refused once Authorize
// refuses it.
func TestReplayAskedAgain(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	if err := p.cl.Command(testCtx(t), [16]byte{7}, "go", []byte("v")); err != nil {
		t.Fatal(err)
	}
	a.setDeny("go", true)
	if err := p.cl.Command(testCtx(t), [16]byte{7}, "go", []byte("v")); failureCode(err) != "forbidden" {
		t.Fatalf("the replay: %v", err)
	}
}

func TestRosterChangeRechecksStreams(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	asked := a.count(KindSubscribe, "s")
	a.setDeny("s", true)
	p.w.member("Another") // whom the roster admits changes
	if err := nextErr(t, s); failureCode(err) != "forbidden" {
		t.Fatalf("after the roster changed: %v", err)
	}
	if a.count(KindSubscribe, "s") <= asked {
		t.Fatal("not asked again")
	}
}

// ReauthorizeEndsRefusedStreams: a refused subscription, log subscription
// and channel end forbidden; the others go on.
func TestReauthorizeEndsRefusedStreams(t *testing.T) {
	for _, refused := range []string{"s", "t1", "echo"} {
		t.Run(refused, func(t *testing.T) {
			a := newAuthz()
			node, logs := authNode(t, a, Options{})
			p := newPair(t, node)
			ctx := testCtx(t)
			sub := subscribe(t, p.cl, "s", nil)
			next(t, sub)
			ls := subscribeLog(t, p.cl, "t1", LogFrom{})
			mustLog(t, ls)
			ch, err := p.cl.OpenChannel(ctx, "echo", []byte("hi"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ch.Recv(ctx); err != nil {
				t.Fatal(err)
			}
			a.setDeny(refused, true)
			if err := node.Reauthorize(ctx); err != nil {
				t.Fatal(err)
			}
			put(t, node, "s", "a", "1")
			appendLog(t, logs, "t1", []byte("e"))
			subErr := error(nil)
			if refused == "s" {
				subErr = nextErr(t, sub)
			} else if b := next(t, sub); rowsOf(b) != "a=1" {
				t.Fatalf("the subscription after: %q", rowsOf(b))
			}
			logBatch, logErr := nextLog(t, ls)
			_ = ch.Send(ctx, []byte("ping"))
			got, chErr := ch.Recv(ctx)
			for name, err := range map[string]error{"s": subErr, "t1": logErr, "echo": chErr} {
				if name == refused && failureCode(err) != "forbidden" {
					t.Errorf("%s refused: %v", name, err)
				}
				if name != refused && err != nil {
					t.Errorf("%s not refused: %v", name, err)
				}
			}
			if refused != "t1" && len(logBatch.Entries) != 1 {
				t.Errorf("log after: %+v", logBatch)
			}
			if refused != "echo" && string(got) != "ping" {
				t.Errorf("channel after: %q", got)
			}
		})
	}
}

// UncheckedStreamSendsNothing: a commit during a slow re-check reaches the
// stream only after it passes; ReauthorizeReturnsAfterEveryStream waits
// for it.
func TestUncheckedStreamSendsNothing(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	release := a.holdName("s")
	done := make(chan error, 1)
	go func() { done <- node.Reauthorize(testCtx(t)) }()
	waitFor(t, func() bool { return a.count(KindSubscribe, "s") == 2 })
	put(t, node, "s", "a", "1")
	later := nextLater(t, s)
	later.nothingFor(t, 300*time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("Reauthorize returned before the stream's check: %v", err)
	default:
	}
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if b, err := later.get(t); err != nil || rowsOf(b) != "a=1" {
		t.Fatalf("after the check: %q", rowsOf(b))
	}
}

func TestReauthorizeReturnsAfterEveryStream(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	one, two := subscribe(t, p.cl, "s", nil), subscribe(t, p.cl, "other", nil)
	next(t, one)
	next(t, two)
	releaseOther := a.holdName("other")
	done := make(chan error, 1)
	go func() { done <- node.Reauthorize(testCtx(t)) }()
	waitFor(t, func() bool { return a.count(KindSubscribe, "s") == 2 && a.count(KindSubscribe, "other") == 2 })
	select {
	case err := <-done:
		t.Fatalf("returned with a stream unchecked: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	_ = two.Close()
	// Ending counts as done, as passing does.
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not returned after the last stream ended")
	}
	releaseOther()
}

func TestReauthorizeCancelledKeepsInvalidation(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	release := a.holdName("s")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := node.Reauthorize(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Reauthorize %v", err)
	}
	put(t, node, "s", "a", "1")
	later := nextLater(t, s)
	later.nothingFor(t, 200*time.Millisecond)
	release()
	if b, err := later.get(t); err != nil || rowsOf(b) != "a=1" {
		t.Fatalf("after the check: %q %v", rowsOf(b), err)
	}
}

// TriggersCoalesce: triggers during a check leave one check asked after
// it, not one each.
func TestTriggersCoalesce(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	release := a.holdName("s")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for range 5 {
		_ = node.Reauthorize(cancelled)
	}
	waitFor(t, func() bool { return a.count(KindSubscribe, "s") == 2 })
	release()
	if err := node.Reauthorize(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	if n := a.count(KindSubscribe, "s"); n > 4 {
		t.Fatalf("%d checks for 6 triggers", n)
	}
}

// SecondTriggerDuringSlowCheck: a check asked before a revocation passes
// after it; the pass is discarded, the new check refuses, and nothing is
// sent in between.
func TestSecondTriggerDuringSlowCheck(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	release := a.holdName("s")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_ = node.Reauthorize(cancelled) // its check is decided allow, then held
	waitFor(t, func() bool { return a.count(KindSubscribe, "s") == 2 })
	put(t, node, "s", "a", "1")
	a.setDeny("s", true) // the revocation
	_ = node.Reauthorize(cancelled)
	release()
	// The first thing the stream brings is its end: the row committed
	// during the stale check never went out.
	if b, err := s.Next(testCtx(t)); failureCode(err) != "forbidden" {
		t.Fatalf("after the revocation: %q %v", rowsOf(b), err)
	}
}

// StreamOpenedDuringRound: a stream opened while others are being checked
// is asked at the current revisions and sends nothing before it passes.
func TestStreamOpenedDuringRound(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	first := subscribe(t, p.cl, "other", nil)
	next(t, first)
	releaseOther := a.holdName("other")
	defer releaseOther()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_ = node.Reauthorize(cancelled)
	put(t, node, "s", "a", "1")
	release := a.holdName("s")
	s := subscribe(t, p.cl, "s", nil)
	later := nextLater(t, s)
	later.nothingFor(t, 200*time.Millisecond)
	release()
	if b, err := later.get(t); err != nil || rowsOf(b) != "a=1" {
		t.Fatalf("the new stream: %q %v", rowsOf(b), err)
	}
}

// RaiseBeforeTakeDrops: a batch made under one check and a raise before it
// is taken is not sent; once the check passes it is made again, so the
// peer gets those rows or newer, with no gap (DroppedPageResent).
func TestRaiseBeforeTakeDrops(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	var once atomic.Bool
	armed := make(chan struct{})
	node.rechecks.taking = func() {
		select {
		case <-armed:
		default:
			return
		}
		if once.CompareAndSwap(false, true) {
			cancelled, cancel := context.WithCancel(context.Background())
			cancel()
			_ = node.Reauthorize(cancelled)
		}
	}
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	close(armed)
	put(t, node, "s", "a", "1", "b", "2")
	if b := next(t, s); rowsOf(b) != "a=1 b=2" {
		t.Fatalf("after the drop: %q", rowsOf(b))
	}
	if !once.Load() || a.count(KindSubscribe, "s") < 2 {
		t.Fatal("no raise between making and taking")
	}
}

// DroppedLogBatchResent: likewise for a log subscription: no gap in
// positions.
func TestDroppedLogBatchResent(t *testing.T) {
	a := newAuthz()
	node, logs := authNode(t, a, Options{})
	var once atomic.Bool
	armed := make(chan struct{})
	node.rechecks.taking = func() {
		select {
		case <-armed:
		default:
			return
		}
		if once.CompareAndSwap(false, true) {
			cancelled, cancel := context.WithCancel(context.Background())
			cancel()
			_ = node.Reauthorize(cancelled)
		}
	}
	appendLog(t, logs, "t1", []byte("0"))
	p := newPair(t, node)
	ls := subscribeLog(t, p.cl, "t1", LogFrom{})
	if b := mustLog(t, ls); len(b.Entries) != 1 {
		t.Fatalf("first %+v", b)
	}
	close(armed)
	appendLog(t, logs, "t1", []byte("1"), []byte("2"))
	b := mustLog(t, ls)
	if b.Offset != 1 || len(b.Entries) != 2 || string(b.Entries[0]) != "1" {
		t.Fatalf("after the drop: offset %d, %d entries", b.Offset, len(b.Entries))
	}
	if !once.Load() {
		t.Fatal("no raise between making and taking")
	}
}

// RaisedNotYetDrained: while a raise holds the revision lock nothing is
// taken for the transport.
func TestRaisedNotYetDrained(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	pause := make(chan struct{})
	paused := make(chan struct{})
	var armed atomic.Bool
	node.rechecks.raised = func() {
		if armed.CompareAndSwap(true, false) {
			close(paused)
			<-pause
		}
	}
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	armed.Store(true)
	a.setDeny("s", true)
	go func() { _ = node.Reauthorize(context.Background()) }()
	<-paused
	put(t, node, "s", "a", "1")
	later := nextLater(t, s)
	later.nothingFor(t, 200*time.Millisecond)
	close(pause)
	if _, err := later.get(t); failureCode(err) != "forbidden" {
		t.Fatalf("after the raise: %v", err)
	}
}

// WriteBlockedHoldsNoLock: a stream whose write is blocked by flow control
// holds no lock: a raise and a check complete meanwhile (SendSlotBounded).
func TestWriteBlockedHoldsNoLock(t *testing.T) {
	a := newAuthz()
	node, _ := authNode(t, a, Options{})
	p := newPair(t, node)
	s := subscribe(t, p.cl, "s", nil)
	next(t, s)
	// Rows enough to fill the stream's window, which the client does not
	// read.
	big := make([]byte, 200<<10)
	for i := range 20 {
		if err := node.Update(t.Context(), func(tx Tx) error { return tx.Put("s", string(rune('a'+i)), big) }); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := node.Reauthorize(ctx); err != nil {
		t.Fatalf("Reauthorize with a write blocked: %v", err)
	}
	// Refused while its write is still blocked: the stream is reset and
	// its check goes, though the peer never reads.
	a.setDeny("s", true)
	if err := node.Reauthorize(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return openStreams(node) == 0 })
}

// ChannelSendWaitsForCheck: a handler's Send while the channel is unchecked
// waits for the check, then arrives (DroppedChannelSendFails: nothing of a
// message is lost); refused, it fails ErrForbidden and the channel ends
// forbidden.
func TestChannelSendWaitsForCheck(t *testing.T) {
	a := newAuthz()
	sent := make(chan error, 2)
	go1 := make(chan struct{})
	st := openState(t, Options{Authorize: a.authorize, Collections: []Collection{owned}})
	must(st.HandleChannel("talk", func(ctx context.Context, _ keywire.Peer, _ []byte, ch Channel) error {
		<-go1
		sent <- ch.Send(ctx, []byte("one"))
		_, err := ch.Recv(ctx)
		if errors.Is(err, io.EOF) {
			return nil
		}
		sent <- ch.Send(ctx, []byte("two"))
		return err
	}, Members))
	p := newPair(t, st)
	ctx := testCtx(t)
	ch, err := p.cl.OpenChannel(ctx, "talk", nil)
	if err != nil {
		t.Fatal(err)
	}
	release := a.holdName("talk")
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_ = st.Reauthorize(cancelled)
	waitFor(t, func() bool { return a.count(KindOpenChannel, "talk") == 2 })
	close(go1)
	select {
	case err := <-sent:
		t.Fatalf("a Send while unchecked returned %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	release()
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if got, err := ch.Recv(ctx); err != nil || string(got) != "one" {
		t.Fatalf("got %q %v", got, err)
	}
	// Refused: the handler's Recv and Send fail, the channel ends
	// forbidden.
	a.setDeny("talk", true)
	if err := st.Reauthorize(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-sent; !errors.Is(err, ErrForbidden) {
		t.Fatalf("Send after a refusal: %v", err)
	}
	if _, err := ch.Recv(ctx); failureCode(err) != "forbidden" {
		t.Fatalf("the client after a refusal: %v", err)
	}
}

// A peer whose role changed on an existing connection: Access, Authorize
// and the handler all see the role it has now. (The roster revokes a
// removed owner's key, so the change made here is a member promoted.)
func TestPeerRoleIsTheCurrentAdmission(t *testing.T) {
	var mu sync.Mutex
	var authorized, handled []keywire.Role
	st := openState(t, Options{Authorize: func(_ context.Context, r AuthRequest) error {
		mu.Lock()
		authorized = append(authorized, r.Peer.Role)
		mu.Unlock()
		return nil
	}})
	must(st.HandleQuery("who", queryFunc(func(_ context.Context, p keywire.Peer, _ []byte) ([]byte, error) {
		mu.Lock()
		handled = append(handled, p.Role)
		mu.Unlock()
		return []byte("ok"), nil
	}), Members|Nodes))
	p := newPair(t, st)
	if _, err := p.cl.Query(testCtx(t), "who", nil); err != nil {
		t.Fatal(err)
	}
	mk := p.member.key
	if err := p.w.roster.Grant(testSigner, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: keywire.NewSigner([32]byte{77}).Public(), Noise: mk.Public, Node: keywire.NodeID{77}, Name: "Phone"}); err != nil {
		t.Fatal(err)
	}
	c, ok := st.connTo(mk.Public)
	if !ok {
		t.Fatal("the connection ended")
	}
	waitFor(t, func() bool { _, remote, ok := c.Admitted(); return ok && remote == keywire.RoleOwner })
	if _, err := p.cl.Query(testCtx(t), "who", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []keywire.Role{keywire.RoleMember, keywire.RoleOwner}
	if !slices.Equal(authorized, want) || !slices.Equal(handled, want) {
		t.Fatalf("Authorize saw %v, the handler %v; want %v", authorized, handled, want)
	}
}

// A peer whose application, name, Node or role the roster changes on an
// existing connection: new requests and the check of an open stream see the
// device as it is now, and so may refuse it.
func TestPeerIsTheCurrentAdmission(t *testing.T) {
	var mu sync.Mutex
	seen := make(map[Kind]keywire.Peer)
	st := openState(t, Options{Collections: []Collection{{Name: "s", Mode: Owned, Access: Members}}, Authorize: func(_ context.Context, r AuthRequest) error {
		mu.Lock()
		defer mu.Unlock()
		seen[r.Kind] = r.Peer
		if r.Kind == KindSubscribe && r.Peer.App == "example.gone" {
			return errors.New("not this application's")
		}
		return nil
	}})
	var handled keywire.Peer
	must(st.HandleQuery("who", queryFunc(func(_ context.Context, p keywire.Peer, _ []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		handled = p
		return []byte("ok"), nil
	}), Members|Nodes))
	p := newPair(t, st)
	sub := subscribe(t, p.cl, "s", nil)
	next(t, sub)
	key := p.member.key.Public
	expires := time.Now().Add(time.Hour)
	member := keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: "Phone", App: "example.files", Expires: expires}
	service := keywire.Grant{Kind: keywire.GrantService, Noise: key, Signing: keywire.NewSigner([32]byte{77}).Public(), Node: keywire.NodeID{77}, Name: "Files", App: "example.other", Expires: expires}
	gone := service
	gone.App = "example.gone"
	for _, g := range []keywire.Grant{member, service, gone} {
		if err := p.w.roster.Grant(testSigner, g); err != nil {
			t.Fatal(err)
		}
		if _, err := p.cl.Query(testCtx(t), "who", nil); err != nil {
			t.Fatal(err)
		}
		role := keywire.RoleMember
		if g.Kind == keywire.GrantService {
			role = keywire.RoleService
		}
		is := func(p keywire.Peer) bool {
			return p.Key == key && p.Role == role && p.App == g.App && p.Node == g.Node && p.Name == g.Name
		}
		mu.Lock()
		if !is(seen[KindQuery]) || !is(handled) {
			t.Fatalf("granted %+v, Authorize saw %+v and the handler %+v", g, seen[KindQuery], handled)
		}
		mu.Unlock()
		waitFor(t, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return is(seen[KindSubscribe])
		})
	}
	if err := nextErr(t, sub); failureCode(err) != "forbidden" {
		t.Fatalf("the subscription after its application went: %v", err)
	}
}

// This device demoted: its open owned subscription, log subscription and
// channel all end forbidden, guests' included.
func TestLocalDemotionEndsOwnedStreams(t *testing.T) {
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	feed := newFakeFeed(keywire.RoleOwner)
	a := newAuthz()
	st, logs := authNode(t, a, Options{})
	appendLog(t, logs, "t1", []byte("e"))
	node := w.startFake(nk, st, feed)
	member := w.start(mk, openState(t, Options{}))
	connect(t, member, node)
	cl := client(t, member, node)
	ctx := testCtx(t)
	sub := subscribe(t, cl, "s", nil)
	next(t, sub)
	ls := subscribeLog(t, cl, "t1", LogFrom{})
	mustLog(t, ls)
	ch, err := cl.OpenChannel(ctx, "echo", []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ch.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	feed.set(keywire.RoleMember)
	if err := nextErr(t, sub); failureCode(err) != "forbidden" {
		t.Errorf("subscription: %v", err)
	}
	if _, err := nextLog(t, ls); failureCode(err) != "forbidden" {
		t.Errorf("log subscription: %v", err)
	}
	if _, err := ch.Recv(ctx); failureCode(err) != "forbidden" {
		t.Errorf("channel: %v", err)
	}
}

// openStreams is how many streams the State checks.
func openStreams(s *State) int {
	s.rechecks.mu.Lock()
	defer s.rechecks.mu.Unlock()
	return len(s.rechecks.streams)
}

// A refusal whose Failure finds too little credit left, after a write
// that completed, from a peer that never reads: the answer's write is
// bounded by RequestTimeout, then the stream is reset and its serving
// ends.
func TestRefusalAnswerBounded(t *testing.T) {
	a := newAuthz()
	frame := func(env *statepb.Envelope) int { return 4 + proto.Size(env) }
	msg := func(n int) *statepb.Envelope {
		return &statepb.Envelope{Body: &statepb.Envelope_ChannelMessage{ChannelMessage: &statepb.ChannelMessage{Data: make([]byte, n)}}}
	}
	// What the handler sends fills the stream's window to within a few
	// bytes, less than the Failure takes.
	left := mux.StreamWindow - frame(&statepb.Envelope{Version: 1, Body: &statepb.Envelope_ChannelOpened{ChannelOpened: &statepb.ChannelOpened{}}}) - 8
	var sizes []int
	for left > 0 {
		n := min(left-16, 400<<10)
		for frame(msg(n)) > left {
			n--
		}
		for n < 400<<10 && frame(msg(n+1)) <= left {
			n++
		}
		sizes = append(sizes, n)
		left -= frame(msg(n))
		if left < 16 {
			break
		}
	}
	if left != 0 {
		t.Fatalf("cannot fill the window exactly: %d left", left)
	}
	sent := make(chan error, 1)
	st := openState(t, Options{Authorize: a.authorize, RequestTimeout: time.Second, Collections: []Collection{owned}})
	must(st.HandleChannel("fill", func(ctx context.Context, _ keywire.Peer, _ []byte, ch Channel) error {
		for _, n := range sizes {
			if err := ch.Send(ctx, make([]byte, n)); err != nil {
				sent <- err
				return err
			}
		}
		sent <- nil
		_, err := ch.Recv(ctx)
		return err
	}, Members))
	p := newPair(t, st)
	// Opened raw, and never read: no credit comes back.
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: "fill"}}})
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	// The RequestTimeout that ends the channel starts within Reauthorize.
	start := time.Now()
	a.setDeny("fill", true)
	if err := st.Reauthorize(testCtx(t)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return st.serving.Load() == 0 })
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Fatalf("served out after %v: the Failure found room", d)
	}
	// What the peer reads ends in a reset, not a Failure.
	for {
		env, _, err := x.r.Read()
		if err != nil {
			break
		}
		if env.GetFailure() != nil {
			t.Fatal("a Failure after the window was full")
		}
	}
}

// roleSource is a View and a LogSource recording the role of each peer it
// reads for.
type roleSource struct {
	mu    sync.Mutex
	rows  []keywire.Role
	logs  []keywire.Role
	reads int
}

func (r *roleSource) ViewRows(_ context.Context, p keywire.Peer, _ string, after uint64, _, _ int) (Page, error) {
	r.mu.Lock()
	r.rows = append(r.rows, p.Role)
	r.reads++
	n := uint64(r.reads)
	r.mu.Unlock()
	page := Page{Epoch: [16]byte{1}, Head: n}
	if after < n {
		page.Rows = []Row{{ID: "x", Version: n, Data: []byte("x")}}
	}
	return page, nil
}

func (r *roleSource) ReadLog(_ context.Context, p keywire.Peer, _ string, from uint64, _, _ int) (LogPage, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logs = append(r.logs, p.Role)
	return LogPage{Epoch: [16]byte{1}, Head: 0}, nil
}

func (r *roleSource) last() (rows, logs keywire.Role) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rows) == 0 || len(r.logs) == 0 {
		return 0, 0
	}
	return r.rows[len(r.rows)-1], r.logs[len(r.logs)-1]
}

// A member promoted on the same connection: its open row and log
// subscriptions are read for the owner it is now, as Authorize sees it.
func TestOpenSubscriptionsReadForTheCurrentRole(t *testing.T) {
	src := &roleSource{}
	var mu sync.Mutex
	var authorized []keywire.Role
	st := openState(t, Options{
		Collections: []Collection{{Name: "v", Mode: Owned, Access: Members | Nodes, View: src}},
		Authorize: func(_ context.Context, r AuthRequest) error {
			mu.Lock()
			authorized = append(authorized, r.Peer.Role)
			mu.Unlock()
			return nil
		},
	})
	must(st.HandleLogs("l", src, Members|Nodes))
	p := newPair(t, st)
	sub := subscribe(t, p.cl, "v", nil)
	next(t, sub)
	ls := subscribeLog(t, p.cl, "l", LogFrom{})
	mustLog(t, ls)
	if rows, logs := src.last(); rows != keywire.RoleMember || logs != keywire.RoleMember {
		t.Fatalf("before: rows read for %v, the log for %v", rows, logs)
	}
	mk := p.member.key
	if err := p.w.roster.Grant(testSigner, keywire.Grant{Kind: keywire.GrantOwnerAdd, Signing: keywire.NewSigner([32]byte{78}).Public(), Noise: mk.Public, Node: keywire.NodeID{78}, Name: "Phone"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		owners := 0
		for _, r := range authorized {
			if r == keywire.RoleOwner {
				owners++
			}
		}
		return owners >= 2
	})
	waitFor(t, func() bool {
		st.ViewsChanged()
		rows, logs := src.last()
		return rows == keywire.RoleOwner && logs == keywire.RoleOwner
	})
	_ = sub.Close()
	_ = ls.Close()
}
