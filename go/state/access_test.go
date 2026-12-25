package state

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/statewire"
)

type peerQuery func(keywire.Peer, []byte) ([]byte, error)

func (f peerQuery) Query(_ context.Context, p keywire.Peer, args []byte) ([]byte, error) {
	return f(p, args)
}

func TestNodeMakesOnlyTheRequestsSharedWithNodes(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{{Name: "rows", Mode: Owned, Access: Members}}})
	var mu sync.Mutex
	var asked keywire.Peer
	echo := peerQuery(func(p keywire.Peer, args []byte) ([]byte, error) { mu.Lock(); asked = p; mu.Unlock(); return args, nil })
	must(node.HandleQuery("shared", echo, Nodes))
	must(node.HandleQuery("private", echo, Members))
	var ran atomic.Int32
	must(node.Handle("deliver", func(_ context.Context, call Call) error {
		ran.Add(1)
		if string(call.Payload) == "no" {
			return &Rejection{Code: "invalid", Message: "refused"}
		}
		return nil
	}, Nodes))
	must(node.Handle("approve", func(context.Context, Call) error { ran.Add(1); return nil }, Members))
	logs, _ := NewMemLogs(MemLogsLimits{Logs: 4, Entries: 10, Bytes: 100}, node.LogChanged)
	must(node.HandleLogs("shared/", logs, Nodes))
	must(node.HandleLogs("private/", logs, Members))
	must(node.HandleBlobs("image/", blobs{"image/x": []byte("x")}, Members))
	appendLog(t, logs, "shared/a", []byte("1"), []byte("2"), []byte("3"))
	appendLog(t, logs, "private/a", []byte("x"))
	p := newNodePair(t, node)
	ctx := testCtx(t)
	if got, err := p.cl.Query(ctx, "shared", []byte("hi")); err != nil || string(got) != "hi" {
		t.Fatalf("shared query: %q %v", got, err)
	}
	mu.Lock()
	if asked.Key != p.member.key.Public {
		t.Fatalf("asked by %+v", asked)
	}
	mu.Unlock()
	id := [16]byte{1}
	for range 2 {
		if err := p.cl.Command(ctx, id, "deliver", []byte("ok")); err != nil {
			t.Fatal(err)
		}
	}
	var rej *Rejection
	if err := p.cl.Command(ctx, [16]byte{2}, "deliver", []byte("no")); !errors.As(err, &rej) || rej.Code != "invalid" {
		t.Fatalf("rejection: %v", err)
	}
	s := subscribeLog(t, p.cl, "shared/a", LogFrom{Tail: 2})
	tail := mustLog(t, s)
	if tail.Offset != 1 || len(tail.Entries) != 2 || string(tail.Entries[1]) != "3" {
		t.Fatalf("tail: %+v", tail)
	}
	before, err := p.cl.ReadLog(ctx, "shared/a", tail.Epoch, tail.Offset, 5)
	if err != nil || before.Offset != 0 || len(before.Entries) != 1 || string(before.Entries[0]) != "1" {
		t.Fatalf("read before: %+v %v", before, err)
	}
	forbidden := func(what string, err error) {
		t.Helper()
		if failureCode(err) != "forbidden" {
			t.Fatalf("%s: %v", what, err)
		}
	}
	_, err = p.cl.Query(ctx, "private", nil)
	forbidden("private query", err)
	forbidden("private command", p.cl.Command(ctx, [16]byte{3}, "approve", nil))
	_, err = nextLog(t, subscribeLog(t, p.cl, "private/a", LogFrom{}))
	forbidden("private log", err)
	_, err = p.cl.ReadLog(ctx, "private/a", tail.Epoch, 1, 1)
	forbidden("private log read", err)
	_, err = subscribe(t, p.cl, "rows", nil).Next(ctx)
	forbidden("rows", err)
	_, err = readBytes(ctx, p.cl, "image/x", nil, 10)
	forbidden("blob", err)
	if ran.Load() != 2 {
		t.Fatalf("ran %d", ran.Load())
	}
}

// A member's State serves no owned request: only an owner does.
func TestMemberServesNoOwnedRequest(t *testing.T) {
	w := newWorld(t)
	nk, mk := w.owner("Node"), w.member("Phone")
	m := openState(t, Options{Collections: []Collection{owned}})
	must(m.HandleQuery("q", echo{}, Nodes))
	nd, md := w.start(nk, openState(t, Options{})), w.start(mk, m)
	connect(t, md, nd)
	if _, err := client(t, nd, md).Query(testCtx(t), "q", []byte("x")); failureCode(err) != "forbidden" {
		t.Fatalf("got %v", err)
	}
}

// A connection that never opens a stream is kept: there is no hello.
func TestStateLeavesCoreServicesAlone(t *testing.T) {
	p := newPair(t, queryNode(t, echo{}))
	c, _ := p.member.st.connTo(p.node.key.Public)
	select {
	case <-c.Done():
		t.Fatal("the connection ended")
	case <-time.After(1500 * time.Millisecond):
	}
	if got, err := p.cl.Query(testCtx(t), "echo", []byte("late")); err != nil || string(got) != "etal" {
		t.Fatalf("late: %q %v", got, err)
	}
}

func TestUnknownVersionFails(t *testing.T) {
	p := newPair(t, queryNode(t, echo{}))
	for _, v := range []uint32{2, 3} {
		x := raw(t, p.member, p.node, &statepb.Envelope{Version: v, Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}})
		env, _, err := x.r.Read()
		if err != nil || env.GetFailure().GetCode() != "version" || len(env.GetFailure().GetSupported()) != 1 || env.GetVersion() != 1 {
			t.Fatalf("version %d: got %v %v", v, env, err)
		}
	}
	// No version on a first message breaks the protocol.
	x := raw(t, p.member, p.node, &statepb.Envelope{Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("version 0: reset %d", code)
	}
}

func TestFirstMessageTimeout(t *testing.T) {
	p := newPair(t, nodeWith(t, Options{RequestTimeout: time.Second}))
	start := time.Now()
	x := raw(t, p.member, p.node, nil)
	// Half a length: the stream opens, the message never comes.
	if _, err := x.st.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("reset %d", code)
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 5*time.Second {
		t.Fatalf("reset after %v", d)
	}
}

// A message where the exchange takes none breaks the protocol.
func TestMessageOutOfStateResets(t *testing.T) {
	p := newPair(t, nodeWith(t, Options{}))
	// An answer as a request.
	x := raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_QueryResult{QueryResult: &statepb.QueryResult{}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("an answer first: reset %d", code)
	}
	// A message after a subscription.
	x = raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "s"}}})
	if _, _, err := x.r.Read(); err != nil {
		t.Fatal(err)
	}
	_ = x.w.Write(&statepb.Envelope{Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("a message after subscribe: reset %d", code)
	}
	// A cursor epoch of the wrong size.
	x = raw(t, p.member, p.node, &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "s", Cursor: &statepb.Cursor{Epoch: []byte{1}}}}})
	if code := resetCode(t, x); code != codeInvalid {
		t.Fatalf("a short epoch: reset %d", code)
	}
}

func TestInfoRejectsImpossibleFrameBound(t *testing.T) {
	node := openState(t, Options{})
	node.frame = 65535
	pair := newPair(t, node)
	if _, err := pair.cl.Info(testCtx(t)); !errors.Is(err, ErrInvalidExchange) {
		t.Fatalf("impossible frame bound: %v", err)
	}
}

func TestInfoBoundsOnlyItsConnection(t *testing.T) {
	node := openState(t, Options{})
	node.frame = 65536
	must(node.HandleQuery("echo", echo{}, Guests))
	guest := newGuestWorld(t, node)
	ctx := testCtx(t)
	info, err := guest.cl.Info(ctx)
	if err != nil || info.FrameBound != 65536 {
		t.Fatalf("Info: bound %d, error %v", info.FrameBound, err)
	}
	args := make([]byte, 65536)
	checkBound := func() {
		t.Helper()
		if _, err := guest.cl.Query(ctx, "echo", args); !errors.Is(err, statewire.ErrFrame) {
			t.Fatalf("expected local frame rejection, got %v", err)
		}
	}
	checkBound()
	// Simulate an Opener selecting another path and then returning.
	p := newPair(t, queryNode(t, echo{}))
	guest.cl.c = p.cl.c
	if _, err := guest.cl.Query(ctx, "echo", args); err != nil {
		t.Fatal(err)
	}
	guest.cl.c = guest.guest
	checkBound()
}

func TestRememberFrameOnlyCountsLiveLinks(t *testing.T) {
	cl := &Client{frames: make(map[<-chan struct{}]int)}
	closed := make(chan struct{})
	close(closed)
	must(cl.rememberFrame(closed, 65536))
	if len(cl.frames) != 0 {
		t.Fatal("closed link took a slot")
	}
	first := make(chan struct{})
	must(cl.rememberFrame(first, 65536))
	for range 63 {
		must(cl.rememberFrame(make(chan struct{}), 65536))
	}
	must(cl.rememberFrame(closed, 65536))
	next := make(chan struct{})
	if err := cl.rememberFrame(next, 65536); !errors.Is(err, ErrFull) {
		t.Fatalf("65th live link: got %v, want ErrFull", err)
	}
	close(first)
	must(cl.rememberFrame(next, 65536))
	if cl.frames[first] != 0 || cl.frames[next] != 65536 || len(cl.frames) != 64 {
		t.Fatal("new link did not replace the closed link")
	}
}

func TestInfoTellsTheLimits(t *testing.T) {
	node := openState(t, Options{Collections: []Collection{owned}, Limits: Limits{PageEntries: 100, OutcomeAge: 2 * time.Hour}})
	p := newPair(t, node)
	info, err := p.cl.Info(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != 1 || info.Limits.ChunkSize != 1<<20 || info.Limits.MaxBlob != 4<<30 || info.FrameBound != node.frame || info.OutcomeEpoch != node.cmd.epoch || info.Limits.PageEntries != 100 || info.Limits.OutcomeAge != 2*time.Hour {
		t.Fatalf("info %+v", info)
	}
	// A client whose bound is smaller refuses the Node.
	small, _ := NewClient(ForPeer(p.member.net, p.node.key.Public), ClientOptions{Limits: Limits{MaxValue: 1, MaxPayload: 1, MaxQueryResult: 1, MaxChannelMessage: 1, PageBytes: 1024, MaxQueryArgs: 1}})
	if _, err := small.Info(testCtx(t)); !errors.Is(err, ErrInvalidExchange) {
		t.Fatalf("a larger bound: %v", err)
	}
}

// guestWorld is a Node of a world serving st, and a guest of another
// Network holding a share of it.
type guestWorld struct {
	node  *device
	guest *keywire.Conn
	cl    *Client
}

type guestApp struct{ grant []byte }

func (g guestApp) Admit([16]byte, keywire.Grantee) ([]byte, time.Time, bool) {
	return g.grant, time.Time{}, true
}
func (guestApp) Accept(context.Context, keywire.AcceptRequest) ([]byte, error) {
	return nil, errors.New("no")
}

func newGuestWorld(t *testing.T, st *State) *guestWorld {
	t.Helper()
	w := newWorld(t)
	nk := w.owner("Node")
	node := w.start(nk, st, keywire.Config{Guests: guestApp{grant: []byte("current grant")}, GuestRosters: keywire.MemoryGuestRosterStore()})
	gk, _ := keywire.GenerateKeypair()
	share, err := node.net.SignShare([16]byte{1}, keywire.Grantee{ID: [32]byte(gk.Public), Anonymous: true}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := keywire.DialAnonymous(testCtx(t), testApp, node.url, testNetwork, nk.Public, gk, share)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	cl, err := NewClient(c, ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return &guestWorld{node: node, guest: c, cl: cl}
}

// peerSource serves rows, a log, blobs and blob writes per peer,
// refusing every peer while allow is false and noting who asked.
type peerSource struct {
	mu    sync.Mutex
	peers []keywire.Peer
	allow bool
}

func (g *peerSource) check(p keywire.Peer) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peers = append(g.peers, p)
	if !g.allow {
		return &Rejection{Code: "forbidden", Message: "not this peer"}
	}
	return nil
}

// roleName names a role, as a source shows it.
func roleName(r keywire.Role) string {
	switch r {
	case keywire.RoleGuest:
		return "guest"
	case keywire.RoleMember:
		return "member"
	}
	return "owner"
}

// view is what the source shows p: its own role.
func view(p keywire.Peer) []byte { return []byte(roleName(p.Role)) }

func (g *peerSource) ViewRows(_ context.Context, p keywire.Peer, _ string, after uint64, _, _ int) (Page, error) {
	if err := g.check(p); err != nil {
		return Page{}, err
	}
	page := Page{Epoch: [16]byte{1}, Head: 1}
	if after < 1 {
		page.Rows = []Row{{ID: "safe", Version: 1, Data: view(p)}}
	}
	return page, nil
}

func (g *peerSource) ReadLog(_ context.Context, p keywire.Peer, _ string, _ uint64, _, _ int) (LogPage, error) {
	return LogPage{Epoch: [16]byte{1}, Head: 1, Entries: [][]byte{view(p)}}, g.check(p)
}

func (g *peerSource) OpenBlob(_ context.Context, p keywire.Peer, _ string, variant []byte) (BlobReader, bool, error) {
	if err := g.check(p); err != nil {
		return nil, false, err
	}
	return newBlob(append(view(p), variant...), DefaultLimits().ChunkSize), true, nil
}

func (g *peerSource) BeginBlob(_ context.Context, p keywire.Peer, _ string, size uint64, _ [32]byte) (BlobUpload, error) {
	if err := g.check(p); err != nil {
		return nil, err
	}
	if size > 100 {
		return nil, &Rejection{Code: "too_large", Message: "at most 100 bytes"}
	}
	return named("kept"), nil
}

// guestAsks makes every kind of owned request of name as a guest, and
// returns each one's failure code, "" for an answer.
func guestAsks(t *testing.T, cl *Client, name string) map[string]string {
	ctx := testCtx(t)
	out := map[string]string{}
	err := cl.Command(ctx, newID(), name, nil)
	out["command"] = failureCode(err)
	var rej *Rejection
	if errors.As(err, &rej) {
		out["command"] = rej.Code
	}
	_, err = cl.Query(ctx, name, nil)
	out["query"] = failureCode(err)
	_, err = cl.OpenChannel(ctx, name, nil)
	out["channel"] = failureCode(err)
	if s, err := cl.Subscribe(ctx, name, nil); err == nil {
		_, err = s.Next(ctx)
		out["rows"] = failureCode(err)
		_ = s.Close()
	}
	if s, err := cl.SubscribeLog(ctx, name, LogFrom{}); err == nil {
		_, err = s.Next(ctx)
		out["log"] = failureCode(err)
		_ = s.Close()
	}
	_, err = cl.ReadLog(ctx, name, [16]byte{1}, 1, 1)
	out["readLog"] = failureCode(err)
	_, err = readBytes(ctx, cl, name, nil, 10)
	out["blob"] = failureCode(err)
	_, err = writeBytes(ctx, cl, name, []byte("x"))
	out["writeBlob"] = failureCode(err)
	return out
}

func TestGuestsHaveNoImplicitAccessToAnyPrimitive(t *testing.T) {
	src := &peerSource{allow: true}
	names := []string{"sessions", "requests", "devices", "share/guessed"}
	cols := []Collection{{Name: "share/", Prefix: true, Mode: Owned, Access: Guests, View: src}}
	for _, n := range names[:3] {
		cols = append(cols, Collection{Name: n, Mode: Owned, Access: Members | Nodes})
	}
	st := openState(t, Options{Collections: cols})
	for _, n := range names {
		must(st.Handle(n, func(context.Context, Call) error { return nil }, Members|Nodes))
		must(st.HandleQuery(n, echo{}, Members|Nodes))
		must(st.HandleChannel(n, echoChannel, Members|Nodes))
	}
	logs, _ := NewMemLogs(MemLogsLimits{Logs: 4, Entries: 4, Bytes: 100}, st.LogChanged)
	must(st.HandleLogs("", logs, Members|Nodes))
	must(st.HandleBlobs("", blobs{}, Members|Nodes))
	must(st.HandleBlobWrites("", newSink(10), Members|Nodes))
	must(st.HandleLogs("share/", src, Guests))
	must(st.HandleBlobs("share/", src, Guests))
	must(st.HandleBlobWrites("share/", src, Guests))
	must(st.Handle("share.send", func(context.Context, Call) error { return nil }, Guests))
	must(st.HandleQuery("guest.query", echo{}, Guests))
	must(st.HandleChannel("guest.channel", echoChannel, Guests))
	g := newGuestWorld(t, st)
	for _, n := range names[:3] {
		for kind, code := range guestAsks(t, g.cl, n) {
			if code != "forbidden" {
				t.Errorf("a guest's %s of %s: %q", kind, n, code)
			}
		}
	}
	got := guestAsks(t, g.cl, "share/one")
	for _, kind := range []string{"rows", "log", "blob"} {
		if got[kind] != "" {
			t.Errorf("a guest source refused %s: %q", kind, got[kind])
		}
	}
	for _, kind := range []string{"command", "query", "channel"} {
		if got[kind] != "forbidden" {
			t.Errorf("a guest's %s of share/one: %q", kind, got[kind])
		}
	}
	if err := g.cl.Command(testCtx(t), newID(), "share.send", nil); err != nil {
		t.Fatalf("an explicit guest command: %v", err)
	}
	if _, err := g.cl.Query(testCtx(t), "guest.query", []byte("ab")); err != nil {
		t.Fatalf("an explicit guest query: %v", err)
	}
	if ch, err := g.cl.OpenChannel(testCtx(t), "guest.channel", nil); err != nil {
		t.Fatalf("an explicit guest channel: %v", err)
	} else {
		_ = ch.Close()
	}
}

// Every source is handed the peer asking, of any role, page by page, and
// shows each its own view; a source's refusal reaches the client as its
// code. OnSubscribed observes every role's subscriptions.
func TestSourcesServeEachPeerItsView(t *testing.T) {
	for _, role := range []keywire.Role{keywire.RoleGuest, keywire.RoleMember} {
		src := &peerSource{allow: true}
		var mu sync.Mutex
		subscribed, refused := 0, 0
		st := openState(t, Options{
			Collections:  []Collection{{Name: "share/", Prefix: true, Mode: Owned, Access: Members | Guests, View: src}},
			OnSubscribed: func(p keywire.Peer, _ string) { mu.Lock(); subscribed++; mu.Unlock() },
			OnRefused:    func(keywire.Peer, string, string, error) { mu.Lock(); refused++; mu.Unlock() },
		})
		must(st.HandleLogs("share/", src, Members|Guests))
		must(st.HandleBlobs("share/", src, Members|Guests))
		must(st.HandleBlobWrites("share/", src, Members|Guests))
		var cl *Client
		if role == keywire.RoleGuest {
			cl = newGuestWorld(t, st).cl
		} else {
			cl = newPair(t, st).cl
		}
		ctx := testCtx(t)
		for _, allowed := range []bool{true, false} {
			src.mu.Lock()
			src.allow = allowed
			src.mu.Unlock()
			s, _ := cl.Subscribe(ctx, "share/one", nil)
			b, err := s.Next(ctx)
			_ = s.Close()
			ls, _ := cl.SubscribeLog(ctx, "share/one", LogFrom{})
			lb, lerr := ls.Next(ctx)
			_ = ls.Close()
			blob, berr := readBytes(ctx, cl, "share/one", []byte("+v"), 100)
			_, werr := writeBytes(ctx, cl, "share/", []byte("x"))
			for what, e := range map[string]error{"rows": err, "log": lerr, "blob": berr, "write": werr} {
				if allowed && e != nil || !allowed && failureCode(e) != "forbidden" {
					t.Errorf("%s, allowed %v, %s: %v", roleName(role), allowed, what, e)
				}
			}
			want := roleName(role)
			if allowed && (len(b.Rows) != 1 || string(b.Rows[0].Data) != want || len(lb.Entries) != 1 || string(lb.Entries[0]) != want || string(blob) != want+"+v") {
				t.Errorf("%s saw rows %+v, log %q, blob %q", want, b.Rows, lb.Entries, blob)
			}
		}
		src.mu.Lock()
		for _, p := range src.peers {
			if p.Role != role || role == keywire.RoleGuest && (p.Guest == nil || p.Guest.Share != ([16]byte{1})) {
				t.Fatalf("a source asked by %+v", p)
			}
		}
		if len(src.peers) == 0 {
			t.Fatal("no source asked")
		}
		src.mu.Unlock()
		waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return subscribed == 2 && refused >= 4 })
	}
}

// A View with NoPeers serves nobody, and is refused.
func TestViewNeedsPeers(t *testing.T) {
	_, err := Open(t.Context(), Options{Store: memStore(t), Collections: []Collection{{Name: "c", Mode: Owned, Access: NoPeers, View: &peerSource{}}}})
	if err == nil {
		t.Fatal("a View on a NoPeers collection was taken")
	}
}

func TestRegistrationsAreIndependent(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{{Name: "result", Mode: Owned, Access: Members}}})
	must(st.Handle("answer", func(_ context.Context, c Call) error {
		who := "member"
		if c.Peer.Role == keywire.RoleGuest {
			if c.Peer.Guest == nil {
				t.Error("the guest peer lost")
			}
			who = "guest"
		}
		return c.Tx.Put("result", who, []byte(who))
	}, Members|Guests))
	must(st.Handle("members", func(context.Context, Call) error { return nil }, Members))
	g := newGuestWorld(t, st)
	if err := g.cl.Command(testCtx(t), newID(), "answer", nil); err != nil {
		t.Fatal(err)
	}
	if err := g.cl.Command(testCtx(t), newID(), "members", nil); failureCode(err) != "forbidden" {
		t.Fatalf("a members' command: %v", err)
	}
	if _, err := st.command(testCtx(t), keywire.Peer{Role: keywire.RoleMember}, Members, newID(), "answer", nil); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.Read(t.Context(), "result", 0, 10, 100); len(p.Rows) != 2 {
		t.Fatalf("rows %+v", p.Rows)
	}
}

// A registration for guests alone refuses owners and members; one for
// Nodes alone refuses members; a guest without a share never reaches the
// State at all (the core's TestExtensionRefusesInviteOnlyGuest).
func TestGuestAndNodeRegistrationsRefuseOthers(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{owned}})
	must(st.Handle("guests", func(context.Context, Call) error { return nil }, Guests))
	must(st.Handle("nodes", func(context.Context, Call) error { return nil }, Nodes))
	must(st.Handle("devices", func(context.Context, Call) error { return nil }, Members|Nodes))
	for _, c := range []struct {
		name string
		role Access
		ok   bool
	}{
		{"guests", Members, false}, {"guests", Nodes, false}, {"guests", Guests, true},
		{"nodes", Members, false}, {"nodes", Guests, false}, {"nodes", Nodes, true},
		{"devices", Guests, false}, {"devices", Members, true}, {"devices", Nodes, true},
	} {
		peer := keywire.Peer{Key: keywire.Key{byte(c.role)}, Role: keywire.RoleMember}
		if c.role == Guests {
			peer.Role, peer.Guest = keywire.RoleGuest, &keywire.GuestPeer{Share: [16]byte{1}}
		}
		_, err := st.command(testCtx(t), peer, c.role, newID(), c.name, nil)
		if (err == nil) != c.ok || !c.ok && !errors.Is(err, errForbidden) {
			t.Errorf("%s by %v: %v", c.name, c.role, err)
		}
	}
}

// Every commit wakes the subscriptions read through a View, through one
// signal; ViewsChanged wakes those and every other subscription, of rows
// and of logs.
func TestViewsWokenByCommitsAndViewsChanged(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{owned}})
	ch := st.viewWake()
	put(t, st, "tasks", "a", "1")
	select {
	case <-ch:
	default:
		t.Fatal("a commit did not wake the views")
	}
	ch = st.viewWake()
	rows, releaseRows := st.wakeKey(rowsKey("tasks"))
	defer releaseRows()
	logs, releaseLogs := st.wakeKey(logKey("l"))
	defer releaseLogs()
	st.ViewsChanged()
	for what, c := range map[string]<-chan struct{}{"views": ch, "rows": rows, "logs": logs} {
		select {
		case <-c:
		default:
			t.Fatalf("ViewsChanged did not wake %s", what)
		}
	}
}

// A guest's refused command is observed; an accepted one is not.
func TestGuestRefusalObserved(t *testing.T) {
	var mu sync.Mutex
	var codes []string
	st := openState(t, Options{Collections: []Collection{owned}, OnRefused: func(_ keywire.Peer, name, code string, _ error) {
		mu.Lock()
		codes = append(codes, name+":"+code)
		mu.Unlock()
	}})
	must(st.Handle("answer", func(_ context.Context, c Call) error {
		if string(c.Payload) == "no" {
			return &Rejection{Code: "refused"}
		}
		return nil
	}, Guests))
	g := newGuestWorld(t, st)
	_ = g.cl.Command(testCtx(t), newID(), "answer", nil)
	_ = g.cl.Command(testCtx(t), newID(), "answer", []byte("no"))
	waitFor(t, func() bool { mu.Lock(); defer mu.Unlock(); return len(codes) == 1 })
	mu.Lock()
	defer mu.Unlock()
	if codes[0] != "answer:refused" {
		t.Fatalf("observed %v", codes)
	}
}

// A guest's shared sync stream is refused: shared collections never reach
// guests.
func TestSharedNeverReachesGuests(t *testing.T) {
	st := openState(t, Options{Collections: []Collection{owned, {Name: "kv", Mode: Shared, Participants: Admitted}}})
	must(st.HandleQuery("q", echo{}, Guests))
	g := newGuestWorld(t, st)
	put(t, st, "kv", "a", "1")
	s, err := g.guest.OpenExtensionStream(testCtx(t), DefaultService)
	if err != nil {
		t.Fatal(err)
	}
	x := newConv(s, 1<<20, st.dec)
	_ = x.send(&statepb.Envelope{Body: &statepb.Envelope_SyncOpen{SyncOpen: st.summary([]string{"kv"})}})
	if code := resetCode(t, x); code != codeRefused {
		t.Fatalf("reset %d", code)
	}
	// A subscription to it is not found.
	sub, _ := g.cl.Subscribe(testCtx(t), "kv", nil)
	if _, err := sub.Next(testCtx(t)); failureCode(err) != "not_found" {
		t.Fatalf("subscribe: %v", err)
	}
}
