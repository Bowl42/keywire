package keywire

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/noise"
)

// These tests hold the guarantee revocation gives (spec/roster.md,
// Revocation on a live connection): once Roster.Grant or Roster.Apply
// returns, what the revoked member's connections carried has failed and
// the member is offline. Each checks the state as the call returns,
// without waiting.

// prompt bounds what a revocation fails in other goroutines, such as a
// blocked Write: well inside the grace period the last roster sync has.
const prompt = rosterRevokeTimeout / 4

// refusedNow reports, without waiting, whether st has failed with the
// refusal revoke resets it with: a read neither returns data nor waits,
// and a write fails.
func refusedNow(st *Stream) error {
	_ = st.SetReadDeadline(time.Now())
	_, rerr := st.Read(make([]byte, 1))
	_, werr := st.Write([]byte{0})
	for _, err := range []error{rerr, werr} {
		if !refusal(err) {
			return fmt.Errorf("stream not refused: read %v, write %v", rerr, werr)
		}
	}
	return nil
}

// refusal reports whether err is this side's reset with code 1.
func refusal(err error) bool {
	var reset *ResetError
	return errors.As(err, &reset) && !reset.Remote && reset.Code == mux.CodeRefused
}

func requireRefusedNow(t *testing.T, what string, st *Stream) {
	t.Helper()
	if err := refusedNow(st); err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func revokeKey(t *testing.T, r *Roster, k Key) {
	t.Helper()
	grantTest(t, r, testSigner, Grant{Kind: GrantRevoke, Noise: k})
}

// requireOffline checks that n shows k offline: not connected, among no
// peers, with no path.
func requireOffline(t *testing.T, n *Network, k Key) {
	t.Helper()
	if n.Connected(k) {
		t.Fatal("revoked member still connected")
	}
	if slices.ContainsFunc(n.Peers(), func(p PeerState) bool { return p.Peer.Key == k }) {
		t.Fatal("revoked member still among the peers")
	}
	if p := n.Path(k); p.Kind != "" {
		t.Fatalf("revoked member still has a path: %+v", p)
	}
}

// pendingLink is a handshake from a to b done, neither end yet tracked.
type pendingLink struct {
	a, b               *Network
	path, acceptedPath msgPath
	hs                 *noise.Handshake
	accepted           handshakeResult
	// peer is b as a's roster had it as the handshake ended.
	peer Peer
}

func handshakeLink(t *testing.T, a, b *Network) *pendingLink {
	t.Helper()
	l := &pendingLink{a: a, b: b}
	var result <-chan handshakeResult
	l.path, l.acceptedPath, result = responderPath(t, b.cfg)
	var err error
	l.hs, err = dialHandshake(testCtx(t), l.path, testApp, a.cfg.Network, a.cfg.Keypair, b.cfg.Keypair.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if l.accepted = <-result; l.accepted.err != nil {
		t.Fatal(l.accepted.err)
	}
	l.peer = a.cfg.Roster.peer(b.cfg.Keypair.Public)
	return l
}

// trackAccepted and trackDialed have b and a keep their ends, as
// ServeHTTP and Network.dial do.
func (l *pendingLink) trackAccepted() *Conn {
	return l.b.track(l.b.acceptedConn(l.acceptedPath, l.accepted.hs, l.accepted.peer), true)
}

func (l *pendingLink) trackDialed() *Conn {
	return l.trackDialedAs(l.a.cfg.Roster.peer(l.b.cfg.Keypair.Public))
}

func (l *pendingLink) trackDialedAs(peer Peer) *Conn {
	return l.a.track(newConn(l.path, l.hs, peer, true, l.a.cfg.Limits, l.a.cfg.Roster, l.a.setupConn), false)
}

// revokeLink connects a to b as Network.dial and ServeHTTP do, over a
// pipe: a's end, then b's.
func revokeLink(t *testing.T, a, b *Network) (*Conn, *Conn) {
	t.Helper()
	l := handshakeLink(t, a, b)
	remote := l.trackAccepted()
	return l.trackDialed(), remote
}

// stallSync has c hold every roster sync its peer opens, so that a
// revocation on the peer's side waits out its grace period.
func stallSync(t *testing.T, c *Conn) {
	ctx := t.Context()
	c.registerService(1, func(st *mux.Stream) {
		go func() {
			<-ctx.Done()
			st.Reset(CodeCancel)
		}()
	})
}

// openTo opens an application stream on c and returns the stream the
// peer's Network accepts from it, having carried a byte.
func openTo(t *testing.T, c *Conn, peer *Network) *Stream {
	t.Helper()
	st, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	in, err := peer.AcceptStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// untrackedLink connects from to to over a pipe: to's end tracked as
// ServeHTTP would, from's kept by no Network, so that path selection there
// retires none of several such connections.
func untrackedLink(t *testing.T, from, to *device) *Conn {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newFramedStream(a), newFramedStream(b)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	ctx := testCtx(t)
	accepted := make(chan *Conn, 1)
	go func() {
		hs, peer, err := acceptHandshake(ctx, ctx, remote, to.net.cfg, false)
		if err != nil {
			_ = remote.Close()
			accepted <- nil
			return
		}
		accepted <- to.net.track(to.net.acceptedConn(remote, hs, peer), true)
	}()
	hs, err := dialHandshake(ctx, local, testApp, testNetwork, from.kp, to.kp.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	c := newConn(local, hs, from.net.cfg.Roster.peer(to.kp.Public), true, from.net.cfg.Limits, nil)
	t.Cleanup(func() { _ = c.Close() })
	if <-accepted == nil {
		t.Fatal("direct handshake failed")
	}
	return c
}

// (a) A member connected to a Node directly, over WebRTC and through a
// relay at once has every stream of all three fail, and nothing more
// accepted from any, as the revocation is granted.
func TestRevokeFailsEveryPathAtOnce(t *testing.T) {
	f := newForwardFixture(t, nil)
	ctx := testCtx(t)
	_ = f.via.Close()
	<-f.requester.Done()
	node, member := f.a, f.client
	direct := untrackedLink(t, member, node)
	path := offerBrowserRTC(ctx, t, direct)
	hs, err := dialHandshake(ctx, path, testApp, testNetwork, member.kp, node.kp.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	rtc := newConn(path, hs, member.net.cfg.Roster.peer(node.kp.Public), true, member.net.cfg.Limits, nil)
	t.Cleanup(func() { _ = rtc.Close() })
	r := relayTestServer(t, RelayConfig{})
	relayTestConnect(t, r, node.net)
	carrier, _ := relayTestConnect(t, r, member.net)
	relayed, err := member.net.dialVia(ctx, carrier, node.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	var streams []*Stream
	ends := map[*Conn]bool{}
	for _, c := range []*Conn{direct, rtc, relayed} {
		in := openTo(t, c, node.net)
		ends[in.conn] = true
		if in.conn.Peer().Relayed != (c == relayed) {
			t.Fatalf("stream came over %+v", in.conn.Peer())
		}
		streams = append(streams, in)
	}
	if len(ends) != 3 {
		t.Fatalf("streams came over %d connections, want 3", len(ends))
	}
	// And one more, queued for AcceptStream.
	queued, err := direct.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queued.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	waitRoster(t, func() bool {
		node.net.inbox.mu.Lock()
		defer node.net.inbox.mu.Unlock()
		return node.net.inbox.total == 1
	})
	revokeKey(t, node.net.cfg.Roster, member.kp.Public)
	for i, st := range streams {
		requireRefusedNow(t, []string{"direct", "WebRTC", "relayed"}[i], st)
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	if st, err := node.net.AcceptStream(done); err == nil {
		t.Fatalf("stream of a revoked member accepted: %+v", st.Peer())
	}
	requireOffline(t, node.net, member.kp.Public)
	for c := range ends {
		if !c.revoking.Load() {
			t.Fatalf("connection %+v not revoked", c.Peer())
		}
	}
}

// (b) A Write blocked on a full flow-control window fails as the
// revocation is granted, not as the connection closes.
func TestRevokeFailsAWriteBlockedOnFlowControl(t *testing.T) {
	n := syncNetworks(t)
	c, remote := revokeLink(t, n[0], n[1])
	stallSync(t, c)
	st, err := remote.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		// The member accepts nothing, so this fills the window and waits.
		_, err := st.Write(make([]byte, 2*n[1].cfg.Limits.StreamWindow))
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("write did not block: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	revokeKey(t, n[1].cfg.Roster, n[0].cfg.Keypair.Public)
	select {
	case err := <-written:
		if !refusal(err) {
			t.Fatalf("blocked write ended with %v", err)
		}
	case <-time.After(prompt):
		t.Fatal("blocked write outlived the revocation")
	}
	select {
	case <-remote.Done():
		t.Fatal("closed before its last roster sync")
	default:
	}
}

// (c) An extension's handlers reading and writing on a revoked member's
// streams fail as the revocation is granted, and the extension is handed
// nothing more of that connection.
func TestRevokeEndsExtensionStreams(t *testing.T) {
	const service = 20
	var serves, connected atomic.Int32
	serving := make(chan struct{}, 4)
	ended := make(chan error, 4)
	ext := Extension{
		Service: service,
		Serve: func(c *Conn, st *Stream) {
			serves.Add(1)
			defer st.Reset(CodeCancel)
			var mode [1]byte
			if _, err := io.ReadFull(st, mode[:]); err != nil {
				ended <- err
				return
			}
			serving <- struct{}{}
			var err error
			if mode[0] == 'r' {
				// The peer sends nothing more.
				_, err = st.Read(make([]byte, 1))
			} else {
				// The peer reads nothing: this fills the window and waits.
				_, err = st.Write(make([]byte, 2*mux.StreamWindow))
			}
			ended <- err
		},
		Connected: func(*Conn, bool) { connected.Add(1) },
	}
	n := syncNetworks(t, func(cfg *Config) { cfg.Extensions = []Extension{ext} })
	c, remote := revokeLink(t, n[0], n[1])
	stallSync(t, c)
	for _, mode := range []string{"r", "w"} {
		st, err := c.OpenExtensionStream(testCtx(t), service)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.Write([]byte(mode)); err != nil {
			t.Fatal(err)
		}
		select {
		case <-serving:
		case <-testCtx(t).Done():
			t.Fatal("extension not serving")
		}
	}
	before := connected.Load()
	revokeKey(t, n[1].cfg.Roster, n[0].cfg.Keypair.Public)
	if _, err := remote.OpenExtensionStream(testCtx(t), service); !errors.Is(err, ErrNotExtension) {
		t.Fatalf("extension stream opened to a revoked member: %v", err)
	}
	for range 2 {
		select {
		case err := <-ended:
			if !refusal(err) {
				t.Fatalf("handler ended with %v", err)
			}
		case <-time.After(prompt):
			t.Fatal("handler outlived the revocation")
		}
	}
	// The member, not yet told, opens another: it is refused before any
	// handler sees it.
	if st, err := c.OpenExtensionStream(testCtx(t), service); err == nil {
		_, _ = st.Write([]byte("r"))
		_ = st.SetReadDeadline(time.Now().Add(prompt))
		var reset *ResetError
		if _, err := st.Read(make([]byte, 1)); !errors.As(err, &reset) || !reset.Remote {
			t.Fatalf("extension stream after the revocation: %v", err)
		}
	}
	if serves.Load() != 2 || connected.Load() != before {
		t.Fatalf("extension called again: %d serves, %d connections told", serves.Load(), connected.Load()-before)
	}
}

// forwardThroughA has the fixture's Node a forward between the member and
// the other Node b, the member as requester or as target, and returns the
// two ends of the forwarded connection.
func forwardThroughA(t *testing.T, f *forwardFixture, role string) (*Conn, *Conn, error) {
	ctx := testCtx(t)
	from, via, to, at := f.client.net, f.via, f.b.kp.Public, f.b.net
	if role == "target" {
		from, via, to, at = f.b.net, f.ba, f.client.kp.Public, f.client.net
	}
	c, err := from.dialVia(ctx, via, to)
	if err != nil {
		return nil, nil, err
	}
	peer, err := acceptFrom(ctx, at, from.cfg.Keypair.Public)
	return c, peer, err
}

// (d) What a Node forwards for a revoked member fails on both legs as the
// revocation is granted, whichever end the member is.
func TestRevokeFailsForwardsThroughTheNode(t *testing.T) {
	for _, role := range []string{"requester", "target"} {
		t.Run(role, func(t *testing.T) {
			f := newForwardFixture(t, nil)
			opened := make(chan [2]*mux.Stream, 1)
			f.a.net.forward.opened = func(a, b *mux.Stream) { opened <- [2]*mux.Stream{a, b} }
			c, peer, err := forwardThroughA(t, f, role)
			if err != nil {
				t.Fatal(err)
			}
			// The Node's legs: one on its connection to the member, one on
			// its connection to the other Node.
			legs := <-opened
			revokeKey(t, f.a.net.cfg.Roster, f.client.kp.Public)
			for i, st := range legs {
				if !st.Failed() {
					t.Fatalf("forward leg %d still open", i)
				}
			}
			requireOffline(t, f.a.net, f.client.kp.Public)
			if !f.a.net.Connected(f.b.kp.Public) {
				t.Fatal("the other Node went with the member")
			}
			waitForwardClosed(t, c, peer)
		})
	}
}

// A revocation that lands while the Node sets a forward up, its second leg
// open but the forward not yet piped, fails both legs as it returns.
func TestRevokeFailsAForwardBeingSetUp(t *testing.T) {
	for _, role := range []string{"requester", "target"} {
		t.Run(role, func(t *testing.T) {
			f := newForwardFixture(t, nil)
			opened := make(chan [2]*mux.Stream, 1)
			release := make(chan struct{})
			f.a.net.forward.opened = func(a, b *mux.Stream) {
				opened <- [2]*mux.Stream{a, b}
				<-release
			}
			dialed := make(chan error, 1)
			go func() {
				_, _, err := forwardThroughA(t, f, role)
				dialed <- err
			}()
			legs := <-opened
			revokeKey(t, f.a.net.cfg.Roster, f.client.kp.Public)
			failed := [2]bool{legs[0].Failed(), legs[1].Failed()}
			close(release)
			if !failed[0] || !failed[1] {
				t.Fatalf("legs failed %v as the revocation returned", failed)
			}
			if err := <-dialed; err == nil {
				t.Fatal("forward set up after the revocation")
			}
		})
	}
}

// (e) A connection whose peer is revoked while it is being made, before or
// as the Network registers it, is never left live and admitted.
func TestRevokeDuringRegistration(t *testing.T) {
	var armed atomic.Bool
	// The hook revokes, as a Network registers a connection, the peer of
	// that connection.
	hook := func(c *Conn) {
		if armed.CompareAndSwap(true, false) {
			if err := c.net.cfg.Roster.Grant(testSigner, Grant{Kind: GrantRevoke, Noise: c.peer.Key}); err != nil {
				panic(err)
			}
		}
	}
	for _, tc := range []struct {
		name      string
		dialed    bool
		duringReg bool
		// stale has the dialed end keep the peer as the handshake ended,
		// admitted, though revoked before it registers.
		stale bool
	}{
		{"accepted, revoked during the handshake", false, false, false},
		{"dialed, revoked during the handshake", true, false, false},
		{"dialed, revoked after the handshake", true, false, true},
		{"accepted, revoked as it registers", false, true, false},
		{"dialed, revoked as it registers", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := syncNetworks(t, func(cfg *Config) { cfg.tracking = hook })
			l := handshakeLink(t, n[0], n[1])
			// self is the Network whose roster revokes the other end.
			self, other := n[1], n[0]
			if tc.dialed {
				self, other = n[0], n[1]
				l.trackAccepted()
			} else {
				stallSync(t, l.trackDialed())
			}
			if tc.duringReg {
				armed.Store(true)
			} else {
				revokeKey(t, self.cfg.Roster, other.cfg.Keypair.Public)
			}
			var c *Conn
			switch {
			case tc.stale:
				c = l.trackDialedAs(l.peer)
			case tc.dialed:
				c = l.trackDialed()
			default:
				c = l.trackAccepted()
			}
			if armed.Load() {
				t.Fatal("hook not run")
			}
			if c != nil {
				select {
				case <-c.Done():
				default:
					if !c.revoking.Load() {
						t.Fatal("connection of a revoked peer left live")
					}
				}
			}
			requireOffline(t, self, other.cfg.Keypair.Public)
		})
	}
}

// (f) A revocation that comes by Roster.Apply, whether the application's
// or roster sync's, holds as one granted here does.
func TestRevokeByApply(t *testing.T) {
	t.Run("Apply", func(t *testing.T) {
		n := syncNetworks(t)
		c, remote := revokeLink(t, n[0], n[1])
		stallSync(t, c)
		in := openTo(t, c, n[1])
		out, err := remote.OpenStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		revokeKey(t, n[2].cfg.Roster, n[0].cfg.Keypair.Public)
		if _, err := n[1].cfg.Roster.Apply(n[2].cfg.Roster.Records()); err != nil {
			t.Fatal(err)
		}
		requireRefusedNow(t, "accepted", in)
		requireRefusedNow(t, "opened", out)
		requireOffline(t, n[1], n[0].cfg.Keypair.Public)
	})
	t.Run("roster sync", func(t *testing.T) {
		n := syncNetworks(t)
		c, remote := revokeLink(t, n[0], n[1])
		stallSync(t, c)
		revokeLink(t, n[2], n[1])
		in := openTo(t, c, n[1])
		member := n[0].cfg.Keypair.Public
		checked := make(chan error, 1)
		var once atomic.Bool
		// Watchers run in the order they came, in the goroutine that
		// applied the change: this one runs after the Network's, as
		// Apply would return.
		stop, err := n[1].cfg.Roster.Watch(func() {
			if _, _, ok := n[1].cfg.Roster.Admit(member); ok || once.Swap(true) {
				return
			}
			err := refusedNow(in)
			if err == nil && (n[1].Connected(member) || n[1].Path(member).Kind != "") {
				err = errors.New("revoked member still connected")
			}
			if err == nil && !remote.revoking.Load() {
				err = errors.New("connection not revoked")
			}
			checked <- err
		})
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		revokeKey(t, n[2].cfg.Roster, member)
		select {
		case err := <-checked:
			if err != nil {
				t.Fatal(err)
			}
		case <-testCtx(t).Done():
			t.Fatal("revocation not synced")
		}
	})
}

// (g) The member is offline, and the Network's watchers told, as the
// revocation is granted, while its connection waits out the last roster
// sync.
func TestRevokeShowsTheMemberOfflineAtOnce(t *testing.T) {
	n := syncNetworks(t)
	c, remote := revokeLink(t, n[0], n[1])
	stallSync(t, c)
	member := n[0].cfg.Keypair.Public
	if !n[1].Connected(member) || len(n[1].Peers()) != 1 {
		t.Fatal("member not connected")
	}
	moved := make(chan struct{}, 1)
	n[1].mu.Lock()
	n[1].watchers[moved] = struct{}{}
	n[1].mu.Unlock()
	states := make(chan []PeerState, 1)
	watched, cancel := context.WithCancel(context.Background())
	defer cancel()
	go n[1].Watch(watched, func(p []PeerState) {
		select {
		case <-states:
		default:
		}
		states <- p
	})
	waitRoster(t, func() bool {
		select {
		case p := <-states:
			return len(p) == 1
		default:
			return false
		}
	})
	select {
	case <-moved:
	default:
	}
	revokeKey(t, n[1].cfg.Roster, member)
	select {
	case <-moved:
	default:
		t.Fatal("watchers not told")
	}
	requireOffline(t, n[1], member)
	if n[1].primary(member) != nil || n[1].carrier(member) != nil {
		t.Fatal("revoked connection still takes new streams or forwards")
	}
	select {
	case <-remote.Done():
		t.Fatal("closed before its last roster sync")
	default:
	}
	// Watch may yet hand over a call from before; the next shows it.
	deadline := time.After(prompt)
	for {
		select {
		case p := <-states:
			if len(p) == 0 {
				return
			}
		case <-deadline:
			t.Fatal("Watch still reports the member")
		}
	}
}

// (h) Revoking again, by the connection, by readmit or by granting the
// revocation again, changes nothing and tells no one.
func TestRevokeTwiceChangesNothing(t *testing.T) {
	n := syncNetworks(t)
	c, remote := revokeLink(t, n[0], n[1])
	stallSync(t, c)
	member := n[0].cfg.Keypair.Public
	in := openTo(t, c, n[1])
	moved := make(chan struct{}, 1)
	n[1].mu.Lock()
	n[1].watchers[moved] = struct{}{}
	n[1].mu.Unlock()
	grant := Grant{Kind: GrantRevoke, Noise: member}
	grantTest(t, n[1].cfg.Roster, testSigner, grant)
	select {
	case <-moved:
	default:
		t.Fatal("watchers not told")
	}
	remote.revoke()
	n[1].readmit()
	if err := n[1].cfg.Roster.Grant(testSigner, grant); err != nil {
		t.Logf("granted again: %v", err)
	}
	select {
	case <-moved:
		t.Fatal("watchers told again")
	default:
	}
	requireRefusedNow(t, "accepted", in)
	requireOffline(t, n[1], member)
	select {
	case <-remote.Done():
		t.Fatal("closed before its last roster sync")
	default:
	}
	select {
	case <-remote.Done():
	case <-time.After(rosterRevokeTimeout + time.Second):
		t.Fatal("revoked connection did not close within the bound")
	}
	remote.revoke()
	requireOffline(t, n[1], member)
}

// A dialed peer the roster never admitted, as a Node being joined, stays
// connected through roster changes, but not once the roster revokes it.
func TestRevokeEndsADialedPeerNeverAdmitted(t *testing.T) {
	n := syncNetworks(t)
	// Its roster admits n[0]; n[0]'s knows nothing of it.
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork, kp.Public, n[0].cfg.Keypair.Public), Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	l := handshakeLink(t, n[0], other)
	stallSync(t, l.trackAccepted())
	c := l.trackDialed()
	admitKey(t, n[0].cfg.Roster, Key{7})
	if c.revoking.Load() || !n[0].Connected(kp.Public) {
		t.Fatal("a roster change ended a peer never admitted")
	}
	revokeKey(t, n[0].cfg.Roster, kp.Public)
	if !c.revoking.Load() {
		t.Fatal("revoked peer left live")
	}
	requireOffline(t, n[0], kp.Public)
}

// A Grant whose revoke loses the race to one already begun, as by the
// periodic check, returns only once that one has failed the streams.
func TestRevokeWaitsForARevocationAlreadyBegun(t *testing.T) {
	n := syncNetworks(t)
	c, remote := revokeLink(t, n[0], n[1])
	stallSync(t, c)
	in := openTo(t, c, n[1])
	entered, release := make(chan struct{}), make(chan struct{})
	remote.revokeGate = func() {
		close(entered)
		<-release
	}
	go remote.revoke()
	<-entered
	granted := make(chan struct{})
	go func() {
		defer close(granted)
		grantTest(t, n[1].cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: n[0].cfg.Keypair.Public})
	}()
	select {
	case <-granted:
		t.Fatal("Grant returned before the revocation it lost to was done")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	<-granted
	requireRefusedNow(t, "accepted", in)
	requireOffline(t, n[1], n[0].cfg.Keypair.Public)
}

// An extension's Connected that revokes the peer, as on what it learns of
// the connection, tells no later extension of it.
func TestRevokeInConnectedTellsNoFurtherExtension(t *testing.T) {
	var armed atomic.Bool
	var later atomic.Int32
	serve := func(c *Conn, st *Stream) { st.Reset(CodeCancel) }
	exts := []Extension{
		{Service: 20, Serve: serve, Connected: func(c *Conn, dialer bool) {
			if !dialer && armed.CompareAndSwap(true, false) {
				if err := c.net.cfg.Roster.Grant(testSigner, Grant{Kind: GrantRevoke, Noise: c.peer.Key}); err != nil {
					panic(err)
				}
			}
		}},
		{Service: 21, Serve: serve, Connected: func(c *Conn, dialer bool) {
			if !dialer {
				later.Add(1)
			}
		}},
	}
	n := syncNetworks(t, func(cfg *Config) { cfg.Extensions = exts })
	armed.Store(true)
	c, remote := revokeLink(t, n[0], n[1])
	stallSync(t, c)
	if armed.Load() || !remote.revoking.Load() {
		t.Fatal("Connected did not revoke")
	}
	if later.Load() != 0 {
		t.Fatal("an extension was told of a connection revoked before")
	}
	requireOffline(t, n[1], n[0].cfg.Keypair.Public)
}

// A stream whose dispatch waits on its extension's Connected, as for a
// peer admitted only after it connected, is not served once a revocation
// lands meanwhile.
func TestRevokeWhileAnExtensionDispatchWaits(t *testing.T) {
	const service = 20
	var serves atomic.Int32
	var waitFor atomic.Pointer[Key]
	entered, release := make(chan struct{}), make(chan struct{})
	ext := Extension{
		Service: service,
		Serve: func(c *Conn, st *Stream) {
			serves.Add(1)
			st.Reset(CodeCancel)
		},
		Connected: func(c *Conn, dialer bool) {
			if k := waitFor.Load(); k != nil && *k == c.peer.Key {
				close(entered)
				<-release
			}
		},
	}
	n := syncNetworks(t, func(cfg *Config) { cfg.Extensions = []Extension{ext} })
	// Its roster admits n[0]; n[0]'s admits it only once connected.
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork, kp.Public, n[0].cfg.Keypair.Public), Passive: true, Extensions: []Extension{ext}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	l := handshakeLink(t, n[0], other)
	theirs := l.trackAccepted()
	stallSync(t, theirs)
	c := l.trackDialed()
	admitKey(t, n[0].cfg.Roster, kp.Public)
	waitFor.Store(&kp.Public)
	st, err := theirs.OpenExtensionStream(testCtx(t), service)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-testCtx(t).Done():
		t.Fatal("dispatch did not tell the extension")
	}
	revokeKey(t, n[0].cfg.Roster, kp.Public)
	if !c.revoking.Load() {
		t.Fatal("connection not revoked")
	}
	close(release)
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	var reset *ResetError
	if _, err := st.Read(make([]byte, 1)); !errors.As(err, &reset) || !reset.Remote {
		t.Fatalf("stream dispatched during the revocation: %v", err)
	}
	// The dispatch has ended, Serve or not.
	waitRoster(t, func() bool { return c.extensionStreams.Load() == 0 })
	if serves.Load() != 0 {
		t.Fatal("Serve started after the revocation returned")
	}
}
