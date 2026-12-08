package keywire

import (
	"context"
	"encoding/hex"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// pathTarget is a Network and the key of an owner Node in its roster,
// to which tests make connections of their own (latencyConn).
func pathTarget(t *testing.T) (*Network, Key) {
	t.Helper()
	n := newForwardDevice(t).net
	key := Key{4}
	signer := NewSigner([32]byte{4})
	grantTest(t, n.cfg.Roster, testSigner, Grant{Kind: GrantOwnerAdd, Signing: signer.Public(), Noise: key, Node: NodeID{4}, Name: "Target"})
	return n, key
}

func viaKey(b byte) string {
	k := Key{b}
	return hex.EncodeToString(k[:])
}

// uniform returns delays drawn evenly from lo to hi, the same ones on
// every run.
func uniform(seed uint64, lo, hi time.Duration) func() time.Duration {
	r := rand.New(rand.NewPCG(seed, seed))
	return func() time.Duration { return lo + time.Duration(r.Int64N(int64(hi-lo)+1)) }
}

// primaryChanges counts how often new streams to key move in d, sampling
// each second, and returns the connection they take at the end.
func primaryChanges(n *Network, key Key, d time.Duration) (int, *Conn) {
	last := n.primary(key)
	changes := 0
	for range int(d / time.Second) {
		time.Sleep(time.Second)
		synctest.Wait()
		if p := n.primary(key); p != last {
			changes, last = changes+1, p
		}
	}
	return changes, last
}

func TestPathMovesToAClearlyFasterForwardedPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := pathTarget(t)
		direct, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, 150*time.Millisecond, "")
		n.track(direct, false)
		settleLatency(150 * time.Millisecond)
		// A stream opened before the move, which must carry on.
		before, err := n.OpenStream(t.Context(), key)
		if err != nil || before.conn != direct {
			t.Fatalf("first stream: %v", err)
		}
		forwarded, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, 20*time.Millisecond, viaKey(9))
		n.track(forwarded, false)
		settleLatency(150 * time.Millisecond)
		if forwarded.sess.GoingAway() {
			t.Fatal("a forwarded path to a peer in use was retired")
		}
		if n.primary(key) != direct {
			t.Fatal("new streams moved before the paths were measured")
		}
		changes, last := primaryChanges(n, key, 40*time.Second)
		if changes != 1 || last != forwarded || n.Path(key).Kind != "forwarded" {
			t.Fatalf("%d moves, to %+v", changes, n.Path(key))
		}
		if direct.sess.GoingAway() || direct.Err() != nil {
			t.Fatal("the direct path was retired")
		}
		if _, err := before.Write([]byte("still here")); err != nil {
			t.Fatalf("the stream opened before the move: %v", err)
		}
		after, err := n.OpenStream(t.Context(), key)
		if err != nil || after.conn != forwarded {
			t.Fatalf("a new stream did not take the faster path: %v", err)
		}
		before.Reset(CodeCancel)
		after.Reset(CodeCancel)
	})
}

func TestPathStaysWithinThresholds(t *testing.T) {
	for _, tc := range []struct {
		name              string
		direct, forwarded time.Duration
	}{
		// 50 ms faster, but only 25%.
		{"under 30 percent", 200 * time.Millisecond, 150 * time.Millisecond},
		// 45% faster, but only by 18 ms.
		{"under 20 ms", 40 * time.Millisecond, 22 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, key := pathTarget(t)
				n.pathUsed(key)
				direct, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, tc.direct, "")
				n.track(direct, false)
				forwarded, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, tc.forwarded, viaKey(9))
				n.track(forwarded, false)
				changes, last := primaryChanges(n, key, time.Minute)
				if changes != 0 || last != direct {
					t.Fatalf("%d moves, to %+v", changes, n.Path(key))
				}
				// Neither faster nor carrying anything, the alternate
				// was let go.
				if !forwarded.sess.GoingAway() && forwarded.Err() == nil {
					t.Fatal("an idle alternate was kept")
				}
			})
		})
	}
}

func TestPathJitterDoesNotFlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := pathTarget(t)
		n.pathUsed(key)
		direct, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, 100*time.Millisecond, "")
		n.track(direct, false)
		// As fast on average, each sample up to 25% either way; and for 8 s
		// in every 40, much faster: for less than the window.
		start := time.Now()
		jitter := uniform(1, 75*time.Millisecond, 125*time.Millisecond)
		forwarded, _ := latencyConnWith(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, func() time.Duration {
			if phase := time.Since(start) % (40 * time.Second); phase >= 30*time.Second && phase < 38*time.Second {
				return 20 * time.Millisecond
			}
			return jitter()
		}, viaKey(9))
		n.track(forwarded, false)
		// A stream holds the alternate, as a peer using it would.
		hold, err := forwarded.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if changes, _ := primaryChanges(n, key, 3*time.Minute); changes != 0 {
			t.Fatalf("new streams moved %d times", changes)
		}
		hold.Reset(CodeCancel)
	})
}

func TestPathJitterMovesOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := pathTarget(t)
		n.pathUsed(key)
		direct, _ := latencyConnWith(t, n, Peer{Key: key, Role: RoleOwner}, uniform(2, 70*time.Millisecond, 130*time.Millisecond), "")
		n.track(direct, false)
		// Much faster, but one record in seven is held up behind others.
		r := rand.New(rand.NewPCG(3, 3))
		forwarded, _ := latencyConnWith(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, func() time.Duration {
			if r.IntN(7) == 0 {
				return 400 * time.Millisecond
			}
			return 20 * time.Millisecond
		}, viaKey(9))
		n.track(forwarded, false)
		hold, err := forwarded.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		changes, last := primaryChanges(n, key, 3*time.Minute)
		if changes != 1 || last != forwarded {
			t.Fatalf("%d moves, ending on the forwarded path %v", changes, last == forwarded)
		}
		hold.Reset(CodeCancel)
	})
}

// The chosen alternate stays when more are made: it counts among the
// alternates, and is the last of them retired.
func TestPathChosenAlternateOutlastsNewOnes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := pathTarget(t)
		n.pathUsed(key)
		direct, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, 150*time.Millisecond, "")
		n.track(direct, false)
		chosen, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, 20*time.Millisecond, viaKey(9))
		n.track(chosen, false)
		if _, last := primaryChanges(n, key, 30*time.Second); last != chosen {
			t.Fatal("did not move to the faster path")
		}
		n.pathUsed(key)
		var later []*Conn
		for i := range 2 {
			c, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, 30*time.Millisecond, viaKey(byte(10+i)))
			n.track(c, false)
			later = append(later, c)
			settleLatency(30 * time.Millisecond)
		}
		if chosen.sess.GoingAway() || chosen.Err() != nil || n.primary(key) != chosen {
			t.Fatal("the chosen alternate was retired")
		}
		if !later[0].sess.GoingAway() || later[1].sess.GoingAway() {
			t.Fatal("not the oldest of the others retired")
		}
	})
}

// Past PeerConns, connections carrying nothing are closed first, and the
// best and the one new streams take last, however old.
func TestPathCapKeepsTheBusyBest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := pathTarget(t)
		direct, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, time.Millisecond, "")
		n.track(direct, false)
		st, err := direct.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var others []*Conn
		for i := range n.cfg.Limits.PeerConns {
			c, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, time.Millisecond, viaKey(byte(10+i)))
			c.dialer = false // the peer's, so that nothing retires them
			n.track(c, true)
			others = append(others, c)
			settleLatency(time.Millisecond)
		}
		if direct.Err() != nil {
			t.Fatal("the best connection, carrying a stream, was closed")
		}
		if others[0].Err() == nil {
			t.Fatal("the oldest idle connection was kept")
		}
		st.Reset(CodeCancel)
	})
}

func TestPathChoiceLapsesWhenUnused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n, key := pathTarget(t)
		n.pathUsed(key)
		direct, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner}, 150*time.Millisecond, "")
		n.track(direct, false)
		forwarded, _ := latencyConn(t, n, Peer{Key: key, Role: RoleOwner, Forwarded: true}, 20*time.Millisecond, viaKey(9))
		n.track(forwarded, false)
		if _, last := primaryChanges(n, key, 30*time.Second); last != forwarded {
			t.Fatal("did not move to the faster path")
		}
		// Nothing opened since: the choice lapses, and the alternate
		// carrying nothing is let go.
		time.Sleep(inUseFor + time.Minute)
		synctest.Wait()
		if n.primary(key) != direct || !forwarded.sess.GoingAway() && forwarded.Err() == nil {
			t.Fatal("the alternate of a peer no longer in use was kept")
		}
	})
}

func TestPathRTTConfig(t *testing.T) {
	d := DefaultPathRTT()
	var zero PathRTT
	if err := zero.normalize(8); err != nil || zero != d {
		t.Fatalf("zero took %+v: %v", zero, err)
	}
	for _, bad := range []PathRTT{
		{Alternates: -1}, {MinGain: -1}, {MinPercent: -1}, {Window: -1},
		{Alternates: 5}, {Alternates: 3}, {MinPercent: 91}, {Window: time.Second},
	} {
		if err := bad.normalize(8); err == nil {
			t.Fatalf("%+v taken", bad)
		}
	}
	// Both ends' alternates, the best and two going away fit PeerConns.
	if err := (&PathRTT{Alternates: 3}).normalize(9); err != nil {
		t.Fatal(err)
	}
	if !d.faster(70*time.Millisecond, 100*time.Millisecond) || d.faster(71*time.Millisecond, 100*time.Millisecond) || d.faster(20*time.Millisecond, 39*time.Millisecond) || !d.faster(20*time.Millisecond, 40*time.Millisecond) {
		t.Fatal("thresholds")
	}
}

// delayedPath delays each message it sends.
type delayedPath struct {
	msgPath
	delay  time.Duration
	closed chan struct{}
	once   sync.Once
}

func newDelayedPath(p msgPath, delay time.Duration) *delayedPath {
	return &delayedPath{msgPath: p, delay: delay, closed: make(chan struct{})}
}

func (p *delayedPath) Write(ctx context.Context, b []byte) error {
	select {
	case <-time.After(p.delay):
	case <-p.closed:
		return io.ErrClosedPipe
	case <-ctx.Done():
		return ctx.Err()
	}
	return p.msgPath.Write(ctx, b)
}

func (p *delayedPath) Close() error {
	p.once.Do(func() { close(p.closed) })
	return p.msgPath.Close()
}

// connectPath connects from to to over an in-memory path delaying each
// message by delay, both devices stating their features.
func connectPath(t *testing.T, from, to *device, delay time.Duration) (*Conn, *Conn) {
	t.Helper()
	a, b := net.Pipe()
	local, remote := newDelayedPath(newFramedStream(a), delay), newDelayedPath(newFramedStream(b), delay)
	t.Cleanup(func() { _ = local.Close(); _ = remote.Close() })
	ctx := t.Context()
	accepted := make(chan *Conn, 1)
	go func() {
		hs, peer, err := acceptHandshake(ctx, ctx, remote, to.net.cfg, false)
		if err != nil {
			_ = remote.Close()
			accepted <- nil
			return
		}
		accepted <- to.net.track(newConn(remote, hs, peer, false, to.net.cfg.Limits, to.net.cfg.Roster, to.net.setupConn), true)
	}()
	hs, err := dialHandshake(ctx, local, testApp, testNetwork, from.kp, to.kp.Public, nil, from.net.cfg.features())
	if err != nil {
		t.Fatal(err)
	}
	c := from.net.track(newConn(local, hs, from.net.cfg.Roster.peer(to.kp.Public), true, from.net.cfg.Limits, from.net.cfg.Roster, from.net.setupConn), false)
	peer := <-accepted
	if peer == nil {
		t.Fatal("handshake failed")
	}
	return c, peer
}

// pathNodes are three owner Nodes: 0 reaches 1 directly over a slow path,
// and through 2 over fast ones. configure changes each one's Config.
func pathNodes(t *testing.T, configure func(i int, cfg *Config)) (d []*device, direct, directIn *Conn) {
	t.Helper()
	d = make([]*device, 3)
	r := networkRoster(t, testNetwork)
	for i := range d {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: nodeTestSigner(i).Public(), Noise: kp.Public, Node: NodeID{byte(i + 1)}, Name: "Node"})
		cfg := Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: r, Passive: true}
		if configure != nil {
			configure(i, &cfg)
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		d[i] = &device{kp: kp, net: n}
	}
	connectPath(t, d[0], d[2], time.Millisecond)
	connectPath(t, d[2], d[1], time.Millisecond)
	direct, directIn = connectPath(t, d[0], d[1], 100*time.Millisecond)
	return d, direct, directIn
}

// peerConns are n's live connections to key.
func peerConns(n *Network, key Key) []*Conn {
	n.mu.Lock()
	defer n.mu.Unlock()
	var all []*Conn
	for c := range n.conns {
		if c.peer.Key == key && n.peerConnLocked(c) {
			all = append(all, c)
		}
	}
	return all
}

func TestPathBringsUpAFasterForwardedPath(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, direct, directIn := pathNodes(t, nil)
		a, b := d[0].net, d[1].net
		ctx := t.Context()
		before, err := a.OpenStream(ctx, d[1].kp.Public)
		if err != nil || before.conn != direct {
			t.Fatalf("first stream: %v", err)
		}
		if _, err := before.Write([]byte("before")); err != nil {
			t.Fatal(err)
		}
		in, err := b.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Kept in use, the peer is measured, looked for through the other
		// Node, and new streams move to the faster path found.
		var forwarded *Conn
		for range 60 {
			time.Sleep(time.Second)
			synctest.Wait()
			if p := a.primary(d[1].kp.Public); p != direct {
				forwarded = p
				break
			}
		}
		if forwarded == nil || !forwarded.peer.Forwarded || a.Path(d[1].kp.Public).Kind != "forwarded" {
			t.Fatalf("new streams stayed on %+v", a.Path(d[1].kp.Public))
		}
		// Each end's primary is its own choice; the others are extra paths.
		if !forwarded.Primary() || direct.Primary() || !directIn.Primary() {
			t.Fatal("Primary does not follow the choice")
		}
		// Both ends keep both connections; the peer, which opened nothing,
		// still sends on its best.
		if direct.sess.GoingAway() || directIn.sess.GoingAway() || forwarded.sess.GoingAway() {
			t.Fatal("a connection was retired")
		}
		if b.primary(d[0].kp.Public) != directIn {
			t.Fatal("the peer moved without measuring")
		}
		for _, c := range peerConns(b, d[0].kp.Public) {
			if c != directIn && c.sess.GoingAway() {
				t.Fatal("the peer retired the alternate")
			}
		}
		// The stream opened before carries on over the slow path.
		if _, err := before.Write([]byte(" and after")); err != nil {
			t.Fatal(err)
		}
		_ = before.CloseWrite()
		got, err := io.ReadAll(in)
		if err != nil || string(got) != "before and after" {
			t.Fatalf("read %q: %v", got, err)
		}
		after, err := a.OpenStream(ctx, d[1].kp.Public)
		if err != nil || after.conn != forwarded {
			t.Fatalf("a new stream: %v", err)
		}
		after.Reset(CodeCancel)
		before.Reset(CodeCancel)
		in.Reset(CodeCancel)
	})
}

// A peer stating no measured paths feature, as one older than it, is
// reached as before: nothing is brought up beside the best path, and a
// forwarded connection below it is retired by both ends.
func TestPathWithAPeerWithoutTheFeature(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var forwards atomic.Int32
		d, direct, directIn := pathNodes(t, func(i int, cfg *Config) {
			cfg.PathRTT.Disabled = i == 1
			if i == 0 {
				cfg.tracking = func(c *Conn) {
					if c.peer.Forwarded {
						forwards.Add(1)
					}
				}
			}
		})
		a := d[0].net
		ctx := t.Context()
		st, err := a.OpenStream(ctx, d[1].kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		if direct.features&featureAlternates != 0 {
			t.Fatal("the feature was negotiated with a peer that did not state it")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if forwards.Load() != 0 {
			t.Fatal("a forwarded path was brought up")
		}
		via := a.carrier(d[2].kp.Public)
		forwarded, err := a.dialVia(ctx, via, d[1].kp.Public)
		if err != nil {
			t.Fatal(err)
		}
		settleLatency(100 * time.Millisecond)
		if !forwarded.sess.GoingAway() && forwarded.Err() == nil {
			t.Fatal("a forwarded connection below the best stayed")
		}
		if a.primary(d[1].kp.Public) != direct || directIn.sess.GoingAway() {
			t.Fatal("the best connection moved")
		}
		st.Reset(CodeCancel)
	})
}

// TestPathProbeOverhead measures what measuring costs a peer reached over
// two paths: on a member's connections, pinged every 15 s when idle, one
// more PING and PONG on each path every 2 s.
func TestPathProbeOverhead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		n := newForwardDevice(t).net
		key := Key{6}
		admitKey(t, n.cfg.Roster, key)
		n.pathUsed(key)
		var records [2]atomic.Int64
		count := func(i int) func() time.Duration {
			return func() time.Duration { records[i].Add(1); return 10 * time.Millisecond }
		}
		direct, _ := latencyConnWith(t, n, Peer{Key: key, Role: RoleMember}, count(0), "")
		n.track(direct, false)
		forwarded, _ := latencyConnWith(t, n, Peer{Key: key, Role: RoleMember, Forwarded: true}, count(1), viaKey(9))
		n.track(forwarded, false)
		hold, err := forwarded.OpenStream(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		start := [2]int64{records[0].Load(), records[1].Load()}
		const span = 10 * time.Minute
		// Kept in use throughout.
		for range int(span / time.Minute) {
			n.pathUsed(key)
			time.Sleep(time.Minute)
		}
		synctest.Wait()
		// From the peer: a PONG every 2 s, its own keepalive PING every
		// 15 s, and little else. Each is one record of 10 bytes of frame,
		// 26 with the Noise tag: about 16 bytes a second each way.
		for i, name := range []string{"direct", "forwarded"} {
			perMinute := float64(records[i].Load()-start[i]) / span.Minutes()
			t.Logf("%s path: %.1f records a minute from the peer", name, perMinute)
			if perMinute > 40 {
				t.Fatalf("%s path: %.1f records a minute", name, perMinute)
			}
		}
		// No longer in use, the peer is pinged as any other: its own
		// keepalive every 15 s, ours as often, and nothing more.
		time.Sleep(inUseFor)
		synctest.Wait()
		start = [2]int64{records[0].Load(), records[1].Load()}
		time.Sleep(span)
		synctest.Wait()
		for i, name := range []string{"direct", "forwarded"} {
			if perMinute := float64(records[i].Load()-start[i]) / span.Minutes(); perMinute > 9 {
				t.Fatalf("%s path, not in use: %.1f records a minute", name, perMinute)
			}
		}
		hold.Reset(CodeCancel)
	})
}
