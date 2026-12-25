package keywire

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// memberMesh is two owner Nodes x and y and two members a and b, all with
// the same roster, none yet connected. The Nodes are passive, and so are
// the members unless connected; connected members take options, if given.
type memberMesh struct {
	x, y, a, b *device
}

func newMemberMesh(t *testing.T, connected bool, options ...*peerOptions) *memberMesh {
	t.Helper()
	m := &memberMesh{}
	r := networkRoster(t, testNetwork)
	keys := make([]Keypair, 4)
	for i := range keys {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = kp
	}
	for i, kp := range keys[:2] {
		grantTest(t, r, testSigner, Grant{Kind: GrantOwnerAdd, Signing: NewSigner([32]byte{byte(140 + i)}).Public(), Noise: kp.Public, Name: "Node"})
	}
	for _, kp := range keys[2:] {
		admitKey(t, r, kp.Public)
	}
	devices := make([]*device, 4)
	for i, kp := range keys {
		roster := networkRoster(t, testNetwork)
		if _, err := roster.Apply(r.Records()); err != nil {
			t.Fatal(err)
		}
		cfg := Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: roster, Limits: DefaultLimits(), Passive: !connected || i < 2}
		if len(options) > 0 {
			cfg.peerOptions = options[0]
		}
		n, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		devices[i] = &device{kp: kp, net: n}
	}
	m.x, m.y, m.a, m.b = devices[0], devices[1], devices[2], devices[3]
	return m
}

// echoAll echoes every stream d accepts until the test ends.
func echoAll(t *testing.T, d *device) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		for {
			st, err := d.net.AcceptStream(ctx)
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(st, st)
				_ = st.CloseWrite()
			}()
		}
	}()
}

// echoes checks that a stream from one to the device with key comes back.
func echoes(t *testing.T, from *device, key Key) *Stream {
	t.Helper()
	st, err := from.net.OpenStream(testCtx(t), key)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("to a device by its key")
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = st.CloseWrite()
	got, err := io.ReadAll(st)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("echo %q: %v", got, err)
	}
	return st
}

func TestMemberDialsMemberThroughANode(t *testing.T) {
	for _, dir := range []string{"a to b", "b to a"} {
		t.Run(dir, func(t *testing.T) {
			m := newMemberMesh(t, false)
			connectForwardTest(t, m.a, m.x)
			connectForwardTest(t, m.b, m.x)
			from, to := m.a, m.b
			if dir == "b to a" {
				from, to = m.b, m.a
			}
			echoAll(t, to)
			st := echoes(t, from, to.kp.Public)
			path := from.net.Path(to.kp.Public)
			if p := st.Peer(); !p.Forwarded || p.Relayed || p.Role != RoleMember || path.Kind != "forwarded" || path.Via != m.x.kp.Public.String() {
				t.Fatalf("path %+v, peer %+v", path, p)
			}
			if got := to.net.Path(from.kp.Public); got.Kind != "forwarded" || got.Via != m.x.kp.Public.String() {
				t.Fatalf("target's path %+v", got)
			}
		})
	}
}

func TestNodeDialsMemberThroughAnotherNode(t *testing.T) {
	m := newMemberMesh(t, false)
	connectForwardTest(t, m.y, m.x)
	connectForwardTest(t, m.b, m.x)
	echoAll(t, m.b)
	st := echoes(t, m.y, m.b.kp.Public)
	if p := st.Peer(); !p.Forwarded || p.Role != RoleMember {
		t.Fatalf("peer %+v", p)
	}
	// And the member reaches the other Node back over the same connection.
	echoAll(t, m.y)
	if st := echoes(t, m.b, m.y.kp.Public); !st.Peer().Forwarded {
		t.Fatal("member took another path")
	}
}

// A member is reached through whichever Node holds it: the dialer asks
// every Node it is connected to.
func TestMemberDialAsksEveryNode(t *testing.T) {
	m := newMemberMesh(t, false)
	connectForwardTest(t, m.a, m.x)
	connectForwardTest(t, m.a, m.y)
	connectForwardTest(t, m.b, m.y)
	echoAll(t, m.b)
	echoes(t, m.a, m.b.kp.Public)
	if got := m.a.net.Path(m.b.kp.Public); got.Via != m.y.kp.Public.String() {
		t.Fatalf("went via %s", got.Via)
	}
	waitForwardIdle(t, m.x.net)
}

func TestMemberDialUnreachable(t *testing.T) {
	t.Run("connected to no Node", func(t *testing.T) {
		m := newMemberMesh(t, false)
		connectForwardTest(t, m.b, m.x)
		if _, err := m.a.net.OpenStream(testCtx(t), m.b.kp.Public); !errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
	})
	t.Run("no Node holds the member", func(t *testing.T) {
		m := newMemberMesh(t, false)
		connectForwardTest(t, m.a, m.x)
		connectForwardTest(t, m.a, m.y)
		if _, err := m.a.net.OpenStream(testCtx(t), m.b.kp.Public); !errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
	})
	t.Run("not admitted", func(t *testing.T) {
		m := newMemberMesh(t, false)
		connectForwardTest(t, m.a, m.x)
		if _, err := m.a.net.OpenStream(testCtx(t), Key{9}); !errors.Is(err, ErrUnreachable) {
			t.Fatal(err)
		}
		via := m.a.net.carrier(m.x.kp.Public)
		rawForward(t, via, Key{9}, wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED)
		rawForward(t, via, m.a.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_NOT_ADMITTED)
	})
	t.Run("revoked at the Node", func(t *testing.T) {
		m := newMemberMesh(t, false)
		ax, _ := connectForwardTest(t, m.a, m.x)
		connectForwardTest(t, m.b, m.x)
		// a would learn of the revocation from x's roster, at connect or
		// as it changes, and refuse b itself: a must still ask x.
		holdRosterSync(t, ax)
		grantTest(t, m.x.net.cfg.Roster, testSigner, Grant{Kind: GrantRevoke, Noise: m.b.kp.Public})
		_, err := m.a.net.OpenStream(testCtx(t), m.b.kp.Public)
		if !errors.Is(err, ErrUnreachable) || !errors.Is(err, ErrNotAdmitted) {
			t.Fatal(err)
		}
	})
}

func TestMemberForwardRefusals(t *testing.T) {
	t.Run("a member forwards nothing", func(t *testing.T) {
		m := newMemberMesh(t, false)
		ab, _ := connectForwardTest(t, m.a, m.b)
		rawForward(t, ab, m.x.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_REFUSED)
	})
	t.Run("a forwarded connection asks no forward", func(t *testing.T) {
		m := newMemberMesh(t, false)
		connectForwardTest(t, m.a, m.x)
		connectForwardTest(t, m.b, m.x)
		connectForwardTest(t, m.y, m.b)
		echoAll(t, m.b)
		st := echoes(t, m.a, m.b.kp.Public)
		rawForward(t, st.conn, m.y.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_REFUSED)
	})
	t.Run("a Node-forwarded connection carries no forward", func(t *testing.T) {
		m := newMemberMesh(t, false)
		// x holds b only through y.
		connectForwardTest(t, m.x, m.y)
		connectForwardTest(t, m.b, m.y)
		echoAll(t, m.b)
		if st := echoes(t, m.x, m.b.kp.Public); !st.Peer().Forwarded {
			t.Fatal("x reached b directly")
		}
		connectForwardTest(t, m.a, m.x)
		rawForward(t, m.a.net.carrier(m.x.kp.Public), m.b.kp.Public, wirepb.ForwardStatus_FORWARD_STATUS_UNREACHABLE)
	})
	t.Run("a member takes service 3 from Nodes alone", func(t *testing.T) {
		m := newMemberMesh(t, false)
		ab, _ := connectForwardTest(t, m.a, m.b)
		st, err := ab.openServiceStream(testCtx(t), 3)
		if err != nil {
			t.Fatal(err)
		}
		expectForwardReset(t, st)
	})
	t.Run("a member takes service 3 over no Node-forwarded connection", func(t *testing.T) {
		m := newMemberMesh(t, false)
		connectForwardTest(t, m.y, m.x)
		connectForwardTest(t, m.b, m.x)
		echoAll(t, m.b)
		st := echoes(t, m.y, m.b.kp.Public)
		inner, err := st.conn.openServiceStream(testCtx(t), 3)
		if err != nil {
			t.Fatal(err)
		}
		expectForwardReset(t, inner)
	})
	t.Run("a member takes no guest from a Node", func(t *testing.T) {
		m := newMemberMesh(t, false)
		xb, _ := connectForwardTest(t, m.x, m.b)
		st, err := xb.openServiceStream(testCtx(t), 3)
		if err != nil {
			t.Fatal(err)
		}
		msg := make([]byte, 96)
		msg[0], msg[1] = wireVersion, patternGuest
		if err := newFramedStream(st).Write(testCtx(t), msg); err != nil {
			t.Fatal(err)
		}
		expectForwardReset(t, st)
	})
}

// A member takes at most forwardedPerConn forwarded connections at once
// on each connection to a Node.
func TestMemberForwardedLimit(t *testing.T) {
	m := newMemberMesh(t, false)
	xb, _ := connectForwardTest(t, m.x, m.b)
	var held []*mux.Stream
	for range forwardedPerConn {
		st, err := xb.openServiceStream(testCtx(t), 3)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, st)
	}
	// Each held stream has been taken once the next is refused.
	st, err := xb.openServiceStream(testCtx(t), 3)
	if err != nil {
		t.Fatal(err)
	}
	expectForwardReset(t, st)
	for _, st := range held {
		st.Reset(CodeCancel)
	}
}

// waitLong polls condition for up to 30 s.
func waitLong(t *testing.T, what string, condition func() bool) {
	t.Helper()
	waitUntil(t, what, 30*time.Second, condition)
}

// waitUntil polls condition for up to d.
func waitUntil(t *testing.T, what string, d time.Duration, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Two members connected through a Node move to a peer-to-peer path, which
// the one with the lower key offers, and the forwarded connection goes
// away on both ends: kept as an alternate while measured, it is let go
// once found no faster (PathRTT).
func TestMembersUpgradeToPeerToPeer(t *testing.T) {
	m := newMemberMesh(t, true)
	connectForwardTest(t, m.a, m.x)
	connectForwardTest(t, m.b, m.x)
	echoAll(t, m.b)
	st := echoes(t, m.a, m.b.kp.Public)
	forwarded := st.conn
	for _, side := range []struct{ from, to *device }{{m.a, m.b}, {m.b, m.a}} {
		waitLong(t, "no peer-to-peer path", func() bool { return side.from.net.Path(side.to.kp.Public).Kind == "direct" })
	}
	waitUntil(t, "the forwarded connection stayed", DefaultPathRTT().Window+alternateIdle+30*time.Second, func() bool {
		select {
		case <-forwarded.Done():
			return true
		default:
			return false
		}
	})
	echoAll(t, m.a)
	echoes(t, m.b, m.a.kp.Public)
	waitForwardIdle(t, m.x.net)
}

// An offer outlives the forwarded connection it was made over: the peer
// retires that connection as soon as it holds the new one, which may be
// before this side has read its last handshake message there.
func TestMemberOfferOutlivesItsForwardedConnection(t *testing.T) {
	alive := make(chan bool, 1)
	m := newMemberMesh(t, true, &peerOptions{now: time.Now, random: func() float64 { return 0.5 }, rtc: func(ctx context.Context, via *Conn) (*Conn, error) {
		_ = via.Close()
		select {
		case <-ctx.Done():
			alive <- false
		case <-time.After(100 * time.Millisecond):
			alive <- true
		}
		return nil, errors.New("synthetic offer")
	}})
	connectForwardTest(t, m.a, m.x)
	connectForwardTest(t, m.b, m.x)
	echoAll(t, m.b)
	echoes(t, m.a, m.b.kp.Public)
	select {
	case ok := <-alive:
		if !ok {
			t.Fatal("the offer ended with the forwarded connection")
		}
	case <-testCtx(t).Done():
		t.Fatal("no offer")
	}
}

func TestOfferRule(t *testing.T) {
	m := newMemberMesh(t, false)
	low, high := m.a, m.b
	if string(high.kp.Public[:]) < string(low.kp.Public[:]) {
		low, high = high, low
	}
	if !low.net.offersRTC(high.kp.Public) || high.net.offersRTC(low.kp.Public) {
		t.Fatal("of two members the lower key offers")
	}
	if !m.a.net.offersRTC(m.x.kp.Public) || m.x.net.offersRTC(m.a.kp.Public) {
		t.Fatal("a member offers to a Node")
	}
	if m.x.net.offersRTC(m.y.kp.Public) == m.y.net.offersRTC(m.x.kp.Public) {
		t.Fatal("of two Nodes one offers")
	}
}

func TestMemberDialRetainsAlternativesUntilAHandshakeSucceeds(t *testing.T) {
	m := newMemberMesh(t, false)
	_, first := connectForwardTest(t, m.a, m.x)
	_, next := connectForwardTest(t, m.a, m.y)
	connectForwardTest(t, m.b, m.y)
	failed := make(chan struct{})
	first.registerService(2, func(st *mux.Stream) {
		go func() {
			var target [32]byte
			if _, err := io.ReadFull(st, target[:]); err != nil {
				st.Reset(CodeCancel)
				return
			}
			if _, err := st.Write([]byte{byte(wirepb.ForwardStatus_FORWARD_STATUS_OK)}); err != nil {
				st.Reset(CodeCancel)
				return
			}
			var head [1]byte
			_, _ = io.ReadFull(st, head[:])
			st.Reset(CodeCancel)
			close(failed)
		}()
	})
	next.registerService(2, func(st *mux.Stream) {
		go func() { <-failed; m.y.net.serveForward(next, st) }()
	})
	echoAll(t, m.b)
	echoes(t, m.a, m.b.kp.Public)
	if got := m.a.net.Path(m.b.kp.Public); got.Via != m.y.kp.Public.String() {
		t.Fatalf("fallback went via %s", got.Via)
	}
}
