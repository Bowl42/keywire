package keywire

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
)

func TestOpenStreamDialsOnceForEveryCaller(t *testing.T) {
	d := nodeDevices(t, 2)
	serveNodeTest(t, d[1])
	grantTest(t, d[0].net.cfg.Roster, nodeTestSigner(1), Grant{Kind: GrantNode, Name: "Node", Endpoints: []string{d[1].url}})
	const callers = 8
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			st, err := d[0].net.OpenStream(testCtx(t), d[1].kp.Public)
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = st.Write([]byte{1})
		})
	}
	for range callers {
		st, err := d[1].net.AcceptStream(testCtx(t))
		if err != nil {
			t.Fatal(err)
		}
		if st.Peer().Key != d[0].kp.Public {
			t.Fatal("stream from another peer")
		}
		if _, err := io.ReadFull(st, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	d[0].net.mu.Lock()
	conns := len(d[0].net.conns)
	d[0].net.mu.Unlock()
	if conns != 1 {
		t.Fatalf("%d connections for %d callers, want 1", conns, callers)
	}
}

// A member no Node holds is unreachable to the only Node.
func TestOpenStreamToAMemberNeedsANodeHoldingIt(t *testing.T) {
	d := nodeDevices(t, 1)
	member, _ := GenerateKeypair()
	admitKey(t, d[0].net.cfg.Roster, member.Public)
	if _, err := d[0].net.OpenStream(testCtx(t), member.Public); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("opened a stream to a member no Node holds: %v", err)
	}
	if _, err := d[0].net.OpenStream(testCtx(t), d[0].kp.Public); err != ErrSelf {
		t.Fatalf("stream to self: %v", err)
	}
}

func TestWatchFollowsPeers(t *testing.T) {
	d := nodeDevices(t, 2)
	serveNodeTest(t, d[1])
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	states := make(chan []PeerState, 16)
	go d[0].net.Watch(ctx, func(p []PeerState) { states <- p })
	next := func() []PeerState {
		select {
		case p := <-states:
			return p
		case <-testCtx(t).Done():
			t.Fatal("no change reported")
			return nil
		}
	}
	if len(next()) != 0 {
		t.Fatal("peers before any connection")
	}
	if err := d[0].net.Connect(testCtx(t), d[1].url, d[1].kp.Public); err != nil {
		t.Fatal(err)
	}
	var up []PeerState
	for len(up) == 0 {
		up = next()
	}
	if up[0].Peer.Key != d[1].kp.Public || up[0].Path.Kind != "direct" || up[0].Since.IsZero() {
		t.Fatalf("peer state %+v", up[0])
	}
	_ = d[0].net.primary(d[1].kp.Public).Close()
	for len(up) != 0 {
		up = next()
	}
}

func TestInboxDropsTheStreamsOfAClosedConnection(t *testing.T) {
	b := newInbox(4, 8)
	gone, live := &Conn{peer: Peer{Key: Key{1}}}, &Conn{peer: Peer{Key: Key{1}}}
	other := &Conn{peer: Peer{Key: Key{2}}}
	for _, c := range []*Conn{gone, live, gone, other} {
		b.push(&Stream{peer: c.peer, conn: c})
	}
	b.drop(gone)
	b.drop(other)
	if b.total != 1 || len(b.turns) != 1 {
		t.Fatalf("total %d, turns %d after dropping", b.total, len(b.turns))
	}
	if st, ok, _ := b.pop(); !ok || st.conn != live {
		t.Fatal("the live connection's stream was lost")
	}
}

func TestConnectionsToOneKeyAreBounded(t *testing.T) {
	d := nodeDevices(t, 2)
	serveNodeTest(t, d[1])
	d[0].net.cfg.Limits.PeerConns = 2
	for range 4 {
		if err := d[0].net.Connect(testCtx(t), d[1].url, d[1].kp.Public); err != nil {
			t.Fatal(err)
		}
	}
	waitRoster(t, func() bool {
		d[0].net.mu.Lock()
		defer d[0].net.mu.Unlock()
		return len(d[0].net.conns) <= 2
	})
}
