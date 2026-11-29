package keywire

import (
	"context"
	"io"
	"testing"
	"time"
)

// offerBrowserRTC plays the browser: it offers a data channel to the Node
// at the other end of via and returns it once open.
func offerBrowserRTC(ctx context.Context, t *testing.T, via *Conn) *rtcPath {
	t.Helper()
	st, err := via.openServiceStream(ctx, rtcService)
	if err != nil {
		t.Fatal(err)
	}
	signal := newFramedStream(st)
	defer func() { _ = signal.Close() }()
	path, err := offerRTC(ctx, signal, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = path.Close() })
	return path
}

func TestRTCPathReachesTheNode(t *testing.T) {
	f := newForwardFixture(t, nil)
	ctx := testCtx(t)
	path := offerBrowserRTC(ctx, t, f.via)
	hs, err := dialHandshake(ctx, path, testApp, testNetwork, f.client.kp, f.a.kp.Public, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Unlike a browser's, the connection that carried the offer is direct
	// too, and of two direct connections the ends keep the one with the
	// higher handshake hash: it goes, so that the path's is the only one.
	_ = f.via.Close()
	c := f.client.net.track(newConn(path, hs, f.client.net.cfg.Roster.peer(f.a.kp.Public), true, f.client.net.cfg.Limits, f.client.net.cfg.Roster), false)
	var accepted *Conn
	for accepted == nil {
		got, err := f.a.net.acceptConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.Peer().Key == f.client.kp.Public && got != f.requester {
			accepted = got
		}
	}
	if accepted.Peer().Forwarded || accepted.Peer().Relayed {
		t.Fatalf("peer = %+v, want a direct path", accepted.Peer())
	}
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A record of the largest size crosses in one message.
	sent := make([]byte, 200<<10)
	for i := range sent {
		sent[i] = byte(i)
	}
	go func() { _, _ = st.Write(sent); _ = st.CloseWrite() }()
	in, err := accepted.acceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(in)
	if err != nil || len(got) != len(sent) || got[len(got)-1] != sent[len(sent)-1] {
		t.Fatalf("read %d bytes, %v", len(got), err)
	}
}

func TestRTCPathAdmitsOnlyTheOfferingDevice(t *testing.T) {
	f := newForwardFixture(t, nil)
	ctx := testCtx(t)
	path := offerBrowserRTC(ctx, t, f.via)
	// B is admitted too, but did not offer this path.
	if _, err := dialHandshake(ctx, path, testApp, testNetwork, f.b.kp, f.a.kp.Public, nil, 0); err != nil {
		return
	}
	read, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := path.ReadInto(read, nil); err == nil || read.Err() != nil {
		t.Fatalf("path stayed open for another key: %v", err)
	}
}

func TestRTCOffersOneAtATimePerConnection(t *testing.T) {
	f := newForwardFixture(t, nil)
	ctx := testCtx(t)
	first, err := f.via.openServiceStream(ctx, rtcService)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Reset(CodeCancel)
	// The first offer is still awaited when the second arrives.
	time.Sleep(100 * time.Millisecond)
	second, err := f.via.openServiceStream(ctx, rtcService)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("second offer was taken")
	}
}

// A device reached only through another Node offers a peer-to-peer path
// over that path, and moves to it.
func TestRTCDialReplacesAForwardedPath(t *testing.T) {
	f := newForwardFixture(t, nil)
	ctx := testCtx(t)
	forwarded, err := f.client.net.dialVia(ctx, f.via, f.b.kp.Public)
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.client.net.dialRTC(ctx, forwarded)
	if err != nil {
		t.Fatal(err)
	}
	if c.Peer().Forwarded || c.Peer().Key != f.b.kp.Public || f.client.net.primary(f.b.kp.Public) != c {
		t.Fatalf("not moved to the peer-to-peer path: %+v", c.Peer())
	}
	waitRoster(t, forwarded.sess.GoingAway)
	for {
		got, err := f.b.net.acceptConn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got.Peer().Key == f.client.kp.Public && !got.Peer().Forwarded {
			break
		}
	}
	st, err := c.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(CodeCancel)
	if _, err := st.Write([]byte("over the peer-to-peer path")); err != nil {
		t.Fatal(err)
	}
}
