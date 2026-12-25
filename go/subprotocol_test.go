package keywire

import (
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/openvandra/keywire/go/internal/wspath"
)

// A dial, a pairing and a relay registration that the server answers by
// closing with StatusIncompatible fail with ErrIncompatibleVersion, as a
// server of another keywire version answers a client of this one.
func TestDialToldIncompatibleVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{wspath.Subprotocol}})
		if err != nil {
			return
		}
		_ = ws.Close(websocket.StatusCode(StatusIncompatible), "incompatible version")
	}))
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http")
	d := newDevice(t, testNetwork)
	node, _ := GenerateKeypair()
	if _, err := d.net.dial(testCtx(t), url, node.Public); !errors.Is(err, ErrIncompatibleVersion) {
		t.Errorf("dial: %v", err)
	}
	if _, err := d.net.Pair(testCtx(t), url, node.Public, make([]byte, 32), PairRequest{Kind: PairDevice, Name: "Phone"}, nil); !errors.Is(err, ErrIncompatibleVersion) {
		t.Errorf("pair: %v", err)
	}
	if _, err := d.net.dialRelay(testCtx(t), url+"/"+hex.EncodeToString(testNetwork[:])); !errors.Is(err, ErrIncompatibleVersion) {
		t.Errorf("relay: %v", err)
	}
}

// A server that closes with StatusIncompatible in the middle of a
// message, after its first fragment, is still told apart: the read fails
// with ErrIncompatibleVersion.
func TestIncompatibleCloseMidMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{wspath.Subprotocol}})
		if err != nil {
			return
		}
		mw, err := ws.Writer(r.Context(), websocket.MessageBinary)
		if err != nil {
			return
		}
		if _, err := mw.Write([]byte("first fragment")); err != nil {
			return
		}
		_ = ws.Close(websocket.StatusCode(StatusIncompatible), "incompatible version")
	}))
	t.Cleanup(srv.Close)
	c, err := wspath.Dial(testCtx(t), "ws"+strings.TrimPrefix(srv.URL, "http"), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := c.Read(testCtx(t)); !errors.Is(err, ErrIncompatibleVersion) {
		t.Fatalf("read: %v, want ErrIncompatibleVersion", err)
	}
}

// closedWith connects to url offering subprotocols and returns the one
// chosen and the status the server closed with.
func closedWith(t *testing.T, url string, subprotocols ...string) (string, websocket.StatusCode) {
	t.Helper()
	ws, _, err := websocket.Dial(testCtx(t), url, &websocket.DialOptions{Subprotocols: subprotocols})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.CloseNow() }()
	_, _, err = ws.Read(testCtx(t))
	return ws.Subprotocol(), websocket.CloseStatus(err)
}

// A client offering another keywire version and not this one is closed
// with StatusIncompatible, by a Network and by a Relay; one offering no
// keywire version at all is refused as a protocol error.
func TestOtherKeywireVersionIsRefused(t *testing.T) {
	kp, _ := GenerateKeypair()
	_, url := peerTestNetwork(t, Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Limits: DefaultLimits(), Passive: true})
	relay, err := NewRelay(RelayConfig{})
	if err != nil {
		t.Fatal(err)
	}
	relaySrv := httptest.NewServer(relay)
	t.Cleanup(relaySrv.Close)
	for _, at := range []string{url, "ws" + strings.TrimPrefix(relaySrv.URL, "http") + "/" + hex.EncodeToString(testNetwork[:])} {
		if sub, got := closedWith(t, at, "other.v1", "keywire.v2", "keywire.v3"); sub != "keywire.v2" || got != websocket.StatusCode(StatusIncompatible) {
			t.Fatalf("%s: chose %q, closed with %d", at, sub, got)
		}
	}
	for _, offered := range [][]string{{"other.v1"}, {"keywire.v"}, {"keywire.vx"}, {"keywire.v1234567890"}} {
		if sub, got := closedWith(t, url, offered...); sub != "" || got != websocket.StatusProtocolError {
			t.Fatalf("%v: chose %q, closed with %d", offered, sub, got)
		}
	}
}
