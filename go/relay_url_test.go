package keywire

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openvandra/keywire/go/internal/wspath"
)

// A device dials the Relay at a URL naming its Network; the Relay refuses
// one naming no Network, or another than the handshake does.
func TestRelayAdmitsOnlyTheNetworkItsURLNames(t *testing.T) {
	f := newForwardFixture(t, nil)
	r := relayTestServer(t, RelayConfig{})
	server := httptest.NewServer(r)
	t.Cleanup(server.Close)
	base := "ws" + strings.TrimPrefix(server.URL, "http") + "/"

	conn, err := f.b.net.dialRelay(testCtx(t), base)
	if err != nil {
		t.Fatalf("dial at the Network's URL: %v", err)
	}
	_ = conn.Close()

	if ws, err := wspath.Dial(testCtx(t), base, maxRelayMessage); err == nil {
		_ = ws.Close()
		t.Fatal("Relay accepted a dial naming no Network")
	}

	other, err := relayNetworkURL(base, NetworkID{7})
	if err != nil {
		t.Fatal(err)
	}
	ws, err := wspath.Dial(testCtx(t), other, maxRelayMessage)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ws.Close() }()
	if _, err := dialRelayHandshake(testCtx(t), ws, f.b.net.cfg); err == nil {
		if _, err = ws.ReadInto(testCtx(t), nil); err == nil {
			t.Fatal("Relay admitted a handshake for another Network than its URL names")
		}
	}
}

// A dial names its Network as devices write it: 64 lowercase hex digits
// ending the path.
func TestRelayURLNetworkStrict(t *testing.T) {
	id := strings.Repeat("ab", 32)
	for path, ok := range map[string]bool{
		"/" + id:                                 true,
		"/relay/" + id:                           true,
		"/" + strings.ToUpper(id):                false,
		"/" + id + "/":                           false,
		"/" + id[:62]:                            false,
		"/" + id + "00":                          false,
		"/relay/" + id + "?x":                    false,
		"/" + strings.Repeat("g", 64):            false,
		"/" + strings.Repeat("AB", 16) + id[32:]: false,
	} {
		if _, got := relayURLNetwork(path); got != ok {
			t.Errorf("%s: %v", path, got)
		}
	}
}

// A URL refused for its length is not echoed: the error stays bounded.
func TestCheckURLErrorIsBounded(t *testing.T) {
	for _, url := range []string{"http://a.example", "ws://" + strings.Repeat("a", 1<<20)} {
		if err := checkURL(url); err == nil || len(err.Error()) > 256 {
			t.Fatalf("checkURL of %d bytes: %v", len(url), err)
		}
	}
}
