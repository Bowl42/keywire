package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	keywire "github.com/openvandra/keywire/go"
)

func TestRelayKeyPersisted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "relay-key.json")
	first, err := relayKey(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := relayKey(path)
	if err != nil || first != second {
		t.Fatal("key changed", err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no POSIX modes: Go reports 0666 for any file it can write.
	if runtime.GOOS != "windows" && stat.Mode().Perm() != 0o600 {
		t.Fatal("key permissions")
	}
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := relayKey(path); err == nil {
		t.Fatal("empty key accepted")
	}
	written, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	// JSON's decoder would take each of these; the relay takes the file only
	// as it wrote it.
	for name, b := range map[string][]byte{
		"key case":    bytes.Replace(written, []byte(`"Private"`), []byte(`"private"`), 1),
		"unknown key": append(bytes.TrimSuffix(written, []byte("}")), []byte(`,"x":1}`)...),
		"newline":     append(bytes.Clone(written), '\n'),
		"short array": append([]byte(`{"Private":[1],`), written[bytes.Index(written, []byte(`"Public"`)):]...),
	} {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := relayKey(path); err == nil {
			t.Errorf("%s: key file accepted", name)
		}
	}
}

func TestRelayRejectsInvalidFlags(t *testing.T) {
	for _, args := range [][]string{{"--network", "ab"}, {"--network", strings.Repeat("AB", 32)}, {"--network", strings.Repeat("ab", 32), "--network", strings.Repeat("ab", 32)}, {"--tls-cert", "cert.pem"}, {"--tls-key", "key.pem"}, {"extra"}, {"--page", "https://pair.example/"}, {"--discovery", "--page", "ws://pair.example/"}, {"--origin", "https://a.example"}, {"--discovery", "--origin", "*"}, {"--discovery", "--client-ip-header", "X-Real-IP"}, {"--discovery", "--same-network", "lan"}, {"--discovery", "--client-ip-header", "X-Real-IP", "--trusted-proxy", "nonsense"}} {
		if err := runRelay(args); err == nil {
			t.Fatal("bad flags accepted")
		}
	}
}

// The health check names no Network or Node, and no other path is a
// lookup: the relay answers nothing but dials there.
func TestRelayServesOnlyItsHealth(t *testing.T) {
	relay, err := keywire.NewRelay(keywire.RelayConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	h := relayHandler(relay, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	var health map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &health); err != nil || health["ok"] != true || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("health: %d %s", w.Code, w.Body)
	}
	for _, path := range []string{"/nearby", "/reach"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code == http.StatusOK {
			t.Fatalf("%s answered", path)
		}
	}
}

// With -discovery the relay serves /nearby and /reach beside the relay.
func TestRelayServesDiscovery(t *testing.T) {
	finder, err := discoveryOf([]string{"https://app.example"}, "X-Real-IP", []string{"10.0.0.0/8", "192.0.2.1"}, "address-or-ipv6-64", "")
	if err != nil {
		t.Fatal(err)
	}
	relay, err := keywire.NewRelay(keywire.RelayConfig{ClientAddr: finder.ClientAddr, Services: map[byte]keywire.RelayService{keywire.DiscoveryService: finder}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = relay.Close() })
	h := relayHandler(relay, finder)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/nearby", nil)
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("X-Real-IP", "198.51.100.1")
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" || w.Header().Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Fatalf("nearby: %d %s %v", w.Code, w.Body, w.Header())
	}
	for _, same := range []string{"address", "private"} {
		if _, err := discoveryOf(nil, "", nil, same, ""); err != nil {
			t.Fatal(err)
		}
	}
}
