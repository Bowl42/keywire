package keywire

import (
	"context"
	"errors"
	"testing"
)

// URLs and addresses an application gives are taken in one form or refused,
// not cut or dropped to fit.
func TestConfigURLsStrict(t *testing.T) {
	d := newDevice(t, testNetwork)
	for _, url := range []string{"http://127.0.0.1:1/", "ws://Example.com/", "ws://example.com/?x", "ws://127.0.0.1:0/"} {
		if _, err := d.net.dial(testCtx(t), url, Key{1}); err == nil {
			t.Errorf("dialed %q", url)
		}
		if _, err := d.net.Pair(testCtx(t), url, Key{1}, make([]byte, 32), PairRequest{Kind: PairDevice, Name: "Phone"}, nil); err == nil {
			t.Errorf("paired at %q", url)
		}
	}
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DialAnonymous(testCtx(t), "Not An App", "ws://127.0.0.1:1/", testNetwork, Key{1}, kp, nil); err == nil {
		t.Error("dialed as an invalid application")
	}
	for name, stun := range map[string][]string{
		"no port":   {"stun.example.com"},
		"twice":     {"stun.example.com:3478", "stun.example.com:3478"},
		"too many":  {"a:1", "b:1", "c:1", "d:1", "e:1", "f:1", "g:1", "h:1", "i:1"},
		"uppercase": {"STUN.example.com:3478"},
	} {
		if _, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), STUN: stun}); err == nil {
			t.Errorf("STUN %s taken", name)
		}
	}
	for name, list := range map[string][]string{
		"limit":   make([]string, MaxRelays+1),
		"twice":   {"wss://a.example/", "wss://a.example/"},
		"invalid": {"https://a.example/"},
	} {
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Relays: func() []string { return list }})
		if err != nil {
			t.Fatal(err)
		}
		if got := n.relayURLs(); got != nil {
			t.Errorf("relays %s: used %v", name, got)
		}
		_ = n.Close()
	}
	// Two, as many as a node record holds, are taken.
	two := []string{"wss://a.example/", "wss://b.example/"}
	n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Relays: func() []string { return two }, relayDial: func(context.Context, string) (*Conn, error) { return nil, errors.New("synthetic offline relay") }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()
	if got := n.relayURLs(); len(got) != 2 {
		t.Errorf("two relays: used %v", got)
	}
}

// New takes only a keypair whose halves match, and a roster of its Network.
func TestConfigKeysStrict(t *testing.T) {
	kp := guestKey(1)
	bad := kp
	bad.Public[0] ^= 1
	other := NetworkID{9}
	for name, cfg := range map[string]Config{
		"zero keypair":       {App: testApp, Network: testNetwork, Roster: networkRoster(t, testNetwork)},
		"mismatched keypair": {App: testApp, Network: testNetwork, Keypair: bad, Roster: networkRoster(t, testNetwork)},
		"another roster":     {App: testApp, Network: other, Keypair: kp, Roster: networkRoster(t, testNetwork)},
	} {
		if n, err := New(cfg); err == nil {
			_ = n.Close()
			t.Errorf("%s: taken", name)
		}
	}
}

// A compression mode is one of the three, or refused.
func TestConfigCompressionStrict(t *testing.T) {
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []CompressionMode{CompressAuto, CompressOff, CompressForce, CompressForce + 1} {
		n, err := New(Config{App: testApp, Network: testNetwork, Keypair: kp, Roster: networkRoster(t, testNetwork), Compression: m})
		if (err == nil) != (m <= CompressForce) {
			t.Errorf("mode %d: %v", m, err)
		}
		if n != nil {
			_ = n.Close()
		}
	}
}
