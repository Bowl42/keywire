package keywire_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/nodekit"
)

// relayedNode is a Node registering at a relay served over HTTP.
func relayedNode(t *testing.T, url string) *keywire.Network {
	t.Helper()
	node, err := nodekit.Open(nodekit.MemoryIdentity(), keywire.MemoryRosterStore(), nodekit.Self{Name: "Synthetic node"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := node.Config()
	cfg.App = "watch.test"
	cfg.Relays = func() []string { return []string{url} }
	n, err := keywire.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func relayServer(t *testing.T, cfg keywire.RelayConfig) (*keywire.Relay, *httptest.Server, string) {
	t.Helper()
	r, err := keywire.NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(r)
	t.Cleanup(func() { _ = r.Close(); s.Close() })
	return r, s, "ws" + strings.TrimPrefix(s.URL, "http") + "/"
}

func waitRegs(t *testing.T, w *keywire.RelayWatch, n int) []keywire.RelayRegistration {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		if regs := w.Registrations(); len(regs) == n {
			return regs
		}
		select {
		case _, ok := <-w.Changed():
			if !ok {
				t.Fatal("watch ended")
			}
		case <-deadline:
			t.Fatalf("registrations never became %d", n)
		}
	}
}

// A watch sees a registration come and go, signalled with no gap between
// a signal and what Registrations then returns; its channel holds at most
// one signal, and closes as its context or the Network ends.
func TestWatchRelaysFollowsRegistrations(t *testing.T) {
	relay, _, url := relayServer(t, keywire.RelayConfig{})
	n := relayedNode(t, url)
	ctx, cancel := context.WithCancel(t.Context())
	w, err := n.WatchRelays(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cap(w.Changed()) != 1 {
		t.Fatal("the watch's channel does not coalesce")
	}
	regs := waitRegs(t, w, 1)
	if regs[0].URL != url {
		t.Fatalf("registration %+v", regs[0])
	}
	_ = relay.Close()
	waitRegs(t, w, 0)
	cancel()
	select {
	case _, ok := <-w.Changed():
		for ok {
			_, ok = <-w.Changed()
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled watch stayed open")
	}
	other, err := n.WatchRelays(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_ = n.Close()
	for deadline := time.After(5 * time.Second); ; {
		select {
		case _, ok := <-other.Changed():
			if ok {
				continue
			}
		case <-deadline:
			t.Fatal("a watch outlived its Network")
		}
		break
	}
	if _, err := n.WatchRelays(t.Context()); !errors.Is(err, keywire.ErrClosed) {
		t.Fatalf("watching a closed Network: %v", err)
	}
}

// At most 16 watches are open on one Network at once.
func TestWatchRelaysBounded(t *testing.T) {
	_, _, url := relayServer(t, keywire.RelayConfig{})
	n := relayedNode(t, url)
	ctx, cancel := context.WithCancel(t.Context())
	for range 16 {
		if _, err := n.WatchRelays(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := n.WatchRelays(t.Context()); !errors.Is(err, keywire.ErrBusy) {
		t.Fatalf("a 17th watch: %v", err)
	}
	cancel()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if w, err := n.WatchRelays(t.Context()); err == nil {
			_ = w
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ended watches were not freed")
		}
	}
}

// OpenRelayService opens only the services a Node opens to a relay, on a
// registration still up.
func TestOpenRelayServiceRefusesOtherServices(t *testing.T) {
	relay, _, url := relayServer(t, keywire.RelayConfig{})
	n := relayedNode(t, url)
	w, err := n.WatchRelays(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reg := waitRegs(t, w, 1)[0]
	for _, service := range []byte{0, 1, 2, 3, 4, 5, 7, 15, 16, 255} {
		if _, err := n.OpenRelayService(t.Context(), reg, service); err == nil {
			t.Fatalf("opened service %d to a relay", service)
		}
	}
	st, err := n.OpenRelayService(t.Context(), reg, keywire.DiscoveryService)
	if err != nil {
		t.Fatal(err)
	}
	st.Reset(keywire.CodeCancel)
	_ = relay.Close()
	waitRegs(t, w, 0)
	if _, err := n.OpenRelayService(t.Context(), reg, keywire.DiscoveryService); !errors.Is(err, keywire.ErrClosed) {
		t.Fatalf("a registration gone: %v", err)
	}
	if _, err := n.OpenRelayService(t.Context(), keywire.RelayRegistration{URL: url}, keywire.DiscoveryService); !errors.Is(err, keywire.ErrClosed) {
		t.Fatalf("a made-up registration: %v", err)
	}
}
