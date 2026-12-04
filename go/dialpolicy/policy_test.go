package dialpolicy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPublic(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::", "::1", "fc00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:100.64.0.1"} {
		t.Run(ip, func(t *testing.T) {
			if Public(nil)(t.Context(), netip.AddrPortFrom(netip.MustParseAddr(ip), 80)) == nil {
				t.Fatal("accepted forbidden address")
			}
		})
	}
	if err := Public(nil)(t.Context(), netip.MustParseAddrPort("203.0.113.1:80")); err != nil {
		t.Fatal(err)
	}
}

func TestConnectPolicy(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(204) }))
	defer server.Close()
	// localhost is resolved by net.Dialer itself; no preflight DNS check.
	target := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	for _, allowed := range []bool{false, true} {
		var calls atomic.Int32
		helper := Public(func(destination netip.AddrPort) bool { return allowed && destination.Addr().IsLoopback() })
		policy := func(ctx context.Context, destination netip.AddrPort) error {
			calls.Add(1)
			if !destination.Addr().IsLoopback() {
				t.Errorf("unexpected resolved IP: %s", destination)
			}
			return helper(ctx, destination)
		}
		client, cleanup, err := HTTPClient(WithPolicy(t.Context(), policy), nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Get(target)
		cleanup()
		if allowed {
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
		} else if err == nil {
			_ = res.Body.Close()
			t.Fatal("connected to refused hostname")
		}
		if calls.Load() == 0 {
			t.Fatal("policy not invoked")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("requests reached listener: %d", hits.Load())
	}
}

func TestPolicyErrorAndCustomTransport(t *testing.T) {
	refused := errors.New("refused")
	client, cleanup, err := HTTPClient(WithPolicy(t.Context(), func(context.Context, netip.AddrPort) error { return refused }), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	_, err = client.Get("http://127.0.0.1:1")
	if !errors.Is(err, refused) {
		t.Fatalf("policy error lost: %v", err)
	}
	_, _, err = HTTPClient(WithPolicy(t.Context(), Public(nil)), &http.Client{Transport: http.DefaultTransport})
	if err == nil {
		t.Fatal("custom transport bypassed policy")
	}
}

// A caller can inject its own policy for a public endpoint. The local fixture
// stands in for that endpoint, so this test needs no routable network access.
func TestCustomPolicyConnect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	defer server.Close()
	expected := netip.MustParseAddrPort(strings.TrimPrefix(server.URL, "http://"))
	var calls atomic.Int32
	policy := func(_ context.Context, actual netip.AddrPort) error {
		calls.Add(1)
		if actual != expected {
			return errors.New("unexpected resolved destination")
		}
		return nil
	}
	client, cleanup, err := HTTPClient(WithPolicy(t.Context(), policy), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	res, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != 204 || calls.Load() != 1 {
		t.Fatalf("status %d, policy calls %d", res.StatusCode, calls.Load())
	}
}
