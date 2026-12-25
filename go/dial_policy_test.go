package keywire

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/openvandra/keywire/go/dialpolicy"
)

func TestNetworkDialPolicy(t *testing.T) {
	server := newDevice(t, testNetwork)
	client := newDevice(t, testNetwork)
	refused := errors.New("test destination refused")
	client.net.cfg.DialPolicy = func(context.Context, netip.AddrPort) error { return refused }
	// The configured policy applies even when no policy is attached to the
	// operation context, as with internally scheduled connection attempts.
	if _, err := client.net.dial(testCtx(t), server.url, server.kp.Public); !errors.Is(err, refused) {
		t.Fatalf("direct: %v", err)
	}
	if _, err := client.net.dialRelay(testCtx(t), server.url); !errors.Is(err, refused) {
		t.Fatalf("relay: %v", err)
	}
	// A permissive config must not replace the caller's stricter policy.
	client.net.cfg.DialPolicy = func(context.Context, netip.AddrPort) error { return nil }
	ctx := dialpolicy.WithPolicy(testCtx(t), func(context.Context, netip.AddrPort) error { return refused })
	if _, err := client.net.dial(ctx, server.url, server.kp.Public); !errors.Is(err, refused) {
		t.Fatalf("context policy: %v", err)
	}
}
