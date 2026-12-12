package keywire

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Bowl42/keywire/go/dialpolicy"
)

func TestTransitNetworkDialPolicy(t *testing.T) {
	for _, tc := range []string{"manifest", "socket", "registration", "caller", "corridor"} {
		t.Run(tc, func(t *testing.T) {
			f := newForwardFixture(t, nil)
			route, _, last := transitFixture(t, testNetwork)
			if tc == "corridor" {
				route.local = false
				for _, site := range []*TransitEndpoint{&route.First, &route.Last} {
					site.URL = "wss" + strings.TrimPrefix(site.URL, "ws")
				}
			}
			cfg := f.a.net.cfg
			cfg.Transit = &route
			blocked := errors.New("test destination denied")
			var calls atomic.Int32
			cfg.DialPolicy = func(_ context.Context, _ netip.AddrPort) error {
				count := calls.Add(1)
				if tc == "corridor" || tc == "socket" && count == 1 {
					return nil
				}
				return blocked
			}
			n, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = n.Close() }()
			ctx := testCtx(t)
			want := int32(1)
			switch tc {
			case "registration":
				carrier, s := relayTestConnect(t, last, n)
				if n.registerCircuit(ctx, carrier, route) {
					t.Error("registration ignored policy")
				}
				last.mu.Lock()
				ready := s.transit
				last.mu.Unlock()
				if ready {
					t.Error("registration committed despite denial")
				}
			default:
				if tc == "caller" {
					ctx = dialpolicy.WithPolicy(ctx, func(context.Context, netip.AddrPort) error { return blocked })
					want = 0
				}
				if tc == "socket" {
					want = 2
				}
				err = n.dialTransit(ctx, NodeID{77}, f.b.kp.Public)
				if tc == "corridor" {
					if err == nil || !strings.Contains(err.Error(), "dialpolicy: destination refused") {
						t.Errorf("public policy lost: %v", err)
					}
				} else if !errors.Is(err, blocked) {
					t.Errorf("expected policy refusal, got %v", err)
				}
			}
			if got := calls.Load(); got != want {
				t.Errorf("host checks %d, want %d", got, want)
			}
		})
	}
}
