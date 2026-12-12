package keywire

import (
	"testing"
	"time"
)

func TestForwardedStreamRoute(t *testing.T) {
	if (&Stream{}).Route() != (StreamRoute{Kind: "unknown"}) {
		t.Fatal("unbacked stream")
	}
	c, _ := newForwardFixture(t, nil).dial(t)
	s, err := c.OpenStream(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if s.Route() != (StreamRoute{ConnID: c.ID(), MuxID: s.MuxID(), Kind: "forwarded"}) {
		t.Fatal("wrong forwarded route")
	}
}

func TestGuestStreamRouteReconnect(t *testing.T) {
	var route Corridor
	var terminal *Relay
	f := newRevFixture(t, func(cfg *Config) {
		route, _, terminal = transitFixture(t, cfg.Network)
		cfg.Transit = &route
		cfg.Relays = func() []string { return []string{route.Last.URL} }
		cfg.GuestRosters, cfg.OnGuestRosterError, cfg.AnonymousGuestsOnly = nil, nil, true
		cfg.Extensions = []Extension{{Service: FirstExtensionService, Guests: true, Serve: func(_ *Conn, s *Stream) {
			defer func() { _ = s.Close() }()
			var b [1]byte
			if _, err := s.Read(b[:]); err == nil {
				_, _ = s.Write(b[:])
			}
		}}}
	})
	waitFor(t, "guest registration", func() bool {
		terminal.mu.Lock()
		defer terminal.mu.Unlock()
		s := terminal.nodes[relayNode{route.Network, NodeID{90}}]
		return s != nil && s.transit
	})
	anon := guestKey(74)
	share, err := f.node.SignShare([16]byte{1}, Grantee{ID: [32]byte(anon.Public), Anonymous: true}, []byte("grant"), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCtx(t)
	var old *Stream
	var held StreamRoute
	for _, transit := range []bool{false, true} {
		var c *Conn
		via, second := route.Last.URL, ""
		if transit {
			c, err = DialAnonymousTransit(ctx, testApp, route, f.cfg.Keypair.Public, anon, share)
			via, second = route.First.URL, route.Last.URL
		} else {
			c, err = DialAnonymousRelay(ctx, testApp, via, route.Network, f.cfg.Keypair.Public, anon, share, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		st, err := c.OpenExtensionStream(ctx, FirstExtensionService)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = st.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err = st.Read(b[:]); err != nil || b[0] != 7 {
			t.Fatal(b, err)
		}
		want := StreamRoute{ConnID: c.ID(), MuxID: st.MuxID(), Kind: "relayed", Via: via, Second: second}
		if st.Route() != want {
			t.Fatal("wrong guest carrier")
		}
		_ = st.Close()
		_ = c.Close()
		if transit {
			if old.Route() != held || held.ConnID == want.ConnID {
				t.Fatal("guest reconnect reused route")
			}
		} else {
			old, held = st, want
		}
	}
}
