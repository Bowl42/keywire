package keywire

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
)

func TestTransitForwardBoundary(t *testing.T) {
	p := newTransitPair(t, registeredTarget)
	c := p.probe(t)
	if p.a.carrier(p.key) != p.primary || !slices.Contains(p.a.forwarders(Key{}), p.primary) {
		t.Fatal("ordinary single-site carrier unavailable")
	}
	if !p.a.PreferRelay(p.key, p.primary.id, c.id, time.Now().Add(time.Minute)) {
		t.Fatal("lease")
	}
	_ = p.primary.Close()
	reverse := p.a.cfg.Keypair.Public
	var inbound *Conn
	waitFor(t, "inbound circuit", func() bool {
		p.b.mu.Lock()
		defer p.b.mu.Unlock()
		for other := range p.b.conns {
			if other.peer.Key == reverse && other.second != "" {
				inbound = other
				return true
			}
		}
		return false
	})
	for _, tc := range []struct {
		n *Network
		c *Conn
	}{{p.a, c}, {p.b, inbound}} {
		if tc.n.carrier(tc.c.peer.Key) == tc.c || slices.Contains(tc.n.forwarders(Key{}), tc.c) {
			t.Error("transit advertised as a forwarding carrier")
		}
		if _, err := tc.n.forwardTo(testCtx(t), tc.c, Key{}); !errors.Is(err, ErrRefused) {
			t.Errorf("local forward: %v", err)
		}
		for _, service := range []byte{2, 3} {
			st, err := tc.c.openServiceStream(testCtx(t), service)
			if err != nil {
				t.Fatal(err)
			}
			_ = st.SetDeadline(time.Now().Add(time.Second))
			var b [1]byte
			_, err = st.Read(b[:])
			st.Reset(CodeCancel)
			var reset *mux.ResetError
			if !errors.As(err, &reset) || reset.Code != mux.CodeRefused {
				t.Errorf("service %d: %v", service, err)
			}
		}
	}
	if p.a.primary(p.key) != c {
		t.Fatal("leased path lost")
	}
}
