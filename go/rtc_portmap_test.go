package keywire

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/portmap"
)

const testSDP = "v=0\r\n" +
	"a=candidate:1 1 udp 2130706431 198.51.100.7 40001 typ host\r\n" +
	"a=candidate:2 1 udp 2130706431 192.0.2.10 40002 typ host\r\n" +
	"a=candidate:3 1 udp 1694498815 203.0.113.1 50000 typ srflx raddr 0.0.0.0 rport 40002\r\n" +
	"a=end-of-candidates\r\n"

type fakeRouter struct {
	maps, unmaps int
	err          error
	mapped       netip.AddrPort
}

func (r *fakeRouter) mapper() *portMapper {
	gateway := netip.MustParseAddr("192.0.2.1")
	return &portMapper{
		gateway: func() (netip.Addr, error) { return gateway, nil },
		source:  func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("192.0.2.10"), nil },
		mapPort: func(_ context.Context, gw netip.Addr, local netip.AddrPort, lifetime time.Duration) (portmap.Mapping, error) {
			r.maps++
			r.mapped = local
			if r.err != nil {
				return portmap.Mapping{}, r.err
			}
			return portmap.Mapping{External: netip.MustParseAddrPort("203.0.113.1:61000"), Expires: time.Now().Add(lifetime)}, nil
		},
		unmapPort: func(context.Context, netip.Addr, portmap.Mapping, netip.AddrPort) error {
			r.unmaps++
			return nil
		},
	}
}

func TestPortMapAddsTheRoutersCandidateAndRemovesItWithThePath(t *testing.T) {
	r := &fakeRouter{}
	m := r.mapper()
	sdp, release := m.mapPath(t.Context(), testSDP)
	if r.mapped != netip.MustParseAddrPort("192.0.2.10:40002") {
		t.Fatalf("mapped %v, not the host candidate towards the router", r.mapped)
	}
	want := "a=candidate:2 1 udp 2130706431 192.0.2.10 40002 typ host\r\n" +
		"a=candidate:keywiremap 1 udp 1694498815 203.0.113.1 61000 typ srflx raddr 192.0.2.10 rport 40002\r\n"
	if !strings.Contains(sdp, want) {
		t.Fatalf("description:\n%s", sdp)
	}
	release()
	release()
	// The removal runs on its own, holding the mapper's lock.
	unmaps := func() int {
		m.mu.Lock()
		defer m.mu.Unlock()
		return r.unmaps
	}
	for deadline := time.Now().Add(5 * time.Second); unmaps() == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if n := unmaps(); n != 1 {
		t.Fatalf("%d removals", n)
	}
}

func TestPortMapLeavesARefusingRouterAloneUntilTheNetworkChanges(t *testing.T) {
	r := &fakeRouter{err: errors.New("no answer")}
	m := r.mapper()
	for range 3 {
		sdp, release := m.mapPath(t.Context(), testSDP)
		release()
		if sdp != testSDP {
			t.Fatal("description changed without a mapping")
		}
	}
	if r.maps != 1 {
		t.Fatalf("asked the router %d times", r.maps)
	}
	m.reset()
	r.err = nil
	if sdp, release := m.mapPath(t.Context(), testSDP); sdp == testSDP {
		t.Fatal("no mapping after the network changed")
	} else {
		release()
	}
	if r.maps != 2 {
		t.Fatalf("asked the router %d times", r.maps)
	}
}
