package keywire

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Requests to several Relays from one socket each get their own answer,
// and one to a Relay that does not answer ends with its context.
func TestSTUNClientSharesASocketBetweenRelays(t *testing.T) {
	// Parallel: it spends its time waiting out timers.
	t.Parallel()
	client, err := newSTUNClient("udp4")
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	local := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), client.port())
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range 3 {
		server := stunRelay(t).(*net.UDPAddr).AddrPort()
		wg.Go(func() {
			seen, rtt, err := client.binding(ctx, server)
			// Windows' clock steps more coarsely than a loopback round trip.
			if err != nil || seen != local || rtt < 0 {
				t.Errorf("%v saw %v in %v: %v", server, seen, rtt, err)
			}
		})
	}
	wg.Wait()
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()
	short, stop := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer stop()
	if _, _, err := client.binding(short, silent.LocalAddr().(*net.UDPAddr).AddrPort()); err != context.DeadlineExceeded {
		t.Fatalf("silent Relay: %v", err)
	}
}
