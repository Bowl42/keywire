package portmap

import (
	"net/netip"
	"time"
)

// config holds the well-known addresses and the waits, so tests can point
// them at fake servers on loopback.
type config struct {
	pcpPort  uint16         // PCP and NAT-PMP, on the gateway
	ssdp     netip.AddrPort // SSDP multicast group
	udpWait  time.Duration  // per PCP or NAT-PMP request
	resend   time.Duration  // between retransmissions of one request
	ssdpWait time.Duration
	httpWait time.Duration // per UPnP HTTP request
	maxBody  int64
}

var cfg = config{
	pcpPort:  5351,
	ssdp:     netip.MustParseAddrPort("239.255.255.250:1900"),
	udpWait:  500 * time.Millisecond,
	resend:   250 * time.Millisecond,
	ssdpWait: time.Second,
	httpWait: time.Second,
	maxBody:  64 << 10,
}
