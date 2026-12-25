package keywire

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/openvandra/keywire/go/internal/portmap"
)

const netCheckWait = 2 * time.Second

// NetReport describes how peers beyond this device's NAT see it.
type NetReport struct {
	// Servers are the STUN servers asked: each relay's, then Config.STUN.
	Servers []STUNCheck `json:"servers"`
	// PortsVary says the NAT gives each destination a port of its own: a
	// peer-to-peer path then needs a forwarded port or a peer that is easy
	// to reach. It is known once two servers answer over IPv4.
	PortsVary *bool `json:"portsVary,omitempty"`
	// PortMap is how the router forwards a port on request, and the address
	// it forwarded, if it does.
	PortMap string `json:"portMap,omitempty"`
	// PortMapError says why the router forwards no port, if it does not.
	PortMapError string `json:"portMapError,omitempty"`
}

// STUNCheck is what a STUN server, a Relay's or another, saw of this device.
type STUNCheck struct {
	// Server is its host:port.
	Server string `json:"server"`
	// IPv4 is the address it saw over IPv4, empty without an answer.
	IPv4 string `json:"ipv4,omitempty"`
	// IPv6 is the address it saw over IPv6, empty without an answer.
	IPv6 string `json:"ipv6,omitempty"`
	// RTTMs is the round trip of its first answer, in milliseconds.
	RTTMs int64 `json:"rttMs,omitempty"`
}

// NetCheck asks each STUN server, over IPv4 and IPv6, where this device's
// packets come from, and the router whether it forwards a port. It takes
// at most a few seconds, or until ctx ends, and reports what it learned.
func (n *Network) NetCheck(ctx context.Context) NetReport {
	ctx, cancel := context.WithTimeout(ctx, max(netCheckWait, portMapWait))
	defer cancel()
	var report NetReport
	var wg sync.WaitGroup
	// One socket for each family, so that the NAT's choice of port for each
	// server can be compared.
	v4, err4 := newSTUNClient("udp4")
	v6, _ := newSTUNClient("udp6")
	defer v4.close()
	defer v6.close()
	if err4 == nil {
		wg.Go(func() {
			report.PortMap, report.PortMapError = checkPortMap(ctx, v4.port())
		})
	}
	servers := stunAddrs(n.relayURLs(), n.cfg.STUN)
	report.Servers = make([]STUNCheck, len(servers))
	var checks sync.WaitGroup
	for i, server := range servers {
		checks.Go(func() { report.Servers[i] = checkSTUN(ctx, server, v4, v6) })
	}
	checks.Wait()
	var ports []uint16
	for _, r := range report.Servers {
		if a, err := netip.ParseAddrPort(r.IPv4); err == nil {
			ports = append(ports, a.Port())
		}
	}
	if len(ports) >= 2 {
		vary := false
		for _, p := range ports[1:] {
			vary = vary || p != ports[0]
		}
		report.PortsVary = &vary
	}
	wg.Wait()
	return report
}

func checkSTUN(ctx context.Context, server string, v4, v6 *stunClient) STUNCheck {
	check := STUNCheck{Server: server}
	ctx, cancel := context.WithTimeout(ctx, netCheckWait)
	defer cancel()
	host, rawPort, err := net.SplitHostPort(server)
	if err != nil {
		return check
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil {
		return check
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return check
	}
	var server4, server6 netip.Addr
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() && !server4.IsValid() {
			server4 = a
		} else if a.Is6() && !server6.IsValid() {
			server6 = a
		}
	}
	var seen4, seen6 netip.AddrPort
	var rtt4, rtt6 time.Duration
	var wg sync.WaitGroup
	if server4.IsValid() {
		wg.Go(func() { seen4, rtt4, _ = v4.binding(ctx, netip.AddrPortFrom(server4, uint16(port))) })
	}
	if server6.IsValid() {
		wg.Go(func() { seen6, rtt6, _ = v6.binding(ctx, netip.AddrPortFrom(server6, uint16(port))) })
	}
	wg.Wait()
	if seen4.IsValid() {
		check.IPv4, check.RTTMs = seen4.String(), max(1, rtt4.Milliseconds())
	}
	if seen6.IsValid() {
		check.IPv6 = seen6.String()
		if check.RTTMs == 0 {
			check.RTTMs = max(1, rtt6.Milliseconds())
		}
	}
	return check
}

// checkPortMap asks the router to forward a port to local port briefly,
// and removes the mapping.
func checkPortMap(ctx context.Context, port uint16) (string, string) {
	gateway, err := portmap.Gateway()
	if err != nil {
		return "", "no gateway"
	}
	ctx, cancel := context.WithTimeout(ctx, portMapWait)
	defer cancel()
	local := netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	m, err := portmap.Map(ctx, gateway, local, 30*time.Second)
	switch {
	case errors.Is(err, portmap.ErrDoubleNAT):
		return "", "the router is behind another NAT"
	case err != nil:
		return "", "the router forwards no port"
	}
	_ = portmap.Unmap(ctx, gateway, m, local)
	return m.Protocol + " " + m.External.String(), ""
}
