package discovery

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// SameNetwork is a relay's rule for which client addresses are on one
// network, so that a browser is shown the Nodes registered from its own.
type SameNetwork uint8

const (
	// SameAddress, the default: equal addresses, as a browser and a Node
	// behind one NAT.
	SameAddress SameNetwork = iota
	// SameAddressOrIPv6Prefix64: also two IPv6 addresses in one /64.
	SameAddressOrIPv6Prefix64
	// PrivateNetworks: also two private, loopback or link-local addresses.
	// This groups unrelated private networks (two LANs behind one relay
	// host, every client of a VPN): it is for a relay serving one site.
	PrivateNetworks
)

// maxTrustedProxies bounds Options.TrustedProxies.
const maxTrustedProxies = 64

var errClientAddr = errors.New("discovery: no client address")

// match reports whether a and b are on one network by rule; an address not
// known matches nothing.
func (rule SameNetwork) match(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() {
		return false
	}
	if a == b {
		return true
	}
	switch rule {
	case SameAddressOrIPv6Prefix64:
		if a.Is6() && b.Is6() {
			pa, _ := a.Prefix(64)
			pb, _ := b.Prefix(64)
			return pa == pb
		}
	case PrivateNetworks:
		return local(a) && local(b)
	}
	return false
}

func local(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}

// normal unmaps IPv4-mapped IPv6 and drops any zone.
func normal(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// clientAddr resolves the address req came from: its TCP peer, or, when
// that peer is a trusted proxy, the one address the proxy's header gives.
// A trusted proxy's missing, repeated or invalid header is an error: it
// never falls back to the proxy's own address.
func (r *Relay) clientAddr(req *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return netip.Addr{}, errClientAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, errClientAddr
	}
	peer = normal(peer)
	if r.opts.ClientIPHeader == "" || !r.trusted(peer) {
		return peer, nil
	}
	values := req.Header.Values(r.opts.ClientIPHeader)
	if len(values) != 1 {
		return netip.Addr{}, errClientAddr
	}
	raw := strings.Trim(values[0], " \t")
	if strings.ContainsAny(raw, ", \t") {
		return netip.Addr{}, errClientAddr
	}
	a, err := netip.ParseAddr(raw)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, errClientAddr
	}
	return normal(a), nil
}

func (r *Relay) trusted(a netip.Addr) bool {
	for _, p := range r.opts.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ClientAddr resolves the address of a Node's WebSocket for the Relay, the
// same way as for the HTTP lookups; false for none, and such a Node is
// never listed nearby.
func (r *Relay) ClientAddr(req *http.Request) (netip.Addr, bool) {
	a, err := r.clientAddr(req)
	return a, err == nil
}
