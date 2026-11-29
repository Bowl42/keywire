// Package portmap asks the home router to forward a public UDP port to a
// local one, trying PCP, then NAT-PMP, then UPnP IGD.
package portmap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Protocol names reported in Mapping.Protocol.
const (
	ProtocolPCP    = "pcp"
	ProtocolNATPMP = "nat-pmp"
	ProtocolUPnP   = "upnp"
)

// MaxLifetime bounds the lifetime a caller may ask for.
const MaxLifetime = 24 * time.Hour

// ErrDoubleNAT reports that the router's own external address is private or
// shared (CGNAT): a mapping there is not reachable from the internet.
var ErrDoubleNAT = errors.New("portmap: router is behind another NAT")

// Mapping is a UDP port forwarded by the gateway. Renew it before Expires,
// about halfway through its lifetime, by calling Map again for the same
// local address.
type Mapping struct {
	External netip.AddrPort
	Protocol string
	Expires  time.Time

	upnp igd // the device that holds a UPnP mapping
}

// Map forwards a public UDP port on gateway to local. A local address left
// unspecified stands for this host's address towards gateway. On
// ErrDoubleNAT the Mapping holds the external address the router reported,
// and no mapping is left in place.
func Map(ctx context.Context, gateway netip.Addr, local netip.AddrPort, lifetime time.Duration) (Mapping, error) {
	gateway, local, err := endpoints(gateway, local)
	if err != nil {
		return Mapping{}, err
	}
	if lifetime < time.Second || lifetime > MaxLifetime {
		return Mapping{}, fmt.Errorf("portmap: lifetime %v out of range", lifetime)
	}
	secs := uint32(lifetime / time.Second)
	var errs []error
	for _, try := range []func(context.Context, netip.Addr, netip.AddrPort, uint32) (Mapping, error){pcpMap, natpmpMap, upnpMap} {
		m, err := try(ctx, gateway, local, secs)
		if err == nil || errors.Is(err, ErrDoubleNAT) {
			return m, err
		}
		if ctx.Err() != nil {
			return Mapping{}, ctx.Err()
		}
		errs = append(errs, err)
	}
	return Mapping{}, errors.Join(errs...)
}

// Unmap removes a mapping made by Map for the same gateway and local address.
func Unmap(ctx context.Context, gateway netip.Addr, m Mapping, local netip.AddrPort) error {
	gateway, local, err := endpoints(gateway, local)
	if err != nil {
		return err
	}
	switch m.Protocol {
	case ProtocolPCP:
		return pcpUnmap(ctx, gateway, local, m.External)
	case ProtocolNATPMP:
		return natpmpUnmap(ctx, gateway, local)
	case ProtocolUPnP:
		return upnpUnmap(ctx, m.upnp, m.External.Port())
	}
	return fmt.Errorf("portmap: unknown protocol %q", m.Protocol)
}

// endpoints validates the arguments and fills in the local IPv4 address the
// gateway sees requests come from.
func endpoints(gateway netip.Addr, local netip.AddrPort) (netip.Addr, netip.AddrPort, error) {
	gateway = gateway.Unmap()
	if !gateway.Is4() {
		return netip.Addr{}, netip.AddrPort{}, fmt.Errorf("portmap: gateway %v is not IPv4", gateway)
	}
	if local.Port() == 0 {
		return netip.Addr{}, netip.AddrPort{}, errors.New("portmap: local port is zero")
	}
	client := local.Addr().Unmap()
	if client.IsValid() && !client.IsUnspecified() {
		if !client.Is4() {
			return netip.Addr{}, netip.AddrPort{}, fmt.Errorf("portmap: local address %v is not IPv4", client)
		}
		return gateway, netip.AddrPortFrom(client, local.Port()), nil
	}
	client, err := Source(gateway)
	if err != nil {
		return netip.Addr{}, netip.AddrPort{}, err
	}
	return gateway, netip.AddrPortFrom(client, local.Port()), nil
}

// Source is this host's address towards gateway, the one a mapping
// forwards to.
func Source(gateway netip.Addr) (netip.Addr, error) {
	// Connecting a UDP socket only picks a route; nothing is sent.
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(gateway.Unmap(), cfg.pcpPort)))
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = c.Close() }()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

// reachable reports whether an external address can be reached from the
// internet, rather than being the inside of another NAT.
func reachable(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !sharedSpace.Contains(a)
}

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")
