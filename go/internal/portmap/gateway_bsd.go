//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package portmap

import (
	"errors"
	"net/netip"
	"runtime"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// darwinIfscope is macOS's RTF_IFSCOPE: a default route bound to one
// interface, used only by sockets bound to it.
const darwinIfscope = 0x1000000

// Gateway returns the IPv4 default gateway.
func Gateway() (netip.Addr, error) {
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return netip.Addr{}, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return netip.Addr{}, err
	}
	var scoped netip.Addr
	for _, msg := range msgs {
		m, ok := msg.(*route.RouteMessage)
		if !ok || m.Flags&(unix.RTF_UP|unix.RTF_GATEWAY) != unix.RTF_UP|unix.RTF_GATEWAY {
			continue
		}
		gw, ok := defaultVia(m.Addrs)
		if !ok {
			continue
		}
		if runtime.GOOS == "darwin" && m.Flags&darwinIfscope != 0 {
			if !scoped.IsValid() {
				scoped = gw
			}
			continue
		}
		return gw, nil
	}
	if scoped.IsValid() {
		return scoped, nil
	}
	return netip.Addr{}, errors.New("portmap: no IPv4 default gateway")
}

// defaultVia returns the gateway of a route to 0.0.0.0/0.
func defaultVia(addrs []route.Addr) (netip.Addr, bool) {
	if len(addrs) <= unix.RTAX_NETMASK {
		return netip.Addr{}, false
	}
	dst, ok := addrs[unix.RTAX_DST].(*route.Inet4Addr)
	if !ok || dst.IP != [4]byte{} {
		return netip.Addr{}, false
	}
	if mask, ok := addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok && mask.IP != [4]byte{} {
		return netip.Addr{}, false
	}
	gw, ok := addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr)
	if !ok || gw.IP == [4]byte{} {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4(gw.IP), true
}
