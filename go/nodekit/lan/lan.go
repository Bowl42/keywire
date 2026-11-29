// Package lan finds Nodes on the local network, and has a Node found: it
// advertises a Node over multicast DNS (DNS-SD) under a service type the
// application names, and discovers those advertised, each with a URL to
// knock at.
//
// An advertisement is heard by anyone on the network and proves nothing:
// a device found is one to knock at, and the knock's handshake shows
// whether it holds the key advertised.
package lan

import (
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ValidService reports whether s is a DNS-SD service type for TCP as
// RFC 6763 names them: "_" and 1 to 15 lowercase letters, digits and
// hyphens, with a letter, no hyphen first, last or beside another, then
// "._tcp". An application names its own, such as "_example._tcp".
func ValidService(s string) bool {
	name, ok := strings.CutSuffix(s, "._tcp")
	if !ok || !strings.HasPrefix(name, "_") {
		return false
	}
	name = name[1:]
	if len(name) < 1 || len(name) > 15 || name[0] == '-' || name[len(name)-1] == '-' || strings.Contains(name, "--") {
		return false
	}
	letter := false
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case 'a' <= c && c <= 'z':
			letter = true
		case '0' <= c && c <= '9', c == '-':
		default:
			return false
		}
	}
	return letter
}

var sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")

// Local reports whether addr is one of a local network: private, link
// local, or in the shared address space carriers use.
func Local(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLinkLocalUnicast() || sharedAddressSpace.Contains(addr)
}

// Addresses are this device's local network addresses on interfaces that
// are up, sorted, IPv6 link-local ones with their zone. An interface that
// cannot be read is left out.
func Addresses() ([]netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			addr := prefix.Addr().Unmap()
			if !Local(addr) {
				continue
			}
			if addr.Is6() && addr.IsLinkLocalUnicast() {
				addr = addr.WithZone(iface.Name)
			}
			out = append(out, addr)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}
