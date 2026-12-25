package lan

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	keywire "github.com/openvandra/keywire/go"
)

// MaxEndpointAddrs bounds the addresses Endpoints takes, and the URLs it
// returns.
const MaxEndpointAddrs = 64

// maxHost bounds Endpoints' host: one DNS label.
const maxHost = 63

// Endpoints builds the URLs of a LAN listener, a list for
// nodekit.MergeEndpoints: scheme://host.local:port/path first when host is
// not empty, then each IPv4 address, then each IPv6 one, in the order
// given, without repeats, and at most MaxEndpointAddrs. scheme is "ws" or
// "wss". host is the device's multicast DNS name as one
// label, without ".local": 1 to 63 lowercase letters, digits and hyphens,
// no hyphen first or last. Addresses that are unspecified, loopback,
// multicast, IPv6 link-local or zoned are skipped, as a URL cannot reach
// them from another device; an IPv4 address mapped into IPv6 is taken as
// IPv4. port must not be 0, and path must start with "/", be at most 64
// bytes and make a URL keywire takes. At most MaxEndpointAddrs addresses
// are taken; more is an error, checked before any other work.
func Endpoints(scheme, host string, addrs []netip.Addr, port uint16, path string) ([]string, error) {
	if scheme != "ws" && scheme != "wss" {
		return nil, errors.New("lan: scheme must be ws or wss")
	}
	if len(addrs) > MaxEndpointAddrs {
		return nil, errors.New("lan: at most 64 addresses")
	}
	if host != "" && !validHost(host) {
		return nil, errors.New("lan: host must be one lowercase DNS label, without .local")
	}
	if port == 0 || len(path) > maxPath || !strings.HasPrefix(path, "/") || !keywire.ValidEndpoint("ws://10.0.0.1:1"+path) {
		return nil, errors.New("lan: port and path must make URLs keywire takes")
	}
	prefix, suffix := scheme+"://", ":"+strconv.Itoa(int(port))+path
	out := make([]string, 0, min(len(addrs)+1, MaxEndpointAddrs))
	add := func(u string) {
		if len(out) < MaxEndpointAddrs && keywire.ValidEndpoint(u) && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	if host != "" {
		add(prefix + host + ".local" + suffix)
	}
	for _, v4 := range []bool{true, false} {
		for _, a := range addrs {
			a = a.Unmap()
			if !a.IsValid() || a.Is4() != v4 || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.Zone() != "" || a.Is6() && a.IsLinkLocalUnicast() {
				continue
			}
			if v4 {
				add(prefix + a.String() + suffix)
			} else {
				add(prefix + "[" + a.String() + "]" + suffix)
			}
		}
	}
	return out, nil
}

// Endpoints builds the advertisement's LAN URLs, under the host name it is
// advertised by: what a Node publishing ad would list. They are ws URLs,
// as LAN discovery dials an advertisement over ws.
func (a Advert) Endpoints() ([]string, error) {
	if err := a.check(); err != nil {
		return nil, err
	}
	return Endpoints("ws", a.instance(), a.Addrs, a.Port, a.Path)
}

func validHost(h string) bool {
	if len(h) < 1 || len(h) > maxHost || h[0] == '-' || h[len(h)-1] == '-' {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}
