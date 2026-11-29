// Package urls holds the one grammar every keywire implementation takes for
// the URLs devices exchange: endpoints and relays (ws, wss).
//
//	url    = scheme "://" host [ ":" port ] [ path ]
//	host   = name | ipv4 | "[" ipv6 "]"
//	name   = label *( "." label )        ; lowercase; the last label not all digits
//	label  = 1*63( a-z | 0-9 | "-" )     ; not starting or ending with "-"
//	ipv4   = four decimal octets 0-255, without leading zeros
//	ipv6   = RFC 5952 canonical text, no zone, not IPv4-mapped
//	port   = 1-65535, without leading zeros
//	path   = "/" *( unreserved | "/" )   ; unreserved = A-Z a-z 0-9 - . _ ~
//
// No user info, query or fragment, and nothing else.
package urls

import (
	"net/netip"
	"strings"
)

// MaxEndpoint bounds the URLs, in bytes.
const MaxEndpoint = 128

// Endpoint reports whether s is a ws or wss URL in the grammar.
func Endpoint(s string) bool {
	return len(s) <= MaxEndpoint && valid(s, "ws", "wss")
}

// Page reports whether s is an http or https URL in the shared grammar.
func Page(s string) bool { return len(s) <= MaxEndpoint && valid(s, "http", "https") }

// MaxOrigin bounds a page's origin, in bytes.
const MaxOrigin = 200

// Origin reports whether s is a web page's origin in the grammar: http or
// https, a host and an optional port, and no path.
func Origin(s string) bool {
	_, rest, _ := strings.Cut(s, "://")
	return len(s) <= MaxOrigin && !strings.Contains(rest, "/") && valid(s, "http", "https")
}

// HostPort reports whether s is a host and a port, host ":" port, in the
// grammar, as STUN servers are named.
func HostPort(s string) bool {
	i := strings.LastIndexByte(s, ':')
	if i < 0 || strings.IndexByte(s, '/') >= 0 || strings.HasPrefix(s, "[") && !strings.HasSuffix(s[:i], "]") {
		return false
	}
	return len(s) <= MaxEndpoint && valid("ws://"+s, "ws", "ws")
}

func valid(s string, schemes ...string) bool {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || scheme != schemes[0] && scheme != schemes[1] {
		return false
	}
	authority, path, hasPath := strings.Cut(rest, "/")
	if hasPath && !validPath(path) {
		return false
	}
	host, port := authority, ""
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return false
		}
		host, port = authority[:end+1], authority[end+1:]
		if !validIPv6(host[1:end]) {
			return false
		}
	} else {
		if i := strings.IndexByte(authority, ':'); i >= 0 {
			host, port = authority[:i], authority[i:]
		}
		if !validName(host) {
			return false
		}
	}
	return port == "" || validPort(port)
}

func validName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !nameByte(c) {
				return false
			}
		}
	}
	if !allDigits(labels[len(labels)-1]) {
		return true
	}
	// A name ending in digits is an IPv4 address, in its one spelling.
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4() && addr.String() == host
}

func validIPv6(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is6() && !addr.Is4In6() && addr.Zone() == "" && addr.String() == s
}

func validPort(s string) bool {
	if len(s) < 2 || len(s) > 6 || s[0] != ':' || s[1] == '0' || !allDigits(s[1:]) {
		return false
	}
	n := 0
	for i := 1; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n <= 65535
}

func validPath(path string) bool {
	for i := 0; i < len(path); i++ {
		c := path[i]
		if !pathByte(c) {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func nameByte(c byte) bool { return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' }

func pathByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-._~/", c) >= 0
}
