// Package discovery is keywire's optional discovery module
// (spec/discovery.md): a relay helping a person find a Node from a web
// page, by a reach code the Node shows or by listing the Nodes registered
// from the browser's network. It only helps find: the pairing that follows
// proves the Node's key end to end, and the person at the Node still lets
// the device in.
//
// A relay serves it by giving a Relay to its keywire.Relay as
// RelayConfig.Services[keywire.DiscoveryService], with its ClientAddr as
// RelayConfig.ClientAddr, and mounting its Handler; a Node gives its listing with a Publisher. A
// program that imports neither builds none of it.
package discovery

import (
	"crypto/rand"
	"strings"
)

const (
	// ReachLen is a reach code's length.
	ReachLen = 8
	// ReachAlphabet holds the characters of reach codes: no 0, 1, I, L, O
	// or U, which people misread.
	ReachAlphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
)

// NewReachCode returns a fresh reach code, each character drawn uniformly.
func NewReachCode() string {
	b := make([]byte, ReachLen)
	var r [1]byte
	for i := 0; i < len(b); {
		_, _ = rand.Read(r[:])
		// Rejecting the top of the range keeps every character equally likely.
		if int(r[0]) < 256-256%len(ReachAlphabet) {
			b[i] = ReachAlphabet[int(r[0])%len(ReachAlphabet)]
			i++
		}
	}
	return string(b)
}

// NormalizeReach reads a code as a person types it: either case (ASCII
// letters only are upper-cased), with spaces or dashes. It returns "" for
// anything that is not then a reach code, stopping at the first character
// that cannot be one, so that it allocates nothing for longer input.
func NormalizeReach(typed string) string {
	var code [ReachLen]byte
	n := 0
	for i := 0; i < len(typed); i++ {
		c := typed[i]
		switch {
		case c == ' ' || c == '-':
			continue
		case 'a' <= c && c <= 'z':
			c -= 'a' - 'A'
		}
		if n == ReachLen || strings.IndexByte(ReachAlphabet, c) < 0 {
			return ""
		}
		code[n] = c
		n++
	}
	if n != ReachLen {
		return ""
	}
	return string(code[:])
}

// ValidReach reports whether code is a reach code as sent: ReachLen
// characters of ReachAlphabet.
func ValidReach(code string) bool {
	if len(code) != ReachLen {
		return false
	}
	for i := range len(code) {
		if strings.IndexByte(ReachAlphabet, code[i]) < 0 {
			return false
		}
	}
	return true
}
