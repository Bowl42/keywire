package locality

import (
	"errors"
	keywire "github.com/openvandra/keywire/go"
	"net/netip"
	"time"
)

type challenge struct {
	source netip.AddrPort
	nonce  [32]byte
}

// Unverified hints never reserve a slot for the lifetime of discovery.
type challenges struct {
	pending []challenge
	sent    int
}

func (c *challenges) contains(source netip.AddrPort) bool {
	for _, pending := range c.pending {
		if pending.source == source {
			return true
		}
	}
	return false
}
func (c *challenges) add(source netip.AddrPort, nonce [32]byte) bool {
	if c.sent == 16 {
		return false
	}
	c.sent++
	if len(c.pending) == 4 {
		c.pending = c.pending[1:]
	}
	c.pending = append(c.pending, challenge{source, nonce})
	return true
}
func (c *challenges) prove(domain keywire.Domain, network keywire.NetworkID, host keywire.Key, source netip.AddrPort, b []byte, prefixes []netip.Prefix, now time.Time) (Proof, error) {
	for i, pending := range c.pending {
		if pending.source != source {
			continue
		}
		proof, err := verify(domain, network, host, pending.nonce, source.Addr(), b, prefixes, now)
		if err != nil {
			return Proof{}, err
		}
		c.pending = append(c.pending[:i], c.pending[i+1:]...)
		return proof, nil
	}
	return Proof{}, errors.New("locality: no outstanding challenge")
}
