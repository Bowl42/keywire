// Package locality discovers a remote node on the caller's local IPv4 networks.
// Discovery hints never authorize a TCP connection: a fresh unicast challenge
// must first be signed by the pinned node and received from its on-link address.
package locality

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/dialpolicy"
)

const purpose = "node.locality"
const proofLifetime = 30 * time.Second
const maxResponse = 1 + 2 + keywire.MaxStatementSize + 1 + keywire.MaxSignerProof*1538

// Proof is a short-lived permission to dial one observed destination as the
// authenticated node. Its fields cannot be supplied by an advertisement.
type Proof struct {
	network keywire.NetworkID
	host    keywire.Key
	at      netip.AddrPort
	until   time.Time
	domain  keywire.Domain
}

// URL is the proved node's fixed WebSocket path.
func (p Proof) URL() string { return "ws://" + p.at.String() + "/ws" }

// DialAnonymous dials only the proved destination, with the ordinary pinned
// Noise handshake. Existing context policies still apply; this method does not
// weaken a caller's custom policy. The permission is never used for a relay.
func (p Proof) DialAnonymous(ctx context.Context, app string, static keywire.Keypair, share []byte) (*keywire.Conn, error) {
	if !time.Now().Before(p.until) || !p.at.IsValid() {
		return nil, errors.New("locality: proof expired")
	}
	_, prefixes := interfaces()
	if !onLink(p.at.Addr(), prefixes) {
		return nil, errors.New("locality: destination is no longer on-link")
	}
	ctx = dialpolicy.WithPolicy(ctx, p.policy())
	return keywire.DialAnonymous(ctx, app, p.URL(), p.network, p.host, static, share, p.domain)
}

func (p Proof) policy() dialpolicy.Policy {
	return func(_ context.Context, at netip.AddrPort) error {
		at = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
		if !time.Now().Before(p.until) || at != p.at {
			return errors.New("locality: destination is not the proved IP and port")
		}
		return nil
	}
}

func statementData(nonce [32]byte, at netip.AddrPort) []byte {
	b := make([]byte, 50)
	copy(b, nonce[:])
	ip := at.Addr().As16()
	copy(b[32:], ip[:])
	binary.BigEndian.PutUint16(b[48:], at.Port())
	return b
}
func verify(domain keywire.Domain, network keywire.NetworkID, host keywire.Key, nonce [32]byte, source netip.Addr, response []byte, prefixes []netip.Prefix, now time.Time) (Proof, error) {
	fail := errors.New("locality: invalid source proof")
	if !onLink(source, prefixes) {
		return Proof{}, fail
	}
	st, records, err := decodeResponse(response)
	if err != nil {
		return Proof{}, err
	}
	if len(st.Data) != 50 || subtle.ConstantTimeCompare(st.Data[:32], nonce[:]) != 1 {
		return Proof{}, fail
	}
	ipraw := [16]byte(st.Data[32:48])
	ip := netip.AddrFrom16(ipraw).Unmap()
	port := binary.BigEndian.Uint16(st.Data[48:])
	if ip != source.Unmap() || port == 0 {
		return Proof{}, fail
	}
	peer, err := keywire.VerifyStatementProof(domain, network, st, purpose, records, now)
	if err != nil || peer.Role != keywire.RoleOwner || peer.Key != host {
		return Proof{}, fail
	}
	return Proof{network: network, host: host, at: netip.AddrPortFrom(ip, port), until: now.Add(proofLifetime), domain: domain}, nil
}
func onLink(ip netip.Addr, prefixes []netip.Prefix) bool {
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsLoopback() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
		return false
	}
	for _, prefix := range prefixes {
		if prefix.Contains(ip) && (prefix.Bits() >= 31 || (ip != prefix.Masked().Addr() && prefix.Contains(ip.Next()))) {
			return true
		}
	}
	return false
}
