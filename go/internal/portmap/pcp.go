package portmap

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// PCP (RFC 6887) MAP requests and responses: a 24-byte header followed by
// the 36-byte MAP opcode body.
const (
	pcpVersion       = 2
	pcpOpMap         = 1
	pcpReply         = 0x80
	pcpUnsuppVersion = 1
	pcpSize          = 60
	ipProtoUDP       = 17
)

var errPCPVersion = errors.New("portmap: gateway does not speak PCP version 2")

// nonceKey makes nonces stable for a gateway and local address within this
// process, so that calling Map again renews the same mapping.
var nonceKey = func() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}()

func pcpNonce(gateway netip.Addr, local netip.AddrPort) (n [12]byte) {
	h := hmac.New(sha256.New, nonceKey)
	h.Write(gateway.AsSlice())
	h.Write(local.Addr().AsSlice())
	h.Write(binary.BigEndian.AppendUint16(nil, local.Port()))
	copy(n[:], h.Sum(nil))
	return n
}

func pcpRequest(local netip.AddrPort, nonce [12]byte, suggest netip.AddrPort, lifetime uint32) []byte {
	b := make([]byte, pcpSize)
	b[0] = pcpVersion
	b[1] = pcpOpMap
	binary.BigEndian.PutUint32(b[4:8], lifetime)
	client := local.Addr().As16()
	copy(b[8:24], client[:])
	copy(b[24:36], nonce[:])
	b[36] = ipProtoUDP
	binary.BigEndian.PutUint16(b[40:42], local.Port())
	binary.BigEndian.PutUint16(b[42:44], suggest.Port())
	// An IPv4 address is written IPv4-mapped (::ffff:0.0.0.0 when unset);
	// an IPv6 one, which only a removal names, as it is.
	ext := suggest.Addr().Unmap()
	if ext.Is4() {
		ext = netip.AddrFrom16(ext.As16())
	}
	addr := ext.As16()
	copy(b[44:60], addr[:])
	return b
}

type pcpResult struct {
	code     byte
	lifetime uint32
	external netip.AddrPort
}

// parsePCP accepts a reply to the request for local with nonce.
func parsePCP(b []byte, local netip.AddrPort, nonce [12]byte) (pcpResult, bool) {
	if len(b) < 4 {
		return pcpResult{}, false
	}
	// NAT-PMP and older PCP servers answer with their own version and an
	// unsupported-version result (RFC 6887 section 9).
	if b[0] != pcpVersion {
		return pcpResult{code: pcpUnsuppVersion}, true
	}
	if len(b) < pcpSize || b[1] != pcpReply|pcpOpMap {
		return pcpResult{}, false
	}
	if !bytes.Equal(b[24:36], nonce[:]) || b[36] != ipProtoUDP || binary.BigEndian.Uint16(b[40:42]) != local.Port() {
		return pcpResult{}, false
	}
	return pcpResult{
		code:     b[3],
		lifetime: binary.BigEndian.Uint32(b[4:8]),
		external: netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[44:60])).Unmap(), binary.BigEndian.Uint16(b[42:44])),
	}, true
}

func pcpCall(ctx context.Context, gateway netip.Addr, local netip.AddrPort, suggest netip.AddrPort, lifetime uint32) (pcpResult, error) {
	conn, err := dialGateway(gateway, local.Addr())
	if err != nil {
		return pcpResult{}, err
	}
	defer func() { _ = conn.Close() }()
	nonce := pcpNonce(gateway, local)
	var res pcpResult
	err = exchange(ctx, conn, pcpRequest(local, nonce, suggest, lifetime), func(b []byte) bool {
		r, ok := parsePCP(b, local, nonce)
		res = r
		return ok
	})
	switch {
	case err != nil:
		return pcpResult{}, fmt.Errorf("portmap: PCP: %w", err)
	case res.code == pcpUnsuppVersion:
		return pcpResult{}, errPCPVersion
	case res.code != 0:
		return pcpResult{}, fmt.Errorf("portmap: PCP result code %d", res.code)
	}
	return res, nil
}

func pcpMap(ctx context.Context, gateway netip.Addr, local netip.AddrPort, lifetime uint32) (Mapping, error) {
	suggest := netip.AddrPortFrom(netip.IPv4Unspecified(), local.Port())
	res, err := pcpCall(ctx, gateway, local, suggest, lifetime)
	if err != nil {
		return Mapping{}, err
	}
	if res.lifetime == 0 || res.external.Port() == 0 {
		return Mapping{}, errors.New("portmap: PCP granted no mapping")
	}
	m := Mapping{
		External: res.external,
		Protocol: ProtocolPCP,
		Expires:  time.Now().Add(time.Duration(res.lifetime) * time.Second),
	}
	// Only an IPv4 mapping was asked for: an IPv6 one is the gateway's
	// error, not a second NAT, so it is removed and the next protocol tried.
	if !res.external.Addr().Is4() {
		_ = pcpUnmap(ctx, gateway, local, res.external)
		return Mapping{}, fmt.Errorf("portmap: PCP granted %v to an IPv4 request", res.external.Addr())
	}
	if !reachable(res.external.Addr()) {
		_ = pcpUnmap(ctx, gateway, local, res.external)
		return m, ErrDoubleNAT
	}
	return m, nil
}

func pcpUnmap(ctx context.Context, gateway netip.Addr, local, external netip.AddrPort) error {
	_, err := pcpCall(ctx, gateway, local, external, 0)
	return err
}
