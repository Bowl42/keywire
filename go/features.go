package keywire

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

// Features are a bit set each side states in its handshake; a
// connection has those both stated (spec/compression.md).
const (
	// featureEncodings is stream encodings, with deflate.
	featureEncodings uint64 = 1 << 0
	// featureAlternates is measured paths: between two owner Nodes, a
	// Node-forwarded connection below the best is retired only by the
	// side that dialed it (spec/paths.md, Measured paths).
	featureAlternates uint64 = 1 << 1
	// featureGenesisRetire is genesis-retire records: the device reads
	// them, so a guest may push them in a revocation set (spec/guest.md).
	featureGenesisRetire uint64 = 1 << 2
	// featureNamedServices is named services: application streams name
	// their application, and roster summaries may carry the digests of the
	// records services sign (spec/drafts/network-services.md). No device
	// states it yet: one that does refuses streams that name none.
	featureNamedServices uint64 = 1 << 3
)

// features are those this device states.
func (c *Config) features() uint64 {
	f := featureGenesisRetire
	if !c.DisableCompression {
		f |= featureEncodings
	}
	if !c.PathRTT.Disabled {
		f |= featureAlternates
	}
	return f
}

// replyFeatures are those a responder states: its own, to a dialer that
// stated features, and none to one that stated none, which may refuse
// any.
func replyFeatures(local, dialer uint64) uint64 {
	if dialer == 0 {
		return 0
	}
	return local
}

// ikPayload is the first IK message's payload: Credentials with the
// dialer's records, features and loopback view, or nothing when it has
// none of them. The view goes only with stream encodings, which alone
// loopback serves.
func ikPayload(records [][]byte, features uint64, loopback, proof []byte) ([]byte, error) {
	if features&featureEncodings == 0 {
		loopback, proof = nil, nil
	}
	if len(records) == 0 && features == 0 {
		return nil, nil
	}
	return proto.Marshal(&wirepb.Credentials{Records: records, Features: features, Loopback: loopback, LoopbackProof: proof})
}

// ikReply is the second IK message's payload: the responder's features,
// loopback view and proof, the view and proof only with stream encodings.
func ikReply(features uint64, loopback, proof []byte) ([]byte, error) {
	if features == 0 {
		return nil, nil
	}
	if features&featureEncodings == 0 {
		loopback, proof = nil, nil
	}
	return proto.Marshal(&wirepb.HandshakeReply{Features: features, Loopback: loopback, LoopbackProof: proof})
}

// readIKReply reads the responder's features, loopback view and proof
// from the second IK message: a dialer that stated no features takes no
// payload at all, and one that stated no loopback view takes none. A view
// is taken with any features, as an earlier responder sends one without
// stream encodings.
func readIKReply(payload []byte, stated uint64, mine []byte) (features uint64, view, proof []byte, err error) {
	if len(payload) == 0 {
		return 0, nil, nil, nil
	}
	if stated == 0 {
		return 0, nil, nil, errors.New("payload in message 2")
	}
	var r wirepb.HandshakeReply
	if err := strictpb.Unmarshal(payload, &r); err != nil {
		return 0, nil, nil, fmt.Errorf("message 2: %w", err)
	}
	if len(r.Loopback) != 0 && (mine == nil || r.Features == 0) {
		return 0, nil, nil, errors.New("message 2: a loopback view not asked for")
	}
	if err := cmp.Or(checkLoopbackView(r.Loopback), checkLoopbackProof(r.LoopbackProof, r.Loopback)); err != nil {
		return 0, nil, nil, fmt.Errorf("message 2: %w", err)
	}
	return r.Features, r.Loopback, r.LoopbackProof, nil
}

// A loopback view is the socket a side runs directly over, as it sees it,
// when both its addresses are loopback addresses: local then remote, each
// a 16-byte IPv6 address (an IPv4 address mapped, ::ffff:a.b.c.d) and a
// 2-byte big-endian port (spec/compression.md, Loopback).
const loopbackViewSize = 2 * (16 + 2)

// loopbackPath is a path over a socket whose addresses it knows.
type loopbackPath interface {
	Loopback() (local, remote netip.AddrPort, ok bool)
}

// loopbackView is path's view, or nil where path does not run directly
// over a loopback socket: a relayed, forwarded or WebRTC path, or a
// socket to another host.
func loopbackView(path msgPath) []byte {
	p, ok := path.(loopbackPath)
	if !ok {
		return nil
	}
	local, remote, ok := p.Loopback()
	if !ok {
		return nil
	}
	b := make([]byte, 0, loopbackViewSize)
	for _, a := range []netip.AddrPort{local, remote} {
		ip := a.Addr().Unmap().As16()
		b = binary.BigEndian.AppendUint16(append(b, ip[:]...), a.Port())
	}
	return b
}

// checkLoopbackView refuses a view stated that is not one: of another
// size, or with an address that is not a loopback address. No view is
// fine.
func checkLoopbackView(v []byte) error {
	if len(v) == 0 {
		return nil
	}
	if len(v) != loopbackViewSize {
		return errors.New("a loopback view of another size")
	}
	for _, a := range []netip.AddrPort{viewAddr(v[:18]), viewAddr(v[18:])} {
		if !a.Addr().IsLoopback() {
			return errors.New("a loopback view of an address that is not loopback")
		}
	}
	return nil
}

func viewAddr(b []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[:16])).Unmap(), binary.BigEndian.Uint16(b[16:]))
}

// endToEndLoopback reports whether two views, a side's and its peer's,
// are of one socket from both ends: each side's local address is the
// other's remote. A relay, forwarder, tunnel or proxy on this host in
// between makes a second socket, whose ports differ.
func endToEndLoopback(mine, theirs []byte) bool {
	if len(mine) != loopbackViewSize || len(theirs) != loopbackViewSize {
		return false
	}
	return viewAddr(mine[:18]) == viewAddr(theirs[18:]) && viewAddr(mine[18:]) == viewAddr(theirs[:18])
}
