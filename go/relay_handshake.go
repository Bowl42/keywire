package keywire

import (
	"context"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"github.com/openvandra/keywire/go/observe"
	"google.golang.org/protobuf/proto"
)

const patternRelay byte = 4
const relayHeaderSize = headerSize + 32
const maxRelayMessage = relayHeaderSize + noise.MaxMessage

// handshake admits a dial to the Network url names. A first message naming
// another Network gets no reply.
func (r *Relay) handshake(ctx context.Context, path msgPath, url NetworkID) (*noise.Handshake, NetworkID, Peer, error) {
	var network NetworkID
	first, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, network, Peer{}, err
	}
	if len(first) < relayHeaderSize || first[0] != wireVersion || first[1] != patternRelay {
		return nil, network, Peer{}, errHandshake
	}
	copy(network[:], first[headerSize:relayHeaderSize])
	if network != url || !r.allowed(network) {
		return nil, network, Peer{}, errHandshake
	}
	hs, err := noise.New(noise.Config{Pattern: noise.XX, Prologue: relayPrologue(network, patternRelay), Static: r.cfg.Keypair.noise()})
	if err != nil {
		return nil, network, Peer{}, err
	}
	payload, err := hs.ReadMessage(first[relayHeaderSize:])
	if err != nil || len(payload) != 0 {
		return nil, network, Peer{}, errHandshake
	}
	welcome, err := proto.Marshal(&wirepb.RelayWelcome{})
	if err != nil {
		return nil, network, Peer{}, err
	}
	reply, err := hs.WriteMessage(welcome)
	if err != nil {
		return nil, network, Peer{}, err
	}
	if err = path.Write(ctx, reply); err != nil {
		return nil, network, Peer{}, err
	}
	binding := append([]byte(nil), hs.Hash()...)
	third, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, network, Peer{}, err
	}
	payload, err = hs.ReadMessage(third)
	if err != nil {
		return nil, network, Peer{}, errHandshake
	}
	var hello wirepb.RelayHello
	if strictpb.Unmarshal(payload, &hello) != nil || len(hello.Records) > roster.MaxCredentials {
		return nil, network, Peer{}, errHandshake
	}
	if len(hello.PairNode) != 0 {
		peer, err := relayPairer(&hello, Key(hs.RemoteStatic()), time.Now().Add(r.cfg.PairLifetime))
		return hs, network, peer, err
	}
	if hello.Guest != nil {
		peer, err := relayGuest(&hello, network, Key(hs.RemoteStatic()), binding, time.Now(), r.cfg.Domain)
		return hs, network, peer, err
	}
	// A member or an owner proves itself with records alone.
	if hello.Invite != nil || len(hello.InviteSignature) != 0 || hello.Knock {
		return nil, network, Peer{}, errHandshake
	}
	now := time.Now()
	state := roster.New([32]byte(network), r.cfg.Domain)
	result, err := state.Apply(hello.Records, now)
	if err != nil {
		return nil, network, Peer{}, errHandshake
	}
	for _, result := range result.Results {
		if !result.Accepted {
			return nil, network, Peer{}, errHandshake
		}
	}
	key := Key(hs.RemoteStatic())
	role, name, ok := state.Admit([32]byte(key), now)
	if !ok {
		return nil, network, Peer{}, errHandshake
	}
	// Relay admission uses expiry at now, without the roster's clock-skew grace.
	if role == roster.RoleMember {
		for _, member := range state.Members(now) {
			if member.NoiseKey == [32]byte(key) && member.ExpiresMs <= uint64(now.UnixMilli()) {
				return nil, network, Peer{}, errHandshake
			}
		}
	}
	peer := Peer{Key: key, Role: Role(role), Name: name, App: state.App([32]byte(key), now)}
	if node, ok := state.Node([32]byte(key), now); ok {
		peer.Node = NodeID(node.NodeID)
		peer.claim = &nodeClaim{signing: node.SigningKey, rank: node.Rank, records: hello.Records}
		if role == roster.RoleService {
			if node.ExpiresMs <= uint64(now.UnixMilli()) {
				return nil, network, Peer{}, errHandshake
			}
			peer.claim.expires = time.UnixMilli(int64(node.ExpiresMs))
		}
	}
	return hs, network, peer, nil
}

// dialRelayHandshake registers with a relay.
func dialRelayHandshake(ctx context.Context, path msgPath, cfg Config) (*noise.Handshake, error) {
	return dialRelayHello(ctx, path, cfg, cfg.Network, func([]byte) *wirepb.RelayHello {
		return &wirepb.RelayHello{Records: cfg.Roster.Credentials(cfg.Keypair.Public)}
	})
}

func dialRelayHello(ctx context.Context, path msgPath, cfg Config, network NetworkID, hello func([]byte) *wirepb.RelayHello) (*noise.Handshake, error) {
	hs, err := noise.New(noise.Config{Pattern: noise.XX, Initiator: true, Prologue: relayPrologue(network, patternRelay), Static: cfg.Keypair.noise()})
	if err != nil {
		return nil, err
	}
	first, err := hs.WriteMessage(nil)
	if err != nil {
		return nil, err
	}
	header := append([]byte{wireVersion, patternRelay}, network[:]...)
	if err := path.Write(ctx, append(header, first...)); err != nil {
		return nil, err
	}
	second, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, err
	}
	payload, err := hs.ReadMessage(second)
	if err != nil {
		return nil, handshakeError(ctx, observe.ClassProtocol, err)
	}
	if strictpb.Unmarshal(payload, &wirepb.RelayWelcome{}) != nil {
		return nil, handshakeError(ctx, observe.ClassProtocol, errHandshake)
	}
	payload, err = proto.Marshal(hello(hs.Hash()))
	if err != nil {
		return nil, err
	}
	third, err := hs.WriteMessage(payload)
	if err != nil {
		return nil, err
	}
	if err := path.Write(ctx, third); err != nil {
		return nil, err
	}
	return hs, nil
}
