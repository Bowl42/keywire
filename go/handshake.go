package keywire

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"github.com/openvandra/keywire/go/observe"
)

// The dialer's first message is: version | pattern | Noise message. Both
// header bytes and the NetworkID are bound into the handshake via the
// prologue, so a peer of another Network or version cannot complete it.
const (
	wireVersion byte = 1
	patternIK   byte = 1
	patternPair byte = 2
	// patternKnock pairs without an invite, on a person's word alone.
	patternKnock byte = 3
)

const headerSize = 2

// maxWireMessage is the largest path message either side accepts.
const maxWireMessage = headerSize + noise.MaxMessage

var errHandshake = errors.New("keywire: handshake failed")

// prologue binds a handshake between devices: "keywire" 0x00 | version |
// pattern | NetworkID | app length | app.
func prologue(app string, network NetworkID, pattern byte) []byte {
	p := relayPrologue(network, pattern)
	p = append(p, byte(len(app)))
	return append(p, app...)
}

// relayPrologue binds a handshake with a relay, which serves every
// application: "keywire" 0x00 | version | pattern | NetworkID.
func relayPrologue(network NetworkID, pattern byte) []byte {
	p := append([]byte("keywire"), 0, wireVersion, pattern)
	return append(p, network[:]...)
}

// dialHandshake dials remote with IK, stating the dialer's records and
// features, and claiming no loopback.
func dialHandshake(ctx context.Context, path msgPath, app string, network NetworkID, local Keypair, remote Key, records [][]byte, features uint64) (*noise.Handshake, error) {
	return dialHandshakeOn(ctx, path, app, network, local, remote, records, features, nil)
}

// dialHandshakeOn is dialHandshake, claiming loopback with host's secret
// where path runs directly over a loopback socket.
func dialHandshakeOn(ctx context.Context, path msgPath, app string, network NetworkID, local Keypair, remote Key, records [][]byte, features uint64, host *hostSecret) (*noise.Handshake, error) {
	claim, err := newLoopbackClaim(path, features, host)
	if err != nil {
		return nil, err
	}
	var view, proof []byte
	if claim != nil {
		view, proof = claim.view, claim.proof
	}
	payload, err := ikPayload(records, features, view, proof)
	if err != nil {
		return nil, err
	}
	return dialIKWith(ctx, path, app, network, local, remote, payload, features, claim)
}

// loopbackClaim is what a dialer states to claim loopback: its view and
// its proof, made with the host's secret over the ephemeral key it then
// uses (priv, which the handshake draws as its random ephemeral).
type loopbackClaim struct {
	view, proof, secret, ephemeral, priv []byte
	host                                 string
}

// newLoopbackClaim makes a claim where path runs directly over a loopback
// socket, stream encodings are stated, and the host's secret is at hand;
// nil otherwise.
func newLoopbackClaim(path msgPath, features uint64, host *hostSecret) (*loopbackClaim, error) {
	view := loopbackView(path)
	if features&featureEncodings == 0 || view == nil {
		return nil, nil
	}
	secret := host.get()
	if secret == nil {
		return nil, nil
	}
	name := host.host
	priv := make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, err
	}
	e, err := noise.GenerateKeypair(bytes.NewReader(priv))
	if err != nil {
		return nil, err
	}
	return &loopbackClaim{view: view, proof: loopbackProof(secret, name, loopbackDialerLabel, e.Public), secret: secret, host: name, ephemeral: e.Public, priv: priv}, nil
}

// dialIK dials with payload in message 1, which states features.
func dialIK(ctx context.Context, path msgPath, app string, network NetworkID, local Keypair, remote Key, payload []byte, features uint64) (*noise.Handshake, error) {
	return dialIKWith(ctx, path, app, network, local, remote, payload, features, nil)
}

// dialIKWith is dialIK, the payload carrying claim, if not nil: the
// handshake then takes its ephemeral key from the claim.
func dialIKWith(ctx context.Context, path msgPath, app string, network NetworkID, local Keypair, remote Key, payload []byte, features uint64, claim *loopbackClaim) (*noise.Handshake, error) {
	cfg := noise.Config{
		Pattern: noise.IK, Initiator: true, Prologue: prologue(app, network, patternIK),
		Static: local.noise(), RemoteStatic: remote[:],
	}
	if claim != nil {
		cfg.Random = bytes.NewReader(claim.priv)
	}
	hs, err := noise.New(cfg)
	if err != nil {
		return nil, err
	}
	msg, err := hs.WriteMessage(payload)
	if err != nil {
		return nil, err
	}
	if err := path.Write(ctx, append([]byte{wireVersion, patternIK}, msg...)); err != nil {
		return nil, err
	}
	reply, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHandshake, err)
	}
	// The responder's second message carries its features, if both
	// sides have any.
	payload, err = hs.ReadMessage(reply)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", handshakeError(ctx, observe.ClassProtocol, errHandshake), err)
	}
	var mine []byte
	if claim != nil {
		mine = claim.view
	}
	theirs, view, proof, err := readIKReply(payload, features, mine)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", handshakeError(ctx, observe.ClassProtocol, errHandshake), err)
	}
	hs.Features = features & theirs
	// Loopback: one socket from its two ends, and the responder holds
	// this host's secret.
	hs.Loopback = claim != nil && endToEndLoopback(mine, view) &&
		hmac.Equal(proof, loopbackProof(claim.secret, claim.host, loopbackResponderLabel, claim.ephemeral))
	return hs, nil
}

// acceptHandshake answers only dialers admitted by the roster, those that
// prove an open invite's secret and, where knocks is set, those that knock;
// anyone else gets no reply at all. A pairing waits for its answer under
// base rather than ctx.
func acceptHandshake(ctx, base context.Context, path msgPath, cfg Config, knocks bool) (*noise.Handshake, Peer, error) {
	first, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, Peer{}, err
	}
	if len(first) < headerSize || first[0] != wireVersion {
		return nil, Peer{}, fmt.Errorf("%w: unsupported version", handshakeError(ctx, observe.ClassProtocol, errHandshake))
	}
	switch first[1] {
	case patternIK, patternGuest:
		return acceptDevice(ctx, path, cfg, first[headerSize:], first[1])
	case patternPair, patternKnock:
		return acceptPair(ctx, base, path, cfg, first[headerSize:], first[1], knocks, false)
	}
	return nil, Peer{}, fmt.Errorf("%w: unsupported pattern", handshakeError(ctx, observe.ClassProtocol, errHandshake))
}

func acceptIK(ctx context.Context, path msgPath, cfg Config, msg []byte) (*noise.Handshake, Peer, error) {
	hs, err := noise.New(noise.Config{
		Pattern: noise.IK, Prologue: prologue(cfg.App, cfg.Network, patternIK), Static: cfg.Keypair.noise(),
	})
	if err != nil {
		return nil, Peer{}, err
	}
	payload, err := hs.ReadMessage(msg)
	if err != nil {
		return nil, Peer{}, fmt.Errorf("%w: %v", handshakeError(ctx, observe.ClassProtocol, errHandshake), err)
	}
	peer := cfg.Roster.peer(Key(hs.RemoteStatic()))
	var credentials wirepb.Credentials
	if len(payload) != 0 {
		if err := strictpb.Unmarshal(payload, &credentials); err != nil || len(credentials.Records) > roster.MaxCredentials {
			return nil, Peer{}, handshakeError(ctx, observe.ClassProtocol, errHandshake)
		}
	}
	// A loopback view goes only with features, a proof only with a view;
	// a view is taken with any features, as an earlier dialer sends one
	// without stream encodings.
	if checkLoopbackView(credentials.Loopback) != nil || checkLoopbackProof(credentials.LoopbackProof, credentials.Loopback) != nil ||
		len(credentials.Loopback) != 0 && credentials.Features == 0 {
		return nil, Peer{}, handshakeError(ctx, observe.ClassProtocol, errHandshake)
	}
	if peer.Role == 0 && len(credentials.Records) != 0 {
		if _, err := cfg.Roster.Apply(credentials.Records); err != nil {
			return nil, Peer{}, err
		}
		peer = cfg.Roster.peer(peer.Key)
	}
	if peer.Role == 0 {
		return nil, Peer{}, fmt.Errorf("%w: %s not admitted", handshakeError(ctx, observe.ClassRefused, errHandshake), peer.Key)
	}
	local := cfg.features()
	// Loopback where the dialer's view is of this side's socket from its
	// other end, and its proof shows it holds this host's secret; this
	// side then answers with its own view and proof, and both sides
	// agree.
	var mine, proof []byte
	loopback := false
	if local&featureEncodings != 0 && len(credentials.LoopbackProof) != 0 {
		if secret := cfg.hostSecret.get(); secret != nil {
			e := hs.PeerEphemeral()
			mine = loopbackView(path)
			loopback = endToEndLoopback(mine, credentials.Loopback) &&
				hmac.Equal(credentials.LoopbackProof, loopbackProof(secret, cfg.hostSecret.host, loopbackDialerLabel, e))
			if loopback {
				proof = loopbackProof(secret, cfg.hostSecret.host, loopbackResponderLabel, e)
			} else {
				mine = nil
			}
		}
	}
	payload, err = ikReply(replyFeatures(local, credentials.Features), mine, proof)
	if err != nil {
		return nil, Peer{}, err
	}
	reply, err := hs.WriteMessage(payload)
	if err != nil {
		return nil, Peer{}, err
	}
	if err := path.Write(ctx, reply); err != nil {
		return nil, Peer{}, err
	}
	hs.Features = local & credentials.Features
	hs.Loopback = loopback
	return hs, peer, nil
}
