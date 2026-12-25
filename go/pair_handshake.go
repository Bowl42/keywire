package keywire

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openvandra/keywire/go/internal/noise"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"github.com/openvandra/keywire/go/observe"
	"google.golang.org/protobuf/proto"
)

// acceptPair runs Noise XXpsk3 against the open invites, or for a knock,
// taken only where knocks is set, plain Noise XX. The dialer proves a
// secret only in its last message, after it has learned our static key;
// acceptInvite tries every candidate on it. Then the pairing waits, up to
// Limits.PairTimeout after base and only while the dialer is there (see
// watchPairing), for Config.Approve to answer.
func acceptPair(ctx, base context.Context, path msgPath, cfg Config, msg []byte, pattern byte, knocks, relayed bool) (*noise.Handshake, Peer, error) {
	if cfg.Approve == nil {
		return nil, Peer{}, fmt.Errorf("%w: no pairing taken", handshakeError(ctx, observe.ClassRefused, errHandshake))
	}
	var (
		hs      *noise.Handshake
		payload []byte
		binding []byte
		method  PairMethod
		invite  [16]byte
		err     error
	)
	switch pattern {
	case patternKnock:
		if !knocks {
			return nil, Peer{}, fmt.Errorf("%w: no knocks taken here", handshakeError(ctx, observe.ClassRefused, errHandshake))
		}
		method = PairKnock
		hs, payload, binding, err = acceptKnock(ctx, path, cfg, msg)
	case patternPair:
		method = PairInvite
		hs, payload, binding, invite, err = acceptInvite(ctx, path, cfg, msg)
	default:
		return nil, Peer{}, fmt.Errorf("%w: unsupported pattern", handshakeError(ctx, observe.ClassProtocol, errHandshake))
	}
	if err != nil {
		return nil, Peer{}, err
	}
	req, err := readPairRequest(payload)
	if err != nil {
		return nil, Peer{}, err
	}
	var peer Peer
	copy(peer.Key[:], hs.RemoteStatic())
	if !checkPairProof(req, binding, peer.Key, cfg.Domain) {
		return nil, Peer{}, fmt.Errorf("%w: signing key not proven", handshakeError(ctx, observe.ClassRefused, errHandshake))
	}
	ctx, cancel := context.WithTimeout(base, cfg.Limits.PairTimeout)
	defer cancel()
	// The dialer going away ends the wait. The watch runs under base, not
	// ctx, as it also reads the dialer's pairDone after the ack.
	watch, unwatch := context.WithCancel(base)
	acked := make(chan struct{})
	var gone error
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		if gone = watchPairing(watch, path, cfg.Limits.PairIdle, acked); gone != nil {
			cancel()
		}
	}()
	defer func() { unwatch(); <-watched }()
	approval := cfg.Approve(ctx, Pairing{Method: method, Key: peer.Key, Request: req, Code: pairingCode(hs.Hash()), Relayed: relayed, Invite: invite})
	if !approval.Allow || ctx.Err() != nil {
		return nil, Peer{}, fmt.Errorf("%w: pairing of %s refused", handshakeError(ctx, observe.ClassRefused, errHandshake), peer.Key)
	}
	grant, err := pairGrant(peer.Key, req, approval, cfg.Roster.now())
	if err != nil {
		return nil, Peer{}, err
	}
	if err := cfg.Roster.Grant(cfg.Signer, grant); err != nil {
		return nil, Peer{}, err
	}
	peer = cfg.Roster.peer(peer.Key)
	credentials := cfg.Roster.Credentials(peer.Key)
	if peer.Role == 0 || len(credentials) == 0 {
		return nil, Peer{}, errHandshake
	}
	local := cfg.features()
	confirmation, err := proto.Marshal(&wirepb.PairAccepted{Credentials: credentials, Features: replyFeatures(local, req.features)})
	if err != nil {
		return nil, Peer{}, err
	}
	// The dialer's last message gets no Noise reply, so confirm under the
	// new keys that it was accepted.
	send, _ := hs.Ciphers()
	ack, err := send.Encrypt(nil, nil, confirmation)
	if err != nil {
		return nil, Peer{}, err
	}
	close(acked)
	if err := path.Write(ctx, ack); err != nil {
		return nil, Peer{}, err
	}
	<-watched
	if gone != nil {
		return nil, Peer{}, gone
	}
	hs.Features = local & req.features
	return hs, peer, nil
}

// acceptKnock runs the responder's Noise XX for a knock and returns its
// message 3 payload and the handshake hash after message 2.
func acceptKnock(ctx context.Context, path msgPath, cfg Config, msg []byte) (*noise.Handshake, []byte, []byte, error) {
	hs, err := noise.New(noise.Config{
		Pattern: noise.XX, Prologue: prologue(cfg.App, cfg.Network, patternKnock), Static: cfg.Keypair.noise(),
	})
	if err != nil {
		return nil, nil, nil, err
	}
	if payload, err := hs.ReadMessage(msg); err != nil || len(payload) != 0 {
		return nil, nil, nil, fmt.Errorf("%w: pairing message 1", errHandshake)
	}
	reply, err := hs.WriteMessage(nil)
	if err != nil {
		return nil, nil, nil, err
	}
	binding := bytes.Clone(hs.Hash())
	if err := path.Write(ctx, reply); err != nil {
		return nil, nil, nil, err
	}
	last, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	payload, err := hs.ReadMessage(last)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: pairing message 3", errHandshake)
	}
	return hs, payload, binding, nil
}

// acceptInvite reads the open invites once, answers message 1, and tries
// message 3 against every candidate (inviteTrial.match). It returns the
// matching handshake, its payload, the handshake hash after message 2 and
// the invite's ID.
func acceptInvite(ctx context.Context, path msgPath, cfg Config, msg []byte) (*noise.Handshake, []byte, []byte, [16]byte, error) {
	invites, err := openInvites(cfg.Invites)
	if err != nil {
		return nil, nil, nil, [16]byte{}, err
	}
	t, reply, err := newInviteTrial(nil, prologue(cfg.App, cfg.Network, patternPair), cfg.Keypair.noise(), msg, invites[0].Secret)
	if err != nil {
		return nil, nil, nil, [16]byte{}, err
	}
	if err := path.Write(ctx, reply); err != nil {
		return nil, nil, nil, [16]byte{}, err
	}
	last, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, nil, nil, [16]byte{}, err
	}
	hs, payload, i, err := t.match(nil, invites, reply, last)
	if err != nil {
		return nil, nil, nil, [16]byte{}, err
	}
	return hs, payload, t.binding, invites[i].ID, nil
}

// pairHandshake tells code the pairing code once it is known, then waits
// for the answer under wait rather than ctx, sending a keepalive every
// keepalive meanwhile. A nil psk knocks.
func pairHandshake(ctx, wait context.Context, path msgPath, app string, network NetworkID, local Keypair, signer Signer, remote Key, psk []byte, req PairRequest, code func(string), keepalive time.Duration, ds ...Domain) (*noise.Handshake, [][]byte, error) {
	pattern, noisePattern := patternPair, noise.XXpsk3
	if psk == nil {
		pattern, noisePattern = patternKnock, noise.XX
	}
	if err := checkPairSigner(req, signer); err != nil {
		return nil, nil, err
	}
	// The request is checked now, with its proof's place held; the proof
	// is signed once message 2 has fixed the binding.
	if _, err := marshalPairRequest(req); err != nil {
		return nil, nil, err
	}
	hs, err := noise.New(noise.Config{
		Pattern: noisePattern, Initiator: true, Prologue: prologue(app, network, pattern), Static: local.noise(), PSK: psk,
	})
	if err != nil {
		return nil, nil, err
	}
	msg, err := hs.WriteMessage(nil)
	if err != nil {
		return nil, nil, err
	}
	if err := path.Write(ctx, append([]byte{wireVersion, pattern}, msg...)); err != nil {
		return nil, nil, err
	}
	reply, err := path.ReadInto(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errHandshake, err)
	}
	// The responder's second message carries nothing.
	if payload, err := hs.ReadMessage(reply); err != nil || len(payload) != 0 {
		if err == nil {
			err = errors.New("payload in message 2")
		}
		return nil, nil, fmt.Errorf("%w: %v", errHandshake, err)
	}
	if !bytes.Equal(hs.RemoteStatic(), remote[:]) {
		return nil, nil, fmt.Errorf("%w: responder is not the invited device", errHandshake)
	}
	if err := provePairRequest(&req, signer, hs.Hash(), local.Public, ds...); err != nil {
		return nil, nil, err
	}
	payload, err := marshalPairRequest(req)
	if err != nil {
		return nil, nil, err
	}
	last, err := hs.WriteMessage(payload)
	if err != nil {
		return nil, nil, err
	}
	if err := path.Write(ctx, last); err != nil {
		return nil, nil, err
	}
	if code != nil {
		code(pairingCode(hs.Hash()))
	}
	stop := keepPairing(wait, path, keepalive)
	ack, err := path.ReadInto(wait, nil)
	stop()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: pairing not confirmed: %v", errHandshake, err)
	}
	_, recv := hs.Ciphers()
	payload, err = recv.Decrypt(nil, nil, ack)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: bad pairing confirmation", errHandshake)
	}
	var accepted wirepb.PairAccepted
	if err := strictpb.Unmarshal(payload, &accepted); err != nil {
		return nil, nil, errHandshake
	}
	if err := checkPairCredentials(network, accepted.Credentials, local.Public, req.Kind, req.SigningKey, time.Now(), ds...); err != nil {
		return nil, nil, err
	}
	if accepted.Features != 0 && req.features == 0 {
		return nil, nil, fmt.Errorf("%w: features to a dialer that stated none", errHandshake)
	}
	if err := path.Write(wait, pairDone); err != nil {
		return nil, nil, err
	}
	hs.Features = req.features & accepted.Features
	return hs, accepted.Credentials, nil
}

// checkPairCredentials refuses credentials from a pairing unless every
// record holds and they admit this device in the role it asked for, with
// the signing key it stated (none if zero).
func checkPairCredentials(network NetworkID, records [][]byte, local Key, kind PairKind, signing [32]byte, now time.Time, ds ...Domain) error {
	state, err := freshRoster(network, records, now, ds...)
	if err != nil {
		return fmt.Errorf("%w: invalid pairing credentials", errHandshake)
	}
	want := roster.RoleMember
	if kind == PairNode {
		want = roster.RoleOwner
	}
	if role, _, ok := state.Admit([32]byte(local), now); !ok || role != want {
		return fmt.Errorf("%w: pairing credentials do not admit this device", errHandshake)
	}
	var granted [32]byte
	if kind == PairNode {
		granted, _, _ = state.OwnerRank([32]byte(local))
	} else {
		for _, m := range state.Members(now) {
			if m.NoiseKey == [32]byte(local) {
				granted = m.SigningKey
			}
		}
	}
	if granted != signing {
		return fmt.Errorf("%w: pairing credentials do not carry this device's signing key", errHandshake)
	}
	return nil
}

// pairGrant is the record that lets in the device with key that asked with
// req, on the terms of approval.
func pairGrant(key Key, req PairRequest, approval Approval, now time.Time) (Grant, error) {
	if req.Kind == PairNode {
		if !approval.Expires.IsZero() || approval.Temporary {
			return Grant{}, errors.New("keywire: a Node joins as an owner, which does not expire")
		}
		if len(approval.Meta) != 0 {
			return Grant{}, errors.New("keywire: a Node states its own Meta in its node record")
		}
		return Grant{Kind: GrantOwnerAdd, Noise: key, Name: req.Name, Signing: req.SigningKey}, nil
	}
	expires := approval.Expires
	if expires.IsZero() {
		expires = now.Add(DefaultMemberLifetime)
	}
	if !expires.After(now) {
		return Grant{}, errors.New("keywire: Approval.Expires must be after now")
	}
	if len(approval.Meta) > MaxMeta {
		return Grant{}, fmt.Errorf("keywire: Approval.Meta must be at most %d bytes", MaxMeta)
	}
	return Grant{Kind: GrantMember, Noise: key, Name: req.Name, Signing: req.SigningKey, Meta: slices.Clone(approval.Meta), Expires: expires, Temporary: approval.Temporary}, nil
}
