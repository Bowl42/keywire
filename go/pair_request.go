package keywire

import (
	"errors"
	"time"

	"github.com/openvandra/keywire/go/internal/domain"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

// PairKind is what a device asks to become by pairing.
type PairKind uint8

const (
	// PairDevice asks to become a member.
	PairDevice PairKind = 1
	// PairNode asks to become an owner Node, with PairRequest.SigningKey.
	PairNode PairKind = 2
)

// PairRequest is what a device asking to pair says of itself.
type PairRequest struct {
	// Kind is what it asks to become. Required.
	Kind PairKind
	// Name is how its record names it, as ValidName requires. Required.
	Name string
	// SigningKey is the Ed25519 key the device signs with: required for
	// PairNode, which signs records and tokens with it once an owner;
	// optional for PairDevice, which signs statements with it, zero for
	// none. The dialer proves it holds the key with Config.Signer, whose
	// public key it must be; the device's record then carries it.
	SigningKey [32]byte
	// Data is what the application has the device bring, at most
	// MaxPairData bytes. keywire only bounds it: Config.Approve reads it.
	Data []byte
	// proof is SigningKey's signature binding it to the handshake
	// (signingKeyMessage); zero with no SigningKey.
	proof [64]byte
	// features are the dialer's, stated with the request.
	features uint64
}

// MaxPairData bounds PairRequest.Data, in bytes.
const MaxPairData = 1024

// PairMethod is how a device asks to pair.
type PairMethod uint8

const (
	// PairInvite proves the secret of an open invite (Config.Invites).
	PairInvite PairMethod = 1
	// PairKnock brings no secret: only the pairing code, which the person
	// approving compares, tells the two ends they reached each other. A
	// Node takes knocks only where it chose to (Network.Knocks, and
	// Config.RelayPairing for its relays).
	PairKnock PairMethod = 2
)

// Pairing is a device asking to pair, for Config.Approve to decide.
type Pairing struct {
	// Method is how the device asks.
	Method PairMethod
	// Key is the device's static key, which a grant admits.
	Key Key
	// Request is what the device says of itself.
	Request PairRequest
	// Code is the pairing code both ends show.
	Code string
	// Relayed says the device came through one of this Node's relays.
	Relayed bool
	// Invite is the ID of the open invite the device proved, zero for a
	// knock.
	Invite [16]byte
}

// Approval is Config.Approve's answer.
type Approval struct {
	// Allow lets the device in; without it, it is refused.
	Allow bool
	// Expires ends a device's membership: after now, and
	// DefaultMemberLifetime from now if zero. A Node joins as an owner,
	// which does not expire, and must leave it zero.
	Expires time.Time
	// Temporary marks a device's member record (see Member.Temporary).
	Temporary bool
	// Meta is what the device's member record says of it for the
	// application, at most MaxMeta bytes. A Node joins as an owner, whose
	// record carries none, and publishes its own node record instead: it
	// must be empty for a Node.
	Meta []byte
}

// DefaultMemberLifetime is how long a paired device stays a member when
// Approval.Expires is zero.
const DefaultMemberLifetime = 30 * 24 * time.Hour

func readPairRequest(payload []byte) (PairRequest, error) {
	var wire wirepb.PairRequest
	if err := strictpb.Unmarshal(payload, &wire); err != nil {
		return PairRequest{}, errHandshake
	}
	if !roster.ValidName(wire.Name) || len(wire.Data) > MaxPairData {
		return PairRequest{}, errHandshake
	}
	// A signing key comes with its proof, and a proof with its key.
	if len(wire.SigningKey) == 0 && len(wire.SigningProof) != 0 || len(wire.SigningKey) != 0 && len(wire.SigningProof) != 64 {
		return PairRequest{}, errHandshake
	}
	if len(wire.SigningKey) != 0 && (len(wire.SigningKey) != 32 || !roster.ValidSigningKey([32]byte(wire.SigningKey))) {
		return PairRequest{}, errHandshake
	}
	req := PairRequest{Name: wire.Name, Data: wire.Data, features: wire.Features}
	if len(wire.SigningKey) != 0 {
		req.SigningKey, req.proof = [32]byte(wire.SigningKey), [64]byte(wire.SigningProof)
	}
	switch wire.Kind {
	case wirepb.PairKind_PAIR_KIND_DEVICE:
		req.Kind = PairDevice
		return req, nil
	case wirepb.PairKind_PAIR_KIND_NODE:
		if len(wire.SigningKey) == 0 {
			return PairRequest{}, errHandshake
		}
		req.Kind = PairNode
		return req, nil
	default:
		return PairRequest{}, errHandshake
	}
}

func marshalPairRequest(req PairRequest) ([]byte, error) {
	wire := &wirepb.PairRequest{Kind: wirepb.PairKind(req.Kind), Name: req.Name, Data: req.Data, Features: req.features}
	if req.SigningKey != [32]byte{} {
		wire.SigningKey, wire.SigningProof = req.SigningKey[:], req.proof[:]
	}
	payload, err := proto.Marshal(wire)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, errHandshake
	}
	if _, err := readPairRequest(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// checkPairSigner refuses a request stating a key s does not hold, before
// any pairing is dialed.
func checkPairSigner(req PairRequest, s Signer) error {
	if req.SigningKey == ([32]byte{}) {
		return nil
	}
	if len(s.private) == 0 || s.Public() != req.SigningKey {
		return errors.New("keywire: PairRequest.SigningKey must be Config.Signer's public key")
	}
	return nil
}

// signingKeyMessage is what a pairing dialer signs to prove it holds the
// signing key it states: "<domain> signing key v1" 0x00 | the handshake
// hash after message 2 | its static key.
func signingKeyMessage(binding []byte, local Key, ds ...Domain) []byte {
	d := domain.Choose(ds).String()
	b := make([]byte, 0, len(d)+len(" signing key v1\x00")+len(binding)+len(local))
	b = append(b, d+" signing key v1\x00"...)
	b = append(b, binding...)
	return append(b, local[:]...)
}

// provePairRequest sets req's proof for the handshake binding, signed with
// s, which must hold req.SigningKey. A request with no key needs none.
func provePairRequest(req *PairRequest, s Signer, binding []byte, local Key, ds ...Domain) error {
	if req.SigningKey == ([32]byte{}) {
		return nil
	}
	if err := checkPairSigner(*req, s); err != nil {
		return err
	}
	sig, err := roster.SignBytes(s.private, signingKeyMessage(binding, local, ds...))
	if err != nil {
		return err
	}
	req.proof = [64]byte(sig)
	return nil
}

// checkPairProof reports whether req's proof, if it states a key, binds
// the key to this handshake and the dialer's static key.
func checkPairProof(req PairRequest, binding []byte, remote Key, ds ...Domain) bool {
	if req.SigningKey == ([32]byte{}) {
		return true
	}
	return roster.VerifyBytes(req.SigningKey, req.proof[:], signingKeyMessage(binding, remote, ds...))
}
