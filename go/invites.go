package keywire

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"github.com/openvandra/keywire/go/internal/noise"
)

// MaxInvites bounds the invites a Node holds open at once.
const MaxInvites = 8

// Invite is one open invite: a device that proves Secret may pair, and
// Config.Approve learns which invite it was by ID. Both are the
// application's, drawn uniformly at random; the ID never leaves the Node.
type Invite struct {
	// ID names the invite to the application; it must not be zero, the
	// ID a knock reports.
	ID [16]byte
	// Secret is the pre-shared key the device proves.
	Secret [32]byte
}

var errInvites = errors.New("keywire: invalid invite list")

// openInvites reads Config.Invites once and checks it whole: at most
// MaxInvites, nonzero distinct IDs, distinct secrets. Its length is checked
// before anything is copied.
func openInvites(f func() []Invite) ([]Invite, error) {
	if f == nil {
		return nil, fmt.Errorf("%w: no open invite", errHandshake)
	}
	list := f()
	if len(list) == 0 {
		return nil, fmt.Errorf("%w: no open invite", errHandshake)
	}
	if len(list) > MaxInvites {
		return nil, fmt.Errorf("%w: %w: more than %d", errHandshake, errInvites, MaxInvites)
	}
	out := make([]Invite, len(list))
	copy(out, list)
	for i, a := range out {
		if a.ID == ([16]byte{}) {
			return nil, fmt.Errorf("%w: %w: zero ID", errHandshake, errInvites)
		}
		for _, b := range out[:i] {
			if a.ID == b.ID || a.Secret == b.Secret {
				return nil, fmt.Errorf("%w: %w: repeated invite", errHandshake, errInvites)
			}
		}
	}
	return out, nil
}

// inviteTrial is a responder's XXpsk3 handshake with one candidate secret,
// replayed from the first message with the same ephemeral key.
type inviteTrial struct {
	prologue []byte
	static   noise.Keypair
	// ephemeral seeds the responder's ephemeral key: the same 32 bytes for
	// every try, so each writes the same message 2.
	ephemeral [32]byte
	msg1      []byte
	// binding is the handshake hash after message 2, the same for every
	// candidate: XXpsk3 mixes the PSK only after it.
	binding []byte
}

func (t *inviteTrial) start(psk []byte) (*noise.Handshake, []byte, error) {
	hs, err := noise.New(noise.Config{
		Pattern: noise.XXpsk3, Prologue: t.prologue, Static: t.static, PSK: psk,
		Random: bytes.NewReader(t.ephemeral[:]),
	})
	if err != nil {
		return nil, nil, err
	}
	if payload, err := hs.ReadMessage(t.msg1); err != nil || len(payload) != 0 {
		return nil, nil, fmt.Errorf("%w: pairing message 1", errHandshake)
	}
	msg2, err := hs.WriteMessage(nil)
	if err != nil {
		return nil, nil, err
	}
	return hs, msg2, nil
}

// newInviteTrial draws the ephemeral key and answers message 1; any
// candidate's secret does, as XXpsk3 mixes it only after message 3.
func newInviteTrial(random io.Reader, prologue []byte, static noise.Keypair, msg1 []byte, first [32]byte) (*inviteTrial, []byte, error) {
	if random == nil {
		random = rand.Reader
	}
	t := &inviteTrial{prologue: prologue, static: static, msg1: msg1}
	if _, err := io.ReadFull(random, t.ephemeral[:]); err != nil {
		return nil, nil, err
	}
	hs, msg2, err := t.start(first[:])
	if err != nil {
		return nil, nil, err
	}
	t.binding = bytes.Clone(hs.Hash())
	return t, msg2, nil
}

// match tries message 3 against exactly MaxInvites candidates: the open
// invites in order, then random padding prepared in the same pass. Every
// candidate is tried, none parsed; a padding slot never matches. It
// returns the matching handshake, its message 3 payload, and the
// invite's index.
func (t *inviteTrial) match(random io.Reader, invites []Invite, msg2, msg3 []byte) (*noise.Handshake, []byte, int, error) {
	if random == nil {
		random = rand.Reader
	}
	var candidates [MaxInvites][32]byte
	for i := range candidates {
		if _, err := io.ReadFull(random, candidates[i][:]); err != nil {
			return nil, nil, 0, err
		}
	}
	for i, inv := range invites {
		candidates[i] = inv.Secret
	}
	var (
		won     *noise.Handshake
		payload []byte
		index   = -1
	)
	for i := range candidates {
		hs, again, err := t.start(candidates[i][:])
		if err != nil {
			return nil, nil, 0, err
		}
		if subtle.ConstantTimeCompare(again, msg2) != 1 {
			return nil, nil, 0, errors.New("keywire: invite replay wrote another message 2")
		}
		p, err := hs.ReadMessage(msg3)
		if err == nil && i < len(invites) && won == nil {
			won, payload, index = hs, p, i
		}
	}
	if won == nil {
		return nil, nil, 0, fmt.Errorf("%w: pairing secret not proved", errHandshake)
	}
	return won, payload, index, nil
}
