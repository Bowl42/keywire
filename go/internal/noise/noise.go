// Package noise runs the Noise handshakes keywire uses, both with the
// 25519_AESGCM_SHA256 suite so browsers can implement them with WebCrypto.
package noise

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/flynn/noise"
)

// MaxMessage is the Noise limit on any handshake or transport message.
const MaxMessage = noise.MaxMsgLen

const (
	keySize = 32
	tagSize = 16
)

type Pattern int

const (
	// IK authenticates two roster members; the initiator knows the
	// responder's static key.
	IK Pattern = iota + 1
	// XXpsk3 pairs a new device using the one-time secret from an invite.
	XXpsk3
	// XX authenticates a relay session without a pre-shared key.
	XX
)

var suite = noise.NewCipherSuite(noise.DH25519, aesGCMFunc{}, noise.HashSHA256)

// aesGCMFunc is Noise's AESGCM, the nonce a big-endian counter in its last
// 8 bytes, as flynn/noise's own; but each cipher keeps its nonce in place,
// where that one builds a fresh one on the heap for every message. A
// CipherState, and so its cipher, is used by one goroutine at a time.
type aesGCMFunc struct{}

func (aesGCMFunc) CipherName() string { return "AESGCM" }

func (aesGCMFunc) Cipher(k [32]byte) noise.Cipher {
	block, err := aes.NewCipher(k[:])
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return &aesGCM{aead: gcm}
}

type aesGCM struct {
	aead  cipher.AEAD
	nonce [12]byte
}

func (c *aesGCM) Encrypt(out []byte, n uint64, ad, plaintext []byte) []byte {
	binary.BigEndian.PutUint64(c.nonce[4:], n)
	return c.aead.Seal(out, c.nonce[:], plaintext, ad)
}

func (c *aesGCM) Decrypt(out []byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	binary.BigEndian.PutUint64(c.nonce[4:], n)
	return c.aead.Open(out, c.nonce[:], ciphertext, ad)
}

var ErrTooLarge = errors.New("noise: message exceeds limit")

type Keypair struct {
	Private []byte
	Public  []byte
}

func GenerateKeypair(random io.Reader) (Keypair, error) {
	if random == nil {
		random = rand.Reader
	}
	k, err := noise.DH25519.GenerateKeypair(random)
	if err != nil {
		return Keypair{}, err
	}
	return Keypair{Private: k.Private, Public: k.Public}, nil
}

type Config struct {
	Pattern   Pattern
	Initiator bool
	Prologue  []byte
	Static    Keypair
	// RemoteStatic is required for the IK initiator.
	RemoteStatic []byte
	// PSK is required for XXpsk3.
	PSK []byte
	// Random supplies ephemeral keys; nil means crypto/rand.
	Random io.Reader
}

type Handshake struct {
	state      *noise.HandshakeState
	initiator  bool
	send, recv *Cipher
	// Features are those both sides stated in the handshake's payloads,
	// set by the caller that read them, for the connection it starts.
	Features uint64
	// Loopback is set where both sides stated a view of one loopback
	// socket, from its two ends (spec/compression.md, Loopback).
	Loopback bool
}

func New(c Config) (*Handshake, error) {
	if len(c.Static.Private) != keySize || len(c.Static.Public) != keySize {
		return nil, errors.New("noise: static keypair must be 32-byte X25519 keys")
	}
	nc := noise.Config{
		CipherSuite:   suite,
		Random:        c.Random,
		Initiator:     c.Initiator,
		Prologue:      c.Prologue,
		StaticKeypair: noise.DHKey{Private: c.Static.Private, Public: c.Static.Public},
	}
	if nc.Random == nil {
		nc.Random = rand.Reader
	}
	switch c.Pattern {
	case IK:
		nc.Pattern = noise.HandshakeIK
		if c.Initiator {
			if len(c.RemoteStatic) != keySize {
				return nil, errors.New("noise: IK initiator needs the 32-byte remote static key")
			}
			nc.PeerStatic = c.RemoteStatic
		}
	case XX:
		nc.Pattern = noise.HandshakeXX
	case XXpsk3:
		if len(c.PSK) != keySize {
			return nil, errors.New("noise: XXpsk3 needs a 32-byte PSK")
		}
		nc.Pattern = noise.HandshakeXX
		nc.PresharedKey = c.PSK
		nc.PresharedKeyPlacement = 3
	default:
		return nil, fmt.Errorf("noise: unknown pattern %d", c.Pattern)
	}
	s, err := noise.NewHandshakeState(nc)
	if err != nil {
		return nil, err
	}
	return &Handshake{state: s, initiator: c.Initiator}, nil
}

func (h *Handshake) WriteMessage(payload []byte) ([]byte, error) {
	msg, a, b, err := h.state.WriteMessage(nil, payload)
	if err != nil {
		return nil, err
	}
	if len(msg) > MaxMessage {
		return nil, ErrTooLarge
	}
	h.finish(a, b)
	return msg, nil
}

func (h *Handshake) ReadMessage(msg []byte) ([]byte, error) {
	if len(msg) > MaxMessage {
		return nil, ErrTooLarge
	}
	payload, a, b, err := h.state.ReadMessage(nil, msg)
	if err != nil {
		return nil, err
	}
	h.finish(a, b)
	return payload, nil
}

// finish keeps the split ciphers; a encrypts initiator-to-responder.
func (h *Handshake) finish(a, b *noise.CipherState) {
	if a == nil {
		return
	}
	if h.initiator {
		h.send, h.recv = &Cipher{a}, &Cipher{b}
	} else {
		h.send, h.recv = &Cipher{b}, &Cipher{a}
	}
}

func (h *Handshake) Done() bool { return h.send != nil }

// RemoteStatic is the peer's authenticated static key once it has been read.
func (h *Handshake) RemoteStatic() []byte { return h.state.PeerStatic() }

// PeerEphemeral is the peer's ephemeral public key, once a message
// carrying it was read.
func (h *Handshake) PeerEphemeral() []byte { return h.state.PeerEphemeral() }

// Hash is the handshake hash, used as channel binding (pairing SAS).
func (h *Handshake) Hash() []byte { return h.state.ChannelBinding() }

// Ciphers returns the transport ciphers after the handshake is done.
func (h *Handshake) Ciphers() (send, recv *Cipher) { return h.send, h.recv }

// Cipher protects transport messages in one direction.
type Cipher struct{ cs *noise.CipherState }

// Encrypt appends the sealed plaintext to out. out may be plaintext[:0] to
// encrypt in place, given 16 bytes of spare capacity.
func (c *Cipher) Encrypt(out, ad, plaintext []byte) ([]byte, error) {
	if len(plaintext)+tagSize > MaxMessage {
		return nil, ErrTooLarge
	}
	return c.cs.Encrypt(out, ad, plaintext)
}

// Decrypt appends the opened ciphertext to out; out may be ciphertext[:0].
func (c *Cipher) Decrypt(out, ad, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) > MaxMessage {
		return nil, ErrTooLarge
	}
	return c.cs.Decrypt(out, ad, ciphertext)
}
