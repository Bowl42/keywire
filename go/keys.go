package keywire

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"

	"github.com/openvandra/keywire/go/internal/noise"
)

// Key is an X25519 public key; a device is identified by its static Key.
type Key [32]byte

// String returns k in lowercase hex.
func (k Key) String() string { return hex.EncodeToString(k[:]) }

// NodeID names a Node in its Network, whatever its keys: 128 random bits,
// drawn when an owner first makes it an owner.
type NodeID [16]byte

// String returns id in lowercase hex.
func (id NodeID) String() string { return hex.EncodeToString(id[:]) }

// Keypair is a device's static X25519 key.
type Keypair struct {
	// Private is the private key; it never leaves the device.
	Private [32]byte
	// Public is Private's public key, by which the device is known.
	Public Key
}

// GenerateKeypair draws a new static key from crypto/rand.
func GenerateKeypair() (Keypair, error) {
	k, err := noise.GenerateKeypair(nil)
	if err != nil {
		return Keypair{}, err
	}
	var kp Keypair
	copy(kp.Private[:], k.Private)
	copy(kp.Public[:], k.Public)
	return kp, nil
}

// valid reports whether Public is Private's public key.
func (kp Keypair) valid() bool {
	private, err := ecdh.X25519().NewPrivateKey(kp.Private[:])
	return err == nil && bytes.Equal(private.PublicKey().Bytes(), kp.Public[:])
}

func (kp Keypair) noise() noise.Keypair {
	return noise.Keypair{Private: kp.Private[:], Public: kp.Public[:]}
}

// NetworkID is the hash of a Network's genesis owner key.
type NetworkID [32]byte

// Peer is the authenticated remote side of a Conn.
type Peer struct {
	// Key is the peer's static key, which the handshake proved.
	Key Key
	// Role is what the roster admits the peer as when it connected, or
	// RoleGuest; zero for a peer not yet in this device's roster, such as
	// the Node a device is pairing with.
	Role Role
	// Name is the name the roster gives the peer, empty for a guest.
	Name string
	// Node is the Node an owner or service peer is, from the roster entry
	// for its key; it is zero for members.
	Node NodeID
	// App is the application a member or service peer belongs to, as the
	// owner that let it in decided; empty for none and for an owner. It is
	// what the roster said as the peer connected: Conn.AdmittedPeer says it
	// as of now.
	App string
	// Forwarded says the connection runs through another Node or a relay.
	Forwarded bool
	// Relayed says the connection runs through a relay.
	Relayed bool
	// Guest is set for RoleGuest alone.
	Guest *GuestPeer
	// claim is, at a relay, the record a Node's records admitted it by,
	// which decides who holds its registration.
	claim *nodeClaim
}

// isNode reports whether p is a Node, owner or service: one others dial,
// whose paths are watched closely.
func (p *Peer) isNode() bool { return p.Role == RoleOwner || p.Role == RoleService }
