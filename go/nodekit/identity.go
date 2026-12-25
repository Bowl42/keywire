package nodekit

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"

	keywire "github.com/openvandra/keywire/go"
)

// Identity is a device's keys and the Network they belong to.
type Identity struct {
	Keypair keywire.Keypair
	// Seed is the seed of the device's Ed25519 signing key.
	Seed    [32]byte
	Network keywire.NetworkID
}

// Signer is the device's signing key.
func (id Identity) Signer() keywire.Signer { return keywire.NewSigner(id.Seed) }

// Genesis reports whether the identity's Network is its own: one it began
// as the first owner, rather than joined.
func (id Identity) Genesis(ds ...keywire.Domain) bool {
	return id.Network == keywire.GenesisNetwork(id.Signer().Public(), ds...)
}

// NewIdentity draws new keys, for a new Network of which they are the
// first owner.
func NewIdentity(ds ...keywire.Domain) (Identity, error) {
	id, err := newIdentity(keywire.NetworkID{})
	if err != nil {
		return Identity{}, err
	}
	id.Network = keywire.GenesisNetwork(id.Signer().Public(), ds...)
	return id, nil
}

func newIdentity(network keywire.NetworkID) (Identity, error) {
	kp, err := keywire.GenerateKeypair()
	if err != nil {
		return Identity{}, err
	}
	id := Identity{Keypair: kp, Network: network}
	if _, err := rand.Read(id.Seed[:]); err != nil {
		return Identity{}, err
	}
	return id, nil
}

// IdentityStore keeps a device's identity.
type IdentityStore interface {
	// Load returns the identity kept, with ok false if there is none.
	Load() (id Identity, ok bool, err error)
	Save(Identity) error
}

// IdentityFile keeps the identity in a file at path, readable only by its
// owner. It holds the private keys: anyone who reads it is the device.
func IdentityFile(path string) IdentityStore { return identityFile{path} }

type identityFile struct{ path string }

// identityJSON is the file's one form, as Save writes it.
type identityJSON struct {
	Version int    `json:"version"`
	Noise   string `json:"noise"`
	Signing string `json:"signing"`
	Network string `json:"network"`
}

const maxIdentityFile = 512

func (f identityFile) Load() (Identity, bool, error) {
	b, ok, err := readFile(f.path, maxIdentityFile)
	if err != nil || !ok {
		return Identity{}, false, err
	}
	var j identityJSON
	invalid := fmt.Errorf("nodekit: %s is not an identity file as nodekit writes it", f.path)
	if err := strictJSON(b, &j); err != nil || j.Version != 1 {
		return Identity{}, false, invalid
	}
	noise, ok1 := hexKey(j.Noise)
	seed, ok2 := hexKey(j.Signing)
	network, ok3 := hexKey(j.Network)
	if !ok1 || !ok2 || !ok3 {
		return Identity{}, false, invalid
	}
	kp, err := keypairOf(noise)
	if err != nil {
		return Identity{}, false, invalid
	}
	return Identity{Keypair: kp, Seed: seed, Network: keywire.NetworkID(network)}, true, nil
}

func (f identityFile) Save(id Identity) error {
	b, err := json.Marshal(identityJSON{Version: 1, Noise: hex.EncodeToString(id.Keypair.Private[:]), Signing: hex.EncodeToString(id.Seed[:]), Network: hex.EncodeToString(id.Network[:])})
	if err != nil {
		return err
	}
	return writeFile(f.path, b)
}

// MemoryIdentity keeps the identity in memory only.
func MemoryIdentity() IdentityStore { return &memoryIdentity{} }

type memoryIdentity struct {
	mu sync.Mutex
	id *Identity
}

func (m *memoryIdentity) Load() (Identity, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.id == nil {
		return Identity{}, false, nil
	}
	return *m.id, true, nil
}

func (m *memoryIdentity) Save(id Identity) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.id = &id
	return nil
}

// keypairOf is the X25519 keypair of a private key.
func keypairOf(private [32]byte) (keywire.Keypair, error) {
	key, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil {
		return keywire.Keypair{}, err
	}
	return keywire.Keypair{Private: private, Public: keywire.Key(key.PublicKey().Bytes())}, nil
}

// hexKey reads 32 bytes in lowercase hex.
func hexKey(s string) ([32]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != s {
		return [32]byte{}, false
	}
	return [32]byte(b), true
}
