package keywire

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// hostSecretSize is the size of a host's loopback secret.
const hostSecretSize = 32

// hostSecret is the secret the devices of one user on one host share, so
// that two ends of a loopback socket prove they are on the same host
// (spec/compression.md, Loopback): 32 random bytes in a file only its
// owner reads, made by whichever device needs it first.
type hostSecret struct {
	path string
	once sync.Once
	key  []byte
	// host is this host's name, bound into the proofs besides the secret:
	// a cache directory shared by hosts (a home on a network file system)
	// shares the secret, not the name.
	host string
}

// defaultHostSecretFile is where the secret is kept unless the
// application says otherwise: under the user's cache directory. Tests
// point it elsewhere.
var defaultHostSecretFile = userHostSecretFile

func userHostSecretFile() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "keywire", "loopback-secret")
}

// get returns the secret, made if there is none yet; nil where it can be
// neither read nor made, and the device then claims no loopback.
func (h *hostSecret) get() []byte {
	if h == nil {
		return nil
	}
	h.once.Do(func() {
		if h.path == "" {
			return
		}
		key, err := readHostSecret(h.path)
		if errors.Is(err, os.ErrNotExist) {
			key, err = makeHostSecret(h.path)
		}
		if err == nil {
			h.key = key
			if h.host == "" {
				h.host, _ = os.Hostname()
			}
		}
	})
	return h.key
}

// readHostSecret reads a secret file: a regular file of exactly 32 bytes
// no one but its owner may read (on Windows, its owner, SYSTEM and
// Administrators).
func readHostSecret(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() != hostSecretSize {
		return nil, errors.New("keywire: loopback secret file is not 32 bytes")
	}
	if err := checkSecretFile(f, fi); err != nil {
		return nil, err
	}
	key := make([]byte, hostSecretSize)
	if _, err := io.ReadFull(f, key); err != nil {
		return nil, err
	}
	return key, nil
}

// makeHostSecret makes the secret file: written whole under another name,
// then linked into place, so that a device reading it never sees part of
// one, and of two devices making it at once, one wins and the other
// reads the winner's.
func makeHostSecret(path string) ([]byte, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key := make([]byte, hostSecretSize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// The file is its owner's from its making: no one else can open it,
	// empty, and read the secret once written.
	tmp, err := createSecretTemp(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readHostSecret(path)
		}
		return nil, err
	}
	return key, nil
}

// Each side's loopback proof is HMAC-SHA256, under the host secret, of
// its role, the host's name and the dialer's ephemeral public key: bound
// to the one handshake and host, and telling nothing of the secret.
const (
	loopbackDialerLabel    = "keywire loopback dialer\x00"
	loopbackResponderLabel = "keywire loopback responder\x00"
)

func loopbackProof(secret []byte, host, label string, ephemeral []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(label))
	m.Write([]byte(host))
	m.Write([]byte{0})
	m.Write(ephemeral)
	return m.Sum(nil)
}

// checkLoopbackProof refuses a proof stated that is not one: of another
// size than 32 bytes, or without a view. No proof is fine: the peer is
// then not loopback.
func checkLoopbackProof(proof, view []byte) error {
	if len(proof) == 0 {
		return nil
	}
	if len(proof) != sha256.Size || len(view) == 0 {
		return errors.New("a malformed loopback proof")
	}
	return nil
}
