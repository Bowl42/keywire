package keywire

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Bowl42/keywire/go/dialpolicy"
)

const (
	transitProtocol     = "keywire.transit.v1"
	transitCapabilities = "/.well-known/keywire-transit"
	transitRegistration = 10
	transitDelivery     = 11
	transitSetup        = 10 * time.Second
)

type TransitEndpoint struct {
	URL        string
	Noise      Key
	Sign       [32]byte
	Generation uint64
}

// Corridor is directed and static. The wire never carries a dial address.
type Corridor struct {
	Network     NetworkID
	First, Last TransitEndpoint
	local       bool // loopback fixtures
}

type TransitSite struct {
	Route       Corridor
	Terminal    bool
	SigningSeed [32]byte
}

func (c Corridor) Valid() bool {
	if c.Network == (NetworkID{}) || c.First.Noise == c.Last.Noise || c.First.Sign == c.Last.Sign || c.First.URL == c.Last.URL {
		return false
	}
	for _, s := range []TransitEndpoint{c.First, c.Last} {
		u, err := url.Parse(s.URL)
		if err != nil || len(s.URL) > 2048 || u.ForceQuery || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" || u.Scheme != "wss" && (!c.local || u.Scheme != "ws") || s.Noise == (Key{}) || s.Sign == ([32]byte{}) || s.Generation == 0 {
			return false
		}
	}
	return true
}

func (c *RelayConfig) checkTransit() error {
	if c.Transit == nil {
		return nil
	}
	t := *c.Transit
	site := t.Route.First
	if t.Terminal {
		site = t.Route.Last
	}
	if !t.Route.Valid() || site.Noise != c.Keypair.Public || t.SigningSeed == ([32]byte{}) || !bytes.Equal(ed25519.NewKeyFromSeed(t.SigningSeed[:])[32:], site.Sign[:]) {
		return errors.New("keywire: invalid transit site credentials or corridor")
	}
	c.Transit = &t
	return nil
}

func (c Corridor) binding() []byte {
	b := append([]byte(transitProtocol+"\x00"), c.Network[:]...)
	for _, s := range []TransitEndpoint{c.First, c.Last} {
		b = append(b, s.URL...)
		b = append(b, 0)
		b = append(b, s.Noise[:]...)
		b = append(b, s.Sign[:]...)
		b = binary.BigEndian.AppendUint64(b, s.Generation)
	}
	return b
}

func (c Corridor) context(ctx context.Context) context.Context {
	if c.local {
		return ctx
	}
	return dialpolicy.WithPolicy(ctx, dialpolicy.Public(nil))
}

func (c Corridor) ID() [32]byte { return sha256.Sum256(c.binding()) }
func (c Corridor) prefix(role byte) []byte {
	h := c.ID()
	return append(h[:], role, transitRegistration)
}
func (t *TransitSite) manifest(now time.Time) []byte {
	role := byte(1)
	if t.Terminal {
		role = 2
	}
	b := t.Route.prefix(role)
	b = binary.BigEndian.AppendUint64(b, uint64(now.Add(time.Minute).Unix()))
	return append(b, ed25519.Sign(ed25519.NewKeyFromSeed(t.SigningSeed[:]), b)...)
}

// TerminalManifest signs an offline, terminal-only capability. The seed
// stays with the operator. Traffic still requires a live pinned handshake.
// expires must lie in (0, 24 h] from now, and a verifier accepts the
// capability only while its remaining time is in that range. Issue for 23 h
// in operation: the hour of margin absorbs clock skew and the time between
// refreshes.
func (c Corridor) TerminalManifest(seed [32]byte, expires time.Time) (binding, manifest []byte, err error) {
	key := ed25519.NewKeyFromSeed(seed[:])
	if !c.Valid() || !bytes.Equal(key[32:], c.Last.Sign[:]) || time.Until(expires) <= 0 || time.Until(expires) > 24*time.Hour {
		return nil, nil, ErrRefused
	}
	b := c.prefix(2)
	b[33] |= 128
	b = binary.BigEndian.AppendUint64(b, uint64(expires.Unix()))
	return c.binding(), append(b, ed25519.Sign(key, b)...), nil
}

func (c Corridor) verifyManifest(b []byte, terminal bool, now time.Time) bool {
	site, role := c.First, byte(1)
	if terminal {
		site, role = c.Last, 2
	}
	prefix := c.prefix(role)
	ttl := 90 * time.Second
	if terminal && len(b) == len(prefix)+72 && b[33] == transitRegistration|128 {
		prefix[33] |= 128
		ttl = 24 * time.Hour
	}
	if len(b) != len(prefix)+8+64 || !bytes.HasPrefix(b, prefix) {
		return false
	}
	expires := time.Unix(int64(binary.BigEndian.Uint64(b[len(prefix):])), 0)
	return expires.After(now) && expires.Sub(now) <= ttl && ed25519.Verify(site.Sign[:], b[:len(b)-64], b[len(b)-64:])
}

func (c Corridor) check(ctx context.Context, terminal bool) error {
	if !c.Valid() {
		return ErrRefused
	}
	site := c.First
	if terminal {
		site = c.Last
	}
	u, _ := url.Parse(site.URL)
	u.Scheme = "https"
	if c.local {
		u.Scheme = "http"
	}
	u.Path = transitCapabilities
	ctx = c.context(ctx)
	client, closeHTTP, err := dialpolicy.HTTPClient(ctx, http.DefaultClient)
	if err != nil {
		return err
	}
	defer closeHTTP()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return ErrUnreachable
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1025))
	if err != nil || !c.verifyManifest(b, terminal, time.Now()) {
		return ErrRefused
	}
	return nil
}
