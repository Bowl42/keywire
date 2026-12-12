package keywire

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"time"
)

// RelayConfig is what NewRelay makes a Relay of, and bounds every resource
// it holds. A zero field takes the default its comment states; a negative
// one is refused.
type RelayConfig struct {
	// Transit enables a single directed corridor on one approved Network.
	Transit *TransitSite
	// Domain is the signature namespace admitted by this relay; zero uses "keywire".
	Domain Domain
	// Keypair is the relay's static key, which devices learn in the
	// handshake; Public must be Private's public key. Zero draws a new one,
	// so that the relay is known by another key after each start.
	Keypair Keypair
	// Networks are the Networks the relay serves; empty serves any.
	Networks []NetworkID
	// PendingHandshakes bounds the handshakes in progress; past it
	// ServeHTTP answers 503. Default 64.
	PendingHandshakes int
	// Sessions bounds the sessions of members and Nodes, all Networks
	// together. Default 1024.
	Sessions int
	// SessionsPerNetwork bounds those of one Network. Default 64.
	SessionsPerNetwork int
	// GuestSessions bounds the guests' sessions, all Networks together.
	// Default 256.
	GuestSessions int
	// GuestSessionsPerNetwork bounds the guests' sessions to one Network
	// the relay serves, whoever the guests are. Default 16.
	GuestSessionsPerNetwork int
	// GuestSessionsPerGrantee bounds those to one Network from one guest
	// Network, or from anonymous guests, all of them together: an
	// anonymous guest is only a key, which anyone may draw. Default 8.
	GuestSessionsPerGrantee int
	// PairSessions bounds the sessions of devices let in only to pair with
	// a Node, all Nodes together. Default 32.
	PairSessions int
	// PairSessionsPerNode bounds those pairing with one Node. Default 2.
	PairSessionsPerNode int
	// PairsPerNodeMinute bounds how many devices pair with one Node a
	// minute. Default 6.
	PairsPerNodeMinute int
	// PairLifetime ends a pairing session, and the connection to the Node
	// it carries, this long after it began. Default 3 min.
	PairLifetime time.Duration
	// ForwardsPerSession bounds the connections one session has forwarded
	// at once; a pairing session has one. Default 8.
	ForwardsPerSession int
	// ForwardsPerNode bounds the connections forwarded to one Node at once.
	// Default 64.
	ForwardsPerNode int
	// HandshakeTimeout bounds each handshake. Default 10 s.
	HandshakeTimeout time.Duration
	// KeptIdleTimeout ends a session that is forwarding a connection only
	// once its device has sent nothing for this long; one forwarding none
	// ends after 45 s. A forward's two legs end together, when either
	// device's session ends or either end resets its leg. Default 60 min,
	// at least 45 s.
	KeptIdleTimeout time.Duration
	// MaxLifetime ends every session this long after it began; the device
	// connects again. Default 24 h.
	MaxLifetime time.Duration
	// Services serve the services a Node opens to a relay (today
	// DiscoveryService alone) on the sessions of owners registering their
	// Node, keyed by service; package discovery implements
	// DiscoveryService. A service not in it is refused as unserved, and a
	// Relay with none keeps nothing for them.
	Services map[byte]RelayService
	// ClientAddr, if set, resolves the client address of each WebSocket
	// the Relay accepts, before its handshake: a session's
	// RelaySession.From. It may not block. Nil resolves none: a relay
	// behind a proxy must say which header to trust, and a relay facing
	// its clients may return the TCP peer.
	ClientAddr func(req *http.Request) (netip.Addr, bool)
	// Log, if set, is told at Info of each session that connects and of
	// what a limit refused, by the first bytes of the Network's id. Nil
	// logs nothing.
	Log *slog.Logger
}

func (c *RelayConfig) defaults() error {
	if c.Keypair == (Keypair{}) {
		k, err := GenerateKeypair()
		if err != nil {
			return err
		}
		c.Keypair = k
	}
	if !c.Keypair.valid() {
		return errors.New("keywire: invalid relay keypair")
	}
	if c.PendingHandshakes == 0 {
		c.PendingHandshakes = 64
	}
	if c.Sessions == 0 {
		c.Sessions = 1024
	}
	if c.SessionsPerNetwork == 0 {
		c.SessionsPerNetwork = 64
	}
	if c.GuestSessions == 0 {
		c.GuestSessions = 256
	}
	if c.GuestSessionsPerNetwork == 0 {
		c.GuestSessionsPerNetwork = 16
	}
	if c.GuestSessionsPerGrantee == 0 {
		c.GuestSessionsPerGrantee = 8
	}
	if c.PairSessions == 0 {
		c.PairSessions = 32
	}
	if c.PairSessionsPerNode == 0 {
		c.PairSessionsPerNode = 2
	}
	if c.PairsPerNodeMinute == 0 {
		c.PairsPerNodeMinute = 6
	}
	if c.PairLifetime == 0 {
		c.PairLifetime = 3 * time.Minute
	}
	if c.ForwardsPerSession == 0 {
		c.ForwardsPerSession = 8
	}
	if c.ForwardsPerNode == 0 {
		c.ForwardsPerNode = 64
	}
	if c.HandshakeTimeout == 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.MaxLifetime == 0 {
		c.MaxLifetime = 24 * time.Hour
	}
	if c.KeptIdleTimeout == 0 {
		c.KeptIdleTimeout = DefaultLimits().KeptIdleTimeout
	}
	for service, svc := range c.Services {
		if !slices.Contains(relayServices, service) {
			return fmt.Errorf("keywire: service %d is not one a Node opens to a relay", service)
		}
		if svc == nil {
			return fmt.Errorf("keywire: relay service %d is nil", service)
		}
	}
	if c.GuestSessions < 1 || c.PairSessions < 1 || c.PairSessionsPerNode < 1 || c.PairsPerNodeMinute < 1 || c.PairLifetime < 0 || c.GuestSessionsPerNetwork < 1 || c.GuestSessionsPerGrantee < 1 || c.PendingHandshakes < 1 || c.Sessions < 1 || c.SessionsPerNetwork < 1 || c.ForwardsPerSession < 1 || c.ForwardsPerNode < 1 || c.HandshakeTimeout < 0 || c.MaxLifetime < 0 {
		return errors.New("keywire: relay limits must be positive")
	}
	if c.KeptIdleTimeout < DefaultLimits().IdleTimeout {
		return errors.New("keywire: relay KeptIdleTimeout must be at least 45 s")
	}
	return nil
}
