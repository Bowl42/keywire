package keywire

import (
	"context"
	"encoding/hex"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/noise"
	"github.com/Bowl42/keywire/go/internal/roster"
	"github.com/Bowl42/keywire/go/internal/wspath"
)

type relayNode struct {
	network NetworkID
	node    NodeID
}
type relaySession struct {
	transit, registering bool
	conn                 *Conn
	path                 msgPath
	network              NetworkID
	forwards             int
	incoming             int
	// pairs counts devices let in to pair with this Node since pairsSince.
	pairs      int
	pairsSince time.Time
	// registered is the session as RelayConfig.Services know it, for an
	// owner registering its Node at a relay serving any.
	registered *RelaySession
	// told is closed once every service has been told of registered: the
	// session serves streams from the moment it starts, and a Node may
	// open a service before then.
	told chan struct{}
}

// Relay admits roster credentials and forwards encrypted connections within
// a Network. It sees which Networks and Nodes its sessions belong to, never
// what they carry.
type Relay struct {
	transit  transitState
	cfg      RelayConfig
	pending  chan struct{}
	mu       sync.Mutex
	sessions map[*relaySession]struct{}
	nodes    map[relayNode]*relaySession
	closed   bool
	done     chan struct{}
	workers  sync.WaitGroup
	observe  func([]byte)
}

// NewRelay makes a Relay of cfg, checking every field. The caller serves it
// with ServeHTTP, and answers STUN at STUNPort with ServeSTUN.
func NewRelay(cfg RelayConfig) (*Relay, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	if err := cfg.checkTransit(); err != nil {
		return nil, err
	}
	cfg.Networks = slices.Clone(cfg.Networks)
	cfg.Services = maps.Clone(cfg.Services)
	return &Relay{cfg: cfg, pending: make(chan struct{}, cfg.PendingHandshakes), sessions: make(map[*relaySession]struct{}), nodes: make(map[relayNode]*relaySession), done: make(chan struct{})}, nil
}

func (r *Relay) allowed(id NetworkID) bool {
	return len(r.cfg.Networks) == 0 || slices.Contains(r.cfg.Networks, id)
}

// ServeHTTP accepts a session over WebSocket, at a URL whose path names
// the Network. It returns when the session ends.
func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		http.Error(w, "closed", http.StatusServiceUnavailable)
		return
	}
	select {
	case r.pending <- struct{}{}:
	default:
		r.mu.Unlock()
		r.log("pending handshake limit", NetworkID{})
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	r.workers.Add(1)
	r.mu.Unlock()
	defer r.workers.Done()
	if offersTransit(req.Header) || req.URL.Path == transitCapabilities {
		r.serveTransit(w, req)
		return
	}
	var from netip.Addr
	if r.cfg.ClientAddr != nil {
		if a, ok := r.cfg.ClientAddr(req); ok {
			from = a
		}
	}
	session := r.accept(w, req, from)
	<-r.pending
	if session == nil {
		return
	}
	defer r.remove(session)
	r.wait(session, req.Context())
}

// An explicit transit offer must never fall through to ordinary relay
// handling, even when both protocols occur in the same upgrade request.
func offersTransit(h http.Header) bool {
	for _, field := range h.Values("Sec-WebSocket-Protocol") {
		for token := range strings.SplitSeq(field, ",") {
			if strings.Trim(token, " \t") == transitProtocol {
				return true
			}
		}
	}
	return false
}

func (r *Relay) accept(w http.ResponseWriter, req *http.Request, from netip.Addr) *relaySession {
	network, ok := relayURLNetwork(req.URL.Path)
	switch {
	case !ok:
		http.Error(w, "no network", http.StatusBadRequest)
		return nil
	case !r.allowed(network):
		http.Error(w, "network not served", http.StatusForbidden)
		return nil
	case wspath.RefuseOtherVersion(w, req):
		return nil
	}
	path, err := wspath.Accept(w, req, maxRelayMessage)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(req.Context(), r.cfg.HandshakeTimeout)
	defer cancel()
	// Close also interrupts handshakes, which otherwise have no session yet.
	go func() {
		select {
		case <-r.done:
			_ = path.Close()
		case <-ctx.Done():
		}
	}()
	hs, _, peer, err := r.handshake(ctx, path, network)
	if err != nil {
		_ = path.Close()
		return nil
	}
	return r.attachFrom(path, hs, network, peer, from)
}

func (r *Relay) attach(path msgPath, hs *noise.Handshake, network NetworkID, peer Peer) *relaySession {
	return r.attachFrom(path, hs, network, peer, netip.Addr{})
}

// attachFrom attaches a session whose WebSocket came from from, as
// RelayConfig.ClientAddr resolved it; invalid for none.
func (r *Relay) attachFrom(path msgPath, hs *noise.Handshake, network NetworkID, peer Peer, from netip.Addr) *relaySession {
	r.mu.Lock()
	count, total, guestCount, guestTotal, granteeCount := 0, 0, 0, 0, 0
	for session := range r.sessions {
		p := session.conn.Peer()
		if p.Guest != nil && p.Guest.pairing {
			continue
		}
		if p.Role == RoleGuest {
			guestTotal++
			if peer.Guest != nil && session.network == network {
				guestCount++
				if relayGrantee(p) == relayGrantee(peer) {
					granteeCount++
				}
			}
		} else {
			total++
			if session.network == network {
				count++
			}
		}
	}
	for _, slot := range r.transit.active {
		if slot.guest {
			guestTotal++
			if slot.network == network {
				guestCount++
				if peer.Guest != nil && peer.Grantee().Anonymous {
					granteeCount++
				}
			}
		} else {
			total++
			if slot.network == network {
				count++
			}
		}
	}
	var old *relaySession
	if peer.Role == RoleOwner && peer.Node != (NodeID{}) {
		old = r.nodes[relayNode{network, peer.Node}]
		if old != nil && !displaces(peer, old.conn.Peer()) {
			r.mu.Unlock()
			_ = path.Close()
			r.log("node registered by another key", network)
			return nil
		}
	}
	replacement := 0
	if old != nil {
		replacement = 1
	}
	limited := total-replacement >= r.cfg.Sessions || count-replacement >= r.cfg.SessionsPerNetwork
	if peer.Role == RoleGuest {
		limited = guestTotal >= r.cfg.GuestSessions || guestCount >= r.cfg.GuestSessionsPerNetwork || granteeCount >= r.cfg.GuestSessionsPerGrantee
	}
	if peer.Guest != nil && peer.Guest.pairing {
		limited = !r.admitPairerLocked(network, peer.Guest.node, time.Now())
	}
	if r.closed || limited {
		r.mu.Unlock()
		_ = path.Close()
		r.log("session limit", network)
		return nil
	}
	if replacement != 0 {
		delete(r.sessions, old)
	}
	session := &relaySession{path: path, network: network, told: make(chan struct{})}
	registers := peer.Role == RoleOwner && peer.Node != (NodeID{})
	if registers && len(r.cfg.Services) != 0 && peer.claim != nil {
		session.registered = &RelaySession{Network: network, Node: peer.Node, Key: peer.Key, Name: peer.Name, From: from, Since: time.Now(), credentials: peer.claim.records}
	}
	limits := DefaultLimits()
	limits.KeptIdleTimeout = r.cfg.KeptIdleTimeout
	c := newConn(path, hs, peer, false, limits, nil, func(c *Conn, cfg *mux.Config) {
		session.conn = c
		// A relay is no application peer: what devices say to each other
		// goes inside the connections it forwards.
		cfg.RefuseApplication = true
		cfg.Services[2] = r.forwardService(session)
		if t := r.cfg.Transit; t != nil && t.Terminal && registers && network == t.Route.Network {
			cfg.Services[transitRegistration] = r.registerTransit(session)
		}
		if session.registered != nil {
			for service, svc := range r.cfg.Services {
				cfg.Services[service] = r.serveRelayService(session, svc)
			}
		}
	})
	r.sessions[session] = struct{}{}
	if registers {
		r.nodes[relayNode{network, peer.Node}] = session
	}
	r.mu.Unlock()
	if session.registered != nil {
		for _, svc := range r.cfg.Services {
			svc.Registered(session.registered)
		}
	}
	close(session.told)
	if old != nil {
		old.replace()
	}
	c.expireGuest()
	r.log("connected", network)
	return session
}

// relayGrantee is who a guest's sessions count against at a relay: its
// Network, or every anonymous guest together.
func relayGrantee(p Peer) Grantee {
	if p.Guest.Anonymous {
		return Grantee{Anonymous: true}
	}
	return p.Grantee()
}

// nodeClaim is the owner-add an owner's records admitted it by at a relay:
// its signing key and the rank of that owner-add.
type nodeClaim struct {
	signing [32]byte
	rank    roster.Rank
	// records are the credentials it proved itself with.
	records [][]byte
}

// displaces reports whether peer, an owner registering its Node, takes the
// registration over from old, the owner holding it. The same key does: a
// Node restarting, or a second process of it, which it tells it was
// replaced. So does the same owner by a later owner-add, its Noise key
// rotated: old's key is no longer the Node's. Any other key is refused,
// the registration staying with old: another owner claiming the same Node
// conflicts with it in any roster holding both, which admits neither.
func displaces(peer, old Peer) bool {
	if peer.Key == old.Key {
		return true
	}
	return peer.claim != nil && old.claim != nil && peer.claim.signing == old.claim.signing && peer.claim.rank.Above(old.claim.rank)
}

func (r *Relay) remove(s *relaySession) {
	_ = s.conn.Close()
	r.mu.Lock()
	delete(r.sessions, s)
	key := relayNode{s.network, s.conn.Peer().Node}
	if r.nodes[key] == s {
		delete(r.nodes, key)
	}
	ended := s.registered
	r.mu.Unlock()
	if ended != nil {
		for _, svc := range r.cfg.Services {
			svc.Ended(ended)
		}
	}
}

// Sessions counts the connected sessions.
func (r *Relay) Sessions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// Close ends every session and refuses new ones. It always returns nil.
func (r *Relay) Close() error {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		close(r.done)
		for s := range r.sessions {
			_ = s.conn.Close()
		}
	}
	r.mu.Unlock()
	r.workers.Wait()
	return nil
}

func (r *Relay) log(event string, network NetworkID) {
	if r.cfg.Log != nil {
		r.cfg.Log.Info("relay "+event, "network", hex.EncodeToString(network[:4]))
	}
}

func (r *Relay) wait(session *relaySession, ctx context.Context) {
	timer := time.NewTimer(r.cfg.MaxLifetime)
	defer timer.Stop()
	select {
	case <-session.conn.Done():
	case <-ctx.Done():
	case <-r.done:
	case <-timer.C:
	}
}
