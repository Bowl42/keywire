package keywire

import (
	"net/netip"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
)

// DiscoveryService is the service on which a Node gives a relay its
// discovery listing (spec/discovery.md).
const DiscoveryService = 6

// RelayServices are the services a Node opens to a relay, which a Relay
// serves only through RelayConfig.Services: the core assigns them, and
// any other service a Node opens to a relay is refused.
var relayServices = []byte{DiscoveryService}

// RelayService serves one of the services a Node opens to a relay
// (RelayConfig.Services), on the sessions of owners registering their
// Node; package discovery implements DiscoveryService.
type RelayService interface {
	// Registered is told of an owner session as it registers. It may not
	// block.
	Registered(s *RelaySession)
	// Ended is told, once, of a session Registered was, as it ends. It may
	// not block.
	Ended(s *RelaySession)
	// Serve handles a stream of the service the session opened, on a
	// goroutine of its own; it owns st, and must close or reset it, and
	// return once st is reset: Relay.Close waits for it.
	Serve(s *RelaySession, st *Stream)
}

// RelaySession is an owner's session at a Relay, as its RelayServices see
// it: a handle unique to the session, so that a service keys what it
// holds by it. Every service is handed the same one.
type RelaySession struct {
	// Network and Node are what the session registered.
	Network NetworkID
	Node    NodeID
	// Key is the owner's Noise key, and Name its name.
	Key  Key
	Name string
	// From is the client address RelayConfig.ClientAddr resolved for the
	// session's WebSocket; invalid if none.
	From netip.Addr
	// Since is when it registered.
	Since time.Time
	// credentials are the records the owner proved itself with.
	credentials [][]byte
}

// Credentials returns a copy of the records the owner proved itself with
// in its handshake, which admit it in an empty roster of its Network.
func (s *RelaySession) Credentials() [][]byte {
	out := make([][]byte, len(s.credentials))
	for i, r := range s.credentials {
		out[i] = append([]byte(nil), r...)
	}
	return out
}

// serveRelayService routes service on an owner's session to its
// RelayService.
func (r *Relay) serveRelayService(session *relaySession, svc RelayService) func(*mux.Stream) {
	return func(st *mux.Stream) {
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			st.Reset(CodeCancel)
			return
		}
		r.workers.Add(1)
		r.mu.Unlock()
		go func() {
			defer r.workers.Done()
			<-session.told
			svc.Serve(session.registered, session.conn.stream(st))
		}()
	}
}
