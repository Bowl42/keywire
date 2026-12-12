package keywire

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/Bowl42/keywire/go/internal/mux"
	"github.com/Bowl42/keywire/go/internal/wirepb"
	"google.golang.org/protobuf/proto"
)

type transitState struct {
	draining bool
	active   map[[16]byte]transitSlot
	recent   map[[16]byte]time.Time
}

type transitSlot struct {
	network NetworkID
	key     Key
	node    NodeID
	guest   bool
}

func (r *Relay) reserve(t transitTicket, p Peer) (*relaySession, func(), error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	route := r.cfg.Transit.Route
	n := route.Network
	isGuest := t[72] == 1
	if r.closed || r.transit.draining || !t.valid(now) || p.Key != t.caller() || !r.allowed(n) {
		return nil, nil, ErrRefused
	}
	if isGuest {
		if p.Guest == nil || !p.Guest.shared || !p.Grantee().Anonymous || p.Guest.node != t.node() {
			return nil, nil, ErrRefused
		}
	} else if p.Role != RoleOwner || p.claim == nil || p.Node == t.node() {
		return nil, nil, ErrRefused
	}
	state := &r.transit
	if state.recent == nil {
		state.recent = make(map[[16]byte]time.Time)
		state.active = make(map[[16]byte]transitSlot)
	}
	for nonce, until := range state.recent {
		if !now.Before(until) {
			delete(state.recent, nonce)
		}
	}
	nonce := t.nonce()
	if _, ok := state.active[nonce]; ok || !state.recent[nonce].IsZero() {
		return nil, nil, ErrRefused
	}
	if len(state.recent) >= 4096 || len(state.active) >= 64 {
		return nil, nil, ErrBusy
	}
	var target *relaySession
	if r.cfg.Transit.Terminal {
		target = r.nodes[relayNode{n, t.node()}]
		if target == nil || !target.transit {
			return nil, nil, ErrUnreachable
		}
		if target.incoming >= r.cfg.ForwardsPerNode {
			return nil, nil, ErrBusy
		}
	}
	var total, network, anonymous, transits, principal, destination int
	for s := range r.sessions {
		peer := s.conn.Peer()
		if peer.Guest != nil && peer.Guest.pairing {
			continue
		}
		if (peer.Role == RoleGuest) != isGuest {
			continue
		}
		total++
		if s.network == n {
			network++
			if isGuest && peer.Grantee().Anonymous {
				anonymous++
			}
		}
	}
	for _, slot := range state.active {
		if slot.node == t.node() {
			destination++
		}
		if slot.guest != isGuest {
			continue
		}
		total++
		network++
		transits++
		if isGuest {
			anonymous++
		}
		if slot.key == p.Key {
			principal++
		}
	}
	if principal >= 2 || destination >= min(8, r.cfg.ForwardsPerNode) {
		return nil, nil, ErrBusy
	}
	if isGuest {
		if transits >= 2 || anonymous >= r.cfg.GuestSessionsPerGrantee-2 || network >= r.cfg.GuestSessionsPerNetwork-4 || total >= r.cfg.GuestSessions {
			return nil, nil, ErrBusy
		}
	} else if total >= r.cfg.Sessions-2 || network >= r.cfg.SessionsPerNetwork-2 || transits >= 16 {
		return nil, nil, ErrBusy
	}
	state.recent[nonce] = now.Add(30 * time.Second)
	state.active[nonce] = transitSlot{n, p.Key, t.node(), isGuest}
	if target != nil {
		target.incoming++
	}
	return target, sync.OnceFunc(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(state.active, nonce)
		if target != nil {
			target.incoming--
		}
	}), nil
}

func (r *Relay) authorizeTransit(l *transitLink, t transitTicket) (Peer, error) {
	b, err := newFramedStream(l).readLimited(context.Background(), func() []byte { return nil }, transitChunk)
	if err != nil {
		return Peer{}, ErrRefused
	}
	_, _, p, err := r.verifyRelayHello(l.hs, r.cfg.Transit.Route.Network, b, l.hs.Hash())
	if err != nil || p.Key != t.caller() {
		return Peer{}, ErrRefused
	}
	return p, nil
}

// errProofTooLarge reports a proof the transit wire cannot carry. It never
// quotes the proof.
var errProofTooLarge = fmt.Errorf("%w: transit proof exceeds %d bytes", ErrRefused, transitChunk)

func (l *transitLink) prove(ctx context.Context, hello *wirepb.RelayHello) error {
	if proto.Size(hello) > transitChunk {
		return errProofTooLarge
	}
	b, err := proto.Marshal(hello)
	if err != nil {
		return err
	}
	if err = newFramedStream(l).Write(ctx, b); err != nil {
		return err
	}
	return l.status()
}

type transitSink struct {
	dst     io.Writer
	abort   func()
	timeout time.Duration
	idle    *time.Timer
	limit   time.Duration
}

func (s transitSink) Write(p []byte) (int, error) {
	timer := time.AfterFunc(s.timeout, s.abort)
	defer timer.Stop()
	n, err := s.dst.Write(p)
	if n > 0 {
		s.idle.Reset(s.limit)
	}
	return n, err
}

func (r *Relay) pipeCircuit(t transitTicket, a, b io.ReadWriteCloser) {
	closeBoth := sync.OnceFunc(func() { _ = a.Close(); _ = b.Close() })
	limit := min(90*time.Second, r.cfg.KeptIdleTimeout)
	idle := time.AfterFunc(limit, closeBoth)
	defer idle.Stop()
	var wg sync.WaitGroup
	var counts [2]int64
	for i := range 2 {
		src, dst := a, b
		if i == 1 {
			src, dst = b, a
		}
		wg.Go(func() {
			defer closeBoth()
			counts[i], _ = io.CopyBuffer(transitSink{dst, closeBoth, 30 * time.Second, idle, limit}, io.LimitReader(src, 1<<30), make([]byte, transitChunk))
		})
	}
	wg.Wait()
	if r.cfg.Log != nil {
		r.cfg.Log.Info("transit ended", "circuit", hex.EncodeToString(t[16:24]), "terminal", r.cfg.Transit.Terminal, "bytes_in", counts[0], "bytes_out", counts[1])
	}
}

// Reset both halves on teardown, including a blocked writer.
type transitLeg struct{ *mux.Stream }

func (s transitLeg) Close() error { s.Reset(CodeCancel); return nil }
