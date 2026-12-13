package mux

import (
	"bytes"
	"context"
	"crypto/rand"
	"time"
)

type ping struct {
	payload [8]byte
	sent    time.Time
	queued  bool
	done    chan struct{}
	waiters int
	// missed is set once its heartbeat deadline passed: it was counted as
	// a miss, so its pong is no sample.
	missed bool
}

// RTT returns the smoothed round-trip time, or zero before the first pong.
func (s *Session) RTT() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rtt
}

// RTTSample returns the last round-trip sample and how many have been
// taken, so that a caller polling it sees each new one once: zero and 0
// before the first pong.
func (s *Session) RTTSample() (time.Duration, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sample, s.samples
}

// Measure sends a PING for a round-trip sample unless one is queued, or
// outstanding for less than stale, which then gives it. It neither waits
// nor fails the session.
func (s *Session) Measure(stale time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil || s.ping != nil && (s.ping.queued || time.Since(s.ping.sent) < stale) {
		return
	}
	s.queuePingLocked()
}

// Silence is how long ago anything last arrived from the peer.
func (s *Session) Silence() time.Duration {
	return time.Since(time.Unix(0, s.lastRecv.Load()))
}

// Probe checks liveness now. Concurrent callers share one outstanding ping;
// cancellation ends only the caller's wait. Other records from the peer do
// not answer it: they show one direction alive, not the other. A timeout
// fails the session, unless it carries a stream marked with Keep: a path
// that is slow for a moment must not cut it, so Probe returns ErrTimeout
// and leaves the session to its KeptTimeout, which ends it only once it
// has been quiet for long.
func (s *Session) Probe(ctx context.Context, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.err != nil {
		err := s.err
		s.mu.Unlock()
		return err
	}
	if s.ping == nil || s.ping.waiters == 0 {
		s.queuePingLocked()
	}
	p := s.ping
	p.waiters++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		p.waiters--
		s.mu.Unlock()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.Err()
	case <-timer.C:
		select {
		case <-p.done:
			return nil
		default:
		}
		s.mu.Lock()
		busy := s.kept > 0 && s.err == nil
		s.mu.Unlock()
		if busy {
			return ErrTimeout
		}
		if s.cfg.OnTerminal != nil {
			s.cfg.OnTerminal("ping_timeout")
		}
		s.fail(ErrTimeout)
		return ErrTimeout
	}
}

// PathCounters reports timed-out heartbeats and transport byte counts.
// Replacing an unsent ping does not count as a miss.
func (s *Session) PathCounters() (missed, rx, tx uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireHeartbeatsLocked(time.Now())
	return s.missed, s.rxBytes.Load(), s.txBytes.Load()
}

// A new PING supersedes the probe waiter payload, but a reply to the old one
// still answers its own heartbeat: it is a sample timed from that PING's
// send, or, past the deadline, a miss and no sample.
// heartbeatDeadline is how long a PING has to be answered to count as a
// sample rather than a miss.
const heartbeatDeadline = 4 * time.Second

// heartbeatSlots is how many PINGs a session tracks at once: two cover the
// normal cadence, two more are for probes.
const heartbeatSlots = 4

type heartbeat struct {
	payload  [8]byte
	sent     time.Time
	deadline time.Time
}

func (s *Session) expireHeartbeatsLocked(now time.Time) {
	for i := range s.heartbeats {
		h := &s.heartbeats[i]
		if !h.deadline.IsZero() && !now.Before(h.deadline) {
			s.missed++
			if p := s.ping; p != nil && p.payload == h.payload {
				p.missed = true
			}
			*h = heartbeat{}
		}
	}
}

func (s *Session) trackHeartbeatLocked(p *ping) {
	s.expireHeartbeatsLocked(p.sent)
	// Two slots cover the normal 2 s cadence, with two more for probes.
	// Under a burst, skip extra samples instead of evicting pending ones.
	for i := range s.heartbeats {
		h := &s.heartbeats[i]
		if h.deadline.IsZero() {
			*h = heartbeat{payload: p.payload, sent: p.sent, deadline: p.sent.Add(heartbeatDeadline)}
			return
		}
	}
}

func (s *Session) queuePingLocked() {
	// Keep the shared completion when a heartbeat replaces a probe's ping.
	if s.ping == nil || s.ping.waiters == 0 {
		s.ping = &ping{done: make(chan struct{})}
	}
	_, _ = rand.Read(s.ping.payload[:])
	// A miss belongs to the payload that missed, not to the ping object a
	// probe keeps across keepalives.
	s.ping.missed = false
	s.ping.queued = true
	s.wakeWriter()
}

func (s *Session) receivePongLocked(payload []byte) {
	if s.ending && !s.endQueued && bytes.Equal(payload, s.endPing[:]) {
		go s.fail(ErrDrained)
		return
	}
	now := time.Now()
	s.expireHeartbeatsLocked(now)
	// The heartbeat a pong answers gives its sample, whether or not a later
	// PING has replaced it as the current one.
	var sentAt time.Time
	for i := range s.heartbeats {
		h := &s.heartbeats[i]
		if !h.deadline.IsZero() && bytes.Equal(h.payload[:], payload) {
			sentAt = h.sent
			*h = heartbeat{}
			break
		}
	}
	p := s.ping
	current := p != nil && !p.queued && bytes.Equal(p.payload[:], payload)
	if current && p.missed {
		// Counted as a miss already: it completes a probe, but is no sample.
		close(p.done)
		s.ping = nil
		return
	}
	if sentAt.IsZero() {
		// A PING no slot tracked, as under a burst, still samples, but only
		// within the deadline a tracked one has: later it is no sample, and
		// it was never counted as a loss.
		if !current {
			return
		}
		sentAt = p.sent
		if now.Sub(sentAt) >= heartbeatDeadline {
			close(p.done)
			s.ping = nil
			return
		}
	}
	sample := max(time.Nanosecond, now.Sub(sentAt))
	s.sample = sample
	s.samples++
	if s.rtt == 0 {
		s.rtt = sample
	} else {
		s.rtt += (sample - s.rtt) / 8
	}
	if current {
		close(p.done)
		s.ping = nil
	}
}
