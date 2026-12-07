// Package peers schedules bounded peer connection attempts without I/O.
package peers

import (
	"net/url"
	"time"
)

const MaxOwners = 32

// stableAfter is how long a connection must last for its close to reset the
// backoff; a peer that accepts and soon drops connections is dialed with
// growing delays rather than in a loop.
const stableAfter = 30 * time.Second

// A peer reached only indirectly is first offered a better path after
// firstUpgrade, then each upgradeEvery.
const (
	firstUpgrade = 2 * time.Second
	upgradeEvery = 30 * time.Second
)

type Key = [32]byte

type Owner struct {
	Key       Key
	Endpoints []string
	Live      bool
	Indirect  bool
	Relays    []string
}

type state struct {
	attempt int
	waited  time.Duration

	owner  Owner
	flight bool
	delay  time.Duration
	due    time.Time
	// since is when the peer was last seen connected.
	since time.Time
}

type Scheduler struct {
	// Observe enables acquisition metadata; it is fixed before use.
	Observe bool

	self     Key
	now      func() time.Time
	random   func() float64
	states   map[Key]*state
	order    []Key
	resetAll bool
}

func New(self Key, now func() time.Time, random func() float64) *Scheduler {
	return &Scheduler{self: self, now: now, random: random, states: make(map[Key]*state)}
}

func (s *Scheduler) Update(owners []Owner) {
	next := make(map[Key]*state)
	// Retain active rounds within the same 32 slots across roster changes.
	for key, p := range s.states {
		if p.flight {
			p.owner.Endpoints = nil
			next[key] = p
		}
	}
	s.order = nil
	for _, owner := range owners[:min(len(owners), MaxOwners)] {
		if owner.Key == s.self {
			continue
		}
		p := s.states[owner.Key]
		if next[owner.Key] == nil && len(next) == MaxOwners {
			continue
		}
		if p == nil {
			p = &state{}
		}
		if owner.Live && !p.owner.Live {
			p.since = s.now()
		}
		if owner.Indirect && !p.owner.Indirect && !s.resetAll {
			// Once the indirect path has settled, it soon carries the offer of
			// a better one.
			s.retry(p, firstUpgrade)
		}
		p.owner = owner
		next[owner.Key] = p
		s.order = append(s.order, owner.Key)
	}
	s.resetAll = false
	s.states = next
}

// Closed records that a connection to key ended: a stable one resets the
// backoff, a short-lived one counts as a failed round.
func (s *Scheduler) Closed(key Key) {
	p := s.states[key]
	if p == nil {
		return
	}
	if !p.since.IsZero() && s.now().Sub(p.since) >= stableAfter {
		s.reset(p)
		return
	}
	s.backoff(p)
}

func (s *Scheduler) ResetAll() {
	s.resetAll = true
	for _, p := range s.states {
		s.reset(p)
	}
}

func (s *Scheduler) reset(p *state) {
	if s.Observe {
		p.attempt = 0
		p.waited = 0
	}
	p.delay = 0
	p.due = time.Time{}
}

func (s *Scheduler) backoff(p *state) {
	p.delay = min(max(2*time.Second, p.delay*2), 5*time.Minute)
	delay := time.Duration(float64(p.delay) * (0.8 + 0.4*s.random()))
	p.due = s.now().Add(delay)
	if s.Observe {
		p.attempt++
		p.waited = delay
	}
}

// Due returns rounds in roster order, and the earliest future retry, if any.
func (s *Scheduler) Due() ([]Round, time.Time) {
	now := s.now()
	var rounds []Round
	var next time.Time
	for _, key := range s.order {
		p := s.states[key]
		if p.flight || p.owner.Live {
			continue
		}
		endpoints := websocketEndpoints(p.owner.Endpoints)
		// One reached only indirectly may still be offered a peer-to-peer path.
		if len(endpoints) == 0 && len(p.owner.Relays) == 0 && !p.owner.Indirect {
			continue
		}
		if p.due.After(now) {
			if next.IsZero() || p.due.Before(next) {
				next = p.due
			}
			continue
		}
		p.flight = true
		r := Round{Key: key, endpoints: endpoints, Relays: p.owner.Relays}
		if s.Observe {
			r.Attempt = p.attempt
			r.Delay = p.waited
			r.Due = p.due
		}
		rounds = append(rounds, r)
	}
	return rounds, next
}

func (s *Scheduler) Complete(key Key, success bool) {
	p := s.states[key]
	if p == nil {
		return
	}
	p.flight = false
	if p.owner.Indirect {
		s.upgrade(p)
		return
	}
	if success {
		if s.Observe {
			p.attempt = 0
		}
		// The backoff stays until the connection proves stable.
		p.since = s.now()
		return
	}
	s.backoff(p)
}

func (s *Scheduler) upgrade(p *state) {
	s.retry(p, upgradeEvery)
}

func (s *Scheduler) retry(p *state, after time.Duration) {
	delay := time.Duration(float64(after) * (0.8 + 0.4*s.random()))
	p.due = s.now().Add(delay)
	if s.Observe {
		p.waited = delay
	}
}

type Round struct {
	Attempt int
	Delay   time.Duration
	Due     time.Time

	Relays    []string
	Key       Key
	endpoints []string
	index     int
}

// Next stops the round at its first success.
func (r *Round) Next(success bool) (string, bool) {
	if success || r.index == len(r.endpoints) {
		return "", false
	}
	endpoint := r.endpoints[r.index]
	r.index++
	return endpoint, true
}

func websocketEndpoints(endpoints []string) []string {
	var out []string
	for _, endpoint := range endpoints {
		u, err := url.Parse(endpoint)
		if err == nil && (u.Scheme == "ws" || u.Scheme == "wss") && u.Host != "" {
			out = append(out, endpoint)
		}
	}
	return out
}
