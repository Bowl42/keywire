package nodekit

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
)

// Publisher's defaults.
const (
	DefaultPublishDebounce = 5 * time.Second
	DefaultPublishThrottle = 10 * time.Second
)

// Record is what a Node's own record says of it.
type Record struct {
	Self
	// Endpoints are the URLs at which it is dialed, best first: at most
	// six distinct ones keywire.ValidEndpoint takes.
	Endpoints []string
	// Relays are the relays at which it registers: at most keywire.MaxRelays.
	Relays []string
}

// Publisher keeps a Node's own record saying what Set last gave it,
// signing a new one once changes settle: Debounce after the last, and
// Throttle after the one before.
type Publisher struct {
	Node *Node
	// Debounce and Throttle are DefaultPublishDebounce and
	// DefaultPublishThrottle if zero.
	Debounce time.Duration
	Throttle time.Duration
	// Failed, if set, is told of records Run could not sign.
	Failed func(error)

	once    sync.Once
	changed chan struct{}
	mu      sync.Mutex
	record  Record
	set     bool
	last    time.Time
	// signing orders the records signed.
	signing sync.Mutex
}

// Set has the record say rec. It refuses a record a roster does not take.
func (p *Publisher) Set(rec Record) error {
	if err := validRecord(rec); err != nil {
		return err
	}
	rec.Meta, rec.Endpoints, rec.Relays = slices.Clone(rec.Meta), slices.Clone(rec.Endpoints), slices.Clone(rec.Relays)
	p.mu.Lock()
	p.record, p.set = rec, true
	p.mu.Unlock()
	select {
	case p.wake() <- struct{}{}:
	default:
	}
	return nil
}

// Flush signs the record now if it says other than Set last gave it, as
// before another Node joins and pulls it.
func (p *Publisher) Flush() error {
	p.signing.Lock()
	defer p.signing.Unlock()
	p.mu.Lock()
	rec, set := p.record, p.set
	p.mu.Unlock()
	if !set || p.current(rec) {
		return nil
	}
	if err := p.Node.Roster.Grant(p.Node.Identity.Signer(), keywire.Grant{Kind: keywire.GrantNode, Name: rec.Name, Meta: rec.Meta, Endpoints: rec.Endpoints, Relays: rec.Relays[:min(len(rec.Relays), roster.MaxRelays)]}); err != nil {
		return err
	}
	p.mu.Lock()
	p.last = time.Now()
	p.mu.Unlock()
	return nil
}

// Run signs records as Set changes them, until ctx ends.
func (p *Publisher) Run(ctx context.Context) {
	debounce := orDefault(p.Debounce, DefaultPublishDebounce, "Publisher.Debounce")
	throttle := orDefault(p.Throttle, DefaultPublishThrottle, "Publisher.Throttle")
	timer := time.NewTimer(0)
	<-timer.C
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-p.wake():
			p.mu.Lock()
			due := time.Now().Add(debounce)
			if !p.last.IsZero() && p.last.Add(throttle).After(due) {
				due = p.last.Add(throttle)
			}
			p.mu.Unlock()
			timer.Reset(time.Until(due))
		case <-timer.C:
			if err := p.Flush(); err != nil && p.Failed != nil {
				p.Failed(err)
			}
		}
	}
}

func (p *Publisher) wake() chan struct{} {
	p.once.Do(func() { p.changed = make(chan struct{}, 1) })
	return p.changed
}

// current reports whether the Node's record already says rec.
func (p *Publisher) current(rec Record) bool {
	for _, o := range p.Node.Roster.Owners() {
		if o.NoiseKey == p.Node.Identity.Keypair.Public {
			return o.Name == rec.Name && bytes.Equal(o.Meta, rec.Meta) && slices.Equal(o.Endpoints, rec.Endpoints) && slices.Equal(o.Relays, rec.Relays[:min(len(rec.Relays), roster.MaxRelays)])
		}
	}
	return false
}

func validRecord(rec Record) error {
	distinct := func(list []string) bool { return len(slices.Compact(slices.Sorted(slices.Values(list)))) == len(list) }
	switch {
	case !keywire.ValidName(rec.Name):
		return errors.New("nodekit: Record.Name must be 1 to 64 bytes of UTF-8 a roster takes")
	case len(rec.Meta) > keywire.MaxMeta:
		return errors.New("nodekit: Record.Meta must be at most keywire.MaxMeta bytes")
	case len(rec.Endpoints) > roster.MaxEndpoints || !distinct(rec.Endpoints) || slices.ContainsFunc(rec.Endpoints, invalidEndpoint):
		return errors.New("nodekit: Record.Endpoints must be at most six distinct ws or wss URLs keywire takes")
	case len(rec.Relays) > keywire.MaxRelays || !distinct(rec.Relays) || slices.ContainsFunc(rec.Relays, invalidEndpoint):
		return errors.New("nodekit: Record.Relays must be at most 256 distinct ws or wss URLs keywire takes")
	}
	return nil
}

func invalidEndpoint(u string) bool { return !keywire.ValidEndpoint(u) }
