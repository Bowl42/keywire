package discovery

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
)

const (
	// maxRedraws bounds the codes drawn again for one listing after
	// collisions.
	maxRedraws = 3
)

var (
	// ErrCollision reports a reach code found taken at a relay after three
	// fresh draws: the listing is given that relay no more.
	ErrCollision = errors.New("discovery: reach code taken at the relay after three draws")
	// ErrInvalid reports a listing a relay refused as invalid: it is given
	// that relay no more until the next Publish.
	ErrInvalid = errors.New("discovery: the relay refused the listing as invalid")
)

// Listing is what a Node gives its relays for discovery.
type Listing struct {
	// Nearby lets a relay list the Node to browsers on its network.
	Nearby bool
	// ReachTTL, if not zero, has the Publisher draw a reach code that the
	// relays keep this long, at most 10 min, in whole milliseconds.
	ReachTTL time.Duration
	// Info is the application's, at most 64 bytes: what its page shows.
	Info []byte
	// NameRecords prove the Network's name, at most 4 roster records:
	// Roster.NameProof(key, MaxNameRecords) gives them. None for no name.
	NameRecords [][]byte
}

// PublisherOptions configure a Publisher.
type PublisherOptions struct {
	// OnCode, if set, is told each reach code drawn again after a
	// collision, which the person should now be shown. It may not block.
	OnCode func(code string)
	// OnError, if set, is told what a relay refused for good, wrapping
	// ErrCollision or ErrInvalid. It may not block.
	OnError func(url string, err error)
	// Timeout bounds a listing exchange, the wait for the relay's whole
	// result included: 10 ms to 1 min, 5 s if zero.
	Timeout time.Duration
	// Backoff is the first wait after BUSY, doubling up to MaxBackoff,
	// jittered: Backoff 10 ms to 1 h, 10 s if zero; MaxBackoff Backoff to
	// 1 h, 5 min if zero.
	Backoff    time.Duration
	MaxBackoff time.Duration
}

// defaultPublisher are PublisherOptions' defaults; tests shorten them.
var defaultPublisher = PublisherOptions{Timeout: 5 * time.Second, Backoff: 10 * time.Second, MaxBackoff: 5 * time.Minute}

func (o PublisherOptions) withDefaults() (PublisherOptions, error) {
	d := defaultPublisher
	if o.Timeout == 0 {
		o.Timeout = d.Timeout
	}
	if o.Backoff == 0 {
		o.Backoff = d.Backoff
	}
	if o.MaxBackoff == 0 {
		o.MaxBackoff = max(d.MaxBackoff, o.Backoff)
	}
	switch {
	case o.Timeout < minTimeout || o.Timeout > time.Minute:
		return o, errors.New("discovery: PublisherOptions.Timeout is 10ms to 1m")
	case o.Backoff < minTimeout || o.Backoff > time.Hour || o.MaxBackoff < o.Backoff || o.MaxBackoff > time.Hour:
		return o, errors.New("discovery: PublisherOptions.Backoff is 10ms to 1h, and MaxBackoff Backoff to 1h")
	}
	return o, nil
}

// RelayPage names the pairing page learned from a current relay registration.
type RelayPage struct{ Relay, Page string }

// Publisher gives a Node's listing to every relay it is registered at,
// and again at each new registration, until closed or the Network closes.
type Publisher struct {
	n       *keywire.Network
	opts    PublisherOptions
	ctx     context.Context
	cancel  context.CancelFunc
	watch   *keywire.RelayWatch
	changed chan struct{}
	wake    chan struct{}
	done    chan struct{}

	// draw draws reach codes, and sent, for tests, is told of each send.
	draw func() string
	sent func(keywire.RelayRegistration)

	mu        sync.Mutex
	pages     []RelayPage
	pageRegs  []keywire.RelayRegistration
	listing   *Listing
	gen       int
	code      string
	reachTill time.Time
}

// NewPublisher starts a Publisher on n, which gives nothing before the
// first Publish.
func NewPublisher(n *keywire.Network, opts PublisherOptions) (*Publisher, error) {
	opts, err := opts.withDefaults()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	w, err := n.WatchRelays(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	p := &Publisher{n: n, opts: opts, ctx: ctx, cancel: cancel, watch: w, changed: make(chan struct{}, 1), wake: make(chan struct{}, 1), done: make(chan struct{}), draw: NewReachCode}
	go p.run()
	return p, nil
}

// Publish replaces the listing, the latest winning, and returns the reach
// code drawn for it, "" for none. An empty Listing withdraws it from every
// relay.
func (p *Publisher) Publish(l Listing) (string, error) {
	copied, err := checked(l)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.listing, p.gen = copied, p.gen+1
	p.code, p.reachTill = "", time.Time{}
	if l.ReachTTL > 0 {
		p.code, p.reachTill = p.draw(), time.Now().Add(l.ReachTTL)
	}
	code := p.code
	p.mu.Unlock()
	p.poke()
	return code, nil
}

// Refresh replaces what the listing says but keeps its reach code, if one
// is live, until that ends: a Node whose Info or name changes while a
// code is shown lists the change without the code changing. Its ReachTTL
// must be 0.
func (p *Publisher) Refresh(l Listing) error {
	if l.ReachTTL != 0 {
		return errors.New("discovery: Refresh keeps the reach code; its ReachTTL must be 0")
	}
	copied, err := checked(l)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.listing, p.gen = copied, p.gen+1
	if !time.Now().Before(p.reachTill) {
		p.code, p.reachTill = "", time.Time{}
	}
	p.mu.Unlock()
	p.poke()
	return nil
}

// checked is a copy of l, if it is a valid listing.
func checked(l Listing) (*Listing, error) {
	if l.ReachTTL < 0 || l.ReachTTL > MaxReachTTL || l.ReachTTL%time.Millisecond != 0 {
		return nil, fmt.Errorf("discovery: ReachTTL must be 0, or whole milliseconds up to %v", MaxReachTTL)
	}
	if len(l.Info) > MaxInfo {
		return nil, fmt.Errorf("discovery: Info is at most %d bytes", MaxInfo)
	}
	if len(l.NameRecords) > MaxNameRecords {
		return nil, fmt.Errorf("discovery: at most %d name records", MaxNameRecords)
	}
	copied := Listing{Nearby: l.Nearby, ReachTTL: l.ReachTTL, Info: append([]byte(nil), l.Info...)}
	for i, r := range l.NameRecords {
		if len(r) < roster.MinEnvelopeSize || len(r) > roster.MaxEnvelopeSize {
			return nil, fmt.Errorf("discovery: name record %d is not a roster record's size", i)
		}
		copied.NameRecords = append(copied.NameRecords, append([]byte(nil), r...))
	}
	return &copied, nil
}

// poke wakes run to send the listing.
func (p *Publisher) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Pages returns known pairing pages of current registrations, sorted by relay URL.
// Pages are learned after the first Publish, including an empty listing.
func (p *Publisher) Pages() []RelayPage {
	p.mu.Lock()
	defer p.mu.Unlock()
	regs := p.watch.Registrations()
	out := make([]RelayPage, 0, len(p.pages))
	for _, page := range p.pages {
		for _, reg := range regs {
			if reg.URL == page.Relay && slices.Contains(p.pageRegs, reg) {
				out = append(out, page)
				break
			}
		}
	}
	return out
}

// Changed signals page changes, coalescing in one slot; read Pages after it.
// It closes when the Publisher stops. There is one shared channel per Publisher.
func (p *Publisher) Changed() <-chan struct{} { return p.changed }

// Code returns the live reach code, "" for none.
func (p *Publisher) Code() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Now().Before(p.reachTill) {
		return p.code
	}
	return ""
}

// Close stops the Publisher without waiting; listings already given stay
// at the relays until their sessions end.
func (p *Publisher) Close() { p.cancel() }

// pubSession is what the Publisher knows of one registration.
type pubSession struct {
	page string
	// acked is the version the relay took last; sending is set while a
	// send runs.
	acked   int
	sending bool
	// invalid is the generation the relay refused as invalid, and gone is
	// set once it refused the service: a relay without discovery.
	invalid int
	gone    bool
	retryAt time.Time
	delay   time.Duration
}

type sendResult struct {
	reg     keywire.RelayRegistration
	version int
	gen     int
	page    string
	status  Status
	refused bool
	err     error
}

func (p *Publisher) run() {
	defer close(p.done)
	defer func() {
		p.mu.Lock()
		p.pages = nil
		close(p.changed)
		p.mu.Unlock()
	}()
	sessions := map[keywire.RelayRegistration]*pubSession{}
	results := make(chan sendResult)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	version, redraws, lastGen, stopped := 0, 0, 0, false
	for {
		// The registrations now: those gone are forgotten, new ones start
		// afresh.
		regs := p.watch.Registrations()
		current := map[keywire.RelayRegistration]bool{}
		for _, reg := range regs {
			current[reg] = true
			if sessions[reg] == nil {
				sessions[reg] = &pubSession{invalid: -1}
			}
		}
		for reg, s := range sessions {
			if !current[reg] && !s.sending {
				delete(sessions, reg)
			}
		}
		pages := make([]RelayPage, 0, len(regs))
		for _, reg := range regs {
			if s := sessions[reg]; s.page != "" {
				pages = append(pages, RelayPage{Relay: reg.URL, Page: s.page})
			}
		}
		p.mu.Lock()
		p.pageRegs = regs
		if !slices.Equal(p.pages, pages) {
			p.pages = pages
			select {
			case p.changed <- struct{}{}:
			default:
			}
		}
		listing, gen, code, till := p.listing, p.gen, p.code, p.reachTill
		p.mu.Unlock()
		if gen != lastGen {
			lastGen, version, redraws, stopped = gen, version+1, 0, false
		}
		now := time.Now()
		next := time.Time{}
		if listing != nil && !stopped {
			for reg, s := range sessions {
				if !current[reg] || s.sending || s.gone || s.acked == version || s.invalid == gen {
					continue
				}
				if now.Before(s.retryAt) {
					if next.IsZero() || s.retryAt.Before(next) {
						next = s.retryAt
					}
					continue
				}
				s.sending = true
				go p.send(reg, version, gen, wireOf(listing, code, till, now), results)
			}
		}
		if !next.IsZero() {
			timer.Reset(time.Until(next))
		}
		select {
		case <-p.ctx.Done():
			return
		case _, ok := <-p.watch.Changed():
			if !ok {
				p.cancel()
				return
			}
		case <-p.wake:
		case <-timer.C:
		case res := <-results:
			s := sessions[res.reg]
			if s == nil {
				continue
			}
			s.sending = false
			if res.err == nil && !res.refused {
				s.page = res.page
			}
			switch {
			case res.refused:
				s.gone = true
			case res.err != nil || res.status == StatusBusy:
				s.delay = min(max(p.opts.Backoff, s.delay*2), p.opts.MaxBackoff)
				s.retryAt = time.Now().Add(time.Duration(float64(s.delay) * (0.8 + 0.4*rand.Float64())))
			case res.status == StatusOK:
				s.delay = 0
				if res.version == version {
					s.acked = version
				}
			case res.status == StatusInvalid:
				if res.gen == gen {
					s.invalid = gen
					p.report(res.reg.URL, ErrInvalid)
				}
			case res.status == StatusCollision:
				if res.version != version || res.gen != gen {
					continue
				}
				if redraws == maxRedraws {
					stopped = true
					p.report(res.reg.URL, ErrCollision)
					continue
				}
				redraws++
				version++
				p.mu.Lock()
				if p.gen == gen && p.code != "" {
					p.code = p.draw()
				}
				code := p.code
				p.mu.Unlock()
				if p.opts.OnCode != nil && code != "" {
					p.opts.OnCode(code)
				}
			}
		}
	}
}

func (p *Publisher) report(url string, err error) {
	if p.opts.OnError != nil {
		p.opts.OnError(url, err)
	}
}

// wireOf is listing as sent at now: its code with the time it has left,
// or none once that has passed.
func wireOf(l *Listing, code string, till time.Time, now time.Time) *wireListing {
	w := &wireListing{nearby: l.Nearby, info: l.Info, nameRecords: l.NameRecords}
	if left := till.Sub(now).Truncate(time.Millisecond); code != "" && left >= time.Millisecond {
		w.reach, w.reachTTL = code, left
	}
	return w
}

// send gives one listing to one registration and reads the relay's
// answer, within PublisherOptions.Timeout.
func (p *Publisher) send(reg keywire.RelayRegistration, version, gen int, l *wireListing, results chan<- sendResult) {
	if p.sent != nil {
		p.sent(reg)
	}
	res := sendResult{reg: reg, version: version, gen: gen}
	res.status, res.page, res.refused, res.err = p.exchange(reg, l)
	select {
	case results <- res:
	case <-p.ctx.Done():
	}
}

func (p *Publisher) exchange(reg keywire.RelayRegistration, l *wireListing) (Status, string, bool, error) {
	ctx, cancel := context.WithTimeout(p.ctx, p.opts.Timeout)
	defer cancel()
	st, err := p.n.OpenRelayService(ctx, reg, keywire.DiscoveryService)
	if err != nil {
		return 0, "", false, err
	}
	stop := context.AfterFunc(ctx, func() { st.Reset(keywire.CodeCancel) })
	defer stop()
	b, err := encodeListing(l)
	if err != nil {
		st.Reset(keywire.CodeCancel)
		return 0, "", false, err
	}
	if _, err := st.Write(frame(b)); err != nil {
		st.Reset(keywire.CodeCancel)
		return 0, "", refusedService(err), err
	}
	_ = st.CloseWrite()
	status, page, err := decodeResult(st)
	if err != nil {
		st.Reset(keywire.CodeCancel)
		return 0, "", refusedService(err), err
	}
	_ = st.Close()
	return status, page, false, nil
}

// refusedService reports a reset with code 1 from the relay: it does not
// serve discovery.
func refusedService(err error) bool {
	var reset *keywire.ResetError
	return errors.As(err, &reset) && reset.Remote && reset.Code == 1
}
