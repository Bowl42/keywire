package nodekit

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// DefaultMaxPairings is Pairings.Max's default.
const DefaultMaxPairings = 4

// Pairing is a device waiting for a person to let it in.
type Pairing struct {
	// ID names the pairing to Answer.
	ID     string
	Method keywire.PairMethod
	Key    keywire.Key
	Kind   keywire.PairKind
	Name   string
	// Data is what the device brought (keywire.PairRequest.Data).
	Data []byte
	// Code is the pairing code both devices show.
	Code    string
	Started time.Time
	// Expires is when the pairing gives up waiting.
	Expires time.Time
}

// Pairings holds pairings while people answer them: Approve is a
// keywire.Config.Approve. The zero value is ready to use.
type Pairings struct {
	// Max bounds the pairings waiting at once; more are refused.
	// DefaultMaxPairings if zero.
	Max int
	// Changed, if set, is called as pairings start and end.
	Changed func()
	// Now is the clock, time.Now if nil.
	Now func() time.Time

	mu      sync.Mutex
	waiting map[string]*waiter
}

type waiter struct {
	ctx     context.Context
	pairing Pairing
	answer  chan bool
}

// Approve lists the pairing until it is answered or ctx ends, and lets
// the device in on keywire's default terms if a person allowed it. An
// application that has the member record say something of the device sets
// Meta on the Approval it returns.
func (p *Pairings) Approve(ctx context.Context, pr keywire.Pairing) keywire.Approval {
	return keywire.Approval{Allow: p.wait(ctx, pr)}
}

func (p *Pairings) wait(ctx context.Context, pr keywire.Pairing) bool {
	req := pr.Request
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	now := p.now()
	expires, _ := ctx.Deadline()
	w := &waiter{ctx: ctx, answer: make(chan bool, 1), pairing: Pairing{
		ID: hex.EncodeToString(raw), Method: pr.Method, Key: pr.Key, Kind: req.Kind, Name: req.Name,
		Data: req.Data, Code: pr.Code, Started: now, Expires: expires,
	}}
	p.mu.Lock()
	if len(p.waiting) >= orDefault(p.Max, DefaultMaxPairings, "Pairings.Max") || ctx.Err() != nil {
		p.mu.Unlock()
		return false
	}
	if p.waiting == nil {
		p.waiting = map[string]*waiter{}
	}
	p.waiting[w.pairing.ID] = w
	p.mu.Unlock()
	p.changed()
	defer func() {
		p.mu.Lock()
		_, listed := p.waiting[w.pairing.ID]
		delete(p.waiting, w.pairing.ID)
		p.mu.Unlock()
		if listed {
			p.changed()
		}
	}()
	select {
	case allow := <-w.answer:
		return allow && ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

// List is the pairings waiting, oldest first.
func (p *Pairings) List() []Pairing {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := make([]Pairing, 0, len(p.waiting))
	for _, w := range p.waiting {
		list = append(list, w.pairing)
	}
	slices.SortFunc(list, func(a, b Pairing) int {
		return cmp.Or(a.Started.Compare(b.Started), strings.Compare(a.ID, b.ID))
	})
	return list
}

// Answer lets the pairing id in or turns it away. It reports whether one
// was waiting.
func (p *Pairings) Answer(id string, allow bool) bool {
	p.mu.Lock()
	ok := p.answerLocked(id, allow)
	p.mu.Unlock()
	if ok {
		p.changed()
	}
	return ok
}

// ErrNoPairing and ErrAmbiguousCode are AnswerCode's refusals.
var (
	ErrNoPairing     = errors.New("nodekit: no device is waiting with that pairing code")
	ErrAmbiguousCode = errors.New("nodekit: more than one device is waiting with that pairing code")
)

// AnswerCode answers the one pairing waiting with code, as a person types
// the code the device shows.
func (p *Pairings) AnswerCode(code string, allow bool) error {
	p.mu.Lock()
	var id string
	for _, w := range p.waiting {
		if w.pairing.Code != code {
			continue
		}
		if id != "" {
			p.mu.Unlock()
			return ErrAmbiguousCode
		}
		id = w.pairing.ID
	}
	ok := id != "" && p.answerLocked(id, allow)
	p.mu.Unlock()
	if !ok {
		return ErrNoPairing
	}
	p.changed()
	return nil
}

// answerLocked delists the waiter before giving it its one answer.
func (p *Pairings) answerLocked(id string, allow bool) bool {
	w, ok := p.waiting[id]
	if !ok || w.ctx.Err() != nil {
		return false
	}
	delete(p.waiting, id)
	w.answer <- allow
	return true
}

func (p *Pairings) changed() {
	if p.Changed != nil {
		p.Changed()
	}
}

func (p *Pairings) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}
