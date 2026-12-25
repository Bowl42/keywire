package nodekit

import (
	"context"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// Renewal's defaults.
const (
	DefaultMemberLifetime = 30 * 24 * time.Hour
	DefaultRenewBefore    = 15 * 24 * time.Hour
	DefaultRenewEvery     = 24 * time.Hour
	DefaultTemporaryEvery = time.Hour
)

// Renewal renews the grants of members in use, which otherwise lapse a
// month after they paired: a member is renewed for Lifetime once its grant
// has less than RenewBefore left, and a temporary one is kept
// keywire.TemporaryMember from its latest use. Call Renew as a member
// connects, and Run for those that stay connected.
type Renewal struct {
	Roster *keywire.Roster
	Signer keywire.Signer
	// Lifetime is how long a renewed grant lasts, at most 31 days.
	// DefaultMemberLifetime if zero.
	Lifetime time.Duration
	// RenewBefore is how much of a grant is left when it is renewed.
	// DefaultRenewBefore if zero.
	RenewBefore time.Duration
	// Every bounds how often one member is renewed, even if renewing
	// fails. DefaultRenewEvery if zero.
	Every time.Duration
	// TemporaryEvery is Every, and Run's interval, for temporary members:
	// one stays a member TemporaryEvery less than a day after it leaves.
	// DefaultTemporaryEvery if zero.
	TemporaryEvery time.Duration
	// Now is the clock, time.Now if nil.
	Now func() time.Time

	mu      sync.Mutex
	renewed map[keywire.Key]time.Time
}

// Renew renews key's grant if it is a member that is due. It reports
// whether it signed a new grant.
func (r *Renewal) Renew(key keywire.Key) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	members := r.Roster.Members()
	r.prune(members)
	now := r.now()
	for _, m := range members {
		if m.Key != key || m.ExpiresMs <= uint64(now.UnixMilli()) {
			continue
		}
		left := time.Duration(int64(m.ExpiresMs)-now.UnixMilli()) * time.Millisecond
		every := orDefault(r.Every, DefaultRenewEvery, "Renewal.Every")
		due := left < orDefault(r.RenewBefore, DefaultRenewBefore, "Renewal.RenewBefore")
		grant := keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: m.Name, Meta: m.Meta, Signing: m.SigningKey, App: m.App, Expires: now.Add(orDefault(r.Lifetime, DefaultMemberLifetime, "Renewal.Lifetime"))}
		if m.Temporary {
			every = orDefault(r.TemporaryEvery, DefaultTemporaryEvery, "Renewal.TemporaryEvery")
			due = left < keywire.TemporaryMember-every
			grant.Expires, grant.Temporary = now.Add(keywire.TemporaryMember), true
		}
		if last, ok := r.renewed[key]; !due || ok && now.Sub(last) < every {
			return false, nil
		}
		if r.renewed == nil {
			r.renewed = map[keywire.Key]time.Time{}
		}
		// A grant that fails spends the attempt too.
		r.renewed[key] = now
		return true, r.Roster.Grant(r.Signer, grant)
	}
	return false, nil
}

// Keep makes a temporary member one like any other, for Lifetime. It
// reports false if key is not a temporary member whose grant is running.
func (r *Renewal) Keep(key keywire.Key) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for _, m := range r.Roster.Members() {
		if m.Key == key && m.Temporary && m.ExpiresMs > uint64(now.UnixMilli()) {
			return true, r.Roster.Grant(r.Signer, keywire.Grant{Kind: keywire.GrantMember, Noise: key, Name: m.Name, Meta: m.Meta, Signing: m.SigningKey, App: m.App, Expires: now.Add(orDefault(r.Lifetime, DefaultMemberLifetime, "Renewal.Lifetime"))})
		}
	}
	return false, nil
}

// Run renews the members connected reports, every TemporaryEvery, until
// ctx ends; connected is typically a keywire.Network's Connected. failed,
// if set, is told of grants that fail.
func (r *Renewal) Run(ctx context.Context, connected func(keywire.Key) bool, failed func(error)) {
	tick := time.NewTicker(orDefault(r.TemporaryEvery, DefaultTemporaryEvery, "Renewal.TemporaryEvery"))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, m := range r.Roster.Members() {
			if !connected(m.Key) {
				continue
			}
			if _, err := r.Renew(m.Key); err != nil && failed != nil {
				failed(err)
			}
		}
	}
}

// prune forgets the renewals of keys no longer members, bounding them as
// the roster bounds its members.
func (r *Renewal) prune(members []keywire.Member) {
	if len(r.renewed) <= len(members) {
		return
	}
	current := make(map[keywire.Key]bool, len(members))
	for _, m := range members {
		current[m.Key] = true
	}
	for k := range r.renewed {
		if !current[k] {
			delete(r.renewed, k)
		}
	}
}

func (r *Renewal) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}
