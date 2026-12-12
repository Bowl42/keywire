package keywire

import (
	"bytes"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/Bowl42/keywire/go/internal/domain"
	"github.com/Bowl42/keywire/go/internal/roster"
)

// Role is what a device is in a Network.
type Role uint8

const (
	// RoleMember is a device an owner let in, until its record expires or
	// is revoked.
	RoleMember Role = 1
	// RoleOwner is a Node: it signs records and serves the Network.
	RoleOwner Role = 2
)

// TemporaryMember is how long a temporary member, as nodekit renews them,
// stays a member after each renewal.
const TemporaryMember = 24 * time.Hour

// MaxMeta bounds the Meta a member or node record carries, in bytes.
const MaxMeta = roster.MaxMeta

// Member is a member record, as Roster.Members gives it.
type Member struct {
	// Key is the member's static key.
	Key Key
	// Name is its name, as ValidName requires.
	Name string
	// Meta is what the member record says of the device for the
	// application: Approval.Meta when it paired.
	Meta []byte
	// ExpiresMs is when its membership ends, in Unix milliseconds.
	ExpiresMs uint64
	// Seq is the record's sequence number: a later record of the same
	// signer replaces it.
	Seq uint64
	// Temporary members were let in for a short time; no Node renews
	// them unasked.
	Temporary bool
	// Signer is the signing key of the owner whose record admits it.
	Signer [32]byte
	// SigningKey is the key the member signs statements with, as its
	// record names it; zero for none. A renewal must carry it forward
	// (Grant.Signing), or the member's statements stop verifying.
	SigningKey [32]byte
}

// Owner is an owner Node, as Roster.Owners gives it.
type Owner struct {
	// SigningKey is the key it signs records and tokens with.
	SigningKey [32]byte
	// NoiseKey is its static key.
	NoiseKey Key
	// Node is its id.
	Node NodeID
	// Name is its name, from its own node record if it published one.
	Name string
	// Meta is what the Node's own node record says of it for the
	// application.
	Meta []byte
	// Endpoints are the ws or wss URLs at which it takes connections, at
	// most 4, from its node record.
	Endpoints []string
	// Relays are the relays it registers at, at most 2, from its node
	// record.
	Relays []string
	// Conflict means another owner has the same Node: neither is admitted
	// until one is removed.
	Conflict bool
}

// ApplyCode says why a record was not accepted, such as "signature" or
// "expired"; spec/roster.md lists them. Empty for one accepted.
type ApplyCode string

// InputResult is what Roster.Apply made of one record.
type InputResult struct {
	// Accepted says the record holds and is kept, or was already.
	Accepted bool
	// Code says why not, if it was not accepted.
	Code ApplyCode
	// Changed says the record changed the roster.
	Changed bool
}

// ApplyResult is what Roster.Apply made of the records it was given.
type ApplyResult struct {
	// Results are each record's, in order.
	Results []InputResult
	// Changed says the roster changed, and was saved.
	Changed bool
}

// Roster is a Network's signed records, merged into one state every device
// that holds the same records agrees on. It is safe for concurrent use.
type Roster struct {
	mu       sync.Mutex
	domain   Domain
	id       NetworkID
	state    *roster.State
	store    RosterStore
	now      func() time.Time
	changed  chan struct{}
	watchers []*rosterWatcher
	issued   map[[32]byte]uint64
}

type rosterWatcher struct{ changed func() }

// OpenRoster opens the roster of the Network id from what st kept, and
// saves each change to it. now is its clock, which decides expiry.
// Omit ds to use the default domain, or pass one Domain retained by the roster.
func OpenRoster(id NetworkID, st RosterStore, now func() time.Time, ds ...Domain) (*Roster, error) {
	records, err := st.Load()
	if err != nil {
		return nil, err
	}
	state, _, err := roster.Restore([32]byte(id), records, now(), domain.Choose(ds))
	if err != nil {
		return nil, err
	}
	return &Roster{domain: domain.Choose(ds), id: id, state: state, store: st, now: now, changed: make(chan struct{}, 1), issued: make(map[[32]byte]uint64)}, nil
}

// Records returns every record the roster keeps, at most 2048.
func (r *Roster) Records() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Records()
}

// Apply merges records into the roster and saves the result: at most 512
// records of at most 1 KiB each. A record that does not hold is passed
// over, with its code; an error means none was applied. A change that
// leaves a connected member no longer admitted has taken effect when
// Apply returns, as for Grant.
func (r *Roster) Apply(envs [][]byte) (ApplyResult, error) {
	return r.applyCredentials(envs, nil)
}

func (r *Roster) applyCredentials(envs [][]byte, requiredOwner *Key) (ApplyResult, error) {
	r.mu.Lock()
	result, err := r.apply(envs, requiredOwner)
	watchers := r.notifications(result.Changed && err == nil)
	r.mu.Unlock()
	for _, changed := range watchers {
		changed()
	}
	return result, err
}

// apply saves a replacement before publishing it. The core only replaces state;
// it never mutates the records, maps or slices shared with this shallow copy.
func (r *Roster) apply(envs [][]byte, requiredOwner *Key) (ApplyResult, error) {
	next := *r.state
	now := r.now()
	result, err := next.Apply(envs, now)
	out := ApplyResult{Changed: result.Changed, Results: make([]InputResult, len(result.Results))}
	for i, in := range result.Results {
		out.Results[i] = InputResult{in.Accepted, ApplyCode(in.Code), in.Changed}
	}
	if err != nil {
		return out, err
	}
	// Check the exact candidate state under the same lock as Save. A
	// refused transit handshake must publish neither records nor events.
	if requiredOwner != nil {
		if role, _, ok := next.Admit(*requiredOwner, now); !ok || role != roster.RoleOwner {
			return ApplyResult{}, errHandshake
		}
	}
	if !out.Changed {
		return out, nil
	}
	if err := r.store.Save(next.Records()); err != nil {
		return ApplyResult{}, err
	}
	r.state = &next
	return out, nil
}

// Admit returns the role and name the roster admits k with now, and
// whether it admits k at all.
func (r *Roster) Admit(k Key) (Role, string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	role, name, ok := r.state.Admit([32]byte(k), r.now())
	return Role(role), name, ok
}

// Members returns the current members, at most 256.
func (r *Roster) Members() []Member {
	r.mu.Lock()
	defer r.mu.Unlock()
	members := r.state.Members(r.now())
	out := make([]Member, len(members))
	for i, m := range members {
		out[i] = Member{Key(m.NoiseKey), m.Name, slices.Clone(m.Meta), m.ExpiresMs, m.Seq, m.Temporary, m.Signer, m.SigningKey}
	}
	return out
}

// Owners returns the owners, at most 32, those in conflict among them.
func (r *Roster) Owners() []Owner {
	r.mu.Lock()
	defer r.mu.Unlock()
	owners := r.state.Owners()
	out := make([]Owner, len(owners))
	for i, o := range owners {
		out[i] = Owner{o.SigningKey, Key(o.NoiseKey), NodeID(o.NodeID), o.Name, slices.Clone(o.Meta), o.Endpoints, o.Relays, o.Conflict}
	}
	return out
}

// Owner returns the owner that is node, unless none is or it is in
// conflict.
func (r *Roster) Owner(node NodeID) (Owner, bool) {
	for _, o := range r.Owners() {
		if o.Node == node && !o.Conflict {
			return o, true
		}
	}
	return Owner{}, false
}

// peer is the Peer the roster makes of k.
func (r *Roster) peer(k Key) Peer {
	role, name, _ := r.Admit(k)
	p := Peer{Key: k, Role: role, Name: name}
	if role == RoleOwner {
		p.Node, _ = r.NodeOf(k)
	}
	return p
}

// NodeOf returns the owner Node bound to k, unless it is in conflict.
func (r *Roster) NodeOf(k Key) (NodeID, bool) {
	for _, o := range r.Owners() {
		if o.NoiseKey == k && !o.Conflict {
			return o.Node, true
		}
	}
	return NodeID{}, false
}

// Revoked reports whether an owner, present or past, revoked k: it may
// never connect again.
func (r *Roster) Revoked(k Key) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Revoked([32]byte(k))
}

// Credentials returns the records that prove the roster admits k, at most
// 16, which k sends with its handshakes; none if it does not admit k.
func (r *Roster) Credentials(k Key) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.Credentials([32]byte(k), r.now())
}

// NameProof returns the records that, beside Credentials(k), prove the
// Network's name to one who knows none of the roster, as a discovery
// listing carries them: at most maxRecords, or nil if the name needs more,
// or there is none.
func (r *Roster) NameProof(k Key, maxRecords int) [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	have := r.state.Credentials([32]byte(k), r.now())
	if have == nil {
		return nil
	}
	var out [][]byte
	for _, rec := range r.state.NameCredentials() {
		if !slices.ContainsFunc(have, func(h []byte) bool { return bytes.Equal(h, rec) }) {
			out = append(out, rec)
		}
	}
	if len(out) > maxRecords {
		return nil
	}
	return out
}

// Changed coalesces changes into one notification. It has one consumer.
func (r *Roster) Changed() <-chan struct{} { return r.changed }

// Watch calls changed after each change the roster takes, until the
// returned stop is called. changed runs without the roster's lock, in the
// goroutine that made the change, and must not block. At most 64 watch a
// roster at once, each Network on it among them.
func (r *Roster) Watch(changed func()) (stop func(), err error) {
	w := &rosterWatcher{changed: changed}
	r.mu.Lock()
	if len(r.watchers) == 64 {
		r.mu.Unlock()
		return nil, errors.New("keywire: too many roster watchers")
	}
	r.watchers = append(r.watchers, w)
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for i, candidate := range r.watchers {
			if candidate == w {
				r.watchers = append(r.watchers[:i], r.watchers[i+1:]...)
				break
			}
		}
	}, nil
}

func (r *Roster) notifications(changed bool) []func() {
	if !changed {
		return nil
	}
	select {
	case r.changed <- struct{}{}:
	default:
	}
	out := make([]func(), len(r.watchers))
	for i, w := range r.watchers {
		out[i] = w.changed
	}
	return out
}

// Domain returns the namespace with which this roster was opened.
func (r *Roster) Domain() Domain { return r.domain }
