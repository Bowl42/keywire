package nodekit

import (
	"context"
	"errors"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// Member is a device an owner's grant admits to a Network, which signs
// nothing: its identity and the roster it holds, whose records include
// the credentials it connects with. Its Nodes renew its grant while it is
// in use, which a Network opened with Config does on its own: it keeps
// connected to them unless Passive.
type Member struct {
	Identity Identity
	Roster   *keywire.Roster
}

// ErrNoMember is OpenMember finding no identity kept: the device must join
// first.
var ErrNoMember = errors.New("nodekit: no member is kept; join first")

// JoinMember makes this device a member of a Node's Network. It pairs new
// keys with the Node, asking to be let in as opts.Self.Name, pulls the
// roster, and keeps the roster and then the identity, so that one kept is
// always one the Node let in. opts.Self.Meta must be empty: what a
// member's record says of it is the Node's to decide (keywire.Approval).
// As Join, it refuses to discard a Network the device holds with other
// devices in it, unless opts.Force.
func JoinMember(ctx context.Context, ids IdentityStore, rosters keywire.RosterStore, opts JoinOptions) (*Member, error) {
	if err := opts.Self.check(); err != nil {
		return nil, err
	}
	if len(opts.Self.Meta) != 0 {
		return nil, errors.New("nodekit: a member's Self.Meta must be empty; the Node decides its record")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	old, err := rosters.Load()
	if err != nil {
		return nil, err
	}
	if err := held(ids, old, opts.Now, opts.Domain); err != nil && !opts.Force {
		return nil, err
	}
	id, err := newIdentity(opts.Network)
	if err != nil {
		return nil, err
	}
	r, err := keywire.OpenRoster(id.Network, keywire.MemoryRosterStore(), opts.Now, opts.Domain)
	if err != nil {
		return nil, err
	}
	req := keywire.PairRequest{Kind: keywire.PairDevice, Name: opts.Self.Name, Data: opts.Data}
	if opts.Signing {
		req.SigningKey = id.Signer().Public()
	}
	if err := pairAndPull(ctx, opts, id, r, req); err != nil {
		return nil, err
	}
	m := &Member{Identity: id, Roster: r}
	if m.Standing() != StandingOK {
		return nil, errors.New("nodekit: the Node's roster does not admit this device")
	}
	if err := rosters.Save(r.Records()); err != nil {
		return nil, err
	}
	if err := ids.Save(id); err != nil {
		return nil, errors.Join(err, rosters.Save(old))
	}
	if m.Roster, err = keywire.OpenRoster(id.Network, rosters, opts.Now, opts.Domain); err != nil {
		return nil, err
	}
	return m, nil
}

// OpenMember opens the member whose identity ids keeps and whose roster
// rosters keeps; ErrNoMember if no identity is kept. It opens a member
// whatever its standing, which Standing reports, but refuses an identity
// its roster has as an owner: Open opens a Node. now is the roster's
// clock, time.Now if nil.
func OpenMember(ids IdentityStore, rosters keywire.RosterStore, now func() time.Time, ds ...keywire.Domain) (*Member, error) {
	if now == nil {
		now = time.Now
	}
	id, ok, err := ids.Load()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNoMember
	}
	r, err := keywire.OpenRoster(id.Network, rosters, now, ds...)
	if err != nil {
		return nil, err
	}
	if role, _, ok := r.Admit(id.Keypair.Public); ok && role == keywire.RoleOwner {
		return nil, errors.New("nodekit: the roster has this identity as an owner; open it with Open")
	}
	return &Member{Identity: id, Roster: r}, nil
}

// Config is a keywire.Config with the member's Network, keys and roster
// set; the caller sets App and anything else it needs.
func (m *Member) Config() keywire.Config {
	return keywire.Config{Domain: m.Roster.Domain(), Network: m.Identity.Network, Keypair: m.Identity.Keypair, Roster: m.Roster}
}

// Signer is the member's signing key. Its statements verify only if its
// member record names the key: it joined with JoinOptions.Signing.
func (m *Member) Signer() keywire.Signer { return m.Identity.Signer() }

// SignStatement signs purpose and data with the member's signing key for
// its Network (keywire.SignStatement).
func (m *Member) SignStatement(purpose string, data []byte) (keywire.Statement, error) {
	return keywire.SignStatement(m.Signer(), m.Identity.Network, purpose, data, m.Roster.Domain())
}

// Standing is a member's place in its Network.
type Standing int

const (
	// StandingOK is a member the roster admits.
	StandingOK Standing = iota
	// StandingExpired is one whose grant lapsed with no renewal heard of:
	// it must pair again, unless a Node that renewed it syncs the renewal.
	StandingExpired
	// StandingRevoked is one an owner revoked: it may never connect again.
	StandingRevoked
)

func (s Standing) String() string {
	switch s {
	case StandingOK:
		return "ok"
	case StandingExpired:
		return "expired"
	case StandingRevoked:
		return "revoked"
	}
	return "unknown"
}

// Standing is the member's standing now.
func (m *Member) Standing() Standing {
	key := m.Identity.Keypair.Public
	if m.Roster.Revoked(key) {
		return StandingRevoked
	}
	if _, _, ok := m.Roster.Admit(key); ok {
		return StandingOK
	}
	return StandingExpired
}

// Expires is when the grant that admits the member lapses unless a Node
// renews it, with ok false if none admits it.
func (m *Member) Expires() (expires time.Time, ok bool) {
	if m.Standing() != StandingOK {
		return time.Time{}, false
	}
	for _, mm := range m.Roster.Members() {
		if mm.Key == m.Identity.Keypair.Public {
			return time.UnixMilli(int64(mm.ExpiresMs)), true
		}
	}
	return time.Time{}, false
}

// StandingWatch's defaults.
const (
	DefaultLapsing       = 7 * 24 * time.Hour
	DefaultStandingEvery = time.Minute
)

// Status is a member's standing, and how long its grant has left.
type Status struct {
	Standing Standing
	// Expires is when the grant lapses unless renewed; zero unless
	// StandingOK.
	Expires time.Time
	// Lapsing says less than StandingWatch.Lapsing of the grant is left:
	// no Node has renewed it, as when the member has not been in use.
	Lapsing bool
}

// StandingWatch tells of a member's status as it changes: as its roster
// changes, as by a revocation or a renewal a Node syncs, and as its grant
// runs out.
type StandingWatch struct {
	Member *Member
	// Lapsing is how much of the grant left makes it lapsing.
	// DefaultLapsing if zero.
	Lapsing time.Duration
	// Every is how often the clock is checked between roster changes.
	// DefaultStandingEvery if zero.
	Every time.Duration
	// Now is the clock, time.Now if nil.
	Now func() time.Time
}

// Status is the member's status now.
func (w *StandingWatch) Status() Status {
	s := Status{Standing: w.Member.Standing()}
	if expires, ok := w.Member.Expires(); ok {
		now := time.Now
		if w.Now != nil {
			now = w.Now
		}
		s.Expires = expires
		s.Lapsing = expires.Sub(now()) < orDefault(w.Lapsing, DefaultLapsing, "StandingWatch.Lapsing")
	}
	return s
}

// Run calls changed with the member's status, then each time it changes,
// until ctx ends. changed is called in Run's goroutine, one call at a
// time. It fails only if the roster takes no more watchers.
func (w *StandingWatch) Run(ctx context.Context, changed func(Status)) error {
	wake := make(chan struct{}, 1)
	stop, err := w.Member.Roster.Watch(func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return err
	}
	defer stop()
	tick := time.NewTicker(orDefault(w.Every, DefaultStandingEvery, "StandingWatch.Every"))
	defer tick.Stop()
	var last Status
	for first := true; ; first = false {
		if s := w.Status(); first || s.Standing != last.Standing || s.Lapsing != last.Lapsing || !s.Expires.Equal(last.Expires) {
			last = s
			changed(s)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-wake:
		case <-tick.C:
		}
	}
}
