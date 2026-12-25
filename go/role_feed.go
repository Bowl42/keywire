package keywire

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"
)

// RoleNone is the role of a device the roster does not admit, as a
// RoleFeed reports it.
const RoleNone Role = 0

// MaxGeneration bounds a RoleFeed's generations and roster counts, the
// same in Go and TypeScript: a change that would pass it ends the feed
// instead.
const MaxGeneration = 1<<53 - 1

// Attachment is what New hands an extension as it attaches it.
type Attachment struct {
	// Self is the Network's static key.
	Self Key
	// Role is this device's own role, from the roster the Network admits
	// by; one feed for this extension alone.
	Role *RoleFeed
}

// RoleState is a RoleFeed's view of this device's own role.
type RoleState struct {
	// Role is RoleOwner, RoleMember, RoleService or RoleNone.
	Role Role
	// Generation is 1 at attach and rises on every change of Role, at
	// most MaxGeneration.
	Generation uint64
	// OwnerSince is the generation at which the device last became an
	// owner: 1 if it was one at attach, 0 if never.
	OwnerSince uint64
	// AdmittedSince is the generation at which it last became admitted,
	// in any role: 1 if it was at attach, 0 if never.
	AdmittedSince uint64
	// Roster is 1 at attach and rises by one on every change to which
	// devices the roster admits, or in what role or standing, so an
	// extension can check its peers again; at most MaxGeneration.
	Roster uint64
	// Closed is set once the feed has ended, and never cleared.
	Closed bool
}

// RoleFeed is one extension's view of this device's own role in the
// Network. New makes one for each extension with Attach before attaching
// any, so no change after attach is missed; it ends when the Network
// closes, when New fails after making it, or when its generation or roster
// count would pass MaxGeneration.
type RoleFeed struct {
	mu      sync.Mutex
	state   RoleState
	changed chan struct{}
}

func newRoleFeed(role Role) *RoleFeed {
	s := RoleState{Role: role, Generation: 1, Roster: 1}
	if role == RoleOwner {
		s.OwnerSince = 1
	}
	if role != RoleNone {
		s.AdmittedSince = 1
	}
	return &RoleFeed{state: s, changed: make(chan struct{}, 1)}
}

// State returns the feed's state now. It may be called from any
// goroutine, any number of times.
func (f *RoleFeed) State() RoleState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}

// Changed is signalled after each change of the role, once Generation has
// risen, and after each rise of Roster: it has capacity 1, so signals
// coalesce, and a State read after a signal sees at least that change. It is closed, after State().Closed is
// set, when the feed ends. It is for the one extension attached with the
// feed: a second receiver would steal its signals.
func (f *RoleFeed) Changed() <-chan struct{} { return f.changed }

// set records role as the device's role now, and a rise of the roster
// count if admissions changed.
func (f *RoleFeed) set(role Role, admissions bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &f.state
	if s.Closed || s.Role == role && !admissions {
		return
	}
	if s.Role != role && s.Generation >= MaxGeneration || admissions && s.Roster >= MaxGeneration {
		f.endLocked()
		return
	}
	if admissions {
		s.Roster++
	}
	if s.Role != role {
		s.Generation++
		if role == RoleOwner {
			s.OwnerSince = s.Generation
		}
		if role != RoleNone && s.Role == RoleNone {
			s.AdmittedSince = s.Generation
		}
		s.Role = role
	}
	select {
	case f.changed <- struct{}{}:
	default:
	}
}

// end ends the feed.
func (f *RoleFeed) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.endLocked()
}

func (f *RoleFeed) endLocked() {
	if f.state.Closed {
		return
	}
	f.state.Closed = true
	close(f.changed)
}

// selfRole is the role the roster admits this device with now.
func (n *Network) selfRole() Role {
	role, _, ok := n.cfg.Roster.Admit(n.cfg.Keypair.Public)
	if !ok {
		return RoleNone
	}
	return role
}

// admissions is a digest of whom the roster admits now, and in what role
// and standing: owners by key and conflict, members by key, expiry,
// whether temporary and application, services by key, Node, expiry,
// conflict and application. Names, meta and endpoints are left out, so changes
// that admit no one anew leave it.
func (n *Network) admissions() [32]byte {
	h := sha256.New()
	var b [8]byte
	for _, o := range n.cfg.Roster.Owners() {
		h.Write([]byte{'o'})
		h.Write(o.NoiseKey[:])
		if o.Conflict {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
	}
	app := func(s string) {
		h.Write([]byte{byte(len(s))})
		h.Write([]byte(s))
	}
	for _, m := range n.cfg.Roster.Members() {
		h.Write([]byte{'m'})
		h.Write(m.Key[:])
		binary.BigEndian.PutUint64(b[:], m.ExpiresMs)
		h.Write(b[:])
		if m.Temporary {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		app(m.App)
	}
	for _, v := range n.cfg.Roster.Services() {
		h.Write([]byte{'s'})
		h.Write(v.NoiseKey[:])
		h.Write(v.Node[:])
		binary.BigEndian.PutUint64(b[:], v.ExpiresMs)
		h.Write(b[:])
		if v.Conflict {
			h.Write([]byte{1})
		} else {
			h.Write([]byte{0})
		}
		app(v.App)
	}
	return [32]byte(h.Sum(nil))
}

// updateFeeds has every feed take the device's role now, and raises their
// roster count if whom the roster admits changed. It runs on each roster
// change and each admission check, under feedsMu, the lock the feeds are
// made under, so no change falls between a feed's first state and the
// watch.
func (n *Network) updateFeeds() {
	n.feedsMu.Lock()
	defer n.feedsMu.Unlock()
	n.updateFeedsLocked(false)
}

// raiseFeeds raises every feed's roster count: admissions changed outside
// the roster, as when guests of a share are closed.
func (n *Network) raiseFeeds() {
	n.feedsMu.Lock()
	defer n.feedsMu.Unlock()
	n.updateFeedsLocked(true)
}

func (n *Network) updateFeedsLocked(raise bool) {
	if len(n.feeds) == 0 {
		return
	}
	role := n.selfRole()
	a := n.admissions()
	changed := raise || a != n.admitted
	n.admitted = a
	for _, f := range n.feeds {
		f.set(role, changed)
	}
}

// endFeeds ends every feed.
func (n *Network) endFeeds() {
	n.feedsMu.Lock()
	defer n.feedsMu.Unlock()
	for _, f := range n.feeds {
		f.end()
	}
}

// attachExtensions makes a feed for each extension with Attach, then
// attaches them in order, no lock held. If one fails, every feed ends, and
// its error is returned.
func (n *Network) attachExtensions() error {
	exts := n.cfg.Extensions
	feeds := make([]*RoleFeed, len(exts))
	n.feedsMu.Lock()
	role := n.selfRole()
	n.admitted = n.admissions()
	for i, e := range exts {
		if e.Attach != nil {
			feeds[i] = newRoleFeed(role)
			n.feeds = append(n.feeds, feeds[i])
		}
	}
	n.feedsMu.Unlock()
	for i, e := range exts {
		if e.Attach == nil {
			continue
		}
		if err := e.Attach(Attachment{Self: n.cfg.Keypair.Public, Role: feeds[i]}); err != nil {
			n.endFeeds()
			return err
		}
	}
	return nil
}
