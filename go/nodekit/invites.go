package nodekit

import (
	"crypto/rand"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

// Invite TTL bounds: Invites.Open takes MinInviteTTL to Invites.MaxTTL,
// which is DefaultMaxInviteTTL if zero and at most InviteTTLCeiling.
const (
	MinInviteTTL        = time.Second
	DefaultMaxInviteTTL = 24 * time.Hour
	InviteTTLCeiling    = 30 * 24 * time.Hour
)

var (
	// ErrInviteTTL is an Open TTL outside MinInviteTTL..MaxTTL, or a MaxTTL
	// outside MinInviteTTL..InviteTTLCeiling.
	ErrInviteTTL = errors.New("nodekit: invite TTL out of range")
	// ErrTooManyInvites is an Open while keywire.MaxInvites are open.
	ErrTooManyInvites = errors.New("nodekit: too many open invites")

	errBadRandom = errors.New("nodekit: random source repeated an invite")
)

// Invites keeps up to keywire.MaxInvites one-time invites: List is a
// keywire.Config.Invites, and an Approve that lets a device in with one
// calls Use(Pairing.Invite), denying when it returns false. The zero value
// has none open and is safe for concurrent use.
type Invites struct {
	// Now is the clock, time.Now if nil.
	Now func() time.Time
	// Random draws IDs and secrets, crypto/rand if nil.
	Random io.Reader
	// MaxTTL bounds the TTL Open takes: DefaultMaxInviteTTL if zero, else
	// MinInviteTTL to InviteTTLCeiling.
	MaxTTL time.Duration

	mu   sync.Mutex
	open []openInvite
}

type openInvite struct {
	invite  keywire.Invite
	expires time.Time
}

// Open draws a new invite usable for ttl, after reclaiming expired ones.
// It returns the invite and when it expires.
func (s *Invites) Open(ttl time.Duration) (keywire.Invite, time.Time, error) {
	most := s.MaxTTL
	if most == 0 {
		most = DefaultMaxInviteTTL
	}
	if most < MinInviteTTL || most > InviteTTLCeiling || ttl < MinInviteTTL || ttl > most {
		return keywire.Invite{}, time.Time{}, ErrInviteTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.reclaimLocked(now)
	if len(s.open) >= keywire.MaxInvites {
		return keywire.Invite{}, time.Time{}, ErrTooManyInvites
	}
	var inv keywire.Invite
	if err := s.draw(&inv); err != nil {
		return keywire.Invite{}, time.Time{}, err
	}
	if inv.ID == ([16]byte{}) || s.takenLocked(inv) {
		// Uniform draws repeat with negligible chance: a source that does
		// is broken, and nothing is opened.
		return keywire.Invite{}, time.Time{}, errBadRandom
	}
	expires := now.Add(ttl)
	s.open = append(s.open, openInvite{inv, expires})
	return inv, expires, nil
}

// Use spends the open, unexpired invite id: only its first caller gets
// true.
func (s *Invites) Use(id [16]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reclaimLocked(s.now())
	if i := s.indexLocked(id); i >= 0 {
		s.open = slices.Delete(s.open, i, i+1)
		return true
	}
	return false
}

// Close withdraws the invite id, if open.
func (s *Invites) Close(id [16]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := s.indexLocked(id); i >= 0 {
		// slices.Delete clears the vacated tail: no secret stays behind.
		s.open = slices.Delete(s.open, i, i+1)
	}
}

func (s *Invites) indexLocked(id [16]byte) int {
	return slices.IndexFunc(s.open, func(o openInvite) bool { return o.invite.ID == id })
}

// List returns a copy of the open, unexpired invites.
func (s *Invites) List() []keywire.Invite {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reclaimLocked(s.now())
	if len(s.open) == 0 {
		return nil
	}
	out := make([]keywire.Invite, len(s.open))
	for i, o := range s.open {
		out[i] = o.invite
	}
	return out
}

func (s *Invites) reclaimLocked(now time.Time) {
	kept := s.open[:0]
	for _, o := range s.open {
		if now.Before(o.expires) {
			kept = append(kept, o)
		}
	}
	clear(s.open[len(kept):])
	s.open = kept
}

func (s *Invites) takenLocked(inv keywire.Invite) bool {
	for _, o := range s.open {
		if o.invite.ID == inv.ID || o.invite.Secret == inv.Secret {
			return true
		}
	}
	return false
}

func (s *Invites) draw(inv *keywire.Invite) error {
	r := s.Random
	if r == nil {
		r = rand.Reader
	}
	if _, err := io.ReadFull(r, inv.ID[:]); err != nil {
		return err
	}
	_, err := io.ReadFull(r, inv.Secret[:])
	return err
}

func (s *Invites) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
