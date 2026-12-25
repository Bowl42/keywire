package nodekit

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
)

func TestInvitesMaxTTL(t *testing.T) {
	s := Invites{MaxTTL: 7 * 24 * time.Hour}
	if _, _, err := s.Open(7 * 24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Open(7*24*time.Hour + 1); !errors.Is(err, ErrInviteTTL) {
		t.Fatalf("past MaxTTL: %v", err)
	}
	for _, most := range []time.Duration{MinInviteTTL - 1, InviteTTLCeiling + 1, -1} {
		s := Invites{MaxTTL: most}
		if _, _, err := s.Open(time.Second); !errors.Is(err, ErrInviteTTL) {
			t.Fatalf("MaxTTL %v: %v", most, err)
		}
	}
}

func TestInvitesOpenUseCloseAndExpire(t *testing.T) {
	var clock atomicTime
	clock.set(time.UnixMilli(1_800_000_000_000))
	s := Invites{Now: clock.get}
	if s.List() != nil || s.Use([16]byte{1}) {
		t.Fatal("an invite was open before one was opened")
	}
	for _, ttl := range []time.Duration{0, MinInviteTTL - 1, DefaultMaxInviteTTL + 1, -time.Second} {
		if _, _, err := s.Open(ttl); !errors.Is(err, ErrInviteTTL) {
			t.Fatalf("ttl %v: %v", ttl, err)
		}
	}
	first, expires, err := s.Open(time.Minute)
	if err != nil || first.ID == ([16]byte{}) || !expires.Equal(clock.get().Add(time.Minute)) {
		t.Fatal("open", err)
	}
	second, _, _ := s.Open(DefaultMaxInviteTTL)
	if list := s.List(); len(list) != 2 || list[0] != first || list[1] != second {
		t.Fatalf("list %v", list)
	}
	// List hands out copies.
	s.List()[0].Secret[0] ^= 1
	if s.List()[0] != first {
		t.Fatal("List shares its entries")
	}
	if !s.Use(first.ID) || s.Use(first.ID) {
		t.Fatal("an invite was used twice")
	}
	s.Close(second.ID)
	if s.List() != nil || s.Use(second.ID) {
		t.Fatal("a closed invite was open")
	}
	// The cap counts open invites; expired ones are reclaimed first.
	for range keywire.MaxInvites {
		if _, _, err := s.Open(time.Minute); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := s.Open(time.Minute); !errors.Is(err, ErrTooManyInvites) {
		t.Fatalf("a ninth invite: %v", err)
	}
	clock.set(clock.get().Add(time.Minute))
	if s.List() != nil {
		t.Fatal("expired invites listed")
	}
	inv, _, err := s.Open(time.Minute)
	if err != nil {
		t.Fatal("expired invites were not reclaimed:", err)
	}
	clock.set(clock.get().Add(time.Minute))
	if s.Use(inv.ID) {
		t.Fatal("an expired invite was used")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestInvitesRandomFailureOpensNothing(t *testing.T) {
	s := Invites{Random: failingReader{}}
	if _, _, err := s.Open(time.Minute); err == nil || s.List() != nil {
		t.Fatal("a failing random source opened an invite")
	}
	// A source repeating itself is refused rather than opening an invite
	// whose secret another holds.
	s = Invites{Random: bytes.NewReader(bytes.Repeat([]byte{5}, 48*2))}
	if _, _, err := s.Open(time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Open(time.Minute); err == nil || len(s.List()) != 1 {
		t.Fatal("a repeated draw opened an invite")
	}
}

func TestInvitesConcurrent(t *testing.T) {
	var s Invites
	var wg sync.WaitGroup
	used := make(chan bool, 64)
	for range 8 {
		wg.Go(func() {
			for range 8 {
				inv, _, err := s.Open(time.Minute)
				if err != nil {
					continue
				}
				s.List()
				used <- s.Use(inv.ID)
				s.Close(inv.ID)
			}
		})
	}
	wg.Wait()
	close(used)
	for ok := range used {
		if !ok {
			t.Fatal("an invite opened by one caller was spent by another")
		}
	}
}

// Two devices proving one invite at once at a Node whose Approve lets
// them in at once, spending the invite: one is admitted.
func TestOneInviteTwoHandshakesAdmitOne(t *testing.T) {
	h := newHost(t, func(cfg *keywire.Config, h *host) {
		cfg.Approve = func(_ context.Context, p keywire.Pairing) keywire.Approval {
			if p.Method != keywire.PairInvite || !h.invites.Use(p.Invite) {
				return keywire.Approval{}
			}
			return keywire.Approval{Allow: true, Temporary: true}
		}
	})
	secret := h.openInvite(t)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := JoinMember(testCtx(t), MemoryIdentity(), MemoryRosterStore(), JoinOptions{
				App: testApp, URL: h.url, Remote: h.node.Identity.Keypair.Public, Network: h.node.Identity.Network,
				Secret: secret, Self: Self{Name: "Synthetic member"},
			})
			errs <- err
		}()
	}
	ok := 0
	for range 2 {
		if <-errs == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d devices admitted", ok)
	}
}

// Spent and withdrawn invites leave no secret in the backing array.
func TestInvitesClearRemovedSecrets(t *testing.T) {
	var s Invites
	var opened []keywire.Invite
	for range 4 {
		inv, _, err := s.Open(time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, inv)
	}
	s.Use(opened[0].ID)
	s.Close(opened[2].ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.open[len(s.open):cap(s.open)] {
		if o != (openInvite{}) {
			t.Fatal("a removed invite stays in the backing array")
		}
	}
}
