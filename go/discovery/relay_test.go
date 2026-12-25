package discovery

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/roster"
)

// A listing is found by its code and, with nearby, from the Node's
// network; replaced, withdrawn, expired or with its session ended, it is
// not.
func TestListingLookups(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	if got := f.nearby(t); len(got) != 0 {
		t.Fatalf("listed before any listing: %+v", got)
	}
	if s := a.list(t, wireListing{nearby: true, reach: "ABCD2345", reachTTL: time.Minute, info: []byte{1, 2, 3}}); s != StatusOK {
		t.Fatalf("listing answered %d", s)
	}
	near := f.nearby(t)
	if len(near) != 1 {
		t.Fatalf("nearby %+v", near)
	}
	n, key := near[0], a.key()
	if n.Key != hex.EncodeToString(key[:]) || n.Network != hex.EncodeToString(a.kit.Identity.Network[:]) || n.Name != "Synthetic A" || n.NetworkName != "" || n.Info != base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3}) || len(n.Node) != 32 {
		t.Fatalf("nearby node %+v", n)
	}
	if code, got := f.reach(t, "abcd-2345"); code != 200 || got != n {
		t.Fatalf("reach: %d %+v", code, got)
	}
	// Replaced: the old code is gone, and nearby is off.
	if s := a.list(t, wireListing{reach: "WXYZ2345", reachTTL: time.Minute}); s != StatusOK {
		t.Fatal(s)
	}
	if code, _ := f.reach(t, "ABCD2345"); code != 404 {
		t.Fatalf("a replaced code: %d", code)
	}
	if len(f.nearby(t)) != 0 {
		t.Fatal("listed nearby without nearby")
	}
	if code, _ := f.reach(t, "WXYZ2345"); code != 200 {
		t.Fatalf("the new code: %d", code)
	}
	// Expired.
	f.clock.add(time.Minute)
	if code, _ := f.reach(t, "WXYZ2345"); code != 404 {
		t.Fatalf("an expired code: %d", code)
	}
	// Withdrawn.
	if s := a.list(t, wireListing{reach: "MNPQ2345", reachTTL: time.Minute, nearby: true}); s != StatusOK {
		t.Fatal(s)
	}
	if s := a.list(t, wireListing{}); s != StatusOK {
		t.Fatal(s)
	}
	if code, _ := f.reach(t, "MNPQ2345"); code != 404 || len(f.nearby(t)) != 0 {
		t.Fatal("a withdrawn listing is found")
	}
	// Ended with its session.
	if s := a.list(t, wireListing{reach: "MNPQ2345", reachTTL: time.Minute, nearby: true}); s != StatusOK {
		t.Fatal(s)
	}
	_ = a.net.Close()
	eventually(t, "the session's end to remove its listing", func() bool {
		code, _ := f.reach(t, "MNPQ2345")
		return code == 404
	})
	if len(f.nearby(t)) != 0 {
		t.Fatal("an ended session is listed")
	}
}

// Name records proving the Network's name are verified with the
// session's credentials and give the name; unverifiable ones are refused,
// the previous listing staying in force.
func TestListingNameRecords(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	if err := a.kit.Roster.Grant(a.kit.Identity.Signer(), keywire.Grant{Kind: keywire.GrantNetwork, Name: "Synthetic home"}); err != nil {
		t.Fatal(err)
	}
	proof := a.kit.Roster.NameProof(a.key(), MaxNameRecords)
	if len(proof) == 0 {
		t.Fatal("no name proof")
	}
	if s := a.list(t, wireListing{nearby: true, nameRecords: proof}); s != StatusOK {
		t.Fatalf("a name proof answered %d", s)
	}
	if near := f.nearby(t); len(near) != 1 || near[0].NetworkName != "Synthetic home" {
		t.Fatalf("nearby %+v", near)
	}
	other := newNode(t, f, "Synthetic B")
	if err := other.kit.Roster.Grant(other.kit.Identity.Signer(), keywire.Grant{Kind: keywire.GrantNetwork, Name: "Elsewhere"}); err != nil {
		t.Fatal(err)
	}
	foreign := other.kit.Roster.NameProof(other.key(), MaxNameRecords)
	tampered := bytes.Clone(proof[0])
	tampered[len(tampered)-1] ^= 1
	for name, records := range map[string][][]byte{
		"another Network's": foreign,
		"tampered":          {tampered},
		"garbage":           {bytes.Repeat([]byte{1}, roster.MinEnvelopeSize)},
		"credentials only":  a.kit.Roster.Credentials(a.key()),
	} {
		if s := a.list(t, wireListing{nameRecords: records}); s != StatusInvalid {
			t.Errorf("%s name records answered %d", name, s)
		}
	}
	if near := f.nearby(t); len(near) != 2-1 || near[0].NetworkName != "Synthetic home" {
		t.Fatalf("an invalid listing changed the one in force: %+v", near)
	}
}

// Malformed, oversized, trailing and late listings are answered INVALID,
// leaving the previous one in force.
func TestListingRefusals(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	if s := a.list(t, wireListing{reach: "ABCD2345", reachTTL: MaxReachTTL}); s != StatusOK {
		t.Fatal(s)
	}
	good, _ := encodeListing(&wireListing{nearby: true})
	long := binary.BigEndian.AppendUint32(nil, maxListing+1)
	for name, raw := range map[string][]byte{
		"oversized":  long,
		"trailing":   append(frame(good), 0),
		"malformed":  frame([]byte{0xff, 0xff}),
		"bad reach":  frame(mustListing(t, wireListing{reach: "abcd2345", reachTTL: time.Minute})),
		"short":      frame(good)[:4],
		"two frames": append(frame(good), frame(good)...),
	} {
		f.clock.add(time.Minute) // Past the six-a-minute bound.
		if s, err := a.send(t, raw); err != nil || s != StatusInvalid {
			t.Errorf("%s: %d %v", name, s, err)
		}
	}
	if code, _ := f.reach(t, "ABCD2345"); code != 200 {
		t.Fatalf("a refused listing replaced the one in force: %d", code)
	}
	if len(f.nearby(t)) != 0 {
		t.Fatal("a refused listing took effect")
	}
}

func mustListing(t *testing.T, l wireListing) []byte {
	t.Helper()
	b, err := encodeListing(&l)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A sender that stalls is answered INVALID when the 5 s pass.
func TestListingStalledSender(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	// The relay's timeout starts once it has the stream, never before this.
	start := time.Now()
	st, err := a.net.OpenRelayService(t.Context(), a.reg, keywire.DiscoveryService)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Reset(keywire.CodeCancel)
	if _, err := st.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(5 * time.Second))
	s, _, err := decodeResult(st)
	if err != nil || s != StatusInvalid {
		t.Fatalf("a stalled sender: %d %v", s, err)
	}
	if took := time.Since(start); took < defaultLimits.ListingTimeout || took > 4*defaultLimits.ListingTimeout {
		t.Fatalf("answered after %v, not at the exchange timeout %v", took, defaultLimits.ListingTimeout)
	}
}

// One listing stream at a time per session, and six a minute: past
// either, BUSY, before the listing is read.
func TestListingsBusy(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	st, err := a.net.OpenRelayService(t.Context(), a.reg, keywire.DiscoveryService)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	// The first stream holds the session's slot while it stalls.
	eventually(t, "the first stream to be served", func() bool {
		f.d.mu.Lock()
		defer f.d.mu.Unlock()
		for _, s := range f.d.sessions {
			if s.streaming {
				return true
			}
		}
		return false
	})
	if s, err := a.send(t, frame(mustListing(t, wireListing{nearby: true}))); err != nil || s != StatusBusy {
		t.Fatalf("a second stream at once: %d %v", s, err)
	}
	st.Reset(keywire.CodeCancel)
	f.clock.add(time.Minute)
	eventually(t, "the first stream to end", func() bool {
		f.d.mu.Lock()
		defer f.d.mu.Unlock()
		for _, s := range f.d.sessions {
			if s.streaming {
				return false
			}
		}
		return true
	})
	for i := range defaultLimits.ListingsPerMinute {
		if s := a.list(t, wireListing{nearby: i%2 == 0}); s != StatusOK {
			t.Fatalf("listing %d answered %d", i+1, s)
		}
	}
	// The seventh, even an invalid one, is BUSY: nothing is read.
	if s, err := a.send(t, []byte{0xff, 0xff, 0xff, 0xff}); err != nil || s != StatusBusy {
		t.Fatalf("a seventh listing: %d %v", s, err)
	}
	f.clock.add(time.Minute)
	if s := a.list(t, wireListing{nearby: true}); s != StatusOK {
		t.Fatalf("a listing in the next minute: %d", s)
	}
}

// A code another session holds live is a COLLISION, and changes nothing;
// once it expires, it may be taken.
func TestListingCollision(t *testing.T) {
	f := newFixture(t, Options{})
	a := newNode(t, f, "Synthetic A")
	b := newNode(t, f, "Synthetic B")
	if s := a.list(t, wireListing{reach: "ABCD2345", reachTTL: time.Minute}); s != StatusOK {
		t.Fatal(s)
	}
	if s := b.list(t, wireListing{nearby: true}); s != StatusOK {
		t.Fatal(s)
	}
	if s := b.list(t, wireListing{reach: "ABCD2345", reachTTL: time.Minute}); s != StatusCollision {
		t.Fatalf("a taken code: %d", s)
	}
	if near := f.nearby(t); len(near) != 1 || near[0].Name != "Synthetic B" {
		t.Fatalf("a collision changed the listing in force: %+v", near)
	}
	if code, n := f.reach(t, "ABCD2345"); code != 200 || n.Name != "Synthetic A" {
		t.Fatalf("the code moved: %d %+v", code, n)
	}
	// Its own code again is no collision.
	if s := a.list(t, wireListing{reach: "ABCD2345", reachTTL: time.Minute}); s != StatusOK {
		t.Fatalf("a session's own code: %d", s)
	}
	f.clock.add(2 * time.Minute)
	if s := b.list(t, wireListing{reach: "ABCD2345", reachTTL: time.Minute}); s != StatusOK {
		t.Fatalf("an expired code: %d", s)
	}
	if code, n := f.reach(t, "ABCD2345"); code != 200 || n.Name != "Synthetic B" {
		t.Fatalf("the code after expiry: %d %+v", code, n)
	}
}

// A listing belongs to its session: a replaced session's end leaves the
// replacing session's listing, and concurrent replacements leave one
// whole listing.
func TestListingsPerSession(t *testing.T) {
	r, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	old, replacing := &keywire.RelaySession{Name: "old", Since: time.Now()}, &keywire.RelaySession{Name: "new", Since: time.Now().Add(time.Second)}
	r.Registered(old)
	r.Registered(replacing)
	now := time.Now()
	if r.apply(r.sessions[old], &held{reach: "ABCD2345", reachUntil: now.Add(time.Minute), nearby: true}, false, now) != StatusOK {
		t.Fatal("old listing refused")
	}
	if r.apply(r.sessions[replacing], &held{reach: "WXYZ2345", reachUntil: now.Add(time.Minute), nearby: true}, false, now) != StatusOK {
		t.Fatal("new listing refused")
	}
	r.Ended(old)
	if _, ok := r.reach("ABCD2345"); ok {
		t.Fatal("an ended session's code is found")
	}
	if n, ok := r.reach("WXYZ2345"); !ok || n.Name != "new" {
		t.Fatal("the replacing session's listing went with the old one")
	}
	// Concurrent replacements: one whole listing stands.
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			code := []string{"MNPQ2345", "RSTV2345"}[i%2]
			r.apply(r.sessions[replacing], &held{reach: code, reachUntil: now.Add(time.Minute), info: []byte(code)}, false, now)
		})
	}
	wg.Wait()
	s := r.sessions[replacing]
	if string(s.listing.info) != s.listing.reach || len(r.codes) != 1 || r.codes[s.listing.reach] != s {
		t.Fatalf("listing %+v codes %v", s.listing, r.codes)
	}
	// A listing from a session already gone is refused.
	r.Ended(replacing)
	if r.apply(s, &held{}, false, now) != StatusInvalid {
		t.Fatal("an ended session's listing taken")
	}
}

// A listing's slot is free by the time its answer goes out, so a Node
// that reads the answer and lists again at once is never told BUSY.
func TestListingSlotFreeBeforeAnswer(t *testing.T) {
	f := newFixture(t, Options{})
	held := make(chan Status, 8)
	answered := f.d.answered
	f.d.answered = func(rs *keywire.RelaySession, s Status) {
		f.d.mu.Lock()
		streaming := f.d.sessions[rs] != nil && f.d.sessions[rs].streaming
		f.d.mu.Unlock()
		if s != StatusBusy && streaming {
			held <- s
		}
		answered(rs, s)
	}
	a := newNode(t, f, "Synthetic A")
	for i := range 3 {
		if s := a.list(t, wireListing{info: []byte{byte(i)}}); s != StatusOK {
			t.Fatalf("listing %d: %d", i, s)
		}
	}
	if s, err := a.send(t, frame([]byte{0xff, 0xff})); err != nil || s != StatusInvalid {
		t.Fatalf("malformed: %d %v", s, err)
	}
	select {
	case s := <-held:
		t.Fatalf("answered %d while the listing still held the session's slot", s)
	default:
	}
}
