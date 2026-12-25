package keywire

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// legacyRoster is what a command tells of a legacy owner's roster.
type legacyRoster struct {
	Error   string
	Records [][]byte
	Changes int64
}

// TestRosterSyncRevokesWithAPublishedLegacyOwner: the published 0.6.1 keeps
// of a key's revokes the one of the lowest record id, not the latest. Synced
// with one of its owners, each side comes to rest with its own, and a revoke
// the other loses to an older one is given to it again.
func TestRosterSyncRevokesWithAPublishedLegacyOwner(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "legacy-peer")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	build.Dir = "../interop/legacy"
	// Dependencies are setup inputs; the tests themselves never fetch them.
	build.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off", "GOWORK=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build published legacy peer: %v\n%s", err, output)
	}
	for name, member := range map[string]bool{"with-member": true, "without-member": false} {
		t.Run(name, func(t *testing.T) { testRevokesWithLegacyOwner(t, bin, member) })
	}
}

func testRevokesWithLegacyOwner(t *testing.T, bin string, member bool) {
	seed := [32]byte{77}
	founder, second := NewSigner(seed), NewSigner([32]byte{78})
	network := GenesisNetwork(founder.Public())
	var keys [2]Keypair
	for i := range keys {
		kp, err := GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = kp
	}
	legacy, current, phone := keys[0], keys[1], guestKey(79).Public
	r, err := OpenRoster(network, MemoryRosterStore(), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	grantTest(t, r, founder, Grant{Kind: GrantOwnerAdd, Signing: founder.Public(), Noise: legacy.Public, Name: "Legacy"})
	grantTest(t, r, founder, Grant{Kind: GrantOwnerAdd, Signing: second.Public(), Noise: current.Public, Name: "Current"})
	if member {
		grantTest(t, r, founder, Grant{Kind: GrantMember, Noise: phone, Name: "Phone", Expires: time.Now().Add(24 * time.Hour)})
	}
	shared := r.Records()
	// granted is the record a grant adds to r.
	granted := func(s Signer, g Grant) []byte {
		t.Helper()
		before := r.Records()
		grantTest(t, r, s, g)
		for _, record := range r.Records() {
			if !holds(before, record) {
				return record
			}
		}
		t.Fatal("the grant added no record")
		return nil
	}
	newer := granted(founder, Grant{Kind: GrantRevoke, Noise: phone})
	older := lowerRevoke(t, second, network, r.domain, phone, newer)
	// Only with a member record of the key does the legacy owner keep a
	// revoke this old.
	held := slices.Clone(shared)
	if member {
		held = append(held, older)
	}

	var changes atomic.Int64
	if _, err := r.Watch(func() { changes.Add(1) }); err != nil {
		t.Fatal(err)
	}
	n, err := New(Config{App: "relay-interop", Network: network, Keypair: current, Signer: second, Roster: r, Passive: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = n.Close() }()

	cmd := exec.CommandContext(t.Context(), bin)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close(); _ = cmd.Wait() }()
	enc, dec := json.NewEncoder(input), json.NewDecoder(output)
	if err := enc.Encode(struct {
		Network NetworkID
		Keypair Keypair
		Seed    [32]byte
		Records [][]byte
	}{network, legacy, seed, held}); err != nil {
		t.Fatal(err)
	}
	var ready struct{ URL string }
	if err := dec.Decode(&ready); err != nil {
		t.Fatal(err)
	}
	// apply merges records, if any, on the legacy owner.
	apply := func(records ...[]byte) legacyRoster {
		t.Helper()
		if err := enc.Encode(struct {
			Kind    string
			Records [][]byte
		}{"apply", records}); err != nil {
			t.Fatal(err)
		}
		var got legacyRoster
		if err := dec.Decode(&got); err != nil {
			t.Fatal(err)
		}
		if got.Error != "" {
			t.Fatal(got.Error)
		}
		return got
	}
	// rest waits until neither roster has changed for longer than it takes a
	// change to start another exchange, and is how often each has.
	rest := func() (here, there int64) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		here, there = changes.Load(), apply().Changes
		for since := time.Now(); time.Since(since) < 3*rosterSyncDebounce; time.Sleep(20 * time.Millisecond) {
			if h, l := changes.Load(), apply().Changes; h != here || l != there {
				here, there, since = h, l, time.Now()
			}
			if time.Now().After(deadline) {
				t.Fatal("the rosters keep changing")
			}
		}
		return here, there
	}
	check := func(newerThere, olderThere bool) {
		t.Helper()
		if here := r.Records(); !holds(here, newer) || holds(here, older) {
			t.Errorf("this owner holds the newer revoke: %v, the older: %v", holds(here, newer), holds(here, older))
		}
		if there := apply().Records; holds(there, newer) != newerThere || holds(there, older) != olderThere {
			t.Errorf("the legacy owner holds the newer revoke: %v, the older: %v", holds(there, newer), holds(there, older))
		}
		if _, _, ok := r.Admit(phone); ok {
			t.Error("the revoked key is admitted")
		}
	}
	// exchange has one more change synced, and is how often each roster
	// changed until both were at rest again.
	exchange := func(name string) (here, there int64) {
		t.Helper()
		h, l := rest()
		mark := granted(second, Grant{Kind: GrantNetwork, Name: name})
		waitFor(t, "the legacy owner was not synced", func() bool { return holds(apply().Records, mark) })
		here, there = rest()
		return here - h, there - l
	}

	mark := granted(second, Grant{Kind: GrantNetwork, Name: "First"})
	if err := n.Connect(t.Context(), ready.URL, legacy.Public); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the legacy owner was not synced", func() bool { return holds(apply().Records, mark) })
	rest()
	// The legacy owner keeps the older where it has it, and is sent the
	// newer every time; that changes neither roster.
	check(!member, member)
	if here, there := exchange("Second"); here != 1 || there != 1 {
		t.Errorf("one change changed this roster %d times and the legacy one %d times", here, there)
	}
	check(!member, member)
	if member {
		return
	}

	// Given the older one, the legacy owner drops both, until it is synced.
	before := changes.Load()
	if got := apply(older).Records; holds(got, newer) || holds(got, older) {
		t.Fatal("the legacy owner kept a revoke: it is not of the version this tests")
	}
	waitFor(t, "the legacy owner was not given the revoke again", func() bool { return holds(apply().Records, newer) })
	rest()
	check(true, false)
	if got := changes.Load(); got != before {
		t.Errorf("this roster changed %d times", got-before)
	}
}
