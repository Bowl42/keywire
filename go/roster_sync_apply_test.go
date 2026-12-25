package keywire

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

type syncRosterStore struct {
	RosterStore
	saves int
	err   error
}

func (s *syncRosterStore) Save(records [][]byte) error {
	s.saves++
	if s.err != nil {
		return s.err
	}
	return s.RosterStore.Save(records)
}

func syncApplyFixture(t *testing.T, owners int) (*Roster, [][]byte, Key) {
	t.Helper()
	source := openTestRoster(t, testNetwork, MemoryRosterStore())
	grantTest(t, source, testSigner, Grant{Kind: GrantOwnerAdd, Signing: testSigner.Public(), Noise: Key{99}, Name: "Root"})
	signer := testSigner
	for i := 1; i < owners; i++ {
		next := NewSigner([32]byte{byte(42 + i)})
		grantTest(t, source, signer, Grant{Kind: GrantOwnerAdd, Signing: next.Public(), Noise: Key{byte(42 + i)}, Name: "Owner"})
		signer = next
	}
	member := Key{17}
	grantTest(t, source, signer, Grant{Kind: GrantMember, Noise: member, Name: "Member", Expires: rosterNow.Add(time.Hour)})
	return source, source.Credentials(member), member
}

// TestRosterSyncMergesTogether: a member that comes long before its signer's
// owner-add is taken with it, and the transfer is saved and told of once.
func TestRosterSyncMergesTogether(t *testing.T) {
	source, chain, member := syncApplyFixture(t, 2)
	records := make([][]byte, 2*roster.MaxBatch)
	for i := range records {
		records[i] = chain[0]
	}
	records = append(records, chain[1:]...)
	records = append(records, []byte{42})
	store := &syncRosterStore{RosterStore: MemoryRosterStore()}
	target := openTestRoster(t, testNetwork, store)
	notifications := 0
	stop, err := target.Watch(func() {
		notifications++
		if _, _, ok := target.Admit(member); !ok {
			t.Error("notified before all records were taken")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, remote, _ := rawSyncPair(t)
	completed := make(chan error, 1)
	s := newRosterSync(target)
	remote.registerService(1, func(st *mux.Stream) {
		go func() {
			err := s.receive(st)
			if err == nil {
				err = st.CloseWrite()
			}
			completed <- err
		}()
	})
	st, err := c.openServiceStream(testCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRosterRecords(st, records); err != nil {
		t.Fatal(err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-completed:
		if err != nil {
			t.Fatal(err)
		}
	case <-testCtx(t).Done():
		t.Fatal("sync did not apply received records")
	}
	if !reflect.DeepEqual(target.Records(), source.Records()) {
		t.Fatal("a member before its signer's owner-add was not taken")
	}
	if store.saves != 1 || notifications != 1 {
		t.Fatalf("saves=%d notifications=%d", store.saves, notifications)
	}
	if err := target.applySyncRecords(records); err != nil {
		t.Fatal(err)
	}
	if store.saves != 1 || notifications != 1 {
		t.Fatal("unchanged exchange persisted or notified")
	}
}

// TestRosterSyncPastLimits: records that pass a limit together do not hold
// off those of the batches that fit, retried once their signer is known.
func TestRosterSyncPastLimits(t *testing.T) {
	source, chain, member := syncApplyFixture(t, 2)
	grantTest(t, source, testSigner, Grant{Kind: GrantRevoke, Noise: member})
	var last []byte
	for _, env := range source.Records() {
		if !slices.ContainsFunc(chain, func(b []byte) bool { return bytes.Equal(b, env) }) {
			last = env
		}
	}
	var records [][]byte
	for i := range roster.MaxMembers + 1 {
		seq := uint64(rosterNow.UnixMilli())
		noise := [32]byte{200, byte(i >> 8), byte(i)}
		env, err := roster.Sign(testSigner.private, [32]byte(testNetwork), &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_MEMBER, Seq: seq, SubjectNoiseKey: noise[:], Name: "Phone", ExpiresMs: seq + 1000})
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, env)
	}
	for len(records) < roster.MaxBatch {
		records = append(records, records[0])
	}
	// The revoke of the last batch is taken though the first does not fit.
	records = append(append(records, chain...), last)
	store := &syncRosterStore{RosterStore: MemoryRosterStore()}
	target := openTestRoster(t, testNetwork, store)
	if err := target.applySyncRecords(records); err != nil {
		t.Fatal(err)
	}
	if len(target.Owners()) != 2 || len(target.Members()) != 0 || !target.state.Revoked([32]byte(member)) || store.saves != 1 {
		t.Fatalf("%d owners, %d members, %d saves", len(target.Owners()), len(target.Members()), store.saves)
	}
}

// TestRosterSyncRevokesPastLimits: a revoke and an owner-remove that come
// among records that pass a limit, of services or of owners, in one batch
// with them, are taken all the same.
func TestRosterSyncRevokesPastLimits(t *testing.T) {
	seq := uint64(rosterNow.UnixMilli())
	id := func(kind byte, i int) [32]byte { return [32]byte{kind, byte(i >> 8), byte(i), 1} }
	service := func(i int) *wirepb.RecordPayload {
		noise, signing, node := id(3, 0), NewSigner(id(4, i)).Public(), id(5, i)
		return &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_SERVICE, SubjectNoiseKey: noise[:], SubjectSigningKey: signing[:], NodeId: node[:16], Name: "Files", App: "example.files", ExpiresMs: seq + 1000}
	}
	owner := func(i int) *wirepb.RecordPayload {
		noise, signing, node := id(6, i), NewSigner(id(7, i)).Public(), id(8, i)
		return &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_ADD, SubjectNoiseKey: noise[:], SubjectSigningKey: signing[:], NodeId: node[:16], Name: "Node"}
	}
	for name, tc := range map[string]struct {
		flood func(int) *wirepb.RecordPayload
		held  int
	}{
		"services": {service, roster.MaxServiceRecords},
		"owners":   {owner, 20},
	} {
		t.Run(name, func(t *testing.T) {
			_, chain, member := syncApplyFixture(t, 2)
			thief := NewSigner([32]byte{43})
			sign := func(s Signer, p *wirepb.RecordPayload) []byte {
				p.Seq = seq
				env, err := roster.Sign(s.private, [32]byte(testNetwork), p)
				if err != nil {
					t.Fatal(err)
				}
				return env
			}
			target := openTestRoster(t, testNetwork, MemoryRosterStore())
			full := slices.Clone(chain)
			for i := range tc.held {
				full = append(full, sign(thief, tc.flood(i)))
			}
			if err := target.applySyncRecords(full); err != nil {
				t.Fatal(err)
			}
			if len(target.Records()) != len(full) {
				t.Fatalf("%d records are held, want %d", len(target.Records()), len(full))
			}
			var records [][]byte
			for i := range 20 {
				records = append(records, sign(thief, tc.flood(tc.held+i)))
			}
			gone := NewSigner([32]byte{44}).Public()
			remove := sign(testSigner, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_OWNER_REMOVE, SubjectSigningKey: gone[:]})
			records = append(records, sign(testSigner, &wirepb.RecordPayload{Kind: wirepb.RecordKind_RECORD_KIND_REVOKE, SubjectNoiseKey: member[:]}), remove)
			if err := target.applySyncRecords(records); err != nil {
				t.Fatal(err)
			}
			if !target.state.Revoked([32]byte(member)) {
				t.Error("the revoke was not taken")
			}
			if !slices.ContainsFunc(target.Records(), func(env []byte) bool { return bytes.Equal(env, remove) }) {
				t.Error("the owner-remove was not taken")
			}
		})
	}
}

func TestRosterSyncApplySaveFailure(t *testing.T) {
	_, chain, _ := syncApplyFixture(t, 2)
	records := make([][]byte, roster.MaxBatch)
	for i := range records {
		records[i] = chain[0]
	}
	records = append(records, chain[1:]...)
	store := &syncRosterStore{RosterStore: MemoryRosterStore(), err: errors.New("save failed")}
	target := openTestRoster(t, testNetwork, store)
	notifications := 0
	stop, err := target.Watch(func() { notifications++ })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := target.applySyncRecords(records); !errors.Is(err, store.err) {
		t.Fatalf("save error: %v", err)
	}
	if len(target.Records()) != 0 || store.saves != 1 || notifications != 0 {
		t.Fatal("failed save published a partial roster or notified")
	}
	select {
	case <-target.Changed():
		t.Fatal("failed save signaled a change")
	default:
	}
}
