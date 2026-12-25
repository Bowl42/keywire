package keywire

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/mux"
	"github.com/openvandra/keywire/go/internal/roster"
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

func TestRosterSyncRetriesEarlierChunks(t *testing.T) {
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
			t.Error("notified before retrying dependent records")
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
		t.Fatal("member rejected before its owner-add was not retried")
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

func TestRosterSyncApplyRetriesOnlyOnce(t *testing.T) {
	source, chain, member := syncApplyFixture(t, 3)
	records := make([][]byte, 2*roster.MaxBatch)
	for i := range records {
		records[i] = chain[i/roster.MaxBatch]
	}
	records = append(records, chain[2:]...)
	store := &syncRosterStore{RosterStore: MemoryRosterStore()}
	target := openTestRoster(t, testNetwork, store)
	if err := target.applySyncRecords(records); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := target.Admit(member); ok {
		t.Fatal("retried a member again after a later retry chunk admitted its signer")
	}
	if len(target.Owners()) != 3 || store.saves != 1 {
		t.Fatal("retry pass did not retain owners and save once")
	}
	if err := target.applySyncRecords(records); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(target.Records(), source.Records()) || store.saves != 2 {
		t.Fatal("next exchange did not recover a record dropped by the retry pass")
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
