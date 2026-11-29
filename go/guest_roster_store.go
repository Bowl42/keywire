package keywire

import (
	"bytes"
	"errors"
	"slices"
	"sync"
)

// GuestRosterStore keeps a Node's guest rosters across runs: for each guest
// Network it tracks, the revokes, owner-adds and owner-removes that
// Network's devices pushed to it (spec/guest.md). Its methods are never
// called concurrently for one Network; they may be for different ones.
type GuestRosterStore interface {
	// Networks returns the Networks tracked, none at first. New calls it
	// once.
	Networks() ([]NetworkID, error)
	// Load returns the records last saved for network, none if it was
	// saved with none. A Network the store does not hold, as one whose
	// records were lost, is an error: the Node then refuses its guests
	// rather than forget its revocations.
	Load(network NetworkID) ([][]byte, error)
	// Save replaces the records kept for network, at most 2048 of at most
	// 1536 bytes each, and tracks it. The Node takes them only once saved.
	Save(network NetworkID, records [][]byte) error
	// Delete forgets network and its records; forgetting one not tracked
	// is no error.
	Delete(network NetworkID) error
}

type memoryGuestRosterStore struct {
	mu       sync.Mutex
	networks map[NetworkID][][]byte
}

// MemoryGuestRosterStore returns a GuestRosterStore that keeps the guest
// rosters in memory only, for a Node that need not remember revocations
// past the process.
func MemoryGuestRosterStore() GuestRosterStore {
	return &memoryGuestRosterStore{networks: map[NetworkID][][]byte{}}
}

func (s *memoryGuestRosterStore) Networks() ([]NetworkID, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]NetworkID, 0, len(s.networks))
	for id := range s.networks {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b NetworkID) int { return bytes.Compare(a[:], b[:]) })
	return ids, nil
}

func (s *memoryGuestRosterStore) Load(network NetworkID) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, ok := s.networks[network]
	if !ok {
		return nil, ErrGuestRosterMissing
	}
	return copyRecords(records), nil
}

// ErrGuestRosterMissing is a GuestRosterStore's Load of a Network it does
// not hold.
var ErrGuestRosterMissing = errors.New("keywire: the store holds no guest roster of that Network")

func (s *memoryGuestRosterStore) Save(network NetworkID, records [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.networks[network] = copyRecords(records)
	return nil
}

func (s *memoryGuestRosterStore) Delete(network NetworkID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.networks, network)
	return nil
}
