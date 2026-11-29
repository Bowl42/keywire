package keywire

import (
	"bytes"
	"sync"
)

// RosterStore keeps a Roster's records across runs. Its methods are never
// called concurrently for one Roster.
type RosterStore interface {
	// Load returns the records last saved, none at first.
	Load() ([][]byte, error)
	// Save replaces the records kept, at most 2048 of at most 1 KiB each.
	// A Roster takes a change only once it is saved.
	Save([][]byte) error
}

type memoryRosterStore struct {
	mu      sync.Mutex
	records [][]byte
}

// MemoryRosterStore returns a RosterStore that keeps the records in memory
// only, for a Roster that need not outlive the process.
func MemoryRosterStore() RosterStore { return &memoryRosterStore{} }

func copyRecords(records [][]byte) [][]byte {
	result := make([][]byte, len(records))
	for i, record := range records {
		result[i] = bytes.Clone(record)
	}
	return result
}

func (s *memoryRosterStore) Load() ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return copyRecords(s.records), nil
}

func (s *memoryRosterStore) Save(records [][]byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = copyRecords(records)
	return nil
}
