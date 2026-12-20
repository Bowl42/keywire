package consensus

import (
	"crypto/rand"
	"encoding/binary"
	"math"
)

// ValidRaftID reports whether id may name a member: zero names no one,
// and a consensus library may keep the top ids for its own threads, as
// etcd's raft keeps the two highest.
func ValidRaftID(id uint64) bool { return id != 0 && id < math.MaxUint64-1 }

// NewRaftID draws a raft id never used before, as far as 64 random bits
// tell.
func NewRaftID() (uint64, error) {
	for {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		if id := binary.BigEndian.Uint64(b[:]); ValidRaftID(id) {
			return id, nil
		}
	}
}
