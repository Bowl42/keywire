package consensus

import (
	"encoding/binary"
	"errors"
	"testing"
)

// A ref written before members carried their raft ids is refused as of
// another format, whatever its epoch begins with.
func TestARefOfTheOldFormatIsRefused(t *testing.T) {
	old := binary.BigEndian.AppendUint64(nil, 1<<56)
	old = binary.BigEndian.AppendUint64(old, 1)
	old = binary.BigEndian.AppendUint64(old, 10)
	old = binary.BigEndian.AppendUint64(old, 2)
	old = append(old, make([]byte, 32)...)
	old = binary.BigEndian.AppendUint32(old, 1)
	old = append(binary.BigEndian.AppendUint64(old, 7), byte(Voter))
	if _, err := UnmarshalRef(old); !errors.Is(err, ErrRefFormat) {
		t.Fatalf("an old ref: %v", err)
	}
	r := SnapshotRef{Epoch: Epoch{N: 1 << 56, Node: 1}, Index: 10, Term: 2, Members: []Member{{ID: 7, Raft: 9, Role: Voter}}}
	if got, err := UnmarshalRef(MarshalRef(r)); err != nil || got.Members[0] != r.Members[0] || got.Epoch != r.Epoch {
		t.Fatalf("a ref read back as %v: %v", got, err)
	}
}
