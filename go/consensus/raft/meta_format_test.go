package raft

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/Bowl42/keywire/go/consensus"
)

// Metadata written before members carried their raft ids is refused as
// of another format, whatever its epoch begins with: one member's, at
// nine bytes, made it as long as an empty new one.
func TestMetadataOfTheOldFormatIsRefused(t *testing.T) {
	old := binary.BigEndian.AppendUint64(nil, 1<<56)
	old = binary.BigEndian.AppendUint64(old, 1)
	old = binary.BigEndian.AppendUint64(old, 0)
	old = append(binary.BigEndian.AppendUint64(old, 7), byte(consensus.Voter))
	var m meta
	if err := decodeMeta(old, &m); !errors.Is(err, errMetaFormat) {
		t.Fatalf("old metadata: %v", err)
	}
	m = meta{epoch: consensus.Epoch{N: 1 << 56, Node: 1}, self: 9, roles: map[uint64]consensus.Role{9: consensus.Voter}, nodes: map[uint64]uint64{9: 7}}
	var got meta
	if err := decodeMeta(encodeMeta(m), &got); err != nil || got.self != 9 || got.nodes[9] != 7 || got.epoch != m.epoch {
		t.Fatalf("metadata read back as %+v: %v", got, err)
	}
}
