package raft

import (
	"encoding/binary"
	"errors"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/openvandra/keywire/go/consensus"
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

// Fifteen old members occupy exactly the space of seven new ones.
// Choose ids whose bytes also decode as plausible roles and bindings.
func TestMetadataMagicCollision(t *testing.T) {
	old := binary.BigEndian.AppendUint64([]byte(metaMagic), 1)
	old = binary.BigEndian.AppendUint64(old, 0)
	cs := &pb.ConfState{}
	for i := range uint64(15) {
		id := 0x0101010101010101 + i
		cs.Voters = append(cs.Voters, id)
		old = append(binary.BigEndian.AppendUint64(old, id), byte(consensus.Voter))
	}
	fs := newMemFS()
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	if err := w.write([]rec{{recConf, encodeConf(meta{conf: cs})}, {recMeta, old}}); err != nil {
		t.Fatal(err)
	}
	w.close()
	if _, _, err := openStore(fs); !errors.Is(err, errCorrupt) {
		t.Fatalf("old metadata with matching prefix and length: %v", err)
	}
}
