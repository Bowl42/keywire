package raft

import (
	"slices"
	"testing"

	etcdraft "go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/openvandra/keywire/go/consensus"
)

var holeMeta = meta{epoch: consensus.Epoch{N: 1, Node: 1}, self: 1, conf: &pb.ConfState{Voters: []uint64{1}},
	roles: map[uint64]consensus.Role{1: consensus.Voter}, nodes: map[uint64]uint64{1: 1}}

// checkpointed is a log whose checkpoint holds a hard state of term.
func checkpointed(t *testing.T, w *wal, term uint64) {
	t.Helper()
	ms := etcdraft.NewMemoryStorage()
	if err := ms.SetHardState(&pb.HardState{Term: new(term)}); err != nil {
		t.Fatal(err)
	}
	if err := w.checkpoint(ms, holeMeta); err != nil {
		t.Fatal(err)
	}
}

func hard(term uint64) rec { return rec{recHard, mustMarshal(&pb.HardState{Term: new(term)})} }

func openedTerm(t *testing.T, fs *memFS) uint64 {
	t.Helper()
	st, ok, err := openStore(fs)
	if err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	hs, _, _ := st.InitialState()
	return hs.GetTerm()
}

// A crash while a checkpoint was written and synced may leave a hole in
// it before its end reached the disk: it has no name in the log yet, so
// it is removed and the file before it used.
func TestAHoleInACheckpointFallsBackToTheFileBefore(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	checkpointed(t, &wal{fs: fs}, 1)
	next := newMemFS()
	next.createDurable = true
	checkpointed(t, &wal{fs: next, seq: 1}, 2)
	b := slices.Clone(next.files[walName(2)].synced)
	clear(b[frameHead : len(b)/2])
	tmp := walName(2) + tmpSuffix
	fs.files[tmp], fs.durable[tmp] = &memFile{fs: fs, synced: b}, true
	if got := openedTerm(t, fs); got != 1 {
		t.Fatalf("opened at term %d, want the file before at 1", got)
	}
	if fs.files[tmp] != nil {
		t.Fatal("the checkpoint cut short was kept")
	}
}

// A crash while a write was synced may leave a hole in it before its
// recCommit reached the disk: the write is dropped, the log opens.
func TestAHoleInTheLastWriteIsDropped(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	at := len(fs.files[walName(w.seq)].synced)
	if err := w.write([]rec{hard(5), hard(6)}); err != nil {
		t.Fatal(err)
	}
	clear(fs.files[walName(w.seq)].synced[at : at+frameHead+len(hard(5).p)])
	if got := openedTerm(t, fs); got != 1 {
		t.Fatalf("opened at term %d, want the torn write dropped", got)
	}
}
