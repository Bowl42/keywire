package raft

import (
	"testing"

	etcdraft "go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"

	"github.com/openvandra/keywire/go/consensus"
)

// A write torn after some of its records restarts as if none of it had
// been written: a snapshot is never kept without the hard state that
// commits it, nor a configuration without its roles.
func TestATornWriteIsReplayedWholeOrNotAtAll(t *testing.T) {
	snap := &pb.Snapshot{Metadata: &pb.SnapshotMetadata{Index: new(uint64(10)), Term: new(uint64(2)),
		ConfState: &pb.ConfState{Voters: []uint64{1}}}}
	two := meta{epoch: consensus.Epoch{N: 1, Node: 1}, self: 1, conf: &pb.ConfState{Voters: []uint64{1, 2}}, confIndex: 5,
		roles: map[uint64]consensus.Role{1: consensus.Voter, 2: consensus.Voter}, nodes: map[uint64]uint64{1: 1, 2: 2}}
	for name, recs := range map[string][]rec{
		"snapshot, then its hard state": {{recSnap, mustMarshal(snap)},
			{recHard, mustMarshal(&pb.HardState{Term: new(uint64(2)), Commit: new(uint64(10))})}},
		"configuration, then its roles": {{recConf, encodeConf(two)}, {recMeta, encodeMeta(two)}},
	} {
		fs := newMemFS()
		fs.createDurable = true
		w := &wal{fs: fs}
		one := meta{epoch: consensus.Epoch{N: 1, Node: 1}, self: 1, conf: &pb.ConfState{Voters: []uint64{1}},
			roles: map[uint64]consensus.Role{1: consensus.Voter}, nodes: map[uint64]uint64{1: 1}}
		if err := w.checkpoint(etcdraft.NewMemoryStorage(), one); err != nil {
			t.Fatal(err)
		}
		// The second record loses its last byte.
		write := appendWrite(nil, w.salt, w.next, recs)
		if _, err := w.f.Write(write[:len(write)-1]); err != nil {
			t.Fatal(err)
		}
		if err := w.f.Sync(); err != nil {
			t.Fatal(err)
		}
		st, ok, err := openStore(fs)
		if err != nil || !ok {
			t.Fatalf("%s: reopen: %v %v", name, ok, err)
		}
		s, _ := st.Snapshot()
		hs, cs, _ := st.InitialState()
		if s.GetMetadata().GetIndex() > hs.GetCommit() {
			t.Fatalf("%s: snapshot at %d kept with commit %d", name, s.GetMetadata().GetIndex(), hs.GetCommit())
		}
		for _, id := range append(cs.GetVoters(), cs.GetLearners()...) {
			if _, ok := st.roles[id]; !ok {
				t.Fatalf("%s: member %d of the configuration (index %d) has no role", name, id, st.confIndex)
			}
		}
	}
}

// A write cut short is dropped by truncating the file. Were that
// truncation lost, its frames would still lie where the next write goes,
// at the same offsets within it: they never join that write, whose id is
// above theirs.
func TestATornWritesFramesDoNotJoinTheNextOne(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	f := fs.files[walName(w.seq)]
	at := len(f.synced)
	conf := func(i uint64) rec {
		m := holeMeta
		m.confIndex = i
		return rec{recConf, encodeConf(m)}
	}
	two := meta{epoch: consensus.Epoch{N: 1, Node: 1}, self: 1, conf: &pb.ConfState{Voters: []uint64{1, 2}},
		roles: map[uint64]consensus.Role{1: consensus.Voter, 2: consensus.Voter}, nodes: map[uint64]uint64{1: 1, 2: 2}}
	torn := appendWrite(nil, w.salt, w.next, []rec{conf(5), {recMeta, encodeMeta(two)}, {t: recCommit}})
	f.synced = append(f.synced, torn...)
	clear(f.synced[at : at+frameHead])
	st, ok, err := openStore(fs)
	if err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	if err := st.wal.write([]rec{conf(7), {recMeta, encodeMeta(holeMeta)}}); err != nil {
		t.Fatal(err)
	}
	first := frameHead + len(conf(7).p)
	f.synced = append(f.synced[:at+first], torn[first:]...)
	if st, ok, err = openStore(fs); err != nil || !ok {
		t.Fatalf("reopen: %v %v", ok, err)
	}
	if st.confIndex != 0 {
		t.Fatalf("the new write was replayed with the frames of the one cut short: configuration at %d", st.confIndex)
	}
}
