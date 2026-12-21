package raft

import (
	etcdraft "go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
)

// store is the plugin's log: raft's storage in memory, written through to
// the write-ahead log before raft acts on it.
type store struct {
	*etcdraft.MemoryStorage
	meta
	wal *wal
}

// InitialState answers the configuration last applied, which the log
// keeps itself: the one in raft's snapshot may be older.
func (s *store) InitialState() (*pb.HardState, *pb.ConfState, error) {
	hs, _, err := s.MemoryStorage.InitialState()
	return hs, s.conf, err
}

// openStore replays the log in fs; ok is false if there is none.
func openStore(fs fsys) (*store, bool, error) {
	w, ms, m, ok, err := openWAL(fs)
	if err != nil || !ok {
		return &store{wal: w}, false, err
	}
	if m.conf == nil {
		w.close()
		return nil, false, errCorrupt
	}
	return &store{MemoryStorage: ms, meta: m, wal: w}, true, nil
}
