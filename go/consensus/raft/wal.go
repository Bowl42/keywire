package raft

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"

	etcdraft "go.etcd.io/raft/v3"
	pb "go.etcd.io/raft/v3/raftpb"
	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/consensus"
)

// The write-ahead log is a sequence of files, each starting with a
// checkpoint of the whole state (ended by recEnd) followed by what was
// appended since. A new file is written at every compaction and the older
// ones removed once it is synced, so the log holds about what the last
// snapshot left. Records are framed as wal_frame.go says; a crash can
// only tear the end of the last file, which opening truncates. Records
// depend on each other (a snapshot on the hard state that commits it, a
// configuration on the roles beside it), so each write ends with
// recCommit and replay takes a write whole or not at all.
const (
	walSuffix = ".wal"
	// tmpSuffix marks a checkpoint not yet synced whole.
	tmpSuffix = ".tmp"
	// maxRecord bounds a record: entries are batched up to it.
	maxRecord = 2 << 20
)

type recType byte

const (
	// recEnd ends the checkpoint.
	recEnd recType = iota + 1
	// recMeta is the epoch and every member's role.
	recMeta
	// recConf is the configuration and the index it was applied at.
	recConf
	recSnap
	recHard
	recEntries
	// recCommit ends one write: what precedes it since the last one is
	// replayed together.
	recCommit
)

var errCorrupt = errors.New("raft: write-ahead log corrupt")

// meta is what the log keeps beside raft's own state.
type meta struct {
	epoch consensus.Epoch
	// join is the join the log was formatted for, if any.
	join uint64
	// self is this member's raft id: the one its join drew, or the one
	// the configuration it formed gave it.
	self uint64
	// roles and nodes are each member's role and Node, by raft id.
	roles map[uint64]consensus.Role
	nodes map[uint64]uint64
	conf  *pb.ConfState
	// confIndex is the index of the last configuration change applied:
	// one delivered again after a restart is not applied twice.
	confIndex uint64
}

func encodeMeta(m meta) []byte {
	b := []byte(metaMagic)
	b = binary.BigEndian.AppendUint64(b, m.epoch.N)
	b = binary.BigEndian.AppendUint64(b, m.epoch.Node)
	b = binary.BigEndian.AppendUint64(b, m.join)
	b = binary.BigEndian.AppendUint64(b, m.self)
	for _, id := range slices.Sorted(maps.Keys(m.roles)) {
		b = binary.BigEndian.AppendUint64(b, id)
		b = binary.BigEndian.AppendUint64(b, m.nodes[id])
		b = append(b, byte(m.roles[id]))
	}
	return b
}

// An old epoch can match metaMagic, so replay also checks the bindings
// against the configuration once both records have been decoded.
const metaMagic = "RAFTMT01"

// errMetaFormat is metadata of another format, such as one written
// before members carried their raft ids: the log is not read.
var errMetaFormat = errors.New("raft: write-ahead log metadata of another format, without raft ids")

func decodeMeta(b []byte, m *meta) error {
	if !bytes.HasPrefix(b, []byte(metaMagic)) {
		return errMetaFormat
	}
	b = b[len(metaMagic):]
	if len(b) < 32 || (len(b)-32)%17 != 0 {
		return errCorrupt
	}
	m.epoch = consensus.Epoch{N: binary.BigEndian.Uint64(b), Node: binary.BigEndian.Uint64(b[8:])}
	m.join, m.self = binary.BigEndian.Uint64(b[16:]), binary.BigEndian.Uint64(b[24:])
	if !consensus.ValidRaftID(m.self) {
		return consensus.ErrNoRaftID
	}
	m.roles, m.nodes = map[uint64]consensus.Role{}, map[uint64]uint64{}
	seen := map[uint64]bool{}
	for b = b[32:]; len(b) > 0; b = b[17:] {
		id := binary.BigEndian.Uint64(b)
		if !consensus.ValidRaftID(id) {
			return consensus.ErrNoRaftID
		}
		role, node := consensus.Role(b[16]), binary.BigEndian.Uint64(b[8:])
		if _, duplicate := m.nodes[id]; duplicate || node == 0 || seen[node] || role < consensus.Voter || role > consensus.StagedWitness {
			return errCorrupt
		}
		m.roles[id], m.nodes[id], seen[node] = role, node, true
	}
	return nil
}

// Outgoing voters, including learners-next, still vote until leave-joint.
func (m meta) matchesConf() bool {
	seen := map[uint64]bool{}
	for _, id := range m.conf.GetVotersOutgoing() {
		if !m.roles[id].Votes() {
			return false
		}
		seen[id] = true
	}
	for _, id := range m.conf.GetLearnersNext() {
		if !seen[id] {
			return false
		}
	}
	for _, id := range m.conf.GetVoters() {
		if !m.roles[id].Votes() {
			return false
		}
		seen[id] = true
	}
	for _, id := range m.conf.GetLearners() {
		if role, ok := m.roles[id]; !ok || role.Votes() || seen[id] {
			return false
		}
		seen[id] = true
	}
	return len(seen) == len(m.roles)
}

func encodeConf(m meta) []byte {
	c, err := proto.Marshal(m.conf)
	if err != nil {
		panic(err)
	}
	return append(binary.BigEndian.AppendUint64(nil, m.confIndex), c...)
}

func decodeConf(b []byte, m *meta) error {
	if len(b) < 8 {
		return errCorrupt
	}
	cs := &pb.ConfState{}
	if proto.Unmarshal(b[8:], cs) != nil {
		return errCorrupt
	}
	m.confIndex, m.conf = binary.BigEndian.Uint64(b), cs
	return nil
}

func mustMarshal(m proto.Message) []byte {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// entryRecs appends ents as records of at most maxRecord.
func entryRecs(recs []rec, ents []*pb.Entry) []rec {
	var p []byte
	for _, e := range ents {
		eb := mustMarshal(e)
		if len(p) > 0 && len(p)+4+len(eb) > maxRecord {
			recs, p = append(recs, rec{recEntries, p}), nil
		}
		p = binary.BigEndian.AppendUint32(p, uint32(len(eb)))
		p = append(p, eb...)
	}
	if len(p) > 0 {
		recs = append(recs, rec{recEntries, p})
	}
	return recs
}

func decodeEntries(b []byte) ([]*pb.Entry, error) {
	var out []*pb.Entry
	for len(b) > 0 {
		if len(b) < 4 || len(b)-4 < int(binary.BigEndian.Uint32(b)) {
			return nil, errCorrupt
		}
		n := int(binary.BigEndian.Uint32(b))
		e := &pb.Entry{}
		if proto.Unmarshal(b[4:4+n], e) != nil {
			return nil, errCorrupt
		}
		out = append(out, e)
		b = b[4+n:]
	}
	return out, nil
}

// wal appends to the newest file of the log.
type wal struct {
	fs  fsys
	seq uint64
	f   wfile
	// salt is the file's; next is the id of its next write.
	salt []byte
	next uint64
}

func walName(seq uint64) string { return fmt.Sprintf("%016x%s", seq, walSuffix) }

// write appends records as one write and syncs them: nothing they hold
// is acted on before this returns. A failed sync is never retried: the
// caller stops.
func (w *wal) write(recs []rec) error {
	id := w.next
	w.next++
	return writeSynced(w.f, appendWrite(nil, w.salt, id, append(recs, rec{t: recCommit})))
}

func writeSynced(f wfile, b []byte) error {
	if _, err := f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

func (w *wal) close() {
	if w.f != nil {
		_ = w.f.Close()
		w.f = nil
	}
}

// checkpoint writes the whole state to a new file, syncs it, gives it
// its name in the log, then removes the older files: a file of the log
// always holds a whole checkpoint, and the one before stays until it
// does.
func (w *wal) checkpoint(ms *etcdraft.MemoryStorage, m meta) error {
	snap, err := ms.Snapshot()
	if err != nil {
		return err
	}
	hs, _, err := ms.InitialState()
	if err != nil {
		return err
	}
	first, _ := ms.FirstIndex()
	last, _ := ms.LastIndex()
	recs := []rec{{recMeta, encodeMeta(m)}, {recConf, encodeConf(m)}, {recSnap, mustMarshal(snap)}, {recHard, mustMarshal(hs)}}
	if last >= first {
		ents, err := ms.Entries(first, last+1, ^uint64(0))
		if err != nil {
			return err
		}
		recs = entryRecs(recs, ents)
	}
	b, salt := newFileHead()
	b = appendWrite(b, salt, 0, append(recs, rec{t: recEnd}))
	seq := w.seq + 1
	tmp := walName(seq) + tmpSuffix
	f, err := w.fs.Create(tmp)
	if err != nil {
		return err
	}
	if err := writeSynced(f, b); err != nil {
		_ = f.Close()
		_ = w.fs.Remove(tmp)
		return err
	}
	// Windows cannot rename the temporary file while its writer is open.
	// Keep the previous checkpoint until the new one is durable and open.
	if err := f.Close(); err != nil {
		_ = w.fs.Remove(tmp)
		return err
	}
	if err := w.fs.Rename(tmp, walName(seq)); err != nil {
		return err
	}
	if err := w.fs.SyncDir(); err != nil {
		return err
	}
	f, err = w.fs.OpenAppend(walName(seq))
	if err != nil {
		return err
	}
	w.close()
	w.f, w.seq, w.salt, w.next = f, seq, salt, 1
	return w.removeBefore(seq)
}

func (w *wal) removeBefore(seq uint64) error {
	names, err := w.fs.List(walSuffix)
	if err != nil {
		return err
	}
	for _, n := range names {
		var s uint64
		if _, err := fmt.Sscanf(n, "%016x", &s); err == nil && s < seq {
			if err := w.fs.Remove(n); err != nil {
				return err
			}
		}
	}
	return w.fs.SyncDir()
}

// openWAL replays the newest file of the log into a new storage. A
// checkpoint being written when the Node stopped has no name in the log
// yet and is removed; one named in the log was synced whole, so one that
// does not read is corruption, never dropped. ok is false if the
// directory holds no log.
func openWAL(fs fsys) (w *wal, ms *etcdraft.MemoryStorage, m meta, ok bool, err error) {
	tmps, err := fs.List(tmpSuffix)
	if err != nil {
		return nil, nil, meta{}, false, err
	}
	for _, t := range tmps {
		if err := fs.Remove(t); err != nil {
			return nil, nil, meta{}, false, err
		}
	}
	names, err := fs.List(walSuffix)
	if err != nil {
		return nil, nil, meta{}, false, err
	}
	slices.Sort(names)
	for i := len(names) - 1; i >= 0; i-- {
		var seq uint64
		if _, err := fmt.Sscanf(names[i], "%016x", &seq); err != nil {
			continue
		}
		b, err := fs.ReadFile(names[i])
		if err != nil {
			return nil, nil, meta{}, false, err
		}
		ms, m, end, salt, next, err := replay(b)
		if err != nil {
			return nil, nil, meta{}, false, fmt.Errorf("%s: %w", names[i], err)
		}
		f, err := fs.Resume(names[i], int64(end))
		if err != nil {
			return nil, nil, meta{}, false, err
		}
		w := &wal{fs: fs, seq: seq, f: f, salt: salt, next: next}
		if err := w.removeBefore(seq); err != nil {
			_ = f.Close()
			return nil, nil, meta{}, false, err
		}
		return w, ms, m, true, nil
	}
	return &wal{fs: fs}, nil, meta{}, false, nil
}

// replay rebuilds the state one file holds: the checkpoint, write 0,
// ended by recEnd, then every write ended by recCommit, each with an id
// above the one before. end is where the last whole write ends, and next
// the id for the write after it: above every id a frame that verifies
// has, those of a write cut short included, so that write's frames,
// were the truncation that drops them lost, never join a later one.
//
// A crash during one write and its sync can leave any part of it
// missing, a hole of zeros or stale data before parts that did reach the
// disk, the write's own recCommit included. Nothing is written after a
// write until its sync returned, so when a frame does not verify, a
// header that does, past it, of a write after the last whole one that
// began anywhere but where the write cut short began means a synced
// write was damaged: corruption. Otherwise the write was cut short, and
// is dropped. Damage confined to the tail of the file, with no header of
// a later write verifying after it, cannot be told from a write a crash
// cut short: it is dropped as one, and that can lose more than one
// synced write, a vote or a hard state among them. Only damage to the
// medium does this, never a crash alone; telling the two apart would
// take a second synced pointer, a second sync per write. The checkpoint
// was synced whole before the file was named, so damage in it is always
// corruption.
func replay(b []byte) (ms *etcdraft.MemoryStorage, m meta, end int, salt []byte, next uint64, err error) {
	salt, ok := readFileHead(b)
	if !ok {
		return nil, m, 0, nil, 0, errCorrupt
	}
	ms = etcdraft.NewMemoryStorage()
	var group []rec
	// last is the last whole write, cur the one being read.
	var last, cur uint64
	whole := false
	start := fileHead
	for off := start; ; {
		h, r, after, ok := readFrame(b, off, salt)
		if ok && whole && off == start {
			ok, cur = h.id > last, h.id
		}
		if !ok || h.id != cur || h.off != uint64(off-start) {
			if !whole {
				return nil, m, end, nil, 0, errCorrupt
			}
			seen, later := scan(b, off, salt, last, start)
			if later {
				return nil, m, end, nil, 0, errCorrupt
			}
			return ms, m, end, salt, max(last, cur, seen) + 1, nil
		}
		off = after
		switch {
		case r.t == recEnd && !whole, r.t == recCommit && whole:
		case r.t == recEnd, r.t == recCommit:
			return nil, m, end, nil, 0, errCorrupt
		default:
			group = append(group, r)
			continue
		}
		changed := false
		for _, r := range group {
			changed = changed || r.t == recMeta || r.t == recConf
			if err := apply(ms, &m, r.t, r.p); err != nil {
				return nil, m, end, nil, 0, err
			}
		}
		if changed && !m.matchesConf() {
			return nil, m, end, nil, 0, errCorrupt
		}
		group, start, end, last, whole = nil, off, off, cur, true
	}
}

// apply replays one record.
func apply(ms *etcdraft.MemoryStorage, m *meta, t recType, p []byte) (err error) {
	switch t {
	case recMeta:
		return decodeMeta(p, m)
	case recConf:
		return decodeConf(p, m)
	case recSnap:
		snap := &pb.Snapshot{}
		if err = proto.Unmarshal(p, snap); err == nil {
			if e := ms.ApplySnapshot(snap); e != nil && !errors.Is(e, etcdraft.ErrSnapOutOfDate) {
				err = e
			}
		}
		return err
	case recHard:
		hs := &pb.HardState{}
		if err = proto.Unmarshal(p, hs); err == nil {
			err = ms.SetHardState(hs)
		}
		return err
	case recEntries:
		var ents []*pb.Entry
		if ents, err = decodeEntries(p); err == nil {
			err = appendEntries(ms, ents)
		}
		return err
	}
	return errCorrupt
}

// appendEntries appends as raft does, refusing a gap instead of
// panicking on it.
func appendEntries(ms *etcdraft.MemoryStorage, ents []*pb.Entry) error {
	if len(ents) == 0 {
		return nil
	}
	last, _ := ms.LastIndex()
	if ents[0].GetIndex() > last+1 {
		return errCorrupt
	}
	return ms.Append(ents)
}
