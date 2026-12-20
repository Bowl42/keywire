package raft

import (
	"encoding/binary"
	"errors"
	"hash/crc32"
	"testing"

	pb "go.etcd.io/raft/v3/raftpb"
)

// A record that fails its checksum before the last one is corruption:
// the log refuses to open rather than drop the hard states after it.
func TestCorruptionBeforeTheEndIsFatal(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	first := len(fs.files[walName(w.seq)].synced)
	for term := range uint64(2) {
		if err := w.write([]rec{hard(term + 2)}); err != nil {
			t.Fatal(err)
		}
	}
	// A byte of the first hard state, which a later one follows.
	fs.files[walName(w.seq)].synced[first+frameHead+1] ^= 0xff
	if _, _, err := openStore(fs); !errors.Is(err, errCorrupt) {
		t.Fatalf("a log corrupt before its end opened: %v", err)
	}
}

// A damaged first record with a write after it is corruption too: the
// checkpoint was synced before that write began, so it is never taken
// for one a crash cut short, which would drop the file and the votes and
// commits it holds.
func TestADamagedFirstRecordIsFatal(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	if err := w.write([]rec{hard(2)}); err != nil {
		t.Fatal(err)
	}
	fs.files[walName(w.seq)].synced[fileHead+frameHead+1] ^= 0xff
	if _, _, err := openStore(fs); !errors.Is(err, errCorrupt) {
		t.Fatalf("a log whose first record is damaged opened: %v", err)
	}
}

// A damaged checkpoint that no write follows, the only one ever synced,
// is corruption: dropping it would start the Node with no log at all.
func TestADamagedSoleCheckpointIsFatal(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	f := fs.files[walName(w.seq)].synced
	f[len(f)-1] ^= 0xff
	if _, _, err := openStore(fs); !errors.Is(err, errCorrupt) {
		t.Fatalf("a log whose sole checkpoint is damaged opened: %v", err)
	}
}

// A last write whose first frame lost its length, and whose payload holds
// a frame of a later write, is dropped as one a crash cut short: bytes
// inside a payload never verify as a frame, and the log opens truncated
// to the write before.
func TestAFrameInsideATornWriteIsNotAWrite(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	at := len(fs.files[walName(w.seq)].synced)
	fake := appendWrite(nil, make([]byte, saltLen), w.next+1, []rec{{t: recCommit}})
	if err := w.write([]rec{{recEntries, append([]byte("data"), fake...)}}); err != nil {
		t.Fatal(err)
	}
	f := fs.files[walName(w.seq)]
	clear(f.synced[at+21 : at+25])
	if got := openedTerm(t, fs); got != 1 {
		t.Fatalf("opened at term %d, want the torn write dropped", got)
	}
	if len(f.synced) != at {
		t.Fatalf("the log holds %d bytes, want it truncated to %d", len(f.synced), at)
	}
}

// A value logged in the last write that carries what looks like a
// recCommit, framed as the log frames and as a CRC-checked frame of
// length and type alone would be, does not make a hole at the header of
// the frame holding it corruption: the log opens truncated to the write
// before.
func TestACommitInsideALoggedValueIsNotAWrite(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	at := len(fs.files[walName(w.seq)].synced)
	value := appendWrite(nil, make([]byte, saltLen), w.next+1, []rec{{t: recCommit}})
	body := append([]byte{byte(recCommit)}, make([]byte, 8)...)
	value = binary.BigEndian.AppendUint32(value, uint32(len(body)))
	value = binary.BigEndian.AppendUint32(value, crc32.Checksum(body, crcTable))
	value = append(value, body...)
	ents := []*pb.Entry{{Index: new(uint64(1)), Term: new(uint64(1)), Data: value}}
	if err := w.write(entryRecs(nil, ents)); err != nil {
		t.Fatal(err)
	}
	f := fs.files[walName(w.seq)]
	clear(f.synced[at : at+frameHead])
	if got := openedTerm(t, fs); got != 1 {
		t.Fatalf("opened at term %d, want the torn write dropped", got)
	}
	if len(f.synced) != at {
		t.Fatalf("the log holds %d bytes, want it truncated to %d", len(f.synced), at)
	}
}

// A recCommit whose length grew, with a later write after it, is
// corruption: the write it ended was synced before the next began, so it
// is never taken for one a crash cut short, which would drop both.
func TestADamagedCommitBeforeTheLastWriteIsFatal(t *testing.T) {
	fs := newMemFS()
	fs.createDurable = true
	w := &wal{fs: fs}
	checkpointed(t, w, 1)
	if err := w.write([]rec{hard(5)}); err != nil {
		t.Fatal(err)
	}
	commit := len(fs.files[walName(w.seq)].synced) - frameHead
	if err := w.write([]rec{hard(6)}); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(fs.files[walName(w.seq)].synced[commit+21:], 16)
	if _, _, err := openStore(fs); !errors.Is(err, errCorrupt) {
		t.Fatalf("a log whose write before the last lost its end opened: %v", err)
	}
}
