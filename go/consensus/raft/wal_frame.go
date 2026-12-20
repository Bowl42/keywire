package raft

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
)

// A file of the log begins with its head: a magic, the file's salt and
// their CRC-32C. The salt is random and written nowhere else, so no
// payload, and no stale data from another file, holds a header that
// verifies against it.
//
// Every record is a frame: a header, then the payload. The header holds
// a magic, the record's type, the id of the write it belongs to (0 for
// the checkpoint, then a higher one for each write, never one a frame in
// the file already has), its offset within that write, the payload's
// length and CRC-32C, and last a CRC-32C of the salt and all the header
// before it. Replay acts on no byte of a frame before its header
// verified.
const (
	saltLen  = 16
	fileHead = 4 + saltLen + 4
	// frameHead is magic, type, write, offset, length, payload and
	// header CRCs.
	frameHead = 4 + 1 + 8 + 8 + 4 + 4 + 4
)

var (
	fileMagic  = []byte("VWAL")
	frameMagic = []byte("VREC")
	crcTable   = crc32.MakeTable(crc32.Castagnoli)
)

// rec is one record before it is framed.
type rec struct {
	t recType
	p []byte
}

// newFileHead is the head of a new file, and its salt.
func newFileHead() (head, salt []byte) {
	salt = make([]byte, saltLen)
	_, _ = rand.Read(salt)
	head = append(append([]byte(nil), fileMagic...), salt...)
	return binary.BigEndian.AppendUint32(head, crc32.Checksum(head, crcTable)), salt
}

// readFileHead is the salt of the file b, or false if its head does not
// verify.
func readFileHead(b []byte) ([]byte, bool) {
	if len(b) < fileHead || !bytes.Equal(b[:4], fileMagic) ||
		crc32.Checksum(b[:fileHead-4], crcTable) != binary.BigEndian.Uint32(b[fileHead-4:]) {
		return nil, false
	}
	return b[4 : 4+saltLen], true
}

// appendWrite appends recs framed as write id.
func appendWrite(b, salt []byte, id uint64, recs []rec) []byte {
	start := len(b)
	for _, r := range recs {
		h := len(b)
		b = append(b, frameMagic...)
		b = append(b, byte(r.t))
		b = binary.BigEndian.AppendUint64(b, id)
		b = binary.BigEndian.AppendUint64(b, uint64(h-start))
		b = binary.BigEndian.AppendUint32(b, uint32(len(r.p)))
		b = binary.BigEndian.AppendUint32(b, crc32.Checksum(r.p, crcTable))
		b = binary.BigEndian.AppendUint32(b, headSum(salt, b[h:]))
		b = append(b, r.p...)
	}
	return b
}

func headSum(salt, h []byte) uint32 {
	return crc32.Update(crc32.Checksum(salt, crcTable), crcTable, h)
}

// header is a frame's header that verified.
type header struct {
	t   recType
	id  uint64
	off uint64
	n   int
	sum uint32
}

// readHeader reads the header at at; ok is false unless it verifies.
func readHeader(b []byte, at int, salt []byte) (h header, ok bool) {
	if len(b)-at < frameHead || !bytes.Equal(b[at:at+4], frameMagic) {
		return h, false
	}
	x := b[at : at+frameHead]
	if headSum(salt, x[:frameHead-4]) != binary.BigEndian.Uint32(x[frameHead-4:]) {
		return h, false
	}
	n := binary.BigEndian.Uint32(x[21:])
	if n > maxRecord {
		return h, false
	}
	return header{recType(x[4]), binary.BigEndian.Uint64(x[5:]), binary.BigEndian.Uint64(x[13:]), int(n),
		binary.BigEndian.Uint32(x[25:])}, true
}

// readFrame reads the frame at at; ok is false unless all of it
// verifies.
func readFrame(b []byte, at int, salt []byte) (h header, r rec, next int, ok bool) {
	h, ok = readHeader(b, at, salt)
	p := at + frameHead
	if !ok || len(b)-p < h.n || crc32.Checksum(b[p:p+h.n], crcTable) != h.sum {
		return h, rec{}, at, false
	}
	return h, rec{h.t, b[p : p+h.n]}, p + h.n, true
}

// scan reads every header from at on that verifies: seen is the highest
// write id among them, and later reports one of a write after last that
// did not begin at start, where the write cut short began. Each offset
// is tried, the length of the frame that failed at at never read, so a
// frame is found whatever the damage before it; only the salt makes one
// verify. The scan, a header CRC at every byte offset, runs only when a
// damaged log is opened, over the newest file, whose size compaction
// bounds.
func scan(b []byte, at int, salt []byte, last uint64, start int) (seen uint64, later bool) {
	for ; at+frameHead <= len(b); at++ {
		h, ok := readHeader(b, at, salt)
		if !ok {
			continue
		}
		seen = max(seen, h.id)
		if h.id > last && h.off != uint64(at-start) {
			return seen, true
		}
	}
	return seen, false
}
