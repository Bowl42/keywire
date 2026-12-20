package consensus

import (
	"encoding/binary"
	"errors"
)

// refFormat leads a ref: one written before members carried their raft
// ids starts with the high byte of its epoch, zero.
const refFormat = 1

var (
	errShortRef = errors.New("consensus: malformed snapshot ref")
	// ErrRefFormat is a ref of another format, such as one written before
	// members carried their raft ids: none is read.
	ErrRefFormat = errors.New("consensus: snapshot ref of another format, without raft ids")
	// ErrNoRaftID is a member named without its raft id.
	ErrNoRaftID = errors.New("consensus: a member without its raft id")
)

// MarshalRef encodes a snapshot ref for a consensus message.
func MarshalRef(r SnapshotRef) []byte {
	b := make([]byte, 0, 1+32+len(r.Digest)+4+17*len(r.Members))
	b = append(b, refFormat)
	b = binary.BigEndian.AppendUint64(b, r.Epoch.N)
	b = binary.BigEndian.AppendUint64(b, r.Epoch.Node)
	b = binary.BigEndian.AppendUint64(b, r.Index)
	b = binary.BigEndian.AppendUint64(b, r.Term)
	b = append(b, r.Digest[:]...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(r.Members)))
	for _, m := range r.Members {
		b = binary.BigEndian.AppendUint64(b, m.ID)
		b = binary.BigEndian.AppendUint64(b, m.Raft)
		b = append(b, byte(m.Role))
	}
	return b
}

// UnmarshalRef decodes what MarshalRef wrote.
func UnmarshalRef(b []byte) (SnapshotRef, error) {
	var r SnapshotRef
	if len(b) > 0 && b[0] != refFormat {
		return r, ErrRefFormat
	}
	if len(b) < 1+32+len(r.Digest)+4 {
		return r, errShortRef
	}
	b = b[1:]
	r.Epoch.N = binary.BigEndian.Uint64(b)
	r.Epoch.Node = binary.BigEndian.Uint64(b[8:])
	r.Index = binary.BigEndian.Uint64(b[16:])
	r.Term = binary.BigEndian.Uint64(b[24:])
	copy(r.Digest[:], b[32:])
	b = b[32+len(r.Digest):]
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if uint64(len(b)) != uint64(n)*17 {
		return r, errShortRef
	}
	for i := uint32(0); i < n; i++ {
		m := Member{ID: binary.BigEndian.Uint64(b), Raft: binary.BigEndian.Uint64(b[8:]), Role: Role(b[16])}
		if m.Raft == 0 {
			return r, ErrNoRaftID
		}
		r.Members = append(r.Members, m)
		b = b[17:]
	}
	return r, nil
}
