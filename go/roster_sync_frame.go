package keywire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/wirepb"
)

const (
	rosterFrameLimit  = 64 << 10
	rosterRecordLimit = 2048
	rosterBatchSize   = 60
)

var errRosterSync = errors.New("keywire: invalid roster exchange")

func readRosterFrame(r io.Reader, msg proto.Message) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n > rosterFrameLimit {
		return errRosterSync
	}
	body := make([]byte, int(n))
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return strictpb.Unmarshal(body, msg)
}

func writeRosterFrame(w io.Writer, msg proto.Message) error {
	if proto.Size(msg) > rosterFrameLimit {
		return errRosterSync
	}
	body, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func readRosterSummary(r io.Reader) (*wirepb.RosterSummary, error) {
	summary := &wirepb.RosterSummary{}
	if err := readRosterFrame(r, summary); err != nil {
		return nil, err
	}
	if len(summary.Signers) > 32 {
		return nil, errRosterSync
	}
	// One digest a signer, in ascending order of signers.
	for i, d := range summary.Signers {
		if len(d.Signer) != 32 || len(d.Digest) != 32 || d.MaxSeq == 0 || i > 0 && bytes.Compare(summary.Signers[i-1].Signer, d.Signer) >= 0 {
			return nil, errRosterSync
		}
	}
	// The digests of the records services sign are whole, and left out
	// when there are none.
	if d := summary.ServiceDigests; len(d) != 0 && (len(d) != serviceDigestsSize || bytes.Count(d, []byte{0}) == len(d)) {
		return nil, errRosterSync
	}
	return summary, nil
}

func readRosterRecords(r io.Reader) ([][]byte, error) {
	var records [][]byte
	for {
		batch := &wirepb.RosterRecords{}
		if err := readRosterFrame(r, batch); err != nil {
			return nil, err
		}
		// A batch holds at most rosterBatchSize records, and one that says
		// more follow holds at least one.
		if len(batch.Records) > rosterBatchSize || batch.More && len(batch.Records) == 0 || len(batch.Records) > rosterRecordLimit-len(records) {
			return nil, errRosterSync
		}
		records = append(records, batch.Records...)
		if !batch.More {
			return records, nil
		}
	}
}

func writeRosterRecords(w io.Writer, records [][]byte) error {
	if len(records) > rosterRecordLimit {
		return errRosterSync
	}
	for {
		n := min(rosterBatchSize, len(records))
		batch := &wirepb.RosterRecords{Records: records[:n], More: n < len(records)}
		for proto.Size(batch) > rosterFrameLimit && n > 0 {
			n--
			batch.Records, batch.More = records[:n], true
		}
		if n == 0 && len(records) > 0 {
			return errRosterSync
		}
		if err := writeRosterFrame(w, batch); err != nil {
			return err
		}
		records = records[n:]
		if len(records) == 0 {
			return nil
		}
	}
}
