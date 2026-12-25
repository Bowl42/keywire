package keywire

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/openvandra/keywire/go/internal/wirepb"
)

func TestRosterSyncOversize(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], ^uint32(0))
	r := bytes.NewReader(append(header[:], 42))
	if err := readRosterFrame(r, &wirepb.RosterSummary{}); err == nil || r.Len() != 1 {
		t.Fatalf("oversize body read: %v, remaining %d", err, r.Len())
	}
	c, _, _ := rawSyncPair(t)
	st, err := c.openServiceStream(testCtx(t), 1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write(header[:])
	requireReset(t, st)
}

func TestRosterSyncRecordBatches(t *testing.T) {
	for _, count := range []int{0, 1, 61, rosterRecordLimit} {
		records := make([][]byte, count)
		for i := range records {
			records[i] = bytes.Repeat([]byte{42}, 1024)
		}
		var wire bytes.Buffer
		if err := writeRosterRecords(&wire, records); err != nil {
			t.Fatal(err)
		}
		got, err := readRosterRecords(&wire)
		if err != nil || len(got) != count {
			t.Fatalf("%d records: %d, %v", count, len(got), err)
		}
	}
}

func TestRosterSyncReceiveLimits(t *testing.T) {
	var wire bytes.Buffer
	summary := &wirepb.RosterSummary{}
	for range 33 {
		summary.Signers = append(summary.Signers, &wirepb.SignerDigest{})
	}
	if err := writeRosterFrame(&wire, summary); err != nil {
		t.Fatal(err)
	}
	if _, err := readRosterSummary(&wire); err == nil {
		t.Fatal("accepted too many signers")
	}
	wire.Reset()
	for range 35 {
		if err := writeRosterFrame(&wire, &wirepb.RosterRecords{Records: make([][]byte, 60), More: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readRosterRecords(&wire); err == nil {
		t.Fatal("accepted too many records")
	}
}

func TestRosterSyncRefusesMalformedBatches(t *testing.T) {
	for name, batch := range map[string]*wirepb.RosterRecords{
		"61 records":         {Records: bytes.Split(bytes.Repeat([]byte{','}, 60), []byte{','})},
		"empty, more follow": {More: true},
	} {
		var wire bytes.Buffer
		if err := writeRosterFrame(&wire, batch); err != nil {
			t.Fatal(err)
		}
		if _, err := readRosterRecords(&wire); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRosterSyncRefusesMalformedSummaries(t *testing.T) {
	digest := func(signer byte, maxSeq uint64) *wirepb.SignerDigest {
		return &wirepb.SignerDigest{Signer: bytes.Repeat([]byte{signer}, 32), MaxSeq: maxSeq, Digest: make([]byte, 32)}
	}
	short := digest(1, 1)
	short.Signer = short.Signer[:31]
	shortDigest := digest(1, 1)
	shortDigest.Digest = shortDigest.Digest[:31]
	for name, signers := range map[string][]*wirepb.SignerDigest{
		"short signer": {short},
		"short digest": {shortDigest},
		"no max seq":   {digest(1, 0)},
		"duplicate":    {digest(1, 1), digest(1, 1)},
		"out of order": {digest(2, 1), digest(1, 1)},
		"in order":     {digest(1, 1), digest(2, 1)},
	} {
		var wire bytes.Buffer
		if err := writeRosterFrame(&wire, &wirepb.RosterSummary{Signers: signers}); err != nil {
			t.Fatal(err)
		}
		_, err := readRosterSummary(&wire)
		if (err == nil) != (name == "in order") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
