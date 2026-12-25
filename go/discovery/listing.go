package discovery

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/openvandra/keywire/go/internal/discoverypb"
	"github.com/openvandra/keywire/go/internal/roster"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"github.com/openvandra/keywire/go/internal/urls"
)

const (
	// MaxInfo bounds a listing's Info, in bytes.
	MaxInfo = 64
	// MaxNameRecords bounds the roster records proving the Network's name.
	MaxNameRecords = 4
	// MaxReachTTL bounds how long a relay keeps a reach code.
	MaxReachTTL = 10 * time.Minute
	// maxListing bounds a framed listing: four name records of
	// MaxEnvelopeSize with their tag and 2-byte length, and 128 bytes for
	// the other fields at their bounds.
	maxListing = MaxNameRecords*(roster.MaxEnvelopeSize+3) + 128
	// maxResult bounds a framed result.
	maxResult = urls.MaxEndpoint + 16
)

// Status is a relay's answer to a listing.
type Status int

const (
	// StatusOK: the listing is in force, or withdrawn if empty.
	StatusOK = Status(discoverypb.DiscoveryStatus_DISCOVERY_STATUS_OK)
	// StatusCollision: its reach code is another session's live one.
	StatusCollision = Status(discoverypb.DiscoveryStatus_DISCOVERY_STATUS_COLLISION)
	// StatusBusy: another listing stream is open, or past six a minute.
	StatusBusy = Status(discoverypb.DiscoveryStatus_DISCOVERY_STATUS_BUSY)
	// StatusInvalid: oversized, late, malformed or unverifiable.
	StatusInvalid = Status(discoverypb.DiscoveryStatus_DISCOVERY_STATUS_INVALID)
)

var (
	errListing = errors.New("discovery: invalid listing")
	errResult  = errors.New("discovery: invalid result")
)

// closedListing decodes listings strictly: no unknown field, and at most
// MaxNameRecords name records, counted before any is allocated.
var closedListing = strictpb.Closed{Most: func(fd protoreflect.FieldDescriptor) int {
	if fd.Name() == "name_records" {
		return MaxNameRecords
	}
	return 0
}}

// wireListing is a listing as the relay checks it, its records not yet
// verified.
type wireListing struct {
	nearby      bool
	reach       string
	reachTTL    time.Duration
	info        []byte
	nameRecords [][]byte
}

func (l *wireListing) empty() bool {
	return !l.nearby && l.reach == "" && len(l.info) == 0 && len(l.nameRecords) == 0
}

// decodeListing checks a listing's bytes against every rule but its
// records' signatures.
func decodeListing(b []byte) (*wireListing, error) {
	var m discoverypb.DiscoveryListing
	if closedListing.Unmarshal(b, &m) != nil {
		return nil, errListing
	}
	l := &wireListing{nearby: m.Nearby, reach: m.Reach, reachTTL: time.Duration(m.ReachTtlMs) * time.Millisecond, info: m.Info, nameRecords: m.NameRecords}
	switch {
	case m.Reach != "" && !ValidReach(m.Reach),
		m.Reach != "" && (m.ReachTtlMs < 1 || time.Duration(m.ReachTtlMs)*time.Millisecond > MaxReachTTL),
		m.Reach == "" && m.ReachTtlMs != 0,
		len(m.Info) > MaxInfo:
		return nil, errListing
	}
	for _, r := range m.NameRecords {
		if len(r) < roster.MinEnvelopeSize || len(r) > roster.MaxEnvelopeSize {
			return nil, errListing
		}
	}
	return l, nil
}

func encodeListing(l *wireListing) ([]byte, error) {
	return proto.Marshal(&discoverypb.DiscoveryListing{Nearby: l.nearby, Reach: l.reach, ReachTtlMs: uint32(l.reachTTL / time.Millisecond), Info: l.info, NameRecords: l.nameRecords})
}

// readFrame reads one 4-byte big-endian length and the message, refusing
// a length past most before allocating, then requires the end of the
// stream.
func readFrame(r io.Reader, most int) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n > uint32(most) {
		return nil, errListing
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var extra [1]byte
	if k, err := r.Read(extra[:]); k != 0 || !errors.Is(err, io.EOF) {
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return nil, errListing
	}
	return b, nil
}

func frame(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

func encodeResult(s Status, page string) []byte {
	b, _ := proto.Marshal(&discoverypb.DiscoveryResult{Status: discoverypb.DiscoveryStatus(s), Page: page})
	return frame(b)
}

// decodeResult reads one strict, bounded result and requires the stream's end.
func decodeResult(r io.Reader) (Status, string, error) {
	b, err := readFrame(r, maxResult)
	if err != nil {
		return 0, "", fmt.Errorf("%w: %w", errResult, err)
	}
	var m discoverypb.DiscoveryResult
	if (&strictpb.Closed{}).Unmarshal(b, &m) != nil {
		return 0, "", errResult
	}
	if m.Page != "" && !urls.Page(m.Page) {
		return 0, "", errResult
	}
	switch s := Status(m.Status); s {
	case StatusOK, StatusCollision, StatusBusy, StatusInvalid:
		return s, m.Page, nil
	}
	return 0, "", errResult
}
