package discovery

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/openvandra/keywire/go/internal/discoverypb"
	"github.com/openvandra/keywire/go/internal/roster"
)

func record(n int) []byte { return bytes.Repeat([]byte{7}, n) }

// A listing with every field at its bound, four name records of the
// largest envelope among them, fits the frame bound.
func TestFullListingFitsTheBound(t *testing.T) {
	if maxListing != 6284 {
		t.Fatalf("frame bound %d", maxListing)
	}
	l := &wireListing{nearby: true, reach: "ZZZZZZZZ", reachTTL: MaxReachTTL, info: bytes.Repeat([]byte{0xff}, MaxInfo)}
	for range MaxNameRecords {
		l.nameRecords = append(l.nameRecords, record(roster.MaxEnvelopeSize))
	}
	b, err := encodeListing(l)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > maxListing {
		t.Fatalf("a full listing is %d bytes, past %d", len(b), maxListing)
	}
	got, err := decodeListing(b)
	if err != nil || !got.nearby || got.reach != l.reach || got.reachTTL != MaxReachTTL || len(got.nameRecords) != MaxNameRecords {
		t.Fatalf("decoded %+v, %v", got, err)
	}
}

func TestListingFieldBounds(t *testing.T) {
	ok := func(l wireListing) []byte {
		b, err := encodeListing(&l)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	accepted := map[string][]byte{
		"empty":           ok(wireListing{}),
		"nearby":          ok(wireListing{nearby: true}),
		"reach 1 ms":      ok(wireListing{reach: "23456789", reachTTL: time.Millisecond}),
		"reach 10 min":    ok(wireListing{reach: "23456789", reachTTL: MaxReachTTL}),
		"info 64":         ok(wireListing{info: record(MaxInfo)}),
		"4 records":       ok(wireListing{nameRecords: [][]byte{record(98), record(98), record(98), record(1536)}}),
		"smallest record": ok(wireListing{nameRecords: [][]byte{record(roster.MinEnvelopeSize)}}),
	}
	for name, b := range accepted {
		if _, err := decodeListing(b); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	refused := map[string][]byte{
		"reach without ttl":  ok(wireListing{reach: "23456789"}),
		"ttl without reach":  ok(wireListing{reachTTL: time.Second}),
		"ttl past 10 min":    ok(wireListing{reach: "23456789", reachTTL: MaxReachTTL + time.Millisecond}),
		"lowercase reach":    ok(wireListing{reach: "abcdefgh", reachTTL: time.Second}),
		"short reach":        ok(wireListing{reach: "2345678", reachTTL: time.Second}),
		"reach off alphabet": ok(wireListing{reach: "23456780", reachTTL: time.Second}),
		"info 65":            ok(wireListing{info: record(MaxInfo + 1)}),
		"5 records":          ok(wireListing{nameRecords: [][]byte{record(98), record(98), record(98), record(98), record(98)}}),
		"record too small":   ok(wireListing{nameRecords: [][]byte{record(roster.MinEnvelopeSize - 1)}}),
		"record too large":   ok(wireListing{nameRecords: [][]byte{record(roster.MaxEnvelopeSize + 1)}}),
		"empty record":       ok(wireListing{nameRecords: [][]byte{{}}}),
		"unknown field":      protowire.AppendBytes(protowire.AppendTag(nil, 9, protowire.BytesType), []byte{1}),
		"nearby twice":       append(ok(wireListing{nearby: true}), ok(wireListing{nearby: true})...),
		"nearby false":       {0x08, 0x00},
		"out of order":       append(ok(wireListing{info: []byte{1}}), ok(wireListing{nearby: true})...),
		"wrong wire type":    protowire.AppendVarint(protowire.AppendTag(nil, 4, protowire.VarintType), 1),
		"truncated":          ok(wireListing{info: record(10)})[:5],
	}
	for name, b := range refused {
		if _, err := decodeListing(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A length past the bound is refused before anything is allocated or
// read; the message must be followed by the end of the stream.
func TestFramesBoundedAndAlone(t *testing.T) {
	head := binary.BigEndian.AppendUint32(nil, maxListing+1)
	if allocs := testing.AllocsPerRun(10, func() {
		if _, err := readFrame(io.MultiReader(bytes.NewReader(head), failReader{}), maxListing); !errors.Is(err, errListing) {
			t.Fatal(err)
		}
	}); allocs > 4 {
		t.Fatalf("refusing an oversized length allocated %v times", allocs)
	}
	if _, err := readFrame(bytes.NewReader(append(frame([]byte{1, 2}), 0)), maxListing); !errors.Is(err, errListing) {
		t.Fatalf("a trailing byte: %v", err)
	}
	if b, err := readFrame(bytes.NewReader(frame([]byte{1, 2})), maxListing); err != nil || !bytes.Equal(b, []byte{1, 2}) {
		t.Fatalf("a lone frame: %v %v", b, err)
	}
	if _, err := readFrame(bytes.NewReader(frame([]byte{1, 2})[:5]), maxListing); err == nil {
		t.Fatal("a short frame read")
	}
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { panic("read past an oversized length") }

func TestResultsStrict(t *testing.T) {
	for _, s := range []Status{StatusOK, StatusCollision, StatusBusy, StatusInvalid} {
		got, _, err := decodeResult(bytes.NewReader(encodeResult(s, "")))
		if err != nil || got != s {
			t.Fatalf("status %d: %d %v", s, got, err)
		}
	}
	status := func(v uint64) []byte {
		return frame(protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), v))
	}
	for name, b := range map[string][]byte{
		"unspecified":   status(0),
		"unknown":       status(5),
		"empty":         frame(nil),
		"unknown field": frame(protowire.AppendVarint(protowire.AppendTag(nil, 2, protowire.VarintType), 1)),
		"trailing":      append(encodeResult(StatusOK, ""), 0),
		"two results":   append(encodeResult(StatusOK, ""), encodeResult(StatusOK, "")...),
		"past bound":    frame(append(status(1)[4:], make([]byte, maxResult)...)),
		"short":         encodeResult(StatusOK, "")[:3],
		"nothing":       nil,
	} {
		if _, _, err := decodeResult(bytes.NewReader(b)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if len(encodeResult(StatusInvalid, "")) > 4+maxResult {
		t.Fatal("a result past its bound")
	}
	if discoverypb.DiscoveryStatus(StatusInvalid) != discoverypb.DiscoveryStatus_DISCOVERY_STATUS_INVALID || !strings.Contains(errResult.Error(), "result") {
		t.Fatal("statuses differ from the wire's")
	}
}
