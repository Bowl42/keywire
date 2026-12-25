package statewire

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/openvandra/keywire/go/internal/statepb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

var update = flag.Bool("update", false, "regenerate the envelope vectors")

const vectorsPath = "../../../testdata/vectors/state/envelope.json"

// The counts and bound the vectors are read under.
var (
	testCounts = Counts{PageEntries: 4, MaxCollections: 2}
	testBound  = 4096
)

type vector struct {
	Why string `json:"why"`
	// Hex is the message as it travels: a 4-byte length and its bytes.
	Hex string `json:"hex"`
	// As, for a message carrying fields it does not declare, is the
	// message it decodes as, written again: the same without them.
	As string `json:"as,omitempty"`
}

type vectors struct {
	Description    string   `json:"description"`
	PageEntries    int      `json:"pageEntries"`
	MaxCollections int      `json:"maxCollections"`
	Bound          int      `json:"bound"`
	Valid          []vector `json:"valid"`
	Refused        []vector `json:"refused"`
}

func framed(b []byte) string {
	return hex.EncodeToString(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...))
}

func env(e *statepb.Envelope) []byte {
	b, err := proto.Marshal(e)
	if err != nil {
		panic(err)
	}
	return b
}

func field(num protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, num, protowire.BytesType), b)
}

var epoch = bytes.Repeat([]byte{7}, 16)

func generate() vectors {
	v := vectors{
		Description: "State envelopes as every implementation frames and decodes them under pageEntries, maxCollections and bound: those to take, and those to refuse before or while decoding. Hex, with the 4-byte length.",
		PageEntries: testCounts.PageEntries, MaxCollections: testCounts.MaxCollections, Bound: testBound,
	}
	ok := func(why string, e *statepb.Envelope) {
		v.Valid = append(v.Valid, vector{Why: why, Hex: framed(env(e))})
	}
	digests := func(name string) *statepb.CollectionDigests {
		d := &statepb.CollectionDigests{Collection: name}
		for range 16 {
			d.Buckets = append(d.Buckets, bytes.Repeat([]byte{1}, 32))
		}
		return d
	}
	ok("info", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}})
	ok("info result", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_InfoResult{InfoResult: &statepb.Info{Versions: []uint32{1}, FrameBound: 564579, OutcomeEpoch: epoch, OutcomeAgeMs: 604800000, MaxOutcomes: 100000, MaxName: 256, MaxValue: 524288, MaxPayload: 524288, PageEntries: 1024, PageBytes: 262144, MaxQueryArgs: 65536, MaxQueryResult: 524288, MaxChannelMessage: 524288, MaxBlob: 4294967296, ChunkSize: 1048576}}})
	ok("a first subscription", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "tasks"}}})
	ok("a subscription resuming", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "tasks", Cursor: &statepb.Cursor{Epoch: epoch, Seq: 9}}}})
	ok("rows", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Rows{Rows: &statepb.RowBatch{Reset_: true, Rows: []*statepb.Row{{Id: "a", Version: 1, Data: []byte("x")}, {Id: "b", Version: 2, Deleted: true}}, Cursor: &statepb.Cursor{Epoch: epoch, Seq: 2}, Synced: true}}})
	ok("rows at pageEntries", &statepb.Envelope{Body: &statepb.Envelope_Rows{Rows: &statepb.RowBatch{Rows: []*statepb.Row{{Id: "a", Version: 1}, {Id: "b", Version: 2}, {Id: "c", Version: 3}, {Id: "d", Version: 4}}, Cursor: &statepb.Cursor{Epoch: epoch, Seq: 4}, More: true}}})
	ok("a log subscription", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SubscribeLog{SubscribeLog: &statepb.SubscribeLog{Log: "out", Tail: 10}}})
	ok("a log read", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadLog{ReadLog: &statepb.ReadLog{Log: "out", Epoch: epoch, Before: 30, Limit: 4}}})
	ok("log entries", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Log{Log: &statepb.LogBatch{Reset_: true, Epoch: epoch, Offset: 3, Entries: [][]byte{[]byte("one"), {}}, Synced: true}}})
	ok("a first feed subscription", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SubscribeFeed{SubscribeFeed: &statepb.SubscribeFeed{Feed: "events"}}})
	ok("a feed subscription resuming", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SubscribeFeed{SubscribeFeed: &statepb.SubscribeFeed{Feed: "events", Epoch: epoch, After: 9}}})
	ok("a feed read", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadFeed{ReadFeed: &statepb.ReadFeed{Feed: "events", Epoch: epoch, After: 9, Limit: 4}}})
	ok("feed entries", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Feed{Feed: &statepb.FeedBatch{Epoch: epoch, Entries: []*statepb.FeedEntry{{Seq: 12, TimeMs: 1700000000000, Data: []byte("one")}, {Seq: 14, TimeMs: 1700000000001}}, Next: 15, Missed: 2, Synced: true}}})
	ok("a feed reset", &statepb.Envelope{Body: &statepb.Envelope_Feed{Feed: &statepb.FeedBatch{Reset_: true, Epoch: epoch, Next: 3, Synced: true}}})
	ok("feed entries at pageEntries", &statepb.Envelope{Body: &statepb.Envelope_Feed{Feed: &statepb.FeedBatch{Epoch: epoch, Entries: []*statepb.FeedEntry{{Seq: 1, TimeMs: 1}, {Seq: 2, TimeMs: 1}, {Seq: 3, TimeMs: 1}, {Seq: 4, TimeMs: 1}}, Next: 4}}})
	ok("a command", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: epoch, Name: "put", Payload: []byte("p")}}})
	ok("accepted", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_CommandResult{CommandResult: &statepb.CommandResult{Outcome: &statepb.CommandResult_Accepted{Accepted: &statepb.Accepted{}}}}})
	ok("rejected", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_CommandResult{CommandResult: &statepb.CommandResult{Outcome: &statepb.CommandResult_Rejected{Rejected: &statepb.Rejected{Code: "no_room", Message: "full"}}}}})
	ok("an outcome read-back", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadOutcome{ReadOutcome: &statepb.ReadOutcome{Id: epoch}}})
	ok("an outcome read back accepted", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_OutcomeResult{OutcomeResult: &statepb.OutcomeResult{OutcomeEpoch: epoch, Digest: bytes.Repeat([]byte{3}, 32), Outcome: &statepb.OutcomeResult_Accepted{Accepted: &statepb.Accepted{}}}}})
	ok("an outcome read back rejected", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_OutcomeResult{OutcomeResult: &statepb.OutcomeResult{OutcomeEpoch: epoch, Digest: bytes.Repeat([]byte{3}, 32), Outcome: &statepb.OutcomeResult_Rejected{Rejected: &statepb.Rejected{Code: "refused", Message: "no"}}}}})
	ok("an outcome pending", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_OutcomeResult{OutcomeResult: &statepb.OutcomeResult{OutcomeEpoch: epoch, Outcome: &statepb.OutcomeResult_Pending{Pending: &statepb.OutcomePending{}}}}})
	ok("an outcome unknown", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_OutcomeResult{OutcomeResult: &statepb.OutcomeResult{OutcomeEpoch: epoch, Outcome: &statepb.OutcomeResult_Unknown{Unknown: &statepb.OutcomeUnknown{}}}}})
	ok("a query", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: "sum", Args: []byte{1, 2}}}})
	ok("a query result", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_QueryResult{QueryResult: &statepb.QueryResult{Data: []byte{3}}}})
	digest := bytes.Repeat([]byte{9}, 32)
	ok("a blob read", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadBlob{ReadBlob: &statepb.ReadBlob{Name: "img/1", Variant: []byte("256"), ChunkSize: 1 << 20}}})
	ok("a resumed blob read", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ReadBlob{ReadBlob: &statepb.ReadBlob{Name: "img/1", From: 2 << 20, ChunkSize: 1 << 20, Digest: digest}}})
	ok("a blob head", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_BlobHead{BlobHead: &statepb.BlobHead{Size: 5, Digest: digest}}})
	ok("a blob write", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_WriteBlob{WriteBlob: &statepb.WriteBlob{Size: 5, ChunkSize: 1 << 20, Digest: digest}}})
	ok("blob ready", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_BlobReady{BlobReady: &statepb.BlobReady{}}})
	ok("blob ready, some held", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_BlobReady{BlobReady: &statepb.BlobReady{Held: 1 << 20}}})
	ok("a hash page", &statepb.Envelope{Body: &statepb.Envelope_BlobHashes{BlobHashes: &statepb.BlobHashes{Hashes: bytes.Repeat(digest, 2)}}})
	ok("a blob page", &statepb.Envelope{Body: &statepb.Envelope_Blob{Blob: &statepb.Blob{Data: []byte("hello")}}})
	ok("blob written", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_BlobWritten{BlobWritten: &statepb.BlobWritten{Name: "img/2"}}})
	ok("a channel open", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: "chat", Payload: []byte("hi")}}})
	ok("channel opened", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_ChannelOpened{ChannelOpened: &statepb.ChannelOpened{}}})
	ok("a channel message", &statepb.Envelope{Body: &statepb.Envelope_ChannelMessage{ChannelMessage: &statepb.ChannelMessage{Data: []byte("m")}}})
	ok("an empty channel message", &statepb.Envelope{Body: &statepb.Envelope_ChannelMessage{ChannelMessage: &statepb.ChannelMessage{}}})
	ok("a sync open", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: &statepb.SyncSummary{Collections: []*statepb.CollectionDigests{digests("a"), digests("b")}}}})
	ok("an empty sync summary", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncSummary{SyncSummary: &statepb.SyncSummary{}}})
	ok("a sync batch", &statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "a", Entries: []*statepb.SharedEntry{{Id: "k", Value: []byte("v"), TimeMs: 5, Writer: bytes.Repeat([]byte{2}, 32)}}}}})
	ok("a failure", &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Failure{Failure: &statepb.Failure{Code: "version", Message: "speaks 1", Supported: []uint32{1}}}})

	// Fields a message does not declare, skipped at every depth below the
	// Envelope (spec/state.md, 5.6).
	extra := func(why string, b []byte, as *statepb.Envelope) {
		v.Valid = append(v.Valid, vector{Why: why, Hex: framed(b), As: framed(env(as))})
	}
	varintField := func(num protowire.Number, x uint64) []byte {
		return protowire.AppendVarint(protowire.AppendTag(nil, num, protowire.VarintType), x)
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	version := varintField(1, 1)
	subscribe := &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "tasks"}}}
	extra("an undeclared varint field in a body", cat(version, field(3, cat(field(1, []byte("tasks")), varintField(9, 1)))), subscribe)
	extra("an undeclared field twice in a body", cat(version, field(3, cat(field(1, []byte("tasks")), varintField(9, 1), varintField(9, 0)))), subscribe)
	extra("undeclared fields of every wire type", cat(version, field(3, cat(field(1, []byte("tasks")),
		protowire.AppendFixed64(protowire.AppendTag(nil, 9, protowire.Fixed64Type), 1),
		protowire.AppendFixed32(protowire.AppendTag(nil, 10, protowire.Fixed32Type), 1),
		field(11, []byte{0x08}), varintField(12, 1<<63)))), subscribe)
	resumed := &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "tasks", Cursor: &statepb.Cursor{Epoch: epoch, Seq: 9}}}}
	extra("an undeclared field nested two deep", cat(version, field(3, cat(field(1, []byte("tasks")), field(2, cat(field(1, epoch), varintField(2, 9), field(3, nil)))))), resumed)
	command := &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: epoch, Name: "put", Payload: []byte("p")}}}
	extra("a command's trailer", cat(version, field(6, cat(field(1, epoch), field(2, []byte("put")), field(3, []byte("p")), field(4, []byte("hint")), varintField(5, 2)))), command)
	bare := &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: epoch, Name: "put"}}}
	extra("a trailer after an absent payload", cat(version, field(6, cat(field(1, epoch), field(2, []byte("put")), field(4, []byte("hint"))))), bare)
	accepted := &statepb.Envelope{Version: 1, Body: &statepb.Envelope_CommandResult{CommandResult: &statepb.CommandResult{Outcome: &statepb.CommandResult_Accepted{Accepted: &statepb.Accepted{}}}}}
	extra("an undeclared field beside a oneof member", cat(version, field(23, cat(field(1, nil), varintField(3, 1)))), accepted)
	failure := &statepb.Envelope{Version: 1, Body: &statepb.Envelope_Failure{Failure: &statepb.Failure{Code: "busy"}}}
	extra("an undeclared field in a failure", cat(version, field(32, cat(field(1, []byte("busy")), field(4, []byte("retry"))))), failure)

	batch1 := &statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: "a", Entries: []*statepb.SharedEntry{{Id: "k", Value: []byte("v"), TimeMs: 5, Writer: bytes.Repeat([]byte{2}, 32)}}}}}
	extra("an undeclared field of a shared entry, dropped", field(30, cat(field(1, []byte("a")), field(2, cat(field(1, []byte("k")), field(2, []byte("v")), varintField(4, 5), field(6, bytes.Repeat([]byte{2}, 32)), field(7, []byte("x")))))), batch1)

	bad := func(why string, b []byte) { v.Refused = append(v.Refused, vector{Why: why, Hex: framed(b)}) }
	bad("two members of a oneof beside an undeclared field", cat(version, field(23, cat(field(1, nil), field(2, field(1, []byte("no"))), varintField(3, 1)))))
	rowsExtra := cat(field(1, []byte("a")), varintField(2, 1), varintField(9, 1))
	bad("rows past pageEntries among undeclared fields", field(21, cat(field(2, rowsExtra), field(2, rowsExtra), field(2, rowsExtra), field(2, rowsExtra), field(2, rowsExtra), varintField(9, 1))))
	bad("an undeclared Envelope field in a free body slot", cat(version, field(15, nil)))
	feedEntry := cat(varintField(1, 1), varintField(2, 1))
	bad("feed entries past pageEntries", field(37, cat(field(2, epoch), field(3, feedEntry), field(3, feedEntry), field(3, feedEntry), field(3, feedEntry), field(3, feedEntry))))
	for _, w := range []protowire.Type{protowire.StartGroupType, protowire.EndGroupType, 6, 7} {
		bad(fmt.Sprintf("an undeclared field of wire type %d", w), cat(version, field(3, cat(field(1, []byte("x")), protowire.AppendTag(nil, 9, w), []byte{0}))))
	}
	bad("an undeclared field's varint not in its shortest form", cat(version, field(3, cat(field(1, []byte("x")), protowire.AppendTag(nil, 9, protowire.VarintType), []byte{0x81, 0x00}))))
	bad("an undeclared field's length past its message", cat(version, field(3, cat(field(1, []byte("x")), protowire.AppendTag(nil, 9, protowire.BytesType), []byte{5, 1}))))
	bad("an undeclared field out of order", cat(version, field(3, cat(varintField(9, 1), field(1, []byte("x"))))))
	bad("an undeclared fixed64 field cut short", cat(version, field(3, cat(field(1, []byte("x")), protowire.AppendTag(nil, 9, protowire.Fixed64Type), []byte{1, 2, 3}))))
	info := env(&statepb.Envelope{Version: 1, Body: &statepb.Envelope_Info{Info: &statepb.InfoRequest{}}})
	long := make([]byte, 4)
	binary.BigEndian.PutUint32(long, uint32(testBound+1))
	v.Refused = append(v.Refused, vector{Why: "a length past the bound", Hex: hex.EncodeToString(append(long, info...))})
	bad("no body", env(&statepb.Envelope{Version: 1}))
	bad("two bodies", append(info, field(3, env2(&statepb.Subscribe{Collection: "x"}))...))
	bad("an undeclared Envelope field", append(info, protowire.AppendVarint(protowire.AppendTag(nil, 40, protowire.VarintType), 1)...))
	sub := env2(&statepb.Subscribe{Collection: "x"})
	bad("a field twice", field(3, append(sub, sub...)))
	bad("invalid UTF-8", field(3, field(1, []byte{0xff, 0xfe})))
	bad("a version as a 10-byte varint past 64 bits", append([]byte{0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, info[2:]...))
	bad("a uint32 past 2^32-1", append(protowire.AppendVarint([]byte{0x08}, 1<<32), info[2:]...))
	bad("a version written at its default", append([]byte{0x08, 0x00}, info[2:]...))
	bad("fields out of order", append(append([]byte{}, info[2:]...), 0x08, 0x01))
	rows := &statepb.RowBatch{Cursor: &statepb.Cursor{Epoch: epoch, Seq: 5}}
	for i := range 5 {
		rows.Rows = append(rows.Rows, &statepb.Row{Id: string(rune('a' + i)), Version: uint64(i + 1)})
	}
	bad("rows past pageEntries", env(&statepb.Envelope{Body: &statepb.Envelope_Rows{Rows: rows}}))
	bad("log entries past pageEntries", env(&statepb.Envelope{Body: &statepb.Envelope_Log{Log: &statepb.LogBatch{Epoch: epoch, Entries: [][]byte{{1}, {2}, {3}, {4}, {5}}}}}))
	bad("a summary past maxCollections", env(&statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: &statepb.SyncSummary{Collections: []*statepb.CollectionDigests{digests("a"), digests("b"), digests("c")}}}}))
	over := digests("a")
	over.Buckets = append(over.Buckets, over.Buckets[0])
	bad("17 buckets", env(&statepb.Envelope{Version: 1, Body: &statepb.Envelope_SyncOpen{SyncOpen: &statepb.SyncSummary{Collections: []*statepb.CollectionDigests{over}}}}))
	batch := &statepb.SyncBatch{Collection: "a"}
	for range 61 {
		batch.Entries = append(batch.Entries, &statepb.SharedEntry{Id: "k"})
	}
	bad("a sync batch of 61 entries", env(&statepb.Envelope{Body: &statepb.Envelope_SyncBatch{SyncBatch: batch}}))
	bad("versions past 16", env(&statepb.Envelope{Version: 1, Body: &statepb.Envelope_Failure{Failure: &statepb.Failure{Code: "version", Supported: make([]uint32, 17)}}}))
	bad("a packed repeated field", field(32, field(3, []byte{1})))
	bad("a truncated body", info[:len(info)-1])
	return v
}

func env2(m proto.Message) []byte {
	b, _ := proto.Marshal(m)
	return b
}

func TestEnvelopeVectors(t *testing.T) {
	want, err := json.MarshalIndent(generate(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("envelope vectors are stale: go test ./internal/statewire -update")
	}
	var v vectors
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatal(err)
	}
	read := func(c vector) error {
		b, _ := hex.DecodeString(c.Hex)
		r := NewReader(bytes.NewReader(b), v.Bound, NewDecoder(Counts{PageEntries: v.PageEntries, MaxCollections: v.MaxCollections}))
		_, _, err := r.Read()
		return err
	}
	for _, c := range v.Valid {
		b, _ := hex.DecodeString(c.Hex)
		r := NewReader(bytes.NewReader(b), v.Bound, NewDecoder(Counts{PageEntries: v.PageEntries, MaxCollections: v.MaxCollections}))
		e, _, err := r.Read()
		if err != nil {
			t.Errorf("%s: %v", c.Why, err)
			continue
		}
		as := c.Hex
		if c.As != "" {
			as = c.As
		}
		if got := hex.EncodeToString(Encode(e)); got != as {
			t.Errorf("%s: decodes as %s, not %s", c.Why, got, as)
		}
	}
	for _, c := range v.Refused {
		if read(c) == nil {
			t.Errorf("%s: taken", c.Why)
		}
	}
}

// A length past the bound is refused before any of the message is read.
func TestLengthRefusedBeforeReading(t *testing.T) {
	var b bytes.Buffer
	b.Write(binary.BigEndian.AppendUint32(nil, 1<<31))
	r := NewReader(&b, 1024, NewDecoder(testCounts))
	if _, _, err := r.Read(); !errors.Is(err, ErrFrame) {
		t.Fatalf("read %v", err)
	}
}

// Messages round-trip through Writer and Reader; the end of the stream
// between messages is io.EOF, and within one is not.
func TestFramesRoundTrip(t *testing.T) {
	var b bytes.Buffer
	w := NewWriter(&b, testBound)
	msgs := []*statepb.Envelope{
		{Version: 1, Body: &statepb.Envelope_Subscribe{Subscribe: &statepb.Subscribe{Collection: "x"}}},
		{Body: &statepb.Envelope_ChannelMessage{ChannelMessage: &statepb.ChannelMessage{Data: []byte(strings.Repeat("m", 100))}}},
	}
	for _, m := range msgs {
		if err := w.Write(m); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Write(&statepb.Envelope{Body: &statepb.Envelope_ChannelMessage{ChannelMessage: &statepb.ChannelMessage{Data: make([]byte, testBound)}}}); !errors.Is(err, ErrFrame) {
		t.Fatalf("an oversize write: %v", err)
	}
	whole := b.Bytes()
	r := NewReader(bytes.NewReader(whole), testBound, NewDecoder(testCounts))
	for _, m := range msgs {
		got, _, err := r.Read()
		if err != nil || !proto.Equal(got, m) {
			t.Fatalf("read %v %v", got, err)
		}
	}
	if _, _, err := r.Read(); err != io.EOF {
		t.Fatalf("end: %v", err)
	}
	r = NewReader(bytes.NewReader(whole[:len(whole)-1]), testBound, NewDecoder(testCounts))
	_, _, _ = r.Read()
	if _, _, err := r.Read(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a cut message: %v", err)
	}
}

func TestVarint(t *testing.T) {
	for _, c := range []struct{ n, len uint64 }{{0, 1}, {127, 1}, {128, 2}, {16383, 2}, {16384, 3}, {1<<63 - 1, 9}, {1 << 63, 10}} {
		if got := Varint(c.n); got != c.len || int(got) != protowire.SizeVarint(c.n) {
			t.Errorf("%d: %d", c.n, got)
		}
	}
}

func FuzzDecode(f *testing.F) {
	v := generate()
	for _, c := range append(v.Valid, v.Refused...) {
		b, _ := hex.DecodeString(c.Hex)
		f.Add(b[4:])
	}
	dec := NewDecoder(testCounts)
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := dec.Decode(b)
		if err != nil {
			return
		}
		// What is taken re-encodes to the same bytes, but for the fields
		// its messages do not declare: one form only.
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		kept := &statepb.Envelope{}
		if err := proto.Unmarshal(b, kept); err != nil {
			t.Fatal(err)
		}
		if !undeclared(kept.ProtoReflect()) && !bytes.Equal(again, b) {
			t.Fatalf("taken %x, encodes to %x", b, again)
		}
		if e2, err := dec.Decode(again); err != nil || !proto.Equal(e, e2) {
			t.Fatalf("taken %x, written again as %x: %v", b, again, err)
		}
	})
}

// undeclared tells whether m or a message within it holds fields its
// message does not declare.
func undeclared(m protoreflect.Message) bool {
	if len(m.GetUnknown()) != 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList() && fd.Message() != nil:
			for i := 0; i < v.List().Len(); i++ {
				found = found || undeclared(v.List().Get(i).Message())
			}
		case fd.Message() != nil:
			found = undeclared(v.Message())
		}
		return !found
	})
	return found
}
