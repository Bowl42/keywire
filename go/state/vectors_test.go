package state

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/openvandra/keywire/go/internal/statepb"
	"google.golang.org/protobuf/proto"
)

var update = flag.Bool("update", false, "regenerate the state vectors")

const (
	framesPath  = "../../testdata/vectors/state/frames.json"
	commandPath = "../../testdata/vectors/state/command.json"
)

// vectorLimits are limits as the frame vectors give them: every field
// set, sizes in bytes, durations in ms.
type vectorLimits struct {
	MaxName           int   `json:"maxName"`
	MaxValue          int   `json:"maxValue"`
	MaxPayload        int   `json:"maxPayload"`
	PageEntries       int   `json:"pageEntries"`
	PageBytes         int   `json:"pageBytes"`
	MaxQueryArgs      int   `json:"maxQueryArgs"`
	MaxQueryResult    int   `json:"maxQueryResult"`
	MaxChannelMessage int   `json:"maxChannelMessage"`
	MaxCollections    int   `json:"maxCollections"`
	Shared            []int `json:"shared"` // per shared collection: maxId, maxValue pairs
}

type frameVector struct {
	Why    string       `json:"why"`
	Limits vectorLimits `json:"limits"`
	// Bound is the frame bound, 0 when the limits derive none (past
	// 2^31-1).
	Bound int `json:"bound"`
}

func (v vectorLimits) limits() (Limits, []SharedLimits) {
	l := DefaultLimits()
	l.MaxName, l.MaxValue, l.MaxPayload = v.MaxName, v.MaxValue, v.MaxPayload
	l.PageEntries, l.PageBytes = v.PageEntries, v.PageBytes
	l.MaxQueryArgs, l.MaxQueryResult, l.MaxChannelMessage = v.MaxQueryArgs, v.MaxQueryResult, v.MaxChannelMessage
	l.MaxCollections = v.MaxCollections
	var shared []SharedLimits
	for i := 0; i+1 < len(v.Shared); i += 2 {
		shared = append(shared, SharedLimits{MaxID: v.Shared[i], MaxValue: v.Shared[i+1]})
	}
	return l, shared
}

func asVector(l Limits, shared []SharedLimits) vectorLimits {
	v := vectorLimits{MaxName: l.MaxName, MaxValue: l.MaxValue, MaxPayload: l.MaxPayload, PageEntries: l.PageEntries, PageBytes: l.PageBytes,
		MaxQueryArgs: l.MaxQueryArgs, MaxQueryResult: l.MaxQueryResult, MaxChannelMessage: l.MaxChannelMessage, MaxCollections: l.MaxCollections, Shared: []int{}}
	for _, s := range shared {
		v.Shared = append(v.Shared, s.MaxID, s.MaxValue)
	}
	return v
}

func frameVectors() []frameVector {
	d := DefaultLimits()
	ds := DefaultSharedLimits()
	var out []frameVector
	add := func(why string, mod func(*Limits), shared ...SharedLimits) {
		l := d
		mod(&l)
		b, err := frameBound(l, shared)
		if err != nil {
			b = 0
		}
		out = append(out, frameVector{Why: why, Limits: asVector(l, shared), Bound: b})
	}
	add("the defaults", func(*Limits) {})
	add("the defaults, one shared collection", func(*Limits) {}, ds)
	add("every limit at its least", func(l *Limits) {
		l.MaxName, l.MaxValue, l.MaxPayload, l.PageEntries, l.PageBytes = 1, 1, 1, 1, 1024
		l.MaxQueryArgs, l.MaxQueryResult, l.MaxChannelMessage, l.MaxCollections = 1, 1, 1, 1
	}, SharedLimits{MaxID: 1, MaxValue: 1})
	add("every size at its most", func(l *Limits) {
		l.MaxName, l.MaxValue, l.MaxPayload, l.PageBytes = math.MaxUint16, 16<<20, 16<<20, 16<<20
		l.MaxQueryArgs, l.MaxQueryResult, l.MaxChannelMessage = 16<<20, 16<<20, 16<<20
	})
	add("every limit at its most", func(l *Limits) {
		l.MaxName, l.MaxValue, l.PageEntries, l.MaxCollections = math.MaxUint16, 16<<20, 65536, 1024
	})
	add("page entries at their most", func(l *Limits) { l.PageEntries = 65536 })
	add("collections at their most", func(l *Limits) { l.MaxCollections = 1024 })
	add("a shared collection at its most", func(l *Limits) {}, SharedLimits{MaxID: 256, MaxValue: 512 << 10})
	for _, n := range []int{127, 128, 16383, 16384, 2097151, 2097152} {
		add("a value at a varint length change: "+strconv.Itoa(n), func(l *Limits) { l.MaxValue, l.MaxName = n, 1 })
		add("a page at a varint length change: "+strconv.Itoa(n), func(l *Limits) { l.PageBytes = max(n, 1024); l.MaxValue = 1 })
	}
	return out
}

type commandVector struct {
	Name    string `json:"name"`
	Payload string `json:"payload"`
	Digest  string `json:"digest"`
}

func commandVectors() []commandVector {
	var out []commandVector
	for _, c := range []struct{ name, payload string }{{"put", ""}, {"put", "payload"}, {"tasks/日本", "\x00\xff"}, {strings.Repeat("n", 300), strings.Repeat("p", 1000)}} {
		d := commandDigest(c.name, []byte(c.payload))
		out = append(out, commandVector{c.name, hex.EncodeToString([]byte(c.payload)), hex.EncodeToString(d[:])})
	}
	return out
}

func checkVectors(t *testing.T, path, description string, v any) {
	t.Helper()
	want, err := json.MarshalIndent(map[string]any{"description": description, "vectors": v}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale: go test ./state -run Vectors -update", path)
	}
}

func TestFrameVectors(t *testing.T) {
	checkVectors(t, framesPath, "Frame bounds of State limits (spec/state.md, 5.4): bound 0 where the limits derive none.", frameVectors())
	for _, v := range frameVectors() {
		l, shared := v.Limits.limits()
		got, err := frameBound(l, shared)
		if err != nil {
			got = 0
		}
		if got != v.Bound {
			t.Errorf("%s: %d", v.Why, got)
		}
	}
	if b, _ := frameBound(DefaultLimits(), nil); b != 564579 {
		t.Fatalf("the default bound is %d", b)
	}
}

func TestCommandVectors(t *testing.T) {
	checkVectors(t, commandPath, "Command digests: SHA-256 of \"keywire state command\" 0x00, the name's length as a u16, the name, and the payload. Payload and digest in hex.", commandVectors())
}

// The bound covers the largest message of each kind the limits allow.
func TestFrameBoundCoversTheLargestMessages(t *testing.T) {
	for _, l := range []Limits{DefaultLimits(), {MaxName: 1, MaxValue: 1, MaxPayload: 1, PageEntries: 3, PageBytes: 1024, MaxQueryArgs: 1, MaxQueryResult: 1, MaxChannelMessage: 1, MaxCollections: 2}} {
		l, _ = l.WithDefaults()
		shared := SharedLimits{MaxID: l.MaxName, MaxValue: l.MaxValue}
		bound, err := frameBound(l, []SharedLimits{shared})
		if err != nil {
			t.Fatal(err)
		}
		epoch := make([]byte, 16)
		name := strings.Repeat("n", l.MaxName)
		max64 := uint64(math.MaxUint64)
		// Rows filling PageBytes; or one row at the most a row holds.
		rows := &statepb.RowBatch{Reset_: true, Synced: true, More: true, Cursor: &statepb.Cursor{Epoch: epoch, Seq: max64}}
		per := max(1, l.PageBytes/l.PageEntries)
		for i := range l.PageEntries {
			rows.Rows = append(rows.Rows, &statepb.Row{Id: strings.Repeat("i", min(per, l.MaxName)), Version: max64 - uint64(i), Data: make([]byte, max(0, per-l.MaxName)), Deleted: true})
		}
		one := &statepb.RowBatch{Reset_: true, Synced: true, More: true, Cursor: &statepb.Cursor{Epoch: epoch, Seq: max64},
			Rows: []*statepb.Row{{Id: name, Version: max64, Data: make([]byte, l.MaxValue), Deleted: true}}}
		logs := &statepb.LogBatch{Reset_: true, Epoch: epoch, Offset: max64}
		for range l.PageEntries - 1 {
			logs.Entries = append(logs.Entries, []byte{})
		}
		logs.Entries = append(logs.Entries, make([]byte, l.PageBytes))
		oneLog := &statepb.LogBatch{Reset_: true, Epoch: epoch, Offset: max64, Entries: [][]byte{make([]byte, l.MaxValue)}}
		cd := &statepb.CollectionDigests{Collection: name}
		for range 16 {
			cd.Buckets = append(cd.Buckets, make([]byte, 32))
		}
		sum := &statepb.SyncSummary{}
		for range l.MaxCollections {
			sum.Collections = append(sum.Collections, cd)
		}
		msgs := []*statepb.Envelope{
			{Version: math.MaxUint32, Body: &statepb.Envelope_Rows{Rows: rows}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_Rows{Rows: one}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_Log{Log: logs}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_Log{Log: oneLog}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_Command{Command: &statepb.Command{Id: epoch, Name: name, Payload: make([]byte, l.MaxPayload)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_Query{Query: &statepb.Query{Name: name, Args: make([]byte, l.MaxQueryArgs)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_OpenChannel{OpenChannel: &statepb.OpenChannel{Name: name, Payload: make([]byte, l.MaxPayload)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_QueryResult{QueryResult: &statepb.QueryResult{Data: make([]byte, l.MaxQueryResult)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_Blob{Blob: &statepb.Blob{Data: make([]byte, l.PageBytes)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_BlobHashes{BlobHashes: &statepb.BlobHashes{Hashes: make([]byte, 32*hashPage)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_BlobHead{BlobHead: &statepb.BlobHead{Size: max64, Digest: make([]byte, 32)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_ReadBlob{ReadBlob: &statepb.ReadBlob{Name: name, Variant: make([]byte, MaxVariant), From: max64, ChunkSize: max64, Digest: make([]byte, 32)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_WriteBlob{WriteBlob: &statepb.WriteBlob{Prefix: name, Size: max64, ChunkSize: max64, Digest: make([]byte, 32)}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_BlobReady{BlobReady: &statepb.BlobReady{Held: max64}}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_SyncSummary{SyncSummary: sum}},
			{Version: math.MaxUint32, Body: &statepb.Envelope_SyncBatch{SyncBatch: &statepb.SyncBatch{Collection: name, Entries: []*statepb.SharedEntry{{Id: name, Value: make([]byte, shared.MaxValue), Deleted: true, TimeMs: max64, Counter: math.MaxUint32, Writer: make([]byte, 32)}}}}},
		}
		for _, m := range msgs {
			if n := proto.Size(m); n > bound {
				t.Errorf("%T: %d bytes past the bound %d", m.Body, n, bound)
			}
		}
	}
}
