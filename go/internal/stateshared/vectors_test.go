package stateshared

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/internal/statepb"
	"github.com/openvandra/keywire/go/internal/strictpb"
	"google.golang.org/protobuf/proto"
)

var update = flag.Bool("update", false, "regenerate shared state vectors")

const vectorsPath = "../../../testdata/vectors/state/shared.json"

// The default shared limits.
var testLimits = Limits{MaxID: 128, MaxValue: 16 << 10, MaxEntries: 1024, MaxBytes: 1 << 20, Retention: 30 * 24 * time.Hour, MaxSkew: time.Hour}

const (
	vectorNow  = 1_800_000_000_000
	collection = "settings"
)

type vectorEntry struct {
	Why    string `json:"why"`
	Hex    string `json:"hex"`
	Valid  bool   `json:"valid"`
	Hash   string `json:"hash,omitempty"`
	Bucket *int   `json:"bucket,omitempty"`
}

type vectorStep struct {
	Why     string `json:"why"`
	Hex     string `json:"hex"`
	Outcome string `json:"outcome"`
}

type vectorNext struct {
	Why     string   `json:"why"`
	Entries []string `json:"entries"`
	TimeMs  uint64   `json:"timeMs"`
	Counter uint32   `json:"counter"`
}

type vectors struct {
	Description string        `json:"description"`
	Collection  string        `json:"collection"`
	NowMs       int64         `json:"nowMs"`
	Entries     []vectorEntry `json:"entries"`
	Order       []struct {
		Why    string `json:"why"`
		Lower  string `json:"lower"`
		Higher string `json:"higher"`
	} `json:"order"`
	Digests struct {
		Entries []string `json:"entries"`
		Buckets []string `json:"buckets"`
	} `json:"digests"`
	Merge struct {
		Limits struct {
			MaxEntries int `json:"maxEntries"`
			MaxBytes   int `json:"maxBytes"`
		} `json:"limits"`
		Steps []vectorStep `json:"steps"`
		IDs   []string     `json:"ids"`
	} `json:"merge"`
	Next []vectorNext `json:"next"`
	// UnicodeOrder are ids in ascending order of their bytes.
	UnicodeOrder []string `json:"unicodeOrder"`
}

func toWire(e Entry) *statepb.SharedEntry {
	return &statepb.SharedEntry{Id: e.ID, Value: e.Value, Deleted: e.Deleted, TimeMs: e.TimeMs, Counter: e.Counter, Writer: e.Writer[:]}
}

func enc(e Entry) string { return raw(toWire(e)) }

func raw(m *statepb.SharedEntry) string {
	b, _ := proto.Marshal(m)
	return hex.EncodeToString(b)
}

// decode reads an entry as it travels, checked against l.
func decode(b []byte, l Limits) (Entry, bool) {
	m := &statepb.SharedEntry{}
	if strictpb.Unmarshal(b, m) != nil || len(m.Writer) != 32 {
		return Entry{}, false
	}
	e := Entry{ID: m.Id, Value: m.Value, Deleted: m.Deleted, TimeMs: m.TimeMs, Counter: m.Counter, Writer: [32]byte(m.Writer)}
	return e, e.Valid(l)
}

func w(n byte) [32]byte { return [32]byte{n, n} }

func e(id, value string, timeMs uint64, counter uint32, writer byte) Entry {
	return Entry{ID: id, Value: []byte(value), TimeMs: timeMs, Counter: counter, Writer: w(writer)}
}

func generate() vectors {
	var v vectors
	v.Description = "Shared state entries as every implementation reads, orders, hashes, buckets and merges them, in collection, under the default shared limits at nowMs. Hex."
	v.Collection, v.NowMs = collection, vectorNow
	base := e("theme", "dark", vectorNow, 0, 1)
	for _, c := range []struct {
		why string
		e   Entry
	}{
		{"a value", base},
		{"a deletion", Entry{ID: "theme", Deleted: true, TimeMs: vectorNow, Counter: 3, Writer: w(1)}},
		{"an empty value", e("empty", "", vectorNow, 0, 2)},
		{"an id of 128 bytes", e(strings.Repeat("k", 128), "v", vectorNow, 0, 1)},
		{"an id in UTF-8 with spaces", e("device/外观 theme", "light", vectorNow, 7, 3)},
		{"a value of 16384 bytes", e("large", strings.Repeat("v", 16<<10), vectorNow, 0, 1)},
		{"the largest time and counter", e("late", "x", MaxInteger, ^uint32(0), 1)},
	} {
		h := Hash(collection, c.e)
		b := Bucket(collection, c.e.ID)
		v.Entries = append(v.Entries, vectorEntry{Why: c.why, Hex: enc(c.e), Valid: true, Hash: hex.EncodeToString(h[:]), Bucket: &b})
	}
	full := func(mod func(*statepb.SharedEntry)) string {
		m := toWire(base)
		mod(m)
		return raw(m)
	}
	for _, c := range [][2]string{
		{"no id", full(func(m *statepb.SharedEntry) { m.Id = "" })},
		{"an id of 129 bytes", full(func(m *statepb.SharedEntry) { m.Id = strings.Repeat("k", 129) })},
		{"a control character", full(func(m *statepb.SharedEntry) { m.Id = "a\tb" })},
		{"a C1 control character", full(func(m *statepb.SharedEntry) { m.Id = "a\u0085b" })},
		{"a value of 16385 bytes", full(func(m *statepb.SharedEntry) { m.Value = bytes.Repeat([]byte("v"), 16<<10+1) })},
		{"a deletion with a value", full(func(m *statepb.SharedEntry) { m.Deleted = true })},
		{"no time", full(func(m *statepb.SharedEntry) { m.TimeMs = 0 })},
		{"a time past 2^53-1", full(func(m *statepb.SharedEntry) { m.TimeMs = MaxInteger + 1 })},
		{"no writer", full(func(m *statepb.SharedEntry) { m.Writer = nil })},
		{"a writer of 31 bytes", full(func(m *statepb.SharedEntry) { m.Writer = m.Writer[:31] })},
		{"an all-zero writer", full(func(m *statepb.SharedEntry) { m.Writer = make([]byte, 32) })},
		{"not a protobuf message", "ff"},
		{"id field of the wrong type", "0801"},
	} {
		v.Entries = append(v.Entries, vectorEntry{Why: c[0], Hex: c[1]})
	}
	for _, o := range []struct {
		why           string
		lower, higher Entry
	}{
		{"a later time wins", e("k", "z", 5, 9, 9), e("k", "a", 6, 0, 1)},
		{"at one time, a higher counter wins", e("k", "z", 6, 0, 9), e("k", "a", 6, 1, 1)},
		{"at one clock, the higher writer wins", e("k", "z", 6, 1, 1), e("k", "a", 6, 1, 2)},
		{"from one writer at one clock, a deletion wins", e("k", "z", 6, 1, 2), Entry{ID: "k", Deleted: true, TimeMs: 6, Counter: 1, Writer: w(2)}},
		{"otherwise the greater value wins", e("k", "a", 6, 1, 2), e("k", "b", 6, 1, 2)},
		{"a longer value, the same before, wins", e("k", "a", 6, 1, 2), e("k", "a\x00", 6, 1, 2)},
	} {
		v.Order = append(v.Order, struct {
			Why    string `json:"why"`
			Lower  string `json:"lower"`
			Higher string `json:"higher"`
		}{o.why, enc(o.lower), enc(o.higher)})
	}
	x := NewIndex(collection)
	st := x.Stage()
	now := time.UnixMilli(vectorNow)
	for _, id := range []string{"a", "b", "theme", "volume", "device/1/name", "z", "é", "z "} {
		en := e(id, "value of "+id, vectorNow, 0, 1)
		st.Merge(en, now, testLimits, true)
		v.Digests.Entries = append(v.Digests.Entries, enc(en))
	}
	st.Commit()
	for _, d := range x.Digests() {
		v.Digests.Buckets = append(v.Digests.Buckets, hex.EncodeToString(d[:]))
	}
	l := testLimits
	l.MaxEntries, l.MaxBytes = 3, 40
	v.Merge.Limits.MaxEntries, v.Merge.Limits.MaxBytes = l.MaxEntries, l.MaxBytes
	m := NewIndex(collection)
	retention := uint64(testLimits.Retention.Milliseconds())
	skew := uint64(testLimits.MaxSkew.Milliseconds())
	for _, s := range []struct {
		why string
		e   Entry
	}{
		{"a first write", e("a", "1", vectorNow, 0, 1)},
		{"the same write again", e("a", "1", vectorNow, 0, 1)},
		{"an earlier write", e("a", "0", vectorNow-1, 0, 9)},
		{"a later write", e("a", "2", vectorNow, 1, 1)},
		{"a write MaxSkew ahead", e("b", "1", vectorNow+skew, 0, 1)},
		{"a write further ahead", e("c", "1", vectorNow+skew+1, 0, 1)},
		{"a deletion Retention old", Entry{ID: "d", Deleted: true, TimeMs: vectorNow - retention, Writer: w(1)}},
		{"a deletion older", Entry{ID: "e", Deleted: true, TimeMs: vectorNow - retention - 1, Writer: w(1)}},
		{"a write past MaxEntries", e("f", "1", vectorNow, 0, 1)},
		{"a write past MaxBytes", e("a", strings.Repeat("x", 38), vectorNow, 2, 1)},
		{"a write up to MaxBytes", e("a", strings.Repeat("x", 36), vectorNow, 2, 1)},
		{"a write with a value past MaxValue", e("b", strings.Repeat("x", 16<<10+1), vectorNow, 2, 1)},
	} {
		st := m.Stage()
		out := st.Merge(s.e, now, l, true)
		st.Commit()
		v.Merge.Steps = append(v.Merge.Steps, vectorStep{Why: s.why, Hex: enc(s.e), Outcome: []string{"applied", "lost", "ahead", "lapsed", "full", "invalid"}[out]})
	}
	for _, en := range m.Entries() {
		v.Merge.IDs = append(v.Merge.IDs, enc(en))
	}
	for _, c := range []struct {
		why     string
		entries []Entry
	}{
		{"none held: now", nil},
		{"all earlier: now", []Entry{e("a", "", vectorNow-5, 9, 1)}},
		{"one at now: its counter and one", []Entry{e("a", "", vectorNow, 4, 1), e("b", "", vectorNow, 2, 1)}},
		{"one ahead: its time, its counter and one", []Entry{e("a", "", vectorNow+10, 0, 1)}},
		{"a full counter: the next millisecond", []Entry{e("a", "", vectorNow, ^uint32(0), 1)}},
	} {
		x := NewIndex(collection)
		n := vectorNext{Why: c.why, Entries: []string{}}
		for _, en := range c.entries {
			x.Set(en)
			n.Entries = append(n.Entries, enc(en))
		}
		n.TimeMs, n.Counter = x.Stage().Next(now)
		v.Next = append(v.Next, n)
	}
	ids := []string{"z", "é", "Z", "a", "日本", "a b", " ", "~", "ab"}
	slices.Sort(ids) // Go strings sort by their bytes.
	v.UnicodeOrder = ids
	return v
}

func TestSharedVectors(t *testing.T) {
	want, err := json.MarshalIndent(generate(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if *update {
		if err := os.MkdirAll("../../../testdata/vectors/state", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vectorsPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("shared state vectors are stale: go test ./internal/stateshared -update")
	}
	var v vectors
	if err := json.Unmarshal(got, &v); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Entries {
		b, _ := hex.DecodeString(c.Hex)
		if _, ok := decode(b, testLimits); ok != c.Valid {
			t.Errorf("%s: valid %v", c.Why, ok)
		}
	}
	for _, o := range v.Order {
		lb, _ := hex.DecodeString(o.Lower)
		hb, _ := hex.DecodeString(o.Higher)
		lo, _ := decode(lb, testLimits)
		hi, _ := decode(hb, testLimits)
		if Compare(lo, hi) >= 0 || Compare(hi, lo) <= 0 {
			t.Errorf("%s: not ordered", o.Why)
		}
	}
}

// The cached digests are those worked out from scratch, through every
// kind of change.
func TestDigestsFollowChanges(t *testing.T) {
	x := NewIndex(collection)
	scratch := func() [Buckets][32]byte {
		var hashes [Buckets][]byte
		for _, en := range x.Entries() {
			h := Hash(collection, en)
			b := Bucket(collection, en.ID)
			hashes[b] = append(hashes[b], h[:]...)
		}
		var out [Buckets][32]byte
		for i := range out {
			out[i] = sha256.Sum256(hashes[i])
		}
		return out
	}
	check := func(why string) {
		if x.Digests() != scratch() {
			t.Fatalf("%s: cached digests differ", why)
		}
	}
	check("empty")
	for i := range 40 {
		x.Set(e(string(rune('a'+i%26))+"x", "v", vectorNow, uint32(i), 1))
		check("set")
	}
	x.Remove("bx")
	check("removed")
	x.Set(Entry{ID: "cx", Deleted: true, TimeMs: vectorNow + 1, Writer: w(1)})
	check("deleted")
}

// A staged merge changes nothing until committed, and sees its own
// writes, counting them against the limits.
func TestStagedMergesApart(t *testing.T) {
	x := NewIndex(collection)
	now := time.UnixMilli(vectorNow)
	l := testLimits
	l.MaxEntries = 2
	st := x.Stage()
	if st.Merge(e("a", "1", vectorNow, 0, 1), now, l, true) != Applied || st.Merge(e("b", "1", vectorNow, 0, 1), now, l, true) != Applied {
		t.Fatal("not applied")
	}
	if x.Len() != 0 {
		t.Fatal("staging changed the index")
	}
	if st.Merge(e("c", "1", vectorNow, 0, 1), now, l, true) != Full {
		t.Fatal("staged writes not counted")
	}
	if tm, c := st.Next(now); tm != vectorNow || c != 1 {
		t.Fatalf("next %d %d", tm, c)
	}
	st.Commit()
	if x.Len() != 2 || x.Bytes() != 4 {
		t.Fatalf("committed %d %d", x.Len(), x.Bytes())
	}
	if ids := x.Lapsed(now.Add(l.Retention+time.Hour), l); len(ids) != 0 {
		t.Fatal("values lapsed")
	}
	x.Set(Entry{ID: "a", Deleted: true, TimeMs: vectorNow, Writer: w(1)})
	if ids := x.Lapsed(now.Add(l.Retention+time.Millisecond), l); len(ids) != 1 || ids[0] != "a" {
		t.Fatalf("lapsed %v", ids)
	}
}
