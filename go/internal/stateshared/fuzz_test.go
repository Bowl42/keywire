package stateshared

import (
	"bytes"
	"testing"
	"time"
)

// entriesOf reads fuzz input as entries: 5 bytes each, of a small id
// space, near vectorNow, by three writers.
func entriesOf(data []byte) []Entry {
	var out []Entry
	for len(data) >= 5 {
		b := data[:5]
		data = data[5:]
		e := Entry{
			ID:      string(rune('a' + b[0]%6)),
			Deleted: b[1]&1 == 1,
			TimeMs:  vectorNow - 1000 + uint64(b[2]%8)*500,
			Counter: uint32(b[3] % 3),
			Writer:  w(1 + b[4]%3),
		}
		if b[1]&2 == 2 {
			// Ahead of now past MaxSkew, or a lapsed deletion.
			e.TimeMs = vectorNow + uint64(2*time.Hour/time.Millisecond)
		}
		if !e.Deleted {
			e.Value = []byte{b[1] >> 2}
		}
		out = append(out, e)
	}
	return out
}

// FuzzMerge checks that merging the same entries in any order and any
// batching converges: one index, the same digests, each id holding the
// greatest write it was given that the limits take.
func FuzzMerge(f *testing.F) {
	f.Add([]byte{0, 0, 1, 0, 0, 0, 0, 2, 0, 1, 1, 1, 3, 1, 2})
	f.Add(bytes.Repeat([]byte{5, 2, 7, 2, 2}, 6))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries := entriesOf(data)
		if len(entries) > 200 {
			return
		}
		now := time.UnixMilli(int64(vectorNow))
		l := testLimits
		// In order, one stage.
		a := NewIndex(collection)
		st := a.Stage()
		for _, e := range entries {
			st.Merge(e, now, l, true)
		}
		st.Commit()
		// Reversed, one stage per entry.
		b := NewIndex(collection)
		for i := len(entries) - 1; i >= 0; i-- {
			st := b.Stage()
			st.Merge(entries[i], now, l, true)
			st.Commit()
		}
		// Twice over, odd ones first.
		c := NewIndex(collection)
		st = c.Stage()
		for _, pass := range []int{1, 0, 1, 0} {
			for i := pass; i < len(entries); i += 2 {
				st.Merge(entries[i], now, l, true)
			}
		}
		st.Commit()
		want := map[string]Entry{}
		for _, e := range entries {
			if !e.Valid(l) || e.TimeMs > uint64(now.Add(l.MaxSkew).UnixMilli()) || e.Lapsed(now, l) {
				continue
			}
			if cur, ok := want[e.ID]; !ok || Compare(e, cur) > 0 {
				want[e.ID] = e
			}
		}
		size := 0
		for _, e := range want {
			size += e.Size()
		}
		for name, x := range map[string]*Index{"in order": a, "reversed": b, "interleaved": c} {
			if x.Len() != len(want) || x.Bytes() != size {
				t.Fatalf("%s: %d entries, %d bytes; want %d, %d", name, x.Len(), x.Bytes(), len(want), size)
			}
			for id, e := range want {
				got, ok := x.Get(id)
				if !ok || Compare(got, e) != 0 || !bytes.Equal(got.Value, e.Value) {
					t.Fatalf("%s: %q holds %+v, want %+v", name, id, got, e)
				}
			}
			if x.Digests() != a.Digests() {
				t.Fatalf("%s: digests differ", name)
			}
			if d := x.Differing(a.Digests()); len(d) != 0 {
				t.Fatalf("%s: %d entries differ from equal digests", name, len(d))
			}
		}
	})
}
