package sqlitestore

import (
	"fmt"
	"testing"

	"github.com/openvandra/keywire/go/state"
)

// BenchmarkGet1000InOneUpdate reads 1000 rows by id inside one Update, as
// a command handler reading many rows does.
func BenchmarkGet1000InOneUpdate(b *testing.B) {
	s, _ := newStore(b)
	const n = 1000
	ids := make([]string, n)
	if err := s.Update(b.Context(), func(tx state.StoreTx) error {
		for i := range ids {
			ids[i] = fmt.Sprintf("row-%04d", i)
			if _, err := tx.Put("c", state.Row{ID: ids[i], Data: []byte("some data of a row")}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := s.Update(b.Context(), func(tx state.StoreTx) error {
			for _, id := range ids {
				if _, ok, err := tx.Get("c", id); err != nil || !ok {
					return fmt.Errorf("get %s: %v %v", id, ok, err)
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkPut1000InOneUpdate writes 1000 rows inside one Update.
func BenchmarkPut1000InOneUpdate(b *testing.B) {
	s, _ := newStore(b)
	ids := make([]string, 1000)
	for i := range ids {
		ids[i] = fmt.Sprintf("row-%04d", i)
	}
	data := []byte("some data of a row")
	b.ReportAllocs()
	for b.Loop() {
		if err := s.Update(b.Context(), func(tx state.StoreTx) error {
			for _, id := range ids {
				if _, err := tx.Put("c", state.Row{ID: id, Data: data}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
}
