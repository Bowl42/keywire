package state

import (
	"errors"
	"testing"
)

// A MemStore past its limits fails ErrFull and keeps nothing.
func TestMemStoreBounded(t *testing.T) {
	s, _ := NewMemStore(MemLimits{Rows: 2, Bytes: 10, Collections: 2})
	ctx := t.Context()
	put := func(c string, rows ...Row) error {
		return s.Update(ctx, func(tx StoreTx) error {
			for _, r := range rows {
				if _, err := tx.Put(c, r); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := put("a", Row{ID: "1", Data: []byte("x")}, Row{ID: "2"}, Row{ID: "3"}); !errors.Is(err, ErrFull) {
		t.Fatalf("rows: %v", err)
	}
	if err := put("a", Row{ID: "1", Data: []byte("0123456789")}); !errors.Is(err, ErrFull) {
		t.Fatalf("bytes: %v", err)
	}
	if err := put("a", Row{ID: "1"}); err != nil {
		t.Fatal(err)
	}
	if err := put("b", Row{ID: "1"}); err != nil {
		t.Fatal(err)
	}
	if err := put("c", Row{ID: "x"}); !errors.Is(err, ErrFull) {
		t.Fatalf("collections: %v", err)
	}
	if p, _ := s.ReadRows(ctx, "a", 0, 10, 100); len(p.Rows) != 1 || p.Head != 2 {
		t.Fatalf("kept %+v", p)
	}
	if _, err := NewMemStore(MemLimits{Rows: -1}); err == nil {
		t.Fatal("negative limits taken")
	}
}
