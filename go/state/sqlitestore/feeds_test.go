package sqlitestore

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/openvandra/keywire/go/state"
)

// A feed counts as a collection and each entry as a row of its data's
// bytes, exactly: appends past a limit fail ErrFull, and trimming or
// dropping gives the room back.
func TestFeedsCountTowardLimits(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	s := openStore(t, db, Limits{Rows: 4, Bytes: 1100, Collections: 2})
	appendN := func(feed string, n int, size int) error {
		return s.Update(t.Context(), func(tx state.StoreTx) error {
			for range n {
				if _, err := tx.(state.FeedStoreTx).AppendFeed(feed, make([]byte, size), 1); err != nil {
					return err
				}
			}
			return nil
		})
	}
	if err := appendN("a", 3, 10); err != nil {
		t.Fatal(err)
	}
	u, err := s.Usage(t.Context())
	if err != nil || u.Used != (Limits{Rows: 3, Bytes: 30, Collections: 1}) {
		t.Fatalf("usage %+v %v", u, err)
	}
	if err := appendN("a", 2, 1); !errors.Is(err, state.ErrFull) {
		t.Fatalf("past Rows: %v", err)
	}
	if err := appendN("b", 1, 1071); !errors.Is(err, state.ErrFull) {
		t.Fatalf("past Bytes: %v", err)
	}
	if err := appendN("b", 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := appendN("c", 1, 0); !errors.Is(err, state.ErrFull) {
		t.Fatalf("past Collections: %v", err)
	}
	if err := s.Update(t.Context(), func(tx state.StoreTx) error {
		f := tx.(state.FeedStoreTx)
		if _, err := f.TrimFeed("a", 3, 0); err != nil {
			return err
		}
		return f.DropFeed("b")
	}); err != nil {
		t.Fatal(err)
	}
	if u, err = s.Usage(t.Context()); err != nil || u.Used != (Limits{Rows: 1, Bytes: 10, Collections: 1}) {
		t.Fatalf("usage after trim and drop %+v %v", u, err)
	}
	// The counts hold across reopening.
	s = openStore(t, db, Limits{Rows: 4, Bytes: 1100, Collections: 2})
	if u, err = s.Usage(t.Context()); err != nil || u.Used != (Limits{Rows: 1, Bytes: 10, Collections: 1}) {
		t.Fatalf("usage after reopening %+v %v", u, err)
	}
}
