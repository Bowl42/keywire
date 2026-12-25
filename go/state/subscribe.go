package state

import (
	"context"
	"errors"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/stateshared"
)

// follower turns pages of one collection into a subscription's batches
// (spec/state.md, 2.2). It keeps no queue: woken, it reads the latest
// rows, so a slow reader skips intermediate versions.
type follower struct {
	s    *State
	d    *collDecl
	name string
	// peer, if set, reads through the collection's View.
	peer *keywire.Peer

	has   bool
	epoch [16]byte
	after uint64
	// A reset in progress: from the epoch and floor of its first page.
	resetting  bool
	needReset  bool
	resetEpoch [16]byte
	resetFloor uint64
	syncedSent bool
	toldClosed bool
	// closed, if set, is closed when a local subscription ends.
	closed <-chan struct{}
}

// follower follows name; through d's View for peer, if both are set.
func (s *State) follower(d *collDecl, name string, from *Cursor, peer *keywire.Peer) *follower {
	f := &follower{s: s, d: d, name: name}
	if d.View != nil {
		f.peer = peer
	}
	if from != nil {
		f.has, f.epoch, f.after = true, from.Epoch, from.Seq
	}
	return f
}

func (f *follower) wake() (<-chan struct{}, func()) {
	if f.peer != nil {
		return f.s.viewWake(), noRelease
	}
	return f.s.wakeKey(rowsKey(f.name))
}

func (f *follower) read(ctx context.Context) (Page, error) {
	s, l := f.s, f.s.limits
	if f.peer != nil {
		page, err := f.d.View.ViewRows(ctx, *f.peer, f.name, f.after, l.PageEntries, l.PageBytes)
		if err != nil {
			return Page{}, err
		}
		return page, s.checkPage(page, f.after)
	}
	return s.readRows(ctx, f.d, f.name, f.after, l.PageEntries, l.PageBytes)
}

// errBadPage is a page a source returned that breaks the store's rules.
var errBadPage = errors.New("keywire: a state row source returned a page breaking its bounds")

// checkPage checks a page a source returned against the store's rules.
func (s *State) checkPage(p Page, after uint64) error {
	l := s.limits
	if len(p.Rows) > l.PageEntries || p.Floor > p.Head {
		return errBadPage
	}
	size, last := 0, after
	for i, r := range p.Rows {
		if r.Version <= last || r.Version > p.Head || !stateshared.ValidName(r.ID, l.MaxName) || len(r.Data) > l.MaxValue || r.Deleted && len(r.Data) > 0 {
			return errBadPage
		}
		if size += len(r.ID) + len(r.Data); i > 0 && size > l.PageBytes {
			return errBadPage
		}
		last = r.Version
	}
	if p.More && len(p.Rows) == 0 {
		return errBadPage
	}
	return nil
}

// next returns the next batch to send.
func (f *follower) next(ctx context.Context) (Batch, error) {
	for {
		b, done, err := f.step(ctx)
		if done || err != nil {
			return b, err
		}
	}
}

// step reads once and returns a batch to send, or waits for the next
// change and returns not done.
func (f *follower) step(ctx context.Context) (Batch, bool, error) {
	s := f.s
	if err := s.stopped(); err != nil {
		return Batch{}, true, err
	}
	select {
	case <-f.closed:
		return Batch{}, true, ErrClosed
	default:
	}
	ch, release := f.wake()
	defer release()
	// A shared collection closed by a role loss, before or during the
	// read: its rows are gone, which the reader is told once.
	closedNow := func(err error) bool {
		if f.d.Mode == Shared && errors.Is(err, ErrForbidden) && !f.toldClosed {
			f.toldClosed = true
			return true
		}
		return false
	}
	if f.d.Mode == Shared {
		if err := s.sharedOpen(f.name); err != nil {
			if closedNow(err) {
				return Batch{Reset: true}, true, nil
			}
			return Batch{}, true, err
		}
	}
	page, err := f.read(ctx)
	if err != nil {
		if closedNow(err) {
			return Batch{Reset: true}, true, nil
		}
		return Batch{}, true, err
	}
	if !f.resetting {
		if !f.has || page.Epoch != f.epoch || f.after < page.Floor || f.after > page.Head {
			f.resetting, f.needReset, f.syncedSent = true, true, false
			f.resetEpoch, f.resetFloor = page.Epoch, page.Floor
			if f.after != 0 {
				// Read again from the start, as the reset's first page.
				f.has, f.after = false, 0
				f.resetting = false
				return Batch{}, false, nil
			}
		}
	} else if page.Epoch != f.resetEpoch || page.Floor > max(f.resetFloor, f.after) {
		// A row sent earlier in the reset may have been deleted and
		// its tombstone compacted since: only a restart tells.
		f.resetting, f.has, f.after = false, false, 0
		return Batch{}, false, nil
	}
	b := Batch{Reset: f.needReset, Rows: page.Rows, Cursor: Cursor{Epoch: page.Epoch, Seq: page.Head}, more: page.More}
	if page.More {
		b.Cursor.Seq = page.Rows[len(page.Rows)-1].Version
	}
	b.Synced = !page.More && f.collectionSynced()
	f.has, f.epoch, f.after, f.needReset = true, page.Epoch, b.Cursor.Seq, false
	emit := b.Reset || len(b.Rows) > 0 || b.Synced && !f.syncedSent
	if b.Synced {
		f.syncedSent, f.resetting = true, false
	}
	if emit {
		return b, true, nil
	}
	if page.More {
		return Batch{}, false, nil
	}
	select {
	case <-ch:
		return Batch{}, false, nil
	case <-f.closed:
		return Batch{}, true, ErrClosed
	case <-ctx.Done():
		return Batch{}, true, ctx.Err()
	}
}

// collectionSynced reports whether a shared collection has synced: an
// owned one always has.
func (f *follower) collectionSynced() bool {
	if f.d.Mode != Shared {
		return true
	}
	s := f.s
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shared[f.name].synced
}
