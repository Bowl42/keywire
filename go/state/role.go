package state

import (
	"context"
	"errors"
	"fmt"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/internal/stateshared"
)

var errFeedEnded = errors.New("keywire: the role feed ended")

// allowed reports whether role rs lets this device hold d's replica as
// validated at generation g: an owner (admitted) since no later than g.
func allowed(d *collDecl, rs keywire.RoleState, g uint64) bool {
	if d.Participants == Owners {
		return rs.Role == keywire.RoleOwner && rs.OwnerSince != 0 && rs.OwnerSince <= g
	}
	// A service takes part as a member does.
	return rs.Role != keywire.RoleNone && rs.AdmittedSince != 0 && rs.AdmittedSince <= g
}

// openShared opens every closed shared collection the role allows, having
// discarded every one it forbids: it notes the feed's generation, loads
// while they stay closed, and opens them only if the generation is still
// that one, else starts again (spec/state.md, 2.6).
func (s *State) openShared(ctx context.Context) error {
	for {
		s.mu.Lock()
		feed := s.feed
		s.mu.Unlock()
		rs := feed.State()
		if rs.Closed {
			return errFeedEnded
		}
		g := rs.Generation
		// What the store holds of a closed collection was validated at its
		// gen: past the role now, it is discarded, even if the role allows
		// the collection again (owner → member → owner).
		var discard, load []string
		s.mu.Lock()
		for _, name := range s.names {
			sc := s.shared[name]
			if sc.open {
				continue
			}
			if !allowed(sc.decl, rs, sc.gen) {
				discard = append(discard, name)
			}
			if allowed(sc.decl, rs, g) {
				load = append(load, name)
			}
		}
		s.mu.Unlock()
		if err := s.discardHeld(ctx, discard); err != nil {
			return err
		}
		s.mu.Lock()
		for _, name := range discard {
			sc := s.shared[name]
			sc.gen = g
			if !allowed(sc.decl, rs, g) {
				sc.err = ErrForbidden
			}
		}
		s.mu.Unlock()
		loaded := make(map[string]*stateshared.Index, len(load))
		for _, name := range load {
			x, err := s.load(ctx, s.shared[name].decl)
			if err != nil {
				return err
			}
			loaded[name] = x
		}
		s.update.Lock()
		s.mu.Lock()
		if err := s.stoppedLocked(); err != nil {
			s.mu.Unlock()
			s.update.Unlock()
			return err
		}
		now := feed.State()
		if now.Closed {
			s.mu.Unlock()
			s.update.Unlock()
			return errFeedEnded
		}
		if now.Generation != g {
			s.mu.Unlock()
			s.update.Unlock()
			continue
		}
		keys := make([]string, 0, len(loaded))
		for name, x := range loaded {
			sc := s.shared[name]
			sc.index, sc.open, sc.err, sc.gen, sc.synced = x, true, nil, g, rs.Role == keywire.RoleOwner
			keys = append(keys, rowsKey(name))
		}
		s.mu.Unlock()
		s.update.Unlock()
		s.notify(keys...)
		return nil
	}
}

// discardHeld discards each of collections that holds any row.
func (s *State) discardHeld(ctx context.Context, collections []string) error {
	var held []string
	for _, name := range collections {
		page, err := s.store.ReadRows(ctx, name, 0, 1, 1)
		if err != nil {
			return err
		}
		if len(page.Rows) > 0 {
			held = append(held, name)
		}
	}
	if len(held) == 0 {
		return nil
	}
	s.update.Lock()
	err := s.store.Update(ctx, func(tx StoreTx) error {
		for _, name := range held {
			if err := tx.Discard(name); err != nil {
				return err
			}
		}
		return nil
	})
	s.update.Unlock()
	if err != nil {
		return err
	}
	keys := make([]string, len(held))
	for i, name := range held {
		keys[i] = rowsKey(name)
	}
	s.notify(keys...)
	return nil
}

// load reads d's rows from the store into an index, refusing them past
// the collection's limits before holding more.
func (s *State) load(ctx context.Context, d *collDecl) (*stateshared.Index, error) {
	x := stateshared.NewIndex(d.Name)
	l := d.limits
	var after uint64
	for {
		page, err := s.store.ReadRows(ctx, d.Name, after, s.limits.PageEntries, s.limits.PageBytes)
		if err != nil {
			return nil, err
		}
		for _, r := range page.Rows {
			e := sharedEntry(r)
			if !e.Valid(l) {
				return nil, fmt.Errorf("keywire: the store holds a row of %q its limits refuse", d.Name)
			}
			if _, ok := x.Get(e.ID); !ok && x.Len()+1 > l.MaxEntries || x.Bytes()+e.Size() > l.MaxBytes {
				return nil, fmt.Errorf("%w: the store holds more of %q than its limits allow", ErrFull, d.Name)
			}
			x.Set(e)
			after = r.Version
		}
		if !page.More {
			return x, nil
		}
	}
}

// followRole applies every change of this device's role after generation
// gen, until the feed ends, which stops the State.
func (s *State) followRole(gen uint64) {
	defer s.wg.Done()
	s.mu.Lock()
	feed := s.feed
	s.mu.Unlock()
	for {
		select {
		case _, ok := <-feed.Changed():
			if !ok {
				s.stop(errFeedEnded)
				return
			}
			// Whom the roster admits changed, or this device's own role:
			// every open stream is checked again before it sends more.
			rs := feed.State()
			s.raise(rs.Roster, rs.Generation != gen)
			gen = rs.Generation
			if err := s.applyRole(); err != nil {
				s.stop(err)
				return
			}
		case <-s.ctx.Done():
			return
		}
	}
}

// applyRole closes at once every open shared collection the role no
// longer allows, then, holding the update lock, discards it; and opens
// those it now allows. A failed discard stops the State.
func (s *State) applyRole() error {
	rs := s.role()
	if rs.Closed {
		return errFeedEnded
	}
	var lost []string
	s.mu.Lock()
	for _, name := range s.names {
		sc := s.shared[name]
		if !sc.open {
			continue
		}
		if allowed(sc.decl, rs, sc.gen) {
			sc.gen = rs.Generation
			continue
		}
		sc.open, sc.err, sc.index, sc.synced = false, ErrForbidden, nil, false
		lost = append(lost, name)
	}
	s.mu.Unlock()
	if len(lost) > 0 {
		keys := make([]string, len(lost))
		for i, name := range lost {
			keys[i] = rowsKey(name)
		}
		s.notify(keys...)
		s.update.Lock()
		err := s.store.Update(s.ctx, func(tx StoreTx) error {
			for _, name := range lost {
				if err := tx.Discard(name); err != nil {
					return err
				}
			}
			return nil
		})
		s.update.Unlock()
		if err != nil {
			return err
		}
		s.mu.Lock()
		for _, name := range lost {
			s.shared[name].gen = rs.Generation
		}
		s.mu.Unlock()
		s.notify(keys...)
	}
	return s.openShared(s.ctx)
}
