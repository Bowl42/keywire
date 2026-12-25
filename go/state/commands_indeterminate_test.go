package state

import (
	"context"
	"errors"
	"fmt"
	"testing"

	keywire "github.com/openvandra/keywire/go"
)

// terminalRollbackStore models a rollback failure wrapping the callback's
// expected control-flow error. The terminal store error must win.
type terminalRollbackStore struct {
	Store
	armed bool
}

func (s *terminalRollbackStore) Update(ctx context.Context, fn func(StoreTx) error) error {
	err := s.Store.Update(ctx, fn)
	if s.armed && err != nil {
		return fmt.Errorf("%w: %w", ErrIndeterminate, err)
	}
	return err
}

func TestCommandTerminalFailurePrecedesControlOutcome(t *testing.T) {
	for _, replay := range []bool{true, false} {
		t.Run(fmt.Sprintf("replay=%v", replay), func(t *testing.T) {
			store := &terminalRollbackStore{Store: memStore(t)}
			s := openState(t, Options{Store: store})
			calls := 0
			must(s.Handle("run", func(context.Context, Call) error { calls++; return nil }, Members))
			id := newID()
			if replay {
				if _, err := s.command(t.Context(), keywire.Peer{}, Members, id, "run", nil); err != nil {
					t.Fatal(err)
				}
			} else {
				s.cmd.stored = s.limits.MaxOutcomes
			}
			store.armed = true
			if _, err := s.command(t.Context(), keywire.Peer{}, Members, id, "run", nil); !errors.Is(err, errIndeterminate) {
				t.Fatalf("terminal rollback answered %v, want indeterminate", err)
			}
			wantCalls := 0
			if replay {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("handler ran %d times, want %d", calls, wantCalls)
			}
		})
	}
}
