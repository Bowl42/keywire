package sqlitestore

import (
	"context"
	"errors"
	"time"

	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/state"
)

type updateObservation struct {
	started     time.Time
	phases      [5]time.Duration
	action      string
	callbackErr error
	rolledBack  bool
}

func (o *updateObservation) startPhase()     { o.started = time.Now() }
func (o *updateObservation) stopPhase(i int) { o.phases[i] = time.Since(o.started) }

func readEnd(err error) observe.End {
	e := observe.End{Class: observe.ClassError, Err: err}
	switch {
	case err == nil:
		e.Class = observe.ClassOK
	case errors.Is(err, errClosed):
		e.Class = observe.ClassClosed
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		e.Class = observe.ClassCanceled
		e.Attrs = []observe.Attr{observe.MS("cause", "caller")}
	}
	return e
}

// Update runs fn in one IMMEDIATE transaction on a connection of its own.
func (s *Store) Update(ctx context.Context, fn func(state.StoreTx) error) error {
	if s.observer == nil {
		return s.update(ctx, fn, nil)
	}
	return s.observedUpdate(ctx, fn)
}

func (s *Store) observedUpdate(ctx context.Context, fn func(state.StoreTx) error) (err error) {
	ctx, end := s.observer.Start(ctx, observe.Op{Name: "store.update"})
	var o updateObservation
	completed := false
	defer func() {
		e := readEnd(err)
		switch {
		case !completed:
			e.Class = observe.ClassError
			e.Detail = "panic"
		case errors.Is(err, state.ErrIndeterminate):
			e.Class = observe.ClassUnknown
		case o.rolledBack && o.callbackErr != nil:
			if class, ok := observe.ClassOf(o.callbackErr); ok {
				e.Class = class
			} else if e.Class == observe.ClassError && s.busy != nil && s.busy(err) {
				e.Class = observe.ClassBusy
			}
		case e.Class == observe.ClassError && s.busy != nil && s.busy(err):
			e.Class = observe.ClassBusy
		}
		if e.Class != observe.ClassCanceled {
			e.Attrs = nil
		} else if len(e.Attrs) == 0 {
			e.Attrs = []observe.Attr{observe.MS("cause", "caller")}
		}
		if e.Class == observe.ClassOK {
			e.Err = nil
		}
		e.Attrs = append(e.Attrs,
			observe.D("write_wait", o.phases[0]), observe.D("pool_wait", o.phases[1]),
			observe.D("begin", o.phases[2]), observe.D("run", o.phases[3]), observe.D("finish", o.phases[4]))
		if o.action != "" {
			e.Attrs = append(e.Attrs, observe.MS("action", o.action))
		}
		end(e)
	}()
	err = s.update(ctx, fn, &o)
	completed = true
	return err
}

// ReadRows reads a bounded page from a committed snapshot.
func (s *Store) ReadRows(ctx context.Context, collection string, after uint64, limit, maxBytes int) (page state.Page, err error) {
	if s.observer != nil {
		var end observe.EndFunc
		ctx, end = s.observer.Start(ctx, observe.Op{Name: "store.read", Attrs: []observe.Attr{observe.MS("op", "rows")}})
		defer func() {
			e := readEnd(err)
			e.Attrs = append(e.Attrs, observe.I("returned", int64(len(page.Rows))))
			end(e)
		}()
	}
	return s.readRows(ctx, collection, after, limit, maxBytes)
}

// Outcome reads a committed outcome.
func (s *Store) Outcome(ctx context.Context, key state.CommandKey) (state.Outcome, bool, error) {
	o, _, found, err := s.OutcomeResult(ctx, key)
	return o, found, err
}

// OutcomeResult reads a committed outcome and its result.
func (s *Store) OutcomeResult(ctx context.Context, key state.CommandKey) (out state.Outcome, result []byte, found bool, err error) {
	if s.observer != nil {
		var end observe.EndFunc
		ctx, end = s.observer.Start(ctx, observe.Op{Name: "store.read", Attrs: []observe.Attr{observe.MS("op", "outcome")}})
		defer func() { end(readEnd(err)) }()
	}
	return s.outcome(ctx, key)
}

// Usage returns the committed usage against the store's limits.
func (s *Store) Usage(ctx context.Context) (usage Usage, err error) {
	if s.observer != nil {
		var end observe.EndFunc
		ctx, end = s.observer.Start(ctx, observe.Op{Name: "store.read", Attrs: []observe.Attr{observe.MS("op", "usage")}})
		defer func() { end(readEnd(err)) }()
	}
	return s.usage(ctx)
}
