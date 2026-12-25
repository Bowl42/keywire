package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/observe/observetest"
	"github.com/openvandra/keywire/go/state"
)

type classedError observe.Class

func (e classedError) Error() string        { return "private callback error" }
func (e classedError) Class() observe.Class { return observe.Class(e) }

func recorder(t *testing.T) *observetest.Recorder {
	t.Helper()
	r := new(observetest.Recorder)
	t.Cleanup(func() {
		if p := r.Problems(false); len(p) != 0 {
			t.Errorf("observation problems: %v", p)
		}
		for _, s := range r.Spans("") {
			if s.End.Detail != "" && s.End.Detail != "panic" {
				t.Errorf("unexpected detail: %q", s.End.Detail)
			}
			for _, a := range append(append([]observe.Attr{}, s.Op.Attrs...), s.End.Attrs...) {
				switch a.Key {
				case "action":
					if !a.Metric || (a.Value.AsString() != "commit" && a.Value.AsString() != "rollback") {
						t.Errorf("invalid action: %+v", a)
					}
				case "op":
					if !a.Metric || (a.Value.AsString() != "rows" && a.Value.AsString() != "outcome" && a.Value.AsString() != "usage") {
						t.Errorf("invalid op: %+v", a)
					}
				case "cause":
					if !a.Metric || a.Value.AsString() != "caller" {
						t.Errorf("invalid cause: %+v", a)
					}
				case "write_wait", "pool_wait", "begin", "run", "finish":
					if a.Metric || a.Value.Kind() != observe.KindDuration {
						t.Errorf("invalid phase: %+v", a)
					}
				case "returned":
					if a.Metric || a.Value.Kind() != observe.KindInt {
						t.Errorf("invalid returned: %+v", a)
					}
				default:
					t.Errorf("unexpected attribute: %+v", a)
				}
			}
		}
	})
	return r
}

func TestObserveUpdateClasses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		callback error
		terminal string
		class    observe.Class
		action   string
		setup    string
	}{
		{name: "commit", class: observe.ClassOK, action: "commit"},
		{name: "rollback", callback: errors.New("private value"), class: observe.ClassError, action: "rollback"},
		{name: "replay", callback: classedError(observe.ClassOK), class: observe.ClassOK, action: "rollback"},
		{name: "capacity", callback: classedError(observe.ClassBusy), class: observe.ClassBusy, action: "rollback"},
		{name: "rejected", callback: fmt.Errorf("wrapped: %w", classedError(observe.ClassRejected)), class: observe.ClassRejected, action: "rollback"},
		{name: "invalid class", callback: classedError(255), class: observe.ClassError, action: "rollback"},
		{name: "commit failure", terminal: "COMMIT", class: observe.ClassUnknown, action: "commit"},
		{name: "rollback failure", callback: classedError(observe.ClassOK), terminal: "ROLLBACK", class: observe.ClassUnknown, action: "rollback"},
		{name: "canceled", setup: "canceled", class: observe.ClassCanceled},
		{name: "deadline", setup: "deadline", class: observe.ClassCanceled},
		{name: "closed", setup: "closed", class: observe.ClassClosed},
		{name: "broken", setup: "broken", class: observe.ClassUnknown},
		{name: "callback canceled", callback: context.Canceled, class: observe.ClassCanceled, action: "rollback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t)
			r := recorder(t)
			s.observer = r
			ctx, parentEnd := r.Start(t.Context(), observe.Op{Name: "caller"})
			defer parentEnd(observe.End{Class: observe.ClassOK})
			switch tc.setup {
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "deadline":
				var cancel context.CancelFunc
				ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
				defer cancel()
			case "closed":
				_ = s.Close()
			case "broken":
				s.broken = true
			}
			if tc.terminal != "" {
				s.hooks.end = func(ctx context.Context, c *sql.Conn, stmt string) error {
					if stmt == tc.terminal {
						return classedError(observe.ClassOK)
					}
					return defaultHooks.end(ctx, c, stmt)
				}
			}
			_ = s.Update(ctx, func(state.StoreTx) error { return tc.callback })
			spans := r.Spans("store.update")
			if len(spans) != 1 {
				t.Fatalf("spans: %d", len(spans))
			}
			span := spans[0]
			if span.Parent != r.Spans("caller")[0] {
				t.Error("lost caller parent")
			}
			if span.End.Class != tc.class {
				t.Errorf("class = %s, want %s", span.End.Class, tc.class)
			}
			if tc.class == observe.ClassOK && span.End.Err != nil {
				t.Errorf("ok has error: %v", span.End.Err)
			}
			action, exists := span.Attr("action")
			if action.AsString() != tc.action || exists != (tc.action != "") {
				t.Errorf("action = %q, present %t", action.AsString(), exists)
			}
			for _, key := range []string{"write_wait", "pool_wait", "begin", "run", "finish"} {
				if _, ok := span.Attr(key); !ok {
					t.Errorf("missing %s", key)
				}
			}
		})
	}
}

func TestObserveBusy(t *testing.T) {
	for _, classify := range []bool{false, true} {
		t.Run(fmt.Sprint(classify), func(t *testing.T) {
			s, db := newStore(t)
			r := recorder(t)
			s.observer = r
			// A real driver busy error must be classified only by the supplied function.
			if classify {
				s.busy = func(err error) bool {
					var coded interface{ Code() int }
					return errors.As(err, &coded) && coded.Code()&255 == 5
				}
			}
			c, err := db.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			if _, err = c.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = c.ExecContext(context.Background(), "ROLLBACK") }()
			other, err := db.Conn(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = other.ExecContext(t.Context(), "PRAGMA busy_timeout=1"); err != nil {
				t.Fatal(err)
			}
			_ = other.Close()
			err = s.Update(t.Context(), func(state.StoreTx) error { return nil })
			if err == nil {
				t.Fatal("expected busy")
			}
			span := r.Spans("store.update")[0]
			want := observe.ClassError
			if classify {
				want = observe.ClassBusy
			}
			if span.End.Class != want {
				t.Errorf("class=%s, want %s: %v", span.End.Class, want, err)
			}
			if _, ok := span.Attr("action"); ok {
				t.Error("action before BEGIN succeeded")
			}
		})
	}
}

func TestObserveRead(t *testing.T) {
	for _, op := range []string{"rows", "outcome", "usage"} {
		for _, mode := range []string{"ok", "canceled", "closed", "error"} {
			t.Run(op+"/"+mode, func(t *testing.T) {
				s, db := newStore(t)
				r := recorder(t)
				s.observer = r
				ctx, end := r.Start(t.Context(), observe.Op{Name: "caller"})
				defer end(observe.End{Class: observe.ClassOK})
				want := observe.ClassOK
				switch mode {
				case "canceled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
					want = observe.ClassCanceled
				case "closed":
					_ = s.Close()
					if op == "usage" {
						want = observe.ClassClosed
					}
				case "error":
					_ = db.Close()
					want = observe.ClassError
				}
				switch op {
				case "rows":
					_, _ = s.ReadRows(ctx, "private collection", 0, 5, 1024)
				case "outcome":
					_, _, _ = s.Outcome(ctx, state.CommandKey{})
				case "usage":
					_, _ = s.Usage(ctx)
				}
				spans := r.Spans("store.read")
				if len(spans) != 1 {
					t.Fatalf("spans=%d", len(spans))
				}
				span := spans[0]
				if span.End.Class != want {
					t.Errorf("class=%s, want %s", span.End.Class, want)
				}
				if span.Parent != r.Spans("caller")[0] {
					t.Error("lost parent")
				}
				v, _ := span.Attr("op")
				if v.AsString() != op {
					t.Errorf("op=%s", v.AsString())
				}
				v, present := span.Attr("returned")
				if present != (op == "rows") || v.AsInt() != 0 {
					t.Errorf("returned=%v, present=%t", v, present)
				}
			})
		}
	}
}

func TestObserveWaits(t *testing.T) {
	for _, phase := range []string{"write_wait", "pool_wait", "begin"} {
		t.Run(phase, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wait.db")
			db := openDB(t, path)
			s := openStore(t, db, Limits{})
			r := recorder(t)
			s.observer = r
			var release func()
			switch phase {
			case "write_wait":
				s.write.Lock()
				release = s.write.Unlock
			case "pool_wait":
				db.SetMaxOpenConns(2)
				a, err := db.Conn(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				b, err := db.Conn(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				release = func() { _ = a.Close(); _ = b.Close() }
			case "begin":
				other := openDB(t, path)
				c, err := other.Conn(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if _, err = c.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
					t.Fatal(err)
				}
				release = func() {
					_, err := c.ExecContext(context.Background(), "ROLLBACK")
					if err != nil {
						t.Error(err)
					}
					_ = c.Close()
				}
			}
			done := make(chan error, 1)
			go func() { done <- s.Update(t.Context(), func(state.StoreTx) error { return nil }) }()
			// Give the worker time to reach the blocked phase before releasing it.
			time.Sleep(80 * time.Millisecond)
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			span := r.Spans("store.update")[0]
			v, _ := span.Attr(phase)
			if v.AsDuration() < 50*time.Millisecond {
				t.Errorf("%s=%v", phase, v.AsDuration())
			}
			for _, other := range []string{"write_wait", "pool_wait", "begin"} {
				if other != phase {
					v, _ := span.Attr(other)
					if v.AsDuration() > 50*time.Millisecond {
						t.Errorf("wait attributed to %s: %v", other, v.AsDuration())
					}
				}
			}
		})
	}
}

func TestObserveNilAllocations(t *testing.T) {
	s, _ := newStore(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	fn := func(state.StoreTx) error { return nil }
	// Cancellation isolates reporting overhead from driver cache allocations.
	baseline := testing.AllocsPerRun(30, func() {
		if err := s.update(ctx, fn, nil); err != context.Canceled {
			panic(err)
		}
	})
	without := testing.AllocsPerRun(30, func() {
		if err := s.Update(ctx, fn); err != context.Canceled {
			panic(err)
		}
	})
	if without > baseline {
		t.Errorf("nil observer adds allocations: %v versus %v", without, baseline)
	}
	// The recorder is deliberately bounded by the fixed number of measured calls.
	r := recorder(t)
	s.observer = r
	with := testing.AllocsPerRun(30, func() {
		if err := s.Update(ctx, fn); err != context.Canceled {
			panic(err)
		}
	})
	if with <= without {
		t.Errorf("observation path was not measured: %v versus %v", with, without)
	}
}

// Observation must not change main's transaction state when a callback panics.
func TestObservePanicPreservesTransaction(t *testing.T) {
	for _, observed := range []bool{false, true} {
		t.Run(fmt.Sprint(observed), func(t *testing.T) {
			s, db := newStore(t)
			r := recorder(t)
			if observed {
				s.observer = r
			}
			ends := 0
			s.hooks.end = func(ctx context.Context, c *sql.Conn, stmt string) error {
				ends++
				return defaultHooks.end(ctx, c, stmt)
			}
			var transaction *tx
			func() {
				defer func() {
					if p := recover(); p != "private panic" {
						t.Errorf("panic=%v", p)
					}
				}()
				_ = s.Update(t.Context(), func(st state.StoreTx) error {
					transaction = st.(*tx)
					panic("private panic")
				})
			}()
			// Clean up explicitly after checking the unchanged panic behavior.
			defer func() {
				transaction.SealNative()
				transaction.close()
				_, _ = transaction.c.ExecContext(context.Background(), "ROLLBACK")
				_ = transaction.c.Close()
			}()
			if ends != 0 || db.Stats().InUse != 1 || s.broken {
				t.Errorf("panic changed transaction: end calls=%d in use=%d broken=%t", ends, db.Stats().InUse, s.broken)
			}
			if !s.write.TryLock() {
				t.Fatal("write mutex still locked")
			}
			s.write.Unlock()
			spans := r.Spans("store.update")
			if observed {
				if len(spans) != 1 {
					t.Fatalf("spans=%d", len(spans))
				}
				if spans[0].End.Class != observe.ClassError || spans[0].End.Detail != "panic" {
					t.Errorf("panic end=%+v", spans[0].End)
				}
			} else if len(spans) != 0 {
				t.Errorf("nil observer reported spans")
			}
		})
	}
}

func TestReadsAfterClosePreserveBehavior(t *testing.T) {
	for _, observed := range []bool{false, true} {
		t.Run(fmt.Sprint(observed), func(t *testing.T) {
			s, db := newStore(t)
			r := recorder(t)
			if observed {
				s.observer = r
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReadRows(t.Context(), "collection", 0, 1, 1024); err != nil {
				t.Errorf("rows after close: %v", err)
			}
			if _, _, err := s.Outcome(t.Context(), state.CommandKey{}); err != nil {
				t.Errorf("outcome after close: %v", err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ReadRows(t.Context(), "collection", 0, 1, 1024); err == nil || errors.Is(err, errClosed) {
				t.Errorf("rows should report database error: %v", err)
			}
			if _, _, err := s.Outcome(t.Context(), state.CommandKey{}); err == nil || errors.Is(err, errClosed) {
				t.Errorf("outcome should report database error: %v", err)
			}
			spans := r.Spans("store.read")
			if observed {
				if len(spans) != 4 {
					t.Fatalf("spans=%d", len(spans))
				}
				for i, want := range []observe.Class{observe.ClassOK, observe.ClassOK, observe.ClassError, observe.ClassError} {
					if spans[i].End.Class != want {
						t.Errorf("read %d class=%s want=%s", i, spans[i].End.Class, want)
					}
				}
			} else if len(spans) != 0 {
				t.Error("nil observer reported spans")
			}
		})
	}
}

func TestObserveRowsReturnedAndOptions(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "rows.db"))
	r := recorder(t)
	s, err := Open(t.Context(), db, Options{Observer: r, Busy: func(error) bool { return false }})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Update(t.Context(), func(tx state.StoreTx) error {
		_, err := tx.Put("private collection", state.Row{ID: "private id", Data: []byte("private payload")})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p, err := s.ReadRows(t.Context(), "private collection", 0, 5, 1024)
	if err != nil || len(p.Rows) != 1 {
		t.Fatalf("page=%+v err=%v", p, err)
	}
	v, _ := r.Spans("store.read")[0].Attr("returned")
	if v.AsInt() != 1 {
		t.Errorf("returned=%d", v.AsInt())
	}
}

func TestObserveSuccessfulUpdateAllocations(t *testing.T) {
	s, _ := newStore(t)
	// Without cancellation, database/sql does not start statement watchdogs,
	// whose scheduling otherwise makes allocation counts fluctuate.
	ctx := context.Background()
	fn := func(state.StoreTx) error { return nil }
	measure := func(run func() error) float64 {
		return testing.AllocsPerRun(100, func() {
			if err := run(); err != nil {
				panic(err)
			}
		})
	}
	baseline := measure(func() error { return s.update(ctx, fn, nil) })
	without := measure(func() error { return s.Update(ctx, fn) })
	if without > baseline {
		t.Errorf("nil observer adds allocations: %v versus %v", without, baseline)
	}
	r := recorder(t)
	s.observer = r
	with := measure(func() error { return s.Update(ctx, fn) })
	if with <= without {
		t.Errorf("observation path was not measured: %v versus %v", with, without)
	}
}
