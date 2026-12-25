package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"sync"

	"github.com/openvandra/keywire/go/state"
)

// MaxOpenResults is how many results of QueryContext and QueryRowContext a
// native Tx holds open at once; another query past it fails
// ErrTooManyResults until one is closed.
const MaxOpenResults = 16

// ErrTooManyResults is a query on a native Tx holding MaxOpenResults open.
var ErrTooManyResults = errors.New("keywire: sqlitestore native transaction holds too many open results")

// Tx is the native handle of an Update (state.Tx.Native): the application's
// own SQL on the Update's connection, inside its transaction, committed or
// rolled back with the rows and the command outcome. It is borrowed: it has
// no Commit or Rollback, refuses transaction control, takes one statement
// per call, must be used only from the function given its state.Tx, and
// fails state.ErrTxDone once that function returned. It must not touch the
// store's own tables, named with its prefix (Options.Prefix).
type Tx struct {
	mu     sync.Mutex
	conn   *sql.Conn
	sealed bool
	// counts is the Update whose counts Usage reads.
	counts *tx
	// open are the results not yet closed, closed at the seal.
	open map[*Rows]struct{}
}

// ExecContext runs one statement that returns no rows.
func (t *Tx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(query); err != nil {
		return nil, err
	}
	return t.conn.ExecContext(ctx, query, args...)
}

// QueryContext runs one statement that returns rows. The rows must be
// closed, or read to their end, before the function given the state.Tx
// returns; the store closes any left open.
func (t *Tx) QueryContext(ctx context.Context, query string, args ...any) (*Rows, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.check(query); err != nil {
		return nil, err
	}
	if len(t.open) >= MaxOpenResults {
		return nil, ErrTooManyResults
	}
	r, err := t.conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	rows := &Rows{r: r, t: t}
	if t.open == nil {
		t.open = map[*Rows]struct{}{}
	}
	t.open[rows] = struct{}{}
	return rows, nil
}

// QueryRowContext runs one statement expected to return at most one row.
func (t *Tx) QueryRowContext(ctx context.Context, query string, args ...any) *Row {
	rows, err := t.QueryContext(ctx, query, args...)
	return &Row{rows: rows, err: err}
}

// Usage is what the store holds against its Limits as of this
// transaction, its own writes so far included: every row, tombstones
// included, and every byte of ids and data of the persistent collections,
// with the collections held. It is the count the store enforces its
// Limits by, not an estimate: a write that would take a field of Used
// past Limits fails state.ErrFull, so Left is exactly what further writes
// may still take. Once the function given the state.Tx returns, the State
// may still purge tombstones in the same transaction, which only lowers
// the counts.
func (t *Tx) Usage() (Usage, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sealed {
		return Usage{}, state.ErrTxDone
	}
	c := t.counts
	return Usage{Used: Limits{Rows: c.rows, Bytes: c.bytes, Collections: c.colls}, Limits: c.s.limits}, nil
}

func (t *Tx) check(query string) error {
	if t.sealed {
		return state.ErrTxDone
	}
	return checkStatement(query)
}

// seal ends the handle, closing results left open.
func (t *Tx) seal() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sealed {
		return
	}
	t.sealed = true
	for r := range t.open {
		_ = r.r.Close()
	}
	t.open = nil
}

// forget drops r from the open results.
func (t *Tx) forget(r *Rows) {
	t.mu.Lock()
	delete(t.open, r)
	t.mu.Unlock()
}

// Rows is the result of QueryContext, as a *sql.Rows; it stops counting
// against MaxOpenResults once closed or read to its end.
type Rows struct {
	r *sql.Rows
	t *Tx
}

// Next prepares the next row, as sql.Rows.Next; at the end the result is
// closed.
func (r *Rows) Next() bool {
	if r.r.Next() {
		return true
	}
	_ = r.Close()
	return false
}

// Scan copies the current row's columns into dest.
func (r *Rows) Scan(dest ...any) error { return r.r.Scan(dest...) }

// Columns returns the column names.
func (r *Rows) Columns() ([]string, error) { return r.r.Columns() }

// Err is the error met while iterating, if any.
func (r *Rows) Err() error { return r.r.Err() }

// Close closes the result.
func (r *Rows) Close() error {
	r.t.forget(r)
	return r.r.Close()
}

// Row is the result of QueryRowContext, as a *sql.Row.
type Row struct {
	rows *Rows
	err  error
}

// Scan copies the first row's columns into dest, as sql.Row.Scan does:
// sql.ErrNoRows if there is none. It closes the result.
func (r *Row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	defer func() { _ = r.rows.Close() }()
	if !r.rows.r.Next() {
		if err := r.rows.r.Err(); err != nil {
			return err
		}
		return sql.ErrNoRows
	}
	if err := r.rows.r.Scan(dest...); err != nil {
		return err
	}
	return r.rows.Close()
}

// Err is the error of the query, if it failed.
func (r *Row) Err() error { return r.err }
