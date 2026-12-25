// Package sqlitestore is a state.Store in a SQLite database the application
// opens and may share with its own tables (spec/state.md, 4.1). It is a
// module of its own, so the core module requires no SQLite driver; its
// tests use the pure-Go modernc.org/sqlite, and another driver may be used
// if it passes storetest.Run and storetest.RunNative.
//
// The database must be a file in WAL mode with synchronous=FULL on every
// connection (with modernc.org/sqlite, a DSN of
// "file:path?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)"),
// and its pool must allow at least two open connections: an Update holds
// one for its whole length and reads take another.
package sqlitestore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"sync/atomic"

	keywire "github.com/openvandra/keywire/go"
	"github.com/openvandra/keywire/go/observe"
	"github.com/openvandra/keywire/go/state"
)

// schemaVersion is the version of the tables Open writes; a database
// holding another fails Open.
const schemaVersion = 1

// Limits bound what a Store keeps: rows (tombstones included) across all
// collections, their ids' and data's bytes, and collections. The
// application's own tables are not counted. A zero field takes its
// default; a write past one fails state.ErrFull, and Open of a store
// already holding more fails with it.
type Limits struct {
	// Rows is 1 to 2^40, 10000000 if zero.
	Rows int64
	// Bytes is 1 KiB to 2^46, 16 GiB if zero.
	Bytes int64
	// Collections is 1 to 2^32-1, 65536 if zero.
	Collections int64
}

// Usage is what a Store holds against its Limits: Used counts as Limits
// bounds, and Limits are the store's, defaults applied.
type Usage struct {
	Used   Limits
	Limits Limits
}

// Left is what more the store may take: Limits less Used, field by field.
func (u Usage) Left() Limits {
	return Limits{
		Rows:        u.Limits.Rows - u.Used.Rows,
		Bytes:       u.Limits.Bytes - u.Used.Bytes,
		Collections: u.Limits.Collections - u.Used.Collections,
	}
}

// DefaultLimits are the limits a zero field takes.
func DefaultLimits() Limits {
	return Limits{Rows: 10_000_000, Bytes: 16 << 30, Collections: 65536}
}

func (l Limits) withDefaults() (Limits, error) {
	d := DefaultLimits()
	for _, f := range []struct {
		name     string
		v, d     *int64
		min, max int64
	}{
		{"Rows", &l.Rows, &d.Rows, 1, 1 << 40},
		{"Bytes", &l.Bytes, &d.Bytes, 1 << 10, 1 << 46},
		{"Collections", &l.Collections, &d.Collections, 1, 1<<32 - 1},
	} {
		if *f.v == 0 {
			*f.v = *f.d
		}
		if *f.v < f.min || *f.v > f.max {
			return Limits{}, fmt.Errorf("keywire: sqlitestore Limits.%s is %d to %d", f.name, f.min, f.max)
		}
	}
	return l, nil
}

// hooks run the statements tests make fail.
type hooks struct {
	// setup creates or checks the tables in Open's transaction.
	setup func(s *Store, ctx context.Context, c *sql.Conn) error
	// end runs COMMIT or ROLLBACK.
	end func(ctx context.Context, c *sql.Conn, stmt string) error
}

var defaultHooks = hooks{
	setup: (*Store).setup,
	end: func(ctx context.Context, c *sql.Conn, stmt string) error {
		_, err := c.ExecContext(ctx, stmt)
		return err
	},
}

// DefaultPrefix names a Store's tables when Options.Prefix is empty.
const DefaultPrefix = "keywire_state_"

// maxPrefix bounds Options.Prefix.
const maxPrefix = 32

// Options configure Open.
type Options struct {
	// Observer reports store operations; nil disables observation.
	Observer observe.Observer
	// Busy identifies driver busy errors for observation, never by error text.
	Busy func(error) bool
	// Prefix starts the names of the store's tables and indexes, so that
	// one database may hold several stores, each under its own prefix:
	// DefaultPrefix if empty, else 1 to 32 bytes of lowercase ASCII
	// letters, digits and underscores, starting with a letter.
	Prefix string
	Limits Limits
}

func validPrefix(p string) bool {
	if len(p) < 1 || len(p) > maxPrefix || p[0] < 'a' || p[0] > 'z' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// Store is a state.Store in a SQLite database it borrows.
type Store struct {
	observer observe.Observer
	busy     func(error) bool
	db       *sql.DB
	prefix   string
	// queries holds the store's statements under its prefix, written
	// once per statement: the statements are this package's constants,
	// so it holds a fixed number of them.
	queries sync.Map
	limits  Limits
	epoch   [16]byte
	// write serializes Updates; broken is set by an indeterminate one.
	write  sync.Mutex
	broken bool
	closed bool
	// shut is closed, read without the write lock an Update holds.
	shut  atomic.Bool
	hooks hooks
}

var (
	_ state.ResultStore   = (*Store)(nil)
	_ state.ResultStoreTx = (*tx)(nil)
)

const schema = `
CREATE TABLE IF NOT EXISTS keywire_state_info (
	one INTEGER PRIMARY KEY CHECK (one = 1),
	schema INTEGER NOT NULL,
	epoch BLOB NOT NULL,
	head INTEGER NOT NULL,
	drop_floor INTEGER NOT NULL,
	rows INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	colls INTEGER NOT NULL,
	meta_epoch BLOB,
	meta_store_epoch BLOB,
	meta_clock INTEGER,
	meta_age INTEGER
);
CREATE TABLE IF NOT EXISTS keywire_state_colls (
	name TEXT PRIMARY KEY,
	floor INTEGER NOT NULL,
	tombstones INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS keywire_state_rows (
	coll TEXT NOT NULL,
	id TEXT NOT NULL,
	version INTEGER NOT NULL,
	deleted INTEGER NOT NULL,
	data BLOB,
	time_ms INTEGER NOT NULL,
	counter INTEGER NOT NULL,
	writer BLOB NOT NULL,
	PRIMARY KEY (coll, id)
);
CREATE INDEX IF NOT EXISTS keywire_state_rows_version ON keywire_state_rows (coll, version);
CREATE TABLE IF NOT EXISTS keywire_state_outcomes (
	peer BLOB NOT NULL,
	id BLOB NOT NULL,
	name TEXT NOT NULL,
	digest BLOB NOT NULL,
	rejected INTEGER NOT NULL,
	code TEXT NOT NULL,
	message TEXT NOT NULL,
	at INTEGER NOT NULL,
	result BLOB,
	PRIMARY KEY (peer, id)
);
CREATE INDEX IF NOT EXISTS keywire_state_outcomes_at ON keywire_state_outcomes (at);
`

// Open opens the store kept in db under opts.Prefix, creating its tables
// if absent. It checks the pool, the database file, WAL mode,
// synchronous=FULL and the schema version, and counts what the store
// holds without loading it. The store never closes db.
func Open(ctx context.Context, db *sql.DB, opts Options) (*Store, error) {
	return open(ctx, db, opts, defaultHooks)
}

func open(ctx context.Context, db *sql.DB, opts Options, h hooks) (*Store, error) {
	l, err := opts.Limits.withDefaults()
	if err != nil {
		return nil, err
	}
	prefix := opts.Prefix
	if prefix == "" {
		prefix = DefaultPrefix
	}
	if !validPrefix(prefix) {
		return nil, errors.New("keywire: sqlitestore Options.Prefix is 1 to 32 lowercase letters, digits and underscores, starting with a letter")
	}
	if db.Stats().MaxOpenConnections == 1 {
		return nil, errors.New("keywire: sqlitestore needs a pool of at least two connections: an Update holds one and reads take another")
	}
	s := &Store{db: db, prefix: prefix, limits: l, hooks: h, observer: opts.Observer, busy: opts.Busy}
	c, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	if err := checkFile(ctx, c); err != nil {
		_ = c.Close()
		return nil, err
	}
	if err := checkConn(ctx, c); err != nil {
		_ = c.Close()
		return nil, err
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		_ = c.Close()
		return nil, err
	}
	end := context.WithoutCancel(ctx)
	if err := h.setup(s, ctx, c); err != nil {
		if rerr := h.end(end, c, "ROLLBACK"); rerr != nil {
			discard(c)
			return nil, fmt.Errorf("%w; and its rollback failed, so its connection was discarded: %w", err, rerr)
		}
		_ = c.Close()
		return nil, err
	}
	if err := h.end(end, c, "COMMIT"); err != nil {
		discard(c)
		return nil, fmt.Errorf("%w: opening the store: %w", state.ErrIndeterminate, err)
	}
	_ = c.Close()
	return s, nil
}

// discard closes c without returning it to the pool: it may hold an open
// transaction no application query must run inside.
func discard(c *sql.Conn) {
	_ = c.Raw(func(any) error { return driver.ErrBadConn })
	_ = c.Close()
}

// checkFile refuses an in-memory or temporary database: each connection
// would see one of its own.
func checkFile(ctx context.Context, c *sql.Conn) error {
	rows, err := c.QueryContext(ctx, "PRAGMA database_list")
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var seq int
		var name, file sql.NullString
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return err
		}
		if name.String == "main" {
			if file.String == "" {
				return errors.New("keywire: sqlitestore needs a database file, not an in-memory or temporary one")
			}
			return rows.Err()
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return errors.New("keywire: sqlitestore found no main database")
}

// addResultColumn adds the outcomes' result column to tables made before
// it, within schema 1: a release that predates it names its columns and
// leaves it NULL, no result, so both open the same tables.
func (s *Store) addResultColumn(ctx context.Context, c *sql.Conn) error {
	rows, err := c.QueryContext(ctx, s.q("SELECT name FROM pragma_table_info('keywire_state_outcomes')"))
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return err
		}
		found = found || name == "result"
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil || found {
		return err
	}
	_, err = c.ExecContext(ctx, s.q("ALTER TABLE keywire_state_outcomes ADD COLUMN result BLOB"))
	return err
}

// checkConn checks that c is in WAL mode with synchronous=FULL, so a
// returned Update is durable.
func checkConn(ctx context.Context, c *sql.Conn) error {
	var mode string
	if err := c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return err
	}
	var sync int
	if err := c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync); err != nil {
		return err
	}
	if !strings.EqualFold(mode, "wal") || sync != 2 {
		return fmt.Errorf("keywire: sqlitestore needs journal_mode=WAL and synchronous=FULL on every connection, found %s and %d", mode, sync)
	}
	return nil
}

func (s *Store) setup(ctx context.Context, c *sql.Conn) error {
	if _, err := c.ExecContext(ctx, s.q(schema+feedSchema)); err != nil {
		return err
	}
	if err := s.addResultColumn(ctx, c); err != nil {
		return err
	}
	var version int
	var epoch []byte
	err := c.QueryRowContext(ctx, s.q("SELECT schema, epoch FROM keywire_state_info WHERE one = 1")).Scan(&version, &epoch)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		_, _ = rand.Read(s.epoch[:])
		_, err = c.ExecContext(ctx, s.q("INSERT INTO keywire_state_info (one, schema, epoch, head, drop_floor, rows, bytes, colls) VALUES (1, ?, ?, 0, 0, 0, 0, 0)"), schemaVersion, s.epoch[:])
		return err
	case err != nil:
		return err
	case version != schemaVersion:
		return fmt.Errorf("keywire: sqlitestore found tables of schema %d, not %d", version, schemaVersion)
	case len(epoch) != 16:
		return errors.New("keywire: sqlitestore found a bad epoch")
	}
	s.epoch = [16]byte(epoch)
	// The counts kept beside the rows, so nothing is loaded.
	var rows, bytes, colls int64
	if err := c.QueryRowContext(ctx, s.q("SELECT rows, bytes, colls FROM keywire_state_info WHERE one = 1")).Scan(&rows, &bytes, &colls); err != nil {
		return err
	}
	if rows > s.limits.Rows || bytes > s.limits.Bytes || colls > s.limits.Collections {
		return fmt.Errorf("%w: the store holds %d rows, %d bytes and %d collections, past its Limits", state.ErrFull, rows, bytes, colls)
	}
	return nil
}

// Open returns the store's epoch.
func (s *Store) Open(context.Context) ([16]byte, error) { return s.epoch, nil }

// Close releases what the store holds, which is nothing between calls; db
// stays open.
func (s *Store) Close() error {
	s.shut.Store(true)
	s.write.Lock()
	s.closed = true
	s.write.Unlock()
	return nil
}

var errClosed = errors.New("keywire: sqlitestore closed")

// Usage is what the store holds against its Limits as of its last commit.
// Inside an Update, Tx.Usage counts that Update's own writes too.
func (s *Store) usage(ctx context.Context) (Usage, error) {
	// Not under the write lock: an Update holds it for as long as its
	// function runs, and the committed counts need no wait.
	if s.shut.Load() {
		return Usage{}, errClosed
	}
	var u Usage
	err := s.db.QueryRowContext(ctx, s.q("SELECT rows, bytes, colls FROM keywire_state_info WHERE one = 1")).Scan(&u.Used.Rows, &u.Used.Bytes, &u.Used.Collections)
	if err != nil {
		return Usage{}, err
	}
	u.Limits = s.limits
	return u, nil
}

// Update runs fn in one IMMEDIATE transaction on a connection of its own.
func (s *Store) update(ctx context.Context, fn func(state.StoreTx) error, obs *updateObservation) error {
	if obs != nil {
		obs.startPhase()
	}
	s.write.Lock()
	defer s.write.Unlock()
	if obs != nil {
		obs.stopPhase(0)
	}
	switch {
	case s.closed:
		return errClosed
	case s.broken:
		return fmt.Errorf("%w: the sqlitestore must be reopened", state.ErrIndeterminate)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if obs != nil {
		obs.startPhase()
	}
	c, err := s.db.Conn(ctx)
	if obs != nil {
		obs.stopPhase(1)
	}
	if err != nil {
		return err
	}
	if err := checkConn(ctx, c); err != nil {
		_ = c.Close()
		return err
	}
	if obs != nil {
		obs.startPhase()
	}
	_, err = c.ExecContext(ctx, "BEGIN IMMEDIATE")
	if obs != nil {
		obs.stopPhase(2)
	}
	if err != nil {
		_ = c.Close()
		return err
	}
	if obs != nil {
		obs.action = "rollback"
		obs.startPhase()
	}
	t := &tx{s: s, ctx: ctx, c: c, native: &Tx{conn: c}}
	t.native.counts = t
	err = t.load()
	if err == nil {
		err = fn(t)
		if obs != nil {
			obs.callbackErr = err
		}
	}
	t.SealNative()
	if err == nil {
		err = t.save()
	}
	if obs != nil {
		obs.stopPhase(3)
	}
	t.close()
	// Ending the transaction must not be cut short by ctx: an abandoned
	// one would hold the write lock.
	end := context.WithoutCancel(ctx)
	if obs != nil {
		obs.startPhase()
	}
	if err != nil {
		rerr := s.hooks.end(end, c, "ROLLBACK")
		if obs != nil {
			obs.stopPhase(4)
			obs.rolledBack = rerr == nil
		}
		if rerr != nil {
			return s.indeterminate(c, rerr)
		}
		_ = c.Close()
		return err
	}
	if obs != nil {
		obs.action = "commit"
	}
	err = s.hooks.end(end, c, "COMMIT")
	if obs != nil {
		obs.stopPhase(4)
	}
	if err != nil {
		return s.indeterminate(c, err)
	}
	_ = c.Close()
	return nil
}

// indeterminate discards c, which may hold an open transaction, so no
// application query on the pool runs inside it, and refuses further
// Updates until reopened.
func (s *Store) indeterminate(c *sql.Conn, err error) error {
	discard(c)
	s.broken = true
	return fmt.Errorf("%w: %w", state.ErrIndeterminate, err)
}

// ReadRows reads rows of collection from one read transaction, a WAL
// snapshot, on a connection other than an Update's.
func (s *Store) readRows(ctx context.Context, collection string, after uint64, limit, maxBytes int) (state.Page, error) {
	var page state.Page
	if limit < 1 || after > math.MaxInt64 {
		return page, errors.New("keywire: sqlitestore ReadRows takes a limit of at least 1 and a version in range")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return page, err
	}
	defer func() { _ = tx.Rollback() }()
	var head, dropFloor int64
	var epoch []byte
	if err := tx.QueryRowContext(ctx, s.q("SELECT epoch, head, drop_floor FROM keywire_state_info WHERE one = 1")).Scan(&epoch, &head, &dropFloor); err != nil {
		return page, err
	}
	page.Epoch, page.Head = [16]byte(epoch), uint64(head)
	var floor int64
	switch err := tx.QueryRowContext(ctx, s.q("SELECT floor FROM keywire_state_colls WHERE name = ?"), collection).Scan(&floor); {
	case errors.Is(err, sql.ErrNoRows):
		// Not held: it reads with the drop floor.
		page.Floor = uint64(dropFloor)
		return page, nil
	case err != nil:
		return page, err
	}
	page.Floor = uint64(floor)
	// Sizes first, so no row past the page is read: at most limit+1
	// versions and lengths, then the page's rows, from the same snapshot.
	last, n, err := s.pageEnd(ctx, tx, collection, after, limit, maxBytes)
	if err != nil || n == 0 {
		return page, err
	}
	page.More = n < 0
	rows, err := tx.QueryContext(ctx, s.q("SELECT id, version, deleted, data, time_ms, counter, writer FROM keywire_state_rows WHERE coll = ? AND version > ? AND version <= ? ORDER BY version"), collection, int64(after), last)
	if err != nil {
		return page, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return page, err
		}
		page.Rows = append(page.Rows, r)
	}
	return page, rows.Err()
}

// pageEnd is the last version of the page of rows after after: at most
// limit, stopping before their ids and data pass maxBytes, but at least
// one. n is how many; negative if more rows follow.
func (s *Store) pageEnd(ctx context.Context, tx *sql.Tx, collection string, after uint64, limit, maxBytes int) (last int64, n int, err error) {
	sizes, err := tx.QueryContext(ctx, s.q("SELECT version, length(CAST(id AS BLOB)) + ifnull(length(data), 0) FROM keywire_state_rows WHERE coll = ? AND version > ? ORDER BY version LIMIT ?"), collection, int64(after), int64(limit)+1)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = sizes.Close() }()
	total := int64(0)
	for sizes.Next() {
		var version, size int64
		if err := sizes.Scan(&version, &size); err != nil {
			return 0, 0, err
		}
		if n == limit || n > 0 && total+size > int64(maxBytes) {
			return last, -n, sizes.Err()
		}
		last, total = version, total+size
		n++
	}
	return last, n, sizes.Err()
}

type scanner interface{ Scan(dest ...any) error }

func scanRow(sc scanner) (state.Row, error) {
	var r state.Row
	var version, timeMs, counter int64
	var deleted bool
	var writer []byte
	if err := sc.Scan(&r.ID, &version, &deleted, &r.Data, &timeMs, &counter, &writer); err != nil {
		return r, err
	}
	if len(writer) != 32 || counter < 0 || counter > math.MaxUint32 {
		return r, errors.New("keywire: sqlitestore found a bad row")
	}
	r.Version, r.Deleted = uint64(version), deleted
	r.Stamp = state.Stamp{TimeMs: uint64(timeMs), Counter: uint32(counter), Writer: keywire.Key(writer)}
	return r, nil
}

// Outcome reads key's committed outcome, in one statement: a snapshot that
// never waits for an Update in progress.
func (s *Store) outcome(ctx context.Context, key state.CommandKey) (state.Outcome, []byte, bool, error) {
	return readOutcome(s.db.QueryRowContext(ctx, s.q(outcomeQuery), key.Peer[:], key.ID[:]))
}

// q is query under the store's prefix: query names the tables with
// DefaultPrefix, which q replaces.
func (s *Store) q(query string) string {
	if s.prefix == DefaultPrefix {
		return query
	}
	if v, ok := s.queries.Load(query); ok {
		return v.(string)
	}
	v, _ := s.queries.LoadOrStore(query, strings.ReplaceAll(query, DefaultPrefix, s.prefix))
	return v.(string)
}

const outcomeQuery = "SELECT name, digest, rejected, code, message, at, result FROM keywire_state_outcomes WHERE peer = ? AND id = ?"

func readOutcome(sc scanner) (state.Outcome, []byte, bool, error) {
	var o state.Outcome
	var digest, result []byte
	var at int64
	switch err := sc.Scan(&o.Name, &digest, &o.Rejected, &o.Code, &o.Message, &at, &result); {
	case errors.Is(err, sql.ErrNoRows):
		return state.Outcome{}, nil, false, nil
	case err != nil:
		return state.Outcome{}, nil, false, err
	}
	if len(digest) != 32 || o.Rejected && len(result) != 0 {
		return state.Outcome{}, nil, false, errors.New("keywire: sqlitestore found a bad outcome")
	}
	o.Digest, o.At = [32]byte(digest), uint64(at)
	return o, result, true, nil
}
