package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"sync/atomic"

	"github.com/openvandra/keywire/go/state"
)

// maxVersion is the highest version the store assigns.
const maxVersion = math.MaxInt64

// tx is one Update's state.StoreTx: the store's own statements on the
// Update's connection, with the counts kept in its info table held
// in memory until save.
type tx struct {
	s      *Store
	ctx    context.Context
	c      *sql.Conn
	native *Tx
	head   int64
	// dropFloor is the version the latest Drop consumed.
	dropFloor int64
	rows      int64
	bytes     int64
	colls     int64
	// meta is the outcome metadata written, if any.
	meta *state.OutcomeMeta
	// feeds are the metas of the feeds the Update read or changed, the
	// changed ones written by save.
	feeds map[string]*txFeed
	// stmts are the store's own statements prepared on c, by query, so
	// that one run many times in an Update is parsed once. Every query is
	// a constant of this package, so there are as many at most as there
	// are such constants; close releases them before the Update ends.
	stmts map[string]*sql.Stmt
}

var _ state.NativeStoreTx = (*tx)(nil)

// openStmts counts the statements prepared and not yet closed, in every
// Store; tests check that each Update leaves none.
var openStmts atomic.Int64

// stmt is query prepared on the Update's connection, once per Update.
func (t *tx) stmt(query string) (*sql.Stmt, error) {
	if st, ok := t.stmts[query]; ok {
		return st, nil
	}
	st, err := t.c.PrepareContext(t.ctx, t.s.q(query))
	if err != nil {
		return nil, err
	}
	openStmts.Add(1)
	if t.stmts == nil {
		t.stmts = make(map[string]*sql.Stmt)
	}
	t.stmts[query] = st
	return st, nil
}

// close releases the statements prepared, before the Update's
// connection ends its transaction and goes back to the pool.
func (t *tx) close() {
	for q, st := range t.stmts {
		_ = st.Close()
		openStmts.Add(-1)
		delete(t.stmts, q)
	}
}

func (t *tx) exec(query string, args ...any) (sql.Result, error) {
	st, err := t.stmt(query)
	if err != nil {
		return nil, err
	}
	return st.ExecContext(t.ctx, args...)
}

// failedRow is a row whose statement could not be prepared.
type failedRow struct{ err error }

func (r failedRow) Scan(...any) error { return r.err }

func (t *tx) row(query string, args ...any) scanner {
	st, err := t.stmt(query)
	if err != nil {
		return failedRow{err}
	}
	return st.QueryRowContext(t.ctx, args...)
}

func (t *tx) load() error {
	return t.row("SELECT head, drop_floor, rows, bytes, colls FROM keywire_state_info WHERE one = 1").Scan(&t.head, &t.dropFloor, &t.rows, &t.bytes, &t.colls)
}

func (t *tx) save() error {
	if _, err := t.exec("UPDATE keywire_state_info SET head = ?, drop_floor = ?, rows = ?, bytes = ?, colls = ? WHERE one = 1", t.head, t.dropFloor, t.rows, t.bytes, t.colls); err != nil {
		return err
	}
	if err := t.saveFeeds(); err != nil {
		return err
	}
	if m := t.meta; m != nil {
		if _, err := t.exec("UPDATE keywire_state_info SET meta_epoch = ?, meta_store_epoch = ?, meta_clock = ?, meta_age = ? WHERE one = 1", m.Epoch[:], m.StoreEpoch[:], int64(m.Clock), int64(m.AgeMs)); err != nil {
			return err
		}
	}
	return nil
}

func (t *tx) Native() any { return t.native }
func (t *tx) SealNative() { t.native.seal() }

func (t *tx) Get(collection, id string) (state.Row, bool, error) {
	r, err := scanRow(t.row("SELECT id, version, deleted, data, time_ms, counter, writer FROM keywire_state_rows WHERE coll = ? AND id = ?", collection, id))
	if errors.Is(err, sql.ErrNoRows) {
		return state.Row{}, false, nil
	}
	return r, err == nil, err
}

// old is the version, deletion and size of id's row, if held.
func (t *tx) old(collection, id string) (version int64, deleted bool, size int64, ok bool, err error) {
	err = t.row("SELECT version, deleted, length(CAST(id AS BLOB)) + ifnull(length(data), 0) FROM keywire_state_rows WHERE coll = ? AND id = ?", collection, id).Scan(&version, &deleted, &size)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, 0, false, nil
	}
	return version, deleted, size, err == nil, err
}

// coll ensures collection is held, counting it against the Collections
// limit if new; a new one starts with the drop floor.
func (t *tx) coll(collection string) error {
	var one int
	switch err := t.row("SELECT 1 FROM keywire_state_colls WHERE name = ?", collection).Scan(&one); {
	case err == nil:
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	if t.colls+1 > t.s.limits.Collections {
		return state.ErrFull
	}
	if _, err := t.exec("INSERT INTO keywire_state_colls (name, floor, tombstones) VALUES (?, ?, 0)", collection, t.dropFloor); err != nil {
		return err
	}
	t.colls++
	return nil
}

func (t *tx) Put(collection string, r state.Row) (uint64, error) {
	if r.Deleted {
		r.Data = nil
	}
	_, oldDeleted, oldSize, had, err := t.old(collection, r.ID)
	if err != nil {
		return 0, err
	}
	rows, size := t.rows, t.bytes+int64(len(r.ID)+len(r.Data))
	if had {
		size -= oldSize
	} else {
		rows++
	}
	if rows > t.s.limits.Rows || size > t.s.limits.Bytes || t.head == maxVersion {
		return 0, state.ErrFull
	}
	if err := t.coll(collection); err != nil {
		return 0, err
	}
	version := t.head + 1
	if _, err := t.exec("INSERT OR REPLACE INTO keywire_state_rows (coll, id, version, deleted, data, time_ms, counter, writer) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
		collection, r.ID, version, r.Deleted, r.Data, int64(r.Stamp.TimeMs), int64(r.Stamp.Counter), r.Stamp.Writer[:]); err != nil {
		return 0, err
	}
	delta := 0
	if had && oldDeleted {
		delta--
	}
	if r.Deleted {
		delta++
	}
	if delta != 0 {
		if _, err := t.exec("UPDATE keywire_state_colls SET tombstones = tombstones + ? WHERE name = ?", delta, collection); err != nil {
			return 0, err
		}
	}
	t.head, t.rows, t.bytes = version, rows, size
	return uint64(version), nil
}

func (t *tx) Purge(collection, id string) error {
	version, deleted, size, ok, err := t.old(collection, id)
	if err != nil || !ok || !deleted {
		return err
	}
	if _, err := t.exec("DELETE FROM keywire_state_rows WHERE coll = ? AND id = ?", collection, id); err != nil {
		return err
	}
	if _, err := t.exec("UPDATE keywire_state_colls SET tombstones = tombstones - 1, floor = max(floor, ?) WHERE name = ?", version, collection); err != nil {
		return err
	}
	t.rows--
	t.bytes -= size
	return nil
}

func (t *tx) Discard(collection string) error {
	if t.head == maxVersion {
		return state.ErrFull
	}
	if err := t.coll(collection); err != nil {
		return err
	}
	var n, size int64
	if err := t.row("SELECT count(*), ifnull(sum(length(CAST(id AS BLOB)) + ifnull(length(data), 0)), 0) FROM keywire_state_rows WHERE coll = ?", collection).Scan(&n, &size); err != nil {
		return err
	}
	if _, err := t.exec("DELETE FROM keywire_state_rows WHERE coll = ?", collection); err != nil {
		return err
	}
	t.head++
	if _, err := t.exec("UPDATE keywire_state_colls SET tombstones = 0, floor = ? WHERE name = ?", t.head, collection); err != nil {
		return err
	}
	t.rows -= n
	t.bytes -= size
	return nil
}

// Drop removes collection whole: its rows, counted and summed in SQL so
// none is loaded, and its entry. A collection not held is left as it is.
func (t *tx) Drop(collection string) error {
	var one int
	switch err := t.row("SELECT 1 FROM keywire_state_colls WHERE name = ?", collection).Scan(&one); {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return err
	}
	if t.head == maxVersion {
		return state.ErrFull
	}
	var n, size int64
	if err := t.row("SELECT count(*), ifnull(sum(length(CAST(id AS BLOB)) + ifnull(length(data), 0)), 0) FROM keywire_state_rows WHERE coll = ?", collection).Scan(&n, &size); err != nil {
		return err
	}
	if _, err := t.exec("DELETE FROM keywire_state_rows WHERE coll = ?", collection); err != nil {
		return err
	}
	if _, err := t.exec("DELETE FROM keywire_state_colls WHERE name = ?", collection); err != nil {
		return err
	}
	t.head++
	t.dropFloor = t.head
	t.rows -= n
	t.bytes -= size
	t.colls--
	return nil
}

func (t *tx) Tombstones(collection string) (int, error) {
	var n int
	err := t.row("SELECT tombstones FROM keywire_state_colls WHERE name = ?", collection).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

func (t *tx) OldestTombstone(collection string) (string, bool, error) {
	var id string
	err := t.row("SELECT id FROM keywire_state_rows WHERE coll = ? AND deleted = 1 ORDER BY version LIMIT 1", collection).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return id, err == nil, err
}

func (t *tx) Outcome(key state.CommandKey) (state.Outcome, bool, error) {
	o, _, ok, err := readOutcome(t.row(outcomeQuery, key.Peer[:], key.ID[:]))
	return o, ok, err
}

func (t *tx) OutcomeResult(key state.CommandKey) (state.Outcome, []byte, bool, error) {
	return readOutcome(t.row(outcomeQuery, key.Peer[:], key.ID[:]))
}

func (t *tx) PutOutcome(key state.CommandKey, o state.Outcome) error {
	return t.PutOutcomeResult(key, o, nil)
}

func (t *tx) PutOutcomeResult(key state.CommandKey, o state.Outcome, result []byte) error {
	if o.At > math.MaxInt64 {
		return errors.New("keywire: sqlitestore outcome time out of range")
	}
	// No result is NULL, as a release before results wrote.
	var r any
	if len(result) > 0 {
		r = result
	}
	_, err := t.exec("INSERT OR REPLACE INTO keywire_state_outcomes (peer, id, name, digest, rejected, code, message, at, result) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		key.Peer[:], key.ID[:], o.Name, o.Digest[:], o.Rejected, o.Code, o.Message, int64(o.At), r)
	return err
}

func (t *tx) Outcomes() (int, error) {
	var n int
	err := t.row("SELECT count(*) FROM keywire_state_outcomes").Scan(&n)
	return n, err
}

func (t *tx) OutcomeResultBytes() (int, error) {
	var size int
	err := t.row("SELECT ifnull(sum(length(result)), 0) FROM keywire_state_outcomes").Scan(&size)
	return size, err
}

func (t *tx) DropOutcomes(before uint64, most int) (int, error) {
	n, _, err := t.DropOutcomeResults(before, most)
	return n, err
}

func (t *tx) DropOutcomeResults(before uint64, most int) (int, int, error) {
	if most <= 0 {
		return 0, 0, nil
	}
	b := int64(math.MaxInt64)
	if before < math.MaxInt64 {
		b = int64(before)
	}
	// The same rows twice: the transaction holds the write lock.
	const oldest = "SELECT rowid FROM keywire_state_outcomes WHERE at < ? ORDER BY at, rowid LIMIT ?"
	var size int
	if err := t.row("SELECT ifnull(sum(length(result)), 0) FROM keywire_state_outcomes WHERE rowid IN ("+oldest+")", b, most).Scan(&size); err != nil {
		return 0, 0, err
	}
	res, err := t.exec("DELETE FROM keywire_state_outcomes WHERE rowid IN ("+oldest+")", b, most)
	if err != nil {
		return 0, 0, err
	}
	n, err := res.RowsAffected()
	return int(n), size, err
}

func (t *tx) DropAllOutcomes() error {
	_, err := t.exec("DELETE FROM keywire_state_outcomes")
	return err
}

func (t *tx) OutcomeMeta() (state.OutcomeMeta, bool, error) {
	if t.meta != nil {
		return *t.meta, true, nil
	}
	var epoch, storeEpoch []byte
	var clock, age sql.NullInt64
	if err := t.row("SELECT meta_epoch, meta_store_epoch, meta_clock, meta_age FROM keywire_state_info WHERE one = 1").Scan(&epoch, &storeEpoch, &clock, &age); err != nil {
		return state.OutcomeMeta{}, false, err
	}
	if epoch == nil {
		return state.OutcomeMeta{}, false, nil
	}
	if len(epoch) != 16 || len(storeEpoch) != 16 {
		return state.OutcomeMeta{}, false, errors.New("keywire: sqlitestore found bad outcome metadata")
	}
	return state.OutcomeMeta{Epoch: [16]byte(epoch), StoreEpoch: [16]byte(storeEpoch), Clock: uint64(clock.Int64), AgeMs: uint64(age.Int64)}, true, nil
}

func (t *tx) SetOutcomeMeta(m state.OutcomeMeta) error {
	t.meta = &m
	return nil
}
