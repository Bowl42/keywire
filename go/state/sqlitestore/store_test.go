package sqlitestore

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openvandra/keywire/go/state"
	"github.com/openvandra/keywire/go/state/storetest"
	_ "modernc.org/sqlite"
)

const pragmas = "?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(5000)"

// openDB opens the database file at path with the pragmas the store needs.
func openDB(t testing.TB, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+pragmas)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func openStore(t testing.TB, db *sql.DB, l Limits) *Store {
	t.Helper()
	s, err := Open(t.Context(), db, Options{Limits: l})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newStore(t testing.TB) (*Store, *sql.DB) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	return openStore(t, db, Limits{}), db
}

// probe keeps records in an application table of its own, app_records.
type probe struct{}

const appTable = "CREATE TABLE IF NOT EXISTS app_records (k TEXT PRIMARY KEY, v TEXT NOT NULL)"

func (probe) Write(n any, key, value string) error {
	tx := n.(*Tx)
	if _, err := tx.ExecContext(context.Background(), appTable); err != nil {
		return err
	}
	_, err := tx.ExecContext(context.Background(), "INSERT OR REPLACE INTO app_records (k, v) VALUES (?, ?)", key, value)
	return err
}

func (probe) Read(n any, key string) (string, bool, error) {
	tx := n.(*Tx)
	if _, err := tx.ExecContext(context.Background(), appTable); err != nil {
		return "", false, err
	}
	var v string
	err := tx.QueryRowContext(context.Background(), "SELECT v FROM app_records WHERE k = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (probe) ReadCommitted(s state.Store, key string) (string, bool, error) {
	db := s.(*Store).db
	var v string
	err := db.QueryRow("SELECT v FROM app_records WHERE k = ?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) || err != nil && strings.Contains(err.Error(), "no such table") {
		return "", false, nil
	}
	return v, err == nil, err
}

func TestConformance(t *testing.T) {
	dir := t.TempDir()
	n := 0
	var db *sql.DB
	open := func(t *testing.T, reopen bool) state.Store {
		if !reopen {
			n++
			db = openDB(t, filepath.Join(dir, strings.Repeat("s", n)+".db"))
		}
		return openStore(t, db, Limits{})
	}
	storetest.Run(t, open)
	storetest.RunNative(t, open, probe{})
	storetest.RunFeeds(t, open)
}

// A store under another prefix passes the same suite, and two stores in
// one database under two prefixes keep apart.
func TestSQLitePrefix(t *testing.T) {
	dir := t.TempDir()
	n := 0
	var db *sql.DB
	open := func(t *testing.T, reopen bool) state.Store {
		if !reopen {
			n++
			db = openDB(t, filepath.Join(dir, strings.Repeat("p", n)+".db"))
		}
		s, err := Open(t.Context(), db, Options{Prefix: "app_state_"})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	storetest.Run(t, open)

	db = openDB(t, filepath.Join(t.TempDir(), "two.db"))
	a, err := Open(t.Context(), db, Options{Prefix: "a_"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Open(t.Context(), db, Options{Prefix: "b_", Limits: Limits{Rows: 1}})
	if err != nil {
		t.Fatal(err)
	}
	put := func(s *Store, id string) error {
		return s.Update(t.Context(), func(tx state.StoreTx) error {
			_, err := tx.Put("c", state.Row{ID: id, Data: []byte(id)})
			return err
		})
	}
	if err := put(a, "x"); err != nil {
		t.Fatal(err)
	}
	if err := put(a, "y"); err != nil {
		t.Fatal(err)
	}
	// b counts its own rows only: a's two do not fill its one.
	if err := put(b, "z"); err != nil {
		t.Fatal(err)
	}
	pa, err := a.ReadRows(t.Context(), "c", 0, 10, 1<<20)
	if err != nil || len(pa.Rows) != 2 {
		t.Fatalf("a: %+v, %v", pa, err)
	}
	pb, err := b.ReadRows(t.Context(), "c", 0, 10, 1<<20)
	if err != nil || len(pb.Rows) != 1 || pb.Rows[0].ID != "z" {
		t.Fatalf("b: %+v, %v", pb, err)
	}
	var tables int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'keywire_state_%'").Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("default-prefix tables %d, %v", tables, err)
	}
}

func TestSQLitePrefixChecked(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "x.db"))
	for _, p := range []string{"_a", "1a", "A_", "a-b", "a b", "a;", strings.Repeat("a", 33)} {
		if _, err := Open(t.Context(), db, Options{Prefix: p}); err == nil {
			t.Errorf("prefix %q taken", p)
		}
	}
	if _, err := Open(t.Context(), db, Options{Prefix: strings.Repeat("a", 32)}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteFailBeforeCommitKeepsNothing(t *testing.T) {
	s, db := newStore(t)
	err := s.Update(t.Context(), func(st state.StoreTx) error {
		if _, err := st.Put("c", state.Row{ID: "a", Data: []byte("1")}); err != nil {
			return err
		}
		if err := (probe{}).Write(st.(state.NativeStoreTx).Native(), "k", "v"); err != nil {
			return err
		}
		return errors.New("refused")
	})
	if err == nil || errors.Is(err, state.ErrIndeterminate) {
		t.Fatalf("got %v", err)
	}
	if p, _ := s.ReadRows(t.Context(), "c", 0, 10, 1<<20); len(p.Rows) != 0 {
		t.Fatalf("kept %+v", p.Rows)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'app_records'").Scan(&n); err != nil || n != 0 {
		t.Fatalf("the application table was kept: %d %v", n, err)
	}
	// The store goes on.
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		_, err := st.Put("c", state.Row{ID: "a"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// failCommit makes the store's next COMMIT fail without running it, as
// when SQLite leaves the transaction open.
func failCommit(s *Store) {
	s.hooks.end = func(ctx context.Context, c *sql.Conn, stmt string) error {
		if stmt == "COMMIT" {
			return errors.New("disk I/O error")
		}
		return defaultHooks.end(ctx, c, stmt)
	}
}

func TestSQLiteFailedCommitIndeterminate(t *testing.T) {
	s, _ := newStore(t)
	failCommit(s)
	err := s.Update(t.Context(), func(st state.StoreTx) error {
		_, err := st.Put("c", state.Row{ID: "a"})
		return err
	})
	if !errors.Is(err, state.ErrIndeterminate) {
		t.Fatalf("got %v", err)
	}
}

func TestSQLiteRefusesAfterIndeterminate(t *testing.T) {
	s, db := newStore(t)
	failCommit(s)
	_ = s.Update(t.Context(), func(st state.StoreTx) error { return nil })
	if err := s.Update(t.Context(), func(state.StoreTx) error { return nil }); !errors.Is(err, state.ErrIndeterminate) {
		t.Fatalf("after an indeterminate commit: %v", err)
	}
	// Reopened, it serves again.
	again := openStore(t, db, Limits{})
	if err := again.Update(t.Context(), func(st state.StoreTx) error { return nil }); err != nil {
		t.Fatal(err)
	}
}

// After a failed COMMIT the connection is discarded: application SQL on
// the pool never runs inside the abandoned transaction, nor sees its
// writes, and can write.
func TestSQLiteFailedCommitDiscardsConn(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	s := openStore(t, db, Limits{})
	if _, err := db.Exec(appTable); err != nil {
		t.Fatal(err)
	}
	failCommit(s)
	_ = s.Update(t.Context(), func(st state.StoreTx) error {
		if _, err := st.Put("c", state.Row{ID: "a"}); err != nil {
			return err
		}
		return (probe{}).Write(st.(state.NativeStoreTx).Native(), "abandoned", "v")
	})
	// Every pooled connection: none sees the write, each can write.
	conns := make([]*sql.Conn, 4)
	for i := range conns {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	for i, c := range conns {
		var n int
		if err := c.QueryRowContext(t.Context(), "SELECT count(*) FROM app_records WHERE k = 'abandoned'").Scan(&n); err != nil || n != 0 {
			t.Fatalf("conn %d sees the abandoned write: %d %v", i, n, err)
		}
		if _, err := c.ExecContext(t.Context(), "INSERT INTO app_records (k, v) VALUES (?, 'x')", i); err != nil {
			t.Fatalf("conn %d cannot write: %v", i, err)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestSQLiteNativeRefusesTxControl(t *testing.T) {
	s, _ := newStore(t)
	refused := []string{
		"BEGIN", "begin immediate", "COMMIT", "  commit;", "ROLLBACK", "rollback to x", "SAVEPOINT x",
		"RELEASE x", "END", "/* c */ END TRANSACTION", "-- c\nATTACH 'x' AS y", "DETACH y",
		"PRAGMA synchronous=OFF", "pRaGmA journal_mode", "VACUUM", "ANALYZE", "REINDEX",
	}
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		n := st.(state.NativeStoreTx).Native().(*Tx)
		for _, q := range refused {
			if _, err := n.ExecContext(t.Context(), q); !errors.Is(err, ErrStatementRefused) {
				t.Errorf("%q: %v", q, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSQLiteNativeHasNoCommit(t *testing.T) {
	var n any = &Tx{}
	if _, ok := n.(interface{ Commit() error }); ok {
		t.Fatal("the native handle can commit")
	}
	if _, ok := n.(interface{ Rollback() error }); ok {
		t.Fatal("the native handle can roll back")
	}
}

func TestSQLiteOneStatementOnly(t *testing.T) {
	for _, q := range []string{
		"INSERT INTO t VALUES (1); COMMIT;",
		"SELECT 1; SELECT 2",
		"SELECT 1;;",
		";",
		"",
		"  -- only a comment",
		"SELECT 'unterminated",
		"SELECT \"unterminated",
		"SELECT /* unterminated",
		"SELECT [unterminated",
		"CREATE TABLE trigger (begin); COMMIT; END",
		"CREATE TABLE t (x); CREATE TABLE u (y)",
	} {
		if err := checkStatement(q); !errors.Is(err, ErrNotOneStatement) {
			t.Errorf("%q: %v", q, err)
		}
	}
	for _, q := range []string{
		"SELECT 1",
		"SELECT 1;",
		"SELECT 1; -- done\n /* really */ ",
		"SELECT 'a;b', \"c;d\", `e;f`, [g;h], x'00' -- ;\n",
		"SELECT 'it''s; fine'",
		"/* ; */ SELECT 1 /* ; */",
		"CREATE TABLE trigger (begin)",
		"CREATE TABLE \"trigger\" (\"end\");",
	} {
		if err := checkStatement(q); err != nil {
			t.Errorf("%q: %v", q, err)
		}
	}
	// Nothing is sent on refusal: no part of a refused text runs, and the
	// update rolls back as its function says.
	s, db := newStore(t)
	for _, q := range []string{
		"CREATE TABLE sent (x); COMMIT;",
		"CREATE TABLE trigger (begin); COMMIT; END",
		"CREATE TRIGGER sent AFTER INSERT ON keywire_state_rows BEGIN SELECT 1; END",
		"CREATE TEMP TRIGGER sent AFTER INSERT ON keywire_state_rows BEGIN SELECT 1; END",
		"CREATE TEMPORARY TRIGGER IF NOT EXISTS sent AFTER INSERT ON keywire_state_rows BEGIN SELECT 1; END",
	} {
		err := s.Update(t.Context(), func(st state.StoreTx) error {
			n := st.(state.NativeStoreTx).Native().(*Tx)
			_, err := n.ExecContext(t.Context(), q)
			if !errors.Is(err, ErrNotOneStatement) && !errors.Is(err, ErrStatementRefused) {
				t.Errorf("%q: %v", q, err)
			}
			return errors.New("roll back")
		})
		if err == nil || errors.Is(err, state.ErrIndeterminate) {
			t.Fatalf("%q: %v", q, err)
		}
		var c int
		if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name IN ('sent', 'trigger')").Scan(&c); err != nil || c != 0 {
			t.Fatalf("%q ran: %d %v", q, c, err)
		}
	}
}

// A CREATE TRIGGER, whose body holds statements of its own, is refused;
// a table merely named trigger is not.
func TestSQLiteTriggersRefused(t *testing.T) {
	for _, q := range []string{
		"CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END",
		"create temp trigger t after insert on a begin select 1; end;",
		"CREATE TEMPORARY TRIGGER IF NOT EXISTS t AFTER INSERT ON a BEGIN SELECT 1; END",
		"CREATE /* c */ TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END",
	} {
		if err := checkStatement(q); err == nil {
			t.Errorf("%q was taken", q)
		}
	}
	for _, q := range []string{"CREATE TABLE trigger (x)", "CREATE INDEX trigger ON t (x)", "CREATE TEMP TABLE trigger (x)"} {
		if err := checkStatement(q); err != nil {
			t.Errorf("%q: %v", q, err)
		}
	}
}

// Results stop counting once closed or read to their end; at most
// MaxOpenResults are open at once, and the seal closes those left open.
func TestSQLiteOpenResultsBounded(t *testing.T) {
	s, _ := newStore(t)
	var abandoned *Rows
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		n := st.(state.NativeStoreTx).Native().(*Tx)
		for i := range 10 * MaxOpenResults {
			var v int
			if err := n.QueryRowContext(t.Context(), "SELECT ?", i).Scan(&v); err != nil || v != i {
				return fmt.Errorf("QueryRow %d: %v %v", i, v, err)
			}
			rows, err := n.QueryContext(t.Context(), "SELECT 1 UNION ALL SELECT 2")
			if err != nil {
				return fmt.Errorf("Query %d: %w", i, err)
			}
			for rows.Next() {
			}
			if i%2 == 0 {
				_ = rows.Close()
			}
		}
		if len(n.open) != 0 {
			return fmt.Errorf("%d results still counted", len(n.open))
		}
		for i := range MaxOpenResults {
			r, err := n.QueryContext(t.Context(), "SELECT 1")
			if err != nil {
				return fmt.Errorf("open result %d: %w", i, err)
			}
			abandoned = r
		}
		if _, err := n.QueryContext(t.Context(), "SELECT 1"); !errors.Is(err, ErrTooManyResults) {
			return fmt.Errorf("past the limit: %v", err)
		}
		if err := n.QueryRowContext(t.Context(), "SELECT 1").Scan(new(int)); !errors.Is(err, ErrTooManyResults) {
			return fmt.Errorf("a row past the limit: %v", err)
		}
		_ = abandoned.Close()
		if _, err := n.QueryContext(t.Context(), "SELECT 1"); err != nil {
			return fmt.Errorf("after one closed: %w", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if abandoned.Next() {
		t.Fatal("a result left open outlived its update")
	}
}

// Open whose setup and rollback both fail discards its connection: the
// application's SQL on the pool never runs inside the open transaction.
func TestSQLiteOpenRollbackFailureDiscardsConn(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	db.SetMaxOpenConns(3)
	db.SetMaxIdleConns(3)
	if _, err := db.Exec(appTable); err != nil {
		t.Fatal(err)
	}
	h := hooks{
		setup: func(s *Store, ctx context.Context, c *sql.Conn) error {
			if _, err := c.ExecContext(ctx, "INSERT INTO app_records (k, v) VALUES ('inside', 'v')"); err != nil {
				return err
			}
			return errors.New("setup failed")
		},
		end: func(ctx context.Context, c *sql.Conn, stmt string) error {
			if stmt == "ROLLBACK" {
				return errors.New("rollback failed")
			}
			return defaultHooks.end(ctx, c, stmt)
		},
	}
	_, err := open(t.Context(), db, Options{}, h)
	if err == nil || !strings.Contains(err.Error(), "rollback failed") || !strings.Contains(err.Error(), "setup failed") {
		t.Fatalf("got %v", err)
	}
	conns := make([]*sql.Conn, 3)
	for i := range conns {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	for i, c := range conns {
		// A connection inside a transaction cannot begin another.
		if _, err := c.ExecContext(t.Context(), "BEGIN"); err != nil {
			t.Fatalf("conn %d is inside a transaction: %v", i, err)
		}
		var n int
		if err := c.QueryRowContext(t.Context(), "SELECT count(*) FROM app_records WHERE k = 'inside'").Scan(&n); err != nil || n != 0 {
			t.Fatalf("conn %d sees the abandoned write: %d %v", i, n, err)
		}
		if _, err := c.ExecContext(t.Context(), "ROLLBACK"); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

// ReadRows reads no row past its page: a row too big for the page is
// never fetched.
func TestSQLitePageFetchesOnlyItsRows(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		if _, err := st.Put("c", state.Row{ID: "small", Data: make([]byte, 1<<20)}); err != nil {
			return err
		}
		_, err := st.Put("c", state.Row{ID: "large", Data: make([]byte, 32<<20)})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	read := func(maxBytes int) (state.Page, uint64) {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		p, err := s.ReadRows(t.Context(), "c", 0, 10, maxBytes)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		return p, after.TotalAlloc - before.TotalAlloc
	}
	p, alloc := read(2 << 20)
	if len(p.Rows) != 1 || !p.More {
		t.Fatalf("%d rows, more %v", len(p.Rows), p.More)
	}
	if alloc > 16<<20 {
		t.Fatalf("a page of 1 MiB allocated %d bytes", alloc)
	}
	// The first row is read even past maxBytes.
	p, _ = s.ReadRows(t.Context(), "c", p.Rows[0].Version, 10, 1)
	if len(p.Rows) != 1 || len(p.Rows[0].Data) != 32<<20 || p.More {
		t.Fatalf("the large row: %d rows", len(p.Rows))
	}
}

func TestSQLiteStatementKinds(t *testing.T) {
	for _, q := range []string{"SELECT 1", "VALUES (1)", "WITH x AS (SELECT 1) SELECT * FROM x", "INSERT INTO t VALUES (1)",
		"REPLACE INTO t VALUES (1)", "UPDATE t SET x = 1", "DELETE FROM t", "CREATE TABLE t (x)", "DROP TABLE t", "ALTER TABLE t ADD y"} {
		if err := checkStatement(q); err != nil {
			t.Errorf("%q: %v", q, err)
		}
	}
	for _, q := range []string{"VACUUM", "ANALYZE", "REINDEX", "EXPLAIN SELECT 1", "PRAGMA x", "(SELECT 1)", "1"} {
		if err := checkStatement(q); !errors.Is(err, ErrStatementRefused) {
			t.Errorf("%q: %v", q, err)
		}
	}
}

func TestSQLitePoolOfOneRefused(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	db.SetMaxOpenConns(1)
	if _, err := Open(t.Context(), db, Options{}); err == nil {
		t.Fatal("a pool of one was taken")
	}
}

func TestSQLiteMemoryDatabaseRefused(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := Open(t.Context(), db, Options{}); err == nil {
		t.Fatal("an in-memory database was taken")
	}
}

func TestSQLiteRequiresWALAndFullSync(t *testing.T) {
	dir := t.TempDir()
	for _, dsn := range []string{
		"?_pragma=synchronous(FULL)",
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)",
	} {
		db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "x.db")+dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(t.Context(), db, Options{}); err == nil {
			t.Errorf("%s was taken", dsn)
		}
		_ = db.Close()
	}
}

// A pooled connection set to another synchronous mode fails the Update
// before it writes.
func TestSQLiteChecksEveryUpdateConn(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(2)
	s := openStore(t, db, Limits{})
	c, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(t.Context(), "PRAGMA synchronous=NORMAL"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close() // the only idle connection now
	ran := false
	err = s.Update(t.Context(), func(st state.StoreTx) error {
		ran = true
		_, err := st.Put("c", state.Row{ID: "a"})
		return err
	})
	if err == nil || ran {
		t.Fatalf("an Update ran on a connection without synchronous=FULL: %v", err)
	}
}

func TestSQLiteDoesNotCloseDB(t *testing.T) {
	s, db := newStore(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := db.Ping(); err != nil {
		t.Fatalf("Close closed the database: %v", err)
	}
	if err := s.Update(t.Context(), func(state.StoreTx) error { return nil }); err == nil {
		t.Fatal("a closed store updated")
	}
}

// ReadRows and an outcome read-back proceed while an Update holds its
// connection, with a pool of two.
func TestSQLiteReadsOffUpdateConn(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	db.SetMaxOpenConns(2)
	s := openStore(t, db, Limits{})
	key := state.CommandKey{ID: [16]byte{1}}
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		if _, err := st.Put("c", state.Row{ID: "a"}); err != nil {
			return err
		}
		return st.PutOutcome(key, state.Outcome{Name: "n", At: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		if _, err := st.Put("c", state.Row{ID: "b"}); err != nil {
			return err
		}
		done := make(chan error, 1)
		go func() {
			p, err := s.ReadRows(t.Context(), "c", 0, 10, 1<<20)
			if err == nil && len(p.Rows) != 1 {
				err = errors.New("the read saw the update in progress")
			}
			if err == nil {
				if _, ok, oerr := s.Outcome(t.Context(), key); oerr != nil || !ok {
					err = errors.New("the outcome read failed")
				}
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("a read waited for the update")
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// With exactly two connections an Update does not block a read.
func TestSQLiteReadsWithTwoConns(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	db.SetMaxOpenConns(2)
	s := openStore(t, db, Limits{})
	var reads atomic.Int32
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		for range 3 {
			if _, err := s.ReadRows(t.Context(), "c", 0, 10, 1<<20); err != nil {
				return err
			}
			reads.Add(1)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if reads.Load() != 3 {
		t.Fatal("reads did not run")
	}
}

func TestSQLiteSchemaVersionChecked(t *testing.T) {
	_, db := newStore(t)
	if _, err := db.Exec("UPDATE keywire_state_info SET schema = 99"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), db, Options{}); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("another schema was taken: %v", err)
	}
}

// Open counts what the store holds from its own counts: a store reopened
// at its limit refuses one more row, and one reopened below what it holds
// fails Open.
func TestSQLiteCountsWithoutLoading(t *testing.T) {
	s, db := newStore(t)
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		for _, id := range []string{"a", "b", "c"} {
			if _, err := st.Put("c", state.Row{ID: id, Data: make([]byte, 511)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Three rows of 512 bytes in one collection.
	for _, l := range []Limits{{Rows: 3}, {Bytes: 1536}, {Collections: 1}} {
		again := openStore(t, db, l)
		err := again.Update(t.Context(), func(st state.StoreTx) error {
			coll := "c"
			if l.Collections == 1 {
				coll = "d"
			}
			_, err := st.Put(coll, state.Row{ID: "x"})
			return err
		})
		if !errors.Is(err, state.ErrFull) {
			t.Errorf("%+v: %v", l, err)
		}
	}
	for _, l := range []Limits{{Rows: 2}, {Bytes: 1535}} {
		if _, err := Open(t.Context(), db, Options{Limits: l}); !errors.Is(err, state.ErrFull) {
			t.Errorf("reopened below its usage with %+v: %v", l, err)
		}
	}
}

func TestSQLiteLimitsChecked(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "state.db"))
	for _, l := range []Limits{{Rows: -1}, {Rows: 1<<40 + 1}, {Bytes: 1023}, {Bytes: 1<<46 + 1}, {Collections: 1 << 32}} {
		if _, err := Open(t.Context(), db, Options{Limits: l}); err == nil {
			t.Errorf("%+v was taken", l)
		}
	}
	if d := DefaultLimits(); d != (Limits{Rows: 10_000_000, Bytes: 16 << 30, Collections: 65536}) {
		t.Fatalf("defaults %+v", d)
	}
}

func TestSQLitePagesStopAtBytes(t *testing.T) {
	s, _ := newStore(t)
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		for _, id := range []string{"a", "b", "c", "d"} {
			if _, err := st.Put("c", state.Row{ID: id, Data: make([]byte, 99)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	p, err := s.ReadRows(t.Context(), "c", 0, 10, 250)
	if err != nil || len(p.Rows) != 2 || !p.More {
		t.Fatalf("%d rows, more %v, %v", len(p.Rows), p.More, err)
	}
}

// The application's tables live beside the store's and commit with them.
func TestSQLiteSharesDatabaseWithAppTables(t *testing.T) {
	s, db := newStore(t)
	if _, err := db.Exec("CREATE TABLE audit (n INTEGER)"); err != nil {
		t.Fatal(err)
	}
	if err := s.Update(t.Context(), func(st state.StoreTx) error {
		n, ok := state.NativeStoreTx(st.(state.NativeStoreTx)).Native().(*Tx)
		if !ok {
			return errors.New("no native handle")
		}
		if _, err := n.ExecContext(t.Context(), "INSERT INTO audit (n) VALUES (1)"); err != nil {
			return err
		}
		_, err := st.Put("c", state.Row{ID: "a"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM audit").Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit %d %v", n, err)
	}
	if p, _ := s.ReadRows(t.Context(), "c", 0, 10, 1<<20); len(p.Rows) != 1 {
		t.Fatalf("rows %+v", p.Rows)
	}
}

// A State on the store: an Update's native writes commit with its rows,
// and a failed one keeps neither.
func TestStateUpdateWithNative(t *testing.T) {
	s, db := newStore(t)
	st, err := state.Open(t.Context(), state.Options{Store: s, Collections: []state.Collection{{Name: "c", Mode: state.Owned, Access: state.Members}}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if _, err := db.Exec("CREATE TABLE audit (n INTEGER)"); err != nil {
		t.Fatal(err)
	}
	write := func(n int, fail bool) error {
		return st.Update(t.Context(), func(tx state.Tx) error {
			h, ok := state.NativeTx[*Tx](tx)
			if !ok {
				return errors.New("no native handle")
			}
			if _, err := h.ExecContext(t.Context(), "INSERT INTO audit (n) VALUES (?)", n); err != nil {
				return err
			}
			if err := tx.Put("c", "row", []byte{byte(n)}); err != nil {
				return err
			}
			if fail {
				return errors.New("refused")
			}
			return nil
		})
	}
	if err := write(1, false); err != nil {
		t.Fatal(err)
	}
	if err := write(2, true); err == nil {
		t.Fatal("a failed update succeeded")
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM audit").Scan(&n); err != nil || n != 1 {
		t.Fatalf("audit %d %v", n, err)
	}
	if data, ok, err := st.Get(t.Context(), "c", "row"); err != nil || !ok || data.Data[0] != 1 {
		t.Fatalf("row %v %v %v", data, ok, err)
	}
}

// Tables made before results gain the result column at Open, keeping
// their outcomes; an outcome written as a release before results wrote
// it, naming its columns, reads with none.
func TestSQLiteAddsResultColumn(t *testing.T) {
	s, db := newStore(t)
	key := state.CommandKey{ID: [16]byte{1}}
	if err := s.Update(t.Context(), func(tx state.StoreTx) error {
		return tx.PutOutcome(key, state.Outcome{Name: "cmd", Digest: [32]byte{1}, At: 1})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("ALTER TABLE keywire_state_outcomes DROP COLUMN result"); err != nil {
		t.Fatal(err)
	}
	again := openStore(t, db, Limits{})
	if _, err := db.Exec("INSERT INTO keywire_state_outcomes (peer, id, name, digest, rejected, code, message, at) VALUES (?, ?, 'cmd', ?, 0, '', '', 2)",
		make([]byte, 32), bytes.Repeat([]byte{2}, 16), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if err := again.Update(t.Context(), func(st state.StoreTx) error {
		tx := st.(state.ResultStoreTx)
		for _, id := range [][16]byte{{1}, [16]byte(bytes.Repeat([]byte{2}, 16))} {
			if o, r, ok, err := tx.OutcomeResult(state.CommandKey{ID: id}); err != nil || !ok || r != nil {
				t.Fatalf("outcome %x: %+v %x %v %v", id, o, r, ok, err)
			}
		}
		if err := tx.PutOutcomeResult(state.CommandKey{ID: [16]byte{3}}, state.Outcome{Name: "cmd", Digest: [32]byte{3}, At: 3}, []byte("r")); err != nil {
			return err
		}
		n, err := tx.Outcomes()
		if err != nil || n != 3 {
			t.Fatalf("outcomes %d: %v", n, err)
		}
		if size, err := tx.OutcomeResultBytes(); err != nil || size != 1 {
			t.Fatalf("result bytes %d: %v", size, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Opened again, the column is there and nothing is added twice.
	openStore(t, db, Limits{})
}
