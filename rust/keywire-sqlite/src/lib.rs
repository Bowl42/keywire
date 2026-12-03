//! SQLite implementation of keywire's synchronous state store.
//!
//! Each update uses an immediate transaction on its own connection. Reads use
//! separate WAL connections and therefore observe only committed snapshots.
use keywire::state::store::{
    Cancellation, CommandKey, Outcome, OutcomeMeta, Page, Result, Row, Stamp, Store as StoreTrait,
    StoreError, StoreTx,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

fn db(e: rusqlite::Error) -> StoreError {
    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::OperationInterrupted) {
        StoreError::Interrupted
    } else {
        StoreError::Backend(e.to_string())
    }
}

/// Default prefix for the store's tables and indexes.
pub const DEFAULT_PREFIX: &str = "keywire_state_";
/// Maximum concurrently open native query results.
pub const MAX_OPEN_RESULTS: usize = 16;
/// Default maximum simultaneously prepared native statements per update.
pub const MAX_NATIVE_STATEMENTS: usize = 32;
/// Default maximum result columns on one native statement.
pub const DEFAULT_NATIVE_COLUMNS: usize = 2000;
/// Default maximum combined byte length of native result column names.
pub const DEFAULT_NATIVE_COLUMN_BYTES: usize = 1 << 20;
/// Default maximum bytes in the variable fields of one stored outcome.
pub const DEFAULT_OUTCOME_BYTES: usize = 1 << 30;
/// Storage limits. Zero selects the reference default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Maximum rows, including tombstones; default 10,000,000.
    pub rows: u64,
    /// Maximum identifier and data bytes; default 16 GiB.
    pub bytes: u64,
    /// Maximum held collections; default 65,536.
    pub collections: u64,
}
impl Limits {
    fn resolve(self) -> Result<Self> {
        let l = Self {
            rows: if self.rows == 0 {
                10_000_000
            } else {
                self.rows
            },
            bytes: if self.bytes == 0 {
                16 << 30
            } else {
                self.bytes
            },
            collections: if self.collections == 0 {
                65_536
            } else {
                self.collections
            },
        };
        if l.rows > 1 << 40
            || !(1024..=1 << 46).contains(&l.bytes)
            || l.collections > u32::MAX.into()
        {
            return Err(StoreError::Invalid);
        }
        Ok(l)
    }
}
/// Store options.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Table prefix: 1–32 lowercase ASCII letters, digits or underscores,
    /// starting with a letter. An empty prefix selects [`DEFAULT_PREFIX`].
    pub prefix: String,
    /// Storage limits.
    pub limits: Limits,
    /// SQLite lock wait; defaults to five seconds.
    pub busy_timeout: Option<Duration>,
    /// Maximum concurrently held native statements; zero selects
    /// [`MAX_NATIVE_STATEMENTS`].
    pub native_statement_limit: usize,
    /// Maximum native result columns; zero selects [`DEFAULT_NATIVE_COLUMNS`].
    pub native_columns: usize,
    /// Maximum combined native column-name bytes; zero selects
    /// [`DEFAULT_NATIVE_COLUMN_BYTES`].
    pub native_column_bytes: usize,
    /// Maximum combined name, code, and message bytes in one outcome; zero
    /// selects [`DEFAULT_OUTCOME_BYTES`].
    pub outcome_bytes: usize,
}
/// Exact committed or transactional storage usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Currently held rows, bytes, and collections.
    pub used: Limits,
    /// Configured limits.
    pub limits: Limits,
}
/// Signed capacity remaining against a store's limits.
///
/// Fields can be negative when another store with higher limits writes to the
/// same database. The wider type represents every difference of two `u64`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remaining {
    /// Additional rows available.
    pub rows: i128,
    /// Additional identifier and data bytes available.
    pub bytes: i128,
    /// Additional collections available.
    pub collections: i128,
}
impl Usage {
    /// Remaining capacity in each dimension, including negative values.
    pub fn left(self) -> Remaining {
        Remaining {
            rows: i128::from(self.limits.rows) - i128::from(self.used.rows),
            bytes: i128::from(self.limits.bytes) - i128::from(self.used.bytes),
            collections: i128::from(self.limits.collections) - i128::from(self.used.collections),
        }
    }
}

type ConnectionFactory =
    Arc<dyn Fn(Option<&Cancellation>) -> rusqlite::Result<Connection> + Send + Sync>;
fn acquire(factory: &ConnectionFactory, cancellation: Option<&Cancellation>) -> Result<Connection> {
    if let Some(cancel) = cancellation {
        cancel.check()?;
    }
    let result = factory(cancellation);
    if let Some(cancel) = cancellation {
        cancel.check()?;
    }
    result.map_err(db)
}
/// A SQLite store, backed by a file in WAL mode.
pub struct Store {
    path: PathBuf,
    factory: ConnectionFactory,
    prefix: String,
    limits: Limits,
    native_statement_limit: usize,
    native_columns: usize,
    native_column_bytes: usize,
    outcome_bytes: usize,
    epoch: [u8; 16],
    write: Mutex<()>,
    closed: AtomicBool,
    shut: AtomicBool,
    broken: AtomicBool,
    #[cfg(test)]
    fail_end: std::sync::atomic::AtomicU8,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS keywire_state_info (one INTEGER PRIMARY KEY CHECK(one=1), schema INTEGER NOT NULL, epoch BLOB NOT NULL, head INTEGER NOT NULL, drop_floor INTEGER NOT NULL, rows INTEGER NOT NULL, bytes INTEGER NOT NULL, colls INTEGER NOT NULL, meta_epoch BLOB, meta_store_epoch BLOB, meta_clock INTEGER, meta_age INTEGER);
CREATE TABLE IF NOT EXISTS keywire_state_colls (name TEXT PRIMARY KEY, floor INTEGER NOT NULL, tombstones INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS keywire_state_rows (coll TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL, deleted INTEGER NOT NULL, data BLOB, time_ms INTEGER NOT NULL, counter INTEGER NOT NULL, writer BLOB NOT NULL, PRIMARY KEY(coll,id));
CREATE INDEX IF NOT EXISTS keywire_state_rows_version ON keywire_state_rows(coll,version);
CREATE TABLE IF NOT EXISTS keywire_state_outcomes (peer BLOB NOT NULL, id BLOB NOT NULL, name TEXT NOT NULL, digest BLOB NOT NULL, rejected INTEGER NOT NULL, code TEXT NOT NULL, message TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(peer,id));
CREATE INDEX IF NOT EXISTS keywire_state_outcomes_at ON keywire_state_outcomes(at);
"#;
fn valid_prefix(p: &str) -> bool {
    let b = p.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}
fn q(prefix: &str, sql: &str) -> String {
    sql.replace(DEFAULT_PREFIX, prefix)
}
impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .field("prefix", &self.prefix)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
fn check_connection(c: &Connection) -> Result<PathBuf> {
    let mode: String = c
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .map_err(db)?;
    let sync: i64 = c
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .map_err(db)?;
    if !mode.eq_ignore_ascii_case("wal") || sync != 2 {
        return Err(StoreError::Backend(
            "SQLite requires WAL mode and FULL synchronous".into(),
        ));
    }
    check_file(c)
}
fn check_file(c: &Connection) -> Result<PathBuf> {
    let file: String = c
        .query_row(
            "SELECT file FROM pragma_database_list WHERE name='main'",
            [],
            |r| r.get(0),
        )
        .map_err(db)?;
    if file.is_empty() {
        return Err(StoreError::Backend(
            "SQLite requires a database file".into(),
        ));
    }
    Ok(PathBuf::from(file))
}
// SQLite's busy timeout does not observe cancellation. Wait in bounded
// slices so a cancelled update does not wait for the entire lock timeout.
fn begin(conn: &Connection, cancellation: Option<&Cancellation>) -> Result<()> {
    let Some(cancel) = cancellation else {
        return conn.execute_batch("BEGIN IMMEDIATE").map_err(db);
    };
    let millis: u64 = conn
        .pragma_query_value(None, "busy_timeout", |r| r.get(0))
        .map_err(db)?;
    let timeout = Duration::from_millis(millis);
    let start = Instant::now();
    loop {
        cancel.check()?;
        let remaining = timeout.saturating_sub(start.elapsed());
        conn.busy_timeout(remaining.min(Duration::from_millis(50)))
            .map_err(db)?;
        match conn.execute_batch("BEGIN IMMEDIATE") {
            Ok(()) => {
                conn.busy_timeout(timeout).map_err(db)?;
                return Ok(());
            }
            Err(e) => {
                let busy = matches!(&e, rusqlite::Error::SqliteFailure(code, _) if matches!(code.code, rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked));
                cancel.check()?;
                if !busy || start.elapsed() >= timeout {
                    return Err(db(e));
                }
                // SQLITE_LOCKED can return immediately without the busy handler.
                std::thread::yield_now();
            }
        }
    }
}
fn fixed_blob<const N: usize>(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<[u8; N]> {
    row.get_ref(index)?
        .as_blob()
        .map_err(|_| rusqlite::Error::InvalidQuery)?
        .try_into()
        .map_err(|_| rusqlite::Error::InvalidQuery)
}
impl Store {
    /// Open a file-backed store, initializing its schema if needed. The file
    /// must already be configured for WAL; each connection uses FULL sync.
    pub fn new(path: impl AsRef<Path>, options: Options) -> Result<Self> {
        let path = path.as_ref().to_owned();
        if path.as_os_str().is_empty() || path == Path::new(":memory:") {
            return Err(StoreError::Invalid);
        }
        let timeout = options.busy_timeout.unwrap_or(Duration::from_secs(5));
        Self::open_with_factory(
            move || {
                let c = Connection::open(&path)?;
                c.busy_timeout(timeout)?;
                c.pragma_update(None, "synchronous", "FULL")?;
                Ok(c)
            },
            options,
        )
    }
    /// Open using caller-provided, independent connections to one file.
    /// Each must use WAL and FULL synchronization. The factory owns their
    /// lock timeout; [`Options::busy_timeout`] applies only to [`Self::new`].
    /// The application retains its own connections and can share the database.
    pub fn open_with_factory(
        factory: impl Fn() -> rusqlite::Result<Connection> + Send + Sync + 'static,
        options: Options,
    ) -> Result<Self> {
        Self::open_inner(Arc::new(move |_| factory()), options, None)
    }
    /// Open with a factory that cooperatively observes cancellation while
    /// acquiring a connection. The same flag is passed to the factory on each
    /// cancellable operation. For ordinary operations it is initially clear.
    pub fn open_with_cancellable_factory(
        factory: impl Fn(&Cancellation) -> rusqlite::Result<Connection> + Send + Sync + 'static,
        options: Options,
        cancellation: &Cancellation,
    ) -> Result<Self> {
        let factory = move |token: Option<&Cancellation>| {
            if let Some(token) = token {
                factory(token)
            } else {
                factory(&Cancellation::new())
            }
        };
        Self::open_inner(Arc::new(factory), options, Some(cancellation))
    }
    fn open_inner(
        factory: ConnectionFactory,
        options: Options,
        cancellation: Option<&Cancellation>,
    ) -> Result<Self> {
        let limits = options.limits.resolve()?;
        let native_statement_limit = if options.native_statement_limit == 0 {
            MAX_NATIVE_STATEMENTS
        } else {
            options.native_statement_limit
        };
        let native_columns = if options.native_columns == 0 {
            DEFAULT_NATIVE_COLUMNS
        } else {
            options.native_columns
        };
        let native_column_bytes = if options.native_column_bytes == 0 {
            DEFAULT_NATIVE_COLUMN_BYTES
        } else {
            options.native_column_bytes
        };
        let outcome_bytes = if options.outcome_bytes == 0 {
            DEFAULT_OUTCOME_BYTES
        } else {
            options.outcome_bytes
        };
        let prefix = if options.prefix.is_empty() {
            DEFAULT_PREFIX.to_owned()
        } else {
            options.prefix
        };
        if !valid_prefix(&prefix) {
            return Err(StoreError::Invalid);
        }
        let conn = acquire(&factory, cancellation)?;
        let path = check_connection(&conn)?;
        let second = acquire(&factory, cancellation)?;
        if check_file(&second)? != path {
            return Err(StoreError::Backend(
                "SQLite connections must share a file".into(),
            ));
        }
        drop(second);
        conn.set_prepared_statement_cache_capacity(32);
        begin(&conn, cancellation)?;
        if let Some(cancel) = cancellation {
            let cancel = cancel.clone();
            conn.progress_handler(1000, Some(move || cancel.is_cancelled()));
        }
        let result = (|| -> Result<[u8; 16]> {
            conn.execute_batch(&q(&prefix, SCHEMA)).map_err(db)?;
            let info: Option<(i64, [u8; 16], u64, u64, u64)> = conn
                .query_row(
                    &q(
                        &prefix,
                        "SELECT schema,epoch,rows,bytes,colls FROM keywire_state_info WHERE one=1",
                    ),
                    [],
                    |r| {
                        Ok((
                            r.get(0)?,
                            fixed_blob(r, 1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(db)?;
            if let Some((schema, epoch, rows, bytes, colls)) = info {
                if schema != 1 {
                    return Err(StoreError::Backend("unsupported SQLite schema".into()));
                }
                if rows > limits.rows || bytes > limits.bytes || colls > limits.collections {
                    return Err(StoreError::Full);
                }
                Ok(epoch)
            } else {
                let mut epoch = [0; 16];
                getrandom::fill(&mut epoch).map_err(|_| StoreError::Random)?;
                conn.execute(&q(&prefix,"INSERT INTO keywire_state_info(one,schema,epoch,head,drop_floor,rows,bytes,colls) VALUES(1,1,?,0,0,0,0,0)"), [epoch.as_slice()]).map_err(db)?;
                Ok(epoch)
            }
        })();
        let result = result.and_then(|epoch| {
            if let Some(cancel) = cancellation {
                cancel.check()?;
            }
            Ok(epoch)
        });
        let result = match result {
            Err(StoreError::Interrupted)
                if cancellation.is_some_and(Cancellation::is_cancelled) =>
            {
                Err(cancellation
                    .and_then(|c| c.check().err())
                    .unwrap_or(StoreError::Cancelled))
            }
            result => result,
        };
        conn.progress_handler(0, None::<fn() -> bool>);
        let epoch = match result {
            Ok(epoch) => {
                conn.execute_batch("COMMIT")
                    .map_err(|e| StoreError::Indeterminate(e.to_string()))?;
                epoch
            }
            Err(e) => {
                conn.execute_batch("ROLLBACK")
                    .map_err(|e| StoreError::Indeterminate(e.to_string()))?;
                return Err(e);
            }
        };
        Ok(Self {
            path,
            factory,
            prefix,
            limits,
            native_statement_limit,
            native_columns,
            native_column_bytes,
            outcome_bytes,
            epoch,
            write: Mutex::new(()),
            closed: AtomicBool::new(false),
            shut: AtomicBool::new(false),
            broken: AtomicBool::new(false),
            #[cfg(test)]
            fail_end: std::sync::atomic::AtomicU8::new(0),
        })
    }
    fn connection(&self) -> Result<Connection> {
        self.connection_with(None)
    }
    fn connection_with(&self, cancellation: Option<&Cancellation>) -> Result<Connection> {
        let conn = acquire(&self.factory, cancellation)?;
        if check_file(&conn)? != self.path {
            return Err(StoreError::Backend(
                "SQLite connections must share a file".into(),
            ));
        }
        conn.set_prepared_statement_cache_capacity(32);
        Ok(conn)
    }
    fn update_inner(
        &self,
        cancellation: Option<&Cancellation>,
        f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<()>,
    ) -> Result<()> {
        let _lock = self.write.lock().map_err(|_| StoreError::Poisoned)?;
        if self.closed.load(Ordering::Acquire) {
            return Err(StoreError::Backend("SQLite store closed".into()));
        }
        if self.broken.load(Ordering::Acquire) {
            return Err(StoreError::Indeterminate("store must be reopened".into()));
        }
        if let Some(cancellation) = cancellation {
            cancellation.check()?;
        }
        let conn = self.connection_with(cancellation)?;
        check_connection(&conn)?;
        begin(&conn, cancellation)?;
        let counts_result = conn
            .query_row(
                &q(
                    &self.prefix,
                    "SELECT head,drop_floor,rows,bytes,colls FROM keywire_state_info WHERE one=1",
                ),
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .map_err(db);
        let counts = match counts_result {
            Ok(counts) => counts,
            Err(err) => {
                if let Err(rollback) = conn.execute_batch("ROLLBACK") {
                    self.broken.store(true, Ordering::Release);
                    return Err(StoreError::Indeterminate(rollback.to_string()));
                }
                return Err(err);
            }
        };
        if let Some(cancel) = cancellation {
            let cancel = cancel.clone();
            conn.progress_handler(1000, Some(move || cancel.is_cancelled()));
        }
        let mut tx = StoreTransaction {
            head: counts.0,
            drop_floor: counts.1,
            meta: None,
            native: Tx {
                conn,
                prefix: self.prefix.clone(),
                limits: self.limits,
                rows: counts.2,
                bytes: counts.3,
                colls: counts.4,
                sealed: false,
                open_results: Cell::new(0),
                native_statements: Cell::new(0),
                native_statement_limit: self.native_statement_limit,
                native_columns: self.native_columns,
                native_column_bytes: self.native_column_bytes,
                native_generation: Cell::new(0),
                outcome_bytes: self.outcome_bytes,
                cancellation: cancellation.cloned(),
            },
        };
        let result = tx.check_cancelled().and_then(|()| f(&mut tx));
        tx.seal_native();
        let result = result
            .and_then(|()| tx.check_cancelled())
            .and_then(|()| tx.save());
        let result = match result {
            Err(StoreError::Interrupted)
                if cancellation.is_some_and(Cancellation::is_cancelled) =>
            {
                Err(cancellation
                    .and_then(|c| c.check().err())
                    .unwrap_or(StoreError::Cancelled))
            }
            result => result,
        };
        tx.conn.progress_handler(0, None::<fn() -> bool>);
        tx.conn.flush_prepared_statement_cache();
        let end = if result.is_ok() { "COMMIT" } else { "ROLLBACK" };
        #[cfg(test)]
        if self.fail_end.load(Ordering::Relaxed) == if result.is_ok() { 1 } else { 2 } {
            self.broken.store(true, Ordering::Release);
            return Err(StoreError::Indeterminate(
                "injected transaction end failure".into(),
            ));
        }
        if let Err(e) = tx.conn.execute_batch(end) {
            self.broken.store(true, Ordering::Release);
            return Err(StoreError::Indeterminate(e.to_string()));
        }
        // SQLite refuses an explicit close if any statements remain open.
        #[cfg(test)]
        tx.native.conn.close().map_err(|(_, error)| db(error))?;
        result
    }
    fn read_inner(
        &self,
        cancellation: Option<&Cancellation>,
        coll: &str,
        after: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Page> {
        if limit == 0 || after > i64::MAX as u64 {
            return Err(StoreError::Invalid);
        }
        if let Some(cancellation) = cancellation {
            cancellation.check()?;
        }
        let conn = self.connection_with(cancellation)?;
        if let Some(cancel) = cancellation {
            let cancel = cancel.clone();
            conn.progress_handler(1000, Some(move || cancel.is_cancelled()));
        }
        let result = (|| -> Result<Page> {
            conn.execute_batch("BEGIN").map_err(db)?;
            let (head, drop_floor): (u64, u64) = conn
                .query_row(
                    &q(
                        &self.prefix,
                        "SELECT head,drop_floor FROM keywire_state_info WHERE one=1",
                    ),
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(db)?;
            let floor = conn
                .query_row(
                    &q(
                        &self.prefix,
                        "SELECT floor FROM keywire_state_colls WHERE name=?",
                    ),
                    [coll],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db)?
                .unwrap_or(drop_floor);
            let mut page = Page {
                epoch: self.epoch,
                head,
                floor,
                ..Page::default()
            };
            let sql = q(
                &self.prefix,
                "SELECT version,length(CAST(id AS BLOB))+ifnull(length(data),0) FROM keywire_state_rows WHERE coll=? AND version>? ORDER BY version LIMIT ?",
            );
            let mut st = conn.prepare(&sql).map_err(db)?;
            let mut sizes = st
                .query(params![
                    coll,
                    after,
                    limit.saturating_add(1).min(i64::MAX as usize) as i64
                ])
                .map_err(db)?;
            let (mut last, mut size, mut n) = (0u64, 0usize, 0usize);
            while let Some(r) = sizes.next().map_err(db)? {
                let version: u64 = r.get(0).map_err(db)?;
                let len: usize = r.get(1).map_err(db)?;
                if n == limit || (n > 0 && size.saturating_add(len) > max_bytes) {
                    page.more = true;
                    break;
                }
                last = version;
                size = size.saturating_add(len);
                n += 1;
            }
            drop(sizes);
            drop(st);
            if n > 0 {
                let sql = q(
                    &self.prefix,
                    "SELECT id,version,deleted,data,time_ms,counter,writer FROM keywire_state_rows WHERE coll=? AND version>? AND version<=? ORDER BY version",
                );
                let mut st = conn.prepare(&sql).map_err(db)?;
                let iter = st
                    .query_map(params![coll, after, last], |r| {
                        read_row(r, self.limits.bytes)
                    })
                    .map_err(db)?;
                for row in iter {
                    page.rows.push(row.map_err(db)?);
                }
            }
            conn.execute_batch("COMMIT").map_err(db)?;
            Ok(page)
        })();
        conn.progress_handler(0, None::<fn() -> bool>);
        match result {
            Err(StoreError::Interrupted)
                if cancellation.is_some_and(Cancellation::is_cancelled) =>
            {
                Err(cancellation
                    .and_then(|c| c.check().err())
                    .unwrap_or(StoreError::Cancelled))
            }
            Ok(_) if cancellation.is_some_and(Cancellation::is_cancelled) => Err(cancellation
                .and_then(|c| c.check().err())
                .unwrap_or(StoreError::Cancelled)),
            result => result,
        }
    }
    fn outcome_inner(
        &self,
        cancellation: Option<&Cancellation>,
        key: CommandKey,
    ) -> Result<Option<Outcome>> {
        if let Some(cancellation) = cancellation {
            cancellation.check()?;
        }
        let conn = self.connection_with(cancellation)?;
        if let Some(cancel) = cancellation {
            let cancel = cancel.clone();
            conn.progress_handler(1000, Some(move || cancel.is_cancelled()));
        }
        let result = conn
            .query_row(
                &q(&self.prefix, OUTCOME),
                params![key.peer.as_slice(), key.id.as_slice()],
                |r| read_outcome(r, self.outcome_bytes),
            )
            .optional()
            .map_err(db);
        conn.progress_handler(0, None::<fn() -> bool>);
        match result {
            Err(StoreError::Interrupted)
                if cancellation.is_some_and(Cancellation::is_cancelled) =>
            {
                Err(cancellation
                    .and_then(|c| c.check().err())
                    .unwrap_or(StoreError::Cancelled))
            }
            Ok(_) if cancellation.is_some_and(Cancellation::is_cancelled) => Err(cancellation
                .and_then(|c| c.check().err())
                .unwrap_or(StoreError::Cancelled)),
            result => result,
        }
    }
    /// Return exact counts from the latest committed snapshot.
    pub fn usage(&self) -> Result<Usage> {
        if self.shut.load(Ordering::Acquire) {
            return Err(StoreError::Backend("SQLite store closed".into()));
        }
        let conn = self.connection()?;
        let used = conn
            .query_row(
                &q(
                    &self.prefix,
                    "SELECT rows,bytes,colls FROM keywire_state_info WHERE one=1",
                ),
                [],
                |r| {
                    Ok(Limits {
                        rows: r.get(0)?,
                        bytes: r.get(1)?,
                        collections: r.get(2)?,
                    })
                },
            )
            .map_err(db)?;
        Ok(Usage {
            used,
            limits: self.limits,
        })
    }
}
fn read_row(r: &rusqlite::Row<'_>, max_bytes: u64) -> rusqlite::Result<Row> {
    let id = r
        .get_ref(0)?
        .as_str()
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
    let data_len = match r.get_ref(3)? {
        rusqlite::types::ValueRef::Null => 0,
        value => value
            .as_blob()
            .map_err(|_| rusqlite::Error::InvalidQuery)?
            .len(),
    };
    let size = id
        .len()
        .checked_add(data_len)
        .ok_or(rusqlite::Error::InvalidQuery)?;
    if u64::try_from(size).map_err(|_| rusqlite::Error::InvalidQuery)? > max_bytes {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let version: i64 = r.get(1)?;
    let time: i64 = r.get(4)?;
    let counter: i64 = r.get(5)?;
    if !(0..=u32::MAX as i64).contains(&counter) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(Row {
        id: r.get(0)?,
        version: version as u64,
        deleted: r.get(2)?,
        data: r.get::<_, Option<Vec<u8>>>(3)?.unwrap_or_default(),
        stamp: Stamp {
            time_ms: time as u64,
            counter: counter as u32,
            writer: fixed_blob(r, 6)?,
        },
    })
}
fn read_outcome(r: &rusqlite::Row<'_>, max_bytes: usize) -> rusqlite::Result<Outcome> {
    let mut bytes = 0usize;
    for index in [0, 3, 4] {
        let value = r
            .get_ref(index)?
            .as_str()
            .map_err(|_| rusqlite::Error::InvalidQuery)?;
        bytes = bytes
            .checked_add(value.len())
            .ok_or(rusqlite::Error::InvalidQuery)?;
    }
    if bytes > max_bytes {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let at: i64 = r.get(5)?;
    Ok(Outcome {
        name: r.get(0)?,
        digest: fixed_blob(r, 1)?,
        rejected: r.get(2)?,
        code: r.get(3)?,
        message: r.get(4)?,
        at: at as u64,
    })
}
const OUTCOME: &str =
    "SELECT name,digest,rejected,code,message,at FROM keywire_state_outcomes WHERE peer=? AND id=?";
impl StoreTrait for Store {
    fn open(&self) -> Result<[u8; 16]> {
        Ok(self.epoch)
    }
    fn update(&self, f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<()>) -> Result<()> {
        self.update_inner(None, f)
    }
    fn update_cancellable(
        &self,
        cancellation: &Cancellation,
        f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<()>,
    ) -> Result<()> {
        self.update_inner(Some(cancellation), f)
    }
    fn read_rows(&self, coll: &str, after: u64, limit: usize, max_bytes: usize) -> Result<Page> {
        self.read_inner(None, coll, after, limit, max_bytes)
    }
    fn read_rows_cancellable(
        &self,
        cancellation: &Cancellation,
        coll: &str,
        after: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Page> {
        self.read_inner(Some(cancellation), coll, after, limit, max_bytes)
    }
    fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>> {
        self.outcome_inner(None, key)
    }
    fn outcome_cancellable(
        &self,
        cancellation: &Cancellation,
        key: CommandKey,
    ) -> Result<Option<Outcome>> {
        self.outcome_inner(Some(cancellation), key)
    }
    fn close(&self) -> Result<()> {
        self.shut.store(true, Ordering::Release);
        let _guard = self.write.lock().map_err(|_| StoreError::Poisoned)?;
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}
/// Borrowed SQLite transaction exposed by [`StoreTx::native`].
/// It is valid only inside an update; its SQL must not touch store tables.
/// The handle exposes native SQL, not the enclosing store's row operations.
///
/// ```compile_fail
/// use keywire::state::store::{Row, StoreTx};
/// fn bypass(tx: &mut keywire_sqlite::Tx) {
///     let _ = tx.put("collection", Row::default());
/// }
/// ```
#[derive(Debug)]
pub struct Tx {
    conn: Connection,
    prefix: String,
    limits: Limits,
    rows: u64,
    bytes: u64,
    colls: u64,
    sealed: bool,
    open_results: Cell<usize>,
    native_statements: Cell<usize>,
    native_statement_limit: usize,
    native_columns: usize,
    native_column_bytes: usize,
    native_generation: Cell<u64>,
    outcome_bytes: usize,
    cancellation: Option<Cancellation>,
}
// The native handle is deliberately separate: it cannot call store methods
// or bypass the caller's state-level transaction policy.
struct StoreTransaction {
    native: Tx,
    head: u64,
    drop_floor: u64,
    meta: Option<OutcomeMeta>,
}
impl std::ops::Deref for StoreTransaction {
    type Target = Tx;
    fn deref(&self) -> &Tx {
        &self.native
    }
}
impl std::ops::DerefMut for StoreTransaction {
    fn deref_mut(&mut self) -> &mut Tx {
        &mut self.native
    }
}
struct OpenResult<'a>(&'a Cell<usize>);
impl Drop for OpenResult<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}
/// A prepared native statement, valid for the duration of its update.
///
/// A statement can lend a result independently of other statements. Dropping the
/// statement finalizes it, while dropping, closing, or exhausting its result
/// releases the result slot.
pub struct NativeStatement<'tx> {
    statement: rusqlite::Statement<'tx>,
    columns: Vec<String>,
    sql: &'tx str,
    generation: u64,
    tx: &'tx Tx,
    _slot: OpenResult<'tx>,
}
impl std::fmt::Debug for NativeStatement<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeStatement").finish_non_exhaustive()
    }
}
impl<'tx> NativeStatement<'tx> {
    /// Start a query, stepping it once before returning. Hold its result until
    /// it is exhausted, closed, or dropped.
    pub fn query(&mut self, params: impl rusqlite::Params) -> Result<NativeRows<'_, 'tx>> {
        if self.tx.sealed {
            return Err(StoreError::TransactionDone);
        }
        if self.tx.open_results.get() >= MAX_OPEN_RESULTS {
            return Err(StoreError::TooManyResults);
        }
        self.tx.check_cancelled()?;
        if self.generation != self.tx.native_generation.get() {
            let statement = self.tx.conn.prepare(self.sql).map_err(db)?;
            let columns = self.tx.column_metadata(&statement)?;
            self.statement = statement;
            self.columns = columns;
            self.generation = self.tx.native_generation.get();
        }
        self.tx.open_results.set(self.tx.open_results.get() + 1);
        let slot = OpenResult(&self.tx.open_results);
        let writes = !self.statement.readonly();
        let mut rows = self.statement.query(params).map_err(db)?;
        let prefetched = rows.next().map_err(db)?.is_some();
        if writes {
            self.tx.advance_native_generation();
            self.generation = self.tx.native_generation.get();
        }
        Ok(NativeRows {
            rows: Some(rows),
            prefetched,
            finished: !prefetched,
            columns: &self.columns,
            slot: Some(slot),
        })
    }
}
/// A native query result, borrowed from its prepared statement.
/// Exhausting or closing it immediately releases one of the result slots.
pub struct NativeRows<'stmt, 'tx> {
    rows: Option<rusqlite::Rows<'stmt>>,
    prefetched: bool,
    finished: bool,
    columns: &'stmt [String],
    slot: Option<OpenResult<'tx>>,
}
impl std::fmt::Debug for NativeRows<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeRows")
            .field("open", &self.slot.is_some())
            .finish()
    }
}
impl<'stmt> NativeRows<'stmt, '_> {
    /// Advance to the next row, closing the result at end of input.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> rusqlite::Result<Option<&rusqlite::Row<'stmt>>> {
        use rusqlite::fallible_streaming_iterator::FallibleStreamingIterator;
        if self.finished {
            self.slot.take();
            return Ok(None);
        }
        let Some(rows) = &mut self.rows else {
            return Ok(None);
        };
        if self.prefetched {
            self.prefetched = false;
            return Ok(<rusqlite::Rows<'stmt> as FallibleStreamingIterator>::get(
                &*rows,
            ));
        }
        let result = rows.next();
        if !matches!(&result, Ok(Some(_))) {
            self.slot.take();
        }
        result
    }
    /// Return the column names while the result remains open.
    pub fn columns(&self) -> Option<Vec<&str>> {
        self.slot.as_ref()?;
        Some(self.columns.iter().map(String::as_str).collect())
    }
    /// Close this result and release its slot. This is idempotent.
    pub fn close(&mut self) {
        self.rows.take();
        self.slot.take();
    }
}
impl Tx {
    fn advance_native_generation(&self) {
        self.native_generation
            .set(self.native_generation.get().wrapping_add(1));
    }
    fn column_metadata(&self, statement: &rusqlite::Statement<'_>) -> Result<Vec<String>> {
        let count = statement.column_count();
        if count > self.native_columns {
            return Err(StoreError::Full);
        }
        let mut bytes = 0usize;
        for index in 0..count {
            let name = statement.column_name(index).map_err(db)?;
            bytes = bytes.checked_add(name.len()).ok_or(StoreError::Full)?;
            if bytes > self.native_column_bytes {
                return Err(StoreError::Full);
            }
        }
        let mut columns = Vec::with_capacity(count);
        for index in 0..count {
            columns.push(statement.column_name(index).map_err(db)?.to_owned());
        }
        Ok(columns)
    }
    fn check_cancelled(&self) -> Result<()> {
        if let Some(cancellation) = &self.cancellation {
            cancellation.check()?;
        }
        Ok(())
    }
    fn sql(&self, s: &str) -> String {
        q(&self.prefix, s)
    }
    fn exec(&self, s: &str, p: impl rusqlite::Params) -> Result<usize> {
        self.conn
            .prepare_cached(&self.sql(s))
            .map_err(db)?
            .execute(p)
            .map_err(db)
    }
    /// Current transaction usage, including its writes.
    pub fn usage(&self) -> Result<Usage> {
        if self.sealed {
            return Err(StoreError::TransactionDone);
        }
        self.check_cancelled()?;
        Ok(Usage {
            used: Limits {
                rows: self.rows,
                bytes: self.bytes,
                collections: self.colls,
            },
            limits: self.limits,
        })
    }
    /// Execute one permitted SQL statement atomically with this update.
    /// Any returned rows are drained; the result is SQLite's changed-row count.
    pub fn execute(&self, sql: &str, params: impl rusqlite::Params) -> Result<usize> {
        if self.sealed {
            return Err(StoreError::TransactionDone);
        }
        check_statement(sql)?;
        self.check_cancelled()?;
        let mut statement = self.conn.prepare(sql).map_err(db)?;
        let writes = !statement.readonly();
        let mut rows = statement.query(params).map_err(db)?;
        while rows.next().map_err(db)?.is_some() {}
        drop(rows);
        if writes {
            self.advance_native_generation();
        }
        usize::try_from(self.conn.changes()).map_err(|_| StoreError::Full)
    }
    /// Prepare one permitted native SQL statement for queries within this update.
    ///
    /// Prepared statements and their results cannot outlive the update. Results
    /// from separate statements may be held concurrently, up to
    /// [`MAX_OPEN_RESULTS`]. The statement limit is set by
    /// [`Options::native_statement_limit`]; result metadata is bounded by
    /// [`Options::native_columns`] and [`Options::native_column_bytes`].
    pub fn prepare<'tx>(&'tx self, sql: &'tx str) -> Result<NativeStatement<'tx>> {
        if self.sealed {
            return Err(StoreError::TransactionDone);
        }
        check_statement(sql)?;
        self.check_cancelled()?;
        if self.native_statements.get() >= self.native_statement_limit {
            return Err(StoreError::TooManyStatements);
        }
        self.native_statements.set(self.native_statements.get() + 1);
        let slot = OpenResult(&self.native_statements);
        let statement = self.conn.prepare(sql).map_err(db)?;
        let columns = self.column_metadata(&statement)?;
        Ok(NativeStatement {
            statement,
            columns,
            sql,
            generation: self.native_generation.get(),
            tx: self,
            _slot: slot,
        })
    }
    /// Query a permitted SQL statement; the result is consumed in the callback.
    /// Up to [`MAX_OPEN_RESULTS`] results can be open at once.
    pub fn query<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        f: impl FnOnce(&mut NativeRows<'_, '_>) -> rusqlite::Result<T>,
    ) -> Result<T> {
        if self.sealed {
            return Err(StoreError::TransactionDone);
        }
        check_statement(sql)?;
        if self.open_results.get() >= MAX_OPEN_RESULTS {
            return Err(StoreError::TooManyResults);
        }
        self.check_cancelled()?;
        let mut statement = self.prepare(sql)?;
        let mut rows = statement.query(params)?;
        f(&mut rows).map_err(db)
    }
}
impl StoreTransaction {
    fn save(&self) -> Result<()> {
        self.exec(
            "UPDATE keywire_state_info SET head=?,drop_floor=?,rows=?,bytes=?,colls=? WHERE one=1",
            params![
                self.head,
                self.drop_floor,
                self.rows,
                self.bytes,
                self.colls
            ],
        )?;
        if let Some(meta) = &self.meta {
            self.exec("UPDATE keywire_state_info SET meta_epoch=?,meta_store_epoch=?,meta_clock=?,meta_age=? WHERE one=1", params![meta.epoch.as_slice(), meta.store_epoch.as_slice(), meta.clock as i64, meta.age_ms as i64])?;
        }
        Ok(())
    }
    fn next(&self) -> Result<u64> {
        if self.head >= i64::MAX as u64 {
            Err(StoreError::Full)
        } else {
            Ok(self.head + 1)
        }
    }
    fn coll(&mut self, c: &str) -> Result<()> {
        let exists: bool = self
            .conn
            .prepare_cached(
                &self.sql("SELECT EXISTS(SELECT 1 FROM keywire_state_colls WHERE name=?)"),
            )
            .map_err(db)?
            .query_row([c], |r| r.get(0))
            .map_err(db)?;
        if !exists {
            if self.colls >= self.limits.collections {
                return Err(StoreError::Full);
            }
            self.exec(
                "INSERT INTO keywire_state_colls(name,floor,tombstones) VALUES(?,?,0)",
                params![c, self.drop_floor],
            )?;
            self.colls += 1;
        }
        Ok(())
    }
    fn old(&self, c: &str, id: &str) -> Result<Option<(u64, bool, u64)>> {
        self.conn.prepare_cached(&self.sql("SELECT version,deleted,length(CAST(id AS BLOB))+ifnull(length(data),0) FROM keywire_state_rows WHERE coll=? AND id=?")).map_err(db)?.query_row(params![c,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(db)
    }
}
impl StoreTx for StoreTransaction {
    fn native(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(&mut self.native)
    }
    fn seal_native(&mut self) {
        self.native.sealed = true;
    }
    fn get(&mut self, c: &str, id: &str) -> Result<Option<Row>> {
        self.check_cancelled()?;
        self.conn.prepare_cached(&self.sql("SELECT id,version,deleted,data,time_ms,counter,writer FROM keywire_state_rows WHERE coll=? AND id=?")).map_err(db)?.query_row(params![c,id], |r| read_row(r, self.limits.bytes)).optional().map_err(db)
    }
    fn put(&mut self, c: &str, mut row: Row) -> Result<u64> {
        self.check_cancelled()?;
        if row.deleted {
            row.data = Vec::new();
        }
        let old = self.old(c, &row.id)?;
        let rows = self
            .rows
            .checked_add(u64::from(old.is_none()))
            .ok_or(StoreError::Full)?;
        let bytes = self
            .bytes
            .checked_sub(old.map_or(0, |o| o.2))
            .and_then(|n| n.checked_add(row.id.len() as u64))
            .and_then(|n| n.checked_add(row.data.len() as u64))
            .ok_or(StoreError::Full)?;
        if rows > self.limits.rows || bytes > self.limits.bytes {
            return Err(StoreError::Full);
        }
        let v = self.next()?;
        self.coll(c)?;
        self.exec("INSERT OR REPLACE INTO keywire_state_rows(coll,id,version,deleted,data,time_ms,counter,writer) VALUES(?,?,?,?,?,?,?,?)",params![c,row.id,v,row.deleted,row.data,row.stamp.time_ms as i64,row.stamp.counter,row.stamp.writer.as_slice()])?;
        let delta = i32::from(row.deleted) - i32::from(old.is_some_and(|o| o.1));
        if delta != 0 {
            self.exec(
                "UPDATE keywire_state_colls SET tombstones=tombstones+? WHERE name=?",
                params![delta, c],
            )?;
        }
        self.head = v;
        self.rows = rows;
        self.bytes = bytes;
        Ok(v)
    }
    fn purge(&mut self, c: &str, id: &str) -> Result<()> {
        self.check_cancelled()?;
        if let Some((v, true, size)) = self.old(c, id)? {
            let rows = self.rows.checked_sub(1).ok_or(StoreError::Invalid)?;
            let bytes = self.bytes.checked_sub(size).ok_or(StoreError::Invalid)?;
            self.exec(
                "DELETE FROM keywire_state_rows WHERE coll=? AND id=?",
                params![c, id],
            )?;
            self.exec("UPDATE keywire_state_colls SET tombstones=tombstones-1,floor=max(floor,?) WHERE name=?",params![v,c])?;
            self.rows = rows;
            self.bytes = bytes;
        }
        Ok(())
    }
    fn discard(&mut self, c: &str) -> Result<()> {
        self.check_cancelled()?;
        let v = self.next()?;
        self.coll(c)?;
        let (n, size) = self.clear_rows(c)?;
        self.exec(
            "UPDATE keywire_state_colls SET tombstones=0,floor=? WHERE name=?",
            params![v, c],
        )?;
        self.rows -= n;
        self.bytes -= size;
        self.head = v;
        Ok(())
    }
    fn drop_collection(&mut self, c: &str) -> Result<()> {
        self.check_cancelled()?;
        let held: bool = self
            .conn
            .prepare_cached(
                &self.sql("SELECT EXISTS(SELECT 1 FROM keywire_state_colls WHERE name=?)"),
            )
            .map_err(db)?
            .query_row([c], |r| r.get(0))
            .map_err(db)?;
        if held {
            let v = self.next()?;
            if self.colls == 0 {
                return Err(StoreError::Invalid);
            }
            let (n, size) = self.clear_rows(c)?;
            self.exec("DELETE FROM keywire_state_colls WHERE name=?", [c])?;
            self.rows -= n;
            self.bytes -= size;
            self.colls -= 1;
            self.head = v;
            self.drop_floor = v;
        }
        Ok(())
    }
    fn tombstones(&mut self, c: &str) -> Result<usize> {
        self.check_cancelled()?;
        Ok(self
            .conn
            .prepare_cached(&self.sql("SELECT tombstones FROM keywire_state_colls WHERE name=?"))
            .map_err(db)?
            .query_row([c], |r| r.get(0))
            .optional()
            .map_err(db)?
            .unwrap_or(0))
    }
    fn oldest_tombstone(&mut self, c: &str) -> Result<Option<String>> {
        self.check_cancelled()?;
        self.conn.prepare_cached(&self.sql("SELECT id FROM keywire_state_rows WHERE coll=? AND deleted=1 ORDER BY version LIMIT 1")).map_err(db)?.query_row([c], |r| {
            let id = r.get_ref(0)?.as_str().map_err(|_| rusqlite::Error::InvalidQuery)?;
            if u64::try_from(id.len()).map_err(|_| rusqlite::Error::InvalidQuery)? > self.limits.bytes {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Ok(id.to_owned())
        }).optional().map_err(db)
    }
    fn outcome(&mut self, k: CommandKey) -> Result<Option<Outcome>> {
        self.check_cancelled()?;
        self.conn
            .prepare_cached(&self.sql(OUTCOME))
            .map_err(db)?
            .query_row(params![k.peer.as_slice(), k.id.as_slice()], |r| {
                read_outcome(r, self.outcome_bytes)
            })
            .optional()
            .map_err(db)
    }
    fn put_outcome(&mut self, k: CommandKey, o: Outcome) -> Result<()> {
        self.check_cancelled()?;
        if o.at > i64::MAX as u64 {
            return Err(StoreError::Invalid);
        }
        let bytes = o
            .name
            .len()
            .checked_add(o.code.len())
            .and_then(|n| n.checked_add(o.message.len()))
            .ok_or(StoreError::Full)?;
        if bytes > self.outcome_bytes {
            return Err(StoreError::Full);
        }
        self.exec("INSERT OR REPLACE INTO keywire_state_outcomes(peer,id,name,digest,rejected,code,message,at) VALUES(?,?,?,?,?,?,?,?)",params![k.peer.as_slice(),k.id.as_slice(),o.name,o.digest.as_slice(),o.rejected,o.code,o.message,o.at])?;
        Ok(())
    }
    fn outcomes(&mut self) -> Result<usize> {
        self.check_cancelled()?;
        self.conn
            .prepare_cached(&self.sql("SELECT count(*) FROM keywire_state_outcomes"))
            .map_err(db)?
            .query_row([], |r| r.get(0))
            .map_err(db)
    }
    fn drop_outcomes(&mut self, before: u64, max: usize) -> Result<usize> {
        if max == 0 {
            return Ok(0);
        }
        self.check_cancelled()?;
        self.exec("DELETE FROM keywire_state_outcomes WHERE rowid IN (SELECT rowid FROM keywire_state_outcomes WHERE at<? ORDER BY at LIMIT ?)",params![before.min(i64::MAX as u64),max.min(i64::MAX as usize) as i64])
    }
    fn drop_all_outcomes(&mut self) -> Result<()> {
        self.check_cancelled()?;
        self.exec("DELETE FROM keywire_state_outcomes", [])?;
        Ok(())
    }
    fn outcome_meta(&mut self) -> Result<Option<OutcomeMeta>> {
        if let Some(meta) = &self.meta {
            return Ok(Some(meta.clone()));
        }
        self.check_cancelled()?;
        self.conn.prepare_cached(&self.sql("SELECT meta_epoch,meta_store_epoch,meta_clock,meta_age FROM keywire_state_info WHERE one=1")).map_err(db)?.query_row([], |r| {
            if matches!(r.get_ref(0)?, rusqlite::types::ValueRef::Null) { return Ok(None); }
            let clock: i64 = r.get(2)?;
            let age: i64 = r.get(3)?;
            Ok(Some(OutcomeMeta { epoch: fixed_blob(r, 0)?, store_epoch: fixed_blob(r, 1)?, clock: clock as u64, age_ms: age as u64 }))
        }).map_err(db)
    }
    fn set_outcome_meta(&mut self, m: OutcomeMeta) -> Result<()> {
        self.meta = Some(m);
        Ok(())
    }
}
impl StoreTransaction {
    fn clear_rows(&self, c: &str) -> Result<(u64, u64)> {
        let (n,size)=self.conn.prepare_cached(&self.sql("SELECT count(*),ifnull(sum(length(CAST(id AS BLOB))+ifnull(length(data),0)),0) FROM keywire_state_rows WHERE coll=?")).map_err(db)?.query_row([c],|r|Ok((r.get(0)?,r.get(1)?))).map_err(db)?;
        if n > self.rows || size > self.bytes {
            return Err(StoreError::Invalid);
        }
        self.exec("DELETE FROM keywire_state_rows WHERE coll=?", [c])?;
        Ok((n, size))
    }
}

// Only the first three tokens need interpretation. Quoted strings, comments,
// and identifiers are skipped without treating their semicolons as separators.
fn check_statement(sql: &str) -> Result<()> {
    let s = sql.as_bytes();
    let mut i = 0;
    let mut tokens = 0;
    let mut ended = false;
    let mut words = Vec::with_capacity(3);
    while i < s.len() {
        let c = s[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'-' && s.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < s.len() && s[i] != b'\n' {
                i += 1
            }
            continue;
        }
        if c == b'/' && s.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < s.len() && !(s[i] == b'*' && s[i + 1] == b'/') {
                i += 1
            }
            if i + 1 >= s.len() {
                return Err(StoreError::NotOneStatement);
            }
            i += 2;
            continue;
        }
        if ended {
            return Err(StoreError::NotOneStatement);
        }
        if c == b';' {
            if tokens == 0 {
                return Err(StoreError::NotOneStatement);
            }
            ended = true;
            i += 1;
            continue;
        }
        let start = i;
        let word = c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 128;
        if c == b'\'' || c == b'"' || c == b'`' || c == b'[' {
            let close = if c == b'[' { b']' } else { c };
            i += 1;
            let mut closed = false;
            while i < s.len() {
                if s[i] == close {
                    i += 1;
                    if c != b'[' && s.get(i) == Some(&close) {
                        i += 1;
                        continue;
                    }
                    closed = true;
                    break;
                }
                i += 1
            }
            if !closed {
                return Err(StoreError::NotOneStatement);
            }
        } else if word {
            i += 1;
            while i < s.len()
                && (s[i].is_ascii_alphanumeric() || s[i] == b'_' || s[i] == b'$' || s[i] >= 128)
            {
                i += 1
            }
        } else {
            i += 1
        }
        if tokens == 0 && !word {
            return Err(StoreError::StatementRefused);
        }
        if word && words.len() == tokens && tokens < 3 {
            words.push(&sql[start..i]);
        }
        tokens += 1;
    }
    if tokens == 0 {
        return Err(StoreError::NotOneStatement);
    }
    if ![
        "SELECT", "VALUES", "WITH", "INSERT", "REPLACE", "UPDATE", "DELETE", "CREATE", "DROP",
        "ALTER",
    ]
    .iter()
    .any(|word| words[0].eq_ignore_ascii_case(word))
    {
        return Err(StoreError::StatementRefused);
    }
    if words[0].eq_ignore_ascii_case("CREATE") {
        let mut second = words.get(1).copied();
        if second
            .is_some_and(|w| w.eq_ignore_ascii_case("TEMP") || w.eq_ignore_ascii_case("TEMPORARY"))
        {
            second = words.get(2).copied()
        }
        if second.is_some_and(|w| w.eq_ignore_ascii_case("TRIGGER")) {
            return Err(StoreError::StatementRefused);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn statement_lexer() {
        for s in [
            "INSERT INTO t VALUES (1); COMMIT;",
            "SELECT 1; SELECT 2",
            "SELECT 1;;",
            ";",
            "",
            " -- only a comment",
            "SELECT 'unterminated",
            "SELECT \"unterminated",
            "SELECT /* unterminated",
            "SELECT [unterminated",
            "BEGIN",
            "PRAGMA x",
            "CREATE TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END",
            "CREATE TEMP TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END",
            "create temp trigger t after insert on a begin select 1; end;",
            "CREATE TEMPORARY TRIGGER IF NOT EXISTS t AFTER INSERT ON a BEGIN SELECT 1; END",
            "CREATE /* c */ TRIGGER t AFTER INSERT ON a BEGIN SELECT 1; END",
            "CREATE TABLE trigger (begin); COMMIT; END",
            "CREATE TABLE t (x); CREATE TABLE u (y)",
        ] {
            assert!(check_statement(s).is_err(), "{s}");
        }
        for s in [
            "SELECT 1",
            "SELECT 1;",
            "SELECT 1; -- done\n /* really */",
            "SELECT 'a;b', \"c;d\", `e;f`, [g;h], x'00' -- ;\n",
            "SELECT 'it''s; fine'",
            "/* ; */ SELECT 1 /* ; */",
            "CREATE TABLE trigger (begin)",
            "CREATE TEMP TABLE trigger (x)",
            "CREATE TABLE \"trigger\" (\"end\");",
            "CREATE INDEX trigger ON t (x)",
        ] {
            assert!(check_statement(s).is_ok(), "{s}");
        }
    }
    #[test]
    fn statement_refusal_categories_match_reference() {
        for sql in [
            "",
            ";",
            "SELECT 1;;",
            "SELECT 1; SELECT 2",
            "SELECT 'unterminated",
            "SELECT /* unterminated",
        ] {
            assert!(
                matches!(check_statement(sql), Err(StoreError::NotOneStatement)),
                "{sql}"
            );
        }
        for sql in [
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT x",
            "PRAGMA x",
            "ATTACH 'x' AS y",
            "DETACH y",
            "VACUUM",
            "ANALYZE",
            "REINDEX",
            "CREATE TRIGGER x",
            "EXPLAIN SELECT 1",
            "(SELECT 1)",
            "1",
        ] {
            assert!(
                matches!(check_statement(sql), Err(StoreError::StatementRefused)),
                "{sql}"
            );
        }
        for sql in [
            "SELECT 1",
            "VALUES (1)",
            "WITH x AS (SELECT 1) SELECT * FROM x",
            "INSERT INTO t VALUES (1)",
            "REPLACE INTO t VALUES (1)",
            "UPDATE t SET x = 1",
            "DELETE FROM t",
            "CREATE TABLE t (x)",
            "DROP TABLE t",
            "ALTER TABLE t ADD y",
        ] {
            assert!(check_statement(sql).is_ok(), "{sql}");
        }
    }
    #[test]
    fn statement_cache_is_reused_and_cleared() {
        use rusqlite::StatementStatus;
        let conn = Connection::open_in_memory().unwrap();
        conn.set_prepared_statement_cache_capacity(32);
        for _ in 0..50 {
            conn.prepare_cached("SELECT ?1")
                .unwrap()
                .query_row([1], |r| r.get::<_, i64>(0))
                .unwrap();
        }
        assert_eq!(
            conn.prepare_cached("SELECT ?1")
                .unwrap()
                .get_status(StatementStatus::Run),
            50
        );
        conn.flush_prepared_statement_cache();
        assert_eq!(
            conn.prepare_cached("SELECT ?1")
                .unwrap()
                .get_status(StatementStatus::Run),
            0
        );
    }
    #[test]
    fn transaction_reuses_its_prepared_statements() {
        use rusqlite::StatementStatus;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute("CREATE TABLE audit(id TEXT)", []).unwrap();
        drop(conn);
        let store = Store::new(&path, Options::default()).unwrap();
        store.update(&mut |t| {
            for i in 0..50 {
                let id = i.to_string();
                t.put("c", Row { id: id.clone(), ..Row::default() })?;
                t.native().unwrap().downcast_mut::<Tx>().unwrap().execute("INSERT INTO audit VALUES (?1)", [id.as_str()])?;
                assert!(t.get("c", &id)?.is_some());
            }
            let native = t.native().unwrap().downcast_mut::<Tx>().unwrap();
            let query = native.sql("SELECT id,version,deleted,data,time_ms,counter,writer FROM keywire_state_rows WHERE coll=? AND id=?");
            assert_eq!(native.conn.prepare_cached(&query).map_err(db)?.get_status(StatementStatus::Run), 50);
            Ok(())
        }).unwrap();
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            conn.query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, u64>(0))
                .unwrap(),
            50
        );
    }
    #[test]
    fn concurrent_commits_and_rollbacks_close_all_statements() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        drop(conn);
        let store = Arc::new(Store::new(path, Options::default()).unwrap());
        let threads = (0..8)
            .map(|worker| {
                let store = store.clone();
                std::thread::spawn(move || {
                    for index in 0..10 {
                        let id = format!("{worker}-{index}");
                        let result = store.update(&mut |tx| {
                            tx.put(
                                "c",
                                Row {
                                    id: id.clone(),
                                    ..Row::default()
                                },
                            )?;
                            assert!(tx.get("c", &id)?.is_some());
                            if index % 3 == 0 {
                                Err(StoreError::Invalid)
                            } else {
                                Ok(())
                            }
                        });
                        if index % 3 == 0 {
                            assert!(matches!(result, Err(StoreError::Invalid)));
                        } else {
                            result.unwrap();
                        }
                    }
                })
            })
            .collect::<Vec<_>>();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(store.usage().unwrap().used.rows, 48);
    }

    #[test]
    fn statement_cache_is_new_after_every_update_outcome() {
        use rusqlite::StatementStatus;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        drop(conn);
        let store = Store::new(&path, Options::default()).unwrap();
        let query = "SELECT id,version,deleted,data,time_ms,counter,writer FROM keywire_state_rows WHERE coll=? AND id=?";
        for mode in 0..3 {
            let cancellation = Cancellation::new();
            let result = store.update_cancellable(&cancellation, &mut |tx| {
                for _ in 0..5 {
                    assert!(tx.get("c", "missing")?.is_none());
                }
                let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
                assert_eq!(
                    native
                        .conn
                        .prepare_cached(&native.sql(query))
                        .map_err(db)?
                        .get_status(StatementStatus::Run),
                    5
                );
                if mode == 1 {
                    return Err(StoreError::Invalid);
                }
                if mode == 2 {
                    cancellation.cancel();
                }
                Ok(())
            });
            assert_eq!(result.is_ok(), mode == 0);
            store
                .update(&mut |tx| {
                    assert!(tx.get("c", "missing")?.is_none());
                    let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
                    assert_eq!(
                        native
                            .conn
                            .prepare_cached(&native.sql(query))
                            .map_err(db)?
                            .get_status(StatementStatus::Run),
                        1
                    );
                    Ok(())
                })
                .unwrap();
        }
        store.fail_end.store(1, Ordering::Relaxed);
        let result = store.update(&mut |tx| {
            for _ in 0..5 {
                assert!(tx.get("c", "missing")?.is_none());
            }
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            assert_eq!(
                native
                    .conn
                    .prepare_cached(&native.sql(query))
                    .map_err(db)?
                    .get_status(StatementStatus::Run),
                5
            );
            Ok(())
        });
        assert!(matches!(result, Err(StoreError::Indeterminate(_))));
        drop(store);
        let reopened = Store::new(&path, Options::default()).unwrap();
        reopened
            .update(&mut |tx| {
                assert!(tx.get("c", "missing")?.is_none());
                let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
                assert_eq!(
                    native
                        .conn
                        .prepare_cached(&native.sql(query))
                        .map_err(db)?
                        .get_status(StatementStatus::Run),
                    1
                );
                Ok(())
            })
            .unwrap();
    }
    #[test]
    fn failed_commit_or_rollback_refuses_further_updates() {
        for failure in [1, 2] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.db");
            let db = Connection::open(&path).unwrap();
            db.pragma_update(None, "journal_mode", "WAL").unwrap();
            drop(db);
            let s = Store::new(&path, Options::default()).unwrap();
            s.fail_end.store(failure, Ordering::Relaxed);
            let err = s.update(&mut |t| {
                t.put(
                    "c",
                    Row {
                        id: "a".into(),
                        ..Row::default()
                    },
                )?;
                if failure == 2 {
                    Err(StoreError::Invalid)
                } else {
                    Ok(())
                }
            });
            assert!(matches!(err, Err(StoreError::Indeterminate(_))));
            assert!(matches!(
                s.update(&mut |_| Ok(())),
                Err(StoreError::Indeterminate(_))
            ));
            let reopened = Store::new(&path, Options::default()).unwrap();
            assert!(reopened.read_rows("c", 0, 1, 100).unwrap().rows.is_empty());
        }
    }
}
