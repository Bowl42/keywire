//! Synchronous transactional state stores.
//!
//! Calls are synchronous because storage operations do not require a runtime.
//! Callers using an async runtime should run potentially blocking operations on
//! a blocking thread. An update is serialized while readers see committed data.
mod staging;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};

/// A store operation failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// A storage limit or the version ceiling was reached.
    #[error("state store full")]
    Full,
    /// The supplied limits or read parameters are invalid.
    #[error("invalid state store parameters")]
    Invalid,
    /// The operation was cancelled before it committed.
    #[error("state store operation cancelled")]
    Cancelled,
    /// The operation's deadline expired.
    #[error("state store deadline exceeded")]
    DeadlineExceeded,
    /// The storage engine interrupted a statement.
    #[error("state store operation interrupted")]
    Interrupted,
    /// The system random source failed.
    #[error("random source failed")]
    Random,
    /// A lock was poisoned by a panicking caller.
    #[error("state store lock poisoned")]
    Poisoned,
    /// The native transaction already holds the maximum open query results.
    #[error("too many native query results")]
    TooManyResults,
    /// Too many native SQL statements are held by the transaction.
    #[error("too many native SQL statements")]
    TooManyStatements,
    /// The native transaction has been sealed.
    #[error("state native transaction ended")]
    TransactionDone,
    /// Native SQL must contain exactly one complete statement.
    #[error("native SQL must contain exactly one statement")]
    NotOneStatement,
    /// This kind of native SQL statement is not allowed.
    #[error("native SQL statement refused")]
    StatementRefused,
    /// A backend operation failed.
    #[error("state store backend: {0}")]
    Backend(String),
    /// The transaction may have committed and the store must be reopened.
    #[error("state store commit indeterminate: {0}")]
    Indeterminate(String),
}
/// Result of a store operation.
pub type Result<T> = std::result::Result<T, StoreError>;

/// Shared row clock and writer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stamp {
    /// Milliseconds since the epoch.
    pub time_ms: u64,
    /// Logical counter.
    pub counter: u32,
    /// Writer's public key.
    pub writer: [u8; 32],
}
/// A stored row, including tombstones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Row {
    /// Row identifier.
    pub id: String,
    /// Store-assigned version.
    pub version: u64,
    /// Row data; empty for a tombstone.
    pub data: Vec<u8>,
    /// Whether the row is a tombstone.
    pub deleted: bool,
    /// Shared row stamp; zero for owned rows.
    pub stamp: Stamp,
}
/// A command identifier scoped to its peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CommandKey {
    /// Peer public key.
    pub peer: [u8; 32],
    /// Client-chosen command identifier.
    pub id: [u8; 16],
}
/// A recorded command answer.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Command name.
    pub name: String,
    /// Command digest.
    pub digest: [u8; 32],
    /// Whether the command was rejected.
    pub rejected: bool,
    /// Rejection code.
    pub code: String,
    /// Rejection message.
    pub message: String,
    /// Outcome clock in milliseconds.
    pub at: u64,
}
/// Metadata stored alongside command outcomes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OutcomeMeta {
    /// Outcome epoch.
    pub epoch: [u8; 16],
    /// Store epoch for which the outcome epoch was drawn.
    pub store_epoch: [u8; 16],
    /// Outcome clock in milliseconds.
    pub clock: u64,
    /// Outcome retention age in milliseconds.
    pub age_ms: u64,
}
/// Rows from one committed snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Page {
    /// Store epoch.
    pub epoch: [u8; 16],
    /// Collection floor.
    pub floor: u64,
    /// Store-wide head.
    pub head: u64,
    /// Rows in version order.
    pub rows: Vec<Row>,
    /// More matching rows follow.
    pub more: bool,
}
/// Shareable cancellation flag and optional deadline for store operations.
#[derive(Debug, Clone, Default)]
pub struct Cancellation(Arc<CancellationState>);
#[derive(Debug, Default)]
struct CancellationState {
    cancelled: std::sync::atomic::AtomicBool,
    deadline: Option<std::time::Instant>,
}
impl Cancellation {
    /// Create a cancellation flag that is initially clear.
    pub fn new() -> Self {
        Self::default()
    }
    /// Create a flag that also expires at a caller-supplied monotonic deadline.
    pub fn with_deadline(deadline: std::time::Instant) -> Self {
        Self(Arc::new(CancellationState {
            cancelled: std::sync::atomic::AtomicBool::new(false),
            deadline: Some(deadline),
        }))
    }
    /// Cancel operations using this flag. Cancellation cannot be undone.
    pub fn cancel(&self) {
        if self
            .0
            .deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return;
        }
        self.0
            .cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }
    /// Whether cancellation has been requested or the deadline has passed.
    pub fn is_cancelled(&self) -> bool {
        self.check().is_err()
    }
    /// Return the reason an operation should stop, if any.
    pub fn check(&self) -> Result<()> {
        if self.0.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(StoreError::Cancelled);
        }
        if self
            .0
            .deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
        {
            return Err(StoreError::DeadlineExceeded);
        }
        Ok(())
    }
}
/// Operations inside a single update; writes are visible to subsequent reads.
pub trait StoreTx {
    /// Borrow the backend-specific transaction, if supported. A sealed
    /// transaction remains accessible, but its native operations fail with
    /// [`StoreError::TransactionDone`].
    fn native(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
    /// Seal the native handle before recording the outcome. Repeated calls
    /// have no further effect.
    fn seal_native(&mut self) {}
    /// Read a row, including tombstones.
    fn get(&mut self, collection: &str, id: &str) -> Result<Option<Row>>;
    /// Write a row and return its assigned version.
    fn put(&mut self, collection: &str, row: Row) -> Result<u64>;
    /// Remove a tombstone, raising the collection floor.
    fn purge(&mut self, collection: &str, id: &str) -> Result<()>;
    /// Remove all rows and raise the collection floor.
    fn discard(&mut self, collection: &str) -> Result<()>;
    /// Remove a held collection and raise the store drop floor.
    fn drop_collection(&mut self, collection: &str) -> Result<()>;
    /// Count tombstones.
    fn tombstones(&mut self, collection: &str) -> Result<usize>;
    /// Find the oldest tombstone.
    fn oldest_tombstone(&mut self, collection: &str) -> Result<Option<String>>;
    /// Read a command outcome.
    fn outcome(&mut self, key: CommandKey) -> Result<Option<Outcome>>;
    /// Record a command outcome.
    fn put_outcome(&mut self, key: CommandKey, outcome: Outcome) -> Result<()>;
    /// Count outcomes.
    fn outcomes(&mut self) -> Result<usize>;
    /// Remove at most `max` outcomes older than `before`.
    fn drop_outcomes(&mut self, before: u64, max: usize) -> Result<usize>;
    /// Remove all outcomes.
    fn drop_all_outcomes(&mut self) -> Result<()>;
    /// Read outcome metadata.
    fn outcome_meta(&mut self) -> Result<Option<OutcomeMeta>>;
    /// Write outcome metadata.
    fn set_outcome_meta(&mut self, meta: OutcomeMeta) -> Result<()>;
}
/// A transactional store. Reads must see a committed snapshot during updates.
pub trait Store: Send + Sync {
    /// Return the store epoch, creating it if needed.
    fn open(&self) -> Result<[u8; 16]>;
    /// Run and atomically commit a transaction; an error rolls it back.
    fn update(&self, f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<()>) -> Result<()>;
    /// Run an update unless cancelled before its callback starts. Backends
    /// may additionally interrupt work during the callback.
    fn update_cancellable(
        &self,
        cancellation: &Cancellation,
        f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<()>,
    ) -> Result<()> {
        self.update(&mut |tx| {
            cancellation.check()?;
            f(tx)
        })
    }
    /// Read a bounded page ordered by version, including tombstones.
    fn read_rows(
        &self,
        collection: &str,
        after: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Page>;
    /// Read a page with a cancellation signal. In-memory reads, like the Go
    /// memory store, complete even if the signal is already cancelled.
    fn read_rows_cancellable(
        &self,
        _cancellation: &Cancellation,
        collection: &str,
        after: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Page> {
        self.read_rows(collection, after, limit, max_bytes)
    }
    /// Read an outcome from a committed snapshot without waiting for an update.
    fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>>;
    /// Read an outcome with a cancellation signal. In-memory reads complete
    /// without consulting it.
    fn outcome_cancellable(
        &self,
        _cancellation: &Cancellation,
        key: CommandKey,
    ) -> Result<Option<Outcome>> {
        self.outcome(key)
    }
    /// Release resources held by the store.
    fn close(&self) -> Result<()>;
}
/// Bounds for an in-memory store. Zero selects the Go default.
#[derive(Debug, Clone, Copy, Default)]
pub struct MemLimits {
    /// Maximum rows, including tombstones (default 1,000,000).
    pub rows: usize,
    /// Maximum bytes of row identifiers and data (default 1 GiB).
    pub bytes: usize,
    /// Maximum held collections (default 65,536).
    pub collections: usize,
}
impl MemLimits {
    fn defaults(self) -> Self {
        Self {
            rows: if self.rows == 0 { 1_000_000 } else { self.rows },
            bytes: if self.bytes == 0 { 1 << 30 } else { self.bytes },
            collections: if self.collections == 0 {
                65_536
            } else {
                self.collections
            },
        }
    }
}
/// Additional bounds on memory owned by the store, including command outcomes.
#[derive(Debug, Clone, Copy)]
pub struct MemExtraLimits {
    /// Maximum number of command outcomes (default 100,000).
    pub outcomes: usize,
    /// Maximum combined bytes in outcome names, codes and messages (default 1 GiB).
    pub outcome_bytes: usize,
    /// Maximum collection name size in bytes (default 65,535).
    pub collection_name_bytes: usize,
}
impl Default for MemExtraLimits {
    fn default() -> Self {
        Self {
            outcomes: 100_000,
            outcome_bytes: 1 << 30,
            collection_name_bytes: u16::MAX as usize,
        }
    }
}
#[derive(Debug, Clone, Default)]
struct Collection {
    tombstones: usize,
    floor: u64,
    rows: BTreeMap<String, Arc<Row>>,
    order: BTreeMap<u64, String>,
}
#[derive(Debug, Clone)]
struct MemoryState {
    epoch: [u8; 16],
    head: u64,
    drop_floor: u64,
    row_count: usize,
    row_bytes: usize,
    collections: Arc<BTreeMap<String, Arc<Collection>>>,
    outcomes: Arc<BTreeMap<CommandKey, Arc<Outcome>>>,
    outcome_age: Vec<(u64, CommandKey)>,
    outcome_bytes: usize,
    meta: Option<OutcomeMeta>,
    limits: MemLimits,
    extra: MemExtraLimits,
}
/// In-memory transactional store with bounded rows and collections.
#[derive(Debug)]
pub struct MemStore {
    write: Mutex<()>,
    state: RwLock<MemoryState>,
}
impl MemStore {
    #[cfg(test)]
    pub(crate) fn set_head_for_test(&self, head: u64) {
        self.state.write().unwrap().head = head;
    }

    /// Create an empty store with a fresh epoch.
    pub fn new(limits: MemLimits) -> Result<Self> {
        Self::new_with_extra_limits(limits, MemExtraLimits::default())
    }
    /// Create a store with explicit bounds for outcomes and collection names.
    pub fn new_with_extra_limits(limits: MemLimits, extra: MemExtraLimits) -> Result<Self> {
        if extra.outcomes == 0 || extra.outcome_bytes == 0 || extra.collection_name_bytes == 0 {
            return Err(StoreError::Invalid);
        }
        let mut epoch = [0; 16];
        getrandom::fill(&mut epoch).map_err(|_| StoreError::Random)?;
        Ok(Self {
            write: Mutex::new(()),
            state: RwLock::new(MemoryState {
                epoch,
                head: 0,
                drop_floor: 0,
                row_count: 0,
                row_bytes: 0,
                collections: Arc::new(BTreeMap::new()),
                outcomes: Arc::new(BTreeMap::new()),
                outcome_age: Vec::new(),
                outcome_bytes: 0,
                meta: None,
                limits: limits.defaults(),
                extra,
            }),
        })
    }
}
impl Store for MemStore {
    fn open(&self) -> Result<[u8; 16]> {
        Ok(self.state.read().map_err(|_| StoreError::Poisoned)?.epoch)
    }
    fn update(&self, f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<()>) -> Result<()> {
        let _guard = self.write.lock().map_err(|_| StoreError::Poisoned)?;
        let mut tx = staging::Staged::begin(&self.state)?;
        f(&mut tx)?;
        tx.commit()
    }
    fn read_rows(&self, c: &str, after: u64, limit: usize, max_bytes: usize) -> Result<Page> {
        let s = self.state.read().map_err(|_| StoreError::Poisoned)?;
        let mut page = Page {
            epoch: s.epoch,
            head: s.head,
            floor: s.drop_floor,
            ..Page::default()
        };
        if let Some(coll) = s.collections.get(c) {
            page.floor = coll.floor;
            use std::ops::Bound::{Excluded, Unbounded};
            let mut size: usize = 0;
            for (_, id) in coll.order.range((Excluded(after), Unbounded)) {
                let Some(r) = coll.rows.get(id) else { continue };
                let n = r.id.len().saturating_add(r.data.len());
                if page.rows.len() == limit
                    || (!page.rows.is_empty() && size.saturating_add(n) > max_bytes)
                {
                    page.more = true;
                    break;
                }
                size = size.saturating_add(n);
                page.rows.push(r.as_ref().clone());
            }
        }
        Ok(page)
    }
    fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>> {
        Ok(self
            .state
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .outcomes
            .get(&key)
            .map(|o| o.as_ref().clone()))
    }
    fn close(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_snapshot_shares_unchanged_rows() {
        let store = MemStore::new(MemLimits::default()).unwrap();
        store
            .update(&mut |tx| {
                tx.put(
                    "a",
                    Row {
                        id: "x".into(),
                        data: vec![1; 1024],
                        ..Row::default()
                    },
                )?;
                tx.put(
                    "a",
                    Row {
                        id: "y".into(),
                        data: vec![2; 1024],
                        ..Row::default()
                    },
                )?;
                tx.put(
                    "b",
                    Row {
                        id: "z".into(),
                        data: vec![3; 1024],
                        ..Row::default()
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let (index, untouched, other) = {
            let state = store.state.read().unwrap();
            (
                state.collections.clone(),
                state.collections["a"].rows["y"].clone(),
                state.collections["b"].clone(),
            )
        };
        store
            .update(&mut |tx| {
                tx.put(
                    "a",
                    Row {
                        id: "x".into(),
                        data: vec![4; 1024],
                        ..Row::default()
                    },
                )?;
                let state = store.state.read().unwrap();
                assert!(Arc::ptr_eq(&index, &state.collections));
                assert_eq!(state.collections["a"].rows["x"].data[0], 1);
                Ok(())
            })
            .unwrap();
        let state = store.state.read().unwrap();
        assert!(Arc::ptr_eq(&untouched, &state.collections["a"].rows["y"]));
        assert!(Arc::ptr_eq(&other, &state.collections["b"]));
        assert_eq!(state.collections["a"].rows["x"].data[0], 4);
    }
    #[test]
    fn version_ceiling_preserves_store() {
        let store = MemStore::new(MemLimits::default()).unwrap();
        store
            .update(&mut |tx| {
                tx.put(
                    "held",
                    Row {
                        id: "a".into(),
                        ..Row::default()
                    },
                )?;
                Ok(())
            })
            .unwrap();
        store.state.write().unwrap().head = i64::MAX as u64;
        assert!(matches!(
            store.update(&mut |tx| {
                tx.put(
                    "held",
                    Row {
                        id: "b".into(),
                        ..Row::default()
                    },
                )?;
                Ok(())
            }),
            Err(StoreError::Full)
        ));
        assert!(matches!(
            store.update(&mut |tx| tx.discard("held")),
            Err(StoreError::Full)
        ));
        assert!(matches!(
            store.update(&mut |tx| tx.drop_collection("held")),
            Err(StoreError::Full)
        ));
        store
            .update(&mut |tx| tx.drop_collection("absent"))
            .unwrap();
        assert_eq!(store.read_rows("held", 0, 10, 100).unwrap().rows.len(), 1);
    }
}
