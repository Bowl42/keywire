//! Local transactions over owned collections and attached shared replicas.

/// Command execution and durable outcome bookkeeping.
pub mod commands;
mod live;
mod replicas;
mod synchronization;
use super::{
    collections::{Collection, Declarations, Mode, Storage},
    follower::{Batch, Cursor, Follower, Step},
    limits::{self, Limits},
    notify::{Wake, Wakes},
    shared::{self, valid_name},
    store::{Page, Row, Stamp, Store, StoreError, StoreTx},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// A local state failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store operation failed.
    #[error(transparent)]
    Store(StoreError),
    /// A State limit is invalid.
    #[error(transparent)]
    Limits(#[from] limits::Error),
    /// No collection declaration matches the name.
    #[error("state collection not found")]
    NotFound,
    /// This operation requires an owned collection.
    #[error("collection is not owned")]
    NotPersistentOwned,
    /// An identifier, value, or read bound is invalid.
    #[error("invalid state row or read bounds")]
    Invalid,
    /// A transaction, storage, or version limit was reached.
    #[error("state transaction full")]
    Full,
    /// This state has been closed or stopped after an indeterminate commit.
    #[error("state stopped")]
    Stopped,
    /// The subscription has been closed.
    #[error("state subscription closed")]
    Closed,
    /// The bounded notification registry has no room.
    #[error("state notification capacity reached")]
    Busy,
    /// A store returned an invalid page.
    #[error("invalid state row page")]
    BadPage,
    /// The state lock was poisoned.
    #[error("state lock poisoned")]
    Poisoned,
    /// The shared replica has not yet attached or opened.
    #[error("shared collection not ready")]
    NotReady,
    /// The current role or writer policy refuses the operation.
    #[error("shared collection forbidden")]
    Forbidden,
    /// The state was already attached to a network.
    #[error("state already attached")]
    AlreadyAttached,
    /// A shared replica could not be loaded from its store.
    #[error(transparent)]
    SharedLoad(#[from] shared::LoadError),
}
impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Full => Self::Full,
            other => Self::Store(other),
        }
    }
}
/// A transactional facade for owned collections and attached shared replicas.
///
pub struct OwnedState {
    store: Arc<dyn Store>,
    live: std::sync::RwLock<live::Live>,
    declarations: Declarations,
    limits: Limits,
    epoch: [u8; 16],
    update: Mutex<()>,
    stopped: AtomicBool,
    closed: AtomicBool,
    closed_signal: tokio::sync::watch::Sender<bool>,
    commands_open: AtomicBool,
    wakes: Arc<Wakes>,
    replicas: Arc<replicas::Replicas>,
    work: Arc<Work>,
    push: tokio::sync::watch::Sender<u64>,
    view_changes: tokio::sync::watch::Sender<u64>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}
impl std::fmt::Debug for OwnedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedState")
            .field("declarations", &self.declarations)
            .field("limits", &self.limits)
            .field("epoch", &self.epoch)
            .field("stopped", &self.stopped)
            .finish_non_exhaustive()
    }
}
impl OwnedState {
    /// Open a transactional facade over an existing store.
    pub fn open(
        store: Arc<dyn Store>,
        declarations: Declarations,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::open_with_clock(store, declarations, limits, || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
                .min(i64::MAX as u128) as i64
        })
    }
    /// Open state with a clock returning Unix milliseconds for shared writes and retention.
    pub fn open_with_clock(
        store: Arc<dyn Store>,
        declarations: Declarations,
        limits: Limits,
        clock: impl Fn() -> i64 + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        let limits = limits.with_defaults()?;
        let epoch = store.open()?;
        let live = live::Live::new(limits.live_rows, limits.live_bytes)?;
        let (push, _) = tokio::sync::watch::channel(0);
        let (view_changes, _) = tokio::sync::watch::channel(0);
        let (closed_signal, _) = tokio::sync::watch::channel(false);
        Ok(Self {
            store,
            live: std::sync::RwLock::new(live),
            declarations,
            limits,
            epoch,
            update: Mutex::new(()),
            stopped: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            closed_signal,
            commands_open: AtomicBool::new(false),
            wakes: Wakes::new(
                (limits.commanding + limits.querying + limits.reading + limits.authorize_queue)
                    as usize,
            ),
            replicas: Arc::new(replicas::Replicas::default()),
            work: Arc::new(Work::default()),
            push,
            view_changes,
            clock: Arc::new(clock),
        })
    }
    /// Return the persistent store's epoch.
    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }
    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }
    pub(crate) fn attach(
        self: &Arc<Self>,
        attachment: crate::network::extension::Attachment,
    ) -> Result<(), Error> {
        self.replicas.attach(self, attachment)
    }
    pub(crate) fn declaration(&self, name: &str) -> Option<Collection> {
        self.declarations.get(name).cloned()
    }
    pub(crate) fn serves_guests(&self) -> bool {
        self.declarations.serves_guests()
    }
    pub(crate) fn wake(&self, name: &str, view: bool) -> Option<Wake> {
        self.wakes.acquire(if view { "\0view" } else { name })
    }
    /// Notify subscriptions that peer-specific views may have changed.
    pub fn views_changed(&self) {
        if !self.is_stopped() {
            self.wakes.notify_all();
            self.view_changes.send_modify(|n| *n = n.wrapping_add(1));
        }
    }
    pub(crate) fn view_signal(&self) -> tokio::sync::watch::Receiver<u64> {
        self.view_changes.subscribe()
    }
    pub(crate) fn notify_rows(&self, name: &str) {
        self.wakes.notify(name);
        self.wakes.notify("\0view");
    }
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.replicas.close();
        self.wakes.notify_all();
        self.push.send_modify(|n| *n = n.wrapping_add(1));
    }
    fn check(&self) -> Result<(), Error> {
        if self.is_stopped() {
            Err(Error::Stopped)
        } else {
            Ok(())
        }
    }
    fn storage(&self, name: &str) -> Result<Storage, Error> {
        let d = self.declarations.get(name).ok_or(Error::NotFound)?;
        if d.mode != Mode::Owned {
            return Err(Error::NotPersistentOwned);
        }
        Ok(d.storage)
    }
    /// Read one bounded page from a collection.
    pub fn read(
        &self,
        collection: &str,
        after: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<Page, Error> {
        if limit == 0 || max_bytes == 0 {
            return Err(Error::Invalid);
        }
        let declaration = self.declarations.get(collection).ok_or(Error::NotFound)?;
        self.check()?;
        if declaration.mode == Mode::Shared {
            self.replicas.check(self, collection)?;
            return Ok(self.store.read_rows(collection, after, limit, max_bytes)?);
        }
        let storage = declaration.storage;
        if storage == Storage::Live {
            return Ok(self
                .live
                .read()
                .map_err(|_| Error::Poisoned)?
                .read(collection, after, limit, max_bytes));
        }
        Ok(self.store.read_rows(collection, after, limit, max_bytes)?)
    }
    /// Read a non-deleted row using a committed transaction.
    pub fn get(&self, collection: &str, id: &str) -> Result<Option<Row>, Error> {
        let declaration = self.declarations.get(collection).ok_or(Error::NotFound)?;
        self.check()?;
        if declaration.mode == Mode::Shared {
            return Ok(self
                .replicas
                .get(self, collection, id)?
                .filter(|e| !e.deleted)
                .map(|e| Row {
                    id: e.id,
                    data: e.value,
                    deleted: false,
                    stamp: Stamp {
                        time_ms: e.time_ms,
                        counter: e.counter,
                        writer: e.writer,
                    },
                    ..Default::default()
                }));
        }
        let storage = declaration.storage;
        if storage == Storage::Live {
            return Ok(self
                .live
                .read()
                .map_err(|_| Error::Poisoned)?
                .get(collection, id)
                .filter(|r| !r.deleted));
        }
        let _guard = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let mut row = None;
        self.store.update(&mut |tx| {
            row = tx.get(collection, id)?;
            Ok(())
        })?;
        Ok(row.filter(|r| !r.deleted))
    }
    /// Run one transaction; an error rolls back all of its writes.
    pub fn update<T>(&self, f: impl FnOnce(&mut Tx<'_>) -> Result<T, Error>) -> Result<T, Error> {
        self.update_marked(f, None)
    }
    pub(super) fn update_marked<T>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<T, Error>,
        indeterminate: Option<&AtomicBool>,
    ) -> Result<T, Error> {
        let _guard = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let mut callback = Some(f);
        let mut value = None;
        let mut callback_error = None;
        let mut touched = BTreeSet::new();
        let mut indexes = BTreeMap::new();
        let mut live = self.live.read().map_err(|_| Error::Poisoned)?.clone();
        let result = self.store.update(&mut |store_tx| {
            let Some(callback) = callback.take() else {
                return Err(StoreError::Backend("transaction callback repeated".into()));
            };
            let mut tx = Tx {
                state: self,
                store: store_tx,
                live: &mut live,
                writes: 0,
                bytes: 0,
                tombstones: BTreeMap::new(),
                touched: BTreeSet::new(),
                indexes: BTreeMap::new(),
                now_ms: (self.clock)(),
            };
            let result = callback(&mut tx).and_then(|value| {
                tx.store.seal_native();
                tx.finish()?;
                Ok(value)
            });
            match result {
                Ok(v) => {
                    value = Some(v);
                    touched = std::mem::take(&mut tx.touched);
                    indexes = std::mem::take(&mut tx.indexes);
                    Ok(())
                }
                Err(err) => {
                    tx.store.seal_native();
                    callback_error = Some(err);
                    Err(StoreError::Backend("state transaction refused".into()))
                }
            }
        });
        if let Err(e @ StoreError::Indeterminate(_)) = result {
            if let Some(marker) = indeterminate {
                marker.store(true, Ordering::Release);
            }
            self.stop();
            return Err(Error::Store(e));
        }
        if let Some(error) = callback_error {
            if matches!(error, Error::Store(StoreError::Indeterminate(_))) {
                if let Some(marker) = indeterminate {
                    marker.store(true, Ordering::Release);
                }
                self.stop();
            }
            return Err(error);
        }
        result?;
        if !indexes.is_empty() {
            self.replicas.publish(self, indexes)?;
        }
        *self.live.write().unwrap_or_else(|e| e.into_inner()) = live;
        let mut shared_changed = false;
        for name in touched {
            shared_changed |= self
                .declarations
                .get(&name)
                .is_some_and(|d| d.mode == Mode::Shared);
            self.notify_rows(&name);
        }
        if shared_changed {
            self.push.send_modify(|n| *n = n.wrapping_add(1));
        }
        value.ok_or_else(|| {
            Error::Store(StoreError::Backend(
                "transaction callback not invoked".into(),
            ))
        })
    }
    /// Follow committed changes to a local collection.
    ///
    /// The subscription reads the latest state without a queue of changes.
    pub fn watch(
        self: &Arc<Self>,
        collection: &str,
        from: Option<Cursor>,
    ) -> Result<Subscription, Error> {
        let declaration = self.declarations.get(collection).ok_or(Error::NotFound)?;
        self.check()?;
        if declaration.mode == Mode::Shared {
            self.replicas.check(self, collection)?;
        }
        let (closed, _) = tokio::sync::watch::channel(false);
        Ok(Subscription {
            state: Arc::clone(self),
            collection: collection.to_owned(),
            follower: tokio::sync::Mutex::new(Follower::new(from)),
            told_closed: AtomicBool::new(false),
            closed,
        })
    }
    /// Stop the facade, wait for serving work, and close its store.
    ///
    /// This blocks the calling thread. In asynchronous code use
    /// [`Self::close_async`] so that other tasks can finish shutting down.
    /// Repeated closes are harmless.
    pub fn close(&self) -> Result<(), Error> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.closed_signal.send_replace(true);
        self.work.stop();
        self.stop();
        self.work.wait();
        let _refresh = self.replicas.wait_idle()?;
        let _guard = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.store.close()?;
        Ok(())
    }
    /// Stop the facade without blocking the asynchronous executor.
    pub async fn close_async(self: &Arc<Self>) -> Result<(), Error> {
        let state = self.clone();
        tokio::task::spawn_blocking(move || state.close())
            .await
            .map_err(|_| Error::Poisoned)?
    }
    pub(crate) fn begin_work(&self) -> Option<WorkGuard> {
        self.work.begin()
    }
    pub(crate) fn closed_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.closed_signal.subscribe()
    }
}

/// Tracks serving work without retaining a queue of tasks.
#[derive(Debug, Default)]
pub(crate) struct Work {
    inner: Mutex<WorkCount>,
    idle: std::sync::Condvar,
}
#[derive(Debug, Default)]
struct WorkCount {
    stopping: bool,
    active: usize,
}
impl Work {
    fn begin(self: &Arc<Self>) -> Option<WorkGuard> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.stopping {
            return None;
        }
        inner.active += 1;
        Some(WorkGuard(self.clone()))
    }
    fn stop(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stopping = true;
    }
    fn wait(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while inner.active != 0 {
            inner = self.idle.wait(inner).unwrap_or_else(|e| e.into_inner());
        }
    }
}
/// A live unit of serving work; children may outlive their parent.
pub(crate) struct WorkGuard(Arc<Work>);
impl WorkGuard {
    pub(crate) fn child(&self) -> Self {
        let mut inner = self.0.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.active += 1;
        Self(self.0.clone())
    }
}
impl Drop for WorkGuard {
    fn drop(&mut self) {
        let mut inner = self.0.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.active -= 1;
        if inner.active == 0 {
            self.0.idle.notify_all();
        }
    }
}
/// A local subscription to a collection's committed rows.
///
/// Calls to [`Self::next`] are serialized. [`Self::close`] may be called
/// concurrently and wakes a pending call.
#[derive(Debug)]
pub struct Subscription {
    state: Arc<OwnedState>,
    collection: String,
    follower: tokio::sync::Mutex<Follower>,
    told_closed: AtomicBool,
    closed: tokio::sync::watch::Sender<bool>,
}
impl Subscription {
    /// Return the next batch, waiting for a change when caught up.
    pub async fn next(&self) -> Result<Batch, Error> {
        let mut closed = self.closed.subscribe();
        let mut follower = self.follower.lock().await;
        loop {
            if *closed.borrow() {
                return Err(Error::Closed);
            }
            self.state.check()?;
            // Subscribe before reading so a commit cannot be missed.
            let wake = self
                .state
                .wake(&self.collection, false)
                .ok_or(Error::Busy)?;
            let mut changed = wake.sender.subscribe();
            let page = self.state.read(
                &self.collection,
                follower.after(),
                self.state.limits.page_entries as usize,
                self.state.limits.page_bytes as usize,
            );
            let page = match page {
                Err(Error::Forbidden)
                    if self
                        .state
                        .declarations
                        .get(&self.collection)
                        .is_some_and(|d| d.mode == Mode::Shared)
                        && !self.told_closed.swap(true, Ordering::AcqRel) =>
                {
                    return Ok(Batch {
                        reset: true,
                        synced: false,
                        cursor: Cursor {
                            epoch: [0; 16],
                            seq: 0,
                        },
                        rows: Vec::new(),
                        more: false,
                    });
                }
                result => result?,
            };
            if *closed.borrow() {
                return Err(Error::Closed);
            }
            let synced = if self
                .state
                .declarations
                .get(&self.collection)
                .is_some_and(|d| d.mode == Mode::Shared)
            {
                self.state.replicas.synced(&self.collection)?
            } else {
                true
            };
            match follower
                .step(page, synced, self.state.limits)
                .map_err(|_| Error::BadPage)?
            {
                Step::Batch(batch) => return Ok(batch),
                Step::Retry => continue,
                Step::Wait => tokio::select! {
                    _ = changed.changed() => {},
                    _ = closed.changed() => {},
                },
            }
        }
    }
    /// End this subscription and wake a pending [`Self::next`].
    pub fn close(&self) {
        self.closed.send_replace(true);
    }
}
impl Drop for Subscription {
    fn drop(&mut self) {
        self.close();
    }
}

/// Operations in one local transaction.
pub struct Tx<'a> {
    state: &'a OwnedState,
    store: &'a mut dyn StoreTx,
    live: &'a mut live::Live,
    writes: u64,
    bytes: u64,
    tombstones: BTreeMap<String, u64>,
    touched: BTreeSet<String>,
    indexes: BTreeMap<String, shared::Index>,
    now_ms: i64,
}
impl std::fmt::Debug for Tx<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tx")
            .field("writes", &self.writes)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}
impl Tx<'_> {
    /// Borrow the backend's native transaction, if it exposes one.
    pub fn native(&mut self) -> Option<&mut dyn std::any::Any> {
        self.store.native()
    }
    /// Get the current value, including writes earlier in this transaction.
    pub fn get(&mut self, collection: &str, id: &str) -> Result<Option<Vec<u8>>, Error> {
        let declaration = self
            .state
            .declarations
            .get(collection)
            .ok_or(Error::NotFound)?;
        if declaration.mode == Mode::Shared {
            if !self.indexes.contains_key(collection) {
                let (_, index) = self.state.replicas.snapshot(self.state, collection)?;
                self.indexes.insert(collection.to_owned(), index);
            }
            return Ok(self
                .indexes
                .get(collection)
                .and_then(|index| index.get(id))
                .filter(|e| !e.deleted)
                .map(|e| e.value.clone()));
        }
        let storage = self.state.storage(collection)?;
        let row = if storage == Storage::Live {
            self.live.get(collection, id)
        } else {
            self.store.get(collection, id)?
        };
        Ok(row.filter(|r| !r.deleted).map(|r| r.data))
    }
    /// Put a row.
    pub fn put(&mut self, collection: &str, id: &str, data: &[u8]) -> Result<(), Error> {
        self.write(collection, id, data, false)
    }
    /// Delete a row. Deleting an absent row does not create a tombstone.
    pub fn delete(&mut self, collection: &str, id: &str) -> Result<(), Error> {
        self.write(collection, id, &[], true)
    }
    fn capacity(&self, bytes: usize) -> Result<(), Error> {
        if self.writes >= self.state.limits.tx_rows
            || (bytes as u64) > self.state.limits.tx_bytes.saturating_sub(self.bytes)
        {
            return Err(Error::Full);
        }
        Ok(())
    }
    fn write(
        &mut self,
        collection: &str,
        id: &str,
        data: &[u8],
        deleted: bool,
    ) -> Result<(), Error> {
        let declaration = self
            .state
            .declarations
            .get(collection)
            .ok_or(Error::NotFound)?;
        let (max_id, max_value) = if declaration.mode == Mode::Shared {
            (declaration.shared.max_id, declaration.shared.max_value)
        } else {
            (self.state.limits.max_name, self.state.limits.max_value)
        };
        if !valid_name(id, max_id as usize) || data.len() as u64 > max_value {
            return Err(Error::Invalid);
        }
        let bytes = id.len().checked_add(data.len()).ok_or(Error::Full)?;
        self.capacity(bytes)?;
        if declaration.mode == Mode::Shared {
            let (key, original) = if self.indexes.contains_key(collection) {
                (self.state.replicas.key(self.state, collection)?, None)
            } else {
                let (key, index) = self.state.replicas.snapshot(self.state, collection)?;
                (key, Some(index))
            };
            if let Some(index) = original {
                self.indexes.insert(collection.to_owned(), index);
            }
            if declaration
                .allow
                .as_ref()
                .is_some_and(|allow| !allow(key, id))
            {
                return Err(Error::Forbidden);
            }
            let index = self.indexes.get_mut(collection).ok_or(Error::NotReady)?;
            if deleted && index.get(id).is_none_or(|e| e.deleted) {
                return Ok(());
            }
            let mut staged = index.stage();
            let (time_ms, counter) = staged.next(self.now_ms);
            let entry = shared::Entry {
                id: id.to_owned(),
                value: data.to_vec(),
                deleted,
                time_ms,
                counter,
                writer: key,
            };
            match staged.merge(entry.clone(), self.now_ms, false) {
                shared::Outcome::Applied => {}
                shared::Outcome::Full => return Err(Error::Full),
                _ => return Err(Error::Invalid),
            }
            self.store.put(
                collection,
                Row {
                    id: entry.id.clone(),
                    data: entry.value.clone(),
                    deleted,
                    stamp: Stamp {
                        time_ms,
                        counter,
                        writer: key,
                    },
                    ..Default::default()
                },
            )?;
            staged.commit();
            self.writes += 1;
            self.bytes += bytes as u64;
            self.touched.insert(collection.to_owned());
            return Ok(());
        }
        let storage = declaration.storage;
        let old = if storage == Storage::Live {
            self.live.get(collection, id)
        } else {
            self.store.get(collection, id)?
        };
        if deleted && old.as_ref().is_none_or(|r| r.deleted) {
            return Ok(());
        }
        let row = Row {
            id: id.into(),
            data: data.to_vec(),
            deleted,
            ..Default::default()
        };
        if storage == Storage::Live {
            self.live.put(collection, row)?;
        } else {
            self.store.put(collection, row)?;
        }
        self.writes += 1;
        self.bytes += bytes as u64;
        self.touched.insert(collection.to_owned());
        if deleted {
            *self.tombstones.entry(collection.to_owned()).or_default() += 1;
        }
        Ok(())
    }
    /// Drop an owned collection, charging one write and the collection-name bytes.
    pub fn drop_collection(&mut self, collection: &str) -> Result<(), Error> {
        let declaration = self
            .state
            .declarations
            .get(collection)
            .ok_or(Error::NotFound)?;
        if declaration.mode != Mode::Owned {
            return Err(Error::Forbidden);
        }
        let storage = declaration.storage;
        self.capacity(collection.len())?;
        if storage == Storage::Live {
            self.live.drop_collection(collection)?;
        } else {
            self.store.drop_collection(collection)?;
        }
        self.writes += 1;
        self.bytes += collection.len() as u64;
        self.touched.insert(collection.to_owned());
        self.tombstones.remove(collection);
        Ok(())
    }
    fn finish(&mut self) -> Result<(), Error> {
        for name in self.indexes.keys() {
            self.state.replicas.check(self.state, name)?;
        }
        for (name, added) in &self.tombstones {
            let declaration = self.state.declarations.get(name).ok_or(Error::NotFound)?;
            if declaration.storage == Storage::Live {
                self.live.compact(name, *added, declaration.tombstones);
                continue;
            }
            let held = self.store.tombstones(name)? as u64;
            let purge = (*added).min(held.saturating_sub(declaration.tombstones));
            for _ in 0..purge {
                let Some(id) = self.store.oldest_tombstone(name)? else {
                    break;
                };
                self.store.purge(name, &id)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod work_tests {
    use super::Work;
    use std::{
        sync::{Arc, mpsc},
        time::Duration,
    };

    #[tokio::test]
    async fn closed_watch_releases_its_pending_wake() {
        use crate::state::{
            collections::{Collection, Declarations},
            config::Access,
            limits::Limits,
            store::{MemLimits, MemStore},
        };
        let limits = Limits::default();
        let mut collection = Collection::owned("p/", Access::MEMBERS);
        collection.prefix = true;
        let state = Arc::new(
            super::OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![collection], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        for index in 0..50 {
            let watch = Arc::new(state.watch(&format!("p/{index}"), None).unwrap());
            assert!(watch.next().await.unwrap().synced);
            let waiting = {
                let watch = watch.clone();
                tokio::spawn(async move { watch.next().await })
            };
            tokio::time::timeout(Duration::from_secs(1), async {
                while state.wakes.count() != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            watch.close();
            assert!(matches!(waiting.await.unwrap(), Err(super::Error::Closed)));
            assert_eq!(state.wakes.count(), 0);
        }
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn indeterminate_commit_stops_watch_without_publishing_live_rows() {
        use crate::state::{
            collections::{Collection, Declarations, Storage},
            config::Access,
            limits::Limits,
            store::{CommandKey, MemLimits, MemStore, Outcome, Page, Store, StoreError, StoreTx},
        };
        struct Indeterminate(Arc<MemStore>);
        impl Store for Indeterminate {
            fn open(&self) -> Result<[u8; 16], StoreError> {
                self.0.open()
            }
            fn update(
                &self,
                f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
            ) -> Result<(), StoreError> {
                self.0.update(f)?;
                Err(StoreError::Indeterminate("commit outcome unknown".into()))
            }
            fn read_rows(
                &self,
                name: &str,
                after: u64,
                limit: usize,
                max_bytes: usize,
            ) -> Result<Page, StoreError> {
                self.0.read_rows(name, after, limit, max_bytes)
            }
            fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
                self.0.outcome(key)
            }
            fn close(&self) -> Result<(), StoreError> {
                self.0.close()
            }
        }
        let limits = Limits::default();
        let declarations = || {
            let mut live = Collection::owned("live/", Access::MEMBERS);
            live.prefix = true;
            live.storage = Storage::Live;
            Declarations::new(
                vec![Collection::owned("durable", Access::MEMBERS), live],
                limits,
                2,
            )
            .unwrap()
        };
        let inner = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(
            super::OwnedState::open(
                Arc::new(Indeterminate(inner.clone())),
                declarations(),
                limits,
            )
            .unwrap(),
        );
        let watch = Arc::new(state.watch("durable", None).unwrap());
        assert!(watch.next().await.unwrap().synced);
        let waiting = {
            let watch = watch.clone();
            tokio::spawn(async move { watch.next().await })
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            while state.wakes.count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            state.update(|tx| {
                tx.put("live/x", "a", b"1")?;
                tx.put("durable", "a", b"1")
            }),
            Err(super::Error::Store(StoreError::Indeterminate(_)))
        ));
        assert!(matches!(waiting.await.unwrap(), Err(super::Error::Stopped)));
        assert!(matches!(
            state.update(|_| Ok(())),
            Err(super::Error::Stopped)
        ));
        assert!(state.live.read().unwrap().get("live/x", "a").is_none());
        state.close_async().await.unwrap();
        let reopened = super::OwnedState::open(inner, declarations(), limits).unwrap();
        assert_eq!(reopened.get("durable", "a").unwrap().unwrap().data, b"1");
        assert!(reopened.get("live/x", "a").unwrap().is_none());
        reopened.close().unwrap();
    }

    #[test]
    fn stopping_rejects_new_work_but_waits_for_children() {
        let work = Arc::new(Work::default());
        let parent = work.begin().unwrap();
        work.stop();
        assert!(work.begin().is_none());
        let child = parent.child();
        let (finished, done) = mpsc::sync_channel(1);
        let waiter = {
            let work = work.clone();
            std::thread::spawn(move || {
                work.wait();
                finished.send(()).unwrap();
            })
        };
        drop(parent);
        assert!(done.recv_timeout(Duration::from_millis(30)).is_err());
        drop(child);
        done.recv_timeout(Duration::from_secs(1)).unwrap();
        waiter.join().unwrap();
    }

    #[test]
    fn commits_wake_views_and_views_changed_wakes_all_rows() {
        use crate::state::{
            collections::{Collection, Declarations},
            config::Access,
            limits::Limits,
            store::{MemLimits, MemStore},
        };
        let limits = Limits::default();
        let state = super::OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap();
        let row = state.wake("other", false).unwrap();
        let view = state.wake("view", true).unwrap();
        let mut row_changes = row.sender.subscribe();
        let mut view_changes = view.sender.subscribe();
        let all_changes = state.view_signal();
        state.update(|tx| tx.put("items", "a", b"value")).unwrap();
        assert!(!row_changes.has_changed().unwrap());
        assert!(view_changes.has_changed().unwrap());
        view_changes.borrow_and_update();
        state.views_changed();
        assert!(row_changes.has_changed().unwrap());
        assert!(view_changes.has_changed().unwrap());
        assert!(all_changes.has_changed().unwrap());
        row_changes.borrow_and_update();
        state.close().unwrap();
    }
}
