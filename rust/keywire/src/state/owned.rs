//! Local transactions over persistent owned collections.

/// Command execution and durable outcome bookkeeping.
pub mod commands;
mod live;
use super::{
    collections::{Collection, Declarations, Mode, Storage},
    limits::{self, Limits},
    notify::{Wake, Wakes},
    shared::valid_name,
    store::{Page, Row, Store, StoreError, StoreTx},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

/// A local owned-state failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store operation failed.
    #[error(transparent)]
    Store(#[from] StoreError),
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
    /// The transaction exceeded its row or byte budget.
    #[error("state transaction full")]
    Full,
    /// This state has been closed or stopped after an indeterminate commit.
    #[error("state stopped")]
    Stopped,
    /// The state lock was poisoned.
    #[error("state lock poisoned")]
    Poisoned,
}
/// A transactional facade for persistent and live owned collections.
///
/// This component does not manage shared rows.
pub struct OwnedState {
    store: Arc<dyn Store>,
    live: std::sync::RwLock<live::Live>,
    declarations: Declarations,
    limits: Limits,
    epoch: [u8; 16],
    update: Mutex<()>,
    stopped: AtomicBool,
    closed: AtomicBool,
    commands_open: AtomicBool,
    wakes: Arc<Wakes>,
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
        let limits = limits.with_defaults()?;
        let epoch = store.open()?;
        let live = live::Live::new(limits.live_rows, limits.live_bytes)?;
        Ok(Self {
            store,
            live: std::sync::RwLock::new(live),
            declarations,
            limits,
            epoch,
            update: Mutex::new(()),
            stopped: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            commands_open: AtomicBool::new(false),
            wakes: Wakes::new(
                (limits.commanding + limits.querying + limits.reading + limits.authorize_queue)
                    as usize,
            ),
        })
    }
    /// Return the persistent store's epoch.
    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }
    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }
    pub(crate) fn declaration(&self, name: &str) -> Option<Collection> {
        self.declarations.get(name).cloned()
    }
    pub(crate) fn wake(&self, name: &str, view: bool) -> Option<Wake> {
        self.wakes.acquire(if view { "\0view" } else { name })
    }
    /// Notify subscriptions that peer-specific views may have changed.
    pub fn views_changed(&self) {
        self.wakes.notify("\0view");
    }
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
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
    /// Read one bounded page from an owned collection.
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
        let storage = self.storage(collection)?;
        self.check()?;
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
        let storage = self.storage(collection)?;
        self.check()?;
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
        let _guard = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let mut callback = Some(f);
        let mut value = None;
        let mut callback_error = None;
        let mut touched = BTreeSet::new();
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
                    Ok(())
                }
                Err(err) => {
                    tx.store.seal_native();
                    callback_error = Some(err);
                    Err(StoreError::Backend("state transaction refused".into()))
                }
            }
        });
        if matches!(result, Err(StoreError::Indeterminate(_))) {
            self.stopped.store(true, Ordering::Release);
        }
        if let Err(e @ StoreError::Indeterminate(_)) = result {
            self.wakes.notify_all();
            return Err(Error::Store(e));
        }
        if let Some(error) = callback_error {
            if matches!(error, Error::Store(StoreError::Indeterminate(_))) {
                self.stopped.store(true, Ordering::Release);
                self.wakes.notify_all();
            }
            return Err(error);
        }
        result?;
        *self.live.write().unwrap_or_else(|e| e.into_inner()) = live;
        for name in touched {
            self.wakes.notify(&name);
        }
        value.ok_or_else(|| {
            Error::Store(StoreError::Backend(
                "transaction callback not invoked".into(),
            ))
        })
    }
    /// Stop the facade and close its store. Repeated closes are harmless.
    pub fn close(&self) -> Result<(), Error> {
        let _guard = self.update.lock().map_err(|_| Error::Poisoned)?;
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        self.stopped.store(true, Ordering::Release);
        self.wakes.notify_all();
        self.store.close()?;
        Ok(())
    }
}
/// Operations in one owned transaction.
pub struct Tx<'a> {
    state: &'a OwnedState,
    store: &'a mut dyn StoreTx,
    live: &'a mut live::Live,
    writes: u64,
    bytes: u64,
    tombstones: BTreeMap<String, u64>,
    touched: BTreeSet<String>,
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
        let storage = self.state.storage(collection)?;
        if !valid_name(id, self.state.limits.max_name as usize)
            || data.len() as u64 > self.state.limits.max_value
        {
            return Err(Error::Invalid);
        }
        let bytes = id.len().checked_add(data.len()).ok_or(Error::Full)?;
        self.capacity(bytes)?;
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
        let storage = self.state.storage(collection)?;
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
