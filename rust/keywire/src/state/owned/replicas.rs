//! Local shared replica lifecycle and role checks.
use super::{Error, OwnedState};
use crate::{
    identity::Key,
    network::extension::{Attachment, RoleFeed},
    state::{
        shared::{self, Index},
        sync::role_allows,
    },
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Debug)]
struct Replica {
    generation: u64,
    index: Option<Index>,
    synced: bool,
}

#[derive(Debug, Default)]
struct Attached {
    key: Key,
    feed: Option<RoleFeed>,
    replicas: BTreeMap<String, Replica>,
}

#[derive(Debug)]
pub(super) struct Replicas {
    inner: Mutex<Attached>,
    shutdown: tokio::sync::watch::Sender<bool>,
}
impl Default for Replicas {
    fn default() -> Self {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        Self {
            inner: Mutex::new(Attached::default()),
            shutdown,
        }
    }
}

impl Replicas {
    pub(super) fn attach(
        self: &Arc<Self>,
        state: &Arc<OwnedState>,
        attachment: Attachment,
    ) -> Result<(), Error> {
        {
            let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
            if attached.feed.is_some() {
                return Err(Error::AlreadyAttached);
            }
            attached.key = attachment.local_key;
            for name in state.declarations.shared_names() {
                attached.replicas.insert(
                    name.clone(),
                    Replica {
                        generation: 1,
                        index: None,
                        synced: false,
                    },
                );
            }
            attached.feed = Some(attachment.role.clone());
        }
        let mut changed = attachment.role.subscribe();
        if let Err(error) = self.refresh(state) {
            state.stop();
            return Err(error);
        }
        {
            let mut shutdown = self.shutdown.subscribe();
            let weak_state = Arc::downgrade(state);
            let weak_replicas = Arc::downgrade(self);
            let worker = async move {
                loop {
                    tokio::select! {
                        result = changed.changed() => if result.is_err() { break; },
                        _ = shutdown.changed() => break,
                    }
                    let (Some(state), Some(replicas)) =
                        (weak_state.upgrade(), weak_replicas.upgrade())
                    else {
                        break;
                    };
                    if state.is_stopped() {
                        break;
                    }
                    // Wake readers before waiting for a transaction: a role
                    // loss immediately makes a replica inaccessible.
                    state.wakes.notify_all();
                    if replicas.refresh(&state).is_err() {
                        state.stop();
                        break;
                    }
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(worker);
            } else {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .map_err(|e| {
                        state.stop();
                        super::StoreError::Backend(e.to_string())
                    })?;
                std::thread::Builder::new()
                    .name("keywire-state-role".into())
                    .spawn(move || runtime.block_on(worker))
                    .map_err(|e| {
                        state.stop();
                        super::StoreError::Backend(e.to_string())
                    })?;
            }
        }
        Ok(())
    }

    fn refresh(&self, state: &OwnedState) -> Result<(), Error> {
        let _update = state.update.lock().map_err(|_| Error::Poisoned)?;
        state.check()?;
        loop {
            let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
            let feed = attached.feed.clone().ok_or(Error::NotReady)?;
            let role = feed.state();
            if role.closed {
                return Err(Error::Stopped);
            }
            let mut discard = Vec::new();
            let mut load = Vec::new();
            for (name, replica) in &mut attached.replicas {
                let declaration = state.declarations.get(name).ok_or(Error::NotFound)?;
                if !role_allows(declaration.participants, role, replica.generation) {
                    replica.index = None;
                    replica.synced = false;
                    discard.push(name.clone());
                } else if replica.index.is_some() {
                    replica.generation = role.generation;
                }
                if replica.index.is_none()
                    && role_allows(declaration.participants, role, role.generation)
                {
                    load.push(name.clone());
                }
            }
            drop(attached);
            for name in &discard {
                state.wakes.notify(name);
            }
            let mut held = Vec::new();
            for name in &discard {
                if !state.store.read_rows(name, 0, 1, 1)?.rows.is_empty() {
                    held.push(name);
                }
            }
            if !held.is_empty() {
                state.store.update(&mut |tx| {
                    for name in &held {
                        tx.discard(name)?;
                    }
                    Ok(())
                })?;
            }
            let mut loaded = BTreeMap::new();
            for name in &load {
                let declaration = state.declarations.get(name).ok_or(Error::NotFound)?;
                loaded.insert(
                    name.clone(),
                    shared::load(state.store.as_ref(), name, declaration.shared, state.limits)?,
                );
            }
            let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
            for name in discard {
                if let Some(replica) = attached.replicas.get_mut(&name) {
                    replica.generation = role.generation;
                }
            }
            let current = feed.state();
            if current.closed {
                return Err(Error::Stopped);
            }
            if current.generation != role.generation {
                continue;
            }
            for (name, index) in loaded {
                if let Some(replica) = attached.replicas.get_mut(&name) {
                    replica.index = Some(index);
                    replica.generation = role.generation;
                    replica.synced = role.role == Some(crate::roster::state::Role::Owner);
                }
                state.wakes.notify(&name);
            }
            return Ok(());
        }
    }

    pub(super) fn snapshot(&self, state: &OwnedState, name: &str) -> Result<(Key, Index), Error> {
        let attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        let feed = attached.feed.as_ref().ok_or(Error::NotReady)?;
        let replica = attached.replicas.get(name).ok_or(Error::NotFound)?;
        let declaration = state.declarations.get(name).ok_or(Error::NotFound)?;
        if !role_allows(declaration.participants, feed.state(), replica.generation) {
            return Err(Error::Forbidden);
        }
        let index = replica.index.as_ref().ok_or(Error::NotReady)?;
        Ok((attached.key, index.clone()))
    }

    pub(super) fn check(&self, state: &OwnedState, name: &str) -> Result<(), Error> {
        let attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        let feed = attached.feed.as_ref().ok_or(Error::NotReady)?;
        let replica = attached.replicas.get(name).ok_or(Error::NotFound)?;
        let declaration = state.declarations.get(name).ok_or(Error::NotFound)?;
        if !role_allows(declaration.participants, feed.state(), replica.generation) {
            return Err(Error::Forbidden);
        }
        if replica.index.is_none() {
            return Err(Error::NotReady);
        }
        Ok(())
    }

    pub(super) fn get(
        &self,
        state: &OwnedState,
        name: &str,
        id: &str,
    ) -> Result<Option<shared::Entry>, Error> {
        let attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        let feed = attached.feed.as_ref().ok_or(Error::NotReady)?;
        let replica = attached.replicas.get(name).ok_or(Error::NotFound)?;
        let declaration = state.declarations.get(name).ok_or(Error::NotFound)?;
        if !role_allows(declaration.participants, feed.state(), replica.generation) {
            return Err(Error::Forbidden);
        }
        Ok(replica
            .index
            .as_ref()
            .ok_or(Error::NotReady)?
            .get(id)
            .cloned())
    }

    pub(super) fn key(&self, state: &OwnedState, name: &str) -> Result<Key, Error> {
        self.check(state, name)?;
        Ok(self.inner.lock().map_err(|_| Error::Poisoned)?.key)
    }

    pub(super) fn synced(&self, name: &str) -> Result<bool, Error> {
        let attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        Ok(attached.replicas.get(name).ok_or(Error::NotFound)?.synced)
    }

    pub(super) fn mark_synced(&self, names: &[String]) -> Result<Vec<String>, Error> {
        let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        let mut changed = Vec::new();
        for name in names {
            if let Some(replica) = attached.replicas.get_mut(name)
                && replica.index.is_some()
                && !replica.synced
            {
                replica.synced = true;
                changed.push(name.clone());
            }
        }
        Ok(changed)
    }

    pub(super) fn publish(
        &self,
        state: &OwnedState,
        indexes: BTreeMap<String, Index>,
    ) -> Result<(), Error> {
        let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        let feed = attached.feed.clone().ok_or(Error::NotReady)?;
        for (name, index) in indexes {
            let declaration = state.declarations.get(&name).ok_or(Error::NotFound)?;
            if let Some(replica) = attached.replicas.get_mut(&name)
                && replica.index.is_some()
                && role_allows(declaration.participants, feed.state(), replica.generation)
            {
                replica.index = Some(index);
            }
        }
        Ok(())
    }

    pub(super) fn close(&self) {
        self.shutdown.send_replace(true);
    }
    pub(super) fn shutdown(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        network::extension::RoleFeed,
        roster::state::Role,
        state::{
            collections::{Collection, Declarations},
            limits::Limits,
            store::{MemLimits, MemStore, Store},
        },
    };
    use std::time::Duration;

    #[tokio::test]
    async fn failed_initial_load_stops_state_without_discarding_rows() {
        use crate::state::{
            limits::SharedLimits,
            store::{Row, Stamp},
        };
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        store
            .update(&mut |tx| {
                for id in ["a", "b"] {
                    tx.put(
                        "shared",
                        Row {
                            id: id.into(),
                            data: b"value".to_vec(),
                            stamp: Stamp {
                                time_ms: 1,
                                counter: 0,
                                writer: [7; 32],
                            },
                            ..Default::default()
                        },
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let mut collection = Collection::shared("shared");
        collection.shared = SharedLimits {
            max_entries: 1,
            ..Default::default()
        };
        let declarations = Declarations::new(vec![collection], limits, 1).unwrap();
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        let result = state.attach(Attachment {
            local_key: [7; 32],
            role: RoleFeed::new(Some(Role::Owner)),
        });
        assert!(matches!(
            result,
            Err(Error::SharedLoad(shared::LoadError::Full))
        ));
        assert!(matches!(state.update(|_| Ok(())), Err(Error::Stopped)));
        assert_eq!(
            store.read_rows("shared", 0, 10, 1024).unwrap().rows.len(),
            2
        );
        state.close().unwrap();
    }

    #[tokio::test]
    async fn member_attachment_discards_stored_owner_only_rows() {
        use crate::state::store::{Row, Stamp};
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        store
            .update(&mut |tx| {
                tx.put(
                    "shared",
                    Row {
                        id: "secret".into(),
                        data: b"value".to_vec(),
                        stamp: Stamp {
                            time_ms: 1,
                            writer: [7; 32],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        assert!(matches!(
            state.get("shared", "secret"),
            Err(Error::NotReady)
        ));
        state
            .attach(Attachment {
                local_key: [8; 32],
                role: RoleFeed::new(Some(Role::Member)),
            })
            .unwrap();
        assert!(matches!(
            state.get("shared", "secret"),
            Err(Error::Forbidden)
        ));
        let page = store.read_rows("shared", 0, 10, 1024).unwrap();
        assert!(page.rows.is_empty());
        assert!(page.floor > 0);
        state.close().unwrap();
    }

    #[tokio::test]
    async fn failed_role_discard_stops_state_and_keeps_store_rows() {
        use crate::state::store::{CommandKey, Outcome, Page, StoreError, StoreTx};
        use std::sync::atomic::{AtomicBool, Ordering};
        struct FailingStore {
            inner: MemStore,
            fail: AtomicBool,
        }
        impl Store for FailingStore {
            fn open(&self) -> Result<[u8; 16], StoreError> {
                self.inner.open()
            }
            fn update(
                &self,
                f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
            ) -> Result<(), StoreError> {
                if self.fail.load(Ordering::Acquire) {
                    return Err(StoreError::Backend("discard failed".into()));
                }
                self.inner.update(f)
            }
            fn read_rows(
                &self,
                collection: &str,
                after: u64,
                limit: usize,
                bytes: usize,
            ) -> Result<Page, StoreError> {
                self.inner.read_rows(collection, after, limit, bytes)
            }
            fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
                self.inner.outcome(key)
            }
            fn close(&self) -> Result<(), StoreError> {
                self.inner.close()
            }
        }
        let limits = Limits::default();
        let store = Arc::new(FailingStore {
            inner: MemStore::new(MemLimits::default()).unwrap(),
            fail: AtomicBool::new(false),
        });
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        state
            .update(|tx| tx.put("shared", "held", b"value"))
            .unwrap();
        store.fail.store(true, Ordering::Release);
        feed.set(Some(Role::Member), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !state.is_stopped() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(state.get("shared", "held"), Err(Error::Stopped)));
        assert_eq!(store.read_rows("shared", 0, 10, 100).unwrap().rows.len(), 1);
        state.close().unwrap();
    }

    #[tokio::test]
    async fn shared_allow_may_read_committed_state() {
        use std::sync::{OnceLock, Weak};
        let limits = Limits::default();
        let state_ref: Arc<OnceLock<Weak<OwnedState>>> = Arc::new(OnceLock::new());
        let callback_ref = state_ref.clone();
        let mut collection = Collection::shared("shared");
        collection.allow = Some(Arc::new(move |_, id| {
            if let Some(state) = callback_ref.get().and_then(Weak::upgrade) {
                assert!(state.get("shared", "existing").is_ok());
            }
            id != "locked"
        }));
        let declarations = Declarations::new(vec![collection], limits, 1).unwrap();
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
            )
            .unwrap(),
        );
        state_ref.set(Arc::downgrade(&state)).unwrap();
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        assert!(matches!(
            state.update(|tx| tx.put("shared", "locked", b"x")),
            Err(Error::Forbidden)
        ));
        state
            .update(|tx| tx.put("shared", "existing", b"value"))
            .unwrap();
        state
            .update(|tx| tx.put("shared", "other", b"value"))
            .unwrap();
        state.close().unwrap();
    }

    #[tokio::test]
    async fn reopening_keeps_tombstones_and_future_stamps() {
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let declarations =
            || Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let first = Arc::new(
            OwnedState::open_with_clock(store.clone(), declarations(), limits, || 1000).unwrap(),
        );
        first
            .attach(Attachment {
                local_key: [7; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        first
            .update(|tx| {
                tx.put("shared", "a", b"old")?;
                tx.put("shared", "b", b"kept")?;
                tx.delete("shared", "a")
            })
            .unwrap();
        first.close().unwrap();
        let reopened = Arc::new(
            OwnedState::open_with_clock(store.clone(), declarations(), limits, || 50).unwrap(),
        );
        reopened
            .attach(Attachment {
                local_key: [7; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        assert!(reopened.get("shared", "a").unwrap().is_none());
        assert_eq!(reopened.get("shared", "b").unwrap().unwrap().data, b"kept");
        reopened.update(|tx| tx.put("shared", "a", b"new")).unwrap();
        let row = reopened.get("shared", "a").unwrap().unwrap();
        assert_eq!(row.data, b"new");
        assert_eq!((row.stamp.time_ms, row.stamp.counter), (1000, 3));
        reopened.close().unwrap();
    }

    #[tokio::test]
    async fn loss_and_regain_discards_old_rows_and_refuses_commit() {
        let limits = Limits::default();
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        state
            .update(|tx| tx.put("shared", "old", b"value"))
            .unwrap();
        let failed = state.update(|tx| {
            tx.put("shared", "pending", b"value")?;
            feed.set(Some(Role::Member), false);
            feed.set(Some(Role::Owner), false);
            Err::<(), Error>(Error::Invalid)
        });
        assert!(matches!(failed, Err(Error::Invalid)));
        assert!(matches!(state.get("shared", "old"), Err(Error::Forbidden)));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(state.get("shared", "old"), Ok(None)) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            store
                .read_rows("shared", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
        );
        state
            .update(|tx| {
                tx.put("shared", "new", b"value")?;
                feed.set(Some(Role::Member), false);
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(state.get("shared", "new"), Err(Error::Forbidden)));
        state.close().unwrap();
    }

    #[tokio::test]
    async fn member_replica_starts_unsynced_and_owner_only_is_forbidden() {
        use crate::state::collections::Participants;
        let limits = Limits::default();
        let mut admitted = Collection::shared("admitted");
        admitted.participants = Participants::Admitted;
        let declarations =
            Declarations::new(vec![Collection::shared("owners"), admitted], limits, 2).unwrap();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
        let feed = RoleFeed::new(Some(Role::Member));
        state
            .attach(Attachment {
                local_key: [9; 32],
                role: feed,
            })
            .unwrap();
        assert!(matches!(
            state.read("owners", 0, 1, 1),
            Err(Error::Forbidden)
        ));
        let watch = state.watch("admitted", None).unwrap();
        let batch = watch.next().await.unwrap();
        assert!(batch.reset);
        assert!(!batch.synced);
        state
            .update(|tx| tx.put("admitted", "one", b"value"))
            .unwrap();
        assert!(!watch.next().await.unwrap().synced);
        state.close().unwrap();
    }

    #[tokio::test]
    async fn role_loss_wakes_a_waiting_subscription() {
        let limits = Limits::default();
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        let watch = state.watch("shared", None).unwrap();
        assert!(watch.next().await.unwrap().synced);
        let wait = watch.next();
        tokio::pin!(wait);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut wait)
                .await
                .is_err()
        );
        feed.set(Some(Role::Member), false);
        let batch = tokio::time::timeout(Duration::from_secs(2), wait)
            .await
            .unwrap()
            .unwrap();
        assert!(batch.reset && batch.rows.is_empty() && !batch.synced);
        assert!(matches!(watch.next().await, Err(Error::Forbidden)));
        state.close().unwrap();
    }

    #[tokio::test]
    async fn ended_feed_stops_even_without_shared_collections() {
        use crate::state::config::Access;
        let limits = Limits::default();
        let declarations =
            Declarations::new(vec![Collection::owned("owned", Access::MEMBERS)], limits, 1)
                .unwrap();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        feed.end();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(state.read("owned", 0, 1, 1), Err(Error::Stopped)) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        state.close().unwrap();
    }

    #[test]
    fn role_monitor_works_without_an_existing_runtime() {
        let limits = Limits::default();
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        state
            .update(|tx| tx.put("shared", "old", b"value"))
            .unwrap();
        feed.set(Some(Role::Member), false);
        feed.set(Some(Role::Owner), false);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !matches!(state.get("shared", "old"), Ok(None)) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(
            store
                .read_rows("shared", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
        );
        state.close().unwrap();
    }

    #[tokio::test]
    async fn shared_writes_use_the_supplied_clock_and_monotonic_counter() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let limits = Limits::default();
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let clock = Arc::new(AtomicI64::new(100));
        let read_clock = clock.clone();
        let state = Arc::new(
            OwnedState::open_with_clock(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
                move || read_clock.load(Ordering::Relaxed),
            )
            .unwrap(),
        );
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        state
            .update(|tx| {
                tx.put("shared", "a", b"a")?;
                tx.put("shared", "b", b"b")
            })
            .unwrap();
        assert_eq!(
            (
                state.get("shared", "a").unwrap().unwrap().stamp.time_ms,
                state.get("shared", "b").unwrap().unwrap().stamp.counter
            ),
            (100, 1)
        );
        clock.store(50, Ordering::Relaxed);
        state.update(|tx| tx.put("shared", "c", b"c")).unwrap();
        let stamp = state.get("shared", "c").unwrap().unwrap().stamp;
        assert_eq!((stamp.time_ms, stamp.counter), (100, 2));
        state.close().unwrap();
    }
}
