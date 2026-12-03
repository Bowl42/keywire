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
    refresh_lock: Mutex<()>,
    shutdown: tokio::sync::watch::Sender<bool>,
}
impl Default for Replicas {
    fn default() -> Self {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        Self {
            inner: Mutex::new(Attached::default()),
            refresh_lock: Mutex::new(()),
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
            let work = state.begin_work().ok_or(Error::Stopped)?;
            let mut shutdown = self.shutdown.subscribe();
            let weak_state = Arc::downgrade(state);
            let weak_replicas = Arc::downgrade(self);
            let worker = async move {
                let _work = work;
                loop {
                    if *shutdown.borrow() {
                        break;
                    }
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
                    let refresh_state = state.clone();
                    let refreshed =
                        tokio::task::spawn_blocking(move || replicas.refresh(&refresh_state)).await;
                    if !matches!(refreshed, Ok(Ok(()))) {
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
        let _refresh = self.refresh_lock.lock().map_err(|_| Error::Poisoned)?;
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
                state.notify_rows(name);
            }
            if !discard.is_empty() {
                // Select held rows after prior updates have committed. A store
                // can expose the previous committed snapshot during an update.
                let _update = state.update.lock().map_err(|_| Error::Poisoned)?;
                state.check()?;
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
            }
            let mut loaded = BTreeMap::new();
            for name in &load {
                let declaration = state.declarations.get(name).ok_or(Error::NotFound)?;
                loaded.insert(
                    name.clone(),
                    shared::load(state.store.as_ref(), name, declaration.shared, state.limits)?,
                );
            }
            let _update = state.update.lock().map_err(|_| Error::Poisoned)?;
            state.check()?;
            let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
            state.check()?;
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
                state.notify_rows(&name);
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

    pub(super) fn lapsed(
        &self,
        names: &[String],
        now_ms: i64,
    ) -> Result<BTreeMap<String, Vec<String>>, Error> {
        let attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        Ok(names
            .iter()
            .filter_map(|name| {
                let index = attached.replicas.get(name)?.index.as_ref()?;
                let ids: Vec<_> = index.lapsed(now_ms).map(str::to_owned).collect();
                (!ids.is_empty()).then(|| (name.clone(), ids))
            })
            .collect())
    }

    pub(super) fn remove_purged(
        &self,
        lapsed: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), Error> {
        let mut attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        for (name, ids) in lapsed {
            if let Some(index) = attached
                .replicas
                .get_mut(name)
                .and_then(|replica| replica.index.as_mut())
            {
                for id in ids {
                    index.remove(id);
                }
            }
        }
        Ok(())
    }

    pub(super) fn check(&self, state: &OwnedState, name: &str) -> Result<(), Error> {
        state.check()?;
        let attached = self.inner.lock().map_err(|_| Error::Poisoned)?;
        state.check()?;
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
        let mut attached = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for replica in attached.replicas.values_mut() {
            replica.index = None;
            replica.synced = false;
        }
    }
    pub(super) fn wait_idle(&self) -> Result<std::sync::MutexGuard<'_, ()>, Error> {
        self.refresh_lock.lock().map_err(|_| Error::Poisoned)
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
            collections::{Collection, Declarations, Participants},
            limits::Limits,
            store::{MemLimits, MemStore, Store},
        },
    };
    use std::time::Duration;

    #[tokio::test]
    async fn shared_local_writes_enforce_limits_and_keep_tombstones() {
        use crate::state::limits::SharedLimits;
        let limits = Limits::default();
        let mut collection = Collection::shared("kv");
        collection.participants = Participants::Admitted;
        collection.shared = SharedLimits {
            max_id: 4,
            max_value: 4,
            max_entries: 2,
            max_bytes: 9,
            ..Default::default()
        };
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![collection], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        for (id, data) in [("", "x"), ("toolong", "x"), ("a", "12345"), ("a\tb", "x")] {
            assert!(
                state
                    .update(|tx| tx.put("kv", id, data.as_bytes()))
                    .is_err()
            );
        }
        state
            .update(|tx| {
                tx.put("kv", "a", b"1234")?;
                tx.put("kv", "b", b"1")
            })
            .unwrap();
        assert!(matches!(
            state.update(|tx| tx.put("kv", "c", b"")),
            Err(Error::Full)
        ));
        assert!(matches!(
            state.update(|tx| tx.put("kv", "b", b"1234")),
            Err(Error::Full)
        ));
        state.update(|tx| tx.delete("kv", "b")).unwrap();
        assert!(matches!(
            state.update(|tx| tx.put("kv", "c", b"")),
            Err(Error::Full)
        ));
        state.update(|tx| tx.put("kv", "a", b"2")).unwrap();
        state.update(|tx| tx.put("kv", "a", b"3")).unwrap();
        assert_eq!(state.get("kv", "a").unwrap().unwrap().data, b"3");
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn demotion_during_merge_discards_the_committed_row() {
        use crate::state::store::{CommandKey, Outcome, Page, StoreError, StoreTx};
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        };

        struct HeldCommit {
            inner: MemStore,
            armed: AtomicBool,
            watch_read: AtomicBool,
            read_started: tokio::sync::Notify,
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl Store for HeldCommit {
            fn open(&self) -> Result<[u8; 16], StoreError> {
                self.inner.open()
            }
            fn update(
                &self,
                f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
            ) -> Result<(), StoreError> {
                self.inner.update(&mut |tx| {
                    f(tx)?;
                    if self.armed.swap(false, Ordering::SeqCst) {
                        self.entered
                            .send(())
                            .map_err(|_| StoreError::Backend("test gate closed".into()))?;
                        self.release
                            .lock()
                            .map_err(|_| StoreError::Poisoned)?
                            .recv()
                            .map_err(|_| StoreError::Backend("test gate closed".into()))?;
                    }
                    Ok(())
                })
            }
            fn read_rows(
                &self,
                name: &str,
                after: u64,
                limit: usize,
                max_bytes: usize,
            ) -> Result<Page, StoreError> {
                if self.watch_read.load(Ordering::SeqCst) {
                    self.read_started.notify_one();
                }
                self.inner.read_rows(name, after, limit, max_bytes)
            }
            fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
                self.inner.outcome(key)
            }
            fn close(&self) -> Result<(), StoreError> {
                self.inner.close()
            }
        }
        let (entered, waiting) = mpsc::sync_channel(1);
        let (release, blocked) = mpsc::channel();
        let store = Arc::new(HeldCommit {
            inner: MemStore::new(MemLimits::default()).unwrap(),
            armed: AtomicBool::new(false),
            watch_read: AtomicBool::new(false),
            read_started: tokio::sync::Notify::new(),
            entered,
            release: Mutex::new(blocked),
        });
        let limits = Limits::default();
        let state = Arc::new(
            OwnedState::open_with_clock(
                store.clone(),
                Declarations::new(vec![Collection::shared("owners")], limits, 1).unwrap(),
                limits,
                || 1_000,
            )
            .unwrap(),
        );
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [1; 32],
                role: feed.clone(),
            })
            .unwrap();
        store.armed.store(true, Ordering::SeqCst);
        let merge_state = state.clone();
        let merge = tokio::task::spawn_blocking(move || {
            merge_state.shared_merge_with(
                "owners",
                &[shared::Entry {
                    id: "inflight".into(),
                    value: b"value".to_vec(),
                    deleted: false,
                    time_ms: 1_000,
                    counter: 0,
                    writer: [2; 32],
                }],
                [2; 32],
                || Some((Role::Owner, Role::Owner)),
            )
        });
        waiting.recv_timeout(Duration::from_secs(2)).unwrap();
        store.watch_read.store(true, Ordering::SeqCst);
        feed.set(Some(Role::Member), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let closed = state
                    .replicas
                    .inner
                    .lock()
                    .unwrap()
                    .replicas
                    .get("owners")
                    .unwrap()
                    .index
                    .is_none();
                if closed {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), store.read_started.notified())
                .await
                .is_err()
        );
        store.watch_read.store(false, Ordering::SeqCst);
        assert!(matches!(
            state.get("owners", "inflight"),
            Err(Error::Forbidden)
        ));
        release.send(()).unwrap();
        merge.await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if store
                    .read_rows("owners", 0, 10, 1024)
                    .unwrap()
                    .rows
                    .is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        feed.set(Some(Role::Owner), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if matches!(state.get("owners", "inflight"), Ok(None)) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn role_loss_refuses_the_next_shared_batch_and_discards_the_first() {
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(
            OwnedState::open_with_clock(
                store.clone(),
                Declarations::new(vec![Collection::shared("owners")], limits, 1).unwrap(),
                limits,
                || 1_000,
            )
            .unwrap(),
        );
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [1; 32],
                role: feed.clone(),
            })
            .unwrap();
        let entry = |id: &str| shared::Entry {
            id: id.into(),
            value: b"value".to_vec(),
            deleted: false,
            time_ms: 1_000,
            counter: 0,
            writer: [2; 32],
        };
        state
            .shared_merge_with("owners", &[entry("first")], [2; 32], || {
                Some((Role::Owner, Role::Owner))
            })
            .unwrap();
        assert_eq!(
            state.get("owners", "first").unwrap().unwrap().data,
            b"value"
        );
        feed.set(Some(Role::Member), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if store
                    .read_rows("owners", 0, 10, 1024)
                    .unwrap()
                    .rows
                    .is_empty()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            state.shared_merge_with("owners", &[entry("second")], [2; 32], || Some((
                Role::Owner,
                Role::Owner
            ))),
            Err(Error::Forbidden)
        ));
        assert!(
            store
                .read_rows("owners", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
        );
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn demoted_owner_keeps_admitted_collections_and_discards_owner_collections() {
        let limits = Limits::default();
        let mut admitted = Collection::shared("admitted");
        admitted.participants = Participants::Admitted;
        let declarations =
            Declarations::new(vec![Collection::shared("owners"), admitted], limits, 2).unwrap();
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
            .update(|tx| {
                tx.put("owners", "secret", b"value")?;
                tx.put("admitted", "shared", b"value")
            })
            .unwrap();
        feed.set(Some(Role::Member), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if store
                    .read_rows("owners", 0, 10, 1024)
                    .unwrap()
                    .rows
                    .is_empty()
                    && state.get("admitted", "shared").is_ok()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            state.get("owners", "secret"),
            Err(Error::Forbidden)
        ));
        assert_eq!(
            state.get("admitted", "shared").unwrap().unwrap().data,
            b"value"
        );
        assert!(matches!(
            state.update(|tx| tx.put("owners", "new", b"value")),
            Err(Error::Forbidden)
        ));
        state
            .update(|tx| tx.put("admitted", "new", b"value"))
            .unwrap();
        state.close_async().await.unwrap();
    }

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
        state.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn role_discard_at_version_ceiling_stops_state() {
        use crate::state::store::StoreError;
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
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
        store.set_head_for_test(i64::MAX as u64);
        assert!(matches!(
            store.update(&mut |tx| tx.discard("shared")),
            Err(StoreError::Full)
        ));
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
        state.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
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
        first.close_async().await.unwrap();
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
        reopened.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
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
        assert!(matches!(state.get("owners", "key"), Err(Error::Forbidden)));
        assert!(matches!(
            state.update(|tx| tx.put("owners", "key", b"secret")),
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
        state.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn role_discard_resets_subscriber_and_cursor_at_old_head() {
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
            .update(|tx| tx.put("shared", "secret", b"value"))
            .unwrap();
        let watch = state.watch("shared", None).unwrap();
        let old_cursor = loop {
            let batch = tokio::time::timeout(Duration::from_secs(2), watch.next())
                .await
                .unwrap()
                .unwrap();
            if batch.synced {
                break batch.cursor;
            }
        };
        assert!(old_cursor.seq > 0);
        feed.set(Some(Role::Member), false);
        let batch = tokio::time::timeout(Duration::from_secs(2), watch.next())
            .await
            .unwrap()
            .unwrap();
        assert!(batch.reset && batch.rows.is_empty());
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let page = store.read_rows("shared", 0, 10, 1024).unwrap();
                if page.rows.is_empty() && page.floor > old_cursor.seq {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        feed.set(Some(Role::Owner), false);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(state.get("shared", "secret"), Ok(None)) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let resumed = state.watch("shared", Some(old_cursor)).unwrap();
        let batch = tokio::time::timeout(Duration::from_secs(2), resumed.next())
            .await
            .unwrap()
            .unwrap();
        assert!(batch.reset && batch.rows.is_empty());
        watch.close();
        resumed.close();
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn removal_discards_all_shared_rows_and_wakes_watchers() {
        let limits = Limits::default();
        let mut admitted = Collection::shared("admitted");
        admitted.participants = Participants::Admitted;
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(
            OwnedState::open(
                store.clone(),
                Declarations::new(vec![Collection::shared("owners"), admitted], limits, 2).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        state
            .update(|tx| {
                tx.put("owners", "secret", b"v")?;
                tx.put("admitted", "shared", b"v")
            })
            .unwrap();
        let watch = state.watch("owners", None).unwrap();
        assert!(watch.next().await.unwrap().synced);
        feed.set(None, false);
        let reset = tokio::time::timeout(Duration::from_secs(2), watch.next())
            .await
            .unwrap()
            .unwrap();
        assert!(reset.reset && reset.rows.is_empty());
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let owners = store.read_rows("owners", 0, 10, 1024).unwrap();
                let admitted = store.read_rows("admitted", 0, 10, 1024).unwrap();
                if owners.rows.is_empty() && owners.floor > 0 && admitted.rows.is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            state.get("owners", "secret"),
            Err(Error::Forbidden)
        ));
        assert!(matches!(
            state.get("admitted", "shared"),
            Err(Error::Forbidden)
        ));
        watch.close();
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn attachment_is_ready_once_and_feed_end_stops_state() {
        let limits = Limits::default();
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let server = crate::state::query_server::QueryServer::new(
            16,
            limits,
            crate::state::config::Timeouts::default(),
            1,
        )
        .unwrap();
        server.serve_collections(state.clone()).unwrap();
        server.reauthorize().await.unwrap();
        let feed = RoleFeed::new(Some(Role::Owner));
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: feed.clone(),
            })
            .unwrap();
        state.update(|tx| tx.put("shared", "a", b"v")).unwrap();
        assert!(matches!(
            state.attach(Attachment {
                local_key: [7; 32],
                role: feed.clone()
            }),
            Err(Error::AlreadyAttached)
        ));
        feed.end();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !matches!(state.update(|_| Ok(())), Err(Error::Stopped)) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            server.reauthorize().await,
            Err(crate::state::query_server::Error::Stopped)
        ));
        state.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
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
        state.close_async().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn demotion_during_load_discards_owner_rows_even_after_repromotion() {
        use crate::state::{
            collections::Participants,
            store::{CommandKey, Outcome, Page, Row, Stamp, StoreError, StoreTx},
        };
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        };

        struct Gated {
            inner: MemStore,
            armed: AtomicBool,
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl Store for Gated {
            fn open(&self) -> Result<[u8; 16], StoreError> {
                self.inner.open()
            }
            fn update(
                &self,
                f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
            ) -> Result<(), StoreError> {
                self.inner.update(f)
            }
            fn read_rows(
                &self,
                name: &str,
                after: u64,
                limit: usize,
                bytes: usize,
            ) -> Result<Page, StoreError> {
                if name == "secret" && limit > 1 && self.armed.swap(false, Ordering::AcqRel) {
                    self.entered.send(()).map_err(|_| StoreError::Cancelled)?;
                    self.release
                        .lock()
                        .map_err(|_| StoreError::Poisoned)?
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| StoreError::Cancelled)?;
                }
                self.inner.read_rows(name, after, limit, bytes)
            }
            fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
                self.inner.outcome(key)
            }
            fn close(&self) -> Result<(), StoreError> {
                self.inner.close()
            }
        }
        for regain_owner in [false, true] {
            let (entered_tx, entered_rx) = mpsc::sync_channel(1);
            let (release_tx, release_rx) = mpsc::sync_channel(1);
            let store = Arc::new(Gated {
                inner: MemStore::new(MemLimits::default()).unwrap(),
                armed: AtomicBool::new(false),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            });
            store
                .update(&mut |tx| {
                    for name in ["secret", "kv"] {
                        tx.put(
                            name,
                            Row {
                                id: "row".into(),
                                data: b"value".to_vec(),
                                stamp: Stamp {
                                    time_ms: 1,
                                    writer: [7; 32],
                                    ..Default::default()
                                },
                                ..Default::default()
                            },
                        )?;
                    }
                    Ok(())
                })
                .unwrap();
            let limits = Limits::default();
            let mut admitted = Collection::shared("kv");
            admitted.participants = Participants::Admitted;
            let declarations = Declarations::new(
                vec![
                    Collection::shared("secret"),
                    admitted,
                    Collection::owned("items", crate::state::config::Access::MEMBERS),
                ],
                limits,
                3,
            )
            .unwrap();
            let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
            let feed = RoleFeed::new(Some(Role::Owner));
            store.armed.store(true, Ordering::Release);
            let attach = {
                let state = state.clone();
                let feed = feed.clone();
                tokio::task::spawn_blocking(move || {
                    state.attach(Attachment {
                        local_key: [8; 32],
                        role: feed,
                    })
                })
            };
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            state
                .update(|tx| tx.put("items", "independent", b"value"))
                .unwrap();
            feed.set(Some(Role::Member), false);
            if regain_owner {
                feed.set(Some(Role::Owner), false);
            }
            release_tx.send(()).unwrap();
            attach.await.unwrap().unwrap();
            if regain_owner {
                assert!(state.get("secret", "row").unwrap().is_none());
            } else {
                assert!(matches!(state.get("secret", "row"), Err(Error::Forbidden)));
            }
            assert!(
                store
                    .read_rows("secret", 0, 10, 1024)
                    .unwrap()
                    .rows
                    .is_empty()
            );
            assert_eq!(state.get("kv", "row").unwrap().unwrap().data, b"value");
            assert_eq!(
                state.get("items", "independent").unwrap().unwrap().data,
                b"value"
            );
            state.close_async().await.unwrap();
        }
        for mode in 0..3 {
            let (entered_tx, entered_rx) = mpsc::sync_channel(1);
            let (release_tx, release_rx) = mpsc::sync_channel(1);
            let store = Arc::new(Gated {
                inner: MemStore::new(MemLimits::default()).unwrap(),
                armed: AtomicBool::new(false),
                entered: entered_tx,
                release: Mutex::new(release_rx),
            });
            let limits = Limits::default();
            let declarations =
                Declarations::new(vec![Collection::shared("secret")], limits, 1).unwrap();
            let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
            let feed = RoleFeed::new(Some(Role::Member));
            state
                .attach(Attachment {
                    local_key: [8; 32],
                    role: feed.clone(),
                })
                .unwrap();
            store.armed.store(true, Ordering::Release);
            feed.set(Some(Role::Owner), false);
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let closing = match mode {
                0 => {
                    feed.set(Some(Role::Member), false);
                    None
                }
                1 => {
                    feed.end();
                    None
                }
                _ => {
                    let state = state.clone();
                    Some(tokio::task::spawn_blocking(move || state.close()))
                }
            };
            if mode == 2 {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !state.is_stopped() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            release_tx.send(()).unwrap();
            if mode != 0 {
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !state.is_stopped() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                assert!(matches!(state.get("secret", "row"), Err(Error::Stopped)));
                if let Some(closing) = closing {
                    closing.await.unwrap().unwrap();
                }
                let attached = state.replicas.inner.lock().unwrap();
                assert!(attached.replicas.get("secret").unwrap().index.is_none());
            } else {
                assert!(matches!(state.get("secret", "row"), Err(Error::Forbidden)));
                feed.set(Some(Role::Owner), false);
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !matches!(state.get("secret", "row"), Ok(None)) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
            }
            state.close_async().await.unwrap();
        }
    }
    #[test]
    fn close_during_shared_transaction_rolls_back_and_returns_stopped() {
        use std::sync::mpsc;
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let declarations =
            Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        state
            .attach(Attachment {
                local_key: [7; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let worker = {
            let state = state.clone();
            std::thread::spawn(move || {
                state.update(|tx| {
                    tx.put("shared", "row", b"value")?;
                    entered_tx.send(()).unwrap();
                    release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(())
                })
            })
        };
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let closing = {
            let state = state.clone();
            std::thread::spawn(move || state.close())
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !state.is_stopped() {
            assert!(
                std::time::Instant::now() < deadline,
                "close did not stop State"
            );
            std::thread::yield_now();
        }
        release_tx.send(()).unwrap();
        assert!(matches!(worker.join().unwrap(), Err(Error::Stopped)));
        closing.join().unwrap().unwrap();
        assert!(
            store
                .read_rows("shared", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
        );
    }
}
