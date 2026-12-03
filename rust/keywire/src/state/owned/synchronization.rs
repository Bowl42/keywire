//! Shared replica operations used by the network exchange.
use super::{Error, OwnedState, shared};
use crate::{
    connection::Conn,
    proto::state,
    roster::state::Role,
    state::{store::Cancellation, sync},
};
use std::collections::BTreeMap;

impl OwnedState {
    pub(crate) fn shared_limits(&self) -> Vec<crate::state::limits::SharedLimits> {
        self.declarations
            .shared_names()
            .iter()
            .filter_map(|name| self.declarations.get(name).map(|d| d.shared))
            .collect()
    }

    pub(crate) fn shared_compressed(&self) -> bool {
        self.declarations
            .shared_names()
            .iter()
            .any(|name| self.declarations.get(name).is_some_and(|d| d.compress))
    }
    pub(crate) fn shared_names(&self, conn: &Conn) -> Vec<String> {
        let Some((local, remote)) = conn.admitted() else {
            return Vec::new();
        };
        self.declarations
            .shared_names()
            .iter()
            .filter(|name| {
                self.declarations
                    .get(name)
                    .is_some_and(|d| sync::may_share(d.participants, local, remote))
                    && self.replicas.check(self, name).is_ok()
            })
            .cloned()
            .collect()
    }

    pub(crate) fn still_shares(&self, conn: &Conn, name: &str) -> bool {
        self.still_shares_roles(conn.admitted(), name)
    }

    fn still_shares_roles(&self, roles: Option<(Role, Role)>, name: &str) -> bool {
        let Some((local, remote)) = roles else {
            return false;
        };
        !self.is_stopped()
            && self.declarations.get(name).is_some_and(|d| {
                d.mode == super::Mode::Shared && sync::may_share(d.participants, local, remote)
            })
            && self.replicas.check(self, name).is_ok()
    }

    pub(crate) fn shared_index(&self, conn: &Conn, name: &str) -> Result<shared::Index, Error> {
        if !self.still_shares(conn, name) {
            return Err(Error::Forbidden);
        }
        self.replicas.snapshot(self, name).map(|(_, index)| index)
    }

    pub(crate) fn shared_summary(
        &self,
        conn: &Conn,
        names: &[String],
    ) -> Result<state::SyncSummary, Error> {
        let mut collections = Vec::with_capacity(names.len());
        for name in names {
            let index = self.shared_index(conn, name)?;
            collections.push(state::CollectionDigests {
                collection: name.clone(),
                buckets: index
                    .digests()
                    .iter()
                    .map(|digest| digest.to_vec().into())
                    .collect(),
            });
        }
        Ok(state::SyncSummary { collections })
    }

    pub(crate) fn shared_purge(
        &self,
        names: &[String],
        cancellation: &Cancellation,
    ) -> Result<(), Error> {
        let _update = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let now_ms = (self.clock)();
        let lapsed = self.replicas.lapsed(names, now_ms)?;
        if lapsed.is_empty() {
            return Ok(());
        }
        let mut called = false;
        let result = self.store.update_cancellable(cancellation, &mut |tx| {
            if called {
                return Err(super::StoreError::Backend(
                    "transaction callback repeated".into(),
                ));
            }
            called = true;
            for (name, ids) in &lapsed {
                for id in ids {
                    tx.purge(name, id)?;
                }
            }
            Ok(())
        });
        if matches!(result, Err(super::StoreError::Indeterminate(_))) {
            self.stop();
        }
        result?;
        if !called {
            return Err(Error::Store(super::StoreError::Backend(
                "transaction callback not invoked".into(),
            )));
        }
        self.replicas.remove_purged(&lapsed)?;
        for name in lapsed.keys() {
            self.notify_rows(name);
        }
        Ok(())
    }

    pub(crate) fn shared_merge(
        &self,
        conn: &Conn,
        name: &str,
        entries: &[shared::Entry],
        cancellation: &Cancellation,
    ) -> Result<(), Error> {
        self.shared_merge_with_cancel(
            name,
            entries,
            conn.peer_key(),
            || conn.admitted(),
            Some(cancellation),
        )
    }

    #[cfg(test)]
    pub(super) fn shared_merge_with(
        &self,
        name: &str,
        entries: &[shared::Entry],
        peer_key: [u8; 32],
        admitted: impl Fn() -> Option<(Role, Role)>,
    ) -> Result<(), Error> {
        self.shared_merge_with_cancel(name, entries, peer_key, admitted, None)
    }

    fn shared_merge_with_cancel(
        &self,
        name: &str,
        entries: &[shared::Entry],
        peer_key: [u8; 32],
        admitted: impl Fn() -> Option<(Role, Role)>,
        cancellation: Option<&Cancellation>,
    ) -> Result<(), Error> {
        if entries.is_empty() {
            return Ok(());
        }
        let _update = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let mut index = self.replicas.snapshot(self, name)?.1;
        let declaration = self.declarations.get(name).ok_or(Error::NotFound)?;
        let selected = std::cell::Cell::new(false);
        let result = shared::merge_batch_with_source(
            self.store.as_ref(),
            &mut index,
            entries,
            (
                || {
                    let (local, remote) = admitted()?;
                    if !self.still_shares_roles(Some((local, remote)), name) {
                        return None;
                    }
                    selected.set(true);
                    Some(if remote == Role::Owner {
                        shared::MergeSource::Owner
                    } else {
                        shared::MergeSource::Member(peer_key)
                    })
                },
                || (self.clock)(),
            ),
            || {
                // Go checks the peer when the transaction starts. A later
                // role change does not revise that transaction's decision.
                selected.get() || self.still_shares_roles(admitted(), name)
            },
            declaration.allow.as_ref(),
            cancellation,
        );
        let applied = match result {
            Ok(n) => n,
            Err(shared::MergeError::Store(error)) => {
                if matches!(error, super::StoreError::Indeterminate(_)) {
                    self.stop();
                }
                return Err(Error::Store(error));
            }
            Err(_) => return Err(Error::Forbidden),
        };
        self.replicas
            .publish(self, BTreeMap::from([(name.to_owned(), index)]))?;
        if applied > 0 {
            self.notify_rows(name);
            self.push.send_modify(|n| *n = n.wrapping_add(1));
        }
        Ok(())
    }

    pub(crate) fn shared_mark_synced(&self, conn: &Conn, names: &[String]) -> Result<(), Error> {
        if !matches!(conn.admitted(), Some((_, Role::Owner))) {
            return Ok(());
        }
        let eligible: Vec<_> = names
            .iter()
            .filter(|name| self.still_shares(conn, name))
            .cloned()
            .collect();
        for name in self.replicas.mark_synced(&eligible)? {
            self.notify_rows(&name);
        }
        Ok(())
    }

    pub(crate) fn shared_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.push.subscribe()
    }
    pub(crate) fn stop_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.replicas.shutdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        network::extension::{Attachment, RoleFeed},
        state::{
            collections::{Collection, Declarations, Participants},
            limits::Limits,
            store::{MemLimits, MemStore},
        },
    };
    use std::sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    };
    use std::time::Duration;

    #[tokio::test]
    async fn purge_uses_open_replicas_without_a_peer_role() {
        use crate::state::store::Store;
        use std::sync::atomic::AtomicI64;

        let limits = Limits::default();
        let mut collection = Collection::shared("shared");
        collection.participants = Participants::Admitted;
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let clock = Arc::new(AtomicI64::new(1_000));
        let state = Arc::new(
            OwnedState::open_with_clock(
                store.clone(),
                Declarations::new(vec![collection], limits, 1).unwrap(),
                limits,
                {
                    let clock = clock.clone();
                    move || clock.load(Ordering::SeqCst)
                },
            )
            .unwrap(),
        );
        state
            .attach(Attachment {
                local_key: [1; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        state
            .shared_merge_with(
                "shared",
                &[shared::Entry {
                    id: "expired".into(),
                    value: Vec::new(),
                    deleted: true,
                    time_ms: 1_000,
                    counter: 0,
                    writer: [2; 32],
                }],
                [2; 32],
                || Some((Role::Owner, Role::Owner)),
            )
            .unwrap();
        assert_eq!(
            store.read_rows("shared", 0, 10, 1024).unwrap().rows.len(),
            1
        );
        clock.store(i64::MAX, Ordering::SeqCst);
        state
            .shared_purge(&["missing".into(), "shared".into()], &Cancellation::new())
            .unwrap();
        assert!(
            store
                .read_rows("shared", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
        );
        assert_eq!(
            state.replicas.snapshot(&state, "shared").unwrap().1.len(),
            0
        );
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn queued_batch_uses_the_peer_role_after_the_update_lock() {
        let limits = Limits::default();
        let mut collection = Collection::shared("shared");
        collection.participants = Participants::Admitted;
        let state = Arc::new(
            OwnedState::open_with_clock(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![collection], limits, 1).unwrap(),
                limits,
                || 1_000,
            )
            .unwrap(),
        );
        state
            .attach(Attachment {
                local_key: [1; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        let role = Arc::new(AtomicU8::new(1));
        let entries = vec![
            shared::Entry {
                id: "own".into(),
                value: b"accepted".to_vec(),
                deleted: false,
                time_ms: 1_000,
                counter: 0,
                writer: [2; 32],
            },
            shared::Entry {
                id: "relayed".into(),
                value: b"refused".to_vec(),
                deleted: false,
                time_ms: 1_000,
                counter: 0,
                writer: [3; 32],
            },
        ];
        let update = state.update.lock().unwrap();
        let (started, waiting) = std::sync::mpsc::channel();
        let queued = {
            let state = state.clone();
            let role = role.clone();
            tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                state.shared_merge_with("shared", &entries, [2; 32], || {
                    match role.load(Ordering::SeqCst) {
                        1 => Some((Role::Owner, Role::Owner)),
                        2 => Some((Role::Owner, Role::Member)),
                        _ => None,
                    }
                })
            })
        };
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        role.store(2, Ordering::SeqCst);
        drop(update);
        queued.await.unwrap().unwrap();
        assert_eq!(
            state.get("shared", "own").unwrap().unwrap().data,
            b"accepted"
        );
        assert!(state.get("shared", "relayed").unwrap().is_none());
        let entry = shared::Entry {
            id: "another".into(),
            value: b"value".to_vec(),
            deleted: false,
            time_ms: 1_000,
            counter: 0,
            writer: [2; 32],
        };
        assert!(matches!(
            state.shared_merge_with("shared", &[entry], [2; 32], || None),
            Err(Error::Forbidden)
        ));
        assert!(
            state
                .shared_merge_with("shared", &[], [2; 32], || None)
                .is_ok()
        );
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn batch_uses_peer_role_when_the_store_transaction_starts() {
        use crate::state::store::{CommandKey, Outcome, Page, Store, StoreError, StoreTx};
        use std::sync::{
            Mutex,
            atomic::{AtomicBool, AtomicI64},
            mpsc,
        };

        struct GateStore {
            inner: MemStore,
            armed: AtomicBool,
            started: mpsc::SyncSender<()>,
            resume: Mutex<mpsc::Receiver<()>>,
        }
        impl Store for GateStore {
            fn open(&self) -> Result<[u8; 16], StoreError> {
                self.inner.open()
            }
            fn update(
                &self,
                f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
            ) -> Result<(), StoreError> {
                if self.armed.swap(false, Ordering::SeqCst) {
                    self.started
                        .send(())
                        .map_err(|_| StoreError::Backend("test gate closed".into()))?;
                    self.resume
                        .lock()
                        .map_err(|_| StoreError::Backend("test gate poisoned".into()))?
                        .recv()
                        .map_err(|_| StoreError::Backend("test gate closed".into()))?;
                }
                self.inner.update(f)
            }
            fn read_rows(
                &self,
                name: &str,
                after: u64,
                limit: usize,
                max_bytes: usize,
            ) -> Result<Page, StoreError> {
                self.inner.read_rows(name, after, limit, max_bytes)
            }
            fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
                self.inner.outcome(key)
            }
            fn close(&self) -> Result<(), StoreError> {
                self.inner.close()
            }
        }
        let (started, waiting) = mpsc::sync_channel(1);
        let (resume, resume_rx) = mpsc::channel();
        let store = Arc::new(GateStore {
            inner: MemStore::new(MemLimits::default()).unwrap(),
            armed: AtomicBool::new(false),
            started,
            resume: Mutex::new(resume_rx),
        });
        let limits = Limits::default();
        let mut collection = Collection::shared("shared");
        collection.participants = Participants::Admitted;
        let clock = Arc::new(AtomicI64::new(1_000));
        let state = Arc::new(
            OwnedState::open_with_clock(
                store.clone(),
                Declarations::new(vec![collection], limits, 1).unwrap(),
                limits,
                {
                    let clock = clock.clone();
                    move || clock.load(Ordering::SeqCst)
                },
            )
            .unwrap(),
        );
        state
            .attach(Attachment {
                local_key: [1; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        let role = Arc::new(AtomicU8::new(1));
        let entries = vec![
            shared::Entry {
                id: "own".into(),
                value: b"accepted".to_vec(),
                deleted: false,
                time_ms: 3_601_001,
                counter: 0,
                writer: [2; 32],
            },
            shared::Entry {
                id: "relayed".into(),
                value: b"refused".to_vec(),
                deleted: false,
                time_ms: 3_601_001,
                counter: 0,
                writer: [3; 32],
            },
        ];
        store.armed.store(true, Ordering::SeqCst);
        let queued = {
            let state = state.clone();
            let role = role.clone();
            tokio::task::spawn_blocking(move || {
                state.shared_merge_with("shared", &entries, [2; 32], || {
                    match role.load(Ordering::SeqCst) {
                        1 => Some((Role::Owner, Role::Owner)),
                        2 => Some((Role::Owner, Role::Member)),
                        _ => None,
                    }
                })
            })
        };
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        role.store(2, Ordering::SeqCst);
        clock.store(3_601_001, Ordering::SeqCst);
        resume.send(()).unwrap();
        queued.await.unwrap().unwrap();
        assert_eq!(
            state.get("shared", "own").unwrap().unwrap().data,
            b"accepted"
        );
        assert!(state.get("shared", "relayed").unwrap().is_none());
        role.store(1, Ordering::SeqCst);
        store.armed.store(true, Ordering::SeqCst);
        let removed = {
            let state = state.clone();
            let role = role.clone();
            tokio::task::spawn_blocking(move || {
                let entry = shared::Entry {
                    id: "removed".into(),
                    value: b"refused".to_vec(),
                    deleted: false,
                    time_ms: 1_000,
                    counter: 0,
                    writer: [2; 32],
                };
                state.shared_merge_with("shared", &[entry], [2; 32], || {
                    match role.load(Ordering::SeqCst) {
                        1 => Some((Role::Owner, Role::Owner)),
                        2 => Some((Role::Owner, Role::Member)),
                        _ => None,
                    }
                })
            })
        };
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        role.store(0, Ordering::SeqCst);
        resume.send(()).unwrap();
        assert!(matches!(removed.await.unwrap(), Err(Error::Forbidden)));
        assert!(state.get("shared", "removed").unwrap().is_none());
        role.store(2, Ordering::SeqCst);
        store.armed.store(true, Ordering::SeqCst);
        let promoted = {
            let state = state.clone();
            let role = role.clone();
            tokio::task::spawn_blocking(move || {
                let entry = shared::Entry {
                    id: "promoted".into(),
                    value: b"accepted".to_vec(),
                    deleted: false,
                    time_ms: 3_601_001,
                    counter: 0,
                    writer: [3; 32],
                };
                state.shared_merge_with("shared", &[entry], [2; 32], || {
                    match role.load(Ordering::SeqCst) {
                        1 => Some((Role::Owner, Role::Owner)),
                        2 => Some((Role::Owner, Role::Member)),
                        _ => None,
                    }
                })
            })
        };
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        role.store(1, Ordering::SeqCst);
        resume.send(()).unwrap();
        promoted.await.unwrap().unwrap();
        assert_eq!(
            state.get("shared", "promoted").unwrap().unwrap().data,
            b"accepted"
        );
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn batch_keeps_its_transaction_role_if_policy_changes_it() {
        let limits = Limits::default();
        let role = Arc::new(AtomicU8::new(2));
        let mut collection = Collection::shared("shared");
        collection.participants = Participants::Admitted;
        collection.allow = Some(Arc::new({
            let role = role.clone();
            move |_, _| {
                role.store(1, Ordering::SeqCst);
                true
            }
        }));
        let state = Arc::new(
            OwnedState::open_with_clock(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![collection], limits, 1).unwrap(),
                limits,
                || 1_000,
            )
            .unwrap(),
        );
        state
            .attach(Attachment {
                local_key: [1; 32],
                role: RoleFeed::new(Some(Role::Owner)),
            })
            .unwrap();
        let entries = [
            shared::Entry {
                id: "own".into(),
                value: b"accepted".to_vec(),
                deleted: false,
                time_ms: 1_000,
                counter: 0,
                writer: [2; 32],
            },
            shared::Entry {
                id: "relayed".into(),
                value: b"refused".to_vec(),
                deleted: false,
                time_ms: 1_000,
                counter: 0,
                writer: [3; 32],
            },
        ];
        state
            .shared_merge_with("shared", &entries, [2; 32], || {
                match role.load(Ordering::SeqCst) {
                    1 => Some((Role::Owner, Role::Owner)),
                    2 => Some((Role::Owner, Role::Member)),
                    _ => None,
                }
            })
            .unwrap();
        assert_eq!(
            state.get("shared", "own").unwrap().unwrap().data,
            b"accepted"
        );
        assert!(state.get("shared", "relayed").unwrap().is_none());
        state.close_async().await.unwrap();
    }
}
