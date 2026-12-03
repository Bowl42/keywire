use keywire::state::{
    collections::{Collection, Declarations},
    config::Access,
    limits::Limits,
    owned::{Error, OwnedState},
    store::{MemLimits, MemStore},
};
use std::sync::Arc;

fn state(limits: Limits, tombstones: u64) -> OwnedState {
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let mut c = Collection::owned("items", Access::MEMBERS);
    c.tombstones = tombstones;
    let declarations = Declarations::new(vec![c], limits, 1).unwrap();
    OwnedState::open(store, declarations, limits).unwrap()
}

#[test]
fn update_rollback_and_compaction() {
    let state = state(Limits::default(), 1);
    state
        .update(|tx| {
            tx.put("items", "a", b"one")?;
            tx.put("items", "b", b"two")?;
            assert_eq!(tx.get("items", "a")?, Some(b"one".to_vec()));
            Ok(())
        })
        .unwrap();
    let before = state.read("items", 0, 10, 100).unwrap();
    assert_eq!(before.rows.len(), 2);
    let error = state.update(|tx| {
        tx.put("items", "a", b"changed")?;
        Err::<(), _>(Error::Invalid)
    });
    assert!(matches!(error, Err(Error::Invalid)));
    assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"one");
    state
        .update(|tx| {
            tx.delete("items", "a")?;
            tx.delete("items", "b")?;
            Ok(())
        })
        .unwrap();
    let page = state.read("items", 0, 10, 100).unwrap();
    assert!(page.floor > 0);
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].id, "b");
    assert!(page.rows[0].deleted);
    assert!(state.get("items", "a").unwrap().is_none());
}

#[test]
fn limits_noop_deletes_and_drop() {
    let limits = Limits {
        tx_rows: 1,
        tx_bytes: 1024,
        ..Default::default()
    };
    let state = state(limits, 1);
    state
        .update(|tx| {
            tx.delete("items", "absent")?;
            tx.put("items", "a", b"x")?;
            Ok(())
        })
        .unwrap();
    let result = state.update(|tx| {
        tx.put("items", "a", b"new")?;
        tx.put("items", "b", b"x")?;
        Ok(())
    });
    assert!(matches!(result, Err(Error::Full)));
    assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"x");
    assert!(matches!(
        state.update(|tx| tx.put("items", "", b"x")),
        Err(Error::Invalid)
    ));
    assert!(matches!(state.read("items", 0, 0, 1), Err(Error::Invalid)));
    assert!(matches!(state.get("other", "a"), Err(Error::NotFound)));
    state.update(|tx| tx.drop_collection("items")).unwrap();
    assert!(state.get("items", "a").unwrap().is_none());
    state.close().unwrap();
    state.close().unwrap();
    assert!(matches!(state.read("items", 0, 1, 1), Err(Error::Stopped)));
}

#[test]
fn stops_on_indeterminate_and_still_closes_store() {
    use keywire::state::store::{CommandKey, Outcome, Page, Store, StoreError, StoreTx};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Indeterminate {
        inner: MemStore,
        closed: AtomicBool,
    }
    impl Store for Indeterminate {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            _f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            Err(StoreError::Indeterminate("commit".into()))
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
            self.closed.store(true, Ordering::Release);
            self.inner.close()
        }
    }
    let store = Arc::new(Indeterminate {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        closed: AtomicBool::new(false),
    });
    let declarations = Declarations::new(
        vec![Collection::owned("items", Access::MEMBERS)],
        Limits::default(),
        1,
    )
    .unwrap();
    let state = OwnedState::open(store.clone(), declarations, Limits::default()).unwrap();
    assert!(matches!(
        state.update(|_| Ok(())),
        Err(Error::Store(StoreError::Indeterminate(_)))
    ));
    assert!(matches!(state.update(|_| Ok(())), Err(Error::Stopped)));
    state.close().unwrap();
    assert!(store.closed.load(Ordering::Acquire));
}

#[test]
fn live_storage_routes_rolls_back_and_starts_fresh() {
    use keywire::state::{collections::Storage, store::Store};

    let limits = Limits {
        live_rows: 2,
        ..Default::default()
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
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
    let state = OwnedState::open(store.clone(), declarations(), limits).unwrap();
    state
        .update(|tx| {
            tx.put("durable", "a", b"one")?;
            tx.put("live/x", "b", b"two")
        })
        .unwrap();
    assert_eq!(
        store.read_rows("durable", 0, 10, 100).unwrap().rows.len(),
        1
    );
    assert!(
        store
            .read_rows("live/x", 0, 10, 100)
            .unwrap()
            .rows
            .is_empty()
    );
    assert_eq!(state.get("live/x", "b").unwrap().unwrap().data, b"two");
    let before = state.read("live/x", 0, 10, 100).unwrap();
    let result = state.update(|tx| {
        tx.put("durable", "a", b"changed")?;
        tx.put("live/x", "c", b"three")?;
        tx.put("live/x", "d", b"four")
    });
    assert!(matches!(result, Err(Error::Full)));
    assert_eq!(state.get("durable", "a").unwrap().unwrap().data, b"one");
    assert_eq!(state.read("live/x", 0, 10, 100).unwrap().rows.len(), 1);
    state.close().unwrap();
    let reopened = OwnedState::open(store, declarations(), limits).unwrap();
    let after = reopened.read("live/x", 0, 10, 100).unwrap();
    assert!(after.rows.is_empty());
    assert_ne!(after.epoch, before.epoch);
    assert_eq!(reopened.get("durable", "a").unwrap().unwrap().data, b"one");
}

#[tokio::test]
async fn local_watch_snapshots_resumes_and_closes() {
    use keywire::state::follower::Cursor;
    use std::time::Duration;

    let state = Arc::new(state(
        Limits {
            page_entries: 1,
            ..Default::default()
        },
        1,
    ));
    state
        .update(|tx| {
            tx.put("items", "a", b"one")?;
            tx.put("items", "b", b"two")
        })
        .unwrap();
    let watch = Arc::new(state.watch("items", None).unwrap());
    let first = watch.next().await.unwrap();
    assert!(first.reset && first.more && !first.synced);
    assert_eq!(first.rows[0].id, "a");
    let second = watch.next().await.unwrap();
    assert!(!second.reset && !second.more && second.synced);
    assert_eq!(second.rows[0].id, "b");
    let resumed = state.watch("items", Some(first.cursor)).unwrap();
    let batch = resumed.next().await.unwrap();
    assert!(!batch.reset && batch.synced);
    assert_eq!(batch.rows[0].id, "b");
    let reset = state
        .watch(
            "items",
            Some(Cursor {
                epoch: [7; 16],
                seq: 1,
            }),
        )
        .unwrap();
    let reset_batch = reset.next().await.unwrap();
    assert!(reset_batch.reset);
    assert_eq!(reset_batch.rows.len(), 1);
    assert_eq!(reset_batch.rows[0].id, "a");
    let waiter = {
        let watch = watch.clone();
        tokio::spawn(async move { watch.next().await })
    };
    tokio::task::yield_now().await;
    state.update(|tx| tx.put("items", "a", b"changed")).unwrap();
    let changed = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(changed.rows[0].data, b"changed");
    let waiter = {
        let watch = watch.clone();
        tokio::spawn(async move { watch.next().await })
    };
    tokio::task::yield_now().await;
    watch.close();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Closed)
    ));
    watch.close();
}

#[tokio::test]
async fn local_watch_skips_intermediate_versions_and_resets_after_compaction() {
    let state = Arc::new(state(Limits::default(), 1));
    state.update(|tx| tx.put("items", "a", b"one")).unwrap();
    let watch = state.watch("items", None).unwrap();
    let original = watch.next().await.unwrap();
    state.update(|tx| tx.put("items", "a", b"two")).unwrap();
    state.update(|tx| tx.put("items", "a", b"three")).unwrap();
    let latest = watch.next().await.unwrap();
    assert_eq!(latest.rows.len(), 1);
    assert_eq!(latest.rows[0].data, b"three");
    state
        .update(|tx| {
            tx.put("items", "b", b"value")?;
            tx.delete("items", "a")?;
            tx.delete("items", "b")
        })
        .unwrap();
    let stale = state.watch("items", Some(original.cursor)).unwrap();
    let reset = stale.next().await.unwrap();
    assert!(reset.reset && reset.synced);
    assert_eq!(reset.rows.len(), 1);
    assert_eq!(reset.rows[0].id, "b");
    assert!(reset.rows[0].deleted);
}

#[tokio::test]
async fn state_close_wakes_local_watch() {
    use std::time::Duration;
    let state = Arc::new(state(Limits::default(), 1));
    let watch = Arc::new(state.watch("items", None).unwrap());
    assert!(watch.next().await.unwrap().synced);
    let waiting = {
        let watch = watch.clone();
        tokio::spawn(async move { watch.next().await })
    };
    tokio::task::yield_now().await;
    state.close().unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Stopped)
    ));
}

#[test]
fn failed_persistent_commit_discards_staged_live_rows() {
    use keywire::state::{
        collections::Storage,
        store::{CommandKey, Outcome, Page, Store, StoreError, StoreTx},
    };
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
            self.inner.update(&mut |tx| {
                f(tx)?;
                if self.fail.load(Ordering::Acquire) {
                    return Err(StoreError::Backend("injected failure".into()));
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
            self.inner.read_rows(name, after, limit, max_bytes)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let store = Arc::new(FailingStore {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        fail: AtomicBool::new(false),
    });
    let mut live = Collection::owned("live", Access::MEMBERS);
    live.storage = Storage::Live;
    let limits = Limits::default();
    let declarations = Declarations::new(
        vec![live, Collection::owned("durable", Access::MEMBERS)],
        limits,
        2,
    )
    .unwrap();
    let state = OwnedState::open(store.clone(), declarations, limits).unwrap();
    store.fail.store(true, Ordering::Release);
    assert!(
        state
            .update(|tx| {
                tx.put("live", "a", b"one")?;
                tx.put("durable", "a", b"one")
            })
            .is_err()
    );
    assert!(state.read("live", 0, 10, 100).unwrap().rows.is_empty());
    assert!(state.read("durable", 0, 10, 100).unwrap().rows.is_empty());
}

#[test]
fn drops_obey_transaction_order_budget_and_storage_kind() {
    use keywire::state::collections::Storage;
    let limits = Limits {
        tx_rows: 4,
        tx_bytes: 1024,
        ..Default::default()
    };
    let mut persistent = Collection::owned("item/", Access::MEMBERS);
    persistent.prefix = true;
    let mut live = Collection::owned("live/", Access::MEMBERS);
    live.prefix = true;
    live.storage = Storage::Live;
    let shared = Collection::shared("shared");
    let state = OwnedState::open(
        Arc::new(MemStore::new(MemLimits::default()).unwrap()),
        Declarations::new(vec![persistent, live, shared], limits, 3).unwrap(),
        limits,
    )
    .unwrap();
    assert!(matches!(
        state.update(|tx| tx.drop_collection("shared")),
        Err(Error::Forbidden)
    ));
    assert!(matches!(
        state.update(|tx| tx.drop_collection("missing")),
        Err(Error::NotFound)
    ));
    for name in ["item/1", "live/1"] {
        let before = state.read(name, 0, 10, 100).unwrap().head;
        state.update(|tx| tx.drop_collection(name)).unwrap();
        assert_eq!(state.read(name, 0, 10, 100).unwrap().head, before);
        state.update(|tx| tx.put(name, "x", b"old")).unwrap();
        let refused = state.update(|tx| {
            tx.drop_collection(name)?;
            Err::<(), _>(Error::Invalid)
        });
        assert!(matches!(refused, Err(Error::Invalid)));
        assert_eq!(state.get(name, "x").unwrap().unwrap().data, b"old");
        state
            .update(|tx| {
                tx.put(name, "a", b"discarded")?;
                tx.drop_collection(name)?;
                assert_eq!(tx.get(name, "a")?, None);
                tx.put(name, "b", b"kept")?;
                tx.delete(name, "absent")
            })
            .unwrap();
        let page = state.read(name, 0, 10, 100).unwrap();
        assert_eq!(page.rows.len(), 1);
        assert_eq!(page.rows[0].id, "b");
        assert_eq!(page.floor, page.head - 1);
        state.update(|tx| tx.drop_collection(name)).unwrap();
        let head = state.read(name, 0, 10, 100).unwrap().head;
        state.update(|tx| tx.drop_collection(name)).unwrap();
        assert_eq!(state.read(name, 0, 10, 100).unwrap().head, head);
    }
    state
        .update(|tx| tx.put("item/big", "a", b"value"))
        .unwrap();
    let result = state.update(|tx| {
        for name in [
            "item/big",
            "item/none0",
            "item/none1",
            "item/none2",
            "item/none3",
        ] {
            tx.drop_collection(name)?;
        }
        Ok(())
    });
    assert!(matches!(result, Err(Error::Full)));
    assert!(state.get("item/big", "a").unwrap().is_some());
}

#[tokio::test]
async fn watch_restarts_a_snapshot_overtaken_by_compaction() {
    let limits = Limits {
        page_entries: 1,
        ..Default::default()
    };
    let state = Arc::new(state(limits, 1));
    state
        .update(|tx| {
            tx.put("items", "a", b"one")?;
            tx.put("items", "b", b"two")
        })
        .unwrap();
    let watch = state.watch("items", None).unwrap();
    let first = watch.next().await.unwrap();
    assert!(first.reset && !first.synced);
    assert_eq!(first.rows[0].id, "a");
    state.update(|tx| tx.delete("items", "a")).unwrap();
    state.update(|tx| tx.put("items", "c", b"three")).unwrap();
    state.update(|tx| tx.delete("items", "c")).unwrap();
    let restarted = watch.next().await.unwrap();
    assert!(restarted.reset);
    assert_eq!(restarted.rows[0].id, "b");
    let last = watch.next().await.unwrap();
    assert!(last.synced);
    assert_eq!(last.rows[0].id, "c");
    assert!(last.rows[0].deleted);
}

#[tokio::test]
async fn watch_restarts_a_snapshot_when_the_store_epoch_changes() {
    use keywire::state::store::{CommandKey, Outcome, Page, Store, StoreError, StoreTx};
    use std::sync::atomic::{AtomicBool, Ordering};
    struct EpochStore {
        inner: MemStore,
        swapped: AtomicBool,
    }
    impl Store for EpochStore {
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
            max_bytes: usize,
        ) -> Result<Page, StoreError> {
            let mut page = self.inner.read_rows(name, after, limit, max_bytes)?;
            if self.swapped.load(Ordering::Acquire) {
                page.epoch[0] ^= 0xff;
            }
            Ok(page)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let store = Arc::new(EpochStore {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        swapped: AtomicBool::new(false),
    });
    let limits = Limits {
        page_entries: 1,
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    state
        .update(|tx| {
            tx.put("items", "a", b"one")?;
            tx.put("items", "b", b"two")
        })
        .unwrap();
    let watch = state.watch("items", None).unwrap();
    let first = watch.next().await.unwrap();
    assert!(first.reset && !first.synced);
    assert_eq!(first.rows[0].id, "a");
    store.swapped.store(true, Ordering::Release);
    let restarted = watch.next().await.unwrap();
    assert!(restarted.reset && !restarted.synced);
    assert_eq!(restarted.rows[0].id, "a");
    let last = watch.next().await.unwrap();
    assert!(last.synced);
    assert_eq!(last.rows[0].id, "b");
}

#[tokio::test]
async fn dropped_collections_reset_preexisting_cursors_and_wake_watchers() {
    use keywire::state::collections::Storage;
    use std::time::Duration;
    let limits = Limits::default();
    let mut durable = Collection::owned("item/", Access::MEMBERS);
    durable.prefix = true;
    let mut live = Collection::owned("live/", Access::MEMBERS);
    live.prefix = true;
    live.storage = Storage::Live;
    let declarations = Declarations::new(vec![durable, live], limits, 2).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    for prefix in ["item/", "live/"] {
        let name = format!("{prefix}1");
        let never = format!("{prefix}2");
        state
            .update(|tx| {
                tx.put(&name, "a", b"one")?;
                tx.put(&name, "b", b"two")
            })
            .unwrap();
        let watch = Arc::new(state.watch(&name, None).unwrap());
        let initial = watch.next().await.unwrap();
        assert!(initial.synced);
        let cursor = initial.cursor;
        let waiter = {
            let watch = watch.clone();
            tokio::spawn(async move { watch.next().await })
        };
        tokio::task::yield_now().await;
        state.update(|tx| tx.drop_collection(&name)).unwrap();
        let dropped = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(dropped.reset && dropped.synced && dropped.rows.is_empty());
        let resumed = state
            .watch(&name, Some(cursor))
            .unwrap()
            .next()
            .await
            .unwrap();
        assert!(resumed.reset && resumed.synced && resumed.rows.is_empty());
        let other = state
            .watch(&never, Some(cursor))
            .unwrap()
            .next()
            .await
            .unwrap();
        assert!(other.reset && other.rows.is_empty());
        state.update(|tx| tx.put(&name, "c", b"three")).unwrap();
        let resumed = state
            .watch(&name, Some(cursor))
            .unwrap()
            .next()
            .await
            .unwrap();
        assert!(resumed.reset && resumed.synced);
        assert_eq!(resumed.rows.len(), 1);
        assert_eq!(resumed.rows[0].id, "c");
        let followed = watch.next().await.unwrap();
        assert!(!followed.reset && followed.synced);
        assert_eq!(followed.rows[0].id, "c");
        let after_drop = followed.cursor;
        state.update(|tx| tx.put(&name, "d", b"four")).unwrap();
        let resumed = state
            .watch(&name, Some(after_drop))
            .unwrap()
            .next()
            .await
            .unwrap();
        assert!(!resumed.reset && resumed.synced);
        assert_eq!(resumed.rows.len(), 1);
        assert_eq!(resumed.rows[0].id, "d");
    }
}

#[test]
fn dropping_prefix_collections_releases_store_capacity() {
    use keywire::state::collections::Storage;
    let limits = Limits::default();
    let mut durable = Collection::owned("item/", Access::MEMBERS);
    durable.prefix = true;
    let mut live = Collection::owned("live/", Access::MEMBERS);
    live.prefix = true;
    live.storage = Storage::Live;
    let store = Arc::new(
        MemStore::new(MemLimits {
            collections: 2,
            ..Default::default()
        })
        .unwrap(),
    );
    let declarations = Declarations::new(vec![durable, live], limits, 2).unwrap();
    let state = OwnedState::open(store, declarations, limits).unwrap();
    for n in 0..50 {
        for prefix in ["item/", "live/"] {
            let name = format!("{prefix}{n}");
            state
                .update(|tx| {
                    tx.put(&name, "a", b"one")?;
                    tx.put(&name, "b", b"two")
                })
                .unwrap();
            state.update(|tx| tx.delete(&name, "b")).unwrap();
            state.update(|tx| tx.drop_collection(&name)).unwrap();
            assert!(state.read(&name, 0, 10, 100).unwrap().rows.is_empty());
        }
    }
    state
        .update(|tx| {
            tx.put("item/x", "a", b"one")?;
            tx.put("item/y", "a", b"two")
        })
        .unwrap();
    assert!(matches!(
        state.update(|tx| tx.put("item/z", "a", b"three")),
        Err(Error::Full)
    ));
}

#[test]
fn command_outcome_survives_reopening_while_live_effects_do_not() {
    use keywire::state::{
        collections::Storage,
        owned::commands::{Command, Commands},
        store::CommandKey,
    };
    let limits = Limits::default();
    let declarations = || {
        let mut live = Collection::owned("live/", Access::MEMBERS);
        live.prefix = true;
        live.storage = Storage::Live;
        Declarations::new(vec![live], limits, 1).unwrap()
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let state = Arc::new(OwnedState::open(store.clone(), declarations(), limits).unwrap());
    let commands = Commands::open(state.clone()).unwrap();
    let command = || Command {
        key: CommandKey {
            peer: [1; 32],
            id: [1; 16],
        },
        name: "write",
        payload: b"value",
        deadline: None,
    };
    let result = commands
        .execute(command(), |tx| {
            tx.put("live/x", "a", b"value")?;
            Ok(())
        })
        .unwrap();
    assert_eq!(state.get("live/x", "a").unwrap().unwrap().data, b"value");
    drop(commands);
    state.close().unwrap();
    let reopened = Arc::new(OwnedState::open(store, declarations(), limits).unwrap());
    let commands = Commands::open(reopened.clone()).unwrap();
    let replay = commands
        .execute(command(), |_| panic!("replayed command ran twice"))
        .unwrap();
    assert_eq!(replay, result);
    assert!(reopened.get("live/x", "a").unwrap().is_none());
}

#[tokio::test]
async fn durable_watch_is_notified_after_live_changes_are_published() {
    use keywire::state::collections::Storage;
    use std::time::Duration;
    let limits = Limits::default();
    let mut live = Collection::owned("live/", Access::MEMBERS);
    live.prefix = true;
    live.storage = Storage::Live;
    let declarations = Declarations::new(
        vec![Collection::owned("durable", Access::MEMBERS), live],
        limits,
        2,
    )
    .unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let watch = Arc::new(state.watch("durable", None).unwrap());
    assert!(watch.next().await.unwrap().synced);
    let waiter = {
        let watch = watch.clone();
        let state = state.clone();
        tokio::spawn(async move {
            let batch = watch.next().await.unwrap();
            assert_eq!(batch.rows.len(), 1);
            assert_eq!(state.get("live/x", "a").unwrap().unwrap().data, b"live");
        })
    };
    tokio::task::yield_now().await;
    state
        .update(|tx| {
            tx.put("durable", "a", b"durable")?;
            tx.put("live/x", "a", b"live")
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn transactions_copy_input_and_enforce_byte_budget() {
    let state = state(
        Limits {
            tx_rows: 2,
            tx_bytes: 1024,
            ..Default::default()
        },
        1,
    );
    let mut value = b"abc".to_vec();
    state.update(|tx| tx.put("items", "a", &value)).unwrap();
    value[0] = b'x';
    assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"abc");
    assert!(matches!(
        state.update(|tx| tx.put("items", "b", &[0; 1024])),
        Err(Error::Full)
    ));
    assert!(state.get("items", "b").unwrap().is_none());
}

#[test]
fn memory_state_has_no_native_transaction_handle() {
    let state = state(Limits::default(), 1);
    state
        .update(|tx| {
            assert!(tx.native().is_none());
            Ok(())
        })
        .unwrap();
}
