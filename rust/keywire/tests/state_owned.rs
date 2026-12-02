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
