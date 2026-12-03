//! Shared-index behavior ported from the Go shared collection tests.
use keywire::state::{
    limits::{Limits, SharedLimits},
    shared::{self, Entry, Index, Outcome},
};
use sha2::{Digest, Sha256};

const NOW: i64 = 1_800_000_000_000;
fn entry(id: &str, counter: u32) -> Entry {
    Entry {
        id: id.into(),
        value: b"v".to_vec(),
        deleted: false,
        time_ms: NOW as u64,
        counter,
        writer: [1; 32],
    }
}
fn scratch(index: &Index) -> [[u8; 32]; 16] {
    let mut states: [Sha256; 16] = std::array::from_fn(|_| Sha256::new());
    for e in index.entries() {
        states[shared::bucket(index.collection(), &e.id)]
            .update(shared::hash(index.collection(), e));
    }
    states.map(|h| h.finalize().into())
}
#[test]
fn digests_follow_changes() {
    let mut index = Index::new("settings".into(), SharedLimits::default()).unwrap();
    assert_eq!(index.digests(), scratch(&index));
    for i in 0..40 {
        let id = format!("{}x", char::from(b'a' + (i % 26) as u8));
        let mut stage = index.stage();
        assert_eq!(stage.merge(entry(&id, i), NOW, false), Outcome::Applied);
        stage.commit();
        assert_eq!(index.digests(), scratch(&index));
    }
    index.remove("bx");
    assert_eq!(index.digests(), scratch(&index));
    let mut e = entry("cx", 0);
    e.time_ms += 1;
    e.deleted = true;
    e.value.clear();
    let mut stage = index.stage();
    assert_eq!(stage.merge(e, NOW, false), Outcome::Applied);
    stage.commit();
    assert_eq!(index.digests(), scratch(&index));
    let equal = index.digests();
    assert_eq!(index.differing(&equal).count(), 0);
    let mut different = equal;
    different[shared::bucket("settings", "cx")][0] ^= 1;
    assert!(index.differing(&different).any(|e| e.id == "cx"));
}
#[test]
fn staged_writes_count_and_preserve_first_changed_order() {
    let limits = SharedLimits {
        max_entries: 2,
        ..SharedLimits::default()
    }
    .with_defaults(Limits::default())
    .unwrap();
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut stage = index.stage();
    assert_eq!(stage.merge(entry("a", 0), NOW, true), Outcome::Applied);
    assert_eq!(stage.merge(entry("b", 0), NOW, true), Outcome::Applied);
    assert_eq!(stage.merge(entry("a", 1), NOW, true), Outcome::Applied);
    assert_eq!(stage.merge(entry("c", 0), NOW, true), Outcome::Full);
    assert_eq!(stage.next(NOW), (NOW as u64, 2));
    assert_eq!(
        stage
            .changed()
            .map(|e| (e.id.as_str(), e.counter))
            .collect::<Vec<_>>(),
        [("a", 1), ("b", 0)]
    );
    stage.commit();
    assert_eq!((index.len(), index.bytes()), (2, 4));
    assert_eq!(
        index
            .lapsed(NOW + limits.retention_ms as i64 + 3600000)
            .count(),
        0
    );
    let mut deletion = entry("a", 2);
    deletion.deleted = true;
    deletion.value.clear();
    let mut stage = index.stage();
    assert_eq!(stage.merge(deletion, NOW, false), Outcome::Applied);
    stage.commit();
    assert_eq!(
        index
            .lapsed(NOW + limits.retention_ms as i64 + 1)
            .collect::<Vec<_>>(),
        ["a"]
    );
}
#[test]
fn entries_are_convergent_when_merged_in_different_orders() {
    let mut a = Index::new("settings".into(), SharedLimits::default()).unwrap();
    let mut b = Index::new("settings".into(), SharedLimits::default()).unwrap();
    let candidates = [
        entry("a", 0),
        entry("b", 0),
        entry("a", 2),
        entry("a", 1),
        entry("c", 3),
    ];
    for e in &candidates {
        let mut s = a.stage();
        s.merge(e.clone(), NOW, false);
        s.commit();
    }
    for e in candidates.iter().rev() {
        let mut s = b.stage();
        s.merge(e.clone(), NOW, false);
        s.commit();
    }
    assert_eq!(
        a.entries().collect::<Vec<_>>(),
        b.entries().collect::<Vec<_>>()
    );
    assert_eq!(a.digests(), b.digests());
}

#[test]
fn rebuilding_accepts_old_writes_and_enforces_capacity() {
    let limits = SharedLimits {
        max_entries: 1,
        ..SharedLimits::default()
    };
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut future = entry("a", 2);
    future.time_ms += 1000;
    assert_eq!(index.set(future), Outcome::Applied);
    let old = entry("a", 0);
    assert_eq!(index.set(old.clone()), Outcome::Applied);
    assert_eq!(index.get("a"), Some(&old));
    assert_eq!(index.set(entry("b", 0)), Outcome::Full);
    assert_eq!(index.len(), 1);
}

#[test]
fn load_keeps_stamps_and_tombstones_and_enforces_limits() {
    use keywire::state::{
        shared::LoadError,
        store::{MemLimits, MemStore, Row, Stamp, Store},
    };
    let store = MemStore::new(MemLimits::default()).unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "settings",
                Row {
                    id: "a".into(),
                    data: b"future".to_vec(),
                    stamp: Stamp {
                        time_ms: NOW as u64 + 1_000_000,
                        counter: 7,
                        writer: [1; 32],
                    },
                    ..Row::default()
                },
            )?;
            tx.put(
                "settings",
                Row {
                    id: "b".into(),
                    deleted: true,
                    stamp: Stamp {
                        time_ms: 1,
                        counter: 2,
                        writer: [2; 32],
                    },
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let state_limits = Limits {
        page_entries: 1,
        ..Limits::default()
    };
    let index = shared::load(&store, "settings", SharedLimits::default(), state_limits).unwrap();
    assert_eq!(index.len(), 2);
    let a = index.get("a").unwrap();
    assert_eq!(
        (a.time_ms, a.counter, a.writer),
        (NOW as u64 + 1_000_000, 7, [1; 32])
    );
    assert_eq!(a.value, b"future");
    assert!(index.get("b").unwrap().deleted);
    assert!(matches!(
        shared::load(
            &store,
            "settings",
            SharedLimits {
                max_entries: 1,
                ..SharedLimits::default()
            },
            state_limits
        ),
        Err(LoadError::Full)
    ));
    assert!(matches!(
        shared::load(
            &store,
            "settings",
            SharedLimits {
                max_value: 4,
                ..SharedLimits::default()
            },
            state_limits
        ),
        Err(LoadError::Invalid)
    ));
}

#[test]
fn load_refuses_unstamped_owned_rows() {
    use keywire::state::{
        shared::LoadError,
        store::{MemLimits, MemStore, Row, Store},
    };
    let store = MemStore::new(MemLimits::default()).unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "settings",
                Row {
                    id: "a".into(),
                    data: b"owned".to_vec(),
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        shared::load(
            &store,
            "settings",
            SharedLimits::default(),
            Limits::default()
        ),
        Err(LoadError::Invalid)
    ));
}

#[test]
fn sync_summary_requires_ordered_names_and_exact_digests() {
    use keywire::{
        proto::state::{CollectionDigests, SyncSummary},
        state::sync::{self, Error},
    };
    let collection = |name: &str| CollectionDigests {
        collection: name.into(),
        buckets: vec![vec![7; 32].into(); 16],
    };
    let good = SyncSummary {
        collections: vec![collection("a"), collection("b")],
    };
    let parsed = sync::read_summary(&good, Limits::default()).unwrap();
    assert_eq!(
        parsed
            .iter()
            .map(|c| c.collection.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(parsed[0].buckets, [[7; 32]; 16]);
    for names in [vec!["b", "a"], vec!["a", "a"], vec![""], vec!["a\n"]] {
        let summary = SyncSummary {
            collections: names.into_iter().map(collection).collect(),
        };
        assert!(matches!(
            sync::read_summary(&summary, Limits::default()),
            Err(Error::Collections)
        ));
    }
    assert!(matches!(
        sync::read_summary(
            &good,
            Limits {
                max_collections: 1,
                ..Limits::default()
            }
        ),
        Err(Error::Collections)
    ));
    for n in [0, 15, 17] {
        let mut bad = collection("a");
        bad.buckets = vec![vec![0; 32].into(); n];
        assert!(matches!(
            sync::read_summary(
                &SyncSummary {
                    collections: vec![bad]
                },
                Limits::default()
            ),
            Err(Error::Digests)
        ));
    }
    let mut bad = collection("a");
    bad.buckets[2] = vec![0; 31].into();
    assert!(matches!(
        sync::read_summary(
            &SyncSummary {
                collections: vec![bad]
            },
            Limits::default()
        ),
        Err(Error::Digests)
    ));
}

#[test]
fn sync_batches_check_order_bounds_and_do_not_advance_on_refusal() {
    use keywire::{
        proto::state::{SharedEntry, SyncBatch},
        state::sync::BatchReader,
    };
    let limits = SharedLimits {
        max_entries: 2,
        max_value: 4,
        max_bytes: 10,
        ..SharedLimits::default()
    };
    let mut reader = BatchReader::new(
        vec![("a".into(), limits), ("b".into(), limits)],
        Limits::default(),
    )
    .unwrap();
    let entry = |id: &str| SharedEntry {
        id: id.into(),
        value: b"v".to_vec().into(),
        time_ms: NOW as u64,
        writer: vec![1; 32].into(),
        ..Default::default()
    };
    let batch = |name: &str, entries: Vec<SharedEntry>| SyncBatch {
        collection: name.into(),
        entries,
    };
    assert!(reader.read(&batch("a", vec![])).is_err());
    assert!(reader.read(&batch("unknown", vec![entry("a")])).is_err());
    assert!(
        reader
            .read(&batch("a", vec![entry("b"), entry("a")]))
            .is_err()
    );
    assert_eq!(
        reader.read(&batch("a", vec![entry("a")])).unwrap()[0].id,
        "a"
    );
    assert!(reader.read(&batch("a", vec![entry("a")])).is_err());
    let mut bad = entry("b");
    bad.writer = vec![0; 32].into();
    assert!(reader.read(&batch("a", vec![bad])).is_err());
    assert_eq!(
        reader.read(&batch("a", vec![entry("b")])).unwrap()[0].id,
        "b"
    );
    assert!(reader.read(&batch("a", vec![entry("c")])).is_err());
    assert!(reader.read(&batch("b", vec![entry("a")])).is_ok());
    assert!(reader.read(&batch("a", vec![entry("c")])).is_err());
}

#[test]
fn sync_batches_refuse_oversized_multi_entry_batches_but_allow_large_single_entry() {
    use keywire::{
        proto::state::{SharedEntry, SyncBatch},
        state::sync::BatchReader,
    };
    let entry = |id: &str, size| SharedEntry {
        id: id.into(),
        value: vec![3; size].into(),
        time_ms: NOW as u64,
        writer: vec![1; 32].into(),
        ..Default::default()
    };
    let limits = SharedLimits {
        max_value: 100_000,
        max_bytes: 200_000,
        ..SharedLimits::default()
    };
    let mut reader = BatchReader::new(vec![("kv".into(), limits)], Limits::default()).unwrap();
    let batch = |entries| SyncBatch {
        collection: "kv".into(),
        entries,
    };
    assert!(
        reader
            .read(&batch(vec![entry("a", 40_000), entry("b", 40_000)]))
            .is_err()
    );
    assert!(reader.read(&batch(vec![entry("a", 80_000)])).is_ok());
    let entries = (0..61).map(|i| entry(&format!("b{i:02}"), 0)).collect();
    assert!(reader.read(&batch(entries)).is_err());
}

#[test]
fn sync_writer_batches_differing_entries_in_order() {
    use keywire::state::sync::{BatchReader, BatchWriter};
    let limits = SharedLimits {
        max_entries: 200,
        max_value: 100_000,
        max_bytes: 200_000,
        ..SharedLimits::default()
    };
    let mut index = Index::new("kv".into(), limits).unwrap();
    for i in 0..121 {
        assert_eq!(index.set(entry(&format!("k{i:03}"), i)), Outcome::Applied);
    }
    let remote = [[0; 32]; 16];
    let mut writer = BatchWriter::new(&index, &remote);
    let mut reader = BatchReader::new(vec![("kv".into(), limits)], Limits::default()).unwrap();
    let mut ids = Vec::new();
    let mut sizes = Vec::new();
    while let Some(batch) = writer.next_batch() {
        sizes.push(batch.entries.len());
        ids.extend(reader.read(&batch).unwrap().into_iter().map(|e| e.id));
    }
    assert_eq!(sizes, [60, 60, 1]);
    assert_eq!(
        ids,
        index.entries().map(|e| e.id.clone()).collect::<Vec<_>>()
    );
    let equal = index.digests();
    assert!(BatchWriter::new(&index, &equal).next_batch().is_none());
}

#[test]
fn sync_writer_sends_large_entries_alone() {
    use keywire::state::sync::{BatchReader, BatchWriter};
    let limits = SharedLimits {
        max_value: 100_000,
        max_bytes: 300_000,
        ..SharedLimits::default()
    };
    let mut index = Index::new("kv".into(), limits).unwrap();
    let mut a = entry("a", 0);
    a.value = vec![4; 40_000];
    let mut b = entry("b", 0);
    b.value = vec![5; 80_000];
    let mut c = entry("c", 0);
    c.value = vec![6; 40_000];
    for e in [a, b, c] {
        assert_eq!(index.set(e), Outcome::Applied);
    }
    let remote = [[0; 32]; 16];
    let mut writer = BatchWriter::new(&index, &remote);
    let mut reader = BatchReader::new(vec![("kv".into(), limits)], Limits::default()).unwrap();
    for size in [40_000, 80_000, 40_000] {
        let batch = writer.next_batch().unwrap();
        let entries = reader.read(&batch).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].value.len(), size);
    }
    assert!(writer.next_batch().is_none());
}

#[test]
fn sync_negotiates_only_offered_collections() {
    use keywire::state::sync::{CollectionDigests, check_answer, intersection};
    let local = vec!["a".to_owned(), "c".to_owned()];
    let entry = |name: &str| CollectionDigests {
        collection: name.into(),
        buckets: [[0; 32]; 16],
    };
    let remote = vec![entry("b"), entry("c"), entry("d")];
    assert_eq!(
        intersection(&local, &remote)
            .map(|d| d.collection.as_str())
            .collect::<Vec<_>>(),
        ["c"]
    );
    assert!(check_answer(&local, &[entry("c")]).is_ok());
    assert!(check_answer(&local, &remote).is_err());
    assert!(check_answer(&local, &[]).is_ok());
    assert_eq!(intersection(&[], &remote).count(), 0);
}

#[test]
fn shared_role_generation_refuses_old_replica_after_demotion() {
    use keywire::{
        network::extension::RoleState,
        roster::state::Role,
        state::{
            collections::Participants,
            sync::{may_share, role_allows},
        },
    };
    let mut role = RoleState {
        role: Some(Role::Owner),
        generation: 1,
        owner_since: 1,
        admitted_since: 1,
        roster: 1,
        closed: false,
    };
    assert!(role_allows(Participants::Owners, role, 1));
    role.role = Some(Role::Member);
    role.generation = 2;
    assert!(!role_allows(Participants::Owners, role, 1));
    assert!(role_allows(Participants::Admitted, role, 1));
    role.role = Some(Role::Owner);
    role.generation = 3;
    role.owner_since = 3;
    assert!(!role_allows(Participants::Owners, role, 1));
    assert!(role_allows(Participants::Owners, role, 3));
    role.role = None;
    assert!(!role_allows(Participants::Owners, role, 1));
    role.role = Some(Role::Member);
    role.admitted_since = 3;
    assert!(!role_allows(Participants::Admitted, role, 1));
    role.closed = true;
    assert!(!role_allows(Participants::Admitted, role, 3));
    assert!(may_share(Participants::Owners, Role::Owner, Role::Owner));
    assert!(!may_share(Participants::Owners, Role::Owner, Role::Member));
    assert!(may_share(Participants::Admitted, Role::Owner, Role::Member));
}

#[test]
fn shared_batch_merges_atomically_and_filters_member_writes() {
    use keywire::state::{
        collections::Allow,
        shared::{MergeError, MergeSource},
        store::{MemLimits, MemStore, Store},
    };
    use std::sync::Arc;
    let store = MemStore::new(MemLimits::default()).unwrap();
    let mut index = Index::new("settings".into(), SharedLimits::default()).unwrap();
    let mut foreign = entry("b", 1);
    foreign.writer = [2; 32];
    let denied = entry("locked", 1);
    let policy: Allow = Arc::new(|_, id| id != "locked");
    assert_eq!(
        shared::merge_batch(
            &store,
            &mut index,
            &[entry("a", 0), foreign.clone(), denied],
            MergeSource::Member([1; 32]),
            NOW,
            || true,
            Some(&policy)
        )
        .unwrap(),
        1
    );
    assert!(index.get("a").is_some());
    assert!(index.get("b").is_none());
    let stored = store.read_rows("settings", 0, 10, 100).unwrap();
    assert_eq!(stored.rows.len(), 1);
    assert_eq!(stored.rows[0].stamp.writer, [1; 32]);
    assert_eq!(
        shared::merge_batch(
            &store,
            &mut index,
            &[foreign],
            MergeSource::Owner,
            NOW,
            || true,
            Some(&policy)
        )
        .unwrap(),
        1
    );
    assert!(index.get("b").is_some());
    assert!(matches!(
        shared::merge_batch(
            &store,
            &mut index,
            &[entry("c", 1)],
            MergeSource::Owner,
            NOW,
            || false,
            None
        ),
        Err(MergeError::Forbidden)
    ));
    assert!(index.get("c").is_none());
    let checks = std::cell::Cell::new(0);
    assert!(matches!(
        shared::merge_batch(
            &store,
            &mut index,
            &[entry("c", 1)],
            MergeSource::Owner,
            NOW,
            || {
                checks.set(checks.get() + 1);
                checks.get() == 1
            },
            None,
        ),
        Err(MergeError::Forbidden)
    ));
    assert!(index.get("c").is_none());
    let before = store.read_rows("settings", 0, 10, 100).unwrap();
    assert_eq!(before.rows.len(), 2);
    let mut ahead = entry("c", 1);
    ahead.time_ms = NOW as u64 + 100_000_000;
    assert_eq!(
        shared::merge_batch(
            &store,
            &mut index,
            &[ahead],
            MergeSource::Owner,
            NOW,
            || true,
            None
        )
        .unwrap(),
        0
    );
    assert_eq!(
        store.read_rows("settings", 0, 10, 100).unwrap().head,
        before.head
    );
}

#[test]
fn shared_batch_does_not_publish_after_store_failure() {
    use keywire::state::{
        shared::MergeSource,
        store::{
            CommandKey, MemLimits, MemStore, Outcome as StoredOutcome, Page, Store, StoreError,
            StoreTx,
        },
    };
    struct RejectCommit(MemStore);
    impl Store for RejectCommit {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.0.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.0.update(&mut |tx| {
                f(tx)?;
                Err(StoreError::Backend("injected failure".into()))
            })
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
        fn outcome(&self, key: CommandKey) -> Result<Option<StoredOutcome>, StoreError> {
            self.0.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.0.close()
        }
    }
    let store = RejectCommit(MemStore::new(MemLimits::default()).unwrap());
    let mut index = Index::new("settings".into(), SharedLimits::default()).unwrap();
    assert!(
        shared::merge_batch(
            &store,
            &mut index,
            &[entry("a", 0)],
            MergeSource::Owner,
            NOW,
            || true,
            None
        )
        .is_err()
    );
    assert!(index.is_empty());
    assert!(
        store
            .read_rows("settings", 0, 10, 100)
            .unwrap()
            .rows
            .is_empty()
    );
}

#[test]
fn shared_purge_keeps_recent_tombstones_and_removes_expired_ones() {
    use keywire::state::{
        shared::MergeSource,
        store::{MemLimits, MemStore, Store},
    };
    let store = MemStore::new(MemLimits::default()).unwrap();
    let limits = SharedLimits::default()
        .with_defaults(Limits::default())
        .unwrap();
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut old = entry("old", 0);
    old.value.clear();
    old.deleted = true;
    let mut newer = entry("new", 0);
    newer.value.clear();
    newer.deleted = true;
    newer.time_ms += 1;
    shared::merge_batch(
        &store,
        &mut index,
        &[old, newer],
        MergeSource::Owner,
        NOW,
        || true,
        None,
    )
    .unwrap();
    let boundary = NOW + limits.retention_ms as i64;
    assert_eq!(
        shared::purge_lapsed(&store, &mut index, boundary).unwrap(),
        0
    );
    assert_eq!(
        shared::purge_lapsed(&store, &mut index, boundary + 1).unwrap(),
        1
    );
    assert!(index.get("old").is_none());
    assert!(index.get("new").unwrap().deleted);
    let page = store.read_rows("settings", 0, 10, 100).unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.rows[0].id, "new");
    assert!(page.floor > 0);
}

#[test]
fn shared_purge_keeps_index_and_store_on_commit_failure() {
    use keywire::state::{
        shared::MergeSource,
        store::{
            CommandKey, MemLimits, MemStore, Outcome as StoredOutcome, Page, Store, StoreError,
            StoreTx,
        },
    };
    struct RejectCommit(MemStore);
    impl Store for RejectCommit {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.0.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.0.update(&mut |tx| {
                f(tx)?;
                Err(StoreError::Backend("injected failure".into()))
            })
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
        fn outcome(&self, key: CommandKey) -> Result<Option<StoredOutcome>, StoreError> {
            self.0.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.0.close()
        }
    }
    let inner = MemStore::new(MemLimits::default()).unwrap();
    let limits = SharedLimits::default()
        .with_defaults(Limits::default())
        .unwrap();
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut tombstone = entry("old", 0);
    tombstone.deleted = true;
    tombstone.value.clear();
    shared::merge_batch(
        &inner,
        &mut index,
        &[tombstone],
        MergeSource::Owner,
        NOW,
        || true,
        None,
    )
    .unwrap();
    let store = RejectCommit(inner);
    assert!(
        shared::purge_lapsed(&store, &mut index, NOW + limits.retention_ms as i64 + 1).is_err()
    );
    assert!(index.get("old").unwrap().deleted);
    assert_eq!(
        store.read_rows("settings", 0, 10, 100).unwrap().rows.len(),
        1
    );
}

#[test]
fn purge_keeps_replaced_live_rows_and_newer_deletions() {
    use keywire::state::{
        shared::MergeSource,
        store::{MemLimits, MemStore, Store},
    };
    let store = MemStore::new(MemLimits::default()).unwrap();
    let limits = SharedLimits::default()
        .with_defaults(Limits::default())
        .unwrap();
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut old_a = entry("a", 0);
    old_a.value.clear();
    old_a.deleted = true;
    let mut old_b = old_a.clone();
    old_b.id = "b".into();
    shared::merge_batch(
        &store,
        &mut index,
        &[old_a, old_b],
        MergeSource::Owner,
        NOW,
        || true,
        None,
    )
    .unwrap();

    let later = NOW + 2 * limits.retention_ms as i64;
    let mut live = entry("a", 0);
    live.time_ms = later as u64;
    live.value = b"new".to_vec();
    let mut deletion = entry("b", 0);
    deletion.time_ms = later as u64;
    deletion.deleted = true;
    deletion.value.clear();
    shared::merge_batch(
        &store,
        &mut index,
        &[live, deletion],
        MergeSource::Owner,
        later,
        || true,
        None,
    )
    .unwrap();
    assert_eq!(shared::purge_lapsed(&store, &mut index, later).unwrap(), 0);
    assert_eq!(index.get("a").unwrap().value, b"new");
    assert!(index.get("b").unwrap().deleted);
    let mut older = entry("b", 0);
    older.time_ms = later as u64 - 1;
    assert_eq!(
        shared::merge_batch(
            &store,
            &mut index,
            &[older],
            MergeSource::Owner,
            later,
            || true,
            None
        )
        .unwrap(),
        0
    );
    assert!(index.get("b").unwrap().deleted);
    let rows = store.read_rows("settings", 0, 10, 1024).unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .any(|row| row.id == "a" && row.data == b"new" && !row.deleted)
    );
    assert!(rows.iter().any(|row| row.id == "b" && row.deleted));
}

#[test]
fn received_deletion_of_unseen_id_survives_reopen_and_beats_older_write() {
    use keywire::state::{
        shared::MergeSource,
        store::{MemLimits, MemStore, Store},
    };
    let store = MemStore::new(MemLimits::default()).unwrap();
    store.open().unwrap();
    let mut index = Index::new("settings".into(), SharedLimits::default()).unwrap();
    let mut deletion = entry("unseen", 0);
    deletion.value.clear();
    deletion.deleted = true;
    deletion.writer = [2; 32];
    assert_eq!(
        shared::merge_batch(
            &store,
            &mut index,
            &[deletion],
            MergeSource::Owner,
            NOW,
            || true,
            None
        )
        .unwrap(),
        1
    );
    store.close().unwrap();
    store.open().unwrap();
    let mut reopened = shared::load(
        &store,
        "settings",
        SharedLimits::default(),
        Limits::default(),
    )
    .unwrap();
    assert!(reopened.get("unseen").unwrap().deleted);
    let mut older = entry("unseen", 0);
    older.time_ms -= 1;
    older.value = b"old".to_vec();
    assert_eq!(
        shared::merge_batch(
            &store,
            &mut reopened,
            &[older],
            MergeSource::Owner,
            NOW,
            || true,
            None
        )
        .unwrap(),
        0
    );
    assert!(reopened.get("unseen").unwrap().deleted);
    let rows = store.read_rows("settings", 0, 10, 1024).unwrap().rows;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].deleted);
    store.close().unwrap();
}

#[test]
fn shared_index_collection_name_obeys_state_limit() {
    use keywire::state::limits::Limits;

    let state_limits = Limits {
        max_name: 3,
        ..Default::default()
    };
    assert!(Index::with_state_limits("abc".into(), SharedLimits::default(), state_limits).is_ok());
    assert!(
        Index::with_state_limits("abcd".into(), SharedLimits::default(), state_limits).is_err()
    );
    assert!(Index::with_state_limits("a\n".into(), SharedLimits::default(), state_limits).is_err());
    assert!(Index::with_state_limits("éé".into(), SharedLimits::default(), state_limits).is_err());
}
