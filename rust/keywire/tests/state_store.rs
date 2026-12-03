use keywire::state::store::{MemLimits, MemStore, Row, Store, StoreError};

fn row(id: &str, data: &[u8], deleted: bool) -> Row {
    Row {
        id: id.into(),
        data: data.into(),
        deleted,
        ..Row::default()
    }
}

#[test]
fn bounded_updates_roll_back() {
    let s = MemStore::new(MemLimits {
        rows: 2,
        bytes: 10,
        collections: 2,
    })
    .unwrap();
    let err = s.update(&mut |tx| {
        tx.put("a", row("1", b"x", false))?;
        tx.put("a", row("2", b"", false))?;
        tx.put("a", row("3", b"", false))?;
        Ok(())
    });
    assert!(matches!(err, Err(StoreError::Full)));
    assert_eq!(s.read_rows("a", 0, 10, 100).unwrap().head, 0);
    assert!(matches!(
        s.update(&mut |tx| {
            tx.put("a", row("1", b"0123456789", false))?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    s.update(&mut |tx| {
        tx.put("a", row("1", b"x", false))?;
        tx.put("b", row("1", b"", false))?;
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        s.update(&mut |tx| {
            tx.put("c", row("1", b"", false))?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    let page = s.read_rows("a", 0, 10, 100).unwrap();
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.head, 2);
}

#[test]
fn tombstones_pages_and_drop_floor() {
    let s = MemStore::new(MemLimits::default()).unwrap();
    s.update(&mut |tx| {
        tx.put("a", row("one", b"x", false))?;
        tx.put("a", row("two", b"ignored", true))?;
        Ok(())
    })
    .unwrap();
    let p = s.read_rows("a", 0, 10, 1).unwrap();
    assert_eq!(p.rows.len(), 1);
    assert!(p.more);
    s.update(&mut |tx| {
        assert_eq!(tx.oldest_tombstone("a")?, Some("two".into()));
        tx.purge("a", "two")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(s.read_rows("a", 0, 10, 100).unwrap().floor, 2);
    s.update(&mut |tx| tx.drop_collection("a")).unwrap();
    let p = s.read_rows("missing", 0, 10, 100).unwrap();
    assert_eq!((p.floor, p.head), (3, 3));
}

#[test]
fn outcome_read_sees_committed_snapshot() {
    use keywire::state::store::{CommandKey, Outcome};
    let s = MemStore::new(MemLimits::default()).unwrap();
    let key = CommandKey {
        peer: [1; 32],
        id: [2; 16],
    };
    s.update(&mut |tx| {
        tx.put_outcome(
            key,
            Outcome {
                at: 1,
                ..Outcome::default()
            },
        )?;
        assert!(s.outcome(key)?.is_none());
        Ok(())
    })
    .unwrap();
    assert_eq!(s.outcome(key).unwrap().unwrap().at, 1);
}

#[test]
fn outcome_and_collection_memory_bounds() {
    use keywire::state::store::{CommandKey, MemExtraLimits, Outcome};
    let s = MemStore::new_with_extra_limits(
        MemLimits::default(),
        MemExtraLimits {
            outcomes: 1,
            outcome_bytes: 3,
            collection_name_bytes: 1,
        },
    )
    .unwrap();
    let key = CommandKey {
        peer: [0; 32],
        id: [0; 16],
    };
    s.update(&mut |t| {
        t.put_outcome(
            key,
            Outcome {
                name: "abc".into(),
                ..Outcome::default()
            },
        )
    })
    .unwrap();
    assert!(matches!(
        s.update(&mut |t| t.put_outcome(
            key,
            Outcome {
                name: "abcd".into(),
                ..Outcome::default()
            }
        )),
        Err(StoreError::Full)
    ));
    assert!(matches!(
        s.update(&mut |t| t.put_outcome(
            CommandKey {
                peer: [1; 32],
                ..key
            },
            Outcome::default()
        )),
        Err(StoreError::Full)
    ));
    assert!(matches!(
        s.update(&mut |t| {
            t.put("long", row("x", b"", false))?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    assert_eq!(s.outcome(key).unwrap().unwrap().name, "abc");
}

#[test]
fn memory_counts_replacements_and_tombstones() {
    let s = MemStore::new(MemLimits {
        rows: 2,
        bytes: 4,
        collections: 1,
    })
    .unwrap();
    assert!(matches!(
        s.update(&mut |t| {
            t.put("c", row("a", b"1234", false))?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    s.update(&mut |t| {
        t.put("c", row("a", b"123", false))?;
        t.put("c", row("a", b"ignored", true))?;
        t.put("c", row("b", b"12", false))?;
        Ok(())
    })
    .unwrap();
    assert!(matches!(
        s.update(&mut |t| {
            t.put("c", row("c", b"", true))?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    s.update(&mut |t| {
        t.purge("c", "a")?;
        t.put("c", row("c", b"", false))?;
        Ok(())
    })
    .unwrap();
    assert_eq!(s.read_rows("c", 0, 10, 100).unwrap().floor, 2);
}

#[test]
fn memory_drops_committed_outcomes_before_staged_ones() {
    use keywire::state::store::{CommandKey, Outcome};
    let s = MemStore::new(MemLimits::default()).unwrap();
    let a = CommandKey {
        peer: [0; 32],
        id: [1; 16],
    };
    let b = CommandKey {
        peer: [0; 32],
        id: [2; 16],
    };
    s.update(&mut |t| {
        t.put_outcome(
            a,
            Outcome {
                at: 10,
                ..Outcome::default()
            },
        )
    })
    .unwrap();
    s.update(&mut |t| {
        t.put_outcome(
            b,
            Outcome {
                at: 1,
                ..Outcome::default()
            },
        )?;
        assert_eq!(t.drop_outcomes(20, 1)?, 1);
        assert!(t.outcome(a)?.is_none());
        assert!(t.outcome(b)?.is_some());
        Ok(())
    })
    .unwrap();
}

#[test]
fn unrelated_drop_does_not_release_an_untouched_empty_collection() {
    let s = MemStore::new(MemLimits::default()).unwrap();
    s.update(&mut |t| t.discard("empty")).unwrap();
    s.update(&mut |t| {
        t.put("other", row("a", b"", false))?;
        t.drop_collection("other")?;
        Ok(())
    })
    .unwrap();
    assert_eq!(s.read_rows("empty", 0, 10, 10).unwrap().floor, 1);
    s.update(&mut |t| t.drop_collection("empty")).unwrap();
    assert_eq!(s.read_rows("empty", 0, 10, 10).unwrap().head, 4);
}

#[test]
fn memory_cancellation_matches_update_boundary() {
    use keywire::state::store::Cancellation;
    let s = MemStore::new(MemLimits::default()).unwrap();
    let c = Cancellation::new();
    c.cancel();
    assert!(matches!(
        s.update_cancellable(&c, &mut |_| panic!("cancelled callback ran")),
        Err(StoreError::Cancelled)
    ));
    let c = Cancellation::new();
    s.update_cancellable(&c, &mut |tx| {
        tx.put("c", row("a", b"", false))?;
        c.cancel();
        Ok(())
    })
    .unwrap();
    assert_eq!(s.read_rows("c", 0, 10, 10).unwrap().rows.len(), 1);
}

#[test]
fn rewrites_keep_version_index_and_tombstone_count_consistent() {
    let s = MemStore::new(MemLimits::default()).unwrap();
    s.update(&mut |t| {
        t.put("c", row("a", b"", true))?;
        t.put("c", row("b", b"", true))?;
        t.put("c", row("a", b"live", false))?;
        assert_eq!(t.tombstones("c")?, 1);
        assert_eq!(t.oldest_tombstone("c")?.as_deref(), Some("b"));
        t.put("c", row("a", b"", true))?;
        assert_eq!(t.tombstones("c")?, 2);
        assert_eq!(t.oldest_tombstone("c")?.as_deref(), Some("b"));
        t.purge("c", "b")?;
        assert_eq!(t.tombstones("c")?, 1);
        Ok(())
    })
    .unwrap();
    let p = s.read_rows("c", 0, 10, 100).unwrap();
    assert_eq!(p.floor, 2);
    assert_eq!(p.rows.len(), 1);
    assert_eq!(p.rows[0].version, 4);
    assert!(p.rows[0].deleted);
}

#[test]
fn memory_rejects_expired_update_deadlines() {
    use keywire::state::store::Cancellation;
    let s = MemStore::new(MemLimits::default()).unwrap();
    let token = Cancellation::with_deadline(std::time::Instant::now());
    token.cancel();
    assert!(matches!(
        s.update_cancellable(&token, &mut |_| panic!("expired callback ran")),
        Err(StoreError::DeadlineExceeded)
    ));
    assert!(s.read_rows_cancellable(&token, "c", 0, 1, 1).is_ok());
}

#[test]
fn memory_drops_equal_age_outcomes_in_commit_order() {
    use keywire::state::store::{CommandKey, Outcome};
    let store = MemStore::new(MemLimits::default()).unwrap();
    let key = |id| CommandKey {
        peer: [0; 32],
        id: [id; 16],
    };
    let outcome = |at| Outcome {
        at,
        ..Outcome::default()
    };
    for id in [3, 2, 1] {
        store
            .update(&mut |tx| tx.put_outcome(key(id), outcome(10)))
            .unwrap();
    }
    // Rewriting an outcome at the same age keeps its original place.
    store
        .update(&mut |tx| tx.put_outcome(key(3), outcome(10)))
        .unwrap();
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(11, 1)?, 1);
            assert!(tx.outcome(key(3))?.is_none());
            assert!(tx.outcome(key(2))?.is_some());
            Ok(())
        })
        .unwrap();
    // A changed timestamp moves the outcome to its new age position.
    store
        .update(&mut |tx| tx.put_outcome(key(2), outcome(20)))
        .unwrap();
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(21, 1)?, 1);
            assert!(tx.outcome(key(1))?.is_none());
            assert!(tx.outcome(key(2))?.is_some());
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        store.update(&mut |tx| {
            tx.drop_all_outcomes()?;
            Err(StoreError::Invalid)
        }),
        Err(StoreError::Invalid)
    ));
    assert!(store.outcome(key(2)).unwrap().is_some());
    store.update(&mut |tx| tx.drop_all_outcomes()).unwrap();
    store
        .update(&mut |tx| tx.put_outcome(key(1), outcome(1)))
        .unwrap();
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(2, 1)?, 1);
            Ok(())
        })
        .unwrap();
    assert!(store.outcome(key(1)).unwrap().is_none());
}

#[test]
fn memory_outcome_age_rewrite_preserves_live_historical_order() {
    use keywire::state::store::{CommandKey, Outcome};
    let store = MemStore::new(MemLimits::default()).unwrap();
    let key = |id| CommandKey {
        peer: [0; 32],
        id: [id; 16],
    };
    let put = |id, at| {
        store
            .update(&mut |tx| {
                tx.put_outcome(
                    key(id),
                    Outcome {
                        at,
                        ..Outcome::default()
                    },
                )
            })
            .unwrap()
    };
    put(1, 1);
    put(3, 10);
    put(2, 10);
    put(3, 20);
    put(3, 10);
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(11, 2)?, 2);
            assert!(tx.outcome(key(1))?.is_none());
            assert!(tx.outcome(key(3))?.is_none());
            assert!(tx.outcome(key(2))?.is_some());
            Ok(())
        })
        .unwrap();
}

#[test]
fn outcome_age_compaction_preserves_first_live_order_and_rollback() {
    use keywire::state::store::{CommandKey, Outcome};
    let store = MemStore::new(MemLimits::default()).unwrap();
    let key = |id| CommandKey {
        peer: [0; 32],
        id: [id; 16],
    };
    let outcome = || Outcome {
        at: 10,
        ..Outcome::default()
    };
    for id in [3, 2, 1] {
        store
            .update(&mut |tx| tx.put_outcome(key(id), outcome()))
            .unwrap();
    }
    // Exercise several rounds of the bounded age-index compaction.
    for _ in 0..300 {
        store
            .update(&mut |tx| tx.put_outcome(key(3), outcome()))
            .unwrap();
    }
    assert!(matches!(
        store.update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(11, 1)?, 1);
            assert!(tx.outcome(key(3))?.is_none());
            Err(StoreError::Invalid)
        }),
        Err(StoreError::Invalid)
    ));
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(11, 2)?, 2);
            assert!(tx.outcome(key(3))?.is_none());
            assert!(tx.outcome(key(2))?.is_none());
            assert!(tx.outcome(key(1))?.is_some());
            Ok(())
        })
        .unwrap();
}

#[test]
fn repeated_outcome_writes_do_not_consume_multiple_drop_slots() {
    use keywire::state::store::{CommandKey, Outcome};
    let store = MemStore::new(MemLimits::default()).unwrap();
    let key = |id| CommandKey {
        peer: [0; 32],
        id: [id; 16],
    };
    for id in [1, 2] {
        store
            .update(&mut |tx| {
                tx.put_outcome(
                    key(id),
                    Outcome {
                        at: 5,
                        ..Outcome::default()
                    },
                )
            })
            .unwrap();
    }
    for _ in 0..40 {
        store
            .update(&mut |tx| {
                tx.put_outcome(
                    key(1),
                    Outcome {
                        at: 5,
                        ..Outcome::default()
                    },
                )
            })
            .unwrap();
    }
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(6, 2)?, 2);
            assert_eq!(tx.outcomes()?, 0);
            Ok(())
        })
        .unwrap();
    assert!(store.outcome(key(1)).unwrap().is_none());
    assert!(store.outcome(key(2)).unwrap().is_none());
}

#[test]
fn memory_outcome_time_boundaries_are_unsigned_and_strict() {
    use keywire::state::store::{CommandKey, Outcome};
    let store = MemStore::new(MemLimits::default()).unwrap();
    let key = |id| CommandKey {
        peer: [1; 32],
        id: [id; 16],
    };
    store
        .update(&mut |tx| {
            for (id, at) in [(1, 0), (2, u64::MAX - 1), (3, u64::MAX)] {
                tx.put_outcome(
                    key(id),
                    Outcome {
                        at,
                        ..Outcome::default()
                    },
                )?;
            }
            assert_eq!(tx.drop_outcomes(0, usize::MAX)?, 0);
            assert_eq!(tx.drop_outcomes(u64::MAX, 0)?, 0);
            Ok(())
        })
        .unwrap();
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(u64::MAX, 1)?, 1);
            assert!(tx.outcome(key(1))?.is_none());
            assert_eq!(tx.drop_outcomes(u64::MAX, usize::MAX)?, 1);
            assert!(tx.outcome(key(2))?.is_none());
            assert_eq!(tx.outcome(key(3))?.unwrap().at, u64::MAX);
            Ok(())
        })
        .unwrap();
    assert_eq!(store.outcome(key(3)).unwrap().unwrap().at, u64::MAX);
}

#[test]
fn pages_are_committed_snapshots_during_atomic_updates() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    store
        .update(&mut |tx| {
            tx.put("c", row("a", b"0", false))?;
            tx.put("c", row("b", b"0", false))?;
            Ok(())
        })
        .unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let store = store.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            for i in 1..=100 {
                let data = i.to_string();
                store
                    .update(&mut |tx| {
                        tx.put("c", row("a", data.as_bytes(), false))?;
                        tx.put("c", row("b", data.as_bytes(), false))?;
                        Ok(())
                    })
                    .unwrap();
            }
            done.store(true, Ordering::Release);
        })
    };
    loop {
        let page = store.read_rows("c", 0, 10, 1024).unwrap();
        assert_eq!(page.rows.len(), 2);
        assert_eq!(page.rows[0].data, page.rows[1].data);
        assert_eq!(page.rows[1].version, page.head);
        if done.load(Ordering::Acquire) {
            break;
        }
    }
    writer.join().unwrap();
}

#[test]
fn paged_readers_converge_after_concurrent_tombstone_compaction() {
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let done = Arc::new(AtomicBool::new(false));
    let writer = {
        let store = store.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            for i in 0..200 {
                let id = (i % 17).to_string();
                if i % 5 == 4 {
                    store
                        .update(&mut |tx| {
                            tx.put("c", row(&id, b"", true))?;
                            Ok(())
                        })
                        .unwrap();
                    store
                        .update(&mut |tx| {
                            if tx.tombstones("c")? > 2
                                && let Some(old) = tx.oldest_tombstone("c")?
                            {
                                tx.purge("c", &old)?;
                            }
                            Ok(())
                        })
                        .unwrap();
                } else {
                    let value = i.to_string();
                    store
                        .update(&mut |tx| {
                            tx.put("c", row(&id, value.as_bytes(), false))?;
                            Ok(())
                        })
                        .unwrap();
                }
            }
            done.store(true, Ordering::Release);
        })
    };
    let mut held = BTreeMap::new();
    let mut after = 0;
    let mut started = 0;
    let mut read = || {
        let page = store.read_rows("c", after, 3, 1 << 20).unwrap();
        if after == 0 {
            started = page.floor;
        } else if page.floor > started.max(after) {
            held.clear();
            after = 0;
            return;
        }
        for row in page.rows {
            assert!(row.version > after);
            after = row.version;
            held.insert(row.id.clone(), row);
        }
        if !page.more {
            after = after.max(page.head);
        }
    };
    while !done.load(Ordering::Acquire) {
        read();
    }
    writer.join().unwrap();
    for _ in 0..100 {
        read();
    }
    let expected: BTreeMap<_, _> = store
        .read_rows("c", 0, 100, 1 << 20)
        .unwrap()
        .rows
        .into_iter()
        .filter(|r| !r.deleted)
        .map(|r| (r.id, r.data))
        .collect();
    let actual: BTreeMap<_, _> = held
        .into_values()
        .filter(|r| !r.deleted)
        .map(|r| (r.id, r.data))
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn store_versions_and_pages_follow_changes_across_collections() {
    let store = MemStore::new(MemLimits::default()).unwrap();
    let mut versions = Vec::new();
    store
        .update(&mut |tx| {
            versions.push(tx.put("c", row("a", b"12345", false))?);
            versions.push(tx.put("c", row("b", b"12345", false))?);
            versions.push(tx.put("d", row("a", b"1", false))?);
            versions.push(tx.put("c", row("a", b"second", false))?);
            Ok(())
        })
        .unwrap();
    assert!(versions.windows(2).all(|pair| pair[0] < pair[1]));
    let page = store.read_rows("c", 0, 10, 1024).unwrap();
    assert_eq!(
        page.rows
            .iter()
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "a"]
    );
    assert_eq!(page.head, versions[3]);
    let page = store.read_rows("c", 0, 1, 1024).unwrap();
    assert!(page.more);
    assert_eq!(page.rows.len(), 1);
    let page = store.read_rows("c", 0, 10, 1).unwrap();
    assert!(page.more);
    assert_eq!(page.rows.len(), 1);
    let rest = store
        .read_rows("c", page.rows[0].version, 10, 1024)
        .unwrap();
    assert!(!rest.more);
    assert_eq!(rest.rows[0].data, b"second");
}

#[test]
fn store_keeps_exact_stamps_and_discard_is_local() {
    use keywire::state::store::Stamp;
    let store = MemStore::new(MemLimits::default()).unwrap();
    let stamp = Stamp {
        time_ms: (1 << 53) - 1,
        counter: u32::MAX,
        writer: [7; 32],
    };
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "日本/ id".into(),
                    data: vec![0, 255, b'x', 0],
                    stamp: stamp.clone(),
                    ..Default::default()
                },
            )?;
            tx.put(
                "c",
                Row {
                    id: "gone".into(),
                    deleted: true,
                    stamp: stamp.clone(),
                    ..Default::default()
                },
            )?;
            tx.put("other", row("row", b"kept", false))?;
            Ok(())
        })
        .unwrap();
    let before = store.read_rows("c", 0, 10, 1024).unwrap();
    assert_eq!(before.rows[0].stamp, stamp);
    assert_eq!(before.rows[0].data, [0, 255, b'x', 0]);
    assert_eq!(before.rows[1].stamp, stamp);
    assert!(before.rows[1].deleted);
    store
        .update(&mut |tx| {
            tx.discard("c")?;
            assert!(tx.get("c", "日本/ id")?.is_none());
            assert_eq!(tx.tombstones("c")?, 0);
            Ok(())
        })
        .unwrap();
    let after = store.read_rows("c", 0, 10, 1024).unwrap();
    assert!(after.rows.is_empty());
    assert_eq!(after.floor, before.head + 1);
    assert_eq!(after.head, before.head + 1);
    assert_eq!(
        store.read_rows("other", 0, 10, 1024).unwrap().rows[0].data,
        b"kept"
    );
    store
        .update(&mut |tx| {
            tx.put("c", row("new", b"value", false))?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.read_rows("c", 0, 10, 1024).unwrap().rows[0].version,
        after.head + 1
    );
}
