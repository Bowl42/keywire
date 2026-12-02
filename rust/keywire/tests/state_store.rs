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
