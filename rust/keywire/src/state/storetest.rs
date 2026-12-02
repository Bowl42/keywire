//! Reusable behavioral checks for implementations of the store contract.
//! Call [`run`] with a factory returning a fresh store for each case; call
//! [`run_reopen`] separately for a persistent store.
use super::store::{CommandKey, Outcome, OutcomeMeta, Row, Stamp, Store, StoreError, StoreTx};
use std::sync::{Arc, Barrier};

fn row(id: &str, data: &[u8]) -> Row {
    Row {
        id: id.into(),
        data: data.into(),
        ..Row::default()
    }
}
fn update(s: &dyn Store, f: &mut dyn FnMut(&mut dyn StoreTx) -> super::store::Result<()>) {
    s.update(f).unwrap();
}
fn read(s: &dyn Store, c: &str) -> super::store::Page {
    s.read_rows(c, 0, 100, 1 << 20).unwrap()
}

/// Run store conformance cases on fresh stores returned by `fresh`.
///
/// The cases panic on a failure, as test assertions do.
pub fn run(mut fresh: impl FnMut() -> Arc<dyn Store>) {
    {
        let s = fresh();
        let epoch = s.open().unwrap();
        update(&*s, &mut |t| {
            assert_eq!(t.put("a", row("a", b"1"))?, 1);
            assert_eq!(t.put("a", row("b", b"2"))?, 2);
            assert_eq!(t.put("b", row("x", b""))?, 3);
            assert_eq!(t.put("a", row("a", b"3"))?, 4);
            Ok(())
        });
        let p = read(&*s, "a");
        assert_eq!(p.epoch, epoch);
        assert_eq!(p.head, 4);
        assert_eq!(
            p.rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(s.read_rows("a", 2, 10, 100).unwrap().rows.len(), 1);
    }
    {
        let s = fresh();
        update(&*s, &mut |t| {
            for id in ["a", "b", "c", "d"] {
                t.put("c", row(id, b"12345"))?;
            }
            Ok(())
        });
        let p = s.read_rows("c", 0, 2, 100).unwrap();
        assert_eq!(p.rows.len(), 2);
        assert!(p.more);
        let p = s.read_rows("c", 0, 10, 13).unwrap();
        assert_eq!(p.rows.len(), 2);
        assert!(p.more);
        let p = s.read_rows("c", 0, 10, 1).unwrap();
        assert_eq!(p.rows.len(), 1);
        assert!(p.more);
        assert_eq!(
            s.read_rows("c", p.rows[0].version, 10, 100)
                .unwrap()
                .rows
                .len(),
            3
        );
    }
    {
        let s = fresh();
        update(&*s, &mut |t| {
            t.put("c", row("a", b"1"))?;
            Ok(())
        });
        let before = read(&*s, "c");
        assert!(
            s.update(&mut |t| {
                t.put("c", row("a", b"2"))?;
                t.put("c", row("b", b"3"))?;
                Err(StoreError::Invalid)
            })
            .is_err()
        );
        assert_eq!(read(&*s, "c"), before);
        update(&*s, &mut |t| {
            t.put("c", row("a", b"2"))?;
            assert_eq!(t.get("c", "a")?.unwrap().data, b"2");
            assert_eq!(read(&*s, "c").rows[0].data, b"1");
            Ok(())
        });
    }
    {
        let s = fresh();
        update(&*s, &mut |tx| {
            tx.put("c", row("a", b"immutable"))?;
            Ok(())
        });
        let mut first = read(&*s, "c");
        first.rows[0].data[0] = 0;
        assert_eq!(read(&*s, "c").rows[0].data, b"immutable");
        update(&*s, &mut |tx| {
            let mut row = tx.get("c", "a")?.unwrap();
            row.data.clear();
            assert_eq!(tx.get("c", "a")?.unwrap().data, b"immutable");
            Ok(())
        });
    }
    {
        // Preserve binary data, UTF-8 identifiers, and every stamp bit. The
        // caller-provided version is ignored for live rows and tombstones.
        let s = fresh();
        let stamp = Stamp {
            time_ms: u64::MAX,
            counter: u32::MAX,
            writer: [0xff; 32],
        };
        let name = "\u{65e5}\u{672c}/ id";
        let value = vec![0, 0xff, b'x', 0];
        update(&*s, &mut |tx| {
            let mut live = row(name, &value);
            live.version = u64::MAX;
            live.stamp = stamp.clone();
            assert_eq!(tx.put("c", live)?, 1);
            assert_eq!(
                tx.put(
                    "c",
                    Row {
                        id: "gone".into(),
                        version: u64::MAX,
                        data: vec![1],
                        deleted: true,
                        stamp: stamp.clone(),
                    }
                )?,
                2
            );
            Ok(())
        });
        let p = read(&*s, "c");
        assert_eq!(p.rows.len(), 2);
        assert_eq!(p.rows[0].id, name);
        assert_eq!(p.rows[0].data, value);
        assert_eq!(p.rows[0].stamp, stamp);
        assert_eq!(p.rows[1].id, "gone");
        assert!(p.rows[1].deleted);
        assert!(p.rows[1].data.is_empty());
        assert_eq!(p.rows[1].stamp, stamp);
        let replacement = Stamp {
            time_ms: 5,
            counter: 0,
            writer: [9; 32],
        };
        update(&*s, &mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "gone".into(),
                    stamp: replacement.clone(),
                    ..Row::default()
                },
            )?;
            tx.put(
                "c",
                Row {
                    id: "gone".into(),
                    deleted: true,
                    stamp: replacement.clone(),
                    ..Row::default()
                },
            )?;
            Ok(())
        });
        let p = read(&*s, "c");
        assert!(p.rows[1].deleted);
        assert_eq!(p.rows[1].version, 4);
        assert_eq!(p.rows[1].stamp, replacement);
    }
    {
        let s = fresh();
        let stamp = Stamp {
            time_ms: 42,
            counter: 7,
            writer: [9; 32],
        };
        update(&*s, &mut |t| {
            let mut r = row("missing", b"ignored");
            r.deleted = true;
            r.stamp = stamp.clone();
            t.put("c", r)?;
            assert_eq!(t.tombstones("c")?, 1);
            assert_eq!(t.oldest_tombstone("c")?, Some("missing".into()));
            Ok(())
        });
        let p = read(&*s, "c");
        assert!(p.rows[0].deleted);
        assert!(p.rows[0].data.is_empty());
        assert_eq!(p.rows[0].stamp, stamp);
        update(&*s, &mut |t| {
            t.purge("c", "missing")?;
            assert_eq!(t.tombstones("c")?, 0);
            Ok(())
        });
        assert_eq!(read(&*s, "c").floor, 1);
    }
    {
        let s = fresh();
        update(&*s, &mut |tx| {
            for id in ["a", "b", "c"] {
                tx.put("c", row(id, b"1"))?;
            }
            for id in ["a", "b"] {
                let mut r = row(id, b"");
                r.deleted = true;
                tx.put("c", r)?;
            }
            assert_eq!(tx.tombstones("c")?, 2);
            assert_eq!(tx.oldest_tombstone("c")?.as_deref(), Some("a"));
            tx.purge("c", "a")?;
            assert_eq!(tx.oldest_tombstone("c")?.as_deref(), Some("b"));
            tx.purge("c", "c")?;
            Ok(())
        });
        let page = read(&*s, "c");
        assert_eq!(page.floor, 4);
        assert_eq!(page.rows.len(), 2);
        assert!(page.rows.iter().any(|r| r.id == "c" && !r.deleted));
    }
    {
        let s = fresh();
        let key = |i: u8| CommandKey {
            peer: [7; 32],
            id: [i; 16],
        };
        update(&*s, &mut |tx| {
            for i in 1..=5 {
                tx.put_outcome(
                    key(i),
                    Outcome {
                        name: "command".into(),
                        digest: [i; 32],
                        rejected: i == 2,
                        code: "no".into(),
                        message: "m".into(),
                        at: u64::from(i) * 10,
                    },
                )?;
            }
            Ok(())
        });
        update(&*s, &mut |tx| {
            let o = tx.outcome(key(2))?.unwrap();
            assert_eq!(
                (
                    o.name.as_str(),
                    o.digest,
                    o.rejected,
                    o.code.as_str(),
                    o.message.as_str(),
                    o.at
                ),
                ("command", [2; 32], true, "no", "m", 20)
            );
            assert_eq!(tx.drop_outcomes(35, 2)?, 2);
            for i in 1..=5 {
                assert_eq!(tx.outcome(key(i))?.is_some(), i >= 3);
            }
            assert_eq!(tx.outcomes()?, 3);
            Ok(())
        });
    }
    {
        // Command IDs are scoped to the peer, and neither a failed update nor
        // clearing outcomes changes the separately stored outcome metadata.
        let s = fresh();
        let a = CommandKey {
            peer: [1; 32],
            id: [7; 16],
        };
        let b = CommandKey {
            peer: [2; 32],
            id: [7; 16],
        };
        let c = CommandKey {
            peer: [1; 32],
            id: [8; 16],
        };
        let meta = OutcomeMeta {
            epoch: [3; 16],
            store_epoch: [4; 16],
            clock: 5,
            age_ms: 6,
        };
        update(&*s, &mut |tx| {
            for (key, name) in [(a, "a"), (b, "b"), (c, "c")] {
                tx.put_outcome(
                    key,
                    Outcome {
                        name: name.into(),
                        ..Outcome::default()
                    },
                )?;
            }
            tx.set_outcome_meta(meta.clone())?;
            assert_eq!(tx.outcomes()?, 3);
            Ok(())
        });
        assert!(matches!(
            s.update(&mut |tx| {
                tx.put_outcome(
                    a,
                    Outcome {
                        name: "changed".into(),
                        ..Outcome::default()
                    },
                )?;
                tx.drop_all_outcomes()?;
                tx.set_outcome_meta(OutcomeMeta::default())?;
                Err(StoreError::Invalid)
            }),
            Err(StoreError::Invalid)
        ));
        for (key, name) in [(a, "a"), (b, "b"), (c, "c")] {
            assert_eq!(s.outcome(key).unwrap().unwrap().name, name);
        }
        update(&*s, &mut |tx| {
            assert_eq!(tx.outcomes()?, 3);
            assert_eq!(tx.outcome_meta()?, Some(meta.clone()));
            tx.drop_all_outcomes()?;
            assert_eq!(tx.outcomes()?, 0);
            assert_eq!(tx.outcome_meta()?, Some(meta.clone()));
            Ok(())
        });
        for key in [a, b, c] {
            assert!(s.outcome(key).unwrap().is_none());
        }
    }
    {
        let s = fresh();
        let a = CommandKey {
            peer: [1; 32],
            id: [2; 16],
        };
        let b = CommandKey {
            peer: [1; 32],
            id: [3; 16],
        };
        let m = OutcomeMeta {
            epoch: [1; 16],
            store_epoch: s.open().unwrap(),
            clock: 20,
            age_ms: 30,
        };
        update(&*s, &mut |t| {
            t.put_outcome(
                a,
                Outcome {
                    name: "a".into(),
                    at: 10,
                    ..Outcome::default()
                },
            )?;
            t.put_outcome(
                b,
                Outcome {
                    name: "b".into(),
                    at: 20,
                    ..Outcome::default()
                },
            )?;
            t.set_outcome_meta(m.clone())?;
            assert_eq!(t.outcomes()?, 2);
            assert!(s.outcome(a)?.is_none());
            Ok(())
        });
        assert_eq!(s.outcome(a).unwrap().unwrap().name, "a");
        update(&*s, &mut |t| {
            assert_eq!(t.outcome_meta()?, Some(m.clone()));
            assert_eq!(t.drop_outcomes(20, 3)?, 1);
            assert!(t.outcome(a)?.is_none());
            assert!(t.outcome(b)?.is_some());
            t.drop_all_outcomes()?;
            assert_eq!(t.outcomes()?, 0);
            Ok(())
        });
    }
    {
        let s = fresh();
        update(&*s, &mut |t| {
            t.put("a", row("x", b"x"))?;
            t.put("b", row("y", b"y"))?;
            t.discard("a")?;
            Ok(())
        });
        assert_eq!((read(&*s, "a").floor, read(&*s, "a").head), (3, 3));
        assert_eq!(read(&*s, "b").rows.len(), 1);
        update(&*s, &mut |t| {
            t.drop_collection("a")?;
            t.drop_collection("a")?;
            t.put("a", row("z", b"z"))?;
            Ok(())
        });
        let p = read(&*s, "a");
        assert_eq!((p.floor, p.head), (4, 5));
        assert_eq!(read(&*s, "other").floor, 4);
    }
    {
        // Drop is transactional, local to one collection, and establishes a
        // floor for absent collections and a later recreation.
        let s = fresh();
        update(&*s, &mut |tx| {
            tx.put("c", row("a", b"1"))?;
            tx.put("c", row("b", b"1"))?;
            tx.put(
                "c",
                Row {
                    id: "b".into(),
                    deleted: true,
                    ..Row::default()
                },
            )?;
            tx.put("other", row("a", b"1"))?;
            Ok(())
        });
        let before = read(&*s, "c");
        assert_eq!(read(&*s, "never").floor, 0);
        assert!(matches!(
            s.update(&mut |tx| {
                tx.drop_collection("c")?;
                Err(StoreError::Invalid)
            }),
            Err(StoreError::Invalid)
        ));
        assert_eq!(read(&*s, "c"), before);
        update(&*s, &mut |tx| {
            tx.drop_collection("c")?;
            assert!(tx.get("c", "a")?.is_none());
            assert_eq!(tx.tombstones("c")?, 0);
            tx.drop_collection("c")
        });
        let drop_version = before.head + 1;
        for name in ["c", "never"] {
            let p = read(&*s, name);
            assert!(p.rows.is_empty());
            assert_eq!((p.head, p.floor), (drop_version, drop_version));
        }
        let other = read(&*s, "other");
        assert_eq!((other.rows.len(), other.floor), (1, 0));
        update(&*s, &mut |tx| tx.drop_collection("never"));
        assert_eq!(read(&*s, "c").head, drop_version);
        update(&*s, &mut |tx| {
            assert_eq!(tx.put("c", row("z", b"1"))?, drop_version + 1);
            Ok(())
        });
        assert_eq!(read(&*s, "c").floor, drop_version);
        update(&*s, &mut |tx| {
            assert_eq!(tx.tombstones("c")?, 0);
            assert!(tx.get("c", "b")?.is_none());
            tx.drop_collection("c")?;
            tx.put("c", row("y", b"2"))?;
            Ok(())
        });
        let p = read(&*s, "c");
        assert_eq!((p.floor, p.head), (drop_version + 2, drop_version + 3));
        assert_eq!(p.rows.len(), 1);
        assert_eq!(p.rows[0].id, "y");
    }
    {
        let s = fresh();
        update(&*s, &mut |t| {
            t.put("c", row("a", b"0"))?;
            t.put("c", row("b", b"0"))?;
            Ok(())
        });
        let barrier = Arc::new(Barrier::new(2));
        let s2 = s.clone();
        let b2 = barrier.clone();
        let writer = std::thread::spawn(move || {
            s2.update(&mut |t| {
                t.put("c", row("a", b"1"))?;
                b2.wait();
                b2.wait();
                t.put("c", row("b", b"1"))?;
                Ok(())
            })
            .unwrap();
        });
        barrier.wait();
        let p = read(&*s, "c");
        assert_eq!(
            p.rows.iter().map(|r| r.data.as_slice()).collect::<Vec<_>>(),
            [b"0".as_slice(), b"0".as_slice()]
        );
        barrier.wait();
        writer.join().unwrap();
        let p = read(&*s, "c");
        assert_eq!(
            p.rows.iter().map(|r| r.data.as_slice()).collect::<Vec<_>>(),
            [b"1".as_slice(), b"1".as_slice()]
        );
    }
    {
        // Concurrent readers must see both writes from one commit together.
        use std::sync::atomic::{AtomicBool, Ordering};
        let s = fresh();
        update(&*s, &mut |tx| {
            tx.put("c", row("a", b"0"))?;
            tx.put("c", row("b", b"0"))?;
            Ok(())
        });
        let done = Arc::new(AtomicBool::new(false));
        let writer_store = s.clone();
        let writer_done = done.clone();
        let writer = std::thread::spawn(move || {
            for i in 1..=100 {
                let value = i.to_string();
                update(&*writer_store, &mut |tx| {
                    tx.put("c", row("a", value.as_bytes()))?;
                    tx.put("c", row("b", value.as_bytes()))?;
                    Ok(())
                });
            }
            writer_done.store(true, Ordering::Release);
        });
        loop {
            let page = read(&*s, "c");
            assert_eq!(page.rows.len(), 2);
            assert_eq!(page.rows[0].data, page.rows[1].data);
            assert_eq!(page.rows[1].version, page.head);
            if done.load(Ordering::Acquire) {
                break;
            }
        }
        writer.join().unwrap();
    }
    {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicBool, Ordering};
        let s = fresh();
        let done = Arc::new(AtomicBool::new(false));
        let writer_store = s.clone();
        let writer_done = done.clone();
        let writer = std::thread::spawn(move || {
            for i in 0..200 {
                let id = (i % 17).to_string();
                update(&*writer_store, &mut |tx| {
                    let mut r = row(&id, i.to_string().as_bytes());
                    r.deleted = i % 5 == 4;
                    tx.put("c", r)?;
                    if tx.tombstones("c")? > 2
                        && let Some(oldest) = tx.oldest_tombstone("c")?
                    {
                        tx.purge("c", &oldest)?;
                    }
                    Ok(())
                });
            }
            writer_done.store(true, Ordering::Release);
        });
        let mut held = BTreeMap::new();
        let (mut after, mut started) = (0, 0);
        let mut read_page = || {
            let p = s.read_rows("c", after, 3, 1 << 20).unwrap();
            if after == 0 {
                started = p.floor;
            } else if p.floor > started.max(after) {
                held.clear();
                after = 0;
                return;
            }
            for r in p.rows {
                assert!(r.version > after);
                after = r.version;
                held.insert(r.id.clone(), r);
            }
            if !p.more {
                after = after.max(p.head);
            }
        };
        while !done.load(Ordering::Acquire) {
            read_page();
        }
        writer.join().unwrap();
        for _ in 0..100 {
            read_page();
        }
        let actual: BTreeMap<_, _> = held
            .into_iter()
            .filter(|(_, r)| !r.deleted)
            .map(|(id, r)| (id, r.data))
            .collect();
        let expected: BTreeMap<_, _> = read(&*s, "c")
            .rows
            .into_iter()
            .filter(|r| !r.deleted)
            .map(|r| (r.id, r.data))
            .collect();
        assert_eq!(actual, expected);
    }
}
/// Check that an epoch, head, rows, and a drop floor survive reopening.
/// `reopen(false)` creates a fresh store and `reopen(true)` reopens it.
pub fn run_reopen(mut reopen: impl FnMut(bool) -> Arc<dyn Store>) {
    let s = reopen(false);
    let epoch = s.open().unwrap();
    let key = CommandKey {
        peer: [3; 32],
        id: [4; 16],
    };
    let meta = OutcomeMeta {
        epoch: [8; 16],
        store_epoch: epoch,
        clock: u64::MAX,
        age_ms: u64::MAX - 1,
    };
    let stamp = Stamp {
        time_ms: 3,
        counter: 2,
        writer: [4; 32],
    };
    update(&*s, &mut |t| {
        t.put("a", row("x", b"1"))?;
        t.drop_collection("a")?;
        let mut r = row("y", b"2");
        r.stamp = stamp.clone();
        t.put("a", r)?;
        t.put_outcome(
            key,
            Outcome {
                code: "c".into(),
                at: 4,
                ..Outcome::default()
            },
        )?;
        t.set_outcome_meta(meta.clone())?;
        Ok(())
    });
    s.close().unwrap();
    drop(s);
    let s = reopen(true);
    assert_eq!(s.open().unwrap(), epoch);
    let p = read(&*s, "a");
    assert_eq!((p.head, p.floor), (3, 2));
    assert_eq!(p.rows[0].data, b"2");
    assert_eq!(p.rows[0].stamp, stamp);
    assert_eq!(s.outcome(key).unwrap().unwrap().code, "c");
    update(&*s, &mut |tx| {
        assert_eq!(tx.outcome_meta()?, Some(meta.clone()));
        Ok(())
    });
    assert_eq!(read(&*s, "absent").floor, 2);

    // A drop of a held collection must survive a reopen even before that
    // collection is written again, including for names never held before.
    update(&*s, &mut |tx| tx.drop_collection("a"));
    let dropped = read(&*s, "a");
    assert!(dropped.rows.is_empty());
    assert_eq!(dropped.floor, dropped.head);
    s.close().unwrap();
    drop(s);
    let s = reopen(true);
    assert_eq!(s.open().unwrap(), epoch);
    for name in ["a", "never"] {
        let page = read(&*s, name);
        assert!(page.rows.is_empty());
        assert_eq!((page.head, page.floor), (dropped.head, dropped.floor));
    }
    update(&*s, &mut |tx| {
        tx.put("a", row("new", b"3"))?;
        Ok(())
    });
    let recreated = read(&*s, "a");
    assert_eq!(recreated.floor, dropped.floor);
    assert_eq!(recreated.rows.len(), 1);
    assert_eq!(recreated.rows[0].id, "new");
}

/// Test adapter for a store's backend-specific native transaction.
pub trait NativeProbe {
    /// Write an application record through the native handle.
    fn write(
        &self,
        native: &mut dyn std::any::Any,
        key: &str,
        value: &str,
    ) -> super::store::Result<()>;
    /// Read an application record through the native handle.
    fn read(
        &self,
        native: &mut dyn std::any::Any,
        key: &str,
    ) -> super::store::Result<Option<String>>;
    /// Read an application record from a committed snapshot.
    fn read_committed(&self, key: &str) -> super::store::Result<Option<String>>;
}
/// Check that native writes see their own changes, commit and roll back with
/// rows, and that sealing the borrowed native handle is effective.
pub fn run_native(mut fresh: impl FnMut() -> (Arc<dyn Store>, Box<dyn NativeProbe>)) {
    let (s, probe) = fresh();
    let outcome_key = CommandKey {
        peer: [5; 32],
        id: [6; 16],
    };
    update(&*s, &mut |tx| {
        probe.write(tx.native().ok_or(StoreError::Invalid)?, "k", "v")?;
        assert_eq!(
            probe
                .read(tx.native().ok_or(StoreError::Invalid)?, "k")?
                .as_deref(),
            Some("v")
        );
        assert_eq!(probe.read_committed("k")?, None);
        tx.put("c", row("a", b"1"))?;
        tx.seal_native();
        tx.seal_native();
        assert!(matches!(
            probe.write(tx.native().ok_or(StoreError::Invalid)?, "sealed", "v"),
            Err(StoreError::TransactionDone)
        ));
        assert!(matches!(
            probe.read(tx.native().ok_or(StoreError::Invalid)?, "k"),
            Err(StoreError::TransactionDone)
        ));
        tx.put_outcome(
            outcome_key,
            Outcome {
                name: "recorded".into(),
                ..Outcome::default()
            },
        )?;
        assert_eq!(tx.outcome(outcome_key)?.unwrap().name, "recorded");
        Ok(())
    });
    assert_eq!(s.outcome(outcome_key).unwrap().unwrap().name, "recorded");
    assert_eq!(probe.read_committed("k").unwrap().as_deref(), Some("v"));
    assert_eq!(probe.read_committed("sealed").unwrap(), None);
    assert_eq!(read(&*s, "c").rows.len(), 1);
    let err = s.update(&mut |tx| {
        probe.write(tx.native().ok_or(StoreError::Invalid)?, "rollback", "v")?;
        tx.put("c", row("rollback", b"1"))?;
        Err(StoreError::Invalid)
    });
    assert!(err.is_err());
    assert_eq!(probe.read_committed("rollback").unwrap(), None);
    assert_eq!(read(&*s, "c").rows.len(), 1);
    // Native-only writes must not advance the row head or appear in pages.
    let before = read(&*s, "c");
    update(&*s, &mut |tx| {
        probe.write(tx.native().ok_or(StoreError::Invalid)?, "native-only", "v")
    });
    assert_eq!(read(&*s, "c"), before);
    assert!(read(&*s, "native-only").rows.is_empty());
    assert_eq!(
        probe.read_committed("native-only").unwrap().as_deref(),
        Some("v")
    );
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::store::{MemLimits, MemStore};
    #[test]
    fn memory_conformance() {
        run(|| Arc::new(MemStore::new(MemLimits::default()).unwrap()));
    }
}
