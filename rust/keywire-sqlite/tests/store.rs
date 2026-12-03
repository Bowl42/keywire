use keywire::state::store::{Row, Store as _, StoreError};
use keywire::state::storetest;
use keywire_sqlite::{Limits, Options, Remaining, Store, Tx};
use rusqlite::{Connection, params};
use std::sync::Arc;

fn init(path: &std::path::Path) {
    let c = Connection::open(path).unwrap();
    c.pragma_update(None, "journal_mode", "WAL").unwrap();
}
fn open(path: &std::path::Path) -> Store {
    Store::new(path, Options::default()).unwrap()
}

#[test]
fn conformance() {
    let dir = tempfile::tempdir().unwrap();
    let mut i = 0;
    storetest::run(|| {
        i += 1;
        let path = dir.path().join(format!("state{i}.db"));
        init(&path);
        Arc::new(open(&path))
    });
    let mut alternate = 0;
    storetest::run(|| {
        alternate += 1;
        let path = dir.path().join(format!("alternate{alternate}.db"));
        init(&path);
        Arc::new(
            Store::new(
                &path,
                Options {
                    prefix: "alternate_".into(),
                    ..Options::default()
                },
            )
            .unwrap(),
        )
    });
    let path = dir.path().join("reopen.db");
    storetest::run_reopen(|reopen| {
        if !reopen {
            init(&path);
        }
        Arc::new(open(&path))
    });
}
#[test]
fn prefix_limits_and_usage() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let opts = Options {
        prefix: "other_".into(),
        limits: Limits {
            rows: 2,
            bytes: 1024,
            collections: 2,
        },
        ..Options::default()
    };
    let s = Store::new(&path, opts.clone()).unwrap();
    let separate = open(&path);
    s.update(&mut |t| {
        t.put(
            "a",
            Row {
                id: "x".into(),
                data: vec![0; 9],
                ..Row::default()
            },
        )?;
        t.put(
            "b",
            Row {
                id: "y".into(),
                ..Row::default()
            },
        )?;
        let n = t.native().unwrap().downcast_mut::<Tx>().unwrap();
        assert_eq!(
            n.usage()?.used,
            Limits {
                rows: 2,
                bytes: 11,
                collections: 2
            }
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 2,
            bytes: 11,
            collections: 2
        }
    );
    assert_eq!(separate.usage().unwrap().used, Limits::default());
    let result = s.update(&mut |t| {
        t.drop_collection("a")?;
        let n = t.native().unwrap().downcast_mut::<Tx>().unwrap();
        assert_eq!(
            n.usage()?.used,
            Limits {
                rows: 1,
                bytes: 1,
                collections: 1
            }
        );
        Err(StoreError::Invalid)
    });
    assert!(result.is_err());
    assert_eq!(s.usage().unwrap().used.rows, 2);
    s.update(&mut |t| {
        t.drop_collection("a")?;
        t.put(
            "c",
            Row {
                id: "z".into(),
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 2,
            bytes: 2,
            collections: 2
        }
    );
    assert!(matches!(
        s.update(&mut |t| {
            t.put(
                "d",
                Row {
                    id: "z".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    for prefix in [
        "1abc",
        "_a",
        "A",
        "a-b",
        "a.b",
        "a b",
        "a;",
        "abcdefghijklmnopqrstuvwxyz1234567",
    ] {
        assert!(
            Store::new(
                &path,
                Options {
                    prefix: prefix.into(),
                    limits: Limits::default(),
                    ..Options::default()
                }
            )
            .is_err()
        );
    }
    let longest = Store::new(
        &path,
        Options {
            prefix: "a".repeat(32),
            ..Options::default()
        },
    );
    assert!(longest.is_ok());
    drop(s);
    assert!(matches!(
        Store::new(
            &path,
            Options {
                prefix: "other_".into(),
                limits: Limits {
                    rows: 1,
                    ..Limits::default()
                },
                ..Options::default()
            }
        ),
        Err(StoreError::Full)
    ));
}
#[test]
fn native_writes_commit_and_rollback_with_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE records(id TEXT PRIMARY KEY)")
        .unwrap();
    s.update(&mut |t| {
        for i in 0..50 {
            let id = i.to_string();
            t.put(
                "c",
                Row {
                    id: id.clone(),
                    ..Row::default()
                },
            )?;
            let native = t.native().unwrap().downcast_mut::<Tx>().unwrap();
            native.execute("INSERT INTO records VALUES(?)", [id.as_str()])?;
            assert!(t.get("c", &id)?.is_some());
        }
        Ok(())
    })
    .unwrap();
    let result = s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "rollback".into(),
                ..Row::default()
            },
        )?;
        t.native()
            .unwrap()
            .downcast_mut::<Tx>()
            .unwrap()
            .execute("INSERT INTO records VALUES(?)", ["rollback"])?;
        Err(StoreError::Invalid)
    });
    assert!(result.is_err());
    let db = Connection::open(&path).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM records", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 50);
    assert_eq!(s.read_rows("c", 0, 100, 10000).unwrap().rows.len(), 50);
    s.update(&mut |t| {
        let n = t.native().unwrap().downcast_mut::<Tx>().unwrap();
        for sql in [
            "BEGIN",
            "COMMIT",
            "PRAGMA journal_mode",
            "SELECT 1; SELECT 2",
            "CREATE TRIGGER t AFTER INSERT ON records BEGIN SELECT 1; END",
            "SELECT 'unterminated",
        ] {
            assert!(n.execute(sql, []).is_err(), "{sql}");
        }
        for sql in [
            "BEGIN",
            "begin immediate",
            "COMMIT",
            "  commit;",
            "ROLLBACK",
            "rollback to x",
            "SAVEPOINT x",
            "RELEASE x",
            "END",
            "/* c */ END TRANSACTION",
            "-- c\nATTACH 'x' AS y",
            "DETACH y",
            "PRAGMA synchronous=OFF",
            "pRaGmA journal_mode",
            "VACUUM",
            "ANALYZE",
            "REINDEX",
        ] {
            assert!(
                matches!(n.execute(sql, []), Err(StoreError::StatementRefused)),
                "{sql}"
            );
        }
        let count = n.query(
            "SELECT count(*) FROM records WHERE id != ?",
            params!["missing"],
            |r| r.next()?.unwrap().get::<_, i64>(0),
        )?;
        assert_eq!(count, 50);
        t.seal_native();
        t.seal_native();
        let sealed = t.native().unwrap().downcast_mut::<Tx>().unwrap();
        assert!(matches!(sealed.usage(), Err(StoreError::TransactionDone)));
        assert!(matches!(
            sealed.execute("SELECT 1", []),
            Err(StoreError::TransactionDone)
        ));
        assert!(matches!(
            sealed.prepare("SELECT 1"),
            Err(StoreError::TransactionDone)
        ));
        assert!(matches!(
            sealed.query("SELECT 1", [], |_| Ok(())),
            Err(StoreError::TransactionDone)
        ));
        Ok(())
    })
    .unwrap();
}
#[test]
fn file_wal_and_schema_are_checked() {
    assert!(Store::new(":memory:", Options::default()).is_err());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    Connection::open(&path).unwrap();
    assert!(Store::new(&path, Options::default()).is_err());
    init(&path);
    let s = open(&path);
    s.close().unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute("UPDATE keywire_state_info SET schema=2", [])
        .unwrap();
    assert!(Store::new(&path, Options::default()).is_err());
}

#[test]
fn version_ceiling_and_limits_validation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    assert_eq!(
        s.usage().unwrap().limits,
        Limits {
            rows: 10_000_000,
            bytes: 16 << 30,
            collections: 65_536
        }
    );
    s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "id".into(),
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE keywire_state_info SET head=?", [i64::MAX])
        .unwrap();
    assert!(matches!(
        s.update(&mut |t| {
            t.put(
                "c",
                Row {
                    id: "x".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    assert!(matches!(
        s.update(&mut |t| t.discard("c")),
        Err(StoreError::Full)
    ));
    assert!(matches!(
        s.update(&mut |t| t.drop_collection("c")),
        Err(StoreError::Full)
    ));
    s.update(&mut |t| t.drop_collection("absent")).unwrap();
    for limits in [
        Limits {
            rows: (1 << 40) + 1,
            ..Limits::default()
        },
        Limits {
            bytes: 1023,
            ..Limits::default()
        },
        Limits {
            bytes: (1 << 46) + 1,
            ..Limits::default()
        },
        Limits {
            collections: u32::MAX as u64 + 1,
            ..Limits::default()
        },
    ] {
        assert!(
            Store::new(
                &path,
                Options {
                    limits,
                    ..Options::default()
                }
            )
            .is_err()
        );
    }
}

#[test]
fn concurrent_updates_commit_and_rollback_without_leaks() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Arc::new(open(&path));
    let mut threads = Vec::new();
    for worker in 0..8 {
        let s = s.clone();
        threads.push(std::thread::spawn(move || {
            for i in 0..10 {
                let id = format!("{worker}-{i}");
                let result = s.update(&mut |t| {
                    t.put(
                        "c",
                        Row {
                            id: id.clone(),
                            ..Row::default()
                        },
                    )?;
                    assert!(t.get("c", &id)?.is_some());
                    if i % 3 == 0 {
                        Err(StoreError::Invalid)
                    } else {
                        Ok(())
                    }
                });
                assert_eq!(result.is_ok(), i % 3 != 0);
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(s.usage().unwrap().used.rows, 48);
}

#[test]
fn committed_usage_and_outcome_read_do_not_wait_for_update() {
    use keywire::state::store::{CommandKey, Outcome};
    use std::sync::{Barrier, mpsc};
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Arc::new(open(&path));
    let key = CommandKey {
        peer: [2; 32],
        id: [1; 16],
    };
    let barrier = Arc::new(Barrier::new(2));
    let writer = s.clone();
    let b = barrier.clone();
    let thread = std::thread::spawn(move || {
        writer
            .update(&mut |t| {
                t.put(
                    "c",
                    Row {
                        id: "a".into(),
                        ..Row::default()
                    },
                )?;
                t.put_outcome(
                    key,
                    Outcome {
                        at: 1,
                        ..Outcome::default()
                    },
                )?;
                b.wait();
                b.wait();
                Ok(())
            })
            .unwrap()
    });
    barrier.wait();
    let reader = s.clone();
    let (send, recv) = mpsc::channel();
    let read = std::thread::spawn(move || {
        send.send((
            reader.usage().unwrap().used.rows,
            reader.outcome(key).unwrap(),
        ))
        .unwrap();
    });
    let result = recv.recv_timeout(Duration::from_secs(5));
    barrier.wait();
    thread.join().unwrap();
    read.join().unwrap();
    let (count, outcome) = result.unwrap();
    assert_eq!(count, 0);
    assert!(outcome.is_none());
    assert_eq!(s.usage().unwrap().used.rows, 1);
    assert!(s.outcome(key).unwrap().is_some());
}

#[test]
fn native_conformance() {
    struct Probe(std::path::PathBuf);
    impl storetest::NativeProbe for Probe {
        fn write(
            &self,
            native: &mut dyn std::any::Any,
            key: &str,
            value: &str,
        ) -> keywire::state::store::Result<()> {
            native.downcast_mut::<Tx>().unwrap().execute(
                "INSERT OR REPLACE INTO records VALUES(?,?)",
                params![key, value],
            )?;
            Ok(())
        }
        fn read(
            &self,
            native: &mut dyn std::any::Any,
            key: &str,
        ) -> keywire::state::store::Result<Option<String>> {
            native.downcast_mut::<Tx>().unwrap().query(
                "SELECT value FROM records WHERE id=?",
                [key],
                |rows| match rows.next()? {
                    Some(r) => Ok(Some(r.get(0)?)),
                    None => Ok(None),
                },
            )
        }
        fn read_committed(&self, key: &str) -> keywire::state::store::Result<Option<String>> {
            use rusqlite::OptionalExtension;
            Connection::open(&self.0)
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .query_row("SELECT value FROM records WHERE id=?", [key], |r| r.get(0))
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native.db");
    init(&path);
    Connection::open(&path)
        .unwrap()
        .execute("CREATE TABLE records(id TEXT PRIMARY KEY,value TEXT)", [])
        .unwrap();
    storetest::run_native(|| (Arc::new(open(&path)), Box::new(Probe(path.clone()))));
}

#[test]
fn lock_wait_is_caller_configurable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Store::new(
        &path,
        Options {
            busy_timeout: Some(std::time::Duration::ZERO),
            ..Options::default()
        },
    )
    .unwrap();
    let lock = Connection::open(&path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let start = std::time::Instant::now();
    assert!(s.update(&mut |_| Ok(())).is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    lock.execute_batch("ROLLBACK").unwrap();
    s.update(&mut |_| Ok(())).unwrap();
}

#[test]
fn factory_checks_file_and_each_connection_settings() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("factory.db");
    init(&path);
    let p = path.clone();
    assert!(
        Store::open_with_factory(
            move || {
                let c = Connection::open(&p)?;
                c.pragma_update(None, "synchronous", "NORMAL")?;
                Ok(c)
            },
            Options::default()
        )
        .is_err()
    );
    let first = path.clone();
    let other = dir.path().join("other.db");
    init(&other);
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    assert!(
        Store::open_with_factory(
            move || {
                let path = if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    &first
                } else {
                    &other
                };
                Connection::open(path)
            },
            Options::default()
        )
        .is_err()
    );
    let p = path.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let s = Store::open_with_factory(
        move || {
            let c = Connection::open(&p)?;
            if count.fetch_add(1, Ordering::SeqCst) >= 2 {
                c.pragma_update(None, "synchronous", "NORMAL")?;
            }
            Ok(c)
        },
        Options::default(),
    )
    .unwrap();
    assert!(s.update(&mut |_| Ok(())).is_err());
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT head FROM keywire_state_info", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn cancellation_rolls_back_and_interrupts_sql() {
    use keywire::state::store::Cancellation;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Arc::new(open(&path));
    let c = Cancellation::new();
    c.cancel();
    assert!(matches!(
        s.update_cancellable(&c, &mut |_| panic!("cancelled callback ran")),
        Err(StoreError::Cancelled)
    ));
    let c = Cancellation::new();
    assert!(matches!(
        s.update_cancellable(&c, &mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    ..Row::default()
                },
            )?;
            c.cancel();
            Ok(())
        }),
        Err(StoreError::Cancelled)
    ));
    assert!(s.read_rows("c", 0, 10, 10).unwrap().rows.is_empty());
    let c = Cancellation::new();
    let shared = c.clone();
    let worker = s.clone();
    let (send, recv) = std::sync::mpsc::channel();
    let join = std::thread::spawn(move || {
        worker.update_cancellable(&shared,&mut |tx|{send.send(()).unwrap();let n=tx.native().unwrap().downcast_mut::<Tx>().unwrap();n.query("WITH RECURSIVE cnt(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM cnt WHERE x<1000000000) SELECT sum(x) FROM cnt",[],|r| {r.next()?;Ok(())})})
    });
    recv.recv().unwrap();
    c.cancel();
    assert!(matches!(join.join().unwrap(), Err(StoreError::Cancelled)));
    s.update(&mut |_| Ok(())).unwrap();
}

#[test]
fn cancellation_interrupts_sqlite_lock_wait() {
    use keywire::state::store::Cancellation;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Arc::new(open(&path));
    let lock = Connection::open(&path).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let cancellation = Cancellation::new();
    let c = cancellation.clone();
    let worker = s.clone();
    let started = Instant::now();
    let thread = std::thread::spawn(move || worker.update_cancellable(&c, &mut |_| Ok(())));
    std::thread::sleep(Duration::from_millis(75));
    cancellation.cancel();
    assert!(matches!(thread.join().unwrap(), Err(StoreError::Cancelled)));
    assert!(started.elapsed() < Duration::from_secs(2));
    lock.execute_batch("ROLLBACK").unwrap();
    s.update(&mut |_| Ok(())).unwrap();
}

#[test]
fn open_setup_failure_rolls_back_its_schema_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE VIEW keywire_state_info AS SELECT 1 AS wrong")
        .unwrap();
    assert!(Store::new(&path, Options::default()).is_err());
    let count:i64=db.query_row("SELECT count(*) FROM sqlite_master WHERE name LIKE 'keywire_state_%' AND type != 'view'",[],|r|r.get(0)).unwrap();
    assert_eq!(count, 0);
    db.execute_batch("DROP VIEW keywire_state_info").unwrap();
    let s = open(&path);
    s.update(&mut |_| Ok(())).unwrap();
}

#[test]
fn page_reads_only_the_rows_within_its_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "a".into(),
                data: vec![1; 32],
                ..Row::default()
            },
        )?;
        t.put(
            "c",
            Row {
                id: "b".into(),
                data: vec![2; 32],
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute(
        "UPDATE keywire_state_rows SET writer=x'01' WHERE id='b'",
        [],
    )
    .unwrap();
    let page = s.read_rows("c", 0, 10, 1).unwrap();
    assert_eq!(page.rows.len(), 1);
    assert!(page.more);
    assert_eq!(page.rows[0].id, "a");
    assert!(s.read_rows("c", page.rows[0].version, 10, 100).is_err());
}

#[test]
fn cancelled_reads_fail_without_affecting_later_reads() {
    use keywire::state::store::{Cancellation, CommandKey};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "a".into(),
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    let c = Cancellation::new();
    c.cancel();
    assert!(matches!(
        s.read_rows_cancellable(&c, "c", 0, 10, 10),
        Err(StoreError::Cancelled)
    ));
    assert!(matches!(
        s.outcome_cancellable(
            &c,
            CommandKey {
                peer: [0; 32],
                id: [0; 16]
            }
        ),
        Err(StoreError::Cancelled)
    ));
    assert_eq!(s.read_rows("c", 0, 10, 10).unwrap().rows.len(), 1);
}

#[test]
fn close_keeps_external_database_and_committed_reads() {
    use keywire::state::store::{CommandKey, Outcome};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let db = Connection::open(&path).unwrap();
    let s = open(&path);
    let key = CommandKey {
        peer: [0; 32],
        id: [1; 16],
    };
    s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "a".into(),
                ..Row::default()
            },
        )?;
        t.put_outcome(key, Outcome::default())?;
        Ok(())
    })
    .unwrap();
    s.close().unwrap();
    assert!(s.update(&mut |_| Ok(())).is_err());
    assert!(s.usage().is_err());
    assert_eq!(s.read_rows("c", 0, 10, 10).unwrap().rows.len(), 1);
    assert!(s.outcome(key).unwrap().is_some());
    assert_eq!(
        db.query_row("SELECT count(*) FROM keywire_state_rows", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn failed_transaction_end_discards_connection_and_stops_updates() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    use std::sync::atomic::{AtomicUsize, Ordering};
    for rollback in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        init(&path);
        let p = path.clone();
        let calls = AtomicUsize::new(0);
        let s = Store::open_with_factory(
            move || {
                let conn = Connection::open(&p)?;
                if calls.fetch_add(1, Ordering::SeqCst) >= 2 {
                    conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
                        AuthAction::Transaction {
                            operation: TransactionOperation::Rollback,
                        } if rollback => Authorization::Deny,
                        AuthAction::Transaction {
                            operation: TransactionOperation::Unknown,
                        } if !rollback => Authorization::Deny,
                        _ => Authorization::Allow,
                    }));
                }
                Ok(conn)
            },
            Options::default(),
        )
        .unwrap();
        let result = s.update(&mut |t| {
            for i in 0..50 {
                let id = i.to_string();
                t.put(
                    "c",
                    Row {
                        id: id.clone(),
                        ..Row::default()
                    },
                )?;
                assert!(t.get("c", &id)?.is_some());
            }
            let native = t.native().unwrap().downcast_mut::<Tx>().unwrap();
            native.query("SELECT 1", [], |rows| {
                assert_eq!(rows.next()?.unwrap().get::<_, i64>(0)?, 1);
                Ok(())
            })?;
            if rollback {
                Err(StoreError::Invalid)
            } else {
                Ok(())
            }
        });
        assert!(
            matches!(result, Err(StoreError::Indeterminate(_))),
            "{result:?}"
        );
        assert!(matches!(
            s.update(&mut |_| Ok(())),
            Err(StoreError::Indeterminate(_))
        ));
        let db = Connection::open(&path).unwrap();
        db.busy_timeout(std::time::Duration::from_millis(100))
            .unwrap();
        db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM keywire_state_rows", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
}

#[test]
fn failed_open_rollback_discards_connection() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("CREATE VIEW keywire_state_info AS SELECT 1 AS wrong")
        .unwrap();
    let p = path.clone();
    let result = Store::open_with_factory(
        move || {
            let c = Connection::open(&p)?;
            c.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Transaction {
                    operation: TransactionOperation::Rollback,
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }));
            Ok(c)
        },
        Options::default(),
    );
    assert!(matches!(result, Err(StoreError::Indeterminate(_))));
    db.busy_timeout(std::time::Duration::from_millis(100))
        .unwrap();
    db.execute_batch("BEGIN IMMEDIATE; ROLLBACK; DROP VIEW keywire_state_info")
        .unwrap();
    open(&path);
}

#[test]
fn failed_load_with_failed_rollback_is_indeterminate() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let p = path.clone();
    let calls = AtomicUsize::new(0);
    let s = Store::open_with_factory(
        move || {
            let c = Connection::open(&p)?;
            if calls.fetch_add(1, Ordering::SeqCst) >= 2 {
                c.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
                    AuthAction::Transaction {
                        operation: TransactionOperation::Rollback,
                    } => Authorization::Deny,
                    _ => Authorization::Allow,
                }));
            }
            Ok(c)
        },
        Options::default(),
    )
    .unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch("DROP TABLE keywire_state_info").unwrap();
    assert!(matches!(
        s.update(&mut |_| Ok(())),
        Err(StoreError::Indeterminate(_))
    ));
    assert!(matches!(
        s.update(&mut |_| Ok(())),
        Err(StoreError::Indeterminate(_))
    ));
    db.busy_timeout(std::time::Duration::from_millis(100))
        .unwrap();
    db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
}

#[test]
fn failed_open_commit_is_indeterminate_and_drops_connection() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization, TransactionOperation};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let p = path.clone();
    let result = Store::open_with_factory(
        move || {
            let c = Connection::open(&p)?;
            c.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Transaction {
                    operation: TransactionOperation::Unknown,
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }));
            Ok(c)
        },
        Options::default(),
    );
    assert!(matches!(result, Err(StoreError::Indeterminate(_))));
    let db = Connection::open(&path).unwrap();
    db.busy_timeout(std::time::Duration::from_millis(100))
        .unwrap();
    db.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'keywire_state_%'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn native_open_results_are_bounded_and_released() {
    fn nested(tx: &Tx, depth: usize) -> keywire::state::store::Result<()> {
        if depth == keywire_sqlite::MAX_OPEN_RESULTS {
            assert!(matches!(
                tx.query("SELECT 1", [], |_| Ok(())),
                Err(StoreError::TooManyResults)
            ));
            return Ok(());
        }
        tx.query("SELECT 1", [], |rows| {
            assert!(rows.next()?.is_some());
            nested(tx, depth + 1).unwrap();
            if depth + 1 == keywire_sqlite::MAX_OPEN_RESULTS {
                assert!(rows.next()?.is_none());
                tx.query("SELECT 2", [], |other| {
                    assert!(other.next()?.is_some());
                    Ok(())
                })
                .unwrap();
                rows.close();
                rows.close();
            }
            Ok(())
        })
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    s.update(&mut |tx| {
        let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
        nested(native, 0)?;
        for _ in 0..20 {
            assert!(
                native
                    .query("SELECT * FROM missing_table", [], |_| Ok(()))
                    .is_err()
            );
            assert!(
                native
                    .query("SELECT 1", [], |_| Err::<(), _>(
                        rusqlite::Error::InvalidQuery
                    ))
                    .is_err()
            );
        }
        nested(native, 0)?;
        native.query("SELECT 1 AS value", [], |rows| {
            assert_eq!(rows.columns().unwrap(), ["value"]);
            assert!(rows.next()?.is_some());
            rows.close();
            assert!(rows.columns().is_none());
            Ok(())
        })?;
        Ok(())
    })
    .unwrap();
}

#[test]
fn deadlines_stop_sqlite_lock_waits_and_reads() {
    use keywire::state::store::Cancellation;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    let db = Connection::open(&path).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let token = Cancellation::with_deadline(Instant::now() + Duration::from_millis(70));
    let started = Instant::now();
    assert!(matches!(
        s.update_cancellable(&token, &mut |_| Ok(())),
        Err(StoreError::DeadlineExceeded)
    ));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        s.read_rows_cancellable(&token, "c", 0, 10, 10),
        Err(StoreError::DeadlineExceeded)
    ));
    db.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn cooperative_factory_can_cancel_connection_acquisition() {
    use keywire::state::store::Cancellation;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let p = path.clone();
    let count = AtomicUsize::new(0);
    let (send, recv) = std::sync::mpsc::sync_channel(1);
    let initial = Cancellation::new();
    let s = Arc::new(
        Store::open_with_cancellable_factory(
            move |cancel| {
                if count.fetch_add(1, Ordering::SeqCst) >= 2 {
                    send.send(()).unwrap();
                    while !cancel.is_cancelled() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    return Err(rusqlite::Error::QueryReturnedNoRows);
                }
                Connection::open(&p)
            },
            Options::default(),
            &initial,
        )
        .unwrap(),
    );
    let token = Cancellation::new();
    let c = token.clone();
    let worker = s.clone();
    let join = std::thread::spawn(move || worker.update_cancellable(&c, &mut |_| Ok(())));
    recv.recv_timeout(Duration::from_secs(2)).unwrap();
    token.cancel();
    assert!(matches!(join.join().unwrap(), Err(StoreError::Cancelled)));
}

#[test]
fn cancelled_factory_is_not_called_when_open_is_cancelled() {
    use keywire::state::store::Cancellation;
    let c = Cancellation::new();
    c.cancel();
    let result = Store::open_with_cancellable_factory(
        |_| panic!("cancelled factory ran"),
        Options::default(),
        &c,
    );
    assert!(matches!(result, Err(StoreError::Cancelled)));
}

#[test]
fn store_requires_two_simultaneous_connections() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let calls = AtomicUsize::new(0);
    let p = path.clone();
    let result = Store::open_with_factory(
        move || {
            if calls.fetch_add(1, Ordering::SeqCst) > 0 {
                return Err(rusqlite::Error::InvalidQuery);
            }
            Connection::open(&p)
        },
        Options::default(),
    );
    assert!(result.is_err());
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'keywire_state_%'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn cancellation_does_not_replace_callback_error() {
    use keywire::state::store::Cancellation;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    let token = Cancellation::new();
    let result = s.update_cancellable(&token, &mut |_t| {
        token.cancel();
        Err(StoreError::Backend("callback failure".into()))
    });
    assert!(matches!(result,Err(StoreError::Backend(message)) if message=="callback failure"));
}

#[test]
fn sqlite_byte_and_row_limits_count_replacements_and_tombstones() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Store::new(
        &path,
        Options {
            limits: Limits {
                rows: 2,
                bytes: 1024,
                collections: 1,
            },
            ..Options::default()
        },
    )
    .unwrap();
    s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "a".into(),
                data: vec![1; 1023],
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(s.usage().unwrap().used.bytes, 1024);
    assert!(matches!(
        s.update(&mut |t| {
            t.put(
                "c",
                Row {
                    id: "b".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    s.update(&mut |t| {
        t.put(
            "c",
            Row {
                id: "a".into(),
                deleted: true,
                data: vec![1; 2000],
                ..Row::default()
            },
        )?;
        t.put(
            "c",
            Row {
                id: "b".into(),
                data: vec![2; 1022],
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 2,
            bytes: 1024,
            collections: 1
        }
    );
    assert!(matches!(
        s.update(&mut |t| {
            t.put(
                "c",
                Row {
                    id: "third".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        }),
        Err(StoreError::Full)
    ));
    s.update(&mut |t| {
        t.purge("c", "a")?;
        t.put(
            "c",
            Row {
                id: "z".into(),
                ..Row::default()
            },
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 2,
            bytes: 1024,
            collections: 1
        }
    );
}

#[test]
fn deadline_interrupts_long_native_statement() {
    use keywire::state::store::Cancellation;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = open(&path);
    let token = Cancellation::with_deadline(Instant::now() + Duration::from_millis(50));
    let result=s.update_cancellable(&token,&mut |tx| {tx.put("c",Row{id:"pending".into(),..Row::default()})?;tx.native().unwrap().downcast_mut::<Tx>().unwrap().query("WITH RECURSIVE cnt(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM cnt WHERE x<1000000000) SELECT sum(x) FROM cnt",[],|r|{r.next()?;Ok(())})});
    assert!(matches!(result, Err(StoreError::DeadlineExceeded)));
    assert!(s.read_rows("c", 0, 10, 10).unwrap().rows.is_empty());
}

#[test]
fn repeated_drop_releases_collection_capacity_and_rollback_restores_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let s = Store::new(
        &path,
        Options {
            limits: Limits {
                collections: 2,
                ..Limits::default()
            },
            ..Options::default()
        },
    )
    .unwrap();
    s.update(&mut |t| {
        for c in ["one", "two"] {
            t.put(
                c,
                Row {
                    id: "a".into(),
                    data: vec![1; 9],
                    ..Row::default()
                },
            )?;
            t.put(
                c,
                Row {
                    id: "b".into(),
                    deleted: true,
                    ..Row::default()
                },
            )?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 4,
            bytes: 22,
            collections: 2
        }
    );
    let result = s.update(&mut |t| {
        t.drop_collection("one")?;
        let native = t.native().unwrap().downcast_mut::<Tx>().unwrap();
        assert_eq!(
            native.usage()?.used,
            Limits {
                rows: 2,
                bytes: 11,
                collections: 1
            }
        );
        Err(StoreError::Invalid)
    });
    assert!(result.is_err());
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 4,
            bytes: 22,
            collections: 2
        }
    );
    let mut previous = "one".to_owned();
    for i in 0..20 {
        let next = format!("item{i}");
        s.update(&mut |t| {
            t.drop_collection(&previous)?;
            t.put(
                &next,
                Row {
                    id: "a".into(),
                    data: vec![1],
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
        previous = next;
    }
    s.update(&mut |t| t.drop_collection(&previous)).unwrap();
    assert_eq!(
        s.usage().unwrap().used,
        Limits {
            rows: 2,
            bytes: 11,
            collections: 1
        }
    );
}

#[test]
fn independently_held_native_results_obey_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            let mut statements = (0..keywire_sqlite::MAX_OPEN_RESULTS)
                .map(|_| native.prepare("SELECT 1 UNION ALL SELECT 2"))
                .collect::<keywire::state::store::Result<Vec<_>>>()?;
            let mut results = statements
                .iter_mut()
                .map(|s| s.query([]))
                .collect::<keywire::state::store::Result<Vec<_>>>()?;
            let mut extra = native.prepare("SELECT 3")?;
            assert!(matches!(extra.query([]), Err(StoreError::TooManyResults)));
            assert_eq!(
                results[0]
                    .next()
                    .unwrap()
                    .unwrap()
                    .get::<_, i64>(0)
                    .unwrap(),
                1
            );
            results[0].close();
            let mut replacement = extra.query([])?;
            assert_eq!(
                replacement
                    .next()
                    .unwrap()
                    .unwrap()
                    .get::<_, i64>(0)
                    .unwrap(),
                3
            );
            assert!(replacement.next().unwrap().is_none());
            drop(replacement);
            let mut replacement = extra.query([])?;
            replacement.close();
            for rows in &mut results[1..] {
                assert_eq!(rows.next().unwrap().unwrap().get::<_, i64>(0).unwrap(), 1);
                assert_eq!(rows.next().unwrap().unwrap().get::<_, i64>(0).unwrap(), 2);
                assert!(rows.next().unwrap().is_none());
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_statement_capacity_is_released() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            for _ in 0..40 {
                assert!(native.prepare("SELECT * FROM missing_table").is_err());
            }
            let mut held = (0..keywire_sqlite::MAX_NATIVE_STATEMENTS)
                .map(|_| native.prepare("SELECT 1"))
                .collect::<keywire::state::store::Result<Vec<_>>>()?;
            assert!(matches!(
                native.prepare("SELECT 1"),
                Err(StoreError::TooManyStatements)
            ));
            held.pop();
            assert!(native.prepare("SELECT 1").is_ok());
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_statement_limit_is_configurable() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = Store::new(
        &path,
        Options {
            native_statement_limit: 1,
            ..Options::default()
        },
    )
    .unwrap();
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            let held = native.prepare("SELECT 1")?;
            assert!(matches!(
                native.prepare("SELECT 1"),
                Err(StoreError::TooManyStatements)
            ));
            drop(held);
            assert!(native.prepare("SELECT 1").is_ok());
            Ok(())
        })
        .unwrap();
}

#[test]
fn malformed_fixed_blobs_are_refused() {
    use keywire::state::store::{CommandKey, Outcome};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    let key = CommandKey {
        peer: [1; 32],
        id: [2; 16],
    };
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    ..Row::default()
                },
            )?;
            tx.put_outcome(key, Outcome::default())?;
            Ok(())
        })
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("UPDATE keywire_state_rows SET writer=zeroblob(1048576)", [])
        .unwrap();
    assert!(store.read_rows("c", 0, 10, 100).is_err());
    conn.execute(
        "UPDATE keywire_state_outcomes SET digest=zeroblob(1048576)",
        [],
    )
    .unwrap();
    assert!(store.outcome(key).is_err());
    store
        .update(&mut |tx| {
            assert!(tx.get("c", "a").is_err());
            assert!(tx.outcome(key).is_err());
            Ok(())
        })
        .unwrap();
    conn.execute("UPDATE keywire_state_info SET meta_epoch=zeroblob(1048576),meta_store_epoch=zeroblob(16),meta_clock=0,meta_age=0", []).unwrap();
    store
        .update(&mut |tx| {
            assert!(tx.outcome_meta().is_err());
            Ok(())
        })
        .unwrap();
    drop(store);
    conn.execute("UPDATE keywire_state_info SET epoch=zeroblob(1048576)", [])
        .unwrap();
    assert!(Store::new(&path, Options::default()).is_err());
}

#[test]
fn outcome_allocation_limit_is_checked_on_write_and_read() {
    use keywire::state::store::{CommandKey, Outcome};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = Store::new(
        &path,
        Options {
            outcome_bytes: 4,
            ..Options::default()
        },
    )
    .unwrap();
    let key = CommandKey {
        peer: [1; 32],
        id: [2; 16],
    };
    store
        .update(&mut |tx| {
            tx.put_outcome(
                key,
                Outcome {
                    name: "a".into(),
                    code: "b".into(),
                    message: "cd".into(),
                    ..Outcome::default()
                },
            )
        })
        .unwrap();
    assert!(matches!(
        store.update(&mut |tx| tx.put_outcome(
            key,
            Outcome {
                name: "a".into(),
                code: "b".into(),
                message: "cde".into(),
                ..Outcome::default()
            }
        )),
        Err(StoreError::Full)
    ));
    assert_eq!(store.outcome(key).unwrap().unwrap().message, "cd");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("UPDATE keywire_state_outcomes SET message='oversized'", [])
        .unwrap();
    assert!(store.outcome(key).is_err());
    store
        .update(&mut |tx| {
            assert!(tx.outcome(key).is_err());
            Ok(())
        })
        .unwrap();
}

#[test]
fn corrupted_row_larger_than_store_limit_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = Store::new(
        &path,
        Options {
            limits: Limits {
                rows: 2,
                bytes: 1024,
                collections: 2,
            },
            ..Options::default()
        },
    )
    .unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    data: vec![1; 10],
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute("UPDATE keywire_state_rows SET data=zeroblob(2048)", [])
        .unwrap();
    assert!(store.read_rows("c", 0, 1, 10).is_err());
    store
        .update(&mut |tx| {
            assert!(tx.get("c", "a").is_err());
            assert!(matches!(
                tx.put(
                    "c",
                    Row {
                        id: "a".into(),
                        ..Row::default()
                    }
                ),
                Err(StoreError::Full)
            ));
            Ok(())
        })
        .unwrap();
}

#[test]
fn reopening_checks_stored_counts_against_new_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            for id in ["a", "b", "c"] {
                tx.put(
                    "c",
                    Row {
                        id: id.into(),
                        data: vec![0; 511],
                        ..Row::default()
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    for limits in [
        Limits {
            rows: 3,
            ..Limits::default()
        },
        Limits {
            bytes: 1536,
            ..Limits::default()
        },
        Limits {
            collections: 1,
            ..Limits::default()
        },
    ] {
        let reopened = Store::new(
            &path,
            Options {
                limits,
                ..Options::default()
            },
        )
        .unwrap();
        let collection = if limits.collections == 1 { "d" } else { "c" };
        assert!(matches!(
            reopened.update(&mut |tx| {
                tx.put(
                    collection,
                    Row {
                        id: "x".into(),
                        ..Row::default()
                    },
                )?;
                Ok(())
            }),
            Err(StoreError::Full)
        ));
    }
    for limits in [
        Limits {
            rows: 2,
            ..Limits::default()
        },
        Limits {
            bytes: 1535,
            ..Limits::default()
        },
    ] {
        assert!(matches!(
            Store::new(
                &path,
                Options {
                    limits,
                    ..Options::default()
                }
            ),
            Err(StoreError::Full)
        ));
    }
}

#[test]
fn corrupt_usage_counts_are_refused_without_partial_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    deleted: true,
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute("UPDATE keywire_state_info SET rows=0,bytes=0,colls=0", [])
        .unwrap();
    store
        .update(&mut |tx| {
            assert!(matches!(tx.purge("c", "a"), Err(StoreError::Invalid)));
            assert!(matches!(tx.discard("c"), Err(StoreError::Invalid)));
            assert!(matches!(tx.drop_collection("c"), Err(StoreError::Invalid)));
            assert!(tx.get("c", "a")?.is_some());
            Ok(())
        })
        .unwrap();
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM keywire_state_rows", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}

#[test]
fn usage_left_is_signed_when_another_store_exceeds_limits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let small = Store::new(
        &path,
        Options {
            limits: Limits {
                rows: 1,
                bytes: 1024,
                collections: 1,
            },
            ..Options::default()
        },
    )
    .unwrap();
    let large = open(&path);
    large
        .update(&mut |tx| {
            tx.put(
                "a",
                Row {
                    id: "a".into(),
                    data: vec![1; 1024],
                    ..Row::default()
                },
            )?;
            tx.put(
                "b",
                Row {
                    id: "b".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let usage = small.usage().unwrap();
    assert_eq!(
        usage.used,
        Limits {
            rows: 2,
            bytes: 1026,
            collections: 2
        }
    );
    assert_eq!(
        usage.left(),
        Remaining {
            rows: -1,
            bytes: -2,
            collections: -1
        }
    );
}

#[test]
fn usage_left_represents_all_unsigned_count_differences() {
    use keywire_sqlite::Usage;
    let usage = Usage {
        limits: Limits {
            rows: 10,
            bytes: 20,
            collections: u64::MAX,
        },
        used: Limits {
            rows: 4,
            bytes: u64::MAX,
            collections: 0,
        },
    };
    assert_eq!(
        usage.left(),
        Remaining {
            rows: 6,
            bytes: 20 - i128::from(u64::MAX),
            collections: i128::from(u64::MAX),
        }
    );
}

#[test]
fn transaction_usage_tracks_writes_deletions_and_refusals() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let limits = Limits {
        rows: 4,
        bytes: 1024,
        collections: 2,
    };
    let store = Store::new(
        &path,
        Options {
            limits,
            ..Options::default()
        },
    )
    .unwrap();
    let usage = |tx: &mut dyn keywire::state::store::StoreTx| {
        tx.native()
            .unwrap()
            .downcast_mut::<Tx>()
            .unwrap()
            .usage()
            .unwrap()
    };
    store
        .update(&mut |tx| {
            assert_eq!(usage(tx).used, Limits::default());
            tx.put(
                "a",
                Row {
                    id: "x".into(),
                    data: vec![1; 99],
                    ..Row::default()
                },
            )?;
            assert_eq!(
                usage(tx).used,
                Limits {
                    rows: 1,
                    bytes: 100,
                    collections: 1
                }
            );
            tx.put(
                "a",
                Row {
                    id: "x".into(),
                    deleted: true,
                    ..Row::default()
                },
            )?;
            let u = usage(tx);
            assert_eq!(
                u.used,
                Limits {
                    rows: 1,
                    bytes: 1,
                    collections: 1
                }
            );
            assert_eq!(u.limits, limits);
            assert_eq!(
                u.left(),
                Remaining {
                    rows: 3,
                    bytes: 1023,
                    collections: 1
                }
            );
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.usage().unwrap().used,
        Limits {
            rows: 1,
            bytes: 1,
            collections: 1
        }
    );
    assert!(matches!(
        store.update(&mut |tx| {
            tx.put(
                "a",
                Row {
                    id: "y".into(),
                    data: vec![0; 9],
                    ..Row::default()
                },
            )?;
            assert_eq!(
                usage(tx).used,
                Limits {
                    rows: 2,
                    bytes: 11,
                    collections: 1
                }
            );
            Err(StoreError::Invalid)
        }),
        Err(StoreError::Invalid)
    ));
    assert_eq!(
        store.usage().unwrap().used,
        Limits {
            rows: 1,
            bytes: 1,
            collections: 1
        }
    );
    store
        .update(&mut |tx| {
            tx.put(
                "b",
                Row {
                    id: "z".into(),
                    ..Row::default()
                },
            )?;
            assert_eq!(
                usage(tx).used,
                Limits {
                    rows: 2,
                    bytes: 2,
                    collections: 2
                }
            );
            assert!(matches!(
                tx.put(
                    "c",
                    Row {
                        id: "w".into(),
                        ..Row::default()
                    }
                ),
                Err(StoreError::Full)
            ));
            assert_eq!(
                usage(tx).used,
                Limits {
                    rows: 2,
                    bytes: 2,
                    collections: 2
                }
            );
            Ok(())
        })
        .unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "a",
                Row {
                    id: "p".into(),
                    ..Row::default()
                },
            )?;
            let left = usage(tx).left();
            assert_eq!(
                left,
                Remaining {
                    rows: 1,
                    bytes: 1021,
                    collections: 0
                }
            );
            tx.put(
                "b",
                Row {
                    id: "q".into(),
                    data: vec![0; 1020],
                    ..Row::default()
                },
            )?;
            assert_eq!(usage(tx).used, limits);
            assert!(matches!(
                tx.put(
                    "b",
                    Row {
                        id: "q".into(),
                        data: vec![0; 1021],
                        ..Row::default()
                    }
                ),
                Err(StoreError::Full)
            ));
            assert!(matches!(
                tx.put(
                    "a",
                    Row {
                        id: "r".into(),
                        ..Row::default()
                    }
                ),
                Err(StoreError::Full)
            ));
            assert_eq!(usage(tx).used, limits);
            Ok(())
        })
        .unwrap();
}

#[test]
fn oversized_tombstone_identifier_is_refused_before_copying() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = Store::new(
        &path,
        Options {
            limits: Limits {
                rows: 2,
                bytes: 1024,
                collections: 1,
            },
            ..Options::default()
        },
    )
    .unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    deleted: true,
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute("UPDATE keywire_state_rows SET id=hex(zeroblob(1024))", [])
        .unwrap();
    store
        .update(&mut |tx| {
            assert!(tx.oldest_tombstone("c").is_err());
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_schema_changes_roll_back_with_store_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    assert!(matches!(
        store.update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    data: vec![1],
                    ..Row::default()
                },
            )?;
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            native.execute("CREATE TABLE records (id TEXT PRIMARY KEY)", [])?;
            native.execute("INSERT INTO records VALUES ('a')", [])?;
            Err(StoreError::Invalid)
        }),
        Err(StoreError::Invalid)
    ));
    assert!(store.read_rows("c", 0, 10, 100).unwrap().rows.is_empty());
    let conn = Connection::open(&path).unwrap();
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='records'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "later".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.read_rows("c", 0, 10, 100).unwrap().rows[0].id,
        "later"
    );
}

#[test]
fn row_put_and_purge_transactions_agree_with_memory_store() {
    use keywire::state::store::{MemLimits, MemStore, Store as StoreTrait};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let sqlite = open(&path);
    let memory = MemStore::new(MemLimits::default()).unwrap();
    let stores: [&dyn StoreTrait; 2] = [&memory, &sqlite];
    let mut seed = 0x1234_5678_u64;
    for step in 0..300 {
        let mut operations = Vec::new();
        for _ in 0..3 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let kind = ((seed >> 32) % 3) as u8;
            let collection = format!("c{}", (seed >> 40) % 3);
            let id = format!("r{}", (seed >> 48) % 5);
            operations.push((kind, collection, id));
        }
        let rollback = step % 11 == 0;
        for store in &stores {
            let result = store.update(&mut |tx| {
                for (kind, collection, id) in &operations {
                    match kind {
                        0 | 1 => {
                            tx.put(
                                collection,
                                Row {
                                    id: id.clone(),
                                    data: vec![step as u8; (step % 7) as usize],
                                    deleted: *kind == 1,
                                    ..Row::default()
                                },
                            )?;
                        }
                        2 => tx.purge(collection, id)?,
                        3 => tx.discard(collection)?,
                        _ => tx.drop_collection(collection)?,
                    }
                }
                if rollback {
                    Err(StoreError::Invalid)
                } else {
                    Ok(())
                }
            });
            assert_eq!(result.is_err(), rollback, "step {step}: {result:?}");
        }
        for collection in ["c0", "c1", "c2", "unknown"] {
            let mut a = memory.read_rows(collection, 0, 100, 1000).unwrap();
            let mut b = sqlite.read_rows(collection, 0, 100, 1000).unwrap();
            a.epoch = [0; 16];
            b.epoch = [0; 16];
            assert_eq!(a, b, "step {step}, collection {collection}, {operations:?}");
        }
    }
}

#[test]
fn empty_collection_floor_matches_each_go_backend() {
    use keywire::state::store::{MemLimits, MemStore, Store as StoreTrait};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let sqlite = open(&path);
    let memory = MemStore::new(MemLimits::default()).unwrap();
    let stores: [&dyn StoreTrait; 2] = [&memory, &sqlite];
    for store in stores {
        store.update(&mut |tx| tx.discard("empty")).unwrap();
        store
            .update(&mut |tx| {
                tx.put(
                    "held",
                    Row {
                        id: "x".into(),
                        ..Row::default()
                    },
                )?;
                Ok(())
            })
            .unwrap();
        store
            .update(&mut |tx| {
                tx.discard("empty")?;
                tx.drop_collection("held")?;
                Ok(())
            })
            .unwrap();
    }
    let mem_page = memory.read_rows("empty", 0, 10, 10).unwrap();
    let sql_page = sqlite.read_rows("empty", 0, 10, 10).unwrap();
    assert_eq!((mem_page.head, mem_page.floor), (4, 4));
    assert_eq!((sql_page.head, sql_page.floor), (4, 3));
    assert!(mem_page.rows.is_empty() && sql_page.rows.is_empty());
}

#[test]
fn sqlite_outcome_time_boundaries_and_drop_limit_match_go() {
    use keywire::state::store::{CommandKey, Outcome};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    let key = |id| CommandKey {
        peer: [1; 32],
        id: [id; 16],
    };
    store
        .update(&mut |tx| {
            for (id, at) in [(1, 0), (2, i64::MAX as u64 - 1), (3, i64::MAX as u64)] {
                tx.put_outcome(
                    key(id),
                    Outcome {
                        at,
                        ..Outcome::default()
                    },
                )?;
            }
            assert!(matches!(
                tx.put_outcome(
                    key(4),
                    Outcome {
                        at: i64::MAX as u64 + 1,
                        ..Outcome::default()
                    }
                ),
                Err(StoreError::Invalid)
            ));
            assert_eq!(tx.outcomes()?, 3);
            assert_eq!(tx.drop_outcomes(u64::MAX, 0)?, 0);
            assert_eq!(tx.drop_outcomes(0, 10)?, 0);
            assert_eq!(tx.drop_outcomes(u64::MAX, 1)?, 1);
            assert!(tx.outcome(key(1))?.is_none());
            assert_eq!(tx.drop_outcomes(u64::MAX, usize::MAX)?, 1);
            assert!(tx.outcome(key(2))?.is_none());
            assert_eq!(tx.outcome(key(3))?.unwrap().at, i64::MAX as u64);
            assert_eq!(tx.outcomes()?, 1);
            Ok(())
        })
        .unwrap();
    assert_eq!(store.outcome(key(3)).unwrap().unwrap().at, i64::MAX as u64);
    drop(store);
    let reopened = open(&path);
    assert_eq!(
        reopened.outcome(key(3)).unwrap().unwrap().at,
        i64::MAX as u64
    );
    reopened
        .update(&mut |tx| {
            tx.drop_all_outcomes()?;
            assert_eq!(tx.outcomes()?, 0);
            Ok(())
        })
        .unwrap();
}

#[test]
fn zero_outcome_drop_does_not_prepare_or_execute_sql() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let p = path.clone();
    let store = Store::open_with_factory(
        move || {
            let conn = Connection::open(&p)?;
            conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Delete {
                    table_name: "keywire_state_outcomes",
                } => Authorization::Deny,
                _ => Authorization::Allow,
            }));
            Ok(conn)
        },
        Options::default(),
    )
    .unwrap();
    store
        .update(&mut |tx| {
            assert_eq!(tx.drop_outcomes(u64::MAX, 0)?, 0);
            assert!(tx.drop_outcomes(u64::MAX, 1).is_err());
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_statement_refusal_precedes_cancellation() {
    use keywire::state::store::Cancellation;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    let cancel = Cancellation::new();
    let result = store.update_cancellable(&cancel, &mut |tx| {
        let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
        cancel.cancel();
        assert!(matches!(
            native.execute("COMMIT", []),
            Err(StoreError::StatementRefused)
        ));
        assert!(matches!(
            native.query("SELECT 1; SELECT 2", [], |_| Ok(())),
            Err(StoreError::NotOneStatement)
        ));
        assert!(matches!(
            native.prepare("PRAGMA schema_version"),
            Err(StoreError::StatementRefused)
        ));
        assert!(matches!(
            native.execute("SELECT 1", []),
            Err(StoreError::Cancelled)
        ));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::Cancelled)));
}

#[test]
fn native_result_limit_precedes_cancellation_but_follows_sql_refusal() {
    use keywire::state::store::{Cancellation, Result};
    fn nest(native: &Tx, cancellation: &Cancellation, depth: usize) -> Result<()> {
        if depth == keywire_sqlite::MAX_OPEN_RESULTS {
            cancellation.cancel();
            assert!(matches!(
                native.query("COMMIT", [], |_| Ok(())),
                Err(StoreError::StatementRefused)
            ));
            assert!(matches!(
                native.query("SELECT 1", [], |_| Ok(())),
                Err(StoreError::TooManyResults)
            ));
            return Ok(());
        }
        native.query("SELECT 1", [], |_| {
            nest(native, cancellation, depth + 1).unwrap();
            Ok(())
        })
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    let cancellation = Cancellation::new();
    let result = store.update_cancellable(&cancellation, &mut |tx| {
        nest(
            tx.native().unwrap().downcast_mut::<Tx>().unwrap(),
            &cancellation,
            0,
        )
    });
    assert!(matches!(result, Err(StoreError::Cancelled)));
}

#[test]
fn refused_native_sql_never_executes_a_statement_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    let db = Connection::open(&path).unwrap();
    for sql in [
        "CREATE TABLE sent (x); COMMIT;",
        "CREATE TABLE trigger (begin); COMMIT; END",
        "CREATE TRIGGER sent AFTER INSERT ON keywire_state_rows BEGIN SELECT 1; END",
        "CREATE TEMP TRIGGER sent AFTER INSERT ON keywire_state_rows BEGIN SELECT 1; END",
        "CREATE TEMPORARY TRIGGER IF NOT EXISTS sent AFTER INSERT ON keywire_state_rows BEGIN SELECT 1; END",
    ] {
        let result = store.update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    ..Row::default()
                },
            )?;
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            assert!(matches!(
                native.execute(sql, []),
                Err(StoreError::NotOneStatement | StoreError::StatementRefused)
            ));
            Err(StoreError::Invalid)
        });
        assert!(matches!(result, Err(StoreError::Invalid)));
        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name IN ('sent', 'trigger')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "{sql}");
        assert!(store.read_rows("c", 0, 10, 100).unwrap().rows.is_empty());
    }
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "later".into(),
                    ..Row::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_execute_drains_select_and_returning_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            assert_eq!(native.execute("SELECT 1 UNION ALL SELECT 2", [])?, 0);
            assert_eq!(native.execute("VALUES (1), (2)", [])?, 0);
            native.execute("CREATE TABLE records (id INTEGER PRIMARY KEY)", [])?;
            assert_eq!(
                native.execute("INSERT INTO records VALUES (1), (2) RETURNING id", [])?,
                2
            );
            assert_eq!(native.execute("VALUES (1)", [])?, 2);
            assert_eq!(
                native.execute("UPDATE records SET id = id + 10 RETURNING id", [])?,
                2
            );
            Ok(())
        })
        .unwrap();
    let conn = Connection::open(&path).unwrap();
    let values: Vec<i64> = conn
        .prepare("SELECT id FROM records ORDER BY id")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(values, [11, 12]);
}

#[test]
fn native_query_steps_before_return_and_keeps_empty_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            native.execute("CREATE TABLE records (id INTEGER)", [])?;
            native.query("INSERT INTO records VALUES (3)", [], |rows| {
                assert_eq!(rows.columns().unwrap().len(), 0);
                let count = native
                    .query("SELECT count(*) FROM records", [], |inner| {
                        inner.next()?.unwrap().get::<_, i64>(0)
                    })
                    .unwrap();
                assert_eq!(count, 1);
                Ok(())
            })?;
            native.query("SELECT id AS value FROM records WHERE 0", [], |rows| {
                assert_eq!(rows.columns().unwrap(), ["value"]);
                assert!(rows.next()?.is_none());
                assert!(rows.columns().is_none());
                Ok(())
            })?;
            let mut called = false;
            let error = native.query("SELECT abs(-9223372036854775808)", [], |_| {
                called = true;
                Ok(())
            });
            assert!(error.is_err());
            assert!(!called);
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_column_metadata_limits_are_checked_before_copying() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = Store::new(
        &path,
        Options {
            native_columns: 2,
            native_column_bytes: 3,
            native_statement_limit: 1,
            ..Options::default()
        },
    )
    .unwrap();
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            assert!(matches!(
                native.prepare("SELECT 1 AS a, 2 AS b, 3 AS c"),
                Err(StoreError::Full)
            ));
            assert!(matches!(
                native.prepare("SELECT 1 AS abcd"),
                Err(StoreError::Full)
            ));
            native.query("SELECT 1 AS a, 2 AS bc", [], |rows| {
                assert_eq!(rows.columns().unwrap(), ["a", "bc"]);
                assert!(rows.next()?.is_some());
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn outcome_metadata_is_staged_and_save_failure_rolls_back() {
    use keywire::state::store::OutcomeMeta;
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let blocked = Arc::new(AtomicBool::new(false));
    let factory_flag = blocked.clone();
    let p = path.clone();
    let store = Store::open_with_factory(
        move || {
            let conn = Connection::open(&p)?;
            let flag = factory_flag.clone();
            conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Update {
                    table_name: "keywire_state_info",
                    column_name: "meta_epoch",
                } if flag.load(Ordering::Acquire) => Authorization::Deny,
                _ => Authorization::Allow,
            }));
            Ok(conn)
        },
        Options::default(),
    )
    .unwrap();
    let meta = OutcomeMeta {
        epoch: [1; 16],
        store_epoch: [2; 16],
        clock: 3,
        age_ms: 4,
    };
    blocked.store(true, Ordering::Release);
    let result = store.update(&mut |tx| {
        tx.put(
            "c",
            Row {
                id: "a".into(),
                ..Row::default()
            },
        )?;
        tx.set_outcome_meta(meta.clone())?;
        assert_eq!(tx.outcome_meta()?, Some(meta.clone()));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::Backend(_))));
    assert!(store.read_rows("c", 0, 10, 100).unwrap().rows.is_empty());
    blocked.store(false, Ordering::Release);
    store
        .update(&mut |tx| {
            assert_eq!(tx.outcome_meta()?, None);
            tx.set_outcome_meta(meta.clone())?;
            Ok(())
        })
        .unwrap();
    store
        .update(&mut |tx| {
            assert_eq!(tx.outcome_meta()?, Some(meta.clone()));
            Ok(())
        })
        .unwrap();
}

#[test]
fn staged_outcome_metadata_remains_readable_after_cancellation() {
    use keywire::state::store::{Cancellation, OutcomeMeta};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    let cancellation = Cancellation::new();
    let meta = OutcomeMeta {
        epoch: [1; 16],
        ..OutcomeMeta::default()
    };
    let result = store.update_cancellable(&cancellation, &mut |tx| {
        cancellation.cancel();
        tx.set_outcome_meta(meta.clone())?;
        assert_eq!(tx.outcome_meta()?, Some(meta.clone()));
        Ok(())
    });
    assert!(matches!(result, Err(StoreError::Cancelled)));
    store
        .update(&mut |tx| {
            assert_eq!(tx.outcome_meta()?, None);
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_statement_metadata_tracks_schema_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            native.execute("CREATE TABLE records (a INTEGER)", [])?;
            let mut statement = native.prepare("SELECT * FROM records")?;
            native.execute("ALTER TABLE records ADD COLUMN b TEXT", [])?;
            let mut rows = statement.query([])?;
            assert_eq!(rows.columns().unwrap(), ["a", "b"]);
            assert!(rows.next().unwrap().is_none());
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_schema_changes_through_query_refresh_and_bound_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    init(&path);
    let store = Store::new(
        &path,
        Options {
            native_columns: 1,
            ..Options::default()
        },
    )
    .unwrap();
    store
        .update(&mut |tx| {
            let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
            native.execute("CREATE TABLE records (a INTEGER)", [])?;
            let mut select = native.prepare("SELECT * FROM records")?;
            native.query("ALTER TABLE records ADD COLUMN b TEXT", [], |_| Ok(()))?;
            assert!(matches!(select.query([]), Err(StoreError::Full)));
            drop(select);
            native.query("SELECT a FROM records", [], |rows| {
                assert_eq!(rows.columns().unwrap(), ["a"]);
                Ok(())
            })?;
            Ok(())
        })
        .unwrap();
}

#[test]
fn native_command_effects_commit_roll_back_and_replay_atomically() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Access,
        limits::Limits as StateLimits,
        owned::{
            OwnedState,
            commands::{Command, Commands, HandlerError},
        },
        store::CommandKey,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("native-command.db");
    init(&path);
    Connection::open(&path)
        .unwrap()
        .execute("CREATE TABLE records(id TEXT PRIMARY KEY)", [])
        .unwrap();
    let store = Arc::new(open(&path));
    let limits = StateLimits::default();
    let state = Arc::new(
        OwnedState::open(
            store.clone(),
            Declarations::new(vec![Collection::owned("rows", Access::MEMBERS)], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = Commands::open(state.clone()).unwrap();
    let calls = AtomicUsize::new(0);
    let key = |id| CommandKey {
        peer: [3; 32],
        id: [id; 16],
    };
    let command = |id, name| Command {
        key: key(id),
        name,
        payload: b"",
        deadline: None,
    };
    let first = commands
        .execute(command(1, "ok"), |tx| {
            calls.fetch_add(1, Ordering::SeqCst);
            let native = tx.native().unwrap();
            assert!(native.is::<Tx>());
            assert!(!native.is::<String>());
            native
                .downcast_mut::<Tx>()
                .unwrap()
                .execute("INSERT INTO records VALUES(?)", ["committed"])
                .unwrap();
            tx.put("rows", "committed", b"v")?;
            Ok(())
        })
        .unwrap();
    assert!(!first.rejected);
    assert_eq!(store.outcome(key(1)).unwrap().unwrap().name, "ok");
    assert_eq!(
        commands
            .execute(command(1, "ok"), |_| panic!("replay ran"))
            .unwrap(),
        first
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let rejected = commands
        .execute(command(2, "rejected"), |tx| {
            tx.native()
                .unwrap()
                .downcast_mut::<Tx>()
                .unwrap()
                .execute("INSERT INTO records VALUES(?)", ["rejected"])
                .unwrap();
            tx.put("rows", "rejected", b"v")?;
            Err(HandlerError::Rejected {
                code: "no".into(),
                message: "refused".into(),
            })
        })
        .unwrap();
    assert!(rejected.rejected);
    assert!(
        commands
            .execute(command(3, "failed"), |tx| {
                tx.native()
                    .unwrap()
                    .downcast_mut::<Tx>()
                    .unwrap()
                    .execute("INSERT INTO records VALUES(?)", ["failed"])
                    .unwrap();
                tx.put("rows", "failed", b"v")?;
                Err(HandlerError::Failed(keywire::state::owned::Error::Invalid))
            })
            .is_err()
    );
    let db = Connection::open(&path).unwrap();
    let count: i64 = db
        .query_row("SELECT count(*) FROM records", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(state.get("rows", "committed").unwrap().unwrap().data, b"v");
    assert!(state.get("rows", "rejected").unwrap().is_none());
    assert!(state.get("rows", "failed").unwrap().is_none());
    assert!(store.outcome(key(3)).unwrap().is_none());
    state
        .update(|tx| {
            tx.native()
                .unwrap()
                .downcast_mut::<Tx>()
                .unwrap()
                .execute("INSERT INTO records VALUES(?)", ["update"])
                .unwrap();
            tx.put("rows", "update", b"v")
        })
        .unwrap();
    assert!(
        state
            .update(|tx| {
                tx.native()
                    .unwrap()
                    .downcast_mut::<Tx>()
                    .unwrap()
                    .execute("INSERT INTO records VALUES(?)", ["update-fail"])
                    .unwrap();
                tx.put("rows", "update-fail", b"v")?;
                Err::<(), _>(keywire::state::owned::Error::Invalid)
            })
            .is_err()
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM records", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        2
    );
    assert!(state.get("rows", "update-fail").unwrap().is_none());
    drop(commands);
    store
        .update(&mut |tx| {
            let mut meta = tx.outcome_meta()?.unwrap();
            meta.clock = meta.clock.saturating_add(meta.age_ms).saturating_add(1);
            tx.set_outcome_meta(meta)
        })
        .unwrap();
    let commands = Commands::open(state).unwrap();
    assert!(commands.expire().unwrap() >= 1);
    commands
        .execute(command(1, "ok"), |tx| {
            calls.fetch_add(1, Ordering::SeqCst);
            tx.native()
                .unwrap()
                .downcast_mut::<Tx>()
                .unwrap()
                .execute("INSERT INTO records VALUES(?)", ["replayed"])
                .unwrap();
            Ok(())
        })
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        db.query_row("SELECT count(*) FROM records", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
}

#[test]
fn indeterminate_native_command_commit_stops_state() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Access,
        limits::Limits as StateLimits,
        owned::{
            OwnedState,
            commands::{Command, Commands, Error as CommandError},
        },
        store::{CommandKey, Outcome, Page, StoreTx},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Indeterminate {
        inner: Store,
        armed: AtomicBool,
    }
    impl keywire::state::store::Store for Indeterminate {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.inner.update(f)?;
            if self.armed.load(Ordering::SeqCst) {
                Err(StoreError::Indeterminate("commit".into()))
            } else {
                Ok(())
            }
        }
        fn read_rows(
            &self,
            name: &str,
            after: u64,
            limit: usize,
            bytes: usize,
        ) -> Result<Page, StoreError> {
            self.inner.read_rows(name, after, limit, bytes)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("indeterminate.db");
    init(&path);
    Connection::open(&path)
        .unwrap()
        .execute("CREATE TABLE records(id TEXT PRIMARY KEY)", [])
        .unwrap();
    let store = Arc::new(Indeterminate {
        inner: open(&path),
        armed: AtomicBool::new(false),
    });
    let limits = StateLimits::default();
    let state = Arc::new(
        OwnedState::open(
            store.clone(),
            Declarations::new(vec![Collection::owned("rows", Access::MEMBERS)], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = Commands::open(state.clone()).unwrap();
    store.armed.store(true, Ordering::SeqCst);
    let result = commands.execute(
        Command {
            key: CommandKey {
                peer: [1; 32],
                id: [1; 16],
            },
            name: "write",
            payload: b"",
            deadline: None,
        },
        |tx| {
            tx.native()
                .unwrap()
                .downcast_mut::<Tx>()
                .unwrap()
                .execute("INSERT INTO records VALUES(?)", ["committed"])
                .unwrap();
            tx.put("rows", "a", b"v")?;
            Ok(())
        },
    );
    assert!(matches!(
        result,
        Err(CommandError::State(keywire::state::owned::Error::Store(
            StoreError::Indeterminate(_)
        )))
    ));
    assert!(matches!(
        state.update(|_| Ok(())),
        Err(keywire::state::owned::Error::Stopped)
    ));
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM records", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    state.close().unwrap();
}

#[test]
fn separate_custom_prefixes_have_independent_limits_and_no_default_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("prefixes.db");
    init(&path);
    let a = Store::new(
        &path,
        Options {
            prefix: "a_".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let b = Store::new(
        &path,
        Options {
            prefix: "b_".into(),
            limits: Limits {
                rows: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    for (store, id) in [(&a, "x"), (&a, "y"), (&b, "z")] {
        store
            .update(&mut |tx| {
                tx.put(
                    "c",
                    Row {
                        id: id.into(),
                        data: id.as_bytes().to_vec(),
                        ..Default::default()
                    },
                )?;
                Ok(())
            })
            .unwrap();
    }
    let rows_a = a.read_rows("c", 0, 10, 1024).unwrap().rows;
    let rows_b = b.read_rows("c", 0, 10, 1024).unwrap().rows;
    assert_eq!(rows_a.len(), 2);
    assert_eq!(rows_b.len(), 1);
    assert_eq!(rows_b[0].id, "z");
    assert!(
        b.update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "other".into(),
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .is_err()
    );
    let db = Connection::open(&path).unwrap();
    let defaults: u32 = db.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'keywire_state_%'", [], |row| row.get(0)).unwrap();
    assert_eq!(defaults, 0);
}

#[test]
fn row_reads_during_update_see_only_committed_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("read-during-update.db");
    init(&path);
    let store = open(&path);
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "a".into(),
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "b".into(),
                    ..Default::default()
                },
            )?;
            for _ in 0..3 {
                let rows = store.read_rows("c", 0, 10, 1024)?.rows;
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].id, "a");
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(store.read_rows("c", 0, 10, 1024).unwrap().rows.len(), 2);
}

#[test]
fn state_drop_updates_sqlite_usage_and_rollback_restores_it() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Access,
        limits::Limits as StateLimits,
        owned::{Error, OwnedState},
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state-drop.db");
    init(&path);
    let store = Arc::new(
        Store::new(
            &path,
            Options {
                limits: Limits {
                    collections: 2,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let limits = StateLimits::default();
    let mut prefix = Collection::owned("item/", Access::MEMBERS);
    prefix.prefix = true;
    let state = OwnedState::open(
        store.clone(),
        Declarations::new(vec![prefix], limits, 1).unwrap(),
        limits,
    )
    .unwrap();
    state
        .update(|tx| {
            for name in ["item/1", "item/2"] {
                tx.put(name, "a", &[0; 9])?;
                tx.put(name, "b", b"")?;
            }
            tx.delete("item/1", "b")
        })
        .unwrap();
    let result = state.update(|tx| {
        assert_eq!(
            tx.native()
                .unwrap()
                .downcast_mut::<Tx>()
                .unwrap()
                .usage()
                .unwrap()
                .used,
            Limits {
                rows: 4,
                bytes: 22,
                collections: 2
            }
        );
        tx.drop_collection("item/1")?;
        assert_eq!(
            tx.native()
                .unwrap()
                .downcast_mut::<Tx>()
                .unwrap()
                .usage()
                .unwrap()
                .used,
            Limits {
                rows: 2,
                bytes: 11,
                collections: 1
            }
        );
        Err::<(), _>(Error::Invalid)
    });
    assert!(result.is_err());
    assert_eq!(
        store.usage().unwrap().used,
        Limits {
            rows: 4,
            bytes: 22,
            collections: 2
        }
    );
    assert_eq!(state.read("item/1", 0, 10, 100).unwrap().rows.len(), 2);
    state
        .update(|tx| {
            tx.drop_collection("item/1")?;
            tx.put("item/3", "a", b"")?;
            assert_eq!(
                tx.native()
                    .unwrap()
                    .downcast_mut::<Tx>()
                    .unwrap()
                    .usage()
                    .unwrap()
                    .used,
                Limits {
                    rows: 3,
                    bytes: 12,
                    collections: 2
                }
            );
            Ok(())
        })
        .unwrap();
    for i in 0..20 {
        let name = format!("item/x{i}");
        state
            .update(|tx| {
                tx.drop_collection("item/3")?;
                tx.put(&name, "a", b"1")
            })
            .unwrap();
        state.update(|tx| tx.drop_collection(&name)).unwrap();
    }
    assert_eq!(
        store.usage().unwrap().used,
        Limits {
            rows: 2,
            bytes: 11,
            collections: 1
        }
    );
    let db = Connection::open(&path).unwrap();
    assert_eq!(
        db.query_row("SELECT count(*) FROM keywire_state_colls", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        1
    );
    state.close().unwrap();
}

#[tokio::test]
async fn sqlite_drop_floor_resets_old_cursor_after_reopen() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Access,
        limits::Limits as StateLimits,
        owned::OwnedState,
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state-drop-reopen.db");
    init(&path);
    let limits = StateLimits::default();
    let declarations = || {
        let mut prefix = Collection::owned("item/", Access::MEMBERS);
        prefix.prefix = true;
        Declarations::new(vec![prefix], limits, 1).unwrap()
    };
    let store = Arc::new(open(&path));
    let state = Arc::new(OwnedState::open(store, declarations(), limits).unwrap());
    state.update(|tx| tx.put("item/1", "a", b"1")).unwrap();
    let watch = state.watch("item/1", None).unwrap();
    let first = watch.next().await.unwrap();
    assert!(first.synced);
    watch.close();
    state.update(|tx| tx.drop_collection("item/1")).unwrap();
    state.close_async().await.unwrap();
    let state = Arc::new(OwnedState::open(Arc::new(open(&path)), declarations(), limits).unwrap());
    state.update(|tx| tx.put("item/1", "b", b"2")).unwrap();
    let watch = state.watch("item/1", Some(first.cursor)).unwrap();
    let batch = watch.next().await.unwrap();
    assert!(batch.reset);
    assert_eq!(batch.rows.len(), 1);
    assert_eq!(batch.rows[0].id, "b");
    watch.close();
    state.close_async().await.unwrap();
}

#[test]
fn command_seals_native_handle_before_recording_outcome() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Access,
        limits::Limits as StateLimits,
        owned::{
            OwnedState,
            commands::{Command, Commands},
        },
        store::{CommandKey, Outcome, OutcomeMeta, Page, Store as StoreTrait, StoreTx},
    };
    use std::{
        any::Any,
        sync::atomic::{AtomicBool, Ordering},
    };
    struct Observed {
        inner: Store,
        sealed_before_outcome: AtomicBool,
    }
    struct ObservedTx<'a> {
        inner: &'a mut dyn StoreTx,
        sealed_before_outcome: &'a AtomicBool,
    }
    impl StoreTx for ObservedTx<'_> {
        fn native(&mut self) -> Option<&mut dyn Any> {
            self.inner.native()
        }
        fn seal_native(&mut self) {
            self.inner.seal_native();
        }
        fn get(&mut self, c: &str, id: &str) -> Result<Option<Row>, StoreError> {
            self.inner.get(c, id)
        }
        fn put(&mut self, c: &str, row: Row) -> Result<u64, StoreError> {
            self.inner.put(c, row)
        }
        fn purge(&mut self, c: &str, id: &str) -> Result<(), StoreError> {
            self.inner.purge(c, id)
        }
        fn discard(&mut self, c: &str) -> Result<(), StoreError> {
            self.inner.discard(c)
        }
        fn drop_collection(&mut self, c: &str) -> Result<(), StoreError> {
            self.inner.drop_collection(c)
        }
        fn tombstones(&mut self, c: &str) -> Result<usize, StoreError> {
            self.inner.tombstones(c)
        }
        fn oldest_tombstone(&mut self, c: &str) -> Result<Option<String>, StoreError> {
            self.inner.oldest_tombstone(c)
        }
        fn outcome(&mut self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn put_outcome(&mut self, key: CommandKey, outcome: Outcome) -> Result<(), StoreError> {
            let tx = self
                .inner
                .native()
                .and_then(|n| n.downcast_mut::<Tx>())
                .expect("SQLite native handle");
            self.sealed_before_outcome.store(
                matches!(tx.usage(), Err(StoreError::TransactionDone)),
                Ordering::SeqCst,
            );
            self.inner.put_outcome(key, outcome)
        }
        fn outcomes(&mut self) -> Result<usize, StoreError> {
            self.inner.outcomes()
        }
        fn drop_outcomes(&mut self, before: u64, max: usize) -> Result<usize, StoreError> {
            self.inner.drop_outcomes(before, max)
        }
        fn drop_all_outcomes(&mut self) -> Result<(), StoreError> {
            self.inner.drop_all_outcomes()
        }
        fn outcome_meta(&mut self) -> Result<Option<OutcomeMeta>, StoreError> {
            self.inner.outcome_meta()
        }
        fn set_outcome_meta(&mut self, meta: OutcomeMeta) -> Result<(), StoreError> {
            self.inner.set_outcome_meta(meta)
        }
    }
    impl StoreTrait for Observed {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.inner.update(&mut |tx| {
                f(&mut ObservedTx {
                    inner: tx,
                    sealed_before_outcome: &self.sealed_before_outcome,
                })
            })
        }
        fn read_rows(
            &self,
            c: &str,
            after: u64,
            limit: usize,
            max: usize,
        ) -> Result<Page, StoreError> {
            self.inner.read_rows(c, after, limit, max)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("seal-order.db");
    init(&path);
    let store = Arc::new(Observed {
        inner: open(&path),
        sealed_before_outcome: AtomicBool::new(false),
    });
    let limits = StateLimits::default();
    let state = Arc::new(
        OwnedState::open(
            store.clone(),
            Declarations::new(vec![Collection::owned("rows", Access::MEMBERS)], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = Commands::open(state.clone()).unwrap();
    let key = CommandKey {
        peer: [3; 32],
        id: [4; 16],
    };
    let outcome = commands
        .execute(
            Command {
                key,
                name: "write",
                payload: b"",
                deadline: None,
            },
            |tx| {
                let native = tx.native().unwrap().downcast_mut::<Tx>().unwrap();
                native
                    .execute("CREATE TABLE records(id TEXT PRIMARY KEY)", [])
                    .unwrap();
                native
                    .execute("INSERT INTO records VALUES(?)", ["one"])
                    .unwrap();
                tx.put("rows", "one", b"value")?;
                Ok(())
            },
        )
        .unwrap();
    assert!(!outcome.rejected);
    assert!(store.sealed_before_outcome.load(Ordering::SeqCst));
    assert!(store.outcome(key).unwrap().is_some());
    assert_eq!(state.get("rows", "one").unwrap().unwrap().data, b"value");
    state.close().unwrap();
}
