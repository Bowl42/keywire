use keywire::state::{
    collections::{Collection, Declarations},
    config::Access,
    limits::Limits,
    owned::{
        OwnedState,
        commands::{Command, Commands, Error, HandlerError, Status},
    },
    store::{CommandKey, MemLimits, MemStore},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

fn setup(limits: Limits) -> Arc<OwnedState> {
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    Arc::new(OwnedState::open(store, declarations, limits).unwrap())
}
fn key(id: u8) -> CommandKey {
    CommandKey {
        peer: [1; 32],
        id: [id; 16],
    }
}
fn command(id: u8) -> Command<'static> {
    Command {
        key: key(id),
        name: "change",
        payload: b"body",
        deadline: None,
    }
}

#[test]
fn command_replay_conflict_and_atomic_rejection() {
    let state = setup(Limits::default());
    let commands = Commands::open(state.clone()).unwrap();
    let calls = AtomicUsize::new(0);
    let first = commands
        .execute(command(1), |tx| {
            calls.fetch_add(1, Ordering::SeqCst);
            tx.put("items", "a", b"one")?;
            Ok(())
        })
        .unwrap();
    assert!(!first.rejected);
    assert_eq!(
        commands
            .execute(command(1), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .unwrap(),
        first
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(matches!(
        commands.execute(
            Command {
                payload: b"different",
                ..command(1)
            },
            |_| Ok(())
        ),
        Err(Error::Conflict)
    ));
    let rejected = commands
        .execute(command(2), |tx| {
            tx.put("items", "a", b"discard")?;
            Err(HandlerError::Rejected {
                code: "refused".into(),
                message: "no".into(),
            })
        })
        .unwrap();
    assert!(rejected.rejected);
    assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"one");
    assert_eq!(
        commands
            .execute(command(2), |_| panic!("rejection must be replayed"))
            .unwrap(),
        rejected
    );
    assert!(matches!(commands.status(key(2)).unwrap(), Status::Recorded(out) if out == rejected));
    assert_eq!(commands.status(key(3)).unwrap(), Status::Unknown);
}

#[test]
fn failure_and_invalid_rejection_do_not_record() {
    let state = setup(Limits::default());
    let commands = Commands::open(state.clone()).unwrap();
    assert!(matches!(
        commands.execute(command(1), |tx| {
            tx.put("items", "a", b"discard")?;
            Err(HandlerError::Failed(keywire::state::owned::Error::Invalid))
        }),
        Err(Error::Handler(_))
    ));
    assert!(matches!(
        commands.execute(command(1), |_| Err(HandlerError::Rejected {
            code: "BAD".into(),
            message: String::new()
        })),
        Err(Error::InvalidRejection)
    ));
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
    assert!(state.get("items", "a").unwrap().is_none());
    assert!(commands.execute(command(1), |_| Ok(())).is_ok());
}

#[test]
fn outcome_capacity_and_reopening_preserve_outcomes() {
    let state = setup(Limits {
        max_outcomes: 1,
        ..Default::default()
    });
    let commands = Commands::open(state.clone()).unwrap();
    assert!(matches!(
        Commands::open(state.clone()),
        Err(Error::AlreadyOpen)
    ));
    let epoch = commands.epoch();
    let outcome = commands.execute(command(1), |_| Ok(())).unwrap();
    assert!(matches!(
        commands.execute(command(2), |_| panic!("full outcome store ran the handler")),
        Err(Error::Busy)
    ));
    drop(commands);
    let commands = Commands::open(state).unwrap();
    assert_eq!(commands.epoch(), epoch);
    assert_eq!(
        commands
            .execute(command(1), |_| panic!("outcome lost"))
            .unwrap(),
        outcome
    );
}

#[test]
fn waiting_duplicate_timeout_is_unknown_and_other_keys_are_bounded() {
    let state = setup(Limits {
        commanding: 1,
        ..Default::default()
    });
    let commands = Arc::new(Commands::open(state).unwrap());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let worker = {
        let commands = commands.clone();
        std::thread::spawn(move || {
            commands.execute(command(1), |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
        })
    };
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        commands.status(key(1)).unwrap(),
        Status::Pending { .. }
    ));
    assert!(matches!(
        commands.execute(command(2), |_| Ok(())),
        Err(Error::Busy)
    ));
    assert!(matches!(
        commands.execute(
            Command {
                deadline: Some(Instant::now() + Duration::from_millis(20)),
                ..command(1)
            },
            |_| Ok(())
        ),
        Err(Error::TimeoutUnknown)
    ));
    assert!(matches!(
        commands.execute(
            Command {
                payload: b"different",
                ..command(1)
            },
            |_| Ok(())
        ),
        Err(Error::Conflict)
    ));
    release_tx.send(()).unwrap();
    assert!(worker.join().unwrap().is_ok());
}

#[test]
fn deadline_before_handler_is_safe_but_success_after_deadline_commits() {
    let state = setup(Limits::default());
    let commands = Commands::open(state.clone()).unwrap();
    assert!(matches!(
        commands.execute(
            Command {
                deadline: Some(Instant::now()),
                ..command(1)
            },
            |_| panic!("handler started")
        ),
        Err(Error::Timeout)
    ));
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
    let outcome = commands
        .execute(
            Command {
                deadline: Some(Instant::now() + Duration::from_millis(10)),
                ..command(1)
            },
            |tx| {
                std::thread::sleep(Duration::from_millis(30));
                tx.put("items", "a", b"committed")?;
                Ok(())
            },
        )
        .unwrap();
    assert!(!outcome.rejected);
    assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
}

#[test]
fn expired_outcomes_make_room_and_reopen_with_shorter_retention_clears_them() {
    use keywire::state::store::{Outcome, OutcomeMeta, Store};
    let limits = Limits {
        max_outcomes: 1,
        outcome_age: Duration::from_secs(3600),
        ..Default::default()
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    let epoch = [4; 16];
    store
        .update(&mut |tx| {
            tx.set_outcome_meta(OutcomeMeta {
                epoch,
                store_epoch: state.epoch(),
                clock: 3_600_001,
                age_ms: 3_600_000,
            })?;
            tx.put_outcome(
                key(1),
                Outcome {
                    name: "change".into(),
                    digest: [8; 32],
                    at: 0,
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let commands = Commands::open(state.clone()).unwrap();
    assert_eq!(commands.epoch(), epoch);
    assert!(commands.execute(command(2), |_| Ok(())).is_ok());
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
    drop(commands);
    store
        .update(&mut |tx| {
            let mut meta = tx.outcome_meta()?.unwrap();
            meta.age_ms = 7_200_000;
            tx.set_outcome_meta(meta)
        })
        .unwrap();
    let commands = Commands::open(state).unwrap();
    assert_ne!(commands.epoch(), epoch);
    assert_eq!(commands.status(key(2)).unwrap(), Status::Unknown);
}

#[test]
fn a_handler_failure_after_deadline_is_a_known_timeout() {
    let state = setup(Limits::default());
    let commands = Commands::open(state).unwrap();
    let result = commands.execute(
        Command {
            deadline: Some(Instant::now() + Duration::from_millis(10)),
            ..command(1)
        },
        |_| {
            std::thread::sleep(Duration::from_millis(30));
            Err(HandlerError::Failed(keywire::state::owned::Error::Invalid))
        },
    );
    assert!(matches!(result, Err(Error::Timeout)));
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
}

#[test]
fn duplicate_waits_and_retries_after_an_unrecorded_failure() {
    let state = setup(Limits::default());
    let commands = Arc::new(Commands::open(state).unwrap());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let first = {
        let commands = commands.clone();
        std::thread::spawn(move || {
            commands.execute(command(1), |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Err(HandlerError::Failed(keywire::state::owned::Error::Invalid))
            })
        })
    };
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = {
        let commands = commands.clone();
        std::thread::spawn(move || {
            commands.execute(command(1), |tx| {
                tx.put("items", "b", b"retry")?;
                Ok(())
            })
        })
    };
    release_tx.send(()).unwrap();
    assert!(matches!(first.join().unwrap(), Err(Error::Handler(_))));
    assert!(!second.join().unwrap().unwrap().rejected);
    assert!(matches!(
        commands.status(key(1)).unwrap(),
        Status::Recorded(_)
    ));
}

#[test]
fn command_keys_are_scoped_to_peer() {
    let state = setup(Limits::default());
    let commands = Commands::open(state).unwrap();
    let calls = AtomicUsize::new(0);
    commands
        .execute(command(1), |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    let other = Command {
        key: CommandKey {
            peer: [2; 32],
            id: [1; 16],
        },
        ..command(1)
    };
    commands
        .execute(other, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn invalid_name_and_oversized_payload_are_refused_before_handler() {
    let state = setup(Limits {
        max_payload: 2,
        ..Default::default()
    });
    let commands = Commands::open(state).unwrap();
    let call = || panic!("invalid command ran");
    assert!(matches!(
        commands.execute(
            Command {
                name: "",
                payload: b"",
                ..command(1)
            },
            |_| call()
        ),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        commands.execute(command(1), |_| call()),
        Err(Error::Invalid)
    ));
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
}

#[test]
fn outcome_expiration_is_not_rolled_back_by_a_rejected_command() {
    use keywire::state::store::{Outcome, OutcomeMeta, Store};
    let limits = Limits {
        max_outcomes: 1,
        outcome_age: Duration::from_secs(3600),
        ..Default::default()
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    store
        .update(&mut |tx| {
            tx.set_outcome_meta(OutcomeMeta {
                epoch: [4; 16],
                store_epoch: state.epoch(),
                clock: 3_600_001,
                age_ms: 3_600_000,
            })?;
            tx.put_outcome(
                key(1),
                Outcome {
                    name: "change".into(),
                    digest: [8; 32],
                    at: 0,
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let commands = Commands::open(state).unwrap();
    let calls = AtomicUsize::new(0);
    let rejected = commands
        .execute(command(2), |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Err(HandlerError::Rejected {
                code: "no".into(),
                message: "refused".into(),
            })
        })
        .unwrap();
    assert!(rejected.rejected);
    assert_eq!(
        commands
            .execute(command(2), |_| panic!("replayed rejection ran again"))
            .unwrap(),
        rejected
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
    assert!(
        matches!(commands.status(key(2)).unwrap(), Status::Recorded(outcome) if outcome == rejected)
    );
    assert!(matches!(
        commands.execute(command(3), |_| Ok(())),
        Err(Error::Busy)
    ));
}

#[test]
fn failed_commits_release_command_outcome_reservations() {
    use keywire::state::store::{Outcome, Page, Store, StoreError, StoreTx};
    use std::sync::atomic::AtomicBool;

    struct FailingCommit {
        inner: MemStore,
        fail_next: AtomicBool,
    }
    impl Store for FailingCommit {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.inner.update(&mut |tx| {
                f(tx)?;
                if self.fail_next.swap(false, Ordering::SeqCst) {
                    return Err(StoreError::Backend("injected commit failure".into()));
                }
                Ok(())
            })
        }
        fn read_rows(
            &self,
            collection: &str,
            after: u64,
            limit: usize,
            max_bytes: usize,
        ) -> Result<Page, StoreError> {
            self.inner.read_rows(collection, after, limit, max_bytes)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<Outcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }

    let store = Arc::new(FailingCommit {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        fail_next: AtomicBool::new(false),
    });
    let limits = Limits {
        max_outcomes: 1,
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    let commands = Commands::open(state.clone()).unwrap();

    let result = commands.execute(command(1), |tx| {
        tx.put("items", "first", b"discard")?;
        store.fail_next.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
    assert!(state.get("items", "first").unwrap().is_none());

    let result = commands.execute(command(2), |tx| {
        tx.put("items", "second", b"discard")?;
        store.fail_next.store(true, Ordering::SeqCst);
        Err(HandlerError::Rejected {
            code: "refused".into(),
            message: "no".into(),
        })
    });
    assert!(result.is_err());
    assert_eq!(commands.status(key(2)).unwrap(), Status::Unknown);
    assert!(state.get("items", "second").unwrap().is_none());

    let outcome = commands.execute(command(3), |_| Ok(())).unwrap();
    assert!(!outcome.rejected);
    assert!(matches!(
        commands.status(key(3)).unwrap(),
        Status::Recorded(_)
    ));
}

#[test]
fn concurrent_duplicate_receives_recorded_rejection() {
    let commands = Arc::new(Commands::open(setup(Limits::default())).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let first = {
        let commands = commands.clone();
        let calls = calls.clone();
        std::thread::spawn(move || {
            commands.execute(command(1), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                entered_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                Err(HandlerError::Rejected {
                    code: "refused".into(),
                    message: "no".into(),
                })
            })
        })
    };
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let (started_tx, started_rx) = mpsc::channel();
    let second = {
        let commands = commands.clone();
        let calls = calls.clone();
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            commands.execute(command(1), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        })
    };
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    release_tx.send(()).unwrap();
    let first = first.join().unwrap().unwrap();
    let second = second.join().unwrap().unwrap();
    assert!(first.rejected);
    assert_eq!(first, second);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn restored_store_epoch_discards_outcomes_but_keeps_clock_progress() {
    use keywire::state::store::Store;

    let limits = Limits::default();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    let commands = Commands::open(state.clone()).unwrap();
    let previous_epoch = commands.epoch();
    commands.execute(command(1), |_| Ok(())).unwrap();
    drop(commands);

    // Simulate restoring a store whose saved outcome metadata belongs to
    // another store epoch, while preserving its saved monotonic clock.
    store
        .update(&mut |tx| {
            let mut meta = tx.outcome_meta()?.unwrap();
            meta.store_epoch = [42; 16];
            meta.clock = 5_400_000;
            tx.set_outcome_meta(meta)
        })
        .unwrap();
    let commands = Commands::open(state).unwrap();
    assert_ne!(commands.epoch(), previous_epoch);
    assert_eq!(commands.status(key(1)).unwrap(), Status::Unknown);
    commands.execute(command(1), |_| Ok(())).unwrap();
    let Status::Recorded(outcome) = commands.status(key(1)).unwrap() else {
        panic!("new outcome was not recorded");
    };
    assert!(outcome.at >= 5_400_000);
}

#[test]
fn outcome_retention_uses_monotonic_time_not_shared_wall_clock() {
    use std::sync::atomic::AtomicI64;

    let limits = Limits {
        max_outcomes: 1,
        ..Default::default()
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let wall = Arc::new(AtomicI64::new(1_000));
    let clock = wall.clone();
    let state = Arc::new(
        OwnedState::open_with_clock(store, declarations, limits, move || {
            clock.load(Ordering::SeqCst)
        })
        .unwrap(),
    );
    let commands = Commands::open(state).unwrap();
    let calls = AtomicUsize::new(0);
    let first = commands
        .execute(command(1), |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    wall.store(365 * 24 * 60 * 60 * 1_000, Ordering::SeqCst);
    assert!(matches!(
        commands.execute(command(2), |_| Ok(())),
        Err(Error::Busy)
    ));
    assert_eq!(
        commands
            .execute(command(1), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .unwrap(),
        first
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn outcome_clock_resumes_and_longer_retention_keeps_epoch_and_replay() {
    use keywire::state::store::Store;

    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let limits = Limits::default();
    let declarations = |limits| {
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap()
    };
    let state = Arc::new(OwnedState::open(store.clone(), declarations(limits), limits).unwrap());
    let commands = Commands::open(state).unwrap();
    let epoch = commands.epoch();
    let original = commands.execute(command(1), |_| Ok(())).unwrap();
    drop(commands);
    store
        .update(&mut |tx| {
            let mut meta = tx.outcome_meta()?.unwrap();
            meta.clock = 5_400_000;
            tx.set_outcome_meta(meta)
        })
        .unwrap();

    let longer = Limits {
        outcome_age: Duration::from_secs(8 * 24 * 60 * 60),
        ..limits
    };
    let state = Arc::new(OwnedState::open(store, declarations(longer), longer).unwrap());
    let commands = Commands::open(state).unwrap();
    assert_eq!(commands.epoch(), epoch);
    assert_eq!(
        commands
            .execute(command(1), |_| panic!("replay ran"))
            .unwrap(),
        original
    );
    let next = commands.execute(command(2), |_| Ok(())).unwrap();
    assert!(next.at >= 5_400_000);
}

#[test]
fn expired_outcomes_make_room_and_original_command_runs_again() {
    use keywire::state::store::{Outcome, OutcomeMeta, Store};
    let limits = Limits {
        max_outcomes: 2,
        outcome_age: Duration::from_secs(3600),
        ..Default::default()
    };
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    store
        .update(&mut |tx| {
            tx.set_outcome_meta(OutcomeMeta {
                epoch: [4; 16],
                store_epoch: state.epoch(),
                clock: 3_600_001,
                age_ms: 3_600_000,
            })?;
            for id in [1, 2] {
                tx.put_outcome(
                    key(id),
                    Outcome {
                        name: "change".into(),
                        digest: [8; 32],
                        at: 0,
                        ..Default::default()
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    let commands = Commands::open(state).unwrap();
    let calls = AtomicUsize::new(0);
    commands
        .execute(command(3), |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    commands
        .execute(command(1), |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(matches!(
        commands.status(key(1)).unwrap(),
        Status::Recorded(_)
    ));
}
