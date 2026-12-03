use keywire::{
    identity::Domain,
    nodekit::{
        identity::{Identity, IdentityStore, MemoryIdentity},
        node::{Error, Node, SelfInfo},
    },
    roster::store::{MemoryStore, RosterStore},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
#[test]
fn open_genesis_owner_and_restart() {
    use keywire::nodekit::{identity::IdentityFile, store::RosterFile};
    struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let mut suffix = [0; 16];
    getrandom::fill(&mut suffix).unwrap();
    let dir = TempDir(std::env::temp_dir().join(format!("keywire-node-{}", hex::encode(suffix))));
    std::fs::create_dir(&dir.0).unwrap();
    let identity_path = dir.0.join("identity.json");
    let roster_path = dir.0.join("roster.json");
    let ids = IdentityFile::new(&identity_path);
    let records = Arc::new(RosterFile::new(&roster_path));
    let info = SelfInfo {
        name: "desk".into(),
        meta: vec![1, 2],
    };
    let now = 1_800_000_000_000;
    assert!(matches!(
        Node::open(
            &ids,
            records.clone(),
            &SelfInfo {
                name: String::new(),
                meta: vec![],
            },
            &Domain::default(),
            now
        ),
        Err(Error::SelfInfo)
    ));
    assert!(ids.load().unwrap().is_none());
    let node = Node::open(&ids, records.clone(), &info, &Domain::default(), now).unwrap();
    assert!(node.is_owner(now).unwrap());
    let config = node
        .network_config(
            "example.test",
            &Domain::default(),
            keywire::Limits::default(),
        )
        .unwrap();
    assert_eq!(config.handshake.network, node.identity.network);
    assert_eq!(
        config.handshake.keypair.public(),
        node.identity.keypair.public()
    );
    let snapshot = node.roster.snapshot().unwrap();
    assert_eq!(snapshot.records().len(), 2);
    assert_eq!(snapshot.owners()[0].name, "desk");
    assert_eq!(snapshot.owners()[0].meta, [1, 2]);
    let key = node.identity.keypair.public();
    let reopened = Node::open(
        &IdentityFile::new(&identity_path),
        Arc::new(RosterFile::new(&roster_path)),
        &SelfInfo {
            name: "".into(),
            meta: vec![],
        },
        &Domain::default(),
        now,
    )
    .unwrap();
    assert_eq!(reopened.identity.keypair.public(), key);
    assert_eq!(
        reopened.identity.keypair.private(),
        node.identity.keypair.private()
    );
    assert_eq!(reopened.identity.network, node.identity.network);
    assert_eq!(
        reopened.identity.signer().public(),
        node.identity.signer().public()
    );
    assert_eq!(reopened.roster.snapshot().unwrap().records().len(), 2);
    let wrong = MemoryIdentity::default();
    let other = Identity::generate(&Domain::default()).unwrap();
    wrong.save(&other).unwrap();
    assert!(matches!(
        Node::open(&wrong, records, &info, &Domain::default(), now),
        Err(Error::Roster(_)) | Err(Error::NotOwner)
    ));
}

#[test]
fn joined_identity_with_missing_roster_does_not_start_a_new_network() {
    let domain = Domain::default();
    let original = Identity::generate(&domain).unwrap();
    let joined = Identity::from_private([7; 32], [8; 32], original.network);
    assert!(!joined.genesis(&domain));
    let ids = MemoryIdentity::default();
    ids.save(&joined).unwrap();
    let records = Arc::new(MemoryStore::default());
    assert!(
        Node::open(
            &ids,
            records.clone(),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![]
            },
            &domain,
            1_800_000_000_000,
        )
        .is_err()
    );
    assert!(records.load().unwrap().is_empty());
    let saved = ids.load().unwrap().unwrap();
    assert_eq!(saved.network, joined.network);
    assert_eq!(saved.keypair.public(), joined.keypair.public());
}
#[test]
fn invalid_initial_self_does_not_persist_identity() {
    let ids = MemoryIdentity::default();
    let roster: Arc<dyn RosterStore> = Arc::new(MemoryStore::default());
    let result = Node::open(
        &ids,
        roster,
        &SelfInfo {
            name: " bad".into(),
            meta: vec![],
        },
        &Domain::default(),
        1_800_000_000_000,
    );
    assert!(matches!(result, Err(Error::SelfInfo)));
    assert!(ids.load().unwrap().is_none());
}

#[test]
fn publisher_validates_and_flushes_latest_record_once() {
    use keywire::nodekit::publisher::{Publisher, Record};
    use std::time::Duration;
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let now = 1_800_000_000_000;
    let info = SelfInfo {
        name: "desk".into(),
        meta: vec![],
    };
    let node = Arc::new(Node::open(&ids, records, &info, &Domain::default(), now).unwrap());
    let publisher = Publisher::new(node.clone(), Duration::ZERO, Duration::ZERO);
    let invalid = Record {
        info: info.clone(),
        endpoints: vec!["bad".into()],
        relays: vec![],
    };
    assert!(publisher.set(invalid).is_err());
    let desired = Record {
        info: SelfInfo {
            name: "other".into(),
            meta: vec![7],
        },
        endpoints: vec!["ws://node.example".into()],
        relays: vec!["wss://relay.example".into()],
    };
    publisher.set(desired.clone()).unwrap();
    publisher.flush(now + 1).unwrap();
    let snapshot = node.roster.snapshot().unwrap();
    let owner = &snapshot.owners()[0];
    assert_eq!(owner.name, desired.info.name);
    assert_eq!(owner.meta, desired.info.meta);
    assert_eq!(owner.endpoints, desired.endpoints);
    assert_eq!(owner.relays, desired.relays);
    let prior = snapshot.records();
    publisher.flush(now + 2).unwrap();
    assert_eq!(node.roster.snapshot().unwrap().records(), prior);
}

#[tokio::test(start_paused = true)]
async fn publisher_reports_failed_save_and_retries_after_a_later_change() {
    use keywire::{
        nodekit::publisher::{Publisher, Record},
        roster::store::StoreError,
    };
    use std::{
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        time::Duration,
    };

    #[derive(Debug, Default)]
    struct FailingStore {
        inner: MemoryStore,
        fail: AtomicBool,
    }
    impl RosterStore for FailingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            self.inner.load()
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(StoreError::Failure("injected failure".into()));
            }
            self.inner.save(records)
        }
    }

    let now = 1_800_000_000_000;
    let store = Arc::new(FailingStore::default());
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            store.clone(),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let publisher = Arc::new(Publisher::new(
        node.clone(),
        Duration::from_secs(1),
        Duration::from_secs(1),
    ));
    let failures = Arc::new(AtomicUsize::new(0));
    let runner = publisher.clone();
    let reported = failures.clone();
    let task = tokio::spawn(async move {
        runner
            .run_with_clock(
                || now + 1,
                |_| {
                    reported.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
    });
    tokio::task::yield_now().await;
    let desired = Record {
        info: SelfInfo {
            name: "changed".into(),
            meta: vec![1],
        },
        endpoints: Vec::new(),
        relays: Vec::new(),
    };
    store.fail.store(true, Ordering::SeqCst);
    publisher.set(desired.clone()).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    assert_eq!(node.roster.snapshot().unwrap().owners()[0].name, "owner");

    store.fail.store(false, Ordering::SeqCst);
    publisher.set(desired).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    let snapshot = node.roster.snapshot().unwrap();
    assert_eq!(snapshot.owners()[0].name, "changed");
    assert_eq!(snapshot.owners()[0].meta, [1]);
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    task.abort();
}

#[test]
fn publisher_refuses_every_invalid_record_without_changing_the_pending_record() {
    use keywire::nodekit::publisher::{Publisher, Record};
    use std::time::Duration;
    let now = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let publisher = Publisher::new(node.clone(), Duration::ZERO, Duration::ZERO);
    let valid = Record {
        info: SelfInfo {
            name: "owner".into(),
            meta: vec![1],
        },
        endpoints: vec!["ws://a.example".into()],
        relays: vec!["wss://relay.example".into()],
    };
    publisher.set(valid.clone()).unwrap();
    let mut invalid = Vec::new();
    let mut record = valid.clone();
    record.info.name.clear();
    invalid.push(record);
    let mut record = valid.clone();
    record.info.meta = vec![0; 257];
    invalid.push(record);
    let mut record = valid.clone();
    record.endpoints = vec!["http://a.example".into()];
    invalid.push(record);
    let mut record = valid.clone();
    record.endpoints = vec!["ws://a.example".into(); 2];
    invalid.push(record);
    let mut record = valid.clone();
    record.endpoints = (0..7).map(|i| format!("ws://n{i}.example")).collect();
    invalid.push(record);
    let mut record = valid.clone();
    record.relays = (0..3).map(|i| format!("wss://n{i}.example")).collect();
    invalid.push(record);
    let mut record = valid.clone();
    record.relays = vec!["wss://relay.example".into(); 2];
    invalid.push(record);
    for record in invalid {
        assert!(publisher.set(record).is_err());
    }
    publisher.flush(now + 1).unwrap();
    let state = node.roster.snapshot().unwrap();
    let owner = &state.owners()[0];
    assert_eq!(owner.name, valid.info.name);
    assert_eq!(owner.meta, valid.info.meta);
    assert_eq!(owner.endpoints, valid.endpoints);
    assert_eq!(owner.relays, valid.relays);
}

#[test]
fn renewal_reissues_due_members_and_keeps_temporary_members() {
    use keywire::{
        nodekit::renewal::{Config, Renewal},
        roster::store::{Grant, GrantKind},
    };
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let now = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &ids,
            records,
            &SelfInfo {
                name: "desk".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let key = [8; 32];
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 100_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Renewal::new(node.clone(), Config::default()).unwrap();
    assert!(renewal.renew(key, now + 1).unwrap());
    assert!(!renewal.renew(key, now + 2).unwrap());
    let members = node.roster.snapshot().unwrap().members(now + 1);
    assert!(members[0].expires_ms > (now + 100_000) as u64);
    let temp = [9; 32];
    grant.noise = Some(temp.into());
    grant.expires_ms = (now + 80_000_000) as u64;
    grant.temporary = true;
    node.roster
        .grant(&node.identity.signer(), &grant, now + 3)
        .unwrap();
    assert!(renewal.keep(temp, now + 4).unwrap());
    assert!(
        !node
            .roster
            .snapshot()
            .unwrap()
            .members(now + 4)
            .into_iter()
            .find(|m| m.noise_key == temp)
            .unwrap()
            .temporary
    );
}

#[tokio::test]
async fn publisher_debounces_and_throttles_updates() {
    use keywire::nodekit::publisher::{Publisher, Record};
    use std::time::Duration;
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let current = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let node = Arc::new(
        Node::open(
            &ids,
            records,
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            current,
        )
        .unwrap(),
    );
    let publisher = Arc::new(Publisher::new(
        node.clone(),
        Duration::from_millis(30),
        Duration::from_millis(100),
    ));
    let runner = publisher.clone();
    let task = tokio::spawn(async move {
        runner.run(|e| panic!("publisher failed: {e}")).await;
    });
    let record = |endpoint: &str| Record {
        info: SelfInfo {
            name: "owner".into(),
            meta: vec![7],
        },
        endpoints: vec![endpoint.into()],
        relays: vec!["wss://relay.example".into()],
    };
    publisher.set(record("ws://a.example")).unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(
        node.roster.snapshot().unwrap().owners()[0]
            .endpoints
            .is_empty()
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while node.roster.snapshot().unwrap().owners()[0].endpoints != ["ws://a.example"] {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    publisher.set(record("ws://b.example")).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        node.roster.snapshot().unwrap().owners()[0].endpoints,
        ["ws://a.example"]
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while node.roster.snapshot().unwrap().owners()[0].endpoints != ["ws://b.example"] {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    publisher.set(record("ws://c.example")).unwrap();
    publisher.flush(current + 10).unwrap();
    assert_eq!(
        node.roster.snapshot().unwrap().owners()[0].endpoints,
        ["ws://c.example"]
    );
    let count = node.roster.snapshot().unwrap().records().len();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(node.roster.snapshot().unwrap().records().len(), count);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn publisher_obeys_debounce_and_throttle_boundaries() {
    use keywire::nodekit::publisher::{DEFAULT_DEBOUNCE, DEFAULT_THROTTLE, Publisher, Record};
    use std::time::Duration;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let publisher = Arc::new(Publisher::new(node.clone(), Duration::ZERO, Duration::ZERO));
    let runner = publisher.clone();
    let task = tokio::spawn(async move { runner.run(|error| panic!("{error}")).await });
    tokio::task::yield_now().await;
    let record = |endpoint: &str| Record {
        info: SelfInfo {
            name: "owner".into(),
            meta: vec![7],
        },
        endpoints: vec![endpoint.into()],
        relays: vec!["wss://relay.example".into()],
    };
    let endpoints = || {
        node.roster.snapshot().unwrap().owners()[0]
            .endpoints
            .clone()
    };
    publisher.set(record("ws://a.example")).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(DEFAULT_DEBOUNCE - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(endpoints().is_empty());
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(endpoints(), ["ws://a.example"]);
    let snapshot = node.roster.snapshot().unwrap();
    let owner = &snapshot.owners()[0];
    assert_eq!(owner.meta, [7]);
    assert_eq!(owner.relays, ["wss://relay.example"]);

    publisher.set(record("ws://b.example")).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(DEFAULT_THROTTLE - Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(endpoints(), ["ws://a.example"]);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(endpoints(), ["ws://b.example"]);

    publisher.set(record("ws://c.example")).unwrap();
    publisher.flush(now + 1).unwrap();
    assert_eq!(endpoints(), ["ws://c.example"]);
    let records = node.roster.snapshot().unwrap().records();
    tokio::task::yield_now().await;
    tokio::time::advance(DEFAULT_THROTTLE).await;
    tokio::task::yield_now().await;
    assert_eq!(node.roster.snapshot().unwrap().records(), records);
    task.abort();
}

#[tokio::test]
async fn publisher_run_uses_the_supplied_roster_clock() {
    use keywire::nodekit::publisher::{Publisher, Record};
    use std::time::Duration;
    let now = 1_800_000_000_000i64;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let publisher = Arc::new(Publisher::new(
        node.clone(),
        Duration::from_millis(10),
        Duration::from_millis(10),
    ));
    let runner = publisher.clone();
    let task = tokio::spawn(async move {
        runner
            .run_with_clock(|| now + 5_000, |error| panic!("{error}"))
            .await;
    });
    publisher
        .set(Record {
            info: SelfInfo {
                name: "updated".into(),
                meta: vec![],
            },
            endpoints: vec![],
            relays: vec![],
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snapshot = node.roster.snapshot().unwrap();
            if snapshot.owners()[0].name == "updated" {
                let seq = snapshot
                    .digests()
                    .iter()
                    .find(|digest| digest.signer == node.identity.signer().public())
                    .unwrap()
                    .max_seq;
                assert_eq!(seq, (now + 5_000) as u64);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn publisher_wake_is_consumed_once_across_runners_and_restarts() {
    use keywire::nodekit::publisher::{Publisher, Record};
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };

    let now = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let publisher = Arc::new(Publisher::new(
        node,
        Duration::from_secs(1),
        Duration::from_secs(1),
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let spawn = || {
        let publisher = publisher.clone();
        let calls = calls.clone();
        tokio::spawn(async move {
            publisher
                .run_with_clock(
                    || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        now + 1
                    },
                    |error| panic!("{error}"),
                )
                .await;
        })
    };
    let first = spawn();
    let second = spawn();
    tokio::task::yield_now().await;
    let record = Record {
        info: SelfInfo {
            name: "changed".into(),
            meta: vec![],
        },
        endpoints: vec![],
        relays: vec![],
    };
    publisher.set(record.clone()).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    first.abort();
    second.abort();
    let _ = first.await;
    let _ = second.await;

    let restarted = spawn();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    publisher.set(record).unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    restarted.abort();
}

#[tokio::test]
async fn publisher_failure_callback_can_update_the_record() {
    use keywire::nodekit::publisher::{Publisher, Record};
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::Duration,
    };

    let now = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            now,
        )
        .unwrap(),
    );
    let publisher = Arc::new(Publisher::new(
        node,
        Duration::from_millis(1),
        Duration::MAX,
    ));
    let record = Record {
        info: SelfInfo {
            name: "changed".into(),
            meta: vec![],
        },
        endpoints: vec![],
        relays: vec![],
    };
    publisher.set(record.clone()).unwrap();
    publisher.flush(now + 1).unwrap();
    let completed = Arc::new(AtomicBool::new(false));
    let observed = completed.clone();
    let callback_publisher = publisher.clone();
    tokio::time::timeout(
        Duration::from_secs(3),
        publisher.run_with_clock(
            || now + 2,
            move |_| {
                let (sender, receiver) = mpsc::sync_channel(1);
                let publisher = callback_publisher.clone();
                let record = record.clone();
                std::thread::spawn(move || {
                    let _ = sender.send(publisher.set(record));
                });
                observed.store(
                    matches!(receiver.recv_timeout(Duration::from_secs(1)), Ok(Ok(()))),
                    Ordering::SeqCst,
                );
            },
        ),
    )
    .await
    .unwrap();
    assert!(completed.load(Ordering::SeqCst));
}
