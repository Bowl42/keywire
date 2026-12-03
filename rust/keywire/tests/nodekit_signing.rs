use keywire::{
    identity::{Domain, Signer},
    nodekit::{
        identity::MemoryIdentity,
        node::{Node, SelfInfo},
        renewal::{Config, Renewal},
    },
    roster::store::{Grant, GrantKind, MemoryStore},
    statement::Statement,
};
use std::sync::Arc;

#[test]
fn custom_domain_survives_reopening_and_refuses_other_domains() {
    let domain = Domain::new("example.alpha").unwrap();
    let ids = MemoryIdentity::default();
    let store = Arc::new(MemoryStore::default());
    let now = 1_800_000_000_000;
    let info = SelfInfo {
        name: "Owner".into(),
        meta: vec![],
    };
    let node = Node::open(&ids, store.clone(), &info, &domain, now).unwrap();
    assert!(node.identity.genesis(&domain));
    assert!(!node.identity.genesis(&Domain::default()));
    let reopened = Node::open(&ids, store.clone(), &info, &domain, now).unwrap();
    let cfg = reopened
        .network_config("example.test", &domain, Default::default())
        .unwrap();
    assert_eq!(cfg.domain.as_str(), domain.as_str());
    assert!(Node::open(&ids, store, &info, &Domain::default(), now).is_err());
}

#[test]
fn renewal_and_keep_preserve_member_signing_authority() {
    const DAY: i64 = 24 * 60 * 60 * 1000;
    let start = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            start,
        )
        .unwrap(),
    );
    let keys = [[1; 32], [2; 32]];
    let signers = [Signer::from_seed(&[70; 32]), Signer::from_seed(&[71; 32])];
    for i in 0..2 {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(keys[i].into());
        grant.raw_signing = Some(signers[i].public());
        grant.name = "member".into();
        grant.expires_ms = (start + if i == 0 { 20 * DAY } else { DAY / 24 }) as u64;
        grant.temporary = i == 1;
        node.roster
            .grant(&node.identity.signer(), &grant, start)
            .unwrap();
    }
    let renewal = Renewal::new(node.clone(), Config::default()).unwrap();
    assert!(renewal.keep(keys[1], start).unwrap());
    let later = start + 6 * DAY;
    assert!(renewal.renew(keys[0], later).unwrap());
    let state = node.roster.snapshot().unwrap();
    for i in 0..2 {
        let member = state
            .members(later)
            .into_iter()
            .find(|m| m.noise_key == keys[i])
            .unwrap();
        assert_eq!(member.signing_key, signers[i].public());
        assert!(member.expires_ms > (start + 20 * DAY) as u64);
        let statement = Statement::sign(
            &signers[i],
            &node.identity.network,
            "doc.approve",
            &[],
            Domain::default().as_str(),
        )
        .unwrap();
        assert_eq!(
            state
                .verify_statement(&statement, "doc.approve", later)
                .unwrap()
                .noise,
            keys[i]
        );
    }
}

#[test]
fn regular_member_renewal_preserves_fields_and_obeys_attempt_interval() {
    use std::time::Duration;

    const DAY: i64 = 24 * 60 * 60 * 1000;
    let start = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            start,
        )
        .unwrap(),
    );
    let key = [7; 32];
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.meta = vec![4];
    grant.expires_ms = (start + 30 * DAY) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, start)
        .unwrap();
    let renewal = Renewal::new(
        node.clone(),
        Config {
            renew_before: Duration::from_secs(30 * 24 * 60 * 60),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!renewal.renew(key, start).unwrap());
    let due = start + DAY;
    assert!(renewal.renew(key, due).unwrap());
    let snapshot = node.roster.snapshot().unwrap();
    let member = snapshot
        .members(due)
        .into_iter()
        .find(|m| m.noise_key == key)
        .unwrap();
    assert_eq!(member.expires_ms, (due + 30 * DAY) as u64);
    assert_eq!(member.name, "member");
    assert_eq!(member.meta, [4]);
    assert!(!member.temporary);
    assert!(!renewal.renew(key, due + DAY - 1).unwrap());
    assert!(renewal.renew(key, due + DAY).unwrap());
    assert!(!renewal.renew([8; 32], due + DAY).unwrap());
}

#[test]
fn temporary_member_renewal_obeys_the_due_boundary() {
    const HOUR: i64 = 60 * 60 * 1000;
    let start = 1_800_000_000_000;
    let node = Arc::new(
        Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: vec![],
            },
            &Domain::default(),
            start,
        )
        .unwrap(),
    );
    let key = [3; 32];
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "temporary".into();
    grant.expires_ms = (start + 24 * HOUR) as u64;
    grant.temporary = true;
    node.roster
        .grant(&node.identity.signer(), &grant, start)
        .unwrap();
    let renewal = Renewal::new(node.clone(), Config::default()).unwrap();
    assert!(!renewal.renew(key, start).unwrap());
    assert!(!renewal.renew(key, start + HOUR).unwrap());
    let later = start + 2 * HOUR;
    assert!(renewal.renew(key, later).unwrap());
    let member = node
        .roster
        .snapshot()
        .unwrap()
        .members(later)
        .into_iter()
        .find(|m| m.noise_key == key)
        .unwrap();
    assert!(member.temporary);
    assert_eq!(member.expires_ms, (later + 24 * HOUR) as u64);
    assert!(renewal.keep(key, later).unwrap());
    assert!(!renewal.keep(key, later).unwrap());
    let member = node
        .roster
        .snapshot()
        .unwrap()
        .members(later)
        .into_iter()
        .find(|m| m.noise_key == key)
        .unwrap();
    assert!(!member.temporary);
    assert_eq!(member.expires_ms, (later + 30 * 24 * HOUR) as u64);
}

#[test]
fn renewal_preserves_submillisecond_thresholds() {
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
    let key = [6; 32];
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 10) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Renewal::new(
        node,
        Config {
            lifetime: Duration::from_millis(10),
            renew_before: Duration::from_micros(10_500),
            every: Duration::from_micros(1500),
            temporary_every: Duration::from_micros(500),
        },
    )
    .unwrap();
    assert!(renewal.renew(key, now).unwrap());
    assert!(!renewal.renew(key, now + 1).unwrap());
    assert!(renewal.renew(key, now + 2).unwrap());
}

#[test]
fn failed_renewal_spends_the_attempt_interval() {
    use keywire::roster::store::{RosterStore, StoreError};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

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
    let key = [8; 32];
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 10_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let temporary_key = [9; 32];
    grant.noise = Some(temporary_key.into());
    grant.name = "temporary".into();
    grant.expires_ms = (now + 60_000) as u64;
    grant.temporary = true;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Renewal::new(
        node,
        Config {
            renew_before: Duration::from_secs(20),
            every: Duration::from_secs(2),
            ..Config::default()
        },
    )
    .unwrap();
    store.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        renewal.renew(key, now),
        Err(keywire::nodekit::renewal::Error::GrantAttempt(_))
    ));
    assert!(matches!(
        renewal.keep(temporary_key, now),
        Err(keywire::nodekit::renewal::Error::GrantAttempt(_))
    ));
    store.fail.store(false, Ordering::SeqCst);
    assert!(!renewal.renew(key, now + 1_999).unwrap());
    assert!(renewal.renew(key, now + 2_000).unwrap());
}

#[test]
fn renewal_retains_attempts_until_the_reference_prune_threshold() {
    use keywire::roster::store::{RosterStore, StoreError};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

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
    let keys = [[8; 32], [9; 32]];
    let mut grant = Grant::new(GrantKind::Member);
    grant.name = "member".into();
    grant.noise = Some(keys[0].into());
    grant.expires_ms = (now + 1_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    grant.noise = Some(keys[1].into());
    grant.expires_ms = (now + 3_600_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Renewal::new(
        node.clone(),
        Config {
            renew_before: Duration::from_secs(20),
            every: Duration::from_secs(3_600),
            ..Config::default()
        },
    )
    .unwrap();
    store.fail.store(true, Ordering::SeqCst);
    assert!(renewal.renew(keys[0], now).is_err());
    store.fail.store(false, Ordering::SeqCst);
    let later = now + 360_000;
    assert!(!renewal.renew(keys[1], later).unwrap());
    grant.noise = Some(keys[0].into());
    grant.expires_ms = (later + 1_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, later)
        .unwrap();
    assert!(!renewal.renew(keys[0], later).unwrap());
}

#[test]
fn renewal_and_keep_refuse_pre_epoch_clock() {
    use std::time::Duration;
    let now = 1_000;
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
    let mut grant = Grant::new(GrantKind::Member);
    grant.name = "member".into();
    grant.noise = Some([8; 32].into());
    grant.expires_ms = 10_000;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    grant.noise = Some([9; 32].into());
    grant.temporary = true;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Renewal::new(
        node,
        Config {
            renew_before: Duration::from_secs(20),
            ..Config::default()
        },
    )
    .unwrap();
    assert!(!renewal.renew([8; 32], -1).unwrap());
    assert!(!renewal.keep([9; 32], -1).unwrap());
    assert!(renewal.renew([8; 32], now).unwrap());
    assert!(renewal.keep([9; 32], now).unwrap());
}

#[tokio::test]
async fn renewal_run_only_renews_connected_members() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
    let keys = [[4; 32], [5; 32]];
    for key in keys {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(key.into());
        grant.name = "member".into();
        grant.expires_ms = (now + 2 * 60 * 60 * 1000) as u64;
        node.roster
            .grant(&node.identity.signer(), &grant, now)
            .unwrap();
    }
    let renewal = Arc::new(
        Renewal::new(
            node.clone(),
            Config {
                temporary_every: Duration::from_millis(20),
                ..Config::default()
            },
        )
        .unwrap(),
    );
    let task = tokio::spawn(async move {
        renewal
            .run(
                move |key| key == keys[0],
                |error| panic!("renewal failed: {error}"),
            )
            .await;
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let members = node.roster.snapshot().unwrap().members(now);
            if members
                .iter()
                .any(|m| m.noise_key == keys[0] && m.expires_ms > (now + 2 * 60 * 60 * 1000) as u64)
            {
                assert_eq!(
                    members
                        .iter()
                        .find(|m| m.noise_key == keys[1])
                        .unwrap()
                        .expires_ms,
                    (now + 2 * 60 * 60 * 1000) as u64
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn renewal_rechecks_time_after_the_connected_callback() {
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Duration;

    let now = 1_800_000_000_000i64;
    let key = [33; 32];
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
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 2_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Arc::new(
        Renewal::new(
            node.clone(),
            Config {
                temporary_every: Duration::from_millis(10),
                ..Config::default()
            },
        )
        .unwrap(),
    );
    let clock = Arc::new(AtomicI64::new(now));
    let checked = Arc::new(tokio::sync::Notify::new());
    let task = tokio::spawn({
        let clock = clock.clone();
        let checked = checked.clone();
        async move {
            let connected_clock = clock.clone();
            renewal
                .run_with_clock(
                    move |candidate| {
                        if candidate != key {
                            return false;
                        }
                        connected_clock.store(now + 3_000, Ordering::SeqCst);
                        checked.notify_one();
                        true
                    },
                    move || clock.load(Ordering::SeqCst),
                    |error| panic!("renewal failed: {error}"),
                )
                .await;
        }
    });
    tokio::time::timeout(Duration::from_secs(2), checked.notified())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    let member = node
        .roster
        .snapshot()
        .unwrap()
        .members(now)
        .into_iter()
        .find(|member| member.noise_key == key)
        .unwrap();
    assert_eq!(member.expires_ms, (now + 2_000) as u64);
    task.abort();
    let _ = task.await;
}

#[tokio::test(start_paused = true)]
async fn renewal_ticks_stay_on_schedule_after_delay() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some([8; 32].into());
    grant.name = "member".into();
    grant.expires_ms = (now + 60_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Arc::new(
        Renewal::new(
            node,
            Config {
                temporary_every: Duration::from_secs(10),
                ..Config::default()
            },
        )
        .unwrap(),
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let task = tokio::spawn(async move {
        renewal
            .run(
                move |_| {
                    count.fetch_add(1, Ordering::SeqCst);
                    false
                },
                |_| {},
            )
            .await;
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(35)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    task.abort();
}

#[tokio::test]
async fn renewal_run_uses_the_supplied_roster_clock() {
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
    let key = [17; 32];
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 2 * 60 * 60 * 1000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let renewal = Arc::new(
        Renewal::new(
            node.clone(),
            Config {
                temporary_every: Duration::from_millis(10),
                ..Config::default()
            },
        )
        .unwrap(),
    );
    let task = tokio::spawn(async move {
        renewal
            .run_with_clock(
                |candidate| candidate == key,
                || now,
                |error| panic!("{error}"),
            )
            .await;
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let member = node
                .roster
                .snapshot()
                .unwrap()
                .members(now)
                .into_iter()
                .find(|member| member.noise_key == key)
                .unwrap();
            if member.expires_ms != (now + 2 * 60 * 60 * 1000) as u64 {
                assert_eq!(member.expires_ms, (now + 30 * 24 * 60 * 60 * 1000) as u64);
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    task.abort();
}
