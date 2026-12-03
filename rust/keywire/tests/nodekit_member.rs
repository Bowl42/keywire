use keywire::{
    identity::Domain,
    nodekit::{
        identity::{Identity, IdentityStore, MemoryIdentity},
        member::{Error, Member, Standing},
        node::{Node, SelfInfo},
    },
    roster::store::{Grant, GrantKind, MemoryStore},
};
use std::{sync::Arc, time::Duration};
#[test]
fn member_open_standing_and_revocation() {
    assert_eq!(Standing::Ok.to_string(), "ok");
    assert_eq!(Standing::Expired.to_string(), "expired");
    assert_eq!(Standing::Revoked.to_string(), "revoked");
    let now = 1_800_000_000_000;
    let domain = Domain::default();
    let owners = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let node = Node::open(
        &owners,
        records.clone(),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &domain,
        now,
    )
    .unwrap();
    let members = MemoryIdentity::default();
    assert!(matches!(
        Member::open(&members, records.clone(), &domain, now),
        Err(Error::Missing)
    ));
    assert!(matches!(
        Member::open(&owners, records.clone(), &domain, now),
        Err(Error::Owner)
    ));
    let identity = Identity::from_private([7; 32], [8; 32], node.identity.network);
    let key = identity.keypair.public();
    members.save(&identity).unwrap();
    let member = Member::open(&members, records.clone(), &domain, now).unwrap();
    assert_eq!(
        member.status(now, Duration::ZERO).unwrap().standing,
        Standing::Expired
    );
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 100_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now + 1)
        .unwrap();
    let member = Member::open(&members, records.clone(), &domain, now + 2).unwrap();
    let status = member.status(now + 2, Duration::ZERO).unwrap();
    assert_eq!(status.standing, Standing::Ok);
    assert!(status.lapsing);
    assert!(
        member
            .status(now + 99_999, Duration::from_micros(1500))
            .unwrap()
            .lapsing
    );
    assert!(
        !member
            .status(now + 99_999, Duration::from_millis(1))
            .unwrap()
            .lapsing
    );
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(key.into());
    node.roster
        .grant(&node.identity.signer(), &revoke, now + 3)
        .unwrap();
    let member = Member::open(&members, records, &domain, now + 4).unwrap();
    assert_eq!(
        member.status(now + 4, Duration::ZERO).unwrap().standing,
        Standing::Revoked
    );
}

#[tokio::test]
async fn standing_watch_reports_renewal_then_revocation() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::mpsc;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let domain = Domain::default();
    let records = Arc::new(MemoryStore::default());
    let owner = Node::open(
        &MemoryIdentity::default(),
        records.clone(),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &domain,
        now,
    )
    .unwrap();
    let identity = Identity::from_private([7; 32], [8; 32], owner.identity.network);
    let key = identity.keypair.public();
    let ids = MemoryIdentity::default();
    ids.save(&identity).unwrap();
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 2 * 60 * 60 * 1000) as u64;
    owner
        .roster
        .grant(&owner.identity.signer(), &grant, now)
        .unwrap();
    let member = Arc::new(Member::open(&ids, records, &domain, now).unwrap());
    let (tx, mut statuses) = mpsc::channel(8);
    let watched = member.clone();
    let watcher = tokio::spawn(async move {
        watched
            .watch(Duration::ZERO, Duration::from_millis(10), move |status| {
                let _ = tx.try_send(status);
            })
            .await
    });
    let first = tokio::time::timeout(Duration::from_secs(2), statuses.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.standing, Standing::Ok);
    assert!(first.lapsing);
    grant.expires_ms = (now + 30 * 24 * 60 * 60 * 1000) as u64;
    owner
        .roster
        .grant(&owner.identity.signer(), &grant, now + 1)
        .unwrap();
    member
        .roster
        .apply(&owner.roster.snapshot().unwrap().records(), now + 1)
        .unwrap();
    let renewed = tokio::time::timeout(Duration::from_secs(2), statuses.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renewed.standing, Standing::Ok);
    assert!(!renewed.lapsing);
    assert_eq!(renewed.expires_ms, Some(grant.expires_ms));
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(key.into());
    owner
        .roster
        .grant(&owner.identity.signer(), &revoke, now + 2)
        .unwrap();
    member
        .roster
        .apply(&owner.roster.snapshot().unwrap().records(), now + 2)
        .unwrap();
    let revoked = tokio::time::timeout(Duration::from_secs(2), statuses.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(revoked.standing, Standing::Revoked);
    assert_eq!(revoked.expires_ms, None);
    watcher.abort();
    let _ = watcher.await;
    assert!(matches!(
        member.watch(Duration::ZERO, Duration::MAX, |_| {}).await,
        Err(Error::Timing)
    ));
}

#[tokio::test]
async fn standing_watch_uses_the_caller_clock_for_lapsing_and_expiry() {
    use std::sync::atomic::{AtomicI64, Ordering};
    use tokio::sync::mpsc;

    let now = 1_800_000_000_000i64;
    let domain = Domain::default();
    let records = Arc::new(MemoryStore::default());
    let owner = Node::open(
        &MemoryIdentity::default(),
        records.clone(),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &domain,
        now,
    )
    .unwrap();
    let identity = Identity::from_private([7; 32], [8; 32], owner.identity.network);
    let ids = MemoryIdentity::default();
    ids.save(&identity).unwrap();
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(identity.keypair.public().into());
    grant.name = "member".into();
    grant.expires_ms = (now + 1_000) as u64;
    owner
        .roster
        .grant(&owner.identity.signer(), &grant, now)
        .unwrap();
    let member = Arc::new(Member::open(&ids, records, &domain, now).unwrap());
    let instant = Arc::new(AtomicI64::new(now));
    let (tx, mut statuses) = mpsc::channel(4);
    let watched = member.clone();
    let clock = instant.clone();
    let task = tokio::spawn(async move {
        watched
            .watch_with_clock(
                Duration::from_millis(100),
                Duration::from_millis(10),
                move || clock.load(Ordering::SeqCst),
                move |status| {
                    let _ = tx.try_send(status);
                },
            )
            .await
    });
    async fn receive(
        statuses: &mut mpsc::Receiver<keywire::nodekit::member::Status>,
    ) -> keywire::nodekit::member::Status {
        tokio::time::timeout(Duration::from_secs(2), statuses.recv())
            .await
            .unwrap()
            .unwrap()
    }
    let first = receive(&mut statuses).await;
    assert_eq!(first.standing, Standing::Ok);
    assert!(!first.lapsing);
    instant.store(now + 950, Ordering::SeqCst);
    let lapsing = receive(&mut statuses).await;
    assert_eq!(lapsing.standing, Standing::Ok);
    assert!(lapsing.lapsing);
    let grace = member
        .status(now + 1_001, Duration::from_millis(100))
        .unwrap();
    assert_eq!(grace.standing, Standing::Ok);
    assert!(grace.lapsing);
    instant.store(now + 1_000 + 5 * 60 * 1_000 + 1, Ordering::SeqCst);
    let expired = receive(&mut statuses).await;
    assert_eq!(expired.standing, Standing::Expired);
    assert_eq!(expired.expires_ms, None);
    task.abort();
    let _ = task.await;
    let separate = member
        .status_with_clocks(now, now + 2_000, Duration::from_millis(100))
        .unwrap();
    assert_eq!(separate.standing, Standing::Ok);
    assert!(separate.lapsing);
    let (tx, mut statuses) = mpsc::channel(2);
    let watched = member.clone();
    let task = tokio::spawn(async move {
        watched
            .watch_with_clocks(
                Duration::from_millis(100),
                Duration::from_secs(1),
                move || now,
                move || now + 2_000,
                move |status| {
                    let _ = tx.try_send(status);
                },
            )
            .await
    });
    let separate = receive(&mut statuses).await;
    assert_eq!(separate.standing, Standing::Ok);
    assert!(separate.lapsing);
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn network_admission_uses_supplied_clock_as_it_advances() {
    use keywire::{network::Network, roster::state::Role};
    use std::sync::atomic::{AtomicI64, Ordering};

    let now = 1_800_000_000_000;
    let domain = Domain::default();
    let node = Node::open(
        &MemoryIdentity::default(),
        Arc::new(MemoryStore::default()),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &domain,
        now,
    )
    .unwrap();
    let member = Identity::from_private([7; 32], [8; 32], node.identity.network);
    let key = member.keypair.public();
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 1_000) as u64;
    node.roster
        .grant(&node.identity.signer(), &grant, now)
        .unwrap();
    let config = node
        .network_config("example.test", &domain, Default::default())
        .unwrap();
    let time = Arc::new(AtomicI64::new(now));
    let clock = time.clone();
    let network =
        Network::new_with_clock(config, Arc::new(move || clock.load(Ordering::SeqCst))).unwrap();
    assert_eq!(network.admitted(key).unwrap(), (Role::Owner, Role::Member));
    time.store(now + 301_001, Ordering::SeqCst);
    assert!(matches!(
        network.admitted(key),
        Err(keywire::network::Error::NotAdmitted)
    ));
    network.close();
}

#[tokio::test]
async fn standing_watch_only_reads_lapsing_clock_for_an_admitted_member() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    let now = 1_800_000_000_000i64;
    let domain = Domain::default();
    let records = Arc::new(MemoryStore::default());
    let owner = Node::open(
        &MemoryIdentity::default(),
        records.clone(),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &domain,
        now,
    )
    .unwrap();
    let identity = Identity::from_private([7; 32], [8; 32], owner.identity.network);
    let key = identity.keypair.public();
    let ids = MemoryIdentity::default();
    ids.save(&identity).unwrap();
    let member = Arc::new(Member::open(&ids, records, &domain, now).unwrap());
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let watched = member.clone();
    let (tx, mut statuses) = mpsc::channel(4);
    let task = tokio::spawn(async move {
        watched
            .watch_with_clocks(
                Duration::ZERO,
                Duration::from_secs(3600),
                || now,
                || {
                    count.fetch_add(1, Ordering::SeqCst);
                    now
                },
                move |status| {
                    let _ = tx.try_send(status);
                },
            )
            .await
    });
    async fn receive(
        rx: &mut mpsc::Receiver<keywire::nodekit::member::Status>,
    ) -> keywire::nodekit::member::Status {
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap()
    }
    assert_eq!(receive(&mut statuses).await.standing, Standing::Expired);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(key.into());
    grant.name = "member".into();
    grant.expires_ms = (now + 100_000) as u64;
    owner
        .roster
        .grant(&owner.identity.signer(), &grant, now + 1)
        .unwrap();
    member
        .roster
        .apply(&owner.roster.snapshot().unwrap().records(), now + 1)
        .unwrap();
    assert_eq!(receive(&mut statuses).await.standing, Standing::Ok);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(key.into());
    owner
        .roster
        .grant(&owner.identity.signer(), &revoke, now + 2)
        .unwrap();
    member
        .roster
        .apply(&owner.roster.snapshot().unwrap().records(), now + 2)
        .unwrap();
    assert_eq!(receive(&mut statuses).await.standing, Standing::Revoked);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    task.abort();
    let _ = task.await;
}
