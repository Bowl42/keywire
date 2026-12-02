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
