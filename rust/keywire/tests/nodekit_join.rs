use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::Domain,
    limits::Limits,
    network::{Config, Network, pair::Service},
    nodekit::{
        identity::{IdentityFile, IdentityStore, MemoryIdentity},
        join::{self, Options},
        member::Standing,
        node::{Node, SelfInfo},
        store::RosterFile,
    },
    pair_connection::Approval,
    roster::{
        state::State,
        store::{self, MemoryStore, Roster, RosterStore},
    },
    roster_sync::{Backend, SessionConfig},
    roster_sync_trigger::{Coordinator, TriggerConfig},
};
use std::{
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut suffix = [0; 16];
        getrandom::fill(&mut suffix).unwrap();
        let path = std::env::temp_dir().join(format!("keywire-join-{}", hex::encode(suffix)));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
struct HostBackend(Arc<Roster>);
impl Backend for HostBackend {
    fn snapshot(&self) -> Result<State, store::Error> {
        self.0.snapshot()
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), store::Error> {
        self.0.apply(records, now())?;
        Ok(())
    }
}
async fn host() -> (Node, Network, Coordinator<HostBackend>, String) {
    let ids = MemoryIdentity::default();
    let roster = Arc::new(MemoryStore::default());
    let node = Node::open(
        &ids,
        roster,
        &SelfInfo {
            name: "host".into(),
            meta: vec![],
        },
        &Domain::default(),
        now(),
    )
    .unwrap();
    let config = Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: node.identity.network,
            keypair: node.identity.keypair.clone(),
            features: 1,
            timeout: std::time::Duration::from_secs(10),
            loopback: None,
        },
        host_secret: None,
        domain: Domain::default(),
        roster: node.roster.clone(),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let network = Network::new(config).unwrap();
    let backend = Arc::new(HostBackend(node.roster.clone()));
    let coordinator = Coordinator::new(
        node.roster.clone(),
        backend,
        node.identity.keypair.public(),
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    coordinator.bind(&network).unwrap();
    network.set_pairing(Some(Service {
        signer: Arc::new(node.identity.signer()),
        invites: Arc::new(Vec::new),
        approve: Arc::new(|_| {
            Box::pin(async {
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
        knocks: true,
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let serving = network.clone();
    tokio::spawn(async move {
        let _ = serving.listen(listener).await;
    });
    (node, network, coordinator, url)
}
fn options(host: &Node, url: String, name: &str) -> Options {
    Options {
        app: "example.test".into(),
        domain: Domain::default(),
        url,
        remote: host.identity.keypair.public(),
        network: host.identity.network,
        node: [0; 16],
        secret: None,
        data: vec![1, 2],
        info: SelfInfo {
            name: name.into(),
            meta: vec![],
        },
        signing: true,
        limits: Limits::default(),
        force: false,
        now_ms: now(),
    }
}
#[tokio::test]
async fn joins_member_and_owner_and_retains_roster() {
    let (host, network, _coordinator, url) = host().await;
    let dir = TempDir::new();
    let identity_path = dir.0.join("identity.json");
    let roster_path = dir.0.join("roster.json");
    let ids = IdentityFile::new(&identity_path);
    let store = Arc::new(RosterFile::new(&roster_path));
    assert!(matches!(
        keywire::nodekit::member::Member::open(&ids, store.clone(), &Domain::default(), now()),
        Err(keywire::nodekit::member::Error::Missing)
    ));
    let member = join::member(
        &ids,
        store.clone(),
        &options(&host, url.clone(), "device"),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(
        member
            .status(now(), std::time::Duration::ZERO)
            .unwrap()
            .standing,
        Standing::Ok
    );
    assert!(ids.load().unwrap().is_some());
    assert!(!store.load().unwrap().is_empty());
    let reopened_ids = IdentityFile::new(&identity_path);
    let reopened = keywire::nodekit::member::Member::open(
        &reopened_ids,
        Arc::new(RosterFile::new(&roster_path)),
        &Domain::default(),
        now(),
    )
    .unwrap();
    let key = member.identity.keypair.public();
    assert_eq!(reopened.identity.keypair.public(), key);
    assert_eq!(
        reopened.identity.keypair.private(),
        member.identity.keypair.private()
    );
    assert_eq!(reopened.identity.network, member.identity.network);
    assert_eq!(
        reopened.identity.signer().public(),
        member.identity.signer().public()
    );
    let status = reopened.status(now(), std::time::Duration::ZERO).unwrap();
    assert_eq!(status.standing, Standing::Ok);
    assert!(status.expires_ms.unwrap() > (now() + 29 * 24 * 60 * 60 * 1000) as u64);
    assert!(
        !reopened
            .roster
            .snapshot()
            .unwrap()
            .credentials(&key, now())
            .is_empty()
    );
    assert_eq!(
        host.roster.snapshot().unwrap().admit(&key, now()),
        Some((keywire::roster::state::Role::Member, "device"))
    );
    assert!(
        Node::open(
            &ids,
            store.clone(),
            &SelfInfo {
                name: "member".into(),
                meta: vec![]
            },
            &Domain::default(),
            now()
        )
        .is_err()
    );
    let owner_ids = MemoryIdentity::default();
    let owner_store = Arc::new(MemoryStore::default());
    let mut owner_opts = options(&host, url, "other");
    owner_opts.info.meta = vec![3];
    let joined =
        join::owner_with_clock(&owner_ids, owner_store, &owner_opts, Arc::new(now), |_| {})
            .await
            .unwrap();
    assert!(joined.is_owner(now()).unwrap());
    assert!(
        joined
            .roster
            .snapshot()
            .unwrap()
            .owners()
            .iter()
            .any(|owner| owner.name == "other" && owner.meta == [3])
    );
    network.close();
}

#[tokio::test]
async fn invited_owner_pairing_is_recorded_spent_and_reopens() {
    use keywire::{nodekit::invites::Invites, noise::Pattern, pair_connection::Pairing};
    use std::{
        sync::Mutex,
        time::{Duration, Instant},
    };

    let dir = TempDir::new();
    let (host, network, _coordinator, url) = host().await;
    let invites = Arc::new(Invites::default());
    let (invite, _) = invites.open(Duration::from_secs(60)).unwrap();
    let received: Arc<Mutex<Option<Pairing>>> = Arc::new(Mutex::new(None));
    let snapshot = invites.clone();
    let spend = invites.clone();
    let capture = received.clone();
    network.set_pairing(Some(Service {
        signer: Arc::new(host.identity.signer()),
        invites: Arc::new(move || snapshot.list(Instant::now()).unwrap()),
        approve: Arc::new(move |pairing| {
            let spend = spend.clone();
            let capture = capture.clone();
            Box::pin(async move {
                *capture.lock().unwrap() = Some(pairing.clone());
                Approval {
                    allow: spend.use_invite(pairing.invite, Instant::now()).unwrap(),
                    ..Default::default()
                }
            })
        }),
        knocks: false,
    }));
    let mut opts = options(&host, url, "joining owner");
    opts.secret = Some(invite.secret);
    opts.data = b"synthetic data".to_vec();
    opts.info.meta = vec![3];
    let identity_path = dir.0.join("identity.json");
    let roster_path = dir.0.join("roster.json");
    let ids = IdentityFile::new(&identity_path);
    let records = Arc::new(RosterFile::new(&roster_path));
    let mut displayed = None;
    let joined = join::owner(&ids, records.clone(), &opts, |code| {
        displayed = Some(code.to_owned())
    })
    .await
    .unwrap();
    let pairing = received.lock().unwrap().take().unwrap();
    assert_eq!(Some(pairing.code), displayed);
    assert_eq!(pairing.pattern, Pattern::Pair);
    assert_eq!(pairing.key, joined.identity.keypair.public());
    assert_eq!(pairing.request.kind, 2);
    assert_eq!(pairing.request.name, "joining owner");
    assert_eq!(pairing.request.data.as_ref(), b"synthetic data");
    assert!(invites.list(Instant::now()).unwrap().is_empty());
    assert!(!joined.identity.genesis(&Domain::default()));
    assert_eq!(joined.identity.network, host.identity.network);
    let reopened_ids = IdentityFile::new(&identity_path);
    let reopened = Node::open(
        &reopened_ids,
        Arc::new(RosterFile::new(&roster_path)),
        &SelfInfo {
            name: String::new(),
            meta: vec![],
        },
        &Domain::default(),
        now(),
    )
    .unwrap();
    assert_eq!(
        reopened.identity.keypair.public(),
        joined.identity.keypair.public()
    );
    assert_eq!(
        reopened.identity.keypair.private(),
        joined.identity.keypair.private()
    );
    assert_eq!(reopened.identity.network, joined.identity.network);
    assert_eq!(
        reopened.identity.signer().public(),
        joined.identity.signer().public()
    );
    assert!(
        reopened
            .roster
            .snapshot()
            .unwrap()
            .owners()
            .iter()
            .any(|owner| owner.noise_key == joined.identity.keypair.public()
                && owner.name == "joining owner"
                && owner.meta == [3])
    );
    let identity_before = std::fs::read(&identity_path).unwrap();
    let roster_before = std::fs::read(&roster_path).unwrap();
    assert!(matches!(
        join::owner(&ids, records, &opts, |_| {}).await,
        Err(join::Error::Held)
    ));
    assert_eq!(std::fs::read(&identity_path).unwrap(), identity_before);
    assert_eq!(std::fs::read(&roster_path).unwrap(), roster_before);
    assert_eq!(
        ids.load().unwrap().unwrap().keypair.public(),
        joined.identity.keypair.public()
    );
    network.close();
}

#[tokio::test]
async fn join_uses_the_current_clock_after_pairing_and_does_not_save_expired_members() {
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
    let (host, network, _coordinator, url) = host().await;
    let ids = MemoryIdentity::default();
    let store = Arc::new(MemoryStore::default());
    let instant = Arc::new(AtomicI64::new(now()));
    let calls = Arc::new(AtomicUsize::new(0));
    let clock = {
        let instant = instant.clone();
        let calls = calls.clone();
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            instant.load(Ordering::SeqCst)
        })
    };
    let later = instant.clone();
    let result = join::member_with_clock(
        &ids,
        store.clone(),
        &options(&host, url, "future member"),
        clock,
        move |_| {
            later.fetch_add(10 * 365 * 24 * 60 * 60 * 1000, Ordering::SeqCst);
        },
    )
    .await;
    assert!(matches!(result, Err(join::Error::NotAdmitted)));
    assert!(instant.load(Ordering::SeqCst) > now() + 365 * 24 * 60 * 60 * 1000);
    assert!(calls.load(Ordering::SeqCst) >= 2);
    assert!(ids.load().unwrap().is_none());
    assert!(store.load().unwrap().is_empty());
    network.close();
}

#[tokio::test]
async fn member_expiring_during_persistence_remains_a_successful_join() {
    use keywire::nodekit::identity::{Error, Identity};
    use std::sync::atomic::{AtomicI64, Ordering};
    #[derive(Debug)]
    struct AdvanceOnSave {
        identity: MemoryIdentity,
        instant: Arc<AtomicI64>,
    }
    impl IdentityStore for AdvanceOnSave {
        fn load(&self) -> Result<Option<Identity>, Error> {
            self.identity.load()
        }
        fn save(&self, identity: &Identity) -> Result<(), Error> {
            self.identity.save(identity)?;
            self.instant
                .fetch_add(10 * 365 * 24 * 60 * 60 * 1000, Ordering::SeqCst);
            Ok(())
        }
    }
    let (host, network, _coordinator, url) = host().await;
    let instant = Arc::new(AtomicI64::new(now()));
    let ids = AdvanceOnSave {
        identity: MemoryIdentity::default(),
        instant: instant.clone(),
    };
    let store = Arc::new(MemoryStore::default());
    let clock = {
        let instant = instant.clone();
        Arc::new(move || instant.load(Ordering::SeqCst))
    };
    let member = join::member_with_clock(
        &ids,
        store.clone(),
        &options(&host, url, "saved member"),
        clock,
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(
        member
            .status(instant.load(Ordering::SeqCst), std::time::Duration::ZERO)
            .unwrap()
            .standing,
        Standing::Expired
    );
    assert!(ids.load().unwrap().is_some());
    assert!(!store.load().unwrap().is_empty());
    network.close();
}

#[tokio::test]
async fn oversized_join_data_is_refused_after_endpoint_validation_and_dial() {
    let (host, network, _coordinator, url) = host().await;
    let mut opts = options(&host, "http://node.example".into(), "device");
    opts.data = vec![7; 1024 * 1024];
    assert!(matches!(
        join::owner(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &opts,
            |_| {}
        )
        .await,
        Err(join::Error::Network(keywire::network::Error::Configuration))
    ));
    opts.url = url;
    let ids = MemoryIdentity::default();
    let store = Arc::new(MemoryStore::default());
    assert!(matches!(
        join::owner(&ids, store.clone(), &opts, |_| {}).await,
        Err(join::Error::Network(keywire::network::Error::Pairing(
            keywire::pair_connection::Error::Request(_)
        )))
    ));
    assert!(ids.load().unwrap().is_none());
    assert!(store.load().unwrap().is_empty());
    network.close();
}

#[tokio::test]
async fn invalid_join_is_refused_before_consulting_the_clock() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (host, network, _coordinator, url) = host().await;
    let mut opts = options(&host, url, "invalid");
    opts.info.name.clear();
    let calls = Arc::new(AtomicUsize::new(0));
    let clock = {
        let calls = calls.clone();
        Arc::new(move || {
            calls.fetch_add(1, Ordering::SeqCst);
            now()
        })
    };
    assert!(matches!(
        join::owner_with_clock(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &opts,
            clock,
            |_| {}
        )
        .await,
        Err(join::Error::Invalid)
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    network.close();
}

#[tokio::test]
async fn member_statements_require_the_joined_signing_key() {
    let (host, network, _coordinator, url) = host().await;
    for signing in [true, false] {
        let mut opts = options(&host, url.clone(), "signing device");
        opts.signing = signing;
        let member = join::member(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &opts,
            |_| {},
        )
        .await
        .unwrap();
        let statement = member.sign_statement("doc.approve", b"v1").unwrap();
        let checked =
            host.roster
                .snapshot()
                .unwrap()
                .verify_statement(&statement, "doc.approve", now());
        if signing {
            assert_eq!(checked.unwrap().noise, member.identity.keypair.public());
        } else {
            assert!(checked.is_err());
        }
    }
    network.close();
}
#[tokio::test]
async fn refuses_held_network_and_invalid_member_metadata_without_writes() {
    let ids = MemoryIdentity::default();
    let store = Arc::new(MemoryStore::default());
    let original = Node::open(
        &ids,
        store.clone(),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &Domain::default(),
        now(),
    )
    .unwrap();
    let other_key = keywire::identity::Keypair::from_private([9; 32]);
    let mut grant = store::Grant::new(store::GrantKind::Member);
    grant.noise = Some(other_key.public().into());
    grant.name = "other".into();
    grant.expires_ms = (now() + 60_000) as u64;
    original
        .roster
        .grant(&original.identity.signer(), &grant, now())
        .unwrap();
    let original_records = store.load().unwrap();
    let mut opts = options(&original, "ws://127.0.0.1:1".into(), "new");
    assert!(matches!(
        join::member(&ids, store.clone(), &opts, |_| {}).await,
        Err(join::Error::Held)
    ));
    assert_eq!(store.load().unwrap(), original_records);
    opts.info.meta.push(1);
    assert!(matches!(
        join::member(&ids, store.clone(), &opts, |_| {}).await,
        Err(join::Error::Invalid)
    ));
    assert_eq!(store.load().unwrap(), original_records);
}

#[tokio::test]
async fn identity_save_failure_restores_old_roster() {
    use keywire::nodekit::identity::{self, Identity};
    #[derive(Debug)]
    struct Failing;
    impl IdentityStore for Failing {
        fn load(&self) -> Result<Option<Identity>, identity::Error> {
            Ok(None)
        }
        fn save(&self, _: &Identity) -> Result<(), identity::Error> {
            Err(identity::Error::Poisoned)
        }
    }
    let (host, network, _coordinator, url) = host().await;
    let store = Arc::new(MemoryStore::default());
    let previous = vec![None, Some(Vec::new()), Some(vec![1, 2, 3])];
    store.save_optional_records(&previous).unwrap();
    let mut join_options = options(&host, url, "device");
    join_options.force = true;
    let result = join::member(&Failing, store.clone(), &join_options, |_| {}).await;
    assert!(matches!(result, Err(join::Error::Identity(_))));
    assert_eq!(store.load_optional_records().unwrap(), Some(previous));
    network.close();
}

#[tokio::test]
async fn one_invite_admits_only_one_concurrent_join() {
    use keywire::{nodekit::invites::Invites, noise::Pattern};
    use std::time::{Duration, Instant};

    let (host, network, _coordinator, url) = host().await;
    let invitations = Arc::new(Invites::default());
    let (invite, _) = invitations.open(Duration::from_secs(60)).unwrap();
    let snapshot = invitations.clone();
    let spend = invitations.clone();
    network.set_pairing(Some(Service {
        signer: Arc::new(host.identity.signer()),
        invites: Arc::new(move || snapshot.list(Instant::now()).unwrap()),
        approve: Arc::new(move |pairing| {
            let spend = spend.clone();
            Box::pin(async move {
                Approval {
                    allow: pairing.pattern == Pattern::Pair
                        && spend.use_invite(pairing.invite, Instant::now()).unwrap(),
                    temporary: true,
                    ..Default::default()
                }
            })
        }),
        knocks: false,
    }));
    let mut first = options(&host, url.clone(), "first");
    first.secret = Some(invite.secret);
    let mut second = options(&host, url, "second");
    second.secret = Some(invite.secret);
    let first_ids = MemoryIdentity::default();
    let second_ids = MemoryIdentity::default();
    let first_store = Arc::new(MemoryStore::default());
    let second_store = Arc::new(MemoryStore::default());
    let (a, b) = tokio::join!(
        join::member(&first_ids, first_store, &first, |_| {}),
        join::member(&second_ids, second_store, &second, |_| {})
    );
    assert_ne!(a.is_ok(), b.is_ok());
    assert!(invitations.list(Instant::now()).unwrap().is_empty());
    network.close();
}

#[tokio::test]
async fn refused_invitation_preserves_stores_and_remains_open() {
    use keywire::nodekit::invites::Invites;
    use std::time::{Duration, Instant};

    let (host, network, _coordinator, url) = host().await;
    let invites = Arc::new(Invites::default());
    let (invite, _) = invites.open(Duration::from_secs(60)).unwrap();
    let snapshot = invites.clone();
    network.set_pairing(Some(Service {
        signer: Arc::new(host.identity.signer()),
        invites: Arc::new(move || snapshot.list(Instant::now()).unwrap()),
        approve: Arc::new(|_| Box::pin(async { Approval::default() })),
        knocks: false,
    }));
    let mut opts = options(&host, url, "refused owner");
    opts.secret = Some(invite.secret);
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    assert!(
        join::owner(&ids, records.clone(), &opts, |_| {})
            .await
            .is_err()
    );
    assert!(ids.load().unwrap().is_none());
    assert!(records.load().unwrap().is_empty());
    assert_eq!(invites.list(Instant::now()).unwrap().len(), 1);
    network.close();
}

#[tokio::test]
async fn forced_join_replaces_a_held_network() {
    let (host, network, _coordinator, url) = host().await;
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let old = Node::open(
        &ids,
        records.clone(),
        &SelfInfo {
            name: "old owner".into(),
            meta: vec![],
        },
        &Domain::default(),
        now(),
    )
    .unwrap();
    let other_key = keywire::identity::Keypair::from_private([9; 32]);
    let mut grant = store::Grant::new(store::GrantKind::Member);
    grant.noise = Some(other_key.public().into());
    grant.name = "other".into();
    grant.expires_ms = (now() + 60_000) as u64;
    old.roster
        .grant(&old.identity.signer(), &grant, now())
        .unwrap();
    let mut opts = options(&host, url, "new owner");
    assert!(matches!(
        join::owner(&ids, records.clone(), &opts, |_| {}).await,
        Err(join::Error::Held)
    ));
    opts.force = true;
    let joined = join::owner(&ids, records.clone(), &opts, |_| {})
        .await
        .unwrap();
    assert_eq!(joined.identity.network, host.identity.network);
    assert_ne!(joined.identity.network, old.identity.network);
    assert_eq!(ids.load().unwrap().unwrap().network, host.identity.network);
    assert!(
        Node::open(&ids, records, &opts.info, &opts.domain, now())
            .unwrap()
            .is_owner(now())
            .unwrap()
    );
    network.close();
}

#[tokio::test]
async fn owner_knock_is_refused_during_cooldown_then_accepted() {
    use keywire::nodekit::{knock_gate::KnockGate, pairings::Pairings};
    use std::time::Duration;

    let (host, network, _coordinator, url) = host().await;
    let gate = Arc::new(KnockGate::new(Duration::from_secs(2)));
    let pending = Pairings::default();
    let mut changes = pending.watch();
    let approver = pending.clone();
    network.set_pairing(Some(Service {
        signer: Arc::new(host.identity.signer()),
        invites: Arc::new(Vec::new),
        approve: Arc::new(move |pairing| {
            let gate = gate.clone();
            let approver = approver.clone();
            Box::pin(async move {
                gate.approve(pairing, |pairing| async move {
                    approver.approve(pairing, None).await
                })
                .await
            })
        }),
        knocks: true,
    }));
    let opts = options(&host, url, "knocking owner");
    let first_ids = MemoryIdentity::default();
    let first_store = Arc::new(MemoryStore::default());
    let first = join::owner(&first_ids, first_store, &opts, |_| {});
    let answer = async {
        tokio::time::timeout(Duration::from_secs(5), changes.changed())
            .await
            .unwrap()
            .unwrap();
        let requests = pending.list().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(pending.answer(requests[0].id, false).unwrap());
    };
    let (result, ()) = tokio::join!(first, answer);
    assert!(result.is_err());
    assert!(first_ids.load().unwrap().is_none());
    assert!(
        join::owner(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &opts,
            |_| {}
        )
        .await
        .is_err()
    );
    assert!(pending.list().unwrap().is_empty());
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let _ = changes.borrow_and_update();
    let answer = async {
        tokio::time::timeout(Duration::from_secs(5), changes.changed())
            .await
            .unwrap()
            .unwrap();
        let requests = pending.list().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(pending.answer(requests[0].id, true).unwrap());
    };
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let (joined, ()) = tokio::join!(join::owner(&ids, records, &opts, |_| {}), answer);
    assert!(joined.unwrap().is_owner(now()).unwrap());
    network.close();
}

#[tokio::test]
async fn joins_member_and_owner_through_relay() {
    use keywire::{
        identity::Keypair,
        pairing::Invite,
        relay::{
            http::{self, Host},
            network::{Client, ClientConfig, PairingService},
            pair::responder,
            server::{Config as RelayConfig, Relay},
        },
    };
    use std::{sync::RwLock, time::Duration};
    let (host, network, _coordinator, _) = host().await;
    let relay = Relay::new(RelayConfig::new(Keypair::from_private([33; 32]))).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = Host::new(relay.clone(), http::Config::default()).unwrap();
    let server_task = tokio::spawn(async move {
        let _ = server.serve(listener).await;
    });
    let invite = Invite {
        id: [45; 16],
        secret: [46; 32],
    };
    let service = PairingService {
        responder: responder::Config {
            app: "example.test".into(),
            network: host.identity.network,
            keypair: host.identity.keypair.clone(),
            signer: host.identity.signer(),
            domain: Domain::default(),
            roster: host.roster.clone(),
            invites: Arc::new(RwLock::new(vec![invite.clone()])),
            knocks: true,
            features: 1,
            handshake_timeout: Duration::from_secs(5),
            pair_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(1),
        },
        approve: Arc::new(|_| {
            Box::pin(async {
                responder::Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
    };
    let mut config = ClientConfig {
        pairing: Some(Arc::new(service)),
        ..Default::default()
    };
    config.incoming.knocks = true;
    let client = Client::new(
        network.clone(),
        host.identity.keypair.clone(),
        vec![url.clone()],
        config,
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !client.manager().status()[0].connected || relay.sessions() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut opts = options(&host, url, "relay device");
    opts.node = host.roster.snapshot().unwrap().owners()[0].node_id;
    let ids = MemoryIdentity::default();
    let records = Arc::new(MemoryStore::default());
    let member = join::member(&ids, records, &opts, |_| {}).await.unwrap();
    assert_eq!(
        member.status(now(), Duration::ZERO).unwrap().standing,
        Standing::Ok
    );
    opts.secret = Some(invite.secret);
    opts.info.name = "relay owner".into();
    let owner_ids = MemoryIdentity::default();
    let owner_records = Arc::new(MemoryStore::default());
    let joined = join::owner(&owner_ids, owner_records, &opts, |_| {})
        .await
        .unwrap();
    assert_eq!(joined.identity.network, host.identity.network);
    assert!(joined.is_owner(now()).unwrap());
    client.close();
    network.close();
    relay.close();
    server_task.abort();
}

#[tokio::test]
async fn connected_member_receives_renewal_and_revocation_over_roster_sync() {
    use keywire::{
        nodekit::renewal::{Config as RenewalConfig, Renewal},
        roster::store::{Grant, GrantKind},
    };
    use std::time::Duration;
    use tokio::sync::mpsc;

    let (host, network, _host_sync, url) = host().await;
    network.set_pairing(Some(Service {
        signer: Arc::new(host.identity.signer()),
        invites: Arc::new(Vec::new),
        approve: Arc::new(|_| {
            Box::pin(async {
                Approval {
                    allow: true,
                    expires_ms: now() + 2 * 60 * 60 * 1000,
                    ..Default::default()
                }
            })
        }),
        knocks: true,
    }));
    let mut own = Grant::new(GrantKind::Node);
    own.name = "host".into();
    own.endpoints = vec![url.clone()];
    host.roster
        .grant(&host.identity.signer(), &own, now())
        .unwrap();
    let host_id = host.roster.snapshot().unwrap().owners()[0].node_id;
    let ids = MemoryIdentity::default();
    let member = Arc::new(
        join::member_with_clock(
            &ids,
            Arc::new(MemoryStore::default()),
            &options(&host, url, "member"),
            Arc::new(now),
            |_| {},
        )
        .await
        .unwrap(),
    );
    let key = member.identity.keypair.public();
    let (tx, mut statuses) = mpsc::channel(16);
    let watched = member.clone();
    let watch = tokio::spawn(async move {
        watched
            .watch(Duration::ZERO, Duration::from_millis(10), move |status| {
                let _ = tx.try_send(status);
            })
            .await
    });
    let first = tokio::time::timeout(Duration::from_secs(10), statuses.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.standing, Standing::Ok);
    assert!(first.lapsing);
    let member_network = Network::new(
        member
            .network_config("example.test", Limits::default())
            .unwrap(),
    )
    .unwrap();
    let member_sync = Coordinator::new(
        member.roster.clone(),
        Arc::new(HostBackend(member.roster.clone())),
        key,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    member_sync.bind(&member_network).unwrap();
    let _connection = member_network.node(host_id).connect().await.unwrap();
    let host = Arc::new(host);
    let renewal = Arc::new(
        Renewal::new(
            host.clone(),
            RenewalConfig {
                temporary_every: Duration::from_millis(20),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let connected = network.clone();
    let renewal_task = tokio::spawn(async move {
        renewal
            .run(
                move |key| connected.connected(key),
                |error| panic!("renewal failed: {error}"),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let status = statuses.recv().await.unwrap();
            if !status.lapsing {
                assert_eq!(status.standing, Standing::Ok);
                assert!(status.expires_ms.unwrap() > (now() + 29 * 24 * 60 * 60 * 1000) as u64);
                break;
            }
        }
    })
    .await
    .unwrap();
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(key.into());
    host.roster
        .grant(&host.identity.signer(), &revoke, now())
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while statuses.recv().await.unwrap().standing != Standing::Revoked {}
    })
    .await
    .unwrap();
    renewal_task.abort();
    watch.abort();
    member_network.close();
    network.close();
}
