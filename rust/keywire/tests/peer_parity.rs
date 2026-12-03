use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config, Network, PathKind},
    path::FramedStream,
    proto::v1::RecordPayload,
    roster::{
        network_id, record,
        state::State,
        store::{Error, Grant, GrantKind, MemoryStore, Roster},
    },
    roster_sync::{Backend, SessionConfig},
    roster_sync_trigger::{Coordinator, TriggerConfig},
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
struct SyncRoster(Arc<Roster>);
impl Backend for SyncRoster {
    fn snapshot(&self) -> Result<State, Error> {
        self.0.snapshot()
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), Error> {
        self.0.apply(records, now())?;
        Ok(())
    }
}
fn network(key: Keypair, roster: Arc<Roster>, id: [u8; 32], passive: bool) -> Network {
    Network::new(Config {
        stun: vec![],
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: id,
            keypair: key,
            features: 0,
            timeout: Duration::from_secs(5),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive,
        extensions: vec![],
    })
    .unwrap()
}
fn bind(network: &Network, key: [u8; 32]) -> Coordinator<SyncRoster> {
    let roster = network.roster().clone();
    let coordinator = Coordinator::new(
        roster.clone(),
        Arc::new(SyncRoster(roster)),
        key,
        SessionConfig::default(),
        TriggerConfig {
            debounce: Duration::from_millis(20),
            ..Default::default()
        },
    )
    .unwrap();
    coordinator.bind(network).unwrap();
    coordinator
}
async fn until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_owner_peers_sync_forward_both_ways_and_redial() {
    let stamp = now();
    let signer_a = Signer::from_seed(&[91; 32]);
    let signer_b = Signer::from_seed(&[92; 32]);
    let key_a = Keypair::from_private([81; 32]);
    let key_b = Keypair::from_private([82; 32]);
    let id = network_id(&signer_a.public(), "keywire").unwrap();
    let signed =
        |payload: RecordPayload| record::sign(&signer_a, &id, &payload, "keywire").unwrap();
    let genesis = signed(RecordPayload {
        kind: 3,
        seq: 1,
        subject_noise_key: key_a.public.to_vec().into(),
        subject_signing_key: signer_a.public().to_vec().into(),
        name: "owner a".into(),
        node_id: vec![1; 16].into(),
        ..Default::default()
    });
    let second = signed(RecordPayload {
        kind: 3,
        seq: stamp as u64,
        subject_noise_key: key_b.public.to_vec().into(),
        subject_signing_key: signer_b.public().to_vec().into(),
        name: "owner b".into(),
        node_id: vec![2; 16].into(),
        ..Default::default()
    });
    let make_roster = || {
        let (roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
        roster
            .apply(&[genesis.clone(), second.clone()], stamp)
            .unwrap();
        Arc::new(roster)
    };
    let roster_a = make_roster();
    let roster_b = make_roster();
    let a = network(key_a.clone(), roster_a.clone(), id, true);
    let b = network(key_b.clone(), roster_b.clone(), id, false);
    let _ca = bind(&a, key_a.public);
    let _cb = bind(&b, key_b.public);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
    let serving = a.clone();
    let task = tokio::spawn(async move { serving.listen(listener).await });
    let node = signed(RecordPayload {
        kind: 5,
        seq: (stamp + 1) as u64,
        name: "owner a".into(),
        endpoints: vec![endpoint],
        ..Default::default()
    });
    roster_b.apply(&[node], stamp + 1).unwrap();
    until(|| a.connected(key_b.public) && b.connected(key_a.public)).await;
    assert_eq!(b.path(key_a.public).unwrap().kind, PathKind::Direct);
    let first = b.node([1; 16]).connect().await.unwrap();
    let first_hash = first.handshake_hash();
    let grant_member = |roster: &Roster, signer: &Signer, public: [u8; 32], name: &str| {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(x25519_dalek::PublicKey::from(public));
        grant.name = name.into();
        grant.expires_ms = (now() + 3_600_000) as u64;
        roster.grant(signer, &grant, now()).unwrap();
    };
    let only_a = Keypair::from_private([83; 32]).public;
    let only_b = Keypair::from_private([84; 32]).public;
    grant_member(&roster_a, &signer_a, only_a, "member a");
    grant_member(&roster_b, &signer_b, only_b, "member b");
    until(|| {
        roster_a.snapshot().unwrap().admit(&only_b, now()).is_some()
            && roster_b.snapshot().unwrap().admit(&only_a, now()).is_some()
    })
    .await;
    for (index, (from, to, from_key, to_key)) in [
        (&a, &b, key_a.public, key_b.public),
        (&b, &a, key_b.public, key_a.public),
    ]
    .into_iter()
    .enumerate()
    {
        let member_key = Keypair::from_private([85 + index as u8; 32]);
        grant_member(&roster_a, &signer_a, member_key.public, "forwarded member");
        until(|| {
            roster_b
                .snapshot()
                .unwrap()
                .admit(&member_key.public, now())
                .is_some()
        })
        .await;
        let (member_roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
        member_roster
            .apply(&roster_a.snapshot().unwrap().records(), now())
            .unwrap();
        let member = network(member_key.clone(), Arc::new(member_roster), id, true);
        let (left, right) = tokio::io::duplex(131_080);
        let (carrier, accepted) = tokio::join!(
            member.dial_path(FramedStream::new(left), from_key),
            from.accept_path(FramedStream::new(right))
        );
        let carrier = carrier.unwrap();
        accepted.unwrap();
        let forwarded = member.dial_via_node(&carrier, to_key).await.unwrap();
        assert!(forwarded.peer().unwrap().forwarded);
        let outgoing = forwarded.open_stream().await.unwrap();
        outgoing.write(b"hello").await.unwrap();
        let (peer, incoming) = tokio::time::timeout(Duration::from_secs(3), to.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.key, member_key.public);
        assert!(peer.forwarded);
        let mut data = [0; 5];
        assert_eq!(incoming.read(&mut data).await.unwrap(), 5);
        assert_eq!(&data, b"hello");
        incoming.write(b"reply").await.unwrap();
        assert_eq!(outgoing.read(&mut data).await.unwrap(), 5);
        assert_eq!(&data, b"reply");
        member.close();
    }
    first.close();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if b.path(key_a.public)
                .is_some_and(|path| path.kind == PathKind::Direct)
            {
                let conn = b.node([1; 16]).connect().await.unwrap();
                if conn.handshake_hash() != first_hash {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    a.close();
    b.close();
    task.await.unwrap().unwrap();
}
