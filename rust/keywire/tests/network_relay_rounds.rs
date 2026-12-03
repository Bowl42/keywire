use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config, Network, PathKind},
    proto::v1::RecordPayload,
    relay::{
        http::{self, Host},
        network::{Client, ClientConfig},
        server::{Config as RelayConfig, Relay},
    },
    roster::{
        network_id, record,
        store::{MemoryStore, Roster},
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

async fn relay_test(passive: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("ws://{}", listener.local_addr().unwrap());
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("ws://{}", dead.local_addr().unwrap());
    drop(dead);
    let signer = Signer::from_seed(&[89; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let owner_key = Keypair::from_private([81; 32]);
    let member_key = Keypair::from_private([82; 32]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let genesis = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_key.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![8; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let membership = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: member_key.public().to_vec().into(),
            name: "member".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let node = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 5,
            seq: now as u64 + 1,
            name: "owner".into(),
            endpoints: vec![dead_url.clone()],
            relays: vec![dead_url.clone(), base.clone()],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_network = |keypair, passive| {
        let (roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster
            .apply(&[genesis.clone(), membership.clone(), node.clone()], now)
            .unwrap();
        Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: id,
                keypair,
                features: 0,
                timeout: Duration::from_secs(2),
                loopback: None,
            },
            host_secret: None,
            domain: Default::default(),
            roster: Arc::new(roster),
            limits: Limits::default(),
            compression: Mode::Auto,
            passive,
            extensions: vec![],
        })
        .unwrap()
    };
    let owner = make_network(owner_key.clone(), true);
    let relay = Relay::new(RelayConfig::new(Keypair::from_private([83; 32]))).unwrap();
    let host = Host::new(relay.clone(), http::Config::default()).unwrap();
    let task = tokio::spawn(async move { host.serve(listener).await.unwrap() });
    let owner_client = Client::new(
        owner.clone(),
        owner_key.clone(),
        vec![base.clone()],
        ClientConfig::default(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !owner_client.manager().status()[0].connected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let relay_lease = owner_client
        .manager()
        .acquire(&base, Duration::from_secs(2))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay_lease.session().rtt().is_zero() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        owner_client.manager().status()[0].rtt,
        relay_lease.session().rtt()
    );
    drop(relay_lease);
    let member = make_network(member_key.clone(), passive);
    let member_client = Client::new(
        member.clone(),
        member_key.clone(),
        vec![],
        ClientConfig::default(),
    )
    .unwrap();
    if passive {
        let _stream = tokio::time::timeout(
            Duration::from_secs(8),
            member.open_stream(owner_key.public(), false),
        )
        .await
        .unwrap()
        .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(8), async {
        while !member.connected(owner_key.public()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let path = member.path(owner_key.public()).unwrap();
    assert_eq!(path.kind, PathKind::Relayed);
    assert_eq!(path.via, base);
    let first = member.node([8; 16]).connect().await.unwrap();
    let again = member.node([8; 16]).connect().await.unwrap();
    assert_eq!(first.handshake_hash(), again.handshake_hash());
    member_client.close();
    member.close();
    if passive {
        let unreachable = make_network(member_key.clone(), true);
        let update = record::sign(
            &signer,
            &id,
            &RecordPayload {
                kind: 5,
                seq: now as u64 + 2,
                name: "owner".into(),
                relays: vec![dead_url.clone()],
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        unreachable.roster().apply(&[update], now + 2).unwrap();
        let client = Client::new(
            unreachable.clone(),
            member_key,
            vec![],
            ClientConfig::default(),
        )
        .unwrap();
        let error = unreachable
            .open_stream(owner_key.public(), false)
            .await
            .unwrap_err();
        assert!(error.to_string().contains(&dead_url), "{error}");
        assert!(error.to_string().contains("relay"), "{error}");
        client.close();
        unreachable.close();
    }
    owner_client.close();
    owner.close();
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn automatic_owner_dial_tries_the_next_advertised_relay() {
    relay_test(false).await;
}

#[tokio::test]
async fn on_demand_owner_dial_races_all_advertised_relays() {
    relay_test(true).await;
}

#[tokio::test]
async fn direct_owner_dial_succeeds_without_opening_a_relay() {
    let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_url = format!("ws://{}", direct_listener.local_addr().unwrap());
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("ws://{}", relay_listener.local_addr().unwrap());
    let signer = Signer::from_seed(&[90; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner_key = Keypair::from_private([84; 32]);
    let member_key = Keypair::from_private([85; 32]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_key.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![8; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let membership = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: member_key.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let node = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: now as u64 + 1,
            name: "owner".into(),
            endpoints: vec![direct_url],
            relays: vec![relay_url],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_network = |keypair| {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster
            .apply(&[genesis.clone(), membership.clone(), node.clone()], now)
            .unwrap();
        Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network,
                keypair,
                features: 0,
                timeout: Duration::from_secs(2),
                loopback: None,
            },
            host_secret: None,
            domain: Default::default(),
            roster: Arc::new(roster),
            limits: Limits {
                race_head_start: Duration::from_secs(1),
                ..Limits::default()
            },
            compression: Mode::Off,
            passive: true,
            extensions: vec![],
        })
        .unwrap()
    };
    let owner = make_network(owner_key.clone());
    let member = make_network(member_key.clone());
    let relay_client =
        Client::new(member.clone(), member_key, vec![], ClientConfig::default()).unwrap();
    let server = owner.clone();
    let server_task = tokio::spawn(async move { server.listen(direct_listener).await });
    let (first, incoming) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            member.open_stream(owner_key.public, false),
            owner.accept_stream()
        )
    })
    .await
    .unwrap();
    let first = first.unwrap();
    let (_, incoming) = incoming.unwrap();
    first.write(b"direct").await.unwrap();
    let mut data = [0; 6];
    assert_eq!(incoming.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"direct");
    assert_eq!(
        member.path(owner_key.public).unwrap().kind,
        PathKind::Direct
    );
    let since = member.peers()[0].since;
    let second = member.open_stream(owner_key.public, false).await.unwrap();
    assert_eq!(second.peer_key(), owner_key.public);
    assert_eq!(member.peers()[0].since, since);
    assert!(
        tokio::time::timeout(Duration::from_millis(1200), relay_listener.accept())
            .await
            .is_err()
    );
    relay_client.close();
    member.close();
    owner.close();
    server_task.await.unwrap().unwrap();
}
