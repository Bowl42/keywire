use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config as NetworkConfig, Network, PathKind},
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

#[tokio::test]
async fn automatic_registrations_deliver_and_track_device_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("ws://{}", listener.local_addr().unwrap());
    let signer = Signer::from_seed(&[89; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let owner_key = Keypair::from_private([81; 32]);
    let member_key = Keypair::from_private([82; 32]);
    let node = [8; 16];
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
            node_id: node.to_vec().into(),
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
    let node_info = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 5,
            seq: now as u64 + 1,
            name: "owner".into(),
            relays: vec![base.clone()],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_network = |keypair| {
        let (roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster
            .apply(
                &[genesis.clone(), membership.clone(), node_info.clone()],
                now,
            )
            .unwrap();
        Network::new(NetworkConfig {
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
            passive: true,
            extensions: vec![],
        })
        .unwrap()
    };
    let owner = make_network(owner_key.clone());
    let member = make_network(member_key.clone());
    let relay = Relay::new(RelayConfig::new(Keypair::from_private([83; 32]))).unwrap();
    let host = Host::new(relay.clone(), http::Config::default()).unwrap();
    let task = tokio::spawn(async move { host.serve(listener).await.unwrap() });
    assert!(
        Client::new(
            owner.clone(),
            member_key.clone(),
            vec![base.clone()],
            ClientConfig::default()
        )
        .is_err()
    );
    let mut invalid = ClientConfig::default();
    invalid.incoming.pending = 0;
    assert!(
        Client::new(
            owner.clone(),
            owner_key.clone(),
            vec![base.clone()],
            invalid
        )
        .is_err()
    );
    let (guest_tx, mut guest_rx) = tokio::sync::mpsc::channel(1);
    let owner_config = ClientConfig {
        guest: Some(Arc::new(keywire::relay::network::GuestService {
            accept: Arc::new(move |request| {
                let guest_tx = guest_tx.clone();
                Box::pin(async move {
                    let _ = guest_tx
                        .send((
                            request.first.pattern(),
                            request.first.bytes().to_vec(),
                            request.relay_url,
                        ))
                        .await;
                })
            }),
        })),
        ..Default::default()
    };
    let owner_client = Client::new(
        owner.clone(),
        owner_key.clone(),
        vec![base.clone()],
        owner_config,
    )
    .unwrap();
    let member_client = Client::new(
        member.clone(),
        member_key.clone(),
        vec![],
        ClientConfig::default(),
    )
    .unwrap();
    let mut changed = member_client.manager().subscribe();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !owner_client.manager().status()[0].connected || relay.sessions() != 1 {
            tokio::select! { _ = changed.changed() => {}, _ = tokio::time::sleep(Duration::from_millis(1)) => {} }
        }
    }).await.unwrap();
    assert!(
        member_client
            .dial(&base, node, [99; 32], Duration::from_secs(2))
            .await
            .is_err()
    );
    assert!(
        member_client
            .dial(&base, [99; 16], owner_key.public(), Duration::from_secs(2))
            .await
            .is_err()
    );
    {
        use keywire::{
            noise::Pattern,
            path::{FramedStream, Path},
        };
        let lease = member_client
            .manager()
            .acquire(&base, Duration::from_secs(2))
            .await
            .unwrap();
        let stream = keywire::forward::request(lease.session(), &node, Duration::from_secs(2))
            .await
            .unwrap();
        let path = FramedStream::from_mux(stream);
        path.send(&[1, Pattern::Guest as u8, 42]).await.unwrap();
        let (pattern, first, via) = tokio::time::timeout(Duration::from_secs(2), guest_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pattern, Pattern::Guest);
        assert_eq!(first, [1, Pattern::Guest as u8, 42]);
        assert_eq!(via, base);
    }
    let stream = member.open_stream(owner_key.public(), false).await.unwrap();
    assert!(member_client.manager().status().is_empty());
    member_client
        .manager()
        .set_urls(vec![base.clone()])
        .unwrap();
    assert!(member_client.manager().status()[0].connected);
    assert_eq!(
        member_client
            .manager()
            .registrations()
            .watch()
            .unwrap()
            .registrations()
            .len(),
        1
    );
    let connection = member_client
        .dial(&base, node, owner_key.public(), Duration::from_secs(2))
        .await
        .unwrap();
    let (peer, received) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert!(peer.forwarded && peer.relayed);
    assert_eq!(
        owner.path(member_key.public()).unwrap().kind,
        PathKind::Relayed
    );
    assert_eq!(member.path(owner_key.public()).unwrap().via, base);
    stream.write(b"hello").await.unwrap();
    let mut buffer = [0; 5];
    assert_eq!(received.read(&mut buffer).await.unwrap(), 5);
    assert_eq!(&buffer, b"hello");
    connection.close();
    owner.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !owner_client.manager().status().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    member_client.close();
    member.close();
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn automatic_invite_and_knock_pairing_attach_new_peers() {
    use keywire::{
        mux,
        pairing::Invite,
        proto::v1::PairRequest,
        relay::{
            network::PairingService,
            pair::{self, responder},
        },
    };
    for secret in [Some([42; 32]), None] {
        let signer = Signer::from_seed(&[119; 32]);
        let id = network_id(&signer.public(), "keywire").unwrap();
        let owner_key = Keypair::from_private([111; 32]);
        let device_key = Keypair::from_private([112; 32]);
        let node = [9; 16];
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
                node_id: node.to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let (roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster.apply(&[genesis], now).unwrap();
        let roster = Arc::new(roster);
        let owner = Network::new(NetworkConfig {
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: id,
                keypair: owner_key.clone(),
                features: 0,
                timeout: Duration::from_secs(2),
                loopback: None,
            },
            host_secret: None,
            domain: Default::default(),
            roster: roster.clone(),
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let (device_roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        let device = Network::new(NetworkConfig {
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: id,
                keypair: device_key.clone(),
                features: 0,
                timeout: Duration::from_secs(2),
                loopback: None,
            },
            host_secret: None,
            domain: Default::default(),
            roster: Arc::new(device_roster),
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let relay = Relay::new(RelayConfig::new(Keypair::from_private([113; 32]))).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("ws://{}", listener.local_addr().unwrap());
        let host = Host::new(relay.clone(), http::Config::default()).unwrap();
        let host_task = tokio::spawn(async move { host.serve(listener).await.unwrap() });
        let invites = Arc::new(std::sync::RwLock::new(vec![Invite {
            id: [7; 16],
            secret: [42; 32],
        }]));
        let service = PairingService {
            responder: responder::Config {
                app: "example.test".into(),
                network: id,
                keypair: owner_key.clone(),
                signer,
                domain: Default::default(),
                roster: roster.clone(),
                invites: invites.clone(),
                knocks: true,
                features: 0,
                handshake_timeout: Duration::from_secs(2),
                pair_timeout: Duration::from_secs(2),
                idle_timeout: Duration::from_millis(100),
            },
            approve: Arc::new(|request| {
                Box::pin(async move {
                    assert_eq!(request.request.name, "new device");
                    tokio::time::sleep(Duration::from_millis(25)).await;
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
        let owner_client =
            Client::new(owner.clone(), owner_key.clone(), vec![base.clone()], config).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !owner_client.manager().status()[0].connected || relay.sessions() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let config = pair::Config {
            app: "example.test".into(),
            network: id,
            keypair: device_key.clone(),
            remote: owner_key.public(),
            domain: Default::default(),
            secret,
            handshake_timeout: Duration::from_secs(2),
            pair_timeout: Duration::from_secs(2),
            keepalive: Duration::from_millis(10),
        };
        let accepted = pair::dial_network(
            &device,
            &base,
            &node,
            config,
            pair::Request {
                message: PairRequest {
                    kind: 1,
                    name: "new device".into(),
                    ..Default::default()
                },
                signing_seed: None,
            },
            |_| {},
            mux::Config::default(),
        )
        .await
        .unwrap();
        assert_eq!(accepted.credentials.len(), 2);
        assert_eq!(
            device.path(owner_key.public()).unwrap().kind,
            PathKind::Relayed
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !owner.connected(device_key.public()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            owner.path(device_key.public()).unwrap().kind,
            PathKind::Relayed
        );
        let outgoing = device.open_stream(owner_key.public(), false).await.unwrap();
        outgoing.write(b"paired").await.unwrap();
        let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert!(peer.relayed && peer.forwarded);
        let mut data = [0; 6];
        let mut read = 0;
        while read < data.len() {
            read += incoming.read(&mut data[read..]).await.unwrap();
        }
        assert_eq!(&data, b"paired");
        if secret.is_some() {
            invites.write().unwrap().clear();
            let verifier = pair::FreshRosterVerifier {
                network: id,
                domain: Default::default(),
                now_ms: now,
            };
            let refused = pair::dial_url(
                &base,
                &node,
                pair::Config {
                    app: "example.test".into(),
                    network: id,
                    keypair: Keypair::from_private([115; 32]),
                    remote: owner_key.public(),
                    domain: Default::default(),
                    secret: Some([42; 32]),
                    handshake_timeout: Duration::from_secs(2),
                    pair_timeout: Duration::from_secs(2),
                    keepalive: Duration::from_millis(10),
                },
                pair::Request {
                    message: PairRequest {
                        kind: 1,
                        name: "new device".into(),
                        ..Default::default()
                    },
                    signing_seed: None,
                },
                &verifier,
                |_| {},
                mux::Config::default(),
            )
            .await;
            assert!(refused.is_err());
        }
        accepted.connection.close();
        device.close();
        owner_client.close();
        owner.close();
        relay.close();
        host_task.await.unwrap();
    }
}
