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
            stun: vec!["stun.example.test:3478".into(), "127.0.0.1:3478".into()],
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
    assert_eq!(
        owner.stun_addresses().unwrap(),
        ["127.0.0.1:3478", "stun.example.test:3478"]
    );
    assert_eq!(
        member.stun_addresses().unwrap(),
        ["stun.example.test:3478", "127.0.0.1:3478"]
    );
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
    assert_eq!(
        member.stun_addresses().unwrap(),
        ["127.0.0.1:3478", "stun.example.test:3478"]
    );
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

    // A device connected through a relay can still request a one-hop forward
    // from its owner to another member connected to that owner.
    // Use a separate device instance so its sole carrier cannot be retired
    // while the earlier duplicate paths are ranked.
    let requester = make_network(member_key.clone());
    let requester_client = Client::new(
        requester.clone(),
        member_key.clone(),
        vec![base.clone()],
        ClientConfig::default(),
    )
    .unwrap();
    let forward_carrier = requester_client
        .dial(&base, node, owner_key.public(), Duration::from_secs(2))
        .await
        .unwrap();
    let target_key = Keypair::from_private([84; 32]);
    let target_grant = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 1,
            seq: now as u64 + 2,
            subject_noise_key: target_key.public().to_vec().into(),
            name: "target".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let target = make_network(target_key.clone());
    for device in [&owner, &requester, &target] {
        device
            .roster()
            .apply(std::slice::from_ref(&target_grant), now + 2)
            .unwrap();
    }
    let (left, right) = tokio::io::duplex(131_080);
    let (target_carrier, owner_carrier) = tokio::join!(
        target.dial_path(keywire::path::FramedStream::new(left), owner_key.public()),
        owner.accept_path(keywire::path::FramedStream::new(right)),
    );
    let (_target_carrier, _owner_carrier) = (target_carrier.unwrap(), owner_carrier.unwrap());
    let forwarded = tokio::time::timeout(
        Duration::from_secs(3),
        requester.open_stream(target_key.public(), false),
    )
    .await
    .unwrap()
    .unwrap();
    let (forwarded_peer, incoming) =
        tokio::time::timeout(Duration::from_secs(3), target.accept_stream())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(forwarded_peer.key, member_key.public());
    assert!(forwarded_peer.forwarded && !forwarded_peer.relayed);
    forwarded.write(b"via owner").await.unwrap();
    let mut data = [0; 9];
    let mut read = 0;
    while read < data.len() {
        let count = incoming.read(&mut data[read..]).await.unwrap();
        assert_ne!(count, 0);
        read += count;
    }
    assert_eq!(&data, b"via owner");
    target.close();

    // An owner reached through that relay-backed carrier must not be used
    // as a further forwarding hop.
    let other_key = Keypair::from_private([85; 32]);
    let other_signer = Signer::from_seed(&[86; 32]);
    let other_grant = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 3,
            seq: now as u64 + 3,
            subject_noise_key: other_key.public().to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![10; 16].into(),
            name: "other owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let other = make_network(other_key.clone());
    for device in [&owner, &requester, &other] {
        device
            .roster()
            .apply(std::slice::from_ref(&other_grant), now + 3)
            .unwrap();
    }
    let (left, right) = tokio::io::duplex(131_080);
    let (other_carrier, owner_carrier) = tokio::join!(
        other.dial_path(keywire::path::FramedStream::new(left), owner_key.public()),
        owner.accept_path(keywire::path::FramedStream::new(right)),
    );
    let (_other_carrier, _owner_carrier) = (other_carrier.unwrap(), owner_carrier.unwrap());
    let forwarded_owner = requester
        .dial_via_node(&forward_carrier, other_key.public())
        .await
        .unwrap();
    assert!(forwarded_owner.peer().unwrap().forwarded);
    assert!(!forwarded_owner.peer().unwrap().relayed);
    assert!(matches!(
        requester
            .dial_via_node(&forwarded_owner, owner_key.public())
            .await,
        Err(keywire::network::Error::Refused)
    ));
    other.close();
    requester_client.close();
    requester.close();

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
            stun: Vec::new(),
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
            stun: Vec::new(),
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
        let invites = Arc::new(std::sync::RwLock::new(
            (0..8)
                .map(|index| Invite {
                    id: [index + 1; 16],
                    secret: [if index == 5 { 42 } else { index + 1 }; 32],
                })
                .collect(),
        ));
        let approved_code = Arc::new(std::sync::Mutex::new(None));
        let captured_code = approved_code.clone();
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
            approve: Arc::new(move |request| {
                let captured_code = captured_code.clone();
                Box::pin(async move {
                    *captured_code.lock().unwrap() = Some(request.code.clone());
                    assert_eq!(request.request.name, "new device");
                    assert_eq!(request.knock, secret.is_none());
                    assert_eq!(
                        request.invite,
                        if secret.is_some() { [6; 16] } else { [0; 16] }
                    );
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
        if secret.is_some() {
            for case in 0..5 {
                let mut bad = config.clone();
                let mut target = node;
                let mut url = base.as_str();
                match case {
                    0 => url = "https://relay.invalid/",
                    1 => target = [0; 16],
                    2 => target = [8; 16],
                    3 => bad.secret = Some([0; 32]),
                    4 => bad.remote = device_key.public(),
                    _ => unreachable!(),
                }
                let refused = pair::dial_network(
                    &device,
                    url,
                    &target,
                    bad,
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
                .await;
                assert!(refused.is_err(), "case {case}");
            }
        }
        let mut displayed_code = String::new();
        let signing_seed = [46; 32];
        let signing_key = keywire::identity::signing_public_key(&signing_seed);
        let accepted = pair::dial_network(
            &device,
            &base,
            &node,
            config,
            pair::Request {
                message: PairRequest {
                    kind: 1,
                    name: "new device".into(),
                    signing_key: signing_key.to_vec().into(),
                    ..Default::default()
                },
                signing_seed: Some(&signing_seed),
            },
            |code| displayed_code = code.to_owned(),
            mux::Config::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            approved_code.lock().unwrap().as_deref(),
            Some(displayed_code.as_str())
        );
        assert_eq!(accepted.credentials.len(), 2);
        let mut fresh = keywire::roster::state::State::new(id, "keywire").unwrap();
        let records: Vec<Vec<u8>> = accepted
            .credentials
            .iter()
            .map(|record| record.to_vec())
            .collect();
        assert!(
            fresh
                .apply(&records, now + 1_000)
                .unwrap()
                .results
                .iter()
                .all(|record| record.accepted)
        );
        let member = fresh
            .members(now + 1_000)
            .into_iter()
            .find(|member| member.noise_key == device_key.public())
            .unwrap();
        assert_eq!(member.signing_key, signing_key);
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
        assert_eq!(peer.role, keywire::network::StreamPeerRole::Member);
        let mut data = [0; 6];
        let mut read = 0;
        while read < data.len() {
            read += incoming.read(&mut data[read..]).await.unwrap();
        }
        assert_eq!(&data, b"paired");
        incoming.write(b"reply").await.unwrap();
        let mut reply = [0; 5];
        assert_eq!(outgoing.read(&mut reply).await.unwrap(), 5);
        assert_eq!(&reply, b"reply");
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
        tokio::time::timeout(Duration::from_secs(2), async {
            while owner.connected(device_key.public()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        device.close();
        owner_client.close();
        owner.close();
        relay.close();
        host_task.await.unwrap();
    }
}
