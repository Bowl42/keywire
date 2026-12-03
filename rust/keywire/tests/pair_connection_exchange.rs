use keywire::{
    connection::{self, HandshakeConfig},
    identity::{self, Domain, Keypair, Signer},
    pair_connection::{self, Approval, Options},
    pairing::Invite,
    path::FramedStream,
    proto::v1::{PairRequest, RecordPayload},
    roster::{
        record,
        store::{MemoryStore, Roster},
    },
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
const NOW: i64 = 1_800_000_000_000;
fn options(key: Keypair, network: [u8; 32], features: u64) -> Options {
    Options {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: key,
            features,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        domain: Domain::new("keywire").unwrap(),
        pair_timeout: Duration::from_secs(3),
        pair_idle: Duration::from_millis(300),
    }
}
fn roster(owner: &Keypair, signer: &Signer, network: [u8; 32]) -> Roster {
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let genesis = record::sign(
        signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    roster
}
async fn exchange(secret: Option<[u8; 32]>, signed: bool, node: bool) {
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let node_options = options(owner.clone(), network, 3);
    let dial_options = options(client.clone(), network, 1);
    let invite = Invite {
        id: [4; 16],
        secret: [7; 32],
    };
    let invites = [invite];
    let seed = [11; 32];
    let req = PairRequest {
        kind: if node { 2 } else { 1 },
        name: "device".into(),
        signing_key: if signed {
            identity::signing_public_key(&seed).to_vec().into()
        } else {
            Default::default()
        },
        data: vec![2; 20].into(),
        ..Default::default()
    };
    let (a, b) = tokio::io::duplex(65536);
    let dial_path = FramedStream::new(a);
    let accept_path = FramedStream::new(b);
    let codes = Mutex::new(Vec::new());
    let accept = async {
        let first = connection::read_first(&accept_path, Duration::from_secs(2))
            .await
            .unwrap();
        pair_connection::accept(
            &accept_path,
            &node_options,
            &first,
            &invites,
            true,
            secret.is_none(),
            &roster,
            &signer,
            NOW,
            |p| {
                assert_eq!(p.key, client.public);
                assert_eq!(p.request.data.as_ref(), &[2; 20]);
                assert_eq!(p.relayed, secret.is_none());
                assert_eq!(p.invite, if secret.is_some() { [4; 16] } else { [0; 16] });
                codes.lock().unwrap().push(p.code.clone());
                std::future::ready(Approval {
                    allow: true,
                    temporary: !node,
                    meta: if node {
                        vec![]
                    } else if signed {
                        vec![3; 256]
                    } else {
                        vec![3, 4]
                    },
                    ..Default::default()
                })
            },
        )
        .await
    };
    let dial = pair_connection::dial(
        &dial_path,
        &dial_options,
        owner.public,
        secret,
        req,
        signed.then_some(&seed),
        NOW,
        |code| codes.lock().unwrap().push(code.to_owned()),
    );
    let (a, b) = tokio::join!(dial, accept);
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.handshake.hash(), b.handshake.hash());
    assert_eq!(a.features, 1);
    assert_eq!(b.features, 1);
    assert_eq!(a.credentials, b.credentials);
    let mut fresh = keywire::roster::state::State::new(network, "keywire").unwrap();
    let credentials: Vec<Vec<u8>> = a.credentials.iter().map(|record| record.to_vec()).collect();
    let applied = fresh.apply(&credentials, NOW).unwrap();
    assert!(
        applied.results.iter().all(|record| record.accepted),
        "{applied:?}"
    );
    let expected_role = if node {
        keywire::roster::state::Role::Owner
    } else {
        keywire::roster::state::Role::Member
    };
    assert_eq!(
        fresh.admit(&client.public, NOW),
        Some((expected_role, "device"))
    );
    if node {
        assert!(fresh.owners().iter().any(|owner| owner.signing_key
            == identity::signing_public_key(&seed)
            && owner.noise_key == client.public
            && owner.node_id != [0; 16]));
    }
    let codes = codes.lock().unwrap();
    assert_eq!(codes[0], codes[1]);
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&client.public, NOW)
            .is_some()
    );
    if !node {
        let snapshot = roster.snapshot().unwrap();
        let member = snapshot
            .members(NOW)
            .into_iter()
            .find(|member| member.noise_key == client.public)
            .unwrap();
        assert!(member.temporary);
        assert_eq!(member.meta, if signed { vec![3; 256] } else { vec![3, 4] });
        assert!(member.expires_ms >= (NOW + 30 * 24 * 60 * 60 * 1000) as u64);
    }
}
#[tokio::test]
async fn invite_and_knock_pairing() {
    exchange(Some([7; 32]), true, false).await;
    exchange(None, false, false).await;
    exchange(None, true, true).await;
    exchange(Some([7; 32]), true, true).await;
}

#[tokio::test]
async fn approval_terms_are_preserved_in_member_records() {
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    for (expiry, temporary) in [
        (0, false),
        (0, true),
        (NOW + 3_600_000, false),
        (NOW + 60_000, true),
    ] {
        let roster = roster(&owner, &signer, network);
        let owner_options = options(owner.clone(), network, 0);
        let client_options = options(client.clone(), network, 0);
        let invite = [Invite {
            id: [4; 16],
            secret: [7; 32],
        }];
        let request = PairRequest {
            kind: 1,
            name: "device".into(),
            ..Default::default()
        };
        let (left, right) = tokio::io::duplex(65536);
        let dial_path = FramedStream::new(left);
        let accept_path = FramedStream::new(right);
        let accepting = async {
            let first = connection::read_first(&accept_path, Duration::from_secs(2))
                .await
                .unwrap();
            pair_connection::accept(
                &accept_path,
                &owner_options,
                &first,
                &invite,
                false,
                false,
                &roster,
                &signer,
                NOW,
                |_| {
                    std::future::ready(Approval {
                        allow: true,
                        expires_ms: expiry,
                        temporary,
                        meta: vec![7; 256],
                    })
                },
            )
            .await
        };
        let dialing = pair_connection::dial(
            &dial_path,
            &client_options,
            owner.public,
            Some([7; 32]),
            request,
            None,
            NOW,
            |_| {},
        );
        let (dialed, accepted) = tokio::join!(dialing, accepting);
        dialed.unwrap();
        accepted.unwrap();
        let snapshot = roster.snapshot().unwrap();
        let member = snapshot
            .members(NOW)
            .into_iter()
            .find(|member| member.noise_key == client.public)
            .unwrap();
        assert_eq!(member.temporary, temporary);
        assert_eq!(member.meta, vec![7; 256]);
        let expected = if expiry == 0 {
            NOW + 30 * 24 * 60 * 60 * 1000
        } else {
            expiry
        };
        if expiry == 0 {
            assert!(member.expires_ms >= expected as u64);
            assert!(member.expires_ms <= (expected + 2_000) as u64);
        } else {
            assert_eq!(member.expires_ms, expected as u64);
        }
    }
}

#[tokio::test]
async fn pairing_refuses_other_handshake_patterns_before_approval() {
    use keywire::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};

    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let opts = options(owner, network, 0);
    for pattern in [0, 1, 4, 5, 6, 255] {
        let approved = AtomicBool::new(false);
        let (a, b) = tokio::io::duplex(1024);
        let client = FramedStream::new(a);
        let server = FramedStream::new(b);
        client
            .send(&[keywire::noise::VERSION, pattern, 0])
            .await
            .unwrap();
        let first = connection::read_first(&server, Duration::from_secs(2)).await;
        if pattern == 1 || pattern == 5 {
            assert!(matches!(
                pair_connection::accept(
                    &server,
                    &opts,
                    &first.unwrap(),
                    &[],
                    true,
                    false,
                    &roster,
                    &signer,
                    NOW,
                    |_| {
                        approved.store(true, Ordering::SeqCst);
                        std::future::ready(Approval {
                            allow: true,
                            ..Default::default()
                        })
                    }
                )
                .await,
                Err(pair_connection::Error::Refused)
            ));
        } else {
            assert!(matches!(first, Err(connection::Error::Framing(_))));
        }
        assert!(!approved.load(Ordering::SeqCst));
        let mut reply = [0; 16];
        assert!(
            tokio::time::timeout(Duration::from_secs(2), client.receive(&mut reply))
                .await
                .unwrap()
                .is_err()
        );
    }
}

#[tokio::test]
async fn leaving_during_approval_cancels_the_wait_without_granting() {
    use tokio::sync::oneshot;

    struct SignalOnDrop(Option<oneshot::Sender<()>>);
    impl Drop for SignalOnDrop {
        fn drop(&mut self) {
            if let Some(signal) = self.0.take() {
                let _ = signal.send(());
            }
        }
    }

    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = Arc::new(roster(&owner, &signer, network));
    let server_roster = Arc::clone(&roster);
    let mut node_options = options(owner.clone(), network, 0);
    node_options.pair_idle = Duration::from_secs(10);
    node_options.pair_timeout = Duration::from_secs(10);
    let dial_options = options(client.clone(), network, 0);
    let (a, b) = tokio::io::duplex(65536);
    let (started_tx, started_rx) = oneshot::channel();
    let (dropped_tx, dropped_rx) = oneshot::channel();

    let server = tokio::spawn(async move {
        let path = FramedStream::new(b);
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        pair_connection::accept(
            &path,
            &node_options,
            &first,
            &[Invite {
                id: [4; 16],
                secret: [7; 32],
            }],
            false,
            false,
            &server_roster,
            &signer,
            NOW,
            |_| async move {
                let _guard = SignalOnDrop(Some(dropped_tx));
                let _ = started_tx.send(());
                std::future::pending::<Approval>().await
            },
        )
        .await
    });
    let dialer = tokio::spawn(async move {
        let path = FramedStream::new(a);
        pair_connection::dial(
            &path,
            &dial_options,
            owner.public,
            Some([7; 32]),
            PairRequest {
                kind: 1,
                name: "device".into(),
                ..Default::default()
            },
            None,
            NOW,
            |_| {},
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(2), started_rx)
        .await
        .unwrap()
        .unwrap();
    dialer.abort();
    assert!(dialer.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), dropped_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&client.public, NOW)
            .is_none()
    );
}

#[tokio::test]
async fn network_dispatch_pairing_tracks_the_connection() {
    use keywire::{
        compress::negotiation::Mode,
        limits::Limits,
        network::{Config, Network, pair::Service},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let invite_reads = Arc::new(AtomicUsize::new(0));
    let signer = Arc::new(Signer::from_seed(&[9; 32]));
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let owner_roster = Arc::new(roster(&owner, &signer, network));
    let (client_roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let client_roster = Arc::new(client_roster);
    let cfg = |key, roster| Config {
        stun: Vec::new(),
        handshake: options(key, network, 0).handshake,
        roster,
        domain: Domain::new("keywire").unwrap(),
        host_secret: None,
        limits: Limits {
            handshake_timeout: Duration::from_millis(100),
            pair_idle: Duration::from_millis(100),
            pair_timeout: Duration::from_secs(2),
            ..Limits::default()
        },
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    };
    let server = Network::new(cfg(owner.clone(), owner_roster)).unwrap();
    let client_network = Network::new(cfg(client.clone(), client_roster)).unwrap();
    server.set_pairing(Some(Service {
        signer,
        invites: Arc::new({
            let invite_reads = invite_reads.clone();
            move || {
                invite_reads.fetch_add(1, Ordering::SeqCst);
                vec![Invite {
                    id: [4; 16],
                    secret: [7; 32],
                }]
            }
        }),
        approve: Arc::new(|_| {
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(160)).await;
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
        knocks: false,
    }));
    let (left, right) = tokio::io::duplex(131_080);
    let (before_pair, refused) = tokio::join!(
        client_network.dial_path(FramedStream::new(left), owner.public),
        server.accept_path(FramedStream::new(right))
    );
    assert!(before_pair.is_err() && refused.is_err());
    let (a, b) = tokio::io::duplex(131_080);
    let req = PairRequest {
        kind: 1,
        name: "device".into(),
        ..Default::default()
    };
    let (dial, accept) = tokio::join!(
        client_network.pair_path(
            FramedStream::new(a),
            owner.public,
            Some([7; 32]),
            req,
            None,
            |_| {}
        ),
        server.accept_path(FramedStream::new(b))
    );
    let credentials = dial.unwrap();
    assert!(!credentials.is_empty());
    let mut fresh = keywire::roster::state::State::new(network, "keywire").unwrap();
    let credentials: Vec<Vec<u8>> = credentials.iter().map(|record| record.to_vec()).collect();
    let current = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let applied = fresh.apply(&credentials, current).unwrap();
    assert!(
        applied.results.iter().all(|record| record.accepted),
        "{applied:?}"
    );
    assert_eq!(
        fresh.admit(&client.public, current),
        Some((keywire::roster::state::Role::Member, "device"))
    );
    assert_eq!(invite_reads.load(Ordering::SeqCst), 1);
    let accepted = accept.unwrap();
    assert_eq!(accepted.peer_key(), client.public);
    // The newly paired connection must accept forwarded IK streams too.
    let forward = accepted.session().open_service_stream(3).await.unwrap();
    let forwarded = tokio::time::timeout(
        Duration::from_secs(2),
        server.dial_forwarded_stream(
            forward,
            client.public,
            keywire::network::ForwardVia::Node(owner.public),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(forwarded.peer_key(), client.public);
    let outgoing = client_network
        .open_stream(owner.public, false)
        .await
        .unwrap();
    outgoing.write(b"echo").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, client.public);
    let mut data = [0; 4];
    assert_eq!(incoming.read(&mut data).await.unwrap(), 4);
    incoming.write(&data).await.unwrap();
    assert_eq!(outgoing.read(&mut data).await.unwrap(), 4);
    assert_eq!(&data, b"echo");
    let (a, b) = tokio::io::duplex(131_080);
    let (dialled, accepted_again) = tokio::join!(
        client_network.dial_path(FramedStream::new(a), owner.public),
        server.accept_path(FramedStream::new(b))
    );
    assert!(dialled.is_ok() && accepted_again.is_ok());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let serving = server.clone();
    let task = tokio::spawn(async move { serving.listen(listener).await });
    let request = PairRequest {
        kind: 1,
        name: "device".into(),
        ..Default::default()
    };
    client_network
        .pair(&url, owner.public, Some([7; 32]), request, None, |_| {})
        .await
        .unwrap();
    assert_eq!(invite_reads.load(Ordering::SeqCst), 2);
    server.close();
    client_network.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn refuses_wrong_invite_remote_and_approval() {
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    for case in 0..13 {
        let roster = roster(&owner, &signer, network);
        if case == 9 {
            use keywire::roster::store::{Grant, GrantKind};
            let mut member = Grant::new(GrantKind::Member);
            member.noise = Some(client.public.into());
            member.name = "device".into();
            member.expires_ms = (NOW + 60_000) as u64;
            roster.grant(&signer, &member, NOW).unwrap();
            let mut revoked = Grant::new(GrantKind::Revoke);
            revoked.noise = Some(client.public.into());
            roster.grant(&signer, &revoked, NOW).unwrap();
        }
        let node_options = options(owner.clone(), network, 1);
        let dial_options = options(client.clone(), network, 1);
        let invites = [Invite {
            id: [4; 16],
            secret: [7; 32],
        }];
        let secret = if case == 2 {
            None
        } else if case == 0 {
            Some([8; 32])
        } else {
            Some([7; 32])
        };
        let remote = if case == 1 { [99; 32] } else { owner.public };
        let (a, b) = tokio::io::duplex(65536);
        let dial_path = FramedStream::new(a);
        let accept_path = FramedStream::new(b);
        let seed = [12; 32];
        let is_node = (5..=7).contains(&case) || case == 11;
        let req = PairRequest {
            kind: if is_node { 2 } else { 1 },
            name: "device".into(),
            signing_key: if is_node {
                identity::signing_public_key(&seed).to_vec().into()
            } else {
                Default::default()
            },
            ..Default::default()
        };
        let accept = async {
            let first = connection::read_first(&accept_path, Duration::from_secs(2))
                .await
                .unwrap();
            pair_connection::accept(
                &accept_path,
                &node_options,
                &first,
                &invites,
                false,
                false,
                &roster,
                &signer,
                NOW,
                |_| {
                    std::future::ready(Approval {
                        allow: !matches!(case, 3 | 11 | 12),
                        expires_ms: if case == 4 {
                            NOW - 1
                        } else if case == 10 {
                            NOW
                        } else if matches!(case, 5 | 12) {
                            NOW + 60_000
                        } else {
                            0
                        },
                        temporary: matches!(case, 6 | 12),
                        meta: if case == 7 {
                            vec![1]
                        } else if case == 8 {
                            vec![0; 257]
                        } else {
                            vec![]
                        },
                    })
                },
            )
            .await
        };
        let dial = pair_connection::dial(
            &dial_path,
            &dial_options,
            remote,
            secret,
            req,
            is_node.then_some(&seed),
            NOW,
            |_| {},
        );
        let (dial, accept) = tokio::join!(dial, accept);
        assert!(dial.is_err(), "case {case}");
        assert!(accept.is_err(), "case {case}");
        assert!(
            roster
                .snapshot()
                .unwrap()
                .admit(&client.public, NOW)
                .is_none()
        );
        assert_eq!(roster.snapshot().unwrap().owners().len(), 1);
    }
}

#[tokio::test]
async fn approval_can_spend_an_invite_once_during_concurrent_pairings() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let server_options = options(owner.clone(), network, 0);
    let spent = AtomicBool::new(false);
    let invite = [Invite {
        id: [4; 16],
        secret: [7; 32],
    }];
    #[allow(clippy::too_many_arguments)]
    async fn one(
        owner: &Keypair,
        network: [u8; 32],
        server_options: &Options,
        signer: &Signer,
        roster: &Roster,
        invite: &[Invite],
        spent: &AtomicBool,
        id: u8,
    ) -> bool {
        let client = Keypair::from_private([id; 32]);
        let client_options = options(client, network, 0);
        let request = PairRequest {
            kind: 1,
            name: format!("device{id}"),
            ..Default::default()
        };
        let (a, b) = tokio::io::duplex(65536);
        let dial_path = FramedStream::new(a);
        let accept_path = FramedStream::new(b);
        let accept = async {
            let first = connection::read_first(&accept_path, Duration::from_secs(2))
                .await
                .unwrap();
            pair_connection::accept(
                &accept_path,
                server_options,
                &first,
                invite,
                false,
                false,
                roster,
                signer,
                NOW,
                |_| {
                    std::future::ready(Approval {
                        allow: !spent.swap(true, Ordering::SeqCst),
                        ..Default::default()
                    })
                },
            )
            .await
        };
        let dial = pair_connection::dial(
            &dial_path,
            &client_options,
            owner.public,
            Some([7; 32]),
            request,
            None,
            NOW,
            |_| {},
        );
        let (dial, accept) = tokio::join!(dial, accept);
        assert_eq!(dial.is_ok(), accept.is_ok());
        dial.is_ok()
    }
    let (a, b) = tokio::join!(
        one(
            &owner,
            network,
            &server_options,
            &signer,
            &roster,
            &invite,
            &spent,
            2
        ),
        one(
            &owner,
            network,
            &server_options,
            &signer,
            &roster,
            &invite,
            &spent,
            3
        )
    );
    assert_ne!(a, b);
}

#[tokio::test]
async fn approval_is_cancelled_when_the_dialer_leaves() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct OnDrop<'a>(&'a AtomicBool);
    impl Drop for OnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let server_options = options(owner.clone(), network, 0);
    let mut client_options = options(client.clone(), network, 0);
    client_options.pair_timeout = Duration::from_millis(50);
    let dropped = AtomicBool::new(false);
    let invite = [Invite {
        id: [4; 16],
        secret: [7; 32],
    }];
    let (a, b) = tokio::io::duplex(65536);
    let dial_path = FramedStream::new(a);
    let accept_path = FramedStream::new(b);
    let request = PairRequest {
        kind: 1,
        name: "device".into(),
        ..Default::default()
    };
    let accept = async {
        let first = connection::read_first(&accept_path, Duration::from_secs(2))
            .await
            .unwrap();
        pair_connection::accept(
            &accept_path,
            &server_options,
            &first,
            &invite,
            false,
            false,
            &roster,
            &signer,
            NOW,
            |_| async {
                let _guard = OnDrop(&dropped);
                std::future::pending::<Approval>().await
            },
        )
        .await
    };
    let dial = pair_connection::dial(
        &dial_path,
        &client_options,
        owner.public,
        Some([7; 32]),
        request,
        None,
        NOW,
        |_| {},
    );
    let (dial, accept) = tokio::join!(dial, accept);
    assert!(dial.is_err() && accept.is_err());
    assert!(dropped.load(Ordering::SeqCst));
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&client.public, NOW)
            .is_none()
    );
}

#[tokio::test]
async fn dispatched_relay_pairing_reports_the_invite_and_relay() {
    use keywire::{
        compress::negotiation::Mode,
        limits::Limits,
        network::{Config, Network, pair::Service},
    };
    let signer = Arc::new(Signer::from_seed(&[9; 32]));
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let owner_roster = Arc::new(roster(&owner, &signer, network));
    let (client_roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let cfg = |key, roster| Config {
        stun: Vec::new(),
        handshake: options(key, network, 0).handshake,
        roster,
        domain: Domain::new("keywire").unwrap(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    };
    let server = Network::new(cfg(owner.clone(), owner_roster)).unwrap();
    let client_network = Network::new(cfg(client, Arc::new(client_roster))).unwrap();
    server.set_pairing(Some(Service {
        signer,
        invites: Arc::new(|| {
            vec![Invite {
                id: [4; 16],
                secret: [7; 32],
            }]
        }),
        approve: Arc::new(|pairing| {
            assert!(pairing.relayed);
            assert_eq!(pairing.invite, [4; 16]);
            Box::pin(async {
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
        knocks: false,
    }));
    let (a, b) = tokio::io::duplex(131_080);
    let path = FramedStream::new(b);
    let permit = server.try_accept().unwrap();
    let accept = async {
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        permit.accept_pair_first(path, &first, true, false).await
    };
    let request = PairRequest {
        kind: 1,
        name: "device".into(),
        ..Default::default()
    };
    let dial = client_network.pair_path(
        FramedStream::new(a),
        owner.public,
        Some([7; 32]),
        request,
        None,
        |_| {},
    );
    let (dial, accept) = tokio::join!(dial, accept);
    assert!(dial.is_ok());
    assert!(accept.is_ok());
    server.close();
    client_network.close();
}

#[tokio::test]
async fn failed_roster_save_does_not_acknowledge_pairing() {
    use keywire::roster::store::{RosterStore, StoreError};
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Debug, Default)]
    struct FailingStore {
        memory: MemoryStore,
        fail: AtomicBool,
    }
    impl RosterStore for FailingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            self.memory.load()
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
            if self.fail.load(Ordering::SeqCst) {
                Err(StoreError::Failure("save failed".into()))
            } else {
                self.memory.save(records)
            }
        }
    }
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let source = roster(&owner, &signer, network);
    let store = Arc::new(FailingStore::default());
    store.save(&source.snapshot().unwrap().records()).unwrap();
    let (roster, _) = Roster::open(network, "keywire", store.clone(), NOW).unwrap();
    store.fail.store(true, Ordering::SeqCst);
    let server_options = options(owner.clone(), network, 0);
    let client_options = options(client.clone(), network, 0);
    let invite = [Invite {
        id: [4; 16],
        secret: [7; 32],
    }];
    let (a, b) = tokio::io::duplex(65536);
    let dial_path = FramedStream::new(a);
    let accept_path = FramedStream::new(b);
    let request = PairRequest {
        kind: 1,
        name: "device".into(),
        ..Default::default()
    };
    let accept = async {
        let first = connection::read_first(&accept_path, Duration::from_secs(2))
            .await
            .unwrap();
        pair_connection::accept(
            &accept_path,
            &server_options,
            &first,
            &invite,
            false,
            false,
            &roster,
            &signer,
            NOW,
            |_| {
                std::future::ready(Approval {
                    allow: true,
                    ..Default::default()
                })
            },
        )
        .await
    };
    let dial = pair_connection::dial(
        &dial_path,
        &client_options,
        owner.public,
        Some([7; 32]),
        request,
        None,
        NOW,
        |_| {},
    );
    let (dial, accept) = tokio::join!(dial, accept);
    assert!(dial.is_err() && accept.is_err());
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&client.public, NOW)
            .is_none()
    );
    assert_eq!(
        source.snapshot().unwrap().records(),
        roster.snapshot().unwrap().records()
    );
}

#[tokio::test]
async fn each_open_invite_matches_its_identifier() {
    for count in [1usize, 8] {
        for (selected, signed) in
            (0..=count).flat_map(|selected| [(selected, false), (selected, true)])
        {
            let signer = Signer::from_seed(&[9; 32]);
            let owner = Keypair::from_private([1; 32]);
            let client = Keypair::from_private([2; 32]);
            let network = Domain::new("keywire").unwrap().network_id(&signer.public());
            let roster = roster(&owner, &signer, network);
            let server_options = options(owner.clone(), network, 0);
            let client_options = options(client.clone(), network, 0);
            let seed = [46; 32];
            let signing_key = identity::signing_public_key(&seed);
            let invites: Vec<_> = (0..count)
                .map(|i| Invite {
                    id: [(i + 1) as u8; 16],
                    secret: [(i + 11) as u8; 32],
                })
                .collect();
            let (a, b) = tokio::io::duplex(65536);
            let dial_path = FramedStream::new(a);
            let accept_path = FramedStream::new(b);
            let request = PairRequest {
                kind: 1,
                name: "device".into(),
                signing_key: if signed {
                    signing_key.to_vec().into()
                } else {
                    Default::default()
                },
                ..Default::default()
            };
            let accept = async {
                let first = connection::read_first(&accept_path, Duration::from_secs(2))
                    .await
                    .unwrap();
                pair_connection::accept(
                    &accept_path,
                    &server_options,
                    &first,
                    &invites,
                    false,
                    false,
                    &roster,
                    &signer,
                    NOW,
                    |pairing| {
                        assert_eq!(pairing.invite, [(selected + 1) as u8; 16]);
                        std::future::ready(Approval {
                            allow: true,
                            ..Default::default()
                        })
                    },
                )
                .await
            };
            let dial = pair_connection::dial(
                &dial_path,
                &client_options,
                owner.public,
                Some([(selected + 11) as u8; 32]),
                request,
                signed.then_some(&seed),
                NOW,
                |_| {},
            );
            let (dial, accept) = tokio::join!(dial, accept);
            if selected == count {
                assert!(
                    dial.is_err() && accept.is_err(),
                    "wrong secret with {count} invites"
                );
            } else {
                let completed = dial.unwrap();
                assert!(accept.is_ok(), "count {count}, position {selected}");
                let grant = record::parse(&completed.credentials[0], &network, "keywire")
                    .unwrap()
                    .payload;
                assert_eq!(grant.subject_noise_key.as_ref(), client.public);
                assert_eq!(
                    grant.subject_signing_key.as_ref(),
                    if signed { signing_key.as_slice() } else { &[] }
                );
                let member = roster
                    .snapshot()
                    .unwrap()
                    .members(NOW)
                    .into_iter()
                    .find(|member| member.noise_key == client.public)
                    .unwrap();
                assert_eq!(
                    member.signing_key,
                    if signed { signing_key } else { [0; 32] }
                );
                if !signed {
                    use prost::Message;
                    let expected = RecordPayload {
                        kind: grant.kind,
                        seq: grant.seq,
                        subject_noise_key: client.public.to_vec().into(),
                        expires_ms: grant.expires_ms,
                        name: "device".into(),
                        ..Default::default()
                    };
                    assert_eq!(&completed.credentials[0][97..], expected.encode_to_vec());
                }
            }
        }
    }
}

#[tokio::test]
async fn invalid_invite_lists_send_no_second_message() {
    use keywire::{
        noise::{self, Handshake, NoisePattern, Pattern},
        path::Path,
    };
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let options = options(owner, network, 0);
    for case in 0..5 {
        let mut invites: Vec<_> = (0..if case == 0 {
            0
        } else if case == 1 {
            9
        } else {
            2
        })
            .map(|i| Invite {
                id: [(i + 1) as u8; 16],
                secret: [(i + 11) as u8; 32],
            })
            .collect();
        if case == 2 {
            invites[1].id = invites[0].id;
        }
        if case == 3 {
            invites[1].secret = invites[0].secret;
        }
        if case == 4 {
            invites[0].id = [0; 16];
        }
        let mut hs = Handshake::new(noise::Config {
            pattern: NoisePattern::XxPsk3,
            initiator: true,
            static_key: client.clone(),
            prologue: noise::prologue(Pattern::Pair, &network, "example.test").unwrap(),
            remote_static: None,
            psk: Some([11; 32]),
            ephemeral: None,
        })
        .unwrap();
        let first =
            noise::first_message(Pattern::Pair, &network, &hs.write_message(&[]).unwrap()).unwrap();
        let (a, b) = tokio::io::duplex(65536);
        let dial_path = FramedStream::new(a);
        let accept_path = FramedStream::new(b);
        let dial = async {
            dial_path.send(&first).await.unwrap();
            let mut reply = [0; noise::MAX_MESSAGE];
            dial_path.receive(&mut reply).await
        };
        let accept = async {
            let first = connection::read_first(&accept_path, Duration::from_secs(2))
                .await
                .unwrap();
            pair_connection::accept(
                &accept_path,
                &options,
                &first,
                &invites,
                false,
                false,
                &roster,
                &signer,
                NOW,
                |_| async { panic!("invalid invite list reached approval") },
            )
            .await
        };
        let (dial, accept) = tokio::join!(dial, accept);
        assert!(dial.is_err() && accept.is_err(), "case {case}");
    }
}

#[tokio::test]
async fn malformed_requests_and_unproven_signing_keys_never_reach_approval() {
    use keywire::{
        noise::{self, Handshake, NoisePattern, Pattern},
        pairing,
        path::Path,
    };
    use prost::Message;
    use std::sync::atomic::{AtomicBool, Ordering};
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let opts = options(owner, network, 0);
    let invites = [Invite {
        id: [4; 16],
        secret: [7; 32],
    }];
    for kind in [1, 2] {
        for case in 0..12 {
            let approval_called = AtomicBool::new(false);
            let (a, b) = tokio::io::duplex(65536);
            let dial_path = FramedStream::new(a);
            let accept_path = FramedStream::new(b);
            let accept = async {
                let first = connection::read_first(&accept_path, Duration::from_secs(2))
                    .await
                    .unwrap();
                pair_connection::accept(
                    &accept_path,
                    &opts,
                    &first,
                    &invites,
                    false,
                    false,
                    &roster,
                    &signer,
                    NOW,
                    |_| {
                        approval_called.store(true, Ordering::SeqCst);
                        std::future::ready(Approval {
                            allow: true,
                            ..Default::default()
                        })
                    },
                )
                .await
            };
            let dial = async {
                let mut hs = Handshake::new(noise::Config {
                    pattern: NoisePattern::XxPsk3,
                    initiator: true,
                    static_key: client.clone(),
                    prologue: noise::prologue(Pattern::Pair, &network, "example.test").unwrap(),
                    remote_static: None,
                    psk: Some([7; 32]),
                    ephemeral: None,
                })
                .unwrap();
                let first =
                    noise::first_message(Pattern::Pair, &network, &hs.write_message(&[]).unwrap())
                        .unwrap();
                dial_path.send(&first).await.unwrap();
                let mut buffer = [0; noise::MAX_MESSAGE];
                let n = dial_path.receive(&mut buffer).await.unwrap();
                hs.read_message(&buffer[..n]).unwrap();
                let seed = [44; 32];
                let public = identity::signing_public_key(&seed);
                let mut request = PairRequest {
                    kind,
                    name: "device".into(),
                    signing_key: public.to_vec().into(),
                    ..Default::default()
                };
                let mut binding = hs.hash();
                let mut noise_key = client.public;
                if case == 4 {
                    binding[0] ^= 1;
                }
                if case == 5 {
                    noise_key[0] ^= 1;
                }
                let domain = if case == 6 { "other" } else { "keywire" };
                if case == 3 {
                    request.signing_key = identity::signing_public_key(&[45; 32]).to_vec().into();
                    pairing::sign_request_proof(
                        &mut request,
                        &[45; 32],
                        domain,
                        &binding,
                        &noise_key,
                    )
                    .unwrap();
                    request.signing_key = public.to_vec().into();
                } else {
                    pairing::sign_request_proof(&mut request, &seed, domain, &binding, &noise_key)
                        .unwrap();
                }
                match case {
                    0 => request.signing_proof.clear(),
                    1 => request.signing_key.clear(),
                    2 => request.signing_proof = request.signing_proof.slice(..63),
                    7 => request.name.clear(),
                    8 => request.name = "bad\nname".into(),
                    9 => request.data = vec![0; 1025].into(),
                    10 => request.kind = 99,
                    _ => {}
                }
                let payload = if case == 11 {
                    Vec::new()
                } else {
                    request.encode_to_vec()
                };
                let last = hs.write_message(&payload).unwrap();
                dial_path.send(&last).await.unwrap();
                dial_path.receive(&mut buffer).await
            };
            let (dial, accept) = tokio::join!(dial, accept);
            assert!(dial.is_err() && accept.is_err(), "kind {kind}, case {case}");
            assert!(
                !approval_called.load(Ordering::SeqCst),
                "kind {kind}, case {case}"
            );
            assert!(
                roster
                    .snapshot()
                    .unwrap()
                    .admit(&client.public, NOW)
                    .is_none()
            );
        }
    }
}

#[tokio::test]
async fn knocks_can_be_enabled_only_on_a_designated_endpoint() {
    use keywire::{
        compress::negotiation::Mode,
        limits::Limits,
        network::{Config, Network, pair::Service},
    };
    let signer = Arc::new(Signer::from_seed(&[9; 32]));
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let owner_roster = Arc::new(roster(&owner, &signer, network));
    let (client_roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let cfg = |key, roster| Config {
        stun: Vec::new(),
        handshake: options(key, network, 0).handshake,
        roster,
        domain: Domain::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    };
    let server = Network::new(cfg(owner.clone(), owner_roster)).unwrap();
    let client_network = Network::new(cfg(client, Arc::new(client_roster))).unwrap();
    server.set_pairing(Some(Service {
        signer: signer.clone(),
        invites: Arc::new(Vec::new),
        approve: Arc::new(|_| {
            Box::pin(async {
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
        knocks: false,
    }));
    for designated in [false, true] {
        let (a, b) = tokio::io::duplex(131_080);
        let path = FramedStream::new(b);
        let req = PairRequest {
            kind: 1,
            name: "device".into(),
            ..Default::default()
        };
        let accept = async {
            if designated {
                let permit = server.try_accept().unwrap();
                let first = connection::read_first(&path, Duration::from_secs(2))
                    .await
                    .unwrap();
                permit.accept_pair_first(path, &first, false, true).await
            } else {
                server.accept_path(path).await
            }
        };
        let dial =
            client_network.pair_path(FramedStream::new(a), owner.public, None, req, None, |_| {});
        let (dial, accept) = tokio::join!(dial, accept);
        assert_eq!(dial.is_ok(), designated);
        assert_eq!(accept.is_ok(), designated);
    }
    use std::sync::atomic::{AtomicUsize, Ordering};
    let approvals = Arc::new(AtomicUsize::new(0));
    for case in 0..4 {
        let calls = approvals.clone();
        server.set_pairing(if case == 0 {
            None
        } else {
            Some(Service {
                signer: signer.clone(),
                invites: Arc::new(Vec::new),
                approve: Arc::new(move |_| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Approval::default() })
                }),
                knocks: true,
            })
        });
        let (a, b) = tokio::io::duplex(131_080);
        let path = FramedStream::new(b);
        let secret = if case >= 2 { Some([7; 32]) } else { None };
        let designated = case != 3;
        let request = PairRequest {
            kind: 1,
            name: "device".into(),
            ..Default::default()
        };
        let accept = async {
            if designated {
                let permit = server.try_accept().unwrap();
                let first = connection::read_first(&path, Duration::from_secs(2))
                    .await
                    .unwrap();
                permit.accept_pair_first(path, &first, false, true).await
            } else {
                server.accept_path(path).await
            }
        };
        let dial = client_network.pair_path(
            FramedStream::new(a),
            owner.public,
            secret,
            request,
            None,
            |_| {},
        );
        let (dial, accept) = tokio::join!(dial, accept);
        assert!(dial.is_err() && accept.is_err(), "case {case}");
        assert_eq!(approvals.load(Ordering::SeqCst), usize::from(case >= 1));
    }
    server.close();
    client_network.close();
}

#[tokio::test]
async fn each_approval_metadata_stays_with_its_own_device() {
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let network = Domain::default().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let opts = options(owner.clone(), network, 0);
    let invites = [Invite {
        id: [4; 16],
        secret: [7; 32],
    }];
    let mut expected = Vec::new();
    for id in [2u8, 3] {
        let key = Keypair::from_private([id; 32]);
        expected.push((key.public, vec![id; 3]));
        let client = options(key, network, 0);
        let request = PairRequest {
            kind: 1,
            name: format!("device{id}"),
            data: vec![id; 3].into(),
            ..Default::default()
        };
        let (a, b) = tokio::io::duplex(65536);
        let dial_path = FramedStream::new(a);
        let accept_path = FramedStream::new(b);
        let accept = async {
            let first = connection::read_first(&accept_path, Duration::from_secs(2))
                .await
                .unwrap();
            pair_connection::accept(
                &accept_path,
                &opts,
                &first,
                &invites,
                false,
                false,
                &roster,
                &signer,
                NOW,
                |pairing| {
                    std::future::ready(Approval {
                        allow: true,
                        meta: pairing.request.data.to_vec(),
                        ..Default::default()
                    })
                },
            )
            .await
        };
        let dial = pair_connection::dial(
            &dial_path,
            &client,
            owner.public,
            Some([7; 32]),
            request,
            None,
            NOW,
            |_| {},
        );
        let (dial, accept) = tokio::join!(dial, accept);
        assert!(dial.is_ok() && accept.is_ok());
    }
    let snapshot = roster.snapshot().unwrap();
    for (key, meta) in expected {
        let member = snapshot
            .members(NOW)
            .into_iter()
            .find(|member| member.noise_key == key)
            .unwrap();
        assert_eq!(member.meta, meta);
    }
}

#[tokio::test]
async fn websocket_upgrade_consumes_the_handshake_budget() {
    use futures_util::StreamExt;
    use keywire::{
        compress::negotiation::Mode,
        limits::Limits,
        network::{Config, Network},
        path::SUBPROTOCOL,
    };
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let network = Domain::default().network_id(&signer.public());
    let owner_roster = Arc::new(roster(&owner, &signer, network));
    let limits = Limits {
        handshake_timeout: Duration::from_millis(500),
        ..Limits::default()
    };
    let server = Network::new(Config {
        stun: Vec::new(),
        handshake: options(owner, network, 0).handshake,
        roster: owner_roster,
        domain: Domain::default(),
        host_secret: None,
        limits,
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = server.clone();
    let task = tokio::spawn(async move { serving.listen(listener).await });
    let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut request = format!("ws://{addr}").into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (mut websocket, _) = tokio_tungstenite::client_async(request, socket)
        .await
        .unwrap();
    let outcome = tokio::time::timeout(Duration::from_millis(350), websocket.next()).await;
    assert!(
        outcome.is_ok(),
        "the pre-upgrade delay was omitted from the handshake timeout"
    );
    server.close();
    task.await.unwrap().unwrap();
}

#[test]
fn request_data_limit_is_the_same_for_members_and_owners() {
    let signing = identity::signing_public_key(&[11; 32]);
    for kind in [1, 2] {
        for size in [1024, 1025] {
            let request = PairRequest {
                kind,
                name: "device".into(),
                signing_key: signing.to_vec().into(),
                signing_proof: vec![1; 64].into(),
                data: vec![0; size].into(),
                ..Default::default()
            };
            assert_eq!(
                keywire::pairing::encode_request(&request).is_ok(),
                size == 1024
            );
        }
    }
}

#[tokio::test]
async fn approval_returned_after_the_deadline_does_not_grant() {
    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::default().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let mut accept_options = options(owner.clone(), network, 0);
    accept_options.pair_timeout = Duration::from_millis(30);
    let dial_options = options(client.clone(), network, 0);
    let invites = [Invite {
        id: [4; 16],
        secret: [7; 32],
    }];
    let (a, b) = tokio::io::duplex(65536);
    let dial_path = FramedStream::new(a);
    let accept_path = FramedStream::new(b);
    let request = PairRequest {
        kind: 1,
        name: "device".into(),
        ..Default::default()
    };
    let accept = async {
        let first = connection::read_first(&accept_path, Duration::from_secs(2))
            .await
            .unwrap();
        pair_connection::accept(
            &accept_path,
            &accept_options,
            &first,
            &invites,
            false,
            false,
            &roster,
            &signer,
            NOW,
            |_| async {
                std::thread::sleep(Duration::from_millis(60));
                Approval {
                    allow: true,
                    ..Default::default()
                }
            },
        )
        .await
    };
    let dial = pair_connection::dial(
        &dial_path,
        &dial_options,
        owner.public,
        Some([7; 32]),
        request,
        None,
        NOW,
        |_| {},
    );
    let (dial, accept) = tokio::join!(dial, accept);
    assert!(dial.is_err() && accept.is_err());
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&client.public, NOW)
            .is_none()
    );
}

#[tokio::test]
async fn approval_checks_expiration_against_current_roster_clock() {
    use std::sync::atomic::{AtomicI64, Ordering};

    let signer = Signer::from_seed(&[9; 32]);
    let owner = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = Domain::new("keywire").unwrap().network_id(&signer.public());
    let roster = roster(&owner, &signer, network);
    let node_options = options(owner.clone(), network, 1);
    let dial_options = options(client.clone(), network, 1);
    let time = AtomicI64::new(NOW);
    let (a, b) = tokio::io::duplex(65536);
    let dial_path = FramedStream::new(a);
    let accept_path = FramedStream::new(b);
    let accept = async {
        let first = connection::read_first(&accept_path, Duration::from_secs(2))
            .await
            .unwrap();
        pair_connection::accept_with_clock(
            &accept_path,
            &node_options,
            &first,
            &[],
            true,
            false,
            &roster,
            &signer,
            || time.load(Ordering::SeqCst),
            |_| {
                time.store(NOW + 6_000, Ordering::SeqCst);
                std::future::ready(Approval {
                    allow: true,
                    expires_ms: NOW + 5_000,
                    ..Default::default()
                })
            },
        )
        .await
    };
    let dial = pair_connection::dial(
        &dial_path,
        &dial_options,
        owner.public,
        None,
        PairRequest {
            kind: 1,
            name: "member".into(),
            ..Default::default()
        },
        None,
        NOW,
        |_| {},
    );
    let (_, accepted) = tokio::join!(dial, accept);
    assert!(accepted.is_err());
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&client.public, NOW)
            .is_none()
    );
}

#[tokio::test]
async fn pairing_refuses_second_message_payload_before_sending_request() {
    use keywire::{
        noise::{self, Handshake, NoisePattern, Pattern},
        pairing::PairMessageError,
        path::Path,
    };
    let server = Keypair::from_private([1; 32]);
    let client = Keypair::from_private([2; 32]);
    let network = [3; 32];
    let secret = [7; 32];
    for payload in [&[][..], &b"x"[..]] {
        let (a, b) = tokio::io::duplex(65536);
        let dial_path = FramedStream::new(a);
        let server_path = FramedStream::new(b);
        let opts = options(client.clone(), network, 0);
        let dial = async {
            pair_connection::dial(
                &dial_path,
                &opts,
                server.public,
                Some(secret),
                PairRequest {
                    kind: 1,
                    name: "device".into(),
                    ..Default::default()
                },
                None,
                NOW,
                |_| {},
            )
            .await
        };
        let respond = async {
            let first = connection::read_first(&server_path, Duration::from_secs(2))
                .await
                .unwrap();
            let (pattern, message) = noise::parse_header(first.bytes()).unwrap();
            assert_eq!(pattern, Pattern::Pair);
            let mut hs = Handshake::new(noise::Config {
                pattern: NoisePattern::XxPsk3,
                initiator: false,
                static_key: server.clone(),
                prologue: noise::prologue(Pattern::Pair, &network, "example.test").unwrap(),
                remote_static: None,
                psk: Some(secret),
                ephemeral: None,
            })
            .unwrap();
            assert!(hs.read_message(message).unwrap().is_empty());
            server_path
                .send(&hs.write_message(payload).unwrap())
                .await
                .unwrap();
            let mut third = [0; noise::MAX_MESSAGE];
            let received =
                tokio::time::timeout(Duration::from_secs(2), server_path.receive(&mut third)).await;
            let sent_request = matches!(received, Ok(Ok(n)) if n > 0);
            server_path.close().await.unwrap();
            sent_request
        };
        let (result, sent_request) = tokio::join!(dial, respond);
        assert_eq!(sent_request, payload.is_empty());
        if !payload.is_empty() {
            assert!(matches!(
                result,
                Err(pair_connection::Error::Message(
                    PairMessageError::UnexpectedPayload
                ))
            ));
        }
    }
}
