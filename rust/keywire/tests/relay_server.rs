use keywire::{
    forward,
    identity::{Keypair, Signer},
    mux::{self, Session},
    path::FramedStream,
    proto::v1::{RecordPayload, RelayHello},
    relay::{
        self,
        server::{Config, Relay},
    },
    roster::{network_id, record},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};

const NETWORK_NODE: [u8; 16] = [7; 16];
fn fixture() -> (Keypair, Keypair, [u8; 32], Vec<u8>, Vec<u8>) {
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([1; 32]);
    let member = Keypair::from_private([2; 32]);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: NETWORK_NODE.to_vec().into(),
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
            seq: now,
            subject_noise_key: member.public().to_vec().into(),
            name: "member".into(),
            expires_ms: now + 3_600_000,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    (owner, member, network, genesis, membership)
}
async fn connected(
    relay: Relay,
    network: [u8; 32],
    key: Keypair,
    hello: RelayHello,
    delivery: Option<(u8, mpsc::Sender<mux::Stream>)>,
) -> (
    Session,
    tokio::task::JoinHandle<Result<(), keywire::relay::server::Error>>,
) {
    let (a, b) = tokio::io::duplex(128 * 1024);
    let path = FramedStream::new(a);
    let task = tokio::spawn(async move {
        relay
            .serve_from(
                FramedStream::new(b),
                network,
                Some("127.0.0.1".parse().unwrap()),
            )
            .await
    });
    let prepared = relay::client::connect(
        path,
        network,
        key,
        Duration::from_secs(2),
        |_| hello,
        mux::Config::default(),
    )
    .await
    .unwrap();
    if let Some((service, tx)) = delivery {
        prepared
            .session()
            .register_service(service, move |stream| {
                let _ = tx.try_send(stream);
            })
            .unwrap();
    }
    (prepared.start(), task)
}
async fn wait_sessions(relay: &Relay, expected: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn member_forwards_to_registered_owner_and_relay_carries_bytes() {
    let (owner, member, network, genesis, membership) = fixture();
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    let (owner_session, owner_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        Some((3, tx)),
    )
    .await;
    wait_sessions(&relay, 1).await;
    let (member_session, member_task) = connected(
        relay.clone(),
        network,
        member,
        RelayHello {
            records: vec![genesis.into(), membership.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 2).await;
    let mut from_member = forward::request(&member_session, &NETWORK_NODE, Duration::from_secs(2))
        .await
        .unwrap();
    let mut at_owner = rx.recv().await.unwrap();
    from_member.write_all(b"hello").await.unwrap();
    let mut b = [0; 5];
    at_owner.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hello");
    at_owner.write_all(b"world").await.unwrap();
    from_member.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"world");
    assert!(matches!(
        forward::request(&member_session, &[4; 16], Duration::from_secs(2)).await,
        Err(forward::Error::Unreachable)
    ));
    let other_signer = Signer::from_seed(&[88; 32]);
    let other_network = network_id(&other_signer.public(), "keywire").unwrap();
    let other_key = Keypair::from_private([89; 32]);
    let other_genesis = record::sign(
        &other_signer,
        &other_network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: other_key.public.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![8; 16].into(),
            name: "other".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (other, other_task) = connected(
        relay.clone(),
        other_network,
        other_key,
        RelayHello {
            records: vec![other_genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 3).await;
    assert!(matches!(
        forward::request(&other, &NETWORK_NODE, Duration::from_secs(2)).await,
        Err(forward::Error::Unreachable)
    ));
    relay.close();
    other_task.await.unwrap().unwrap();
    other.close();
    owner_task.await.unwrap().unwrap();
    member_task.await.unwrap().unwrap();
    owner_session.close();
    member_session.close();
    assert_eq!(relay.sessions(), 0);
}

#[tokio::test]
async fn pairing_restricts_target_and_one_concurrent_forward() {
    let (owner, _, network, genesis, _) = fixture();
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    let (owner_session, owner_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        Some((5, tx)),
    )
    .await;
    wait_sessions(&relay, 1).await;
    let (pair_session, pair_task) = connected(
        relay.clone(),
        network,
        Keypair::from_private([4; 32]),
        RelayHello {
            pair_node: NETWORK_NODE.to_vec().into(),
            knock: true,
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 2).await;
    let mut application = pair_session.open_service_stream(0).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), application.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    assert!(matches!(
        forward::request(&pair_session, &[4; 16], Duration::from_secs(2)).await,
        Err(forward::Error::Refused)
    ));
    let first = forward::request(&pair_session, &NETWORK_NODE, Duration::from_secs(2))
        .await
        .unwrap();
    let _delivered = rx.recv().await.unwrap();
    assert!(matches!(
        forward::request(&pair_session, &NETWORK_NODE, Duration::from_secs(2)).await,
        Err(forward::Error::Busy)
    ));
    drop(first);
    relay.close();
    owner_task.await.unwrap().unwrap();
    pair_task.await.unwrap().unwrap();
    owner_session.close();
    pair_session.close();
}

#[tokio::test]
async fn relay_refuses_wrong_network_version_pattern_and_short_header() {
    use keywire::{noise, path::Path};
    let network = [7; 32];
    let mut wrong_network = vec![noise::VERSION, noise::Pattern::Relay as u8];
    wrong_network.extend_from_slice(&[8; 32]);
    wrong_network.push(0);
    let mut wrong_version = vec![noise::VERSION + 1, noise::Pattern::Relay as u8];
    wrong_version.extend_from_slice(&network);
    wrong_version.push(0);
    let mut wrong_pattern = vec![noise::VERSION, noise::Pattern::Ik as u8];
    wrong_pattern.extend_from_slice(&network);
    wrong_pattern.push(0);
    for header in [
        wrong_network,
        wrong_version,
        wrong_pattern,
        vec![noise::VERSION, 4, 0],
    ] {
        let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
        let (left, right) = tokio::io::duplex(1024);
        let path = FramedStream::new(left);
        let server = relay.clone();
        let task =
            tokio::spawn(async move { server.serve(FramedStream::new(right), network).await });
        path.send(&header).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), path.receive(&mut [0; 1]))
                .await
                .unwrap()
                .is_err()
        );
        assert!(task.await.unwrap().is_err());
        assert_eq!(relay.sessions(), 0);
        relay.close();
    }
}

#[tokio::test]
async fn invalid_device_credentials_close_the_relay_without_a_reply() {
    use keywire::path::Path;
    let (_, member, network, genesis, membership) = fixture();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let signer = Signer::from_seed(&[9; 32]);
    let expired = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now - 120_000,
            subject_noise_key: member.public.to_vec().into(),
            name: "expired".into(),
            expires_ms: now - 60_000,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    for (key, hello) in [
        (
            Keypair::from_private([91; 32]),
            RelayHello {
                records: vec![genesis.clone().into(), membership.clone().into()],
                ..Default::default()
            },
        ),
        (
            member.clone(),
            RelayHello {
                records: vec![genesis.clone().into(), expired.into()],
                ..Default::default()
            },
        ),
        (
            member.clone(),
            RelayHello {
                records: vec![vec![0; 98].into(); 17],
                ..Default::default()
            },
        ),
        (
            member.clone(),
            RelayHello {
                records: vec![genesis.clone().into(), membership.clone().into()],
                knock: true,
                ..Default::default()
            },
        ),
    ] {
        let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
        let (left, right) = tokio::io::duplex(131_080);
        let path = FramedStream::new(left);
        let server = relay.clone();
        let task =
            tokio::spawn(async move { server.serve(FramedStream::new(right), network).await });
        keywire::relay::dial(&path, network, key, Duration::from_secs(2), |_| hello)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), path.receive(&mut [0; 1]))
                .await
                .unwrap()
                .is_err()
        );
        assert!(task.await.unwrap().is_err());
        assert_eq!(relay.sessions(), 0);
        relay.close();
    }
    use keywire::noise::{self, Handshake, NoisePattern, Pattern};
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let path = FramedStream::new(left);
    let server = relay.clone();
    let task = tokio::spawn(async move { server.serve(FramedStream::new(right), network).await });
    let mut handshake = Handshake::new(noise::Config {
        pattern: NoisePattern::Xx,
        initiator: true,
        static_key: member,
        prologue: noise::relay_prologue(&network),
        remote_static: None,
        psk: None,
        ephemeral: None,
    })
    .unwrap();
    let first = handshake.write_message(&[]).unwrap();
    path.send(&noise::first_message(Pattern::Relay, &network, &first).unwrap())
        .await
        .unwrap();
    let mut buffer = vec![0; noise::MAX_MESSAGE];
    let length = path.receive(&mut buffer).await.unwrap();
    handshake.read_message(&buffer[..length]).unwrap();
    path.send(&handshake.write_message(&[0xff]).unwrap())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), path.receive(&mut [0; 1]))
            .await
            .unwrap()
            .is_err()
    );
    assert!(task.await.unwrap().is_err());
    assert_eq!(relay.sessions(), 0);
    relay.close();
}

#[tokio::test]
async fn session_limits_close_excess_handshakes_after_the_reply() {
    for per_network in [false, true] {
        let (owner, member, network, genesis, membership) = fixture();
        let mut config = Config::new(Keypair::from_private([3; 32]));
        if per_network {
            config.sessions.sessions_per_network = 1;
        } else {
            config.sessions.sessions = 1;
        }
        let relay = Relay::new(config).unwrap();
        let (first, first_task) = connected(
            relay.clone(),
            network,
            owner,
            RelayHello {
                records: vec![genesis.clone().into()],
                ..Default::default()
            },
            None,
        )
        .await;
        wait_sessions(&relay, 1).await;
        let (excess, excess_task) = connected(
            relay.clone(),
            network,
            member,
            RelayHello {
                records: vec![genesis.into(), membership.into()],
                ..Default::default()
            },
            None,
        )
        .await;
        tokio::time::timeout(Duration::from_secs(2), excess.closed())
            .await
            .unwrap();
        assert!(excess_task.await.unwrap().is_err());
        assert_eq!(relay.sessions(), 1);
        relay.close();
        first_task.await.unwrap().unwrap();
        first.close();
        excess.close();
    }
}

#[tokio::test]
async fn replacing_same_key_closes_old_session_without_removing_new_registration() {
    let (owner, _, network, genesis, _) = fixture();
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.sessions.sessions = 1;
    config.sessions.sessions_per_network = 1;
    let relay = Relay::new(config).unwrap();
    let (old, old_task) = connected(
        relay.clone(),
        network,
        owner.clone(),
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let (new, new_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), old.closed())
        .await
        .unwrap();
    old_task.await.unwrap().unwrap();
    assert_eq!(relay.sessions(), 1);
    relay.close();
    new_task.await.unwrap().unwrap();
    new.close();
}

#[tokio::test]
async fn close_interrupts_pending_handshakes() {
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let (_a, b) = tokio::io::duplex(1024);
    let running = relay.clone();
    let task = tokio::spawn(async move { running.serve(FramedStream::new(b), [1; 32]).await });
    tokio::task::yield_now().await;
    relay.close();
    let result = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(keywire::relay::server::Error::Closed)));
}

#[tokio::test]
async fn forward_limits_and_idle_request_timeout_release_slots() {
    let (owner, member, network, genesis, membership) = fixture();
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.forwards_per_session = 1;
    config.forwards_per_node = 1;
    config.forward_timeout = Duration::from_millis(100);
    let relay = Relay::new(config).unwrap();
    let (tx, mut rx) = mpsc::channel(4);
    let (node, node_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        Some((3, tx)),
    )
    .await;
    wait_sessions(&relay, 1).await;
    let hello = RelayHello {
        records: vec![genesis.into(), membership.into()],
        ..Default::default()
    };
    let (a, a_task) = connected(relay.clone(), network, member.clone(), hello.clone(), None).await;
    wait_sessions(&relay, 2).await;
    let (b, b_task) = connected(relay.clone(), network, member, hello, None).await;
    wait_sessions(&relay, 3).await;
    let mut idle = a.open_service_stream(2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(matches!(
        forward::request(&a, &NETWORK_NODE, Duration::from_secs(1)).await,
        Err(forward::Error::Busy)
    ));
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(1), idle.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    let mut active = forward::request(&a, &NETWORK_NODE, Duration::from_secs(1))
        .await
        .unwrap();
    let _target = rx.recv().await.unwrap();
    assert!(matches!(
        forward::request(&a, &NETWORK_NODE, Duration::from_secs(1)).await,
        Err(forward::Error::Busy)
    ));
    assert!(matches!(
        forward::request(&b, &NETWORK_NODE, Duration::from_secs(1)).await,
        Err(forward::Error::Busy)
    ));
    active.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match forward::request(&b, &NETWORK_NODE, Duration::from_millis(300)).await {
                Ok(_) => break,
                Err(forward::Error::Busy) => tokio::task::yield_now().await,
                Err(e) => panic!("unexpected refusal: {e}"),
            }
        }
    })
    .await
    .unwrap();
    relay.close();
    node_task.await.unwrap().unwrap();
    a_task.await.unwrap().unwrap();
    b_task.await.unwrap().unwrap();
    node.close();
    a.close();
    b.close();
}

#[tokio::test]
async fn pairing_and_session_lifetimes_are_enforced() {
    let (owner, _, network, genesis, _) = fixture();
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.pair_lifetime = Duration::from_millis(100);
    let relay = Relay::new(config).unwrap();
    let (node, node_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let (pair, pair_task) = connected(
        relay.clone(),
        network,
        Keypair::from_private([4; 32]),
        RelayHello {
            pair_node: NETWORK_NODE.to_vec().into(),
            ..Default::default()
        },
        None,
    )
    .await;
    tokio::time::timeout(Duration::from_secs(1), pair.closed())
        .await
        .unwrap();
    pair_task.await.unwrap().unwrap();
    assert_eq!(relay.sessions(), 1);
    relay.close();
    node_task.await.unwrap().unwrap();
    node.close();
}

#[derive(Debug, Default)]
struct TestService(std::sync::Mutex<Vec<&'static str>>);
impl keywire::relay::server::Service for TestService {
    fn registered(&self, registration: std::sync::Arc<keywire::relay::server::Registration>) {
        assert_eq!(registration.node, NETWORK_NODE);
        assert_eq!(registration.key, Keypair::from_private([1; 32]).public);
        assert_eq!(
            registration.network,
            network_id(&Signer::from_seed(&[9; 32]).public(), "keywire").unwrap()
        );
        let mut credentials = registration.credentials();
        assert!(!credentials.is_empty());
        credentials[0][0] ^= 1;
        assert_ne!(credentials[0][0], registration.credentials()[0][0]);
        self.0.lock().unwrap().push("registered");
    }
    fn ended(&self, _: std::sync::Arc<keywire::relay::server::Registration>) {
        self.0.lock().unwrap().push("ended");
    }
    fn serve(
        &self,
        _: std::sync::Arc<keywire::relay::server::Registration>,
        mut stream: mux::Stream,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        self.0.lock().unwrap().push("serve");
        Box::pin(async move {
            let _ = stream.write_all(&[42]).await;
            let _ = stream.shutdown().await;
        })
    }
}

#[derive(Debug, Default)]
struct GatedService {
    entered: std::sync::atomic::AtomicBool,
    served: std::sync::atomic::AtomicBool,
    release: (std::sync::Mutex<bool>, std::sync::Condvar),
}
impl keywire::relay::server::Service for GatedService {
    fn registered(&self, _: std::sync::Arc<keywire::relay::server::Registration>) {
        self.entered
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut released = self.release.0.lock().unwrap();
        while !*released {
            released = self.release.1.wait(released).unwrap();
        }
    }
    fn ended(&self, _: std::sync::Arc<keywire::relay::server::Registration>) {}
    fn serve(
        &self,
        _: std::sync::Arc<keywire::relay::server::Registration>,
        mut stream: mux::Stream,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        self.served.store(true, std::sync::atomic::Ordering::SeqCst);
        let registered = *self.release.0.lock().unwrap();
        Box::pin(async move {
            let _ = stream.write_all(&[u8::from(registered)]).await;
            let _ = stream.shutdown().await;
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_stream_waits_for_registration_callback() {
    use std::sync::atomic::Ordering;
    let (owner, _, network, genesis, _) = fixture();
    let service = std::sync::Arc::new(GatedService::default());
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(service.clone());
    let relay = Relay::new(config).unwrap();
    let (session, task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !service.entered.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut stream = session.open_service_stream(6).await.unwrap();
    stream.write_all(&[0]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let served_early = service.served.load(Ordering::SeqCst);
    *service.release.0.lock().unwrap() = true;
    service.release.1.notify_all();
    assert!(!served_early);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), stream.read_u8())
            .await
            .unwrap()
            .unwrap(),
        1
    );
    relay.close();
    task.await.unwrap().unwrap();
    session.close();
}

#[tokio::test]
async fn missing_discovery_service_refuses_owner_streams() {
    let (owner, _, network, genesis, _) = fixture();
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let (session, task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let mut stream = session.open_service_stream(6).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), stream.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_REFUSED,
            remote: true
        })
    );
    relay.close();
    task.await.unwrap().unwrap();
    session.close();
}

#[tokio::test]
async fn service_is_owner_only_and_observes_registration_lifecycle() {
    let (owner, member, network, genesis, membership) = fixture();
    let service = std::sync::Arc::new(TestService::default());
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(service.clone());
    let relay = Relay::new(config).unwrap();
    let (owner_session, owner_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let (member_session, member_task) = connected(
        relay.clone(),
        network,
        member,
        RelayHello {
            records: vec![genesis.into(), membership.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 2).await;
    let mut owner_stream = owner_session.open_service_stream(6).await.unwrap();
    assert_eq!(owner_stream.read_u8().await.unwrap(), 42);
    let mut member_stream = member_session.open_service_stream(6).await.unwrap();
    let error = member_stream.read_u8().await.unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_REFUSED,
            remote: true
        })
    );
    relay.close();
    owner_task.await.unwrap().unwrap();
    member_task.await.unwrap().unwrap();
    assert_eq!(
        *service.0.lock().unwrap(),
        vec!["registered", "serve", "ended"]
    );
    owner_session.close();
    member_session.close();
}

async fn publish(
    session: &Session,
    listing: &keywire::discovery::Listing,
) -> keywire::discovery::Status {
    use keywire::discovery;
    let payload = listing.encode().unwrap();
    let mut stream = session.open_service_stream(6).await.unwrap();
    stream
        .write_all(&discovery::frame(&payload, discovery::MAX_LISTING).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut head = [0; 4];
    stream.read_exact(&mut head).await.unwrap();
    let len = u32::from_be_bytes(head) as usize;
    assert!(len <= discovery::MAX_RESULT);
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    discovery::decode_result(&body).unwrap().0
}

#[tokio::test]
async fn discovery_service_lists_resolves_expires_and_withdraws() {
    use keywire::{
        discovery::{Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    let (owner, _, network, genesis, _) = fixture();
    let directory = std::sync::Arc::new(Directory::new(DirectoryConfig::default()).unwrap());
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let (owner, task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let listing = Listing {
        nearby: true,
        reach: "23456789".into(),
        reach_ttl_ms: 50,
        info: b"details".to_vec(),
        ..Default::default()
    };
    assert_eq!(publish(&owner, &listing).await, Status::Ok);
    assert_eq!(directory.reach("23456789").unwrap().node, NETWORK_NODE);
    let nearby = directory.nearby(Some("127.0.0.1".parse().unwrap()));
    assert_eq!(nearby.len(), 1);
    assert_eq!(nearby[0].info, b"details");
    assert!(
        directory
            .nearby(Some("127.0.0.2".parse().unwrap()))
            .is_empty()
    );
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(directory.reach("23456789").is_none());
    assert_eq!(
        directory.nearby(Some("127.0.0.1".parse().unwrap())).len(),
        1
    );
    assert_eq!(publish(&owner, &Listing::default()).await, Status::Ok);
    assert!(
        directory
            .nearby(Some("127.0.0.1".parse().unwrap()))
            .is_empty()
    );
    relay.close();
    task.await.unwrap().unwrap();
    owner.close();
}

#[tokio::test]
async fn discovery_releases_listing_slot_before_answering() {
    use keywire::{
        discovery::{self, Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    let (owner, _, network, genesis, _) = fixture();
    let directory = std::sync::Arc::new(Directory::new(DirectoryConfig::default()).unwrap());
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory);
    let relay = Relay::new(config).unwrap();
    let (owner, task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    for byte in 0..3 {
        let listing = Listing {
            info: vec![byte],
            ..Default::default()
        };
        assert_eq!(publish(&owner, &listing).await, Status::Ok);
    }
    let mut stream = owner.open_service_stream(6).await.unwrap();
    stream
        .write_all(&discovery::frame(&[0xff, 0xff], discovery::MAX_LISTING).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let length = stream.read_u32().await.unwrap() as usize;
    assert!(length <= discovery::MAX_RESULT);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(discovery::decode_result(&body).unwrap().0, Status::Invalid);
    relay.close();
    task.await.unwrap().unwrap();
    owner.close();
}

#[tokio::test]
async fn discovery_refuses_concurrent_listings_until_stalled_stream_ends() {
    use keywire::{
        discovery::{Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    let (owner, _, network, genesis, _) = fixture();
    let directory = std::sync::Arc::new(
        Directory::new(DirectoryConfig {
            listing_timeout: Duration::from_millis(500),
            ..Default::default()
        })
        .unwrap(),
    );
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory);
    let relay = Relay::new(config).unwrap();
    let (owner, task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let mut stalled = owner.open_service_stream(6).await.unwrap();
    stalled.write_all(&[0]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(publish(&owner, &Listing::default()).await, Status::Busy);
    stalled.reset(keywire::mux::CODE_CANCEL).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match publish(&owner, &Listing::default()).await {
                Status::Ok => break,
                Status::Busy => tokio::time::sleep(Duration::from_millis(10)).await,
                other => panic!("unexpected listing status: {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    relay.close();
    task.await.unwrap().unwrap();
    owner.close();
}

#[tokio::test]
async fn discovery_service_enforces_listing_rate_and_frame_bounds() {
    use keywire::{
        discovery::{self, Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    let (owner, _, network, genesis, _) = fixture();
    let directory = std::sync::Arc::new(
        Directory::new(DirectoryConfig {
            listings_per_minute: 2,
            ..Default::default()
        })
        .unwrap(),
    );
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory);
    let relay = Relay::new(config).unwrap();
    let (owner, task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let mut stream = owner.open_service_stream(6).await.unwrap();
    stream
        .write_all(&((discovery::MAX_LISTING + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let n = stream.read_u32().await.unwrap() as usize;
    let mut body = vec![0; n];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(discovery::decode_result(&body).unwrap().0, Status::Invalid);
    assert_eq!(publish(&owner, &Listing::default()).await, Status::Ok);
    assert_eq!(publish(&owner, &Listing::default()).await, Status::Busy);
    // The rate limit takes precedence over even an invalid frame header.
    let mut rejected = owner.open_service_stream(6).await.unwrap();
    rejected.write_all(&[0xff; 4]).await.unwrap();
    rejected.shutdown().await.unwrap();
    let size = rejected.read_u32().await.unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut reply = vec![0; size];
    rejected.read_exact(&mut reply).await.unwrap();
    assert_eq!(discovery::decode_result(&reply).unwrap().0, Status::Busy);
    relay.close();
    task.await.unwrap().unwrap();
    owner.close();
}

#[tokio::test]
async fn discovery_collision_is_atomic_and_registration_cleanup_releases_code() {
    use keywire::{
        discovery::{Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    let (owner, _, network, genesis, _) = fixture();
    let signer = Signer::from_seed(&[12; 32]);
    let network2 = network_id(&signer.public(), "keywire").unwrap();
    let owner2 = Keypair::from_private([11; 32]);
    let genesis2 = record::sign(
        &signer,
        &network2,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner2.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "other".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let directory = std::sync::Arc::new(Directory::new(DirectoryConfig::default()).unwrap());
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let (one, one_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    let (two, two_task) = connected(
        relay.clone(),
        network2,
        owner2,
        RelayHello {
            records: vec![genesis2.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 2).await;
    let listing = Listing {
        reach: "23456789".into(),
        reach_ttl_ms: 60_000,
        ..Default::default()
    };
    assert_eq!(publish(&one, &listing).await, Status::Ok);
    assert_eq!(publish(&two, &listing).await, Status::Collision);
    assert_eq!(directory.reach("23456789").unwrap().network, network);
    let short = Listing {
        reach_ttl_ms: 50,
        ..listing.clone()
    };
    assert_eq!(publish(&one, &short).await, Status::Ok);
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert!(directory.reach("23456789").is_none());
    assert_eq!(publish(&two, &listing).await, Status::Ok);
    assert_eq!(directory.reach("23456789").unwrap().network, network2);
    one.close();
    one_task.await.unwrap().unwrap();
    assert_eq!(directory.reach("23456789").unwrap().network, network2);
    relay.close();
    two_task.await.unwrap().unwrap();
    two.close();
}

#[tokio::test]
async fn forwarded_ik_connects_end_to_end_through_relay() {
    use keywire::{
        connection::{HandshakeConfig, RosterAdmission},
        path::Path,
        relay::incoming,
        roster::state::State,
    };
    struct Capture<P> {
        path: P,
        observed: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }
    impl<P: Path> Path for Capture<P> {
        async fn send(&self, message: &[u8]) -> std::io::Result<()> {
            {
                let mut observed = self.observed.lock().unwrap();
                let remaining = 65_536_usize.saturating_sub(observed.len());
                observed.extend_from_slice(&message[..message.len().min(remaining)]);
            }
            self.path.send(message).await
        }
        async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.path.receive(buffer).await
        }
        async fn close(&self) -> std::io::Result<()> {
            self.path.close().await
        }
    }
    let (owner_key, member_key, network, genesis, membership) = fixture();
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let (owner_session, owner_task) = connected(
        relay.clone(),
        network,
        owner_key.clone(),
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        None,
    )
    .await;
    let mut incoming =
        incoming::install(&owner_session, incoming::Config::default(), || true).unwrap();
    wait_sessions(&relay, 1).await;
    let (member_session, member_task) = connected(
        relay.clone(),
        network,
        member_key.clone(),
        RelayHello {
            records: vec![genesis.clone().into(), membership.clone().into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 2).await;
    let make_config = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair,
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    let dial_config = make_config(member_key);
    let accept_config = make_config(owner_key.clone());
    let refs = [&genesis[..], &membership[..]];
    let mut roster = State::new(network, "keywire").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    roster.apply(std::slice::from_ref(&genesis), now).unwrap();
    let accept = async {
        let delivered = incoming.recv().await.unwrap();
        let mut admission = RosterAdmission {
            roster: &mut roster,
            now_ms: now,
        };
        delivered
            .accept_device(&accept_config, &mut admission, mux::Config::default())
            .await
            .unwrap()
    };
    let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::with_capacity(65_536)));
    let capture = observed.clone();
    let dial = async {
        let stream = forward::request(&member_session, &NETWORK_NODE, Duration::from_secs(2))
            .await
            .unwrap();
        let path = Capture {
            path: FramedStream::from_mux(stream),
            observed: capture,
        };
        keywire::connection::dial(
            path,
            &dial_config,
            owner_key.public(),
            &refs,
            mux::Config::default(),
        )
        .await
    };
    let (dialed, accepted) = tokio::join!(dial, accept);
    let dialed = dialed.unwrap();
    let sender = dialed.open_stream().await.unwrap();
    let receiver = accepted.accept_stream().await.unwrap();
    let marker = b"synthetic relay plaintext marker";
    let mut written = 0;
    while written < marker.len() {
        written += sender.write(&marker[written..]).await.unwrap();
    }
    let mut data = [0; 32];
    let mut read = 0;
    while read < data.len() {
        read += receiver.read(&mut data[read..]).await.unwrap();
    }
    assert_eq!(&data, marker);
    receiver.write(marker).await.unwrap();
    let mut reply = [0; 32];
    let mut read = 0;
    while read < reply.len() {
        read += sender.read(&mut reply[read..]).await.unwrap();
    }
    assert_eq!(&reply, marker);
    {
        let bytes = observed.lock().unwrap();
        assert!(bytes.len() >= marker.len());
        assert!(!bytes.windows(marker.len()).any(|window| window == marker));
    }
    assert!(!dialed.loopback() && !accepted.loopback());
    assert_eq!(dialed.peer_key(), owner_key.public());
    dialed.close();
    accepted.close();
    relay.close();
    owner_task.await.unwrap().unwrap();
    member_task.await.unwrap().unwrap();
    owner_session.close();
    member_session.close();
}

#[tokio::test]
async fn relay_pairing_and_knock_complete_end_to_end_handshakes() {
    use keywire::{
        pairing::Invite,
        path::NoiseTransport,
        proto::v1::PairRequest,
        relay::{
            incoming,
            pair::{self, responder},
        },
        roster::store::{MemoryStore, Roster},
    };
    use std::sync::Arc;
    for (secret, owner_request) in [
        (None, false),
        (Some([42; 32]), false),
        (Some([42; 32]), true),
    ] {
        let (owner, _, network, genesis, _) = fixture();
        let signer = Signer::from_seed(&[9; 32]);
        let device = Keypair::from_private([5; 32]);
        let seed = [77; 32];
        let signing = if secret.is_some() || owner_request {
            Some(Signer::from_seed(&seed).public())
        } else {
            None
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster.apply(std::slice::from_ref(&genesis), now).unwrap();
        let config_responder = responder::Config {
            app: "example.test".into(),
            network,
            keypair: owner.clone(),
            signer,
            domain: Default::default(),
            roster: Arc::new(roster),
            invites: Arc::new(std::sync::RwLock::new(
                secret
                    .map(|secret| {
                        vec![Invite {
                            id: [7; 16],
                            secret,
                        }]
                    })
                    .unwrap_or_default(),
            )),
            knocks: true,
            features: 0,
            handshake_timeout: Duration::from_secs(2),
            pair_timeout: Duration::from_secs(2),
            idle_timeout: Duration::from_millis(100),
        };
        let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
        let (owner_session, owner_task) = connected(
            relay.clone(),
            network,
            owner.clone(),
            RelayHello {
                records: vec![genesis.clone().into()],
                ..Default::default()
            },
            None,
        )
        .await;
        let mut inbox = incoming::install(
            &owner_session,
            incoming::Config {
                knocks: true,
                ..Default::default()
            },
            || true,
        )
        .unwrap();
        wait_sessions(&relay, 1).await;
        let (pair_session, pair_task) = connected(
            relay.clone(),
            network,
            Keypair::from_private([4; 32]),
            RelayHello {
                pair_node: NETWORK_NODE.to_vec().into(),
                knock: secret.is_none(),
                ..Default::default()
            },
            None,
        )
        .await;
        wait_sessions(&relay, 2).await;
        let approved_code = Arc::new(std::sync::Mutex::new(None));
        let captured_code = approved_code.clone();
        let responder = async {
            let path = inbox.recv().await.unwrap().into_path();
            let accepted = responder::accept(path, &config_responder, |pairing| async move {
                *captured_code.lock().unwrap() = Some(pairing.code.clone());
                assert_eq!(pairing.request.name, "new device");
                assert_eq!(pairing.knock, secret.is_none());
                assert_eq!(
                    pairing.invite,
                    if secret.is_some() { [7; 16] } else { [0; 16] }
                );
                tokio::time::sleep(Duration::from_millis(35)).await;
                responder::Approval {
                    allow: true,
                    ..Default::default()
                }
            })
            .await
            .unwrap();
            assert_eq!(accepted.peer, device.public());
            (accepted.path, accepted.handshake)
        };
        let config = pair::Config {
            app: "example.test".into(),
            network,
            keypair: device.clone(),
            remote: owner.public(),
            domain: Default::default(),
            secret,
            handshake_timeout: Duration::from_secs(2),
            pair_timeout: Duration::from_secs(2),
            keepalive: Duration::from_millis(10),
        };
        let request = PairRequest {
            kind: if owner_request { 2 } else { 1 },
            name: "new device".into(),
            signing_key: signing.map_or_else(Vec::new, |v| v.to_vec()).into(),
            ..Default::default()
        };
        let verify = pair::FreshRosterVerifier {
            network,
            domain: Default::default(),
            now_ms: now,
        };
        let mut observed = String::new();
        let dial = pair::initiate(
            &pair_session,
            &NETWORK_NODE,
            config,
            request,
            signing.as_ref().map(|_| &seed),
            &verify,
            |code| observed = code.to_owned(),
        );
        let (accepted, (path, mut hs)) = tokio::join!(dial, responder);
        let mut accepted = accepted.unwrap();
        assert_eq!(observed.len(), 6);
        assert_eq!(
            approved_code.lock().unwrap().as_deref(),
            Some(observed.as_str())
        );
        assert_eq!(accepted.confirmation.credentials.len(), 2);
        let (send, recv) = accepted.handshake.ciphers().unwrap();
        let initiator = Session::new(
            std::sync::Arc::new(NoiseTransport::new(
                accepted.path,
                send.clone(),
                recv.clone(),
            )),
            mux::Config {
                dialer: true,
                ..Default::default()
            },
        )
        .unwrap();
        let (send, recv) = hs.ciphers().unwrap();
        let responder = Session::new(
            std::sync::Arc::new(NoiseTransport::new(path, send.clone(), recv.clone())),
            mux::Config::default(),
        )
        .unwrap();
        let mut outgoing = initiator.open_service_stream(0).await.unwrap();
        let mut incoming = responder.accept_stream().await.unwrap();
        outgoing.write_all(b"paired").await.unwrap();
        let mut message = [0; 6];
        incoming.read_exact(&mut message).await.unwrap();
        assert_eq!(&message, b"paired");
        initiator.close();
        responder.close();
        relay.close();
        owner_task.await.unwrap().unwrap();
        pair_task.await.unwrap().unwrap();
        owner_session.close();
        pair_session.close();
    }
}

#[test]
fn pairing_credentials_require_requested_role_key_and_valid_chain() {
    use keywire::{
        pairing::{ExpectedGrant, PairKind, PairingCredentialVerifier},
        relay::pair::FreshRosterVerifier,
    };
    let (owner, member, network, genesis, membership) = fixture();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let verifier = FreshRosterVerifier {
        network,
        domain: Default::default(),
        now_ms: now,
    };
    let credentials = vec![genesis.clone().into(), membership.clone().into()];
    let expected = ExpectedGrant {
        noise_key: member.public(),
        kind: PairKind::Device,
        signing_key: None,
    };
    assert!(verifier.verify(&credentials, &expected).is_ok());
    assert!(
        verifier
            .verify(
                &credentials,
                &ExpectedGrant {
                    signing_key: Some([9; 32]),
                    ..expected
                }
            )
            .is_err()
    );
    assert!(
        verifier
            .verify(
                &credentials,
                &ExpectedGrant {
                    kind: PairKind::Node,
                    ..expected
                }
            )
            .is_err()
    );
    assert!(
        verifier
            .verify(
                &credentials,
                &ExpectedGrant {
                    noise_key: [8; 32],
                    ..expected
                }
            )
            .is_err()
    );
    assert!(
        verifier
            .verify(&[genesis.into(), vec![1, 2, 3].into()], &expected)
            .is_err()
    );
    let owner_expected = ExpectedGrant {
        noise_key: owner.public(),
        kind: PairKind::Node,
        signing_key: Some(Signer::from_seed(&[9; 32]).public()),
    };
    assert!(verifier.verify(&credentials, &owner_expected).is_ok());
}

#[tokio::test]
async fn network_tracks_relayed_forward_and_prefers_direct_upgrade() {
    use keywire::{
        compress::negotiation::Mode,
        connection::HandshakeConfig,
        limits::Limits,
        network::{Config as NetworkConfig, Network, PathKind},
        relay::{incoming, network as relay_network},
        roster::store::{MemoryStore, Roster},
    };
    use std::sync::Arc;
    let (owner_key, member_key, network, genesis, membership) = fixture();
    let owner_public = owner_key.public();
    let member_public = member_key.public();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let make_network = |keypair| {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster
            .apply(&[genesis.clone(), membership.clone()], now)
            .unwrap();
        Network::new(NetworkConfig {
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
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap()
    };
    let owner_network = make_network(owner_key.clone());
    let member_network = make_network(member_key.clone());
    let relay = Relay::new(Config::new(Keypair::from_private([83; 32]))).unwrap();
    let (owner_session, owner_task) = connected(
        relay.clone(),
        network,
        owner_key,
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        None,
    )
    .await;
    let mut delivered =
        incoming::install(&owner_session, incoming::Config::default(), || true).unwrap();
    wait_sessions(&relay, 1).await;
    let (member_session, member_task) = connected(
        relay.clone(),
        network,
        member_key,
        RelayHello {
            records: vec![genesis.into(), membership.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 2).await;
    let relay_url = "ws://relay.test";
    let accept = async {
        delivered
            .recv()
            .await
            .unwrap()
            .accept_network(&owner_network, relay_url)
            .await
            .unwrap()
    };
    let dial = relay_network::dial(
        &member_network,
        &member_session,
        relay_url,
        NETWORK_NODE,
        owner_public,
        Duration::from_secs(2),
    );
    let (dialed, accepted) = tokio::join!(dial, accept);
    let dialed = dialed.unwrap();
    assert!(dialed.peer().unwrap().relayed && dialed.peer().unwrap().forwarded);
    assert!(accepted.peer().unwrap().relayed && accepted.peer().unwrap().forwarded);
    assert_eq!(
        member_network.path(owner_public).unwrap().kind,
        PathKind::Relayed
    );
    assert_eq!(owner_network.path(member_public).unwrap().via, relay_url);
    let outgoing = member_network
        .open_stream(owner_public, false)
        .await
        .unwrap();
    let (peer, incoming) = owner_network.accept_stream().await.unwrap();
    assert!(peer.relayed);
    outgoing.write(b"through relay").await.unwrap();
    let mut data = [0; 13];
    let mut filled = 0;
    while filled < data.len() {
        filled += incoming.read(&mut data[filled..]).await.unwrap();
    }
    assert_eq!(&data, b"through relay");
    let (forward_left, forward_right) = tokio::io::duplex(131_080);
    let forwarder = "09".repeat(32);
    let permit = owner_network.try_accept().unwrap();
    let (forwarded, accepted_forwarded) = tokio::join!(
        member_network.dial_carried_path(
            FramedStream::new(forward_left),
            owner_public,
            PathKind::Forwarded,
            &forwarder
        ),
        permit.accept_carried(
            FramedStream::new(forward_right),
            PathKind::Forwarded,
            &forwarder
        ),
    );
    let forwarded = forwarded.unwrap();
    let accepted_forwarded = accepted_forwarded.unwrap();
    assert!(forwarded.peer().unwrap().forwarded && !forwarded.peer().unwrap().relayed);
    assert!(
        accepted_forwarded.peer().unwrap().forwarded && !accepted_forwarded.peer().unwrap().relayed
    );
    assert_eq!(
        member_network.path(owner_public).unwrap().kind,
        PathKind::Forwarded
    );
    assert_eq!(owner_network.path(member_public).unwrap().via, forwarder);
    let (left, right) = tokio::io::duplex(131_080);
    let (direct, accepted_direct) = tokio::join!(
        member_network.dial_path(FramedStream::new(left), owner_public),
        owner_network.accept_path(FramedStream::new(right))
    );
    let direct = direct.unwrap();
    let accepted_direct = accepted_direct.unwrap();
    assert_eq!(
        member_network.path(owner_public).unwrap().kind,
        PathKind::Direct
    );
    assert_eq!(
        owner_network.path(member_public).unwrap().kind,
        PathKind::Direct
    );
    assert!(!direct.peer().unwrap().relayed);
    assert!(!accepted_direct.peer().unwrap().forwarded);
    assert_eq!(member_network.peers()[0].path.kind, PathKind::Direct);
    member_network.close();
    owner_network.close();
    relay.close();
    owner_session.close();
    member_session.close();
    owner_task.await.unwrap().unwrap();
    member_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn relay_pairing_refusals_do_not_grant_membership() {
    use keywire::{
        pairing::Invite,
        proto::v1::PairRequest,
        relay::{
            incoming,
            pair::{self, responder},
        },
        roster::store::{MemoryStore, Roster},
    };
    use std::sync::Arc;
    for case in 0..9 {
        let (owner, _, network, genesis, _) = fixture();
        let device = Keypair::from_private([105; 32]);
        let signer = Signer::from_seed(&[9; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster.apply(std::slice::from_ref(&genesis), now).unwrap();
        let roster = Arc::new(roster);
        let secret = if case == 0 || case == 6 || case == 8 {
            None
        } else {
            Some(if case == 1 { [43; 32] } else { [42; 32] })
        };
        let response = responder::Config {
            app: "example.test".into(),
            network,
            keypair: owner.clone(),
            signer,
            domain: Default::default(),
            roster: roster.clone(),
            invites: Arc::new(std::sync::RwLock::new(vec![Invite {
                id: [7; 16],
                secret: [42; 32],
            }])),
            knocks: case == 6,
            features: 0,
            handshake_timeout: Duration::from_secs(2),
            pair_timeout: Duration::from_secs(1),
            idle_timeout: Duration::from_millis(40),
        };
        let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
        let (owner_session, owner_task) = connected(
            relay.clone(),
            network,
            owner.clone(),
            RelayHello {
                records: vec![genesis.into()],
                ..Default::default()
            },
            None,
        )
        .await;
        let mut inbox = incoming::install(
            &owner_session,
            incoming::Config {
                knocks: true,
                ..Default::default()
            },
            || true,
        )
        .unwrap();
        wait_sessions(&relay, 1).await;
        let (pair_session, pair_task) = connected(
            relay.clone(),
            network,
            Keypair::from_private([104; 32]),
            RelayHello {
                pair_node: NETWORK_NODE.to_vec().into(),
                knock: case == 7 || (secret.is_none() && case != 8),
                ..Default::default()
            },
            None,
        )
        .await;
        wait_sessions(&relay, 2).await;
        let seed = [77; 32];
        let signing = Signer::from_seed(&seed);
        let request = PairRequest {
            kind: if case == 4 { 2 } else { 1 },
            name: "new device".into(),
            signing_key: if case == 4 {
                signing.public().to_vec().into()
            } else {
                Vec::new().into()
            },
            ..Default::default()
        };
        let initiator_config = pair::Config {
            app: "example.test".into(),
            network,
            keypair: device.clone(),
            remote: owner.public(),
            domain: Default::default(),
            secret,
            handshake_timeout: Duration::from_secs(2),
            pair_timeout: Duration::from_secs(1),
            keepalive: if case == 5 {
                Duration::from_millis(200)
            } else {
                Duration::from_millis(10)
            },
        };
        let verify = pair::FreshRosterVerifier {
            network,
            domain: Default::default(),
            now_ms: now,
        };
        let sender = pair::initiate(
            &pair_session,
            &NETWORK_NODE,
            initiator_config,
            request,
            if case == 4 { Some(&seed) } else { None },
            &verify,
            |_| {},
        );
        let receiver = async {
            let path = inbox.recv().await.unwrap().into_path();
            responder::accept(path, &response, |_| async move {
                if case == 5 {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                responder::Approval {
                    allow: case != 2 && case != 6,
                    expires_ms: if case == 3 { (now - 1) as u64 } else { 0 },
                    temporary: case == 4,
                    meta: Vec::new(),
                }
            })
            .await
        };
        let (sent, received) = tokio::join!(sender, receiver);
        assert!(sent.is_err(), "case {case}");
        assert!(received.is_err(), "case {case}");
        assert!(
            roster
                .snapshot()
                .unwrap()
                .admit(&device.public(), now)
                .is_none(),
            "case {case}"
        );
        relay.close();
        owner_session.close();
        pair_session.close();
        owner_task.await.unwrap().unwrap();
        pair_task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn discovery_replaced_session_keeps_only_its_own_listing() {
    use keywire::{
        discovery::{Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    let (owner, _, network, genesis, _) = fixture();
    let directory = std::sync::Arc::new(
        Directory::new(DirectoryConfig {
            max_sessions: 1,
            ..Default::default()
        })
        .unwrap(),
    );
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let (old, old_task) = connected(
        relay.clone(),
        network,
        owner.clone(),
        RelayHello {
            records: vec![genesis.clone().into()],
            ..Default::default()
        },
        None,
    )
    .await;
    wait_sessions(&relay, 1).await;
    assert_eq!(
        publish(
            &old,
            &Listing {
                nearby: true,
                reach: "ABCD2345".into(),
                reach_ttl_ms: 60_000,
                ..Default::default()
            }
        )
        .await,
        Status::Ok
    );
    assert!(directory.reach("ABCD2345").is_some());
    let (new, new_task) = connected(
        relay.clone(),
        network,
        owner,
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        None,
    )
    .await;
    assert_eq!(
        publish(
            &new,
            &Listing {
                nearby: true,
                reach: "WXYZ2345".into(),
                reach_ttl_ms: 60_000,
                ..Default::default()
            }
        )
        .await,
        Status::Ok
    );
    tokio::time::timeout(Duration::from_secs(2), old.closed())
        .await
        .unwrap();
    old_task.await.unwrap().unwrap();
    assert!(directory.reach("ABCD2345").is_none());
    assert_eq!(directory.reach("WXYZ2345").unwrap().name, "owner");
    assert_eq!(
        directory.nearby(Some("127.0.0.1".parse().unwrap())).len(),
        1
    );
    relay.close();
    new_task.await.unwrap().unwrap();
    new.close();
}
