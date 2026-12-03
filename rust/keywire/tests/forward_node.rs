use keywire::{
    compress::negotiation::Mode,
    connection::{Conn, HandshakeConfig},
    forward,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config, Network},
    path::FramedStream,
    proto::v1::RecordPayload,
    roster::{
        network_id, record,
        store::{MemoryStore, Roster},
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Fixture {
    owner: Network,
    requester: Network,
    target: Network,
    requester_conn: Conn,
    target_conn: Conn,
    target_key: [u8; 32],
    owner_key: [u8; 32],
    signer: Signer,
    id: [u8; 32],
    now: i64,
}
async fn fixture(sync: bool) -> Fixture {
    let signer = Signer::from_seed(&[109; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let owner_key = Keypair::from_private([101; 32]);
    let requester_key = Keypair::from_private([102; 32]);
    let target_key = Keypair::from_private([103; 32]);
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
            subject_noise_key: owner_key.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![7; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = |key: &Keypair, seq| {
        record::sign(
            &signer,
            &id,
            &RecordPayload {
                kind: 1,
                seq,
                subject_noise_key: key.public.to_vec().into(),
                name: "member".into(),
                expires_ms: (now + 3_600_000) as u64,
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let records = vec![
        genesis,
        member(&requester_key, now as u64),
        member(&target_key, now as u64 + 1),
    ];
    let make = |keypair| {
        let (roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster.apply(&records, now).unwrap();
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
            limits: Limits {
                forwards_per_conn: 1,
                ..Limits::default()
            },
            compression: Mode::Off,
            passive: true,
            extensions: vec![],
        })
        .unwrap()
    };
    let owner = make(owner_key.clone());
    let requester = make(requester_key);
    let target = make(target_key.clone());
    if sync {
        use keywire::roster_sync::SessionConfig;
        use keywire::roster_sync_trigger::{Coordinator, TriggerConfig};
        for network in [&owner, &target, &requester] {
            let backend = Arc::new(SyncBackend(network.roster().clone()));
            Coordinator::new(
                network.roster().clone(),
                backend,
                network.local_key(),
                SessionConfig::default(),
                TriggerConfig::default(),
            )
            .unwrap()
            .bind(network)
            .unwrap();
        }
    }
    let (a, b) = tokio::io::duplex(131_080);
    let (requester_conn, accepted) = tokio::join!(
        requester.dial_path(FramedStream::new(a), owner_key.public),
        owner.accept_path(FramedStream::new(b))
    );
    let requester_conn = requester_conn.unwrap();
    accepted.unwrap();
    let (a, b) = tokio::io::duplex(131_080);
    let (target_conn, accepted) = tokio::join!(
        target.dial_path(FramedStream::new(a), owner_key.public),
        owner.accept_path(FramedStream::new(b))
    );
    let target_conn = target_conn.unwrap();
    accepted.unwrap();
    Fixture {
        owner,
        requester,
        target,
        requester_conn,
        target_conn,
        target_key: target_key.public,
        owner_key: owner_key.public,
        signer,
        id,
        now,
    }
}

#[tokio::test]
async fn member_dial_asks_every_connected_owner() {
    use keywire::{network::PathKind, path::Path};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SilentPath {
        inner: FramedStream<tokio::io::DuplexStream>,
        silent: Arc<AtomicBool>,
    }
    impl Path for SilentPath {
        async fn send(&self, message: &[u8]) -> std::io::Result<()> {
            if self.silent.load(Ordering::SeqCst) {
                Ok(())
            } else {
                self.inner.send(message).await
            }
        }
        async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.inner.receive(buffer).await
        }
        async fn close(&self) -> std::io::Result<()> {
            self.inner.close().await
        }
    }

    let f = fixture(false).await;
    let second_signer = (110..=u8::MAX)
        .map(|seed| Signer::from_seed(&[seed; 32]))
        .find(|signer| signer.public() > f.signer.public())
        .unwrap();
    let second_key = Keypair::from_private([104; 32]);
    let add_owner = record::sign(
        &f.signer,
        &f.id,
        &RecordPayload {
            kind: 3,
            seq: (f.now + 2) as u64,
            subject_noise_key: second_key.public.to_vec().into(),
            subject_signing_key: second_signer.public().to_vec().into(),
            name: "second owner".into(),
            node_id: vec![8; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    for network in [&f.owner, &f.requester, &f.target] {
        network
            .roster()
            .apply(std::slice::from_ref(&add_owner), f.now + 2)
            .unwrap();
    }
    assert_eq!(
        f.requester.roster().snapshot().unwrap().owners()[0].noise_key,
        f.owner_key,
        "the owner without the target must be tried first"
    );
    let (second_roster, _) =
        Roster::open(f.id, "keywire", Arc::new(MemoryStore::default()), f.now + 2).unwrap();
    second_roster
        .apply(&f.owner.roster().snapshot().unwrap().records(), f.now + 2)
        .unwrap();
    let second = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: f.id,
            keypair: second_key.clone(),
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        host_secret: None,
        domain: Default::default(),
        roster: Arc::new(second_roster),
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    f.target_conn.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.owner.connected(f.target_key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    f.requester_conn.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.requester.connected(f.owner_key) || f.owner.connected(f.requester.local_key()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let silent = Arc::new(AtomicBool::new(false));
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        f.requester.dial_path(FramedStream::new(left), f.owner_key),
        f.owner.accept_path(SilentPath {
            inner: FramedStream::new(right),
            silent: silent.clone(),
        })
    );
    dialed.unwrap();
    accepted.unwrap();
    silent.store(true, Ordering::SeqCst);
    for member in [&f.requester, &f.target] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            member.dial_path(FramedStream::new(left), second_key.public),
            second.accept_path(FramedStream::new(right))
        );
        dialed.unwrap();
        accepted.unwrap();
    }
    let (stream, incoming) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            f.requester.open_stream(f.target_key, false),
            f.target.accept_stream()
        )
    })
    .await
    .unwrap();
    let stream = stream.unwrap();
    let (peer, incoming) = incoming.unwrap();
    assert_eq!(peer.key, f.requester.local_key());
    stream.write(b"forwarded").await.unwrap();
    let mut data = [0; 9];
    assert_eq!(incoming.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"forwarded");
    incoming.write(b"back").await.unwrap();
    let mut response = [0; 4];
    assert_eq!(stream.read(&mut response).await.unwrap(), response.len());
    assert_eq!(&response, b"back");
    let route = f.requester.path(f.target_key).unwrap();
    assert_eq!(route.kind, PathKind::Forwarded);
    assert_eq!(route.via, hex::encode(second_key.public));
    let reverse = f.target.path(f.requester.local_key()).unwrap();
    assert_eq!(reverse.kind, PathKind::Forwarded);
    assert_eq!(reverse.via, hex::encode(second_key.public));
    f.owner.close();
    f.requester.close();
    f.target.close();
    second.close();
}

#[tokio::test]
async fn node_forwards_refuses_bad_targets_and_revokes_both_legs() {
    let f = fixture(false).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    f.target_conn
        .session()
        .register_service(3, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    assert!(matches!(
        forward::request(
            f.requester_conn.session(),
            &f.owner_key,
            Duration::from_secs(2)
        )
        .await,
        Err(forward::Error::NotAdmitted)
    ));
    let mut a = forward::request(
        f.requester_conn.session(),
        &f.target_key,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut b = rx.recv().await.unwrap();
    a.write_all(b"one").await.unwrap();
    let mut data = [0; 3];
    b.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"one");
    b.write_all(b"two").await.unwrap();
    a.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"two");
    let revoked = record::sign(
        &f.signer,
        &f.id,
        &RecordPayload {
            kind: 2,
            seq: (f.now + 5) as u64,
            subject_noise_key: f.target_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    f.owner.roster().apply(&[revoked], f.now + 5).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), a.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>())
            .map(|e| e.code),
        Some(keywire::mux::CODE_REFUSED)
    );
    // The target's carrier may close before its reset is delivered.
    assert!(
        tokio::time::timeout(Duration::from_secs(2), b.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    f.requester.close();
    f.target.close();
    f.owner.close();
}

#[tokio::test]
async fn node_enforces_one_hop_and_per_connection_limit() {
    let f = fixture(false).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    f.target_conn
        .session()
        .register_service(3, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    let _first = forward::request(
        f.requester_conn.session(),
        &f.target_key,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let _second = rx.recv().await.unwrap();
    assert!(matches!(
        forward::request(
            f.requester_conn.session(),
            &f.target_key,
            Duration::from_secs(2)
        )
        .await,
        Err(forward::Error::Busy)
    ));
    f.target_conn.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while f.owner.connected(f.target_key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        forward::request(
            f.requester_conn.session(),
            &f.target_key,
            Duration::from_secs(2)
        )
        .await,
        Err(forward::Error::Unreachable)
    ));
    use keywire::network::PathKind;
    let via = "09".repeat(32);
    let (a, b) = tokio::io::duplex(131_080);
    let (out, incoming) = tokio::join!(
        f.target
            .dial_carried_path(FramedStream::new(a), f.owner_key, PathKind::Forwarded, &via),
        f.owner.try_accept().unwrap().accept_carried(
            FramedStream::new(b),
            PathKind::Forwarded,
            &via
        )
    );
    let (out, incoming) = (out.unwrap(), incoming.unwrap());
    assert!(matches!(
        forward::request(
            f.requester_conn.session(),
            &f.target_key,
            Duration::from_secs(2)
        )
        .await,
        Err(forward::Error::Unreachable)
    ));
    out.close();
    incoming.close();
    let (a, b) = tokio::io::duplex(131_080);
    let (out, incoming) = tokio::join!(
        f.target.dial_carried_path(
            FramedStream::new(a),
            f.owner_key,
            PathKind::Relayed,
            "ws://relay.test"
        ),
        f.owner.try_accept().unwrap().accept_carried(
            FramedStream::new(b),
            PathKind::Relayed,
            "ws://relay.test"
        )
    );
    let (out, _incoming) = (out.unwrap(), incoming.unwrap());
    let (tx, mut delivered) = tokio::sync::mpsc::channel(1);
    out.session()
        .register_service(3, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    let _relayed = forward::request(
        f.requester_conn.session(),
        &f.target_key,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(delivered.recv().await.is_some());
    f.requester.close();
    f.target.close();
    f.owner.close();
}

struct SyncBackend(Arc<Roster>);
impl keywire::roster_sync::Backend for SyncBackend {
    fn snapshot(&self) -> Result<keywire::roster::state::State, keywire::roster::store::Error> {
        self.0.snapshot()
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), keywire::roster::store::Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        self.0.apply(records, now)?;
        Ok(())
    }
}

#[tokio::test]
async fn revocation_interrupts_real_forward_before_final_sync() {
    let f = fixture(true).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    f.target_conn
        .session()
        .register_service(3, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    let mut first = forward::request(
        f.requester_conn.session(),
        &f.target_key,
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    let mut second = rx.recv().await.unwrap();
    let revoked = record::sign(
        &f.signer,
        &f.id,
        &RecordPayload {
            kind: 2,
            seq: (f.now + 5) as u64,
            subject_noise_key: f.target_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    f.owner.roster().apply(&[revoked], f.now + 5).unwrap();
    assert!(!f.owner.connected(f.target_key));
    for leg in [&mut first, &mut second] {
        let error = tokio::time::timeout(Duration::from_secs(2), leg.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>())
                .map(|e| e.code),
            Some(keywire::mux::CODE_REFUSED)
        );
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while !f.target.roster().snapshot().unwrap().revoked(&f.target_key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    f.requester.close();
    f.target.close();
    f.owner.close();
}
