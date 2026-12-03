use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    connection_stream::StreamError,
    identity::{Keypair, Signer},
    limits::Limits,
    mux,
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

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
type Fixtures = (
    Network,
    Network,
    Arc<Roster>,
    Signer,
    [u8; 32],
    [u8; 32],
    [u8; 32],
);
fn fixtures() -> Fixtures {
    fixtures_with_extensions(vec![], vec![])
}
fn fixtures_with_extensions(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
) -> Fixtures {
    fixtures_with_options(a_ext, b_ext, true, true)
}
fn fixtures_with_options(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
    passive_a: bool,
    passive_b: bool,
) -> Fixtures {
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let a = Keypair::from_private([1; 32]);
    let b = Keypair::from_private([2; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: a.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now() as u64,
            subject_noise_key: b.public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_roster = || {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
        roster
            .apply(&[genesis.clone(), member.clone()], now())
            .unwrap();
        Arc::new(roster)
    };
    let ra = make_roster();
    let rb = make_roster();
    let ak = a.public;
    let bk = b.public;
    static NEXT_SECRET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let unique = NEXT_SECRET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "keywire-test-{}-{unique}/loopback-secret",
        std::process::id()
    ));
    let host_secret = Arc::new(keywire::hostsecret::HostSecret::new(path, "test-host").unwrap());
    let cfg = |keypair, roster, extensions, passive| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: Some(host_secret.clone()),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive,
        extensions,
    };
    (
        Network::new(cfg(a, ra.clone(), a_ext, passive_a)).unwrap(),
        Network::new(cfg(b, rb, b_ext, passive_b)).unwrap(),
        ra,
        signer,
        network,
        ak,
        bk,
    )
}
#[tokio::test]
async fn revoked_member_streams_are_refused_before_apply_returns() {
    let (a, b, roster, signer, network, _ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    local.unwrap();
    remote.unwrap();
    let stream = a.open_stream(bk, false).await.unwrap();
    let (_, peer_stream) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    peer_stream.write(b"buffered").await.unwrap();
    peer_stream.flush().await.unwrap();
    let mut watch = a.watch();
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 1).unwrap();
    assert!(!a.connected(bk));
    assert!(a.path(bk).is_none());
    assert!(a.peers().iter().all(|p| p.peer.key != bk));
    assert!(watch.has_changed().unwrap());
    let mut buf = [0; 8];
    for error in [
        stream.read(&mut buf).await.unwrap_err(),
        stream.write(b"x").await.unwrap_err(),
    ] {
        let StreamError::Io(error) = error else {
            panic!("unexpected stream error: {error:?}");
        };
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    let _ = watch.borrow_and_update();
    a.close();
    b.close();
}

#[tokio::test]
async fn grant_discards_decompressed_bytes_before_returning() {
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    local.unwrap();
    remote.unwrap();
    let stream = a.open_stream(bk, true).await.unwrap();
    assert!(stream.compressed());
    let (_, peer) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    peer.write(&[b'x'; 1024]).await.unwrap();
    peer.flush().await.unwrap();
    let mut byte = [0; 1];
    assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
    assert_eq!(byte, [b'x']);
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(!a.connected(bk));
    let StreamError::Io(error) = stream.read(&mut byte).await.unwrap_err() else {
        panic!("expected stream reset")
    };
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_REFUSED);
    assert!(!reset.remote);
    a.close();
    b.close();
}

#[tokio::test]
async fn grant_drops_queued_streams_and_wakes_blocked_readers() {
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (_local, remote) = (local.unwrap(), remote.unwrap());
    let active = Arc::new(a.open_stream(bk, false).await.unwrap());
    let _ = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let queued = b.open_stream(ak, false).await.unwrap();
    queued.write(b"queued").await.unwrap();
    queued.flush().await.unwrap();
    remote.probe(Duration::from_secs(2)).await.unwrap();
    let (started, started_rx) = tokio::sync::oneshot::channel();
    let reader = active.clone();
    let blocked = tokio::spawn(async move {
        let _ = started.send(());
        reader.read(&mut [0; 1]).await
    });
    started_rx.await.unwrap();
    tokio::task::yield_now().await;
    assert!(!blocked.is_finished());
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    let error = tokio::time::timeout(Duration::from_millis(500), blocked)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    let StreamError::Io(error) = error else {
        panic!("expected stream reset")
    };
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_REFUSED);
    assert!(!reset.remote);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), a.accept_stream())
            .await
            .is_err()
    );
    a.close();
    b.close();
}

struct SyncBackend {
    roster: Arc<Roster>,
    exchanges: std::sync::atomic::AtomicUsize,
}
impl keywire::roster_sync::Backend for SyncBackend {
    fn snapshot(&self) -> Result<keywire::roster::state::State, keywire::roster::store::Error> {
        self.roster.snapshot()
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), keywire::roster::store::Error> {
        assert!(records.len() <= keywire::roster::state::MAX_BATCH);
        self.roster.apply(records, now())?;
        self.exchanges
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn attached_connections_sync_initially_and_after_roster_changes() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use std::sync::atomic::Ordering;
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    let left = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let right_roster = b.roster().clone();
    let right = Arc::new(SyncBackend {
        roster: right_roster.clone(),
        exchanges: 0.into(),
    });
    let config = TriggerConfig {
        debounce: Duration::from_millis(20),
        interval: Duration::from_millis(40),
        ..Default::default()
    };
    let b_coordinator = Coordinator::new(
        right_roster.clone(),
        right.clone(),
        bk,
        SessionConfig::default(),
        config,
    )
    .unwrap();
    let a_coordinator = Coordinator::new(
        roster.clone(),
        left.clone(),
        ak,
        SessionConfig::default(),
        config,
    )
    .unwrap();
    let b_sync = b_coordinator.attach(remote).unwrap();
    let a_sync = a_coordinator.attach(local).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while left.exchanges.load(Ordering::SeqCst) == 0
            || right.exchanges.load(Ordering::SeqCst) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let before = (
        left.exchanges.load(Ordering::SeqCst),
        right.exchanges.load(Ordering::SeqCst),
    );
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert_eq!(
        before,
        (
            left.exchanges.load(Ordering::SeqCst),
            right.exchanges.load(Ordering::SeqCst)
        )
    );
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Network);
    grant.name = "shared name".into();
    roster.grant(&signer, &grant, now() + 10).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while right_roster.snapshot().unwrap().network_name() != Some("shared name") {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    b_sync.sync().await.unwrap();
    drop(a_sync);
    drop(b_sync);
    a.close();
    b.close();
}

#[tokio::test]
async fn accepted_connection_syncs_periodically_between_owners() {
    use keywire::{
        roster_sync::{Session, SessionConfig},
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let second = Signer::from_seed(&[11; 32]);
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::OwnerAdd);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    grant.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&second.public()).unwrap());
    grant.name = "second owner".into();
    roster.grant(&signer, &grant, now() + 10).unwrap();
    b.roster()
        .apply(&roster.snapshot().unwrap().records(), now() + 10)
        .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    let incoming = Arc::new(AtomicUsize::new(0));
    let counter = incoming.clone();
    let backend_a = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let session_a = Arc::new(Session::new(backend_a, SessionConfig::default()).unwrap());
    local
        .session()
        .register_service(1, move |stream| {
            counter.fetch_add(1, Ordering::SeqCst);
            let session = session_a.clone();
            tokio::spawn(async move {
                let _ = session.serve_mux(stream).await;
            });
        })
        .unwrap();
    let remote_roster = b.roster().clone();
    let backend_b = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        remote_roster,
        backend_b,
        bk,
        SessionConfig::default(),
        TriggerConfig {
            debounce: Duration::from_millis(20),
            interval: Duration::from_millis(30),
            ..Default::default()
        },
    )
    .unwrap();
    let _sync = coordinator.attach(remote).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while incoming.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    assert!(a.connected(bk));
    assert!(b.connected(ak));
    a.close();
    b.close();
}

#[tokio::test]
async fn incoming_sync_over_capacity_is_reset_immediately() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (a, b, _, _, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    let remote_roster = b.roster().clone();
    let backend = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        remote_roster,
        backend,
        bk,
        SessionConfig {
            timeout: Duration::from_secs(2),
            ..Default::default()
        },
        TriggerConfig::default(),
    )
    .unwrap();
    let _sync = coordinator.attach(remote).unwrap();
    let mut first = local.session().open_service_stream(1).await.unwrap();
    let mut second = local.session().open_service_stream(1).await.unwrap();
    first.flush().await.unwrap();
    second.flush().await.unwrap();
    local.probe(Duration::from_secs(1)).await.unwrap();
    let mut third = local.session().open_service_stream(1).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), third.read(&mut [0]))
        .await
        .unwrap()
        .unwrap_err();
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_CANCEL);
    assert!(reset.remote);
    a.close();
    b.close();
}

#[tokio::test]
async fn sync_coordinator_uses_one_watcher_and_releases_it() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (a, b, roster, _, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    let remote = remote.unwrap();
    let make_network = || {
        Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: roster.snapshot().unwrap().network_id(),
                keypair: Keypair::from_private([1; 32]),
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: roster.clone(),
            domain: Default::default(),
            host_secret: None,
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap()
    };
    let a2 = make_network();
    let (_, b2, _, _, _, _, bk2) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local2, remote2) = tokio::join!(
        a2.dial_path(FramedStream::new(left), bk2),
        b2.accept_path(FramedStream::new(right))
    );
    let local2 = local2.unwrap();
    remote2.unwrap();
    let a3 = make_network();
    let (_, b3, _, _, _, _, bk3) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local3, remote3) = tokio::join!(
        a3.dial_path(FramedStream::new(left), bk3),
        b3.accept_path(FramedStream::new(right))
    );
    let local3 = local3.unwrap();
    remote3.unwrap();
    let (foreign, foreign_peer, _, _, _, _, foreign_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (foreign_conn, foreign_remote) = tokio::join!(
        foreign.dial_path(FramedStream::new(left), foreign_key),
        foreign_peer.accept_path(FramedStream::new(right))
    );
    let foreign_conn = foreign_conn.unwrap();
    foreign_remote.unwrap();
    let mut watchers = Vec::new();
    while let Ok(id) = roster.watch(Arc::new(|| {})) {
        watchers.push(id);
    }
    let released = watchers.pop().unwrap();
    roster.unwatch(released).unwrap();
    let backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        roster.clone(),
        backend,
        ak,
        SessionConfig::default(),
        TriggerConfig {
            connections: 2,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(roster.watch(Arc::new(|| {})).is_err());
    let _sync = coordinator.attach(local.clone()).unwrap();
    assert!(matches!(
        coordinator.attach(remote),
        Err(keywire::roster_sync::ExchangeError::Invalid)
    ));
    assert!(matches!(
        coordinator.attach(foreign_conn),
        Err(keywire::roster_sync::ExchangeError::Invalid)
    ));
    let _sync2 = coordinator.attach(local2).unwrap();
    assert!(matches!(
        coordinator.attach(local3),
        Err(keywire::roster_sync::ExchangeError::Busy)
    ));
    assert!(matches!(
        coordinator.attach(local),
        Err(keywire::roster_sync::ExchangeError::Invalid)
    ));
    drop(coordinator);
    let available = roster.watch(Arc::new(|| {})).unwrap();
    roster.unwatch(available).unwrap();
    for id in watchers {
        roster.unwatch(id).unwrap();
    }
    a.close();
    b.close();
    a2.close();
    b2.close();
    a3.close();
    b3.close();
    foreign.close();
    foreign_peer.close();
}

#[tokio::test]
async fn revocation_performs_final_sync_before_closing() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use std::sync::atomic::Ordering;
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    let left_backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let remote_roster = b.roster().clone();
    let right_backend = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let left_sync = Coordinator::new(
        roster.clone(),
        left_backend.clone(),
        ak,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let right_sync = Coordinator::new(
        remote_roster.clone(),
        right_backend.clone(),
        bk,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let _right = right_sync.attach(remote).unwrap();
    let _left = left_sync.attach(local.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while left_backend.exchanges.load(Ordering::SeqCst) == 0
            || right_backend.exchanges.load(Ordering::SeqCst) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(!a.connected(bk));
    tokio::time::timeout(Duration::from_secs(2), local.closed())
        .await
        .unwrap();
    assert!(remote_roster.snapshot().unwrap().revoked(&bk));
    a.close();
    b.close();
}

#[tokio::test]
async fn revoked_connection_closes_at_deadline_when_peer_stalls() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    assert!(a.connected(bk));
    assert_eq!(a.peers().len(), 1);
    let mut changes = a.watch();
    let (requests, mut request_rx) = tokio::sync::mpsc::channel(4);
    remote
        .session()
        .register_service(1, move |stream| {
            let _ = requests.try_send(());
            tokio::spawn(async move {
                let _stream = stream;
                tokio::time::sleep(Duration::from_secs(2)).await;
            });
        })
        .unwrap();
    let backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        roster.clone(),
        backend,
        ak,
        SessionConfig::default(),
        TriggerConfig {
            revoke_timeout: Duration::from_millis(150),
            ..Default::default()
        },
    )
    .unwrap();
    let _sync = coordinator.attach(local.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    let before = tokio::time::Instant::now();
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(!a.connected(bk));
    assert!(a.peers().is_empty());
    assert!(a.path(bk).is_none());
    assert!(changes.has_changed().unwrap());
    changes.borrow_and_update();
    assert!(matches!(
        a.open_stream(bk, false).await,
        Err(keywire::network::Error::Unreachable)
    ));
    assert!(local.error().is_none());
    tokio::time::timeout(Duration::from_secs(1), request_rx.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), local.closed())
        .await
        .unwrap();
    assert!(before.elapsed() >= Duration::from_millis(100));
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_ended_waits_until_revoked_connection_closes() {
    use keywire::{
        network::extension::Extension,
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let connected = events.clone();
    let ended = events.clone();
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_connected(move |_, _| {
            let _ = connected.try_send("connected");
        })
        .on_ended(move |_| {
            let _ = ended.try_send("ended");
        });
    let (a, b, roster, signer, _, ak, bk) = fixtures_with_extensions(vec![extension], vec![]);
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), received.recv())
            .await
            .unwrap(),
        Some("connected")
    );
    remote
        .session()
        .register_service(1, |stream| {
            tokio::spawn(async move {
                let _stream = stream;
                tokio::time::sleep(Duration::from_secs(1)).await;
            });
        })
        .unwrap();
    let backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        roster.clone(),
        backend,
        ak,
        SessionConfig::default(),
        TriggerConfig {
            revoke_timeout: Duration::from_millis(100),
            ..Default::default()
        },
    )
    .unwrap();
    let _sync = coordinator.attach(local.clone()).unwrap();
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(received.try_recv().is_err());
    tokio::time::timeout(Duration::from_secs(1), local.closed())
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), received.recv())
            .await
            .unwrap(),
        Some("ended")
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn role_feeds_track_admissions_broadcast_and_coalesce() {
    use keywire::{
        network::extension::Extension,
        roster::{
            state::Role,
            store::{Grant, GrantKind},
        },
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let first_tx = tx.clone();
    let first = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            first_tx.try_send(attachment).unwrap();
            Ok(())
        });
    let second = Extension::new(17, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment).unwrap();
            Ok(())
        });
    let (a, b, _, signer, _, _, bk) = fixtures_with_extensions(vec![], vec![first, second]);
    let first = rx.recv().await.unwrap();
    let second = rx.recv().await.unwrap();
    assert_eq!(first.local_key, bk);
    for feed in [&first.role, &second.role] {
        let state = feed.state();
        assert_eq!(
            (
                state.role,
                state.generation,
                state.admitted_since,
                state.owner_since,
                state.roster
            ),
            (Some(Role::Member), 1, 1, 0, 1)
        );
    }
    let mut one = first.role.subscribe();
    let mut two = second.role.subscribe();
    let roster = b.roster();
    let mut network = Grant::new(GrantKind::Network);
    network.name = "shared name".into();
    roster.grant(&signer, &network, now() + 10).unwrap();
    assert!(!one.has_changed().unwrap());
    assert!(!two.has_changed().unwrap());
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(
        Keypair::from_private([3; 32]).public,
    ));
    member.name = "device".into();
    member.expires_ms = (now() + 3_600_000) as u64;
    roster.grant(&signer, &member, now() + 20).unwrap();
    one.changed().await.unwrap();
    two.changed().await.unwrap();
    assert_eq!(
        (first.role.state().generation, first.role.state().roster),
        (1, 2)
    );
    member.name = "renamed".into();
    roster.grant(&signer, &member, now() + 30).unwrap();
    assert!(!one.has_changed().unwrap());
    assert!(!two.has_changed().unwrap());
    member.expires_ms += 60_000;
    roster.grant(&signer, &member, now() + 40).unwrap();
    let owner = Signer::from_seed(&[12; 32]);
    let mut promote = Grant::new(GrantKind::OwnerAdd);
    promote.noise = Some(x25519_dalek::PublicKey::from(bk));
    promote.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&owner.public()).unwrap());
    promote.name = "owner".into();
    roster.grant(&signer, &promote, now() + 50).unwrap();
    for (feed, receiver) in [(&first.role, &mut one), (&second.role, &mut two)] {
        receiver.changed().await.unwrap();
        let state = feed.state();
        assert_eq!(
            (
                state.role,
                state.generation,
                state.admitted_since,
                state.owner_since,
                state.roster
            ),
            (Some(Role::Owner), 2, 1, 2, 4)
        );
        assert!(!receiver.has_changed().unwrap());
    }
    b.close();
    for (feed, receiver) in [(&first.role, &mut one), (&second.role, &mut two)] {
        receiver.changed().await.unwrap();
        assert!(feed.state().closed);
        assert!(receiver.changed().await.is_err());
    }
    a.close();
}

#[tokio::test]
async fn role_feed_observes_roster_change_during_attachment() {
    use keywire::{
        network::extension::Extension,
        roster::{
            state::Role,
            store::{Grant, GrantKind},
        },
    };
    let (a, b, roster, signer, network, _, bk) = fixtures();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    let watched = roster.clone();
    let callback_signer = signer.clone();
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            let mut member = Grant::new(GrantKind::Member);
            member.noise = Some(x25519_dalek::PublicKey::from(
                Keypair::from_private([4; 32]).public,
            ));
            member.name = "new device".into();
            member.expires_ms = (now() + 3_600_000) as u64;
            watched
                .grant(&callback_signer, &member, now() + 10)
                .unwrap();
            sender.try_send(attachment).unwrap();
            Ok(())
        });
    let config = Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([2; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![extension],
    };
    let third = Network::new(config).unwrap();
    let attachment = receiver.recv().await.unwrap();
    assert_eq!(attachment.local_key, bk);
    let state = attachment.role.state();
    assert_eq!(
        (state.role, state.generation, state.roster),
        (Some(Role::Member), 1, 2)
    );
    third.close();
    a.close();
    b.close();
}

#[tokio::test]
async fn network_sync_selects_connection_and_rejects_self_or_other_network() {
    use keywire::{
        roster_sync::{ExchangeError, SessionConfig},
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (a, b, roster, _, _, ak, bk) = fixtures();
    let left_backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let right_roster = b.roster().clone();
    let right_backend = Arc::new(SyncBackend {
        roster: right_roster.clone(),
        exchanges: 0.into(),
    });
    let left_sync = Coordinator::new(
        roster,
        left_backend,
        ak,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let right_sync = Coordinator::new(
        right_roster,
        right_backend,
        bk,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    assert!(matches!(
        left_sync.sync_roster(&a, ak).await,
        Err(ExchangeError::Network(keywire::network::Error::SelfPeer))
    ));
    assert!(matches!(
        left_sync.sync_roster(&b, ak).await,
        Err(ExchangeError::Invalid)
    ));
    assert!(matches!(
        left_sync.sync_roster(&a, bk).await,
        Err(ExchangeError::Network(_))
    ));
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    local.unwrap();
    let _right = right_sync.attach(remote.unwrap()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), left_sync.sync_roster(&a, bk))
        .await
        .unwrap()
        .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn cancelling_explicit_sync_resets_open_stream() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use tokio::io::AsyncReadExt;
    let (a, b, _, _, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (local, remote) = (local.unwrap(), remote.unwrap());
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    local
        .session()
        .register_service(1, move |stream| {
            let _ = sender.try_send(stream);
        })
        .unwrap();
    let remote_roster = b.roster().clone();
    let backend = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        remote_roster,
        backend,
        bk,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let sync = Arc::new(coordinator.attach(remote).unwrap());
    let task = tokio::spawn(async move { sync.sync().await });
    let mut peer_stream = tokio::time::timeout(Duration::from_secs(1), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let error = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match peer_stream.read(&mut [0; 256]).await {
                Ok(0) => panic!("stream closed without a reset"),
                Ok(_) => {}
                Err(error) => break error,
            }
        }
    })
    .await
    .unwrap();
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_CANCEL);
    assert!(reset.remote);
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bound_networks_sync_on_connect_and_roster_change() {
    use keywire::{
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use std::sync::atomic::Ordering;
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let remote_roster = b.roster().clone();
    let left = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let right = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let config = TriggerConfig {
        debounce: Duration::from_millis(20),
        ..Default::default()
    };
    let ca = Coordinator::new(
        roster.clone(),
        left.clone(),
        ak,
        SessionConfig::default(),
        config,
    )
    .unwrap();
    let cb = Coordinator::new(
        remote_roster.clone(),
        right.clone(),
        bk,
        SessionConfig::default(),
        config,
    )
    .unwrap();
    assert!(ca.bind(&b).is_err());
    assert!(matches!(
        a.sync_roster(bk).await,
        Err(keywire::roster_sync::ExchangeError::Unavailable)
    ));
    ca.bind(&a).unwrap();
    cb.bind(&b).unwrap();
    assert!(ca.bind(&a).is_err());
    assert!(matches!(
        a.sync_roster(ak).await,
        Err(keywire::roster_sync::ExchangeError::Network(
            keywire::network::Error::SelfPeer
        ))
    ));
    let (left_path, right_path) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left_path), bk),
        b.accept_path(FramedStream::new(right_path))
    );
    local.unwrap();
    remote.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while left.exchanges.load(Ordering::SeqCst) == 0
            || right.exchanges.load(Ordering::SeqCst) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut peer_grant =
        keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Network);
    peer_grant.name = "explicit sync".into();
    remote_roster
        .grant(&signer, &peer_grant, now() + 5)
        .unwrap();
    a.sync_roster(bk).await.unwrap();
    assert_eq!(
        roster.snapshot().unwrap().network_name(),
        Some("explicit sync")
    );
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Network);
    grant.name = "automatic sync".into();
    roster.grant(&signer, &grant, now() + 10).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while remote_roster.snapshot().unwrap().network_name() != Some("automatic sync") {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
    a.close();
    assert!(matches!(
        a.sync_roster(bk).await,
        Err(keywire::roster_sync::ExchangeError::Network(
            keywire::network::Error::Closed
        ))
    ));
    b.close();
}

#[tokio::test]
async fn revocation_interrupts_write_blocked_by_flow_control() {
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    local.unwrap();
    remote.unwrap();
    let stream = a.open_stream(bk, false).await.unwrap();
    let _accepted = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let writer = tokio::spawn(async move {
        let chunk = vec![0u8; 64 * 1024];
        loop {
            if let Err(error) = stream.write(&chunk).await {
                break error;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !writer.is_finished(),
        "writer did not fill the stream window"
    );
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), writer)
        .await
        .unwrap()
        .unwrap();
    let StreamError::Io(error) = error else {
        panic!("expected stream reset, got {error:?}")
    };
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_REFUSED);
    assert!(!reset.remote);
    assert!(!a.connected(bk));
    a.close();
    b.close();
}

#[tokio::test]
async fn revocation_fails_extension_handlers_reading_and_writing() {
    use keywire::network::extension::Extension;
    let (started_tx, mut started_rx) = tokio::sync::mpsc::channel(2);
    let (ended_tx, mut ended_rx) = tokio::sync::mpsc::channel(2);
    let receiver = Extension::new(16, move |_, stream| {
        let started = started_tx.clone();
        let ended = ended_tx.clone();
        async move {
            let mut mode = [0];
            stream.read(&mut mode).await.unwrap();
            started.send(()).await.unwrap();
            let result = if mode[0] == 0 {
                stream.read(&mut [0]).await
            } else {
                let chunk = vec![0; 64 * 1024];
                loop {
                    if let Err(error) = stream.write(&chunk).await {
                        break Err(error);
                    }
                }
            };
            ended.send(result).await.unwrap();
        }
    })
    .unwrap();
    let sender = Extension::new(16, |_, _| async {}).unwrap();
    let (a, b, roster, signer, _, _, bk) = fixtures_with_extensions(vec![receiver], vec![sender]);
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    local.unwrap();
    let remote = remote.unwrap();
    let mut streams = Vec::new();
    for mode in [0, 1] {
        let stream = remote.open_extension_stream(16, false).await.unwrap();
        stream.write(&[mode]).await.unwrap();
        stream.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), started_rx.recv())
            .await
            .unwrap()
            .unwrap();
        streams.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(ended_rx.try_recv().is_err());
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    for _ in 0..2 {
        let error = tokio::time::timeout(Duration::from_secs(1), ended_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        let StreamError::Io(error) = error else {
            panic!("expected stream reset, got {error:?}")
        };
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    drop(streams);
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_changes_travel_through_a_member_to_another_peer() {
    use keywire::{
        roster::store::{Grant, GrantKind},
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (a, b, roster_a, signer, network_id, ak, bk) = fixtures();
    let ck = Keypair::from_private([3; 32]);
    let target = Keypair::from_private([4; 32]).public;
    let mut third = Grant::new(GrantKind::Member);
    third.noise = Some(x25519_dalek::PublicKey::from(ck.public));
    third.name = "third".into();
    third.expires_ms = (now() + 3_600_000) as u64;
    roster_a.grant(&signer, &third, now() + 1).unwrap();
    let mut target_grant = Grant::new(GrantKind::Member);
    target_grant.noise = Some(x25519_dalek::PublicKey::from(target));
    target_grant.name = "target".into();
    target_grant.expires_ms = (now() + 3_600_000) as u64;
    roster_a.grant(&signer, &target_grant, now() + 2).unwrap();
    let records = roster_a.snapshot().unwrap().records();
    b.roster().apply(&records, now() + 2).unwrap();
    let (roster_c, _) = Roster::open(
        network_id,
        "keywire",
        Arc::new(MemoryStore::default()),
        now(),
    )
    .unwrap();
    roster_c.apply(&records, now() + 2).unwrap();
    let roster_c = Arc::new(roster_c);
    let ckey = ck.public;
    let c = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: ck,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster_c.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let config = TriggerConfig {
        debounce: Duration::from_millis(20),
        ..Default::default()
    };
    let make = |roster: Arc<Roster>, key| {
        let backend = Arc::new(SyncBackend {
            roster: roster.clone(),
            exchanges: 0.into(),
        });
        Coordinator::new(roster, backend, key, SessionConfig::default(), config).unwrap()
    };
    let ca = make(roster_a.clone(), ak);
    let cb = make(b.roster().clone(), bk);
    let cc = make(roster_c.clone(), ckey);
    ca.bind(&a).unwrap();
    cb.bind(&b).unwrap();
    cc.bind(&c).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (ab, ba) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    ab.unwrap();
    ba.unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (bc, cb_conn) = tokio::join!(
        b.dial_path(FramedStream::new(left), ckey),
        c.accept_path(FramedStream::new(right))
    );
    bc.unwrap();
    cb_conn.unwrap();
    let mut rename = Grant::new(GrantKind::Network);
    rename.name = "shared over member".into();
    roster_a.grant(&signer, &rename, now() + 3).unwrap();
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(x25519_dalek::PublicKey::from(target));
    roster_a.grant(&signer, &revoke, now() + 4).unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let snapshot = roster_c.snapshot().unwrap();
            if snapshot.network_name() == Some("shared over member") && snapshot.revoked(&target) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    // Apply the next revocation through a roster sync and inspect the live
    // stream in a later roster watcher, before the applying call returns.
    let (left, right) = tokio::io::duplex(131_080);
    let (ca_conn, ac_conn) = tokio::join!(
        c.dial_path(FramedStream::new(left), ak),
        a.accept_path(FramedStream::new(right))
    );
    ca_conn.unwrap();
    ac_conn.unwrap();
    let stream = Arc::new(a.open_stream(bk, false).await.unwrap());
    let (_, incoming) = b.accept_stream().await.unwrap();
    incoming.write(b"buffered").await.unwrap();
    incoming.flush().await.unwrap();
    let (observed, mut observations) = tokio::sync::mpsc::channel(1);
    let watched_network = a.clone();
    let watched_roster = roster_a.clone();
    let watched_stream = stream.clone();
    let token = roster_a
        .watch(Arc::new(move || {
            use std::{
                future::Future,
                task::{Context, Poll, Waker},
            };
            if !watched_roster.snapshot().unwrap().revoked(&bk) {
                return;
            }
            let mut bytes = [0; 8];
            let mut read = std::pin::pin!(watched_stream.read(&mut bytes));
            let mut write = std::pin::pin!(watched_stream.write(b"x"));
            let mut cx = Context::from_waker(Waker::noop());
            let refused = |result| {
                matches!(result, Poll::Ready(Err(StreamError::Io(error)))
                if error.get_ref().and_then(|source| source.downcast_ref::<mux::ResetError>())
                    .is_some_and(|reset| reset.code == mux::CODE_REFUSED && !reset.remote))
            };
            let ok = refused(read.as_mut().poll(&mut cx))
                && refused(write.as_mut().poll(&mut cx))
                && !watched_network.connected(bk)
                && watched_network.path(bk).is_none();
            let _ = observed.try_send(ok);
        }))
        .unwrap();
    let mut revoke_member = Grant::new(GrantKind::Revoke);
    revoke_member.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster_c.grant(&signer, &revoke_member, now() + 5).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(4), observations.recv())
            .await
            .unwrap()
            .unwrap()
    );
    roster_a.unwatch(token).unwrap();
    a.close();
    b.close();
    c.close();
}

#[tokio::test]
async fn role_feed_observes_member_expiry_without_a_connection() {
    use keywire::network::extension::Extension;
    let (a, b, source, signer, network, _, _) = fixtures();
    let limits = keywire::roster::state::Limits {
        member_grace_ms: 0,
        ..Default::default()
    };
    let (roster, _) = Roster::open_with_limits(
        network,
        "keywire",
        Arc::new(MemoryStore::default()),
        now(),
        limits,
    )
    .unwrap();
    roster
        .apply(&source.snapshot().unwrap().records(), now())
        .unwrap();
    let mut member = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(
        Keypair::from_private([8; 32]).public,
    ));
    member.name = "short membership".into();
    member.expires_ms = (now() + 800) as u64;
    roster.grant(&signer, &member, now()).unwrap();
    let roster = Arc::new(roster);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment).unwrap();
            Ok(())
        });
    let network_limits = Limits {
        admission_check: Duration::from_millis(20),
        ..Default::default()
    };
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([2; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: network_limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![extension],
    })
    .unwrap();
    let feed = rx.recv().await.unwrap().role;
    let mut changed = feed.subscribe();
    assert_eq!(feed.state().roster, 1);
    tokio::time::timeout(Duration::from_secs(3), changed.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(feed.state().roster, 2);
    assert_eq!(
        feed.state().role,
        Some(keywire::roster::state::Role::Member)
    );
    network.close();
    a.close();
    b.close();
}

#[test]
fn coordinator_refuses_creation_without_runtime() {
    use keywire::{
        roster_sync::{ExchangeError, SessionConfig},
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    let roster = Arc::new(roster);
    let backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    assert!(matches!(
        Coordinator::new(
            roster,
            backend,
            [1; 32],
            SessionConfig::default(),
            TriggerConfig::default()
        ),
        Err(ExchangeError::Invalid)
    ));
}

#[tokio::test]
async fn binding_rejects_an_in_flight_unconfigured_handshake() {
    use keywire::{
        path::Path,
        roster_sync::{ExchangeError, SessionConfig},
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    struct ObservedPath {
        inner: FramedStream<tokio::io::DuplexStream>,
        started: tokio::sync::mpsc::Sender<()>,
    }
    impl Path for ObservedPath {
        async fn send(&self, message: &[u8]) -> std::io::Result<()> {
            self.inner.send(message).await
        }
        async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let _ = self.started.try_send(());
            self.inner.receive(buffer).await
        }
        async fn close(&self) -> std::io::Result<()> {
            self.inner.close().await
        }
    }
    let (network, other, roster, _, _, local, _) = fixtures();
    let backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let coordinator = Coordinator::new(
        roster,
        backend,
        local,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let (path, _peer) = tokio::io::duplex(1024);
    let (started, mut received) = tokio::sync::mpsc::channel(1);
    let worker = network.clone();
    let accepting = tokio::spawn(async move {
        worker
            .accept_path(ObservedPath {
                inner: FramedStream::new(path),
                started,
            })
            .await
    });
    tokio::time::timeout(Duration::from_secs(1), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        coordinator.bind(&network),
        Err(ExchangeError::Invalid)
    ));
    network.close();
    assert!(accepting.await.unwrap().is_err());
    other.close();
}

#[tokio::test]
async fn presence_watch_ignores_idle_checks_and_repeated_revocation() {
    let (a, b, roster, signer, network_id, _, bk) = fixtures();
    let limits = Limits {
        admission_check: Duration::from_millis(20),
        ..Default::default()
    };
    let watcher_network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        watcher_network.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    remote.unwrap();
    let mut watch = watcher_network.watch();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !watch.has_changed().unwrap(),
        "idle admission check signalled presence"
    );
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(watch.has_changed().unwrap());
    let _ = watch.borrow_and_update();
    tokio::time::timeout(Duration::from_secs(1), local.closed())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !watch.has_changed().unwrap(),
        "closing an already removed connection signalled again"
    );
    roster.grant(&signer, &grant, now() + 20).unwrap();
    assert!(
        !watch.has_changed().unwrap(),
        "repeated revocation signalled presence"
    );
    assert!(!watcher_network.connected(bk));
    watcher_network.close();
    a.close();
    b.close();
}

#[tokio::test]
async fn revocation_fails_streams_on_all_live_connections() {
    let (owner, member, roster, signer, _, owner_key, member_key) = fixtures();
    let mut connections = Vec::new();
    let mut streams = Vec::new();
    for _ in 0..3 {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            member.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right))
        );
        let dialed = dialed.unwrap();
        let accepted = accepted.unwrap();
        let stream = dialed.open_stream().await.unwrap();
        stream.write(b"x").await.unwrap();
        stream.flush().await.unwrap();
        let (_, inbound) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
            .await
            .unwrap()
            .unwrap();
        let mut byte = [0];
        assert_eq!(inbound.read(&mut byte).await.unwrap(), 1);
        connections.push((dialed, accepted, stream));
        streams.push(inbound);
    }
    assert_eq!(
        connections
            .iter()
            .filter(|(_, conn, _)| conn.error().is_none())
            .count(),
        3
    );
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(member_key));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(!owner.connected(member_key));
    for stream in &streams {
        let error = stream.read(&mut [0]).await.unwrap_err();
        let StreamError::Io(error) = error else {
            panic!("expected stream reset, got {error:?}")
        };
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    owner.close();
    member.close();
}

#[tokio::test]
async fn coordinator_rejects_a_backend_for_a_different_network() {
    use keywire::{
        roster_sync::{ExchangeError, SessionConfig},
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (a, b, watched, _, _, local, _) = fixtures();
    let signer = Signer::from_seed(&[42; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let (foreign, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    let backend = Arc::new(SyncBackend {
        roster: Arc::new(foreign),
        exchanges: 0.into(),
    });
    assert!(matches!(
        Coordinator::new(
            watched,
            backend,
            local,
            SessionConfig::default(),
            TriggerConfig::default()
        ),
        Err(ExchangeError::Invalid)
    ));
    a.close();
    b.close();
}

#[tokio::test]
async fn revocation_fails_both_linked_forward_legs() {
    use keywire::roster_revoke::LinkError;
    use tokio::io::AsyncReadExt;
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    remote.unwrap();
    let (a2, b2, _, _, _, _, bk2) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (left_conn, peer2) = tokio::join!(
        a2.dial_path(FramedStream::new(left), bk2),
        b2.accept_path(FramedStream::new(right))
    );
    let left_conn = left_conn.unwrap();
    peer2.unwrap();
    let (a3, b3, _, _, _, _, bk3) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (right_conn, peer3) = tokio::join!(
        a3.dial_path(FramedStream::new(left), bk3),
        b3.accept_path(FramedStream::new(right))
    );
    let right_conn = right_conn.unwrap();
    peer3.unwrap();
    let mut left = left_conn.session().open_service_stream(0).await.unwrap();
    let mut right = right_conn.session().open_service_stream(0).await.unwrap();
    let _link = local.link_forward(left.clone(), right.clone()).unwrap();
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    for stream in [&mut left, &mut right] {
        let error = stream.read(&mut [0]).await.unwrap_err();
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    assert!(matches!(
        local.link_forward(left, right),
        Err(LinkError::Revoked)
    ));
    assert!(a2.connected(bk2));
    assert!(a3.connected(bk3));
    a.close();
    b.close();
    a2.close();
    b2.close();
    a3.close();
    b3.close();
}

#[tokio::test]
async fn forward_links_are_bounded_and_unlink_on_drop() {
    use keywire::roster_revoke::{LinkError, MAX_FORWARD_LINKS};
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    remote.unwrap();
    let (other, peer, _, _, _, _, peer_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, remote) = tokio::join!(
        other.dial_path(FramedStream::new(left), peer_key),
        peer.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    remote.unwrap();
    let left = carrier.session().open_service_stream(0).await.unwrap();
    let right = carrier.session().open_service_stream(0).await.unwrap();
    let mut pending = local.link_forward_pending(left.clone()).unwrap();
    pending.attach_right(right.clone()).unwrap();
    assert_eq!(
        pending.attach_right(right.clone()),
        Err(LinkError::AlreadyAttached)
    );
    drop(pending);
    let mut links = Vec::new();
    for _ in 0..MAX_FORWARD_LINKS {
        links.push(local.link_forward(left.clone(), right.clone()).unwrap());
    }
    let overflow_left = carrier.session().open_service_stream(0).await.unwrap();
    let overflow_right = carrier.session().open_service_stream(0).await.unwrap();
    assert!(matches!(
        local.link_forward(overflow_left.clone(), overflow_right.clone()),
        Err(LinkError::Capacity)
    ));
    assert!(overflow_left.write_error().is_some());
    assert!(overflow_right.write_error().is_some());
    drop(links.pop());
    links.push(local.link_forward(left.clone(), right.clone()).unwrap());
    drop(links);
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert!(left.clone().write_error().is_none());
    assert!(right.clone().write_error().is_none());
    a.close();
    b.close();
    other.close();
    peer.close();
}

#[tokio::test]
async fn revocation_interrupts_forward_during_setup() {
    use keywire::roster_revoke::LinkError;
    use tokio::io::AsyncReadExt;
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    remote.unwrap();
    let (other, peer, _, _, _, _, peer_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, remote) = tokio::join!(
        other.dial_path(FramedStream::new(left), peer_key),
        peer.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    remote.unwrap();
    let mut first = carrier.session().open_service_stream(0).await.unwrap();
    let mut second = carrier.session().open_service_stream(0).await.unwrap();
    let mut pending = local.link_forward_pending(first.clone()).unwrap();
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &grant, now() + 10).unwrap();
    assert_eq!(
        pending.attach_right(second.clone()),
        Err(LinkError::Revoked)
    );
    let mut third = carrier.session().open_service_stream(0).await.unwrap();
    let mut fourth = carrier.session().open_service_stream(0).await.unwrap();
    assert!(matches!(
        local.link_forward(third.clone(), fourth.clone()),
        Err(LinkError::Revoked)
    ));
    for stream in [&mut first, &mut second, &mut third, &mut fourth] {
        let error = stream.read(&mut [0]).await.unwrap_err();
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    a.close();
    b.close();
    other.close();
    peer.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_registration_racing_revocation_fails_both_legs() {
    use std::sync::Barrier;
    use tokio::io::AsyncReadExt;
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    remote.unwrap();
    let (other, peer, _, _, _, _, peer_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, remote) = tokio::join!(
        other.dial_path(FramedStream::new(left), peer_key),
        peer.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    remote.unwrap();
    let mut first = carrier.session().open_service_stream(0).await.unwrap();
    let mut second = carrier.session().open_service_stream(0).await.unwrap();
    let (first_link, second_link) = (first.clone(), second.clone());
    let barrier = Arc::new(Barrier::new(2));
    let link_barrier = barrier.clone();
    let link_task = tokio::task::spawn_blocking(move || {
        link_barrier.wait();
        local.link_forward(first_link, second_link)
    });
    let revoke_task = tokio::task::spawn_blocking(move || {
        let mut grant =
            keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
        grant.noise = Some(x25519_dalek::PublicKey::from(bk));
        barrier.wait();
        roster.grant(&signer, &grant, now() + 10).unwrap();
    });
    let link = link_task.await.unwrap();
    revoke_task.await.unwrap();
    for stream in [&mut first, &mut second] {
        let error = stream.read(&mut [0]).await.unwrap_err();
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    drop(link);
    a.close();
    b.close();
    other.close();
    peer.close();
}

#[tokio::test]
async fn removing_an_owner_fails_its_live_streams_before_returning() {
    use keywire::{
        roster::store::{Grant, GrantKind},
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use std::sync::atomic::Ordering;
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let child_signer = Signer::from_seed(&[27; 32]);
    let child_key = ed25519_dalek::VerifyingKey::from_bytes(&child_signer.public()).unwrap();
    let mut owner = Grant::new(GrantKind::OwnerAdd);
    owner.noise = Some(x25519_dalek::PublicKey::from(bk));
    owner.signing = Some(child_key);
    owner.name = "second owner".into();
    roster.grant(&signer, &owner, now() + 10).unwrap();
    b.roster()
        .apply(&roster.snapshot().unwrap().records(), now() + 10)
        .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    let remote = remote.unwrap();
    let remote_roster = b.roster().clone();
    let left_backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let right_backend = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let left_sync = Coordinator::new(
        roster.clone(),
        left_backend.clone(),
        ak,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let right_sync = Coordinator::new(
        remote_roster.clone(),
        right_backend.clone(),
        bk,
        SessionConfig::default(),
        TriggerConfig::default(),
    )
    .unwrap();
    let _right = right_sync.attach(remote).unwrap();
    let _left = left_sync.attach(local.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while left_backend.exchanges.load(Ordering::SeqCst) == 0
            || right_backend.exchanges.load(Ordering::SeqCst) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let stream = a.open_stream(bk, false).await.unwrap();
    let (_, peer) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    peer.write(b"pending").await.unwrap();
    peer.flush().await.unwrap();
    let mut watch = a.watch();
    roster
        .remove_owner(&signer, &child_key, now() + 20)
        .unwrap();
    assert!(!a.connected(bk));
    assert!(a.path(bk).is_none());
    assert!(a.peers().iter().all(|peer| peer.peer.key != bk));
    assert!(watch.has_changed().unwrap());
    let _ = watch.borrow_and_update();
    let error = stream.read(&mut [0; 7]).await.unwrap_err();
    let StreamError::Io(error) = error else {
        panic!("expected stream reset, got {error:?}")
    };
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_REFUSED);
    assert!(!reset.remote);
    tokio::time::timeout(Duration::from_secs(2), local.closed())
        .await
        .unwrap();
    assert!(
        remote_roster
            .snapshot()
            .unwrap()
            .owners()
            .iter()
            .all(|owner| owner.signing_key != child_signer.public())
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn closing_a_linked_connection_fails_both_forward_legs() {
    use tokio::io::AsyncReadExt;
    let (a, b, _, _, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    let remote = remote.unwrap();
    let (other, peer, _, _, _, _, peer_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, remote_carrier) = tokio::join!(
        other.dial_path(FramedStream::new(left), peer_key),
        peer.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    remote_carrier.unwrap();
    let mut first = carrier.session().open_service_stream(0).await.unwrap();
    let mut second = carrier.session().open_service_stream(0).await.unwrap();
    let _link = local.link_forward(first.clone(), second.clone()).unwrap();
    remote.close();
    for stream in [&mut first, &mut second] {
        let error = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0]))
            .await
            .unwrap()
            .unwrap_err();
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    assert!(other.connected(peer_key));
    a.close();
    b.close();
    other.close();
    peer.close();
}

#[tokio::test]
async fn either_forward_dependency_revokes_both_legs() {
    use tokio::io::AsyncReadExt;
    for revoke_second in [false, true] {
        let (a, b, roster, signer, _, _, bk) = fixtures();
        let (a2, b2, roster2, signer2, _, _, bk2) = fixtures();
        let (carrier_net, carrier_peer, _, _, _, _, carrier_key) = fixtures();
        let (left, right) = tokio::io::duplex(131_080);
        let (local, remote) = tokio::join!(
            a.dial_path(FramedStream::new(left), bk),
            b.accept_path(FramedStream::new(right))
        );
        let local = local.unwrap();
        remote.unwrap();
        let (left, right) = tokio::io::duplex(131_080);
        let (other, remote) = tokio::join!(
            a2.dial_path(FramedStream::new(left), bk2),
            b2.accept_path(FramedStream::new(right))
        );
        let other = other.unwrap();
        remote.unwrap();
        let (left, right) = tokio::io::duplex(131_080);
        let (carrier, remote) = tokio::join!(
            carrier_net.dial_path(FramedStream::new(left), carrier_key),
            carrier_peer.accept_path(FramedStream::new(right))
        );
        let carrier = carrier.unwrap();
        remote.unwrap();
        let mut first = carrier.session().open_service_stream(0).await.unwrap();
        let mut second = carrier.session().open_service_stream(0).await.unwrap();
        let _pair = local
            .link_forward_between(&other, first.clone(), second.clone())
            .unwrap();
        let mut grant =
            keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
        if revoke_second {
            grant.noise = Some(x25519_dalek::PublicKey::from(bk2));
            roster2.grant(&signer2, &grant, now() + 10).unwrap();
            assert!(a.connected(bk));
        } else {
            grant.noise = Some(x25519_dalek::PublicKey::from(bk));
            roster.grant(&signer, &grant, now() + 10).unwrap();
            assert!(a2.connected(bk2));
        }
        for stream in [&mut first, &mut second] {
            let error = stream.read(&mut [0]).await.unwrap_err();
            let reset = error
                .get_ref()
                .and_then(|source| source.downcast_ref::<mux::ResetError>())
                .unwrap();
            assert_eq!(reset.code, mux::CODE_REFUSED);
            assert!(!reset.remote);
        }
        a.close();
        b.close();
        a2.close();
        b2.close();
        carrier_net.close();
        carrier_peer.close();
    }
}

#[tokio::test]
async fn forward_dependency_revoked_during_setup_resets_late_leg() {
    use keywire::roster_revoke::LinkError;
    use tokio::io::AsyncReadExt;
    let (a, b, _, _, _, _, bk) = fixtures();
    let (a2, b2, roster2, signer2, _, _, bk2) = fixtures();
    let (carrier_net, carrier_peer, _, _, _, _, carrier_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    remote.unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (other, remote) = tokio::join!(
        a2.dial_path(FramedStream::new(left), bk2),
        b2.accept_path(FramedStream::new(right))
    );
    let other = other.unwrap();
    remote.unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, remote) = tokio::join!(
        carrier_net.dial_path(FramedStream::new(left), carrier_key),
        carrier_peer.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    remote.unwrap();
    let mut first = carrier.session().open_service_stream(0).await.unwrap();
    let mut second = carrier.session().open_service_stream(0).await.unwrap();
    let mut pair = local
        .link_forward_between_pending(&other, first.clone())
        .unwrap();
    let mut grant = keywire::roster::store::Grant::new(keywire::roster::store::GrantKind::Revoke);
    grant.noise = Some(x25519_dalek::PublicKey::from(bk2));
    roster2.grant(&signer2, &grant, now() + 10).unwrap();
    assert_eq!(pair.attach_right(second.clone()), Err(LinkError::Revoked));
    for stream in [&mut first, &mut second] {
        let error = stream.read(&mut [0]).await.unwrap_err();
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    a.close();
    b.close();
    a2.close();
    b2.close();
    carrier_net.close();
    carrier_peer.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_feed_does_not_regress_on_delayed_roster_notification() {
    use keywire::{
        network::extension::Extension,
        roster::store::{Grant, GrantKind},
    };
    use std::sync::{
        Barrier,
        atomic::{AtomicUsize, Ordering},
    };

    let (a, b, roster, signer, network_id, _, local) = fixtures();
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let calls = Arc::new(AtomicUsize::new(0));
    let (waiting, resume, count) = (entered.clone(), release.clone(), calls.clone());
    let token = roster
        .watch(Arc::new(move || {
            if count.fetch_add(1, Ordering::SeqCst) == 0 {
                waiting.wait();
                resume.wait();
            }
        }))
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment).unwrap();
            Ok(())
        });
    let watched = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([2; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![extension],
    })
    .unwrap();
    let feed = rx.recv().await.unwrap().role;
    let new_owner = Signer::from_seed(&[12; 32]);
    let owner_key = ed25519_dalek::VerifyingKey::from_bytes(&new_owner.public()).unwrap();
    let mut promote = Grant::new(GrantKind::OwnerAdd);
    promote.noise = Some(x25519_dalek::PublicKey::from(local));
    promote.signing = Some(owner_key);
    promote.name = "owner".into();
    let first_roster = roster.clone();
    let first_signer = signer.clone();
    let first = std::thread::spawn(move || first_roster.grant(&first_signer, &promote, now() + 10));
    entered.wait();
    let mut remove = Grant::new(GrantKind::OwnerRemove);
    remove.signing = Some(owner_key);
    roster.grant(&signer, &remove, now() + 20).unwrap();
    let expected = roster
        .snapshot()
        .unwrap()
        .admit(&local, now())
        .map(|(role, _)| role);
    assert_eq!(feed.state().role, expected);
    release.wait();
    first.join().unwrap().unwrap();
    assert_eq!(feed.state().role, expected);
    roster.unwatch(token).unwrap();
    watched.close();
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_in_connected_callback_skips_later_extensions() {
    use keywire::{
        network::extension::Extension,
        roster::store::{Grant, GrantKind},
    };
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    type CallbackState = Arc<Mutex<Option<(Arc<Roster>, Signer)>>>;
    let state: CallbackState = Arc::new(Mutex::new(None));
    let callback_state = state.clone();
    let (called, mut received) = tokio::sync::mpsc::channel(1);
    let first = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_connected(move |conn, _| {
            let (roster, signer) = callback_state.lock().unwrap().clone().unwrap();
            let mut grant = Grant::new(GrantKind::Revoke);
            grant.noise = Some(x25519_dalek::PublicKey::from(conn.peer_key()));
            roster.grant(&signer, &grant, now() + 10).unwrap();
            called.try_send(()).unwrap();
        });
    let later_calls = Arc::new(AtomicUsize::new(0));
    let observed = later_calls.clone();
    let later = Extension::new(17, |_, _| async {})
        .unwrap()
        .on_connected(move |_, _| {
            observed.fetch_add(1, Ordering::SeqCst);
        });
    let (a, b, roster, signer, _, _, bk) = fixtures_with_extensions(vec![first, later], vec![]);
    *state.lock().unwrap() = Some((roster.clone(), signer));
    let (left, right) = tokio::io::duplex(131_080);
    let _ = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    tokio::time::timeout(Duration::from_secs(2), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!a.connected(bk));
    assert_eq!(later_calls.load(Ordering::SeqCst), 0);
    assert!(roster.snapshot().unwrap().admit(&bk, now()).is_none());
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_refuses_extension_dispatch_waiting_for_connected_callback() {
    use keywire::{
        network::extension::Extension,
        roster::store::{Grant, GrantKind},
    };
    use std::sync::{
        Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    let calls = Arc::new(AtomicUsize::new(0));
    let serves = calls.clone();
    let (entered, mut entered_rx) = tokio::sync::mpsc::channel(1);
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    struct Release(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for Release {
        fn drop(&mut self) {
            let (lock, signal) = &*self.0;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            signal.notify_all();
        }
    }
    let _unblock = Release(release.clone());
    let callback_release = release.clone();
    let receiver = Extension::new(16, move |_, _| {
        let serves = serves.clone();
        async move {
            serves.fetch_add(1, Ordering::SeqCst);
        }
    })
    .unwrap()
    .on_connected(move |_, _| {
        entered.try_send(()).unwrap();
        let (lock, signal) = &*callback_release;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = signal.wait(released).unwrap();
        }
    });
    let sender = Extension::new(16, |_, _| async {}).unwrap();
    let (a, b, roster, signer, _, _, bk) = fixtures_with_extensions(vec![receiver], vec![sender]);
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    local.unwrap();
    let remote = remote.unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let stream = remote.open_extension_stream(16, false).await.unwrap();
    stream.write(b"queued").await.unwrap();
    stream.flush().await.unwrap();
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &revoke, now() + 10).unwrap();
    assert!(!a.connected(bk));
    let (lock, signal) = &*release;
    *lock.lock().unwrap() = true;
    signal.notify_all();
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0]))
        .await
        .unwrap();
    assert!(
        result.is_err(),
        "revoked extension stream remained readable"
    );
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_sync_waits_for_all_record_batches() {
    use keywire::{
        roster::store::{Grant, GrantKind},
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    use std::sync::atomic::Ordering;
    let (a, b, roster, signer, _, ak, bk) = fixtures();
    let remote_roster = b.roster().clone();
    let left_backend = Arc::new(SyncBackend {
        roster: roster.clone(),
        exchanges: 0.into(),
    });
    let right_backend = Arc::new(SyncBackend {
        roster: remote_roster.clone(),
        exchanges: 0.into(),
    });
    let triggers = TriggerConfig {
        debounce: Duration::from_secs(60),
        ..Default::default()
    };
    let local_sync = Coordinator::new(
        roster.clone(),
        left_backend.clone(),
        ak,
        SessionConfig::default(),
        triggers,
    )
    .unwrap();
    let remote_sync = Coordinator::new(
        remote_roster.clone(),
        right_backend.clone(),
        bk,
        SessionConfig::default(),
        triggers,
    )
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    let remote = remote.unwrap();
    let _remote = remote_sync.attach(remote).unwrap();
    let sync = local_sync.attach(local.clone()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while left_backend.exchanges.load(Ordering::SeqCst) == 0
            || right_backend.exchanges.load(Ordering::SeqCst) == 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let instant = now();
    for seed in 3..128u8 {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(x25519_dalek::PublicKey::from(
            Keypair::from_private([seed; 32]).public,
        ));
        grant.name = "member".into();
        grant.expires_ms = (instant + 3_600_000) as u64;
        remote_roster.grant(&signer, &grant, instant).unwrap();
    }
    let expected = remote_roster.snapshot().unwrap().records();
    assert!(expected.len() > 2 * keywire::roster::BATCH_SIZE);
    sync.sync().await.unwrap();
    assert_eq!(roster.snapshot().unwrap().records(), expected);
    assert!(a.connected(bk));
    local.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while a.connected(bk) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roster_sync_converges_across_a_three_node_ring() {
    use keywire::{
        roster::store::{Grant, GrantKind},
        roster_sync::SessionConfig,
        roster_sync_trigger::{Coordinator, TriggerConfig},
    };
    let (a, b, roster_a, signer, network_id, ak, bk) = fixtures();
    let third_key = Keypair::from_private([3; 32]);
    let ck = third_key.public;
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(ck));
    member.name = "third".into();
    member.expires_ms = (now() + 3_600_000) as u64;
    roster_a.grant(&signer, &member, now()).unwrap();
    let initial = roster_a.snapshot().unwrap().records();
    b.roster().apply(&initial, now()).unwrap();
    let (third_roster, _) = Roster::open(
        network_id,
        "keywire",
        Arc::new(MemoryStore::default()),
        now(),
    )
    .unwrap();
    third_roster.apply(&initial, now()).unwrap();
    let third_roster = Arc::new(third_roster);
    let c = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: third_key,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: third_roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let config = TriggerConfig {
        debounce: Duration::from_millis(20),
        ..Default::default()
    };
    let coordinator = |roster: Arc<Roster>, key| {
        let backend = Arc::new(SyncBackend {
            roster: roster.clone(),
            exchanges: 0.into(),
        });
        Coordinator::new(roster, backend, key, SessionConfig::default(), config).unwrap()
    };
    let ca = coordinator(roster_a.clone(), ak);
    let cb = coordinator(b.roster().clone(), bk);
    let cc = coordinator(third_roster.clone(), ck);
    ca.bind(&a).unwrap();
    cb.bind(&b).unwrap();
    cc.bind(&c).unwrap();
    for (source, target, target_key) in [(&a, &b, bk), (&b, &c, ck), (&c, &a, ak)] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            source.dial_path(FramedStream::new(left), target_key),
            target.accept_path(FramedStream::new(right))
        );
        dialed.unwrap();
        accepted.unwrap();
    }
    let mut added = Grant::new(GrantKind::Member);
    added.noise = Some(x25519_dalek::PublicKey::from(
        Keypair::from_private([4; 32]).public,
    ));
    added.name = "new member".into();
    added.expires_ms = (now() + 3_600_000) as u64;
    roster_a.grant(&signer, &added, now() + 5).unwrap();
    let mut name = Grant::new(GrantKind::Network);
    name.name = "shared name".into();
    roster_a.grant(&signer, &name, now() + 6).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let records = roster_a.snapshot().unwrap().records();
            if b.roster().snapshot().unwrap().records() == records
                && third_roster.snapshot().unwrap().records() == records
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        b.roster().snapshot().unwrap().network_name(),
        Some("shared name")
    );
    assert_eq!(
        third_roster.snapshot().unwrap().network_name(),
        Some("shared name")
    );
    a.close();
    b.close();
    c.close();
}

#[tokio::test]
async fn revocation_interrupts_an_existing_roster_sync_stream() {
    use keywire::roster::store::{Grant, GrantKind};
    use tokio::io::AsyncReadExt;
    let (a, b, roster, signer, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (local, remote) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let local = local.unwrap();
    let remote = remote.unwrap();
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    local
        .session()
        .register_service(1, move |stream| {
            sender.try_send(stream).unwrap();
        })
        .unwrap();
    let mut opened = remote.session().open_service_stream(1).await.unwrap();
    let mut accepted = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
        .await
        .unwrap()
        .unwrap();
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(x25519_dalek::PublicKey::from(bk));
    roster.grant(&signer, &revoke, now() + 10).unwrap();
    let error = accepted.read(&mut [0]).await.unwrap_err();
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_REFUSED);
    assert!(!reset.remote);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), opened.read(&mut [0]))
            .await
            .unwrap()
            .is_err()
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(local.closed(), remote.closed());
    })
    .await
    .unwrap();
    assert!(!a.connected(bk));
    a.close();
    b.close();
}

#[tokio::test]
async fn failed_extension_attachment_closes_all_feeds_and_removes_roster_watcher() {
    use keywire::network::extension::{AttachError, Extension};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (a, b, roster, _, network, _, _) = fixtures();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let first_tx = tx.clone();
    let first = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            first_tx.try_send(attachment.role).unwrap();
            Ok(())
        });
    let second = Extension::new(17, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment.role).unwrap();
            Err(AttachError)
        });
    let later_calls = Arc::new(AtomicUsize::new(0));
    let calls = later_calls.clone();
    let third = Extension::new(18, |_, _| async {})
        .unwrap()
        .on_attach(move |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    let result = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![first, second, third],
    });
    assert!(result.is_err());
    let first = rx.recv().await.unwrap();
    let second = rx.recv().await.unwrap();
    assert!(first.state().closed);
    assert!(second.state().closed);
    assert!(first.subscribe().changed().await.is_err());
    assert!(second.subscribe().changed().await.is_err());
    assert_eq!(later_calls.load(Ordering::SeqCst), 0);
    let mut tokens = Vec::new();
    for _ in 0..63 {
        tokens.push(roster.watch(Arc::new(|| {})).unwrap());
    }
    assert!(roster.watch(Arc::new(|| {})).is_err());
    for token in tokens {
        roster.unwatch(token).unwrap();
    }
    a.close();
    b.close();
}

#[tokio::test]
async fn invalid_extension_configuration_never_calls_attach() {
    use keywire::network::extension::Extension;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (a, b, roster, _, network, _, _) = fixtures();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let first = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    let duplicate = Extension::new(16, |_, _| async {}).unwrap();
    let result = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![first, duplicate],
    });
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    a.close();
    b.close();
}

#[tokio::test]
async fn role_feed_counts_each_admission_change_and_guest_share_close() {
    use keywire::{
        network::extension::Extension,
        roster::{
            state::Role,
            store::{Grant, GrantKind},
        },
    };
    let (sender, mut incoming) = tokio::sync::mpsc::channel(1);
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            sender.try_send(attachment).unwrap();
            Ok(())
        });
    let (owner, member_network, _, signer, _, _, member_key) =
        fixtures_with_extensions(vec![], vec![extension]);
    let feed = incoming.recv().await.unwrap().role;
    let mut events = feed.subscribe();
    let roster = member_network.roster();
    let other = Keypair::from_private([43; 32]);
    let mut grant = Grant::new(GrantKind::Member);
    grant.noise = Some(other.public.into());
    grant.name = "other".into();
    grant.expires_ms = (now() + 3_600_000) as u64;
    roster.grant(&signer, &grant, now() + 10).unwrap();
    events.changed().await.unwrap();
    assert_eq!((feed.state().roster, feed.state().generation), (2, 1));
    grant.expires_ms += 60_000;
    roster.grant(&signer, &grant, now() + 20).unwrap();
    events.changed().await.unwrap();
    assert_eq!((feed.state().roster, feed.state().generation), (3, 1));
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(other.public.into());
    roster.grant(&signer, &revoke, now() + 30).unwrap();
    events.changed().await.unwrap();
    assert_eq!((feed.state().roster, feed.state().generation), (4, 1));
    let new_owner = Signer::from_seed(&[46; 32]);
    let mut add = Grant::new(GrantKind::OwnerAdd);
    add.noise = Some(Keypair::from_private([45; 32]).public.into());
    add.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&new_owner.public()).unwrap());
    add.name = "owner".into();
    roster.grant(&signer, &add, now() + 40).unwrap();
    events.changed().await.unwrap();
    assert_eq!((feed.state().roster, feed.state().generation), (5, 1));
    let mut remove = Grant::new(GrantKind::OwnerRemove);
    remove.signing = add.signing;
    roster.grant(&signer, &remove, now() + 50).unwrap();
    events.changed().await.unwrap();
    assert_eq!((feed.state().roster, feed.state().generation), (6, 1));
    member_network.close_guests([1; 16]);
    events.changed().await.unwrap();
    assert_eq!((feed.state().roster, feed.state().generation), (7, 1));
    let own_signer = Signer::from_seed(&[47; 32]);
    let mut promote = Grant::new(GrantKind::OwnerAdd);
    promote.noise = Some(member_key.into());
    promote.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&own_signer.public()).unwrap());
    promote.name = "self".into();
    roster.grant(&signer, &promote, now() + 60).unwrap();
    events.changed().await.unwrap();
    assert_eq!(
        (
            feed.state().roster,
            feed.state().generation,
            feed.state().role
        ),
        (8, 2, Some(Role::Owner))
    );
    owner.close();
    member_network.close();
}
