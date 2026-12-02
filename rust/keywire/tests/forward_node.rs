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
