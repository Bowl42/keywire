use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    forward::network as forwarding,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config, Network, PathKind},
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

#[tokio::test]
async fn forwarded_members_automatically_upgrade_to_a_direct_channel() {
    exercise_upgrade(false).await;
}

#[tokio::test]
async fn forwarded_owners_automatically_upgrade_to_a_direct_channel() {
    exercise_upgrade(true).await;
}

async fn exercise_upgrade(owners: bool) {
    let signer = Signer::from_seed(&[71; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let node = Keypair::from_private([72; 32]);
    let a = Keypair::from_private([73; 32]);
    let b = Keypair::from_private([74; 32]);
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
            subject_noise_key: node.public().to_vec().into(),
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
                subject_noise_key: key.public().to_vec().into(),
                name: "member".into(),
                expires_ms: (now + 3_600_000) as u64,
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let owner_grant = |key: &Keypair, seq, seed, node_id| {
        let signing = Signer::from_seed(&[seed; 32]);
        record::sign(
            &signer,
            &id,
            &RecordPayload {
                kind: 3,
                seq,
                subject_noise_key: key.public().to_vec().into(),
                subject_signing_key: signing.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![node_id; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let records = if owners {
        vec![
            genesis,
            owner_grant(&a, now as u64, 75, 8),
            owner_grant(&b, now as u64 + 1, 76, 9),
        ]
    } else {
        vec![genesis, member(&a, now as u64), member(&b, now as u64 + 1)]
    };
    let make = |keypair, passive| {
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
            limits: Limits::default(),
            compression: Mode::Auto,
            passive,
            extensions: vec![],
        })
        .unwrap()
    };
    let owner = make(node.clone(), true);
    let first = make(a.clone(), false);
    let second = make(b.clone(), false);
    for device in [&first, &second] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            device.dial_path(FramedStream::new(left), node.public()),
            owner.accept_path(FramedStream::new(right))
        );
        dialed.unwrap();
        accepted.unwrap();
    }
    let carrier = forwarding::dial(&first, node.public(), b.public(), Duration::from_secs(3))
        .await
        .unwrap();
    assert!(carrier.peer().unwrap().forwarded);
    let initial = first.open_stream(b.public(), false).await.unwrap();
    let (peer, received) = second.accept_stream().await.unwrap();
    assert!(peer.forwarded);
    initial.write(b"forwarded").await.unwrap();
    let mut bytes = [0; 9];
    assert_eq!(received.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"forwarded");
    initial.close().await.unwrap();
    received.close().await.unwrap();
    drop((initial, received));
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if first
                .path(b.public())
                .is_some_and(|path| path.kind == PathKind::Direct)
                && second
                    .path(a.public())
                    .is_some_and(|path| path.kind == PathKind::Direct)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(12), carrier.closed())
        .await
        .expect("forwarded connection was not retired");
    let outgoing = first.open_stream(b.public(), false).await.unwrap();
    let (peer, incoming) = second.accept_stream().await.unwrap();
    assert!(!peer.forwarded);
    outgoing.write(b"direct").await.unwrap();
    let mut bytes = [0; 6];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"direct");
    let outgoing = second.open_stream(a.public(), false).await.unwrap();
    let (peer, incoming) = first.accept_stream().await.unwrap();
    assert!(!peer.forwarded);
    outgoing.write(b"return").await.unwrap();
    let mut bytes = [0; 6];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"return");
    first.close();
    second.close();
    owner.close();
}
