use super::{Error, OfferHook};
use crate::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    forward::network as forwarding,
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

#[tokio::test]
async fn member_offer_outlives_forwarded_connection() {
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
    let owners = false;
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
    let (sent, mut received) = tokio::sync::mpsc::channel(1);
    for network in [&first, &second] {
        let sent = sent.clone();
        let runtime = network.0.rtc.read().unwrap().clone();
        *runtime.offer_hook.lock().unwrap() = Some(OfferHook(Box::new(move |carrier| {
            let sent = sent.clone();
            Box::pin(async move {
                carrier.close();
                tokio::time::sleep(Duration::from_millis(100)).await;
                let _ = sent.send(()).await;
                Err(Error::Closed)
            })
        })));
    }
    drop(sent);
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
    assert!(carrier.forwarded());
    tokio::time::timeout(Duration::from_secs(15), received.recv())
        .await
        .expect("member did not finish its offer")
        .expect("offer was cancelled when the forwarded connection closed");
    tokio::time::timeout(Duration::from_secs(2), carrier.closed())
        .await
        .expect("offer did not close the forwarded connection");
    first.close();
    second.close();
    owner.close();
}
