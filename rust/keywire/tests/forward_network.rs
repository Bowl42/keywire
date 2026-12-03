use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    forward::{self, network as forwarding},
    identity::{Keypair, Signer, key_to_hex},
    limits::Limits,
    network::{Config as NetworkConfig, Network, PathKind},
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
async fn member_forwards_through_owner_and_revocation_ends_the_forward() {
    let signer = Signer::from_seed(&[109; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let node = Keypair::from_private([101; 32]);
    let requester = Keypair::from_private([102; 32]);
    let target = Keypair::from_private([103; 32]);
    let other_node = Keypair::from_private([104; 32]);
    let other_signer = Signer::from_seed(&[110; 32]);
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
    let other_grant = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 3,
            seq: now as u64 + 2,
            subject_noise_key: other_node.public().to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            name: "other owner".into(),
            node_id: vec![8; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let records = vec![
        genesis,
        member(&requester, now as u64),
        member(&target, now as u64 + 1),
        other_grant,
    ];
    let make_network = |keypair| {
        let (roster, _) =
            Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster.apply(&records, now).unwrap();
        let roster = Arc::new(roster);
        let network = Network::new(NetworkConfig {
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
            roster: roster.clone(),
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        (network, roster)
    };
    let (owner_network, owner_roster) = make_network(node.clone());
    let (from, _) = make_network(requester.clone());
    let (to, _) = make_network(target.clone());
    let (other, _) = make_network(other_node.clone());
    let mut owner_connections = Vec::new();
    for device in [&from, &to, &other] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            device.dial_path(FramedStream::new(left), node.public()),
            owner_network.accept_path(FramedStream::new(right))
        );
        dialed.unwrap();
        owner_connections.push(accepted.unwrap());
    }
    let mut pending = Vec::new();
    for _ in 0..forward::FORWARDED_PER_CONNECTION {
        pending.push(
            owner_connections[1]
                .session()
                .open_service_stream(forward::SERVICE_DELIVER)
                .await
                .unwrap(),
        );
    }
    let mut overflow = owner_connections[1]
        .session()
        .open_service_stream(forward::SERVICE_DELIVER)
        .await
        .unwrap();
    use tokio::io::AsyncReadExt;
    assert!(
        tokio::time::timeout(Duration::from_secs(2), overflow.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    for mut stream in pending {
        stream.reset(1).unwrap();
    }
    let owner_carrier = from.node([7; 16]).connect().await.unwrap();
    let mut forbidden_delivery = owner_carrier
        .session()
        .open_service_stream(forward::SERVICE_DELIVER)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), forbidden_delivery.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    let other_connection = from.node([8; 16]).connect().await.unwrap();
    assert_eq!(
        from.path(other_node.public()).unwrap().kind,
        PathKind::Forwarded
    );
    assert!(other_connection.peer().unwrap().forwarded);
    let automatic = from.open_stream(target.public(), false).await.unwrap();
    let (automatic_peer, incoming_automatic) = to.accept_stream().await.unwrap();
    assert!(automatic_peer.forwarded && !automatic_peer.relayed);
    assert_eq!(
        from.path(target.public()).unwrap().kind,
        PathKind::Forwarded
    );
    automatic.write(b"auto").await.unwrap();
    let mut automatic_data = [0; 4];
    assert_eq!(
        incoming_automatic.read(&mut automatic_data).await.unwrap(),
        4
    );
    assert_eq!(&automatic_data, b"auto");
    automatic.reset(1).await.unwrap();
    let forwarded = forwarding::dial(
        &from,
        node.public(),
        target.public(),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert!(forwarded.peer().unwrap().forwarded);
    assert!(!forwarded.peer().unwrap().relayed);
    assert_eq!(
        from.path(target.public()).unwrap().via,
        key_to_hex(&node.public())
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while !to.connected(requester.public()) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        to.path(requester.public()).unwrap().kind,
        PathKind::Forwarded
    );
    assert!(matches!(
        forward::request(forwarded.session(), &node.public(), Duration::from_secs(2)).await,
        Err(forward::Error::Refused)
    ));
    let out = from.open_stream(target.public(), false).await.unwrap();
    let (peer, input) = to.accept_stream().await.unwrap();
    assert!(peer.forwarded && !peer.relayed);
    out.write(b"private").await.unwrap();
    let mut bytes = [0; 7];
    let mut count = 0;
    while count < bytes.len() {
        count += input.read(&mut bytes[count..]).await.unwrap();
    }
    assert_eq!(&bytes, b"private");
    let revoked = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 2,
            seq: (now + 5) as u64,
            subject_noise_key: target.public().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[revoked], now + 5).unwrap();
    tokio::time::timeout(Duration::from_secs(2), forwarded.closed())
        .await
        .unwrap();
    from.close();
    to.close();
    other.close();
    owner_network.close();
}
