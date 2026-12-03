//! Cross-implementation checks against the Go interop peer.
mod support;
use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Domain, Keypair},
    limits::Limits,
    network::{Config, Network},
    proto::v1::PairRequest,
    roster::store::{MemoryStore, Roster},
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[tokio::test]
async fn go_peer_accepts_direct_and_relay_pairings() {
    let invite = "1a".repeat(32);
    let allow = hex::encode(Keypair::from_private([2; 32]).public);
    let mut peer = support::Process::start(
        support::peer_binary(),
        &["-allow", &allow, "-invite", &invite],
    );
    let value: serde_json::Value = peer.json();
    let field = |name: &str| value[name].as_str().unwrap();
    let network: [u8; 32] = hex::decode(field("network")).unwrap().try_into().unwrap();
    let node: [u8; 16] = hex::decode(field("forwardNode"))
        .unwrap()
        .try_into()
        .unwrap();
    for mode in 0..4u8 {
        let keypair = Keypair::from_private([40 + mode; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        let client = Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "interop".into(),
                network,
                keypair,
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: Arc::new(roster),
            domain: Domain::default(),
            host_secret: None,
            limits: Limits::default(),
            compression: Mode::Off,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let seed = [55; 32];
        let request = PairRequest {
            kind: if mode == 3 { 2 } else { 1 },
            name: format!("rust-device-{mode}"),
            signing_key: if mode == 3 {
                keywire::identity::signing_public_key(&seed).to_vec().into()
            } else {
                Default::default()
            },
            ..Default::default()
        };
        let codes = std::sync::Mutex::new(Vec::new());
        let show = |code: &str| codes.lock().unwrap().push(code.to_owned());
        let result = if mode == 0 {
            let remote = hex::decode(field("key")).unwrap().try_into().unwrap();
            client
                .pair(field("url"), remote, Some([0x1a; 32]), request, None, show)
                .await
        } else {
            let remote = hex::decode(field("forwardKey"))
                .unwrap()
                .try_into()
                .unwrap();
            client
                .pair_relay(
                    field("relayURL"),
                    node,
                    remote,
                    if mode == 2 { None } else { Some([0x1a; 32]) },
                    request,
                    (mode == 3).then_some(&seed),
                    show,
                )
                .await
        };
        assert!(!result.unwrap().is_empty(), "mode {mode}");
        assert_eq!(codes.lock().unwrap().len(), 1);
        if mode == 0 {
            let expected = codes.lock().unwrap()[0].clone();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (_, stream) = client.accept_stream().await.unwrap();
                let mut received = [0; 6];
                let mut read = 0;
                while read < received.len() {
                    let n = stream.read(&mut received[read..]).await.unwrap();
                    assert_ne!(n, 0);
                    read += n;
                }
                assert_eq!(received, expected.as_bytes());
            })
            .await
            .unwrap();
        }
        client.close();
    }
}

#[tokio::test]
async fn go_dialer_pairs_with_rust_acceptor() {
    use keywire::{
        identity::Signer, network::pair::Service, pair_connection::Approval, pairing::Invite,
        proto::v1::RecordPayload, roster::record,
    };
    let binary = support::helper("pair_dialer");
    let signer = Arc::new(Signer::from_seed(&[62; 32]));
    let owner = Keypair::from_private([63; 32]);
    let network = Domain::default().network_id(&signer.public());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
    let genesis = record::sign(
        &signer,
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
    roster.apply(&[genesis], now).unwrap();
    let server = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "interop".into(),
            network,
            keypair: owner.clone(),
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: Arc::new(roster),
        domain: Domain::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let codes = Arc::new(std::sync::Mutex::new(Vec::with_capacity(3)));
    let approved_codes = Arc::clone(&codes);
    server.set_pairing(Some(Service {
        signer,
        invites: Arc::new(|| {
            vec![Invite {
                id: [4; 16],
                secret: [0x1a; 32],
            }]
        }),
        approve: Arc::new(move |pairing| {
            approved_codes.lock().unwrap().push(pairing.code);
            Box::pin(async {
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
        knocks: true,
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let serving = server.clone();
    let task = tokio::spawn(async move { serving.listen(listener).await });
    for (secret, kind) in [
        ("1a".repeat(32), "device"),
        ("knock".into(), "device"),
        ("1a".repeat(32), "node"),
    ] {
        let mut command = std::process::Command::new(&binary);
        command
            .arg(&url)
            .arg(hex::encode(network))
            .arg(hex::encode(owner.public))
            .arg(secret)
            .arg(kind);
        let output = tokio::task::spawn_blocking(move || command.output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            codes.lock().unwrap().remove(0)
        );
    }
    server.close();
    task.await.unwrap().unwrap();
}
