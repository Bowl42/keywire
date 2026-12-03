//! Guest compression interoperability with the Go reference.
mod support;

use keywire::{
    connection::{FEATURE_ENCODINGS, HandshakeConfig},
    guest_relay,
    identity::{Domain, Keypair},
    mux,
    proto::v1::GuestHello,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn guest_streams_negotiate_compression_and_exchange_multiple_blocks() {
    let keypair = Keypair::from_private([33; 32]);
    let guest_key = hex::encode(keypair.public);
    let allowed_key = hex::encode([42; 32]);
    let invite = hex::encode([7; 32]);
    let mut peer = support::Process::start(
        support::peer_binary(),
        &[
            "-guest",
            &guest_key,
            "-allow",
            &allowed_key,
            "-invite",
            &invite,
        ],
    );
    let value: serde_json::Value = peer.json();
    let field = |name: &str| value[name].as_str().unwrap();
    let network = hex::decode(field("network")).unwrap().try_into().unwrap();
    let node = hex::decode(field("forwardKey"))
        .unwrap()
        .try_into()
        .unwrap();
    let token = hex::decode(field("guestShare")).unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let domain = Domain::default();

    for features in [FEATURE_ENCODINGS, 0] {
        let config = HandshakeConfig {
            app: "interop".into(),
            network,
            keypair: keypair.clone(),
            features,
            timeout: Duration::from_secs(10),
            loopback: None,
        };
        let hello = GuestHello {
            features,
            ..Default::default()
        };
        let guest = guest_relay::dial_endpoint(
            field("relayURL"),
            guest_relay::Dial {
                handshake: &config,
                node,
                hello: &hello,
                token: &token,
                invite_key: None,
                domain: &domain,
                now_ms,
                mux: mux::Config::default(),
            },
        )
        .await
        .unwrap();
        assert_eq!(guest.connection().compression(), features != 0);
        let stream = guest
            .connection()
            .open_stream_with_compression(true)
            .await
            .unwrap();
        assert_eq!(stream.compressed(), features != 0);
        let payload: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
        let transfer = async {
            let send = async {
                assert_eq!(stream.write(&payload).await.unwrap(), payload.len());
                stream.close_write().await.unwrap();
            };
            let receive = async {
                let mut received = Vec::with_capacity(payload.len());
                let mut buffer = [0; 4096];
                loop {
                    let count = stream.read(&mut buffer).await.unwrap();
                    if count == 0 {
                        break;
                    }
                    received.extend_from_slice(&buffer[..count]);
                    assert!(received.len() <= payload.len());
                }
                assert_eq!(received, payload);
            };
            tokio::join!(send, receive);
        };
        tokio::time::timeout(Duration::from_secs(15), transfer)
            .await
            .unwrap();
        guest.connection().close();
    }
}

#[tokio::test]
async fn paired_streams_negotiate_compression_with_go() {
    use keywire::{
        compress::negotiation::Mode,
        limits::Limits,
        network::{Config, Network},
        proto::v1::PairRequest,
        roster::store::{MemoryStore, Roster},
    };
    use std::sync::Arc;

    let invite = hex::encode([0x1a; 32]);
    let allowed_key = hex::encode(Keypair::from_private([2; 32]).public);
    let mut peer = support::Process::start(
        support::peer_binary(),
        &["-allow", &allowed_key, "-invite", &invite],
    );
    let value: serde_json::Value = peer.json();
    let field = |name: &str| value[name].as_str().unwrap();
    let network: [u8; 32] = hex::decode(field("network")).unwrap().try_into().unwrap();
    let remote = hex::decode(field("key")).unwrap().try_into().unwrap();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    for (index, features, compression) in [(0, FEATURE_ENCODINGS, Mode::Force), (1, 0, Mode::Off)] {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now_ms).unwrap();
        let client = Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "interop".into(),
                network,
                keypair: Keypair::from_private([40 + index; 32]),
                features,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: Arc::new(roster),
            domain: Domain::default(),
            host_secret: None,
            limits: Limits::default(),
            compression,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        client
            .pair(
                field("url"),
                remote,
                Some([0x1a; 32]),
                PairRequest {
                    kind: 1,
                    name: format!("device-{index}"),
                    ..Default::default()
                },
                None,
                |_| {},
            )
            .await
            .unwrap();
        let stream = client.open_stream(remote, true).await.unwrap();
        assert_eq!(stream.compressed(), features != 0);
        let payload = vec![b'x'; 5000];
        stream.write(&payload).await.unwrap();
        stream.close_write().await.unwrap();
        let mut received = vec![0; payload.len()];
        let mut used = 0;
        tokio::time::timeout(Duration::from_secs(10), async {
            while used < received.len() {
                let count = stream.read(&mut received[used..]).await.unwrap();
                assert_ne!(count, 0);
                used += count;
            }
        })
        .await
        .unwrap();
        assert_eq!(received, payload);
        client.close();
    }
}
