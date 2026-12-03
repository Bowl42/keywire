//! WebRTC service interoperability with the Go transport.
mod support;
use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::Keypair,
    limits::Limits,
    network::{Config, Network},
    roster::store::{MemoryStore, Roster},
    rtc,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[tokio::test]
async fn go_peer_accepts_an_authenticated_rtc_offer() {
    let keypair = Keypair::from_private([2; 32]);
    let allow = hex::encode(keypair.public);
    let invite = "1a".repeat(32);
    let mut child = support::Process::start(
        support::peer_binary(),
        &["-allow", &allow, "-invite", &invite],
    );
    let peer: serde_json::Value = child.json();
    let network_id: [u8; 32] = hex::decode(peer["network"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let owner: [u8; 32] = hex::decode(peer["key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let records: Vec<Vec<u8>> = peer["clientCredentials"]
        .as_str()
        .unwrap()
        .split(',')
        .map(|r| hex::decode(r).unwrap())
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (roster, _) =
        Roster::open(network_id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
    roster.apply(&records, now).unwrap();
    let config = Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "interop".into(),
            network: network_id,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: Arc::new(roster),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    };
    let network = Network::new_with_rtc(
        config,
        rtc::Config {
            port_mapper: None,
            ..Default::default()
        },
    )
    .unwrap();
    let carrier = network
        .dial_endpoint(peer["url"].as_str().unwrap(), owner)
        .await
        .unwrap();
    let direct = tokio::time::timeout(Duration::from_secs(15), network.upgrade_rtc(&carrier))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(direct.peer_key(), owner);
    let stream = direct.open_stream().await.unwrap();
    let payload: Vec<u8> = (0..200 * 1024).map(|index| index as u8).collect();
    let mut reply = vec![0; payload.len()];
    tokio::time::timeout(Duration::from_secs(15), async {
        let writer = async {
            let mut written = 0;
            while written < payload.len() {
                let n = stream.write(&payload[written..]).await.unwrap();
                assert!(n > 0);
                written += n;
            }
            stream.close_write().await.unwrap();
        };
        let reader = async {
            let mut read = 0;
            while read < reply.len() {
                let n = stream.read(&mut reply[read..]).await.unwrap();
                assert!(n > 0);
                read += n;
            }
        };
        tokio::join!(writer, reader);
    })
    .await
    .unwrap();
    assert_eq!(reply, payload);
    network.close();
}
