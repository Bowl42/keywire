mod support;
use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::Keypair,
    limits::Limits,
    network::{Config, Network, extension::Extension},
    roster::store::{MemoryStore, Roster},
};
use serde::Deserialize;
use std::{
    io::Write,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
struct GoPeer {
    network: String,
    records: Vec<String>,
}

#[tokio::test]
async fn go_server_exchanges_plain_and_compressed_streams() {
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
    let network = Network::new(Config {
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
        compression: Mode::Force,
        passive: true,
        extensions: [16, 255]
            .into_iter()
            .map(|service| {
                Extension::new(service, |_, stream| async move {
                    let _ = stream.close().await;
                })
                .unwrap()
            })
            .collect(),
    })
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        network
            .dial_endpoint(peer["url"].as_str().unwrap(), owner)
            .await
            .unwrap();
        for (compressed, message) in [(false, b"plain"), (true, b"zip!!")] {
            let stream = network.open_stream(owner, compressed).await.unwrap();
            assert_eq!(stream.compressed(), compressed);
            assert_eq!(stream.write(message).await.unwrap(), message.len());
            stream.close_write().await.unwrap();
            let mut result = [0; 5];
            let mut read = 0;
            while read < result.len() {
                let n = stream.read(&mut result[read..]).await.unwrap();
                assert_ne!(n, 0);
                read += n;
            }
            assert_eq!(&result, message);
        }
        let (_, greeting) = network.accept_stream().await.unwrap();
        let mut message = [0; 15];
        let mut read = 0;
        while read < message.len() {
            let n = greeting.read(&mut message[read..]).await.unwrap();
            assert_ne!(n, 0);
            read += n;
        }
        assert_eq!(&message, b"hello from node");
    })
    .await
    .unwrap();
    network.close();
}

#[tokio::test]
async fn go_client_exchanges_plain_and_compressed_streams() {
    let mut child = support::Process::start(support::helper("connection"), &["client"]);
    let peer: GoPeer = child.json();
    let network_id: [u8; 32] = hex::decode(peer.network).unwrap().try_into().unwrap();
    let records: Vec<Vec<u8>> = peer
        .records
        .iter()
        .map(|r| hex::decode(r).unwrap())
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (roster, _) =
        Roster::open(network_id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
    roster.apply(&records, now).unwrap();
    let (served_tx, mut served_rx) = tokio::sync::mpsc::channel(2);
    let extensions = [16, 255]
        .into_iter()
        .map(|service| {
            let served = served_tx.clone();
            Extension::new(service, move |conn, stream| {
                let served = served.clone();
                async move {
                    let mut message = [0; 5];
                    let mut read = 0;
                    while read < message.len() {
                        match stream.read(&mut message[read..]).await {
                            Ok(0) | Err(_) => {
                                let _ = served.send((service, false)).await;
                                return;
                            }
                            Ok(n) => read += n,
                        }
                    }
                    let valid = conn.admitted().is_some()
                        && message == *b"extra"
                        && stream.compressed() == (service == 255)
                        && matches!(stream.write(&message).await, Ok(5))
                        && stream.close_write().await.is_ok();
                    let _ = served.send((service, valid)).await;
                }
            })
            .unwrap()
        })
        .collect();
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: Arc::new(roster),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Force,
        passive: true,
        extensions,
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = network.clone();
    let serving = tokio::spawn(async move { server.listen(listener).await });
    writeln!(child.0.stdin.as_mut().unwrap(), "{address}").unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        for compressed in [false, true] {
            let (_, stream) = network.accept_stream().await.unwrap();
            assert_eq!(stream.compressed(), compressed);
            let mut message = [0; 5];
            let mut read = 0;
            while read < message.len() {
                let n = stream.read(&mut message[read..]).await.unwrap();
                assert_ne!(n, 0);
                read += n;
            }
            assert_eq!(stream.write(&message).await.unwrap(), message.len());
            stream.close_write().await.unwrap();
        }
        for expected in [16, 255] {
            assert_eq!(served_rx.recv().await, Some((expected, true)));
        }
    })
    .await
    .unwrap();
    let status = tokio::task::spawn_blocking(move || child.0.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    network.close();
    serving.await.unwrap().unwrap();
}
