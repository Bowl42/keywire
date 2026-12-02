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
    io::{BufRead, BufReader, Read, Write},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
struct GoPeer {
    address: String,
    network: String,
    owner: String,
    records: Vec<String>,
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// Build the helper in go/ with:
// go build -o /tmp/keywire-connection-interop ../rust/keywire/tests/support/connection_interop.go
// Set KEYWIRE_GO_INTEROP_BIN to that executable to run this test.
#[tokio::test]
async fn go_server_exchanges_plain_and_compressed_streams() {
    let Some(binary) = std::env::var_os("KEYWIRE_GO_INTEROP_BIN") else {
        return;
    };
    let child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut child = Process(child);
    let stdout = child.0.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).take(16 * 1024);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let peer: GoPeer = serde_json::from_str(&line).unwrap();
    let network_id: [u8; 32] = hex::decode(peer.network).unwrap().try_into().unwrap();
    let owner: [u8; 32] = hex::decode(peer.owner).unwrap().try_into().unwrap();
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
    let network = Network::new(Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([2; 32]),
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
            .dial_endpoint(&format!("ws://{}/", peer.address), owner)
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
        for (service, compressed) in [(16, false), (255, true)] {
            let stream = network
                .open_extension_stream(owner, service, compressed)
                .await
                .unwrap();
            assert_eq!(stream.compressed(), compressed);
            assert_eq!(stream.write(b"extra").await.unwrap(), 5);
            stream.close_write().await.unwrap();
            let mut result = [0; 5];
            let mut read = 0;
            while read < result.len() {
                let n = stream.read(&mut result[read..]).await.unwrap();
                assert_ne!(n, 0);
                read += n;
            }
            assert_eq!(&result, b"extra");
        }
    })
    .await
    .unwrap();
    child.0.stdin.as_mut().unwrap().write_all(b"x").unwrap();
    assert!(child.0.wait().unwrap().success());
    network.close();
}

#[tokio::test]
async fn go_client_exchanges_plain_and_compressed_streams() {
    let Some(binary) = std::env::var_os("KEYWIRE_GO_INTEROP_BIN") else {
        return;
    };
    let child = Command::new(binary)
        .arg("client")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut child = Process(child);
    let stdout = child.0.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout).take(16 * 1024);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let peer: GoPeer = serde_json::from_str(&line).unwrap();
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
