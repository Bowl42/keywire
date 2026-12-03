//! Pairing through a relay carrier with service-level forwarding.
use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Domain, Keypair, Signer},
    limits::Limits,
    mux::{self, RecordTransport, Session},
    network::{
        Config, Network, PathKind,
        pair::{RelayPolicy, Service},
    },
    noise::{self, Handshake, NoisePattern},
    pair_connection::Approval,
    pairing::Invite,
    path::{NoiseTransport, Path, WebSocketPath},
    proto::{
        self,
        v1::{PairRequest, RecordPayload, RelayHello},
    },
    roster::{
        record,
        store::{MemoryStore, Roster},
    },
};
use std::{
    io,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
};

#[derive(Debug)]
struct Records {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl RecordTransport for Records {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        self.tx
            .send(record.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let bytes = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if bytes.len() > buffer.len() {
            return Err(io::Error::other("oversized"));
        }
        buffer[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}
fn carrier_pair() -> (Session, Session) {
    let (a_tx, a_rx) = mpsc::channel(64);
    let (b_tx, b_rx) = mpsc::channel(64);
    let a = Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: Mutex::new(b_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: Mutex::new(a_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    (a, b)
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn config(keypair: Keypair, network: [u8; 32], roster: Arc<Roster>) -> Config {
    Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair,
            features: 0,
            timeout: Duration::from_secs(3),
            loopback: None,
        },
        roster,
        domain: Domain::new("keywire").unwrap(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    }
}
fn fixtures() -> (Network, Network, [u8; 32], Keypair, [u8; 16]) {
    let signer = Arc::new(Signer::from_seed(&[21; 32]));
    let owner = Keypair::from_private([22; 32]);
    let client = Keypair::from_private([23; 32]);
    let domain = Domain::new("keywire").unwrap();
    let network = domain.network_id(&signer.public());
    let node = [24; 16];
    let (owner_roster, _) = Roster::open(
        network,
        domain.as_str(),
        Arc::new(MemoryStore::default()),
        now(),
    )
    .unwrap();
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: node.to_vec().into(),
            ..Default::default()
        },
        domain.as_str(),
    )
    .unwrap();
    owner_roster.apply(&[genesis], now()).unwrap();
    let (client_roster, _) = Roster::open(
        network,
        domain.as_str(),
        Arc::new(MemoryStore::default()),
        now(),
    )
    .unwrap();
    let server = Network::new(config(owner.clone(), network, Arc::new(owner_roster))).unwrap();
    let client = Network::new(config(client, network, Arc::new(client_roster))).unwrap();
    server.set_pairing(Some(Service {
        signer,
        invites: Arc::new(|| {
            (0..8)
                .map(|i| Invite {
                    id: [25 + i; 16],
                    secret: [26 + i; 32],
                })
                .collect()
        }),
        approve: Arc::new(|request| {
            assert!(request.relayed);
            assert_eq!(
                request.invite,
                if request.pattern == noise::Pattern::Knock {
                    [0; 16]
                } else {
                    [30; 16]
                }
            );
            Box::pin(async {
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
        }),
        knocks: false,
    }));
    (server, client, network, owner, node)
}

#[tokio::test]
async fn pairing_through_a_relay_session_and_mux_stream() {
    for knock in [false, true] {
        let (server, client, network, owner, node) = fixtures();
        let (node_carrier, relay_owner_carrier) = carrier_pair();
        server
            .register_relay_pairing_at(
                &node_carrier,
                RelayPolicy {
                    invites: true,
                    knocks: true,
                },
                "ws://relay.test",
            )
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let relay = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let path = WebSocketPath::accept_tcp(socket, keywire::path::MAX_WIRE_MESSAGE)
                .await
                .unwrap();
            let mut buf = vec![0; noise::MAX_MESSAGE + 34];
            let n = path.receive(&mut buf).await.unwrap();
            let (header_network, first) = noise::parse_relay_header(&buf[..n]).unwrap();
            assert_eq!(header_network, network);
            let mut hs = Handshake::new(noise::Config {
                pattern: NoisePattern::Xx,
                initiator: false,
                static_key: Keypair::from_private([30; 32]),
                prologue: noise::relay_prologue(&network),
                remote_static: None,
                psk: None,
                ephemeral: None,
            })
            .unwrap();
            assert!(hs.read_message(first).unwrap().is_empty());
            path.send(&hs.write_message(&[]).unwrap()).await.unwrap();
            let n = path.receive(&mut buf).await.unwrap();
            let hello: RelayHello = proto::decode(&hs.read_message(&buf[..n]).unwrap()).unwrap();
            assert_eq!(hello.pair_node.as_ref(), &node);
            assert_eq!(hello.knock, knock);
            assert_ne!(
                hs.remote_static().unwrap(),
                Keypair::from_private([23; 32]).public
            );
            let (send, recv) = hs.ciphers().unwrap();
            let transport = Arc::new(NoiseTransport::new(path, send.clone(), recv.clone()));
            let prepared = Session::prepare(transport, mux::Config::default()).unwrap();
            let owner_carrier = relay_owner_carrier.clone();
            prepared
                .session()
                .register_service(2, move |mut stream| {
                    let owner_carrier = owner_carrier.clone();
                    tokio::spawn(async move {
                        let mut target = [0; 16];
                        stream.read_exact(&mut target).await.unwrap();
                        assert_eq!(target, node);
                        let mut destination = owner_carrier
                            .open_service_stream(if knock { 5 } else { 4 })
                            .await
                            .unwrap();
                        stream.write_all(&[1]).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut destination).await;
                    });
                })
                .unwrap();
            let session = prepared.start();
            session.closed().await;
        });
        let request = PairRequest {
            kind: 1,
            name: "device".into(),
            ..Default::default()
        };
        let credentials = client
            .pair_relay(
                &url,
                node,
                owner.public,
                if knock { None } else { Some([31; 32]) },
                request,
                None,
                |_| {},
            )
            .await
            .unwrap();
        assert!(!credentials.is_empty());
        let path = client.path(owner.public).unwrap();
        assert_eq!(path.kind, PathKind::Relayed);
        assert_eq!(path.via, url);
        let peers = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let peers = server.peers();
                if !peers.is_empty() {
                    break peers;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peers.len(), 1);
        assert!(peers[0].peer.relayed && peers[0].peer.forwarded);
        assert_eq!(peers[0].path.kind, PathKind::Relayed);
        assert_eq!(peers[0].path.via, "ws://relay.test");
        let peer_key = peers[0].peer.key;
        node_carrier.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.connected(peer_key) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        client.close();
        server.close();
        tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn relay_services_refuse_the_wrong_pattern_and_enforce_the_shared_limit() {
    use keywire::path::FramedStream;
    let (server, client, network, _, _) = fixtures();
    let (owner_carrier, relay_carrier) = carrier_pair();
    server
        .register_relay_pairing(
            &owner_carrier,
            RelayPolicy {
                invites: true,
                knocks: true,
            },
        )
        .unwrap();
    async fn begin(
        carrier: &Session,
        network: [u8; 32],
        service: u8,
        knock: bool,
    ) -> io::Result<FramedStream<mux::Stream>> {
        let stream = carrier
            .open_service_stream(service)
            .await
            .map_err(io::Error::other)?;
        let path = FramedStream::from_mux(stream);
        let pattern = if knock {
            noise::Pattern::Knock
        } else {
            noise::Pattern::Pair
        };
        let mut hs = Handshake::new(noise::Config {
            pattern: if knock {
                NoisePattern::Xx
            } else {
                NoisePattern::XxPsk3
            },
            initiator: true,
            static_key: Keypair::from_private([31; 32]),
            prologue: noise::prologue(pattern, &network, "example.test").unwrap(),
            remote_static: None,
            psk: if knock { None } else { Some([26; 32]) },
            ephemeral: None,
        })
        .unwrap();
        let first = hs.write_message(&[]).unwrap();
        path.send(&noise::first_message(pattern, &network, &first).unwrap())
            .await?;
        let mut reply = [0; noise::MAX_MESSAGE];
        path.receive(&mut reply).await?;
        Ok(path)
    }
    assert!(begin(&relay_carrier, network, 4, true).await.is_err());
    assert!(begin(&relay_carrier, network, 5, false).await.is_err());
    let mut held = Vec::new();
    for _ in 0..Limits::default().relay_pairings {
        held.push(begin(&relay_carrier, network, 4, false).await.unwrap());
    }
    assert!(begin(&relay_carrier, network, 5, true).await.is_err());
    held.pop().unwrap().close().await.unwrap();
    let replacement = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(path) = begin(&relay_carrier, network, 5, true).await {
                break path;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    replacement.close().await.unwrap();
    for path in held {
        path.close().await.unwrap();
    }
    owner_carrier.close();
    relay_carrier.close();
    server.close();
    client.close();
}

#[tokio::test]
async fn cancelling_a_stalled_relay_forward_closes_its_carrier() {
    let (server, client, network, owner, node) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let (ready, started) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let path = WebSocketPath::accept_tcp(socket, keywire::path::MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let mut buf = vec![0; noise::MAX_MESSAGE + 34];
        let n = path.receive(&mut buf).await.unwrap();
        let (header_network, first) = noise::parse_relay_header(&buf[..n]).unwrap();
        assert_eq!(header_network, network);
        let mut hs = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: false,
            static_key: Keypair::from_private([30; 32]),
            prologue: noise::relay_prologue(&network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        hs.read_message(first).unwrap();
        path.send(&hs.write_message(&[]).unwrap()).await.unwrap();
        let n = path.receive(&mut buf).await.unwrap();
        let _: RelayHello = proto::decode(&hs.read_message(&buf[..n]).unwrap()).unwrap();
        let (send, recv) = hs.ciphers().unwrap();
        let transport = Arc::new(NoiseTransport::new(path, send.clone(), recv.clone()));
        let prepared = Session::prepare(transport, mux::Config::default()).unwrap();
        let ready = Arc::new(std::sync::Mutex::new(Some(ready)));
        prepared
            .session()
            .register_service(2, move |mut stream| {
                let ready = Arc::clone(&ready);
                tokio::spawn(async move {
                    let mut target = [0; 16];
                    stream.read_exact(&mut target).await.unwrap();
                    if let Some(ready) = ready.lock().unwrap().take() {
                        let _ = ready.send(());
                    }
                    std::future::pending::<()>().await;
                });
            })
            .unwrap();
        prepared.start().closed().await;
    });
    let dialing = client.clone();
    let pair = tokio::spawn(async move {
        dialing
            .pair_relay(
                &url,
                node,
                owner.public,
                Some([26; 32]),
                PairRequest {
                    kind: 1,
                    name: "device".into(),
                    ..Default::default()
                },
                None,
                |_| {},
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), started)
        .await
        .unwrap()
        .unwrap();
    pair.abort();
    assert!(pair.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
    client.close();
    server.close();
}
