use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config, Error, Network},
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

struct DroppablePath {
    inner: FramedStream<tokio::io::DuplexStream>,
    drop_sends: Arc<std::sync::atomic::AtomicBool>,
}
impl keywire::path::Path for DroppablePath {
    async fn send(&self, message: &[u8]) -> std::io::Result<()> {
        while self.drop_sends.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.inner.send(message).await
    }
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.receive(buffer).await
    }
    async fn close(&self) -> std::io::Result<()> {
        self.inner.close().await
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
type Fixtures = (
    Network,
    Network,
    Arc<Roster>,
    Signer,
    [u8; 32],
    [u8; 32],
    [u8; 32],
);
fn fixtures() -> Fixtures {
    fixtures_with_extensions(vec![], vec![])
}
fn fixtures_with_extensions(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
) -> Fixtures {
    fixtures_with_options(a_ext, b_ext, true, true)
}
fn fixtures_with_options(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
    passive_a: bool,
    passive_b: bool,
) -> Fixtures {
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let a = Keypair::from_private([1; 32]);
    let b = Keypair::from_private([2; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: a.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now() as u64,
            subject_noise_key: b.public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_roster = || {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
        roster
            .apply(&[genesis.clone(), member.clone()], now())
            .unwrap();
        Arc::new(roster)
    };
    let ra = make_roster();
    let rb = make_roster();
    let ak = a.public;
    let bk = b.public;
    static NEXT_SECRET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let unique = NEXT_SECRET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "keywire-test-{}-{unique}/loopback-secret",
        std::process::id()
    ));
    let host_secret = Arc::new(keywire::hostsecret::HostSecret::new(path, "test-host").unwrap());
    let cfg = |keypair, roster, extensions, passive| Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: Some(host_secret.clone()),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive,
        extensions,
    };
    (
        Network::new(cfg(a, ra.clone(), a_ext, passive_a)).unwrap(),
        Network::new(cfg(b, rb, b_ext, passive_b)).unwrap(),
        ra,
        signer,
        network,
        ak,
        bk,
    )
}
#[tokio::test]
async fn in_process_dial_accept_streams_and_roster_revocation() {
    let (a, b, roster, signer, network, ak, bk) = fixtures();
    let mut watch = a.watch();
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (x, y) = (x.unwrap(), y.unwrap());
    assert_eq!(x.peer().unwrap().key, bk);
    assert_eq!(x.peer().unwrap().name, "member");
    assert_eq!(x.peer().unwrap().node, [0; 16]);
    assert!(!x.peer().unwrap().forwarded);
    assert!(!x.peer().unwrap().relayed);
    assert_eq!(y.peer().unwrap().key, ak);
    assert_eq!(y.peer().unwrap().name, "owner");
    assert_eq!(y.peer().unwrap().node, [1; 16]);
    let rename = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 1) as u64,
            name: "renamed owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[rename], now() + 1).unwrap();
    assert_eq!(b.peers()[0].peer.name, "owner");
    assert!(a.connected(bk) && b.connected(ak));
    watch.changed().await.unwrap();
    assert_eq!(a.peers()[0].peer.key, bk);
    let out = a.open_stream(bk, true).await.unwrap();
    assert_eq!(out.peer_key(), bk);
    assert_eq!(out.peer().unwrap(), x.peer().unwrap());
    let (peer, input) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, ak);
    assert_eq!(input.peer_key(), ak);
    assert_eq!(input.peer().unwrap(), y.peer().unwrap());
    assert!(out.compressed());
    assert_eq!(out.write(b"hello").await.unwrap(), 5);
    out.close_write().await.unwrap();
    let mut data = [0; 5];
    assert_eq!(input.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"hello");
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 1).unwrap();
    assert!(!a.connected(bk));
    assert!(matches!(
        a.open_stream(bk, false).await,
        Err(Error::Unreachable)
    ));
    a.close();
    b.close();
    assert!(matches!(a.accept_stream().await, Err(Error::Closed)));
}

#[tokio::test]
async fn peer_goaway_notifies_watch_while_existing_stream_drains() {
    let (a, b, _, _, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    let outgoing = outgoing.unwrap();
    incoming.unwrap();
    let stream = outgoing.open_stream().await.unwrap();
    let (_, remote_stream) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut watch = b.watch();
    outgoing.session().go_away();
    tokio::time::timeout(Duration::from_secs(2), async {
        while b.path(ak).is_some() {
            watch.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(b.connected(ak));
    assert_eq!(stream.write(b"drain").await.unwrap(), 5);
    let mut data = [0; 5];
    assert_eq!(remote_stream.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"drain");
    a.close();
    b.close();
}
#[tokio::test]
async fn tcp_listener_and_direct_dial() {
    let (a, b, _, _, _, ak, bk) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = b.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let conn = a.dial_endpoint(&format!("ws://{addr}/"), bk).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !b.connected(ak) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(conn.peer_key(), bk);
    assert!(conn.loopback());
    a.close();
    b.close();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn direct_dial_reports_incompatible_version() {
    use futures_util::{SinkExt, StreamExt};
    use keywire::path::SUBPROTOCOL;
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    };

    let (a, b, _, _, _, _, peer_key) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut websocket =
            tokio_tungstenite::accept_hdr_async(socket, |_: &Request, mut response: Response| {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
                Ok(response)
            })
            .await
            .unwrap();
        assert!(matches!(
            websocket.next().await,
            Some(Ok(Message::Binary(_)))
        ));
        websocket
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Library(4002),
                reason: "incompatible version".into(),
            })))
            .await
            .unwrap();
    });
    let result = a.dial_endpoint(&format!("ws://{address}/"), peer_key).await;
    assert!(matches!(
        result,
        Err(Error::Handshake(
            keywire::connection::Error::IncompatibleVersion
        ))
    ));
    server.await.unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn http_server_can_pass_upgraded_websocket_to_network() {
    use keywire::path::{MAX_WIRE_MESSAGE, SUBPROTOCOL, WebSocketPath};
    use tokio_tungstenite::tungstenite::{
        handshake::server::{Request, Response},
        protocol::WebSocketConfig,
    };

    let (a, b, _, _, _, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server_network = a.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let permit = server_network.try_accept().unwrap();
        let settings = WebSocketConfig::default()
            .max_message_size(Some(MAX_WIRE_MESSAGE))
            .max_frame_size(Some(MAX_WIRE_MESSAGE));
        let websocket = tokio_tungstenite::accept_hdr_async_with_config(
            socket,
            |request: &Request, mut response: Response| {
                assert_eq!(request.uri().path(), "/application-selected-path");
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
                Ok(response)
            },
            Some(settings),
        )
        .await
        .unwrap();
        let path = WebSocketPath::from_upgraded(websocket, SUBPROTOCOL, MAX_WIRE_MESSAGE).unwrap();
        permit.accept_path(path).await.unwrap()
    });
    b.dial_endpoint(&format!("ws://{address}/application-selected-path"), ak)
        .await
        .unwrap();
    server.await.unwrap();
    let stream = b.open_stream(ak, false).await.unwrap();
    let (_, incoming) = tokio::time::timeout(Duration::from_secs(2), a.accept_stream())
        .await
        .unwrap()
        .unwrap();
    stream.write(b"mounted").await.unwrap();
    let mut data = [0; 7];
    assert_eq!(incoming.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"mounted");
    a.close();
    b.close();
}

#[tokio::test]
async fn open_stream_races_roster_endpoints() {
    let (a, b, _, signer, network, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec!["ws://127.0.0.1:1/".into(), format!("ws://{addr}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let server = a.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let out = tokio::time::timeout(Duration::from_secs(3), b.open_stream(ak, false))
        .await
        .unwrap()
        .unwrap();
    let (_peer, input) = tokio::time::timeout(Duration::from_secs(3), a.accept_stream())
        .await
        .unwrap()
        .unwrap();
    out.write(b"race").await.unwrap();
    let mut buf = [0; 4];
    assert_eq!(input.read(&mut buf).await.unwrap(), 4);
    assert_eq!(&buf, b"race");
    a.close();
    b.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn cancelling_a_waiter_does_not_cancel_shared_dial() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};

    let (a, b, _, signer, network, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = a.clone();
    let serving = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        entered_tx.send(()).unwrap();
        release_rx.await.unwrap();
        let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        server.accept_path(path).await.unwrap()
    });
    let caller = b.clone();
    let first = tokio::spawn(async move { caller.open_stream(ak, false).await });
    tokio::time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .unwrap()
        .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let caller = b.clone();
    let second = tokio::spawn(async move { caller.open_stream(ak, false).await });
    release_tx.send(()).unwrap();
    let outgoing = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let incoming = tokio::time::timeout(Duration::from_secs(2), a.accept_stream())
        .await
        .unwrap()
        .unwrap()
        .1;
    assert_eq!(outgoing.write(b"ok").await.unwrap(), 2);
    let mut bytes = [0; 2];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 2);
    assert_eq!(&bytes, b"ok");
    serving.await.unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn unreachable_peer_preserves_the_last_dial_error() {
    let (a, b, _, signer, network, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket);
    });
    let error = tokio::time::timeout(Duration::from_secs(2), b.open_stream(ak, false))
        .await
        .unwrap()
        .unwrap_err();
    let Error::Shared(error) = error else {
        panic!("expected shared dial error");
    };
    assert!(matches!(&*error, Error::UnreachableCause(_)));
    assert!(std::error::Error::source(&*error).is_some());
    assert!(error.to_string().contains("peer unreachable"));
    server.await.unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn extensions_require_both_roles_and_support_compressed_streams() {
    use keywire::network::extension::Extension;
    use keywire::roster::state::Role;
    assert!(Extension::new(15, |_, _| async {}).is_err());
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let sender_extension = Extension::new(16, |_, _| async {}).unwrap();
    let receiver_extension = Extension::new(16, move |conn, stream| {
        let tx = tx.clone();
        async move {
            let mut data = [0; 4];
            let n = stream.read(&mut data).await.unwrap();
            tx.send((conn.peer_key(), n, data, stream.compressed()))
                .await
                .unwrap();
            stream.close().await.unwrap();
        }
    })
    .unwrap();
    let (a, b, _, _, _, ak, bk) =
        fixtures_with_extensions(vec![sender_extension], vec![receiver_extension]);
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let conn = x.unwrap();
    y.unwrap();
    assert_eq!(conn.admitted(), Some((Role::Owner, Role::Member)));
    assert_eq!(a.admitted(bk).unwrap(), (Role::Owner, Role::Member));
    assert!(matches!(
        a.open_extension_stream(bk, 17, false).await,
        Err(Error::NotExtension)
    ));
    assert!(matches!(
        a.open_extension_stream([99; 32], 16, false).await,
        Err(Error::Unreachable)
    ));
    assert!(matches!(
        a.open_extension_stream(ak, 16, false).await,
        Err(Error::SelfPeer)
    ));
    let stream = conn.open_extension_stream(16, true).await.unwrap();
    stream.write(b"test").await.unwrap();
    stream.close_write().await.unwrap();
    let (peer, n, data, compressed) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer, ak);
    assert_eq!(n, 4);
    assert_eq!(&data, b"test");
    assert!(compressed);
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_is_refused_when_local_device_is_not_admitted() {
    use keywire::network::extension::Extension;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let initiator = Extension::new(16, |_, _| async {}).unwrap();
    let receiver = Extension::new(16, move |_, _| {
        let tx = tx.clone();
        async move {
            let _ = tx.send(()).await;
        }
    })
    .unwrap();
    let (a, b, _, signer, network, ak, bk) =
        fixtures_with_extensions(vec![initiator], vec![receiver]);
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[revoke], now() + 1).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    x.unwrap();
    y.unwrap();
    assert!(matches!(
        b.open_extension_stream(ak, 16, false).await,
        Err(Error::NotExtension)
    ));
    let stream = a.open_extension_stream(bk, 16, false).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0; 1]))
        .await
        .unwrap();
    assert!(result.is_err());
    assert!(rx.try_recv().is_err());
    a.close();
    b.close();
}

#[tokio::test]
async fn close_interrupts_pending_handshake() {
    let (a, b, _, _, _, _, _) = fixtures();
    let (left, mut right) = tokio::io::duplex(1024);
    let server = b.clone();
    let task = tokio::spawn(async move { server.accept_path(FramedStream::new(left)).await });
    tokio::task::yield_now().await;
    b.close();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Closed)
    ));
    use tokio::io::AsyncReadExt;
    assert_eq!(right.read(&mut [0; 1]).await.unwrap(), 0);
    a.close();
}

#[tokio::test]
async fn roster_change_triggers_automatic_owner_dial() {
    let (a, b, _, signer, network, ak, _) = fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = a.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{addr}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let mut events = b.watch();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !b.connected(ak) {
            events.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    a.close();
    b.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn probes_older_connections_before_retiring_lower_hash() {
    let (a, b, _, _, _, _, bk) = fixtures();
    let (a1, b1) = tokio::io::duplex(131_080);
    let (left, right) = tokio::join!(
        a.dial_path(FramedStream::new(a1), bk),
        b.accept_path(FramedStream::new(b1))
    );
    let first = left.unwrap();
    right.unwrap();
    let (a2, b2) = tokio::io::duplex(131_080);
    let (left, right) = tokio::join!(
        a.dial_path(FramedStream::new(a2), bk),
        b.accept_path(FramedStream::new(b2))
    );
    let second = left.unwrap();
    right.unwrap();
    let (best, other) = if first.handshake_hash() > second.handshake_hash() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        while !other.session().going_away() && other.session().error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(best.session().error().is_none());
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_callbacks_precede_service_and_end_once() {
    use keywire::network::extension::Extension;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let serve_tx = tx.clone();
    let connected_tx = tx.clone();
    let ended_tx = tx.clone();
    let ext = Extension::new(16, move |_, stream| {
        let tx = serve_tx.clone();
        async move {
            tx.send("serve").await.unwrap();
            stream.close().await.unwrap();
        }
    })
    .unwrap()
    .on_connected(move |_, _| {
        connected_tx.try_send("connected").unwrap();
    })
    .on_ended(move |_| {
        ended_tx.try_send("ended").unwrap();
    });
    let sender = Extension::new(16, |_, _| async {}).unwrap();
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(vec![sender], vec![ext]);
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    x.unwrap();
    y.unwrap();
    let stream = a.open_extension_stream(bk, 16, false).await.unwrap();
    stream.write(b"x").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some("connected")
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some("serve")
    );
    b.close();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some("ended")
    );
    assert!(rx.try_recv().is_err());
    a.close();
}

#[tokio::test]
async fn stalled_extension_handler_does_not_block_other_services() {
    use keywire::network::extension::Extension;

    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let slow_events = events.clone();
    let slow = Extension::new(16, move |_, stream| {
        let events = slow_events.clone();
        async move {
            let _ = events.send("slow entered").await;
            let _ = stream.read(&mut [0; 1]).await;
            let _ = events.send("slow finished").await;
            let _ = stream.close().await;
        }
    })
    .unwrap();
    let fast = Extension::new(255, move |_, stream| {
        let events = events.clone();
        async move {
            let _ = events.send("fast served").await;
            let _ = stream.close().await;
        }
    })
    .unwrap();
    let sender = [16, 255]
        .into_iter()
        .map(|service| {
            Extension::new(service, |_, stream| async move {
                let _ = stream.close().await;
            })
            .unwrap()
        })
        .collect();
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(sender, vec![slow, fast]);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    dialed.unwrap();
    accepted.unwrap();
    let slow = a.open_extension_stream(bk, 16, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("slow entered")
    );
    let _fast = a.open_extension_stream(bk, 255, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("fast served")
    );
    slow.close_write().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("slow finished")
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_connected_callback_can_revoke_peer() {
    use keywire::network::extension::Extension;
    type Revoke = Option<(Arc<Roster>, Vec<u8>)>;
    let action: Arc<std::sync::Mutex<Revoke>> = Arc::new(std::sync::Mutex::new(None));
    let callback_action = action.clone();
    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let connected_events = events.clone();
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_connected(move |_, _| {
            connected_events.try_send("connected start").unwrap();
            let (roster, record) = callback_action.lock().unwrap().take().unwrap();
            roster.apply(&[record], now() + 1).unwrap();
            connected_events.try_send("connected end").unwrap();
        })
        .on_ended(move |_| {
            events.try_send("ended").unwrap();
        });
    let (a, b, roster, signer, network, _, bk) = fixtures_with_extensions(vec![extension], vec![]);
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    *action.lock().unwrap() = Some((roster, revoke));
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    x.unwrap();
    y.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while a.connected(bk) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for event in ["connected start", "connected end", "ended"] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap(),
            Some(event)
        );
    }
    assert!(received.try_recv().is_err());
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_end_waits_for_an_in_progress_connected_callback() {
    use keywire::network::extension::Extension;
    use std::sync::{Condvar, Mutex};

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let callback_gate = gate.clone();
    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let connected_events = events.clone();
    let extension = Extension::new(16, |_, stream| async move {
        let _ = stream.close().await;
    })
    .unwrap()
    .on_connected(move |_, _| {
        connected_events.try_send("connected start").unwrap();
        let (lock, wake) = &*callback_gate;
        let released = lock.lock().unwrap();
        let (released, _) = wake
            .wait_timeout_while(released, Duration::from_secs(2), |released| !*released)
            .unwrap();
        assert!(*released);
        connected_events.try_send("connected end").unwrap();
    })
    .on_ended(move |_| {
        events.try_send("ended").unwrap();
    });
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(vec![extension], vec![]);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    dialed.unwrap();
    accepted.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("connected start")
    );
    a.close();
    assert!(received.try_recv().is_err());
    {
        let (lock, wake) = &*gate;
        *lock.lock().unwrap() = true;
        wake.notify_one();
    }
    for event in ["connected end", "ended"] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap(),
            Some(event)
        );
    }
    assert!(received.try_recv().is_err());
    b.close();
}

#[tokio::test]
async fn extension_role_feed_tracks_admission_and_closes() {
    use keywire::network::extension::Extension;
    use keywire::roster::state::Role;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let ext = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment).unwrap();
            Ok(())
        });
    let (a, b, roster, signer, network, ak, bk) = fixtures_with_extensions(vec![ext], vec![]);
    let attachment = rx.recv().await.unwrap();
    assert_eq!(attachment.local_key, ak);
    let feed = attachment.role;
    let state = feed.state();
    assert_eq!(state.role, Some(Role::Owner));
    assert_eq!(state.generation, 1);
    assert_eq!(state.owner_since, 1);
    assert_eq!(state.admitted_since, 1);
    assert_eq!(state.roster, 1);
    let mut events = feed.subscribe();
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 1).unwrap();
    events.changed().await.unwrap();
    assert_eq!(feed.state().roster, 2);
    assert_eq!(feed.state().generation, 1);
    a.close();
    b.close();
    events.changed().await.unwrap();
    assert!(feed.state().closed);
    assert!(events.changed().await.is_err());
}

#[tokio::test]
async fn failed_attachment_ends_previously_created_feeds() {
    use keywire::network::extension::{AttachError, Extension};
    let (existing, peer, roster, _, network, _, _) = fixtures();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let first = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment.role).unwrap();
            Ok(())
        });
    let second = Extension::new(17, |_, _| async {})
        .unwrap()
        .on_attach(|_| Err(AttachError));
    let cfg = Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![first, second],
    };
    assert!(matches!(Network::new(cfg), Err(Error::Attach(_))));
    assert!(rx.recv().await.unwrap().state().closed);
    existing.close();
    peer.close();
}

#[tokio::test]
async fn strict_configuration_rejects_mismatched_roster_key_and_services() {
    use keywire::network::extension::Extension;
    let (existing, other, roster, _, network, _, _) = fixtures();
    let make = || Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let mut cfg = make();
    cfg.handshake.app = "INVALID".into();
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.handshake.network = [9; 32];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.handshake.keypair.public = [5; 32];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.domain = keywire::identity::Domain::new("another").unwrap();
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    let extension = Extension::new(16, |_, _| async {}).unwrap();
    cfg.extensions = vec![extension.clone(), extension];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    existing.close();
    other.close();
}

#[tokio::test]
async fn pending_handshakes_are_bounded() {
    let (existing, other, roster, _, network, _, peer_key) = fixtures();
    let limits = Limits {
        pending_handshakes: 1,
        ..Limits::default()
    };
    let network = Network::new(Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let reservation = network.try_accept().unwrap();
    assert!(matches!(network.try_accept(), Err(Error::Busy)));
    drop(reservation);
    {
        use keywire::{connection, path::Path};
        let (a, b) = tokio::io::duplex(128);
        let sender = FramedStream::new(a);
        let path = FramedStream::new(b);
        let permit = network.try_accept().unwrap();
        sender.send(&[1, 2]).await.unwrap();
        let first = connection::read_first(&path, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(matches!(network.try_accept(), Err(Error::Busy)));
        assert!(matches!(
            permit.accept_first(path, &first).await,
            Err(Error::Handshake(connection::Error::UnsupportedPattern))
        ));
        drop(network.try_accept().unwrap());
    }
    let (a, _peer) = tokio::io::duplex(128);
    let worker = network.clone();
    let pending = tokio::spawn(async move { worker.accept_path(FramedStream::new(a)).await });
    tokio::task::yield_now().await;
    let (b, _peer2) = tokio::io::duplex(128);
    assert!(matches!(
        network.accept_path(FramedStream::new(b)).await,
        Err(Error::Busy)
    ));
    assert!(matches!(network.try_accept(), Err(Error::Busy)));
    // Go's HTTP listener answers an ordinary request with 503 while full.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = network.clone();
    let serving = tokio::spawn(async move { server.listen(listener).await });
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    let mut response = [0; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(30), socket.read(&mut response))
            .await
            .is_err()
    );
    socket.write_all(b"\r\n").await.unwrap();
    let length = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response[..length].starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));

    // The incoming limit does not prevent this network from dialing out.
    let (outbound, inbound) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        network.dial_path(FramedStream::new(outbound), peer_key),
        other.accept_path(FramedStream::new(inbound)),
    );
    dialed.unwrap();
    accepted.unwrap();

    let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_address = peer_listener.local_addr().unwrap();
    let peer = other.clone();
    let peer_serving = tokio::spawn(async move { peer.listen(peer_listener).await });
    network
        .dial_endpoint(&format!("ws://{peer_address}/"), peer_key)
        .await
        .unwrap();
    network.close();
    assert!(matches!(pending.await.unwrap(), Err(Error::Closed)));
    serving.await.unwrap().unwrap();
    existing.close();
    other.close();
    peer_serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn silent_websocket_handshake_times_out() {
    use keywire::path::{MAX_WIRE_MESSAGE, Path, WebSocketPath};

    let (existing, other, roster, _, network_id, _, _) = fixtures();
    let network = Network::new(Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits: Limits {
            handshake_timeout: Duration::from_millis(100),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = network.clone();
    let serving = tokio::spawn(async move { server.listen(listener).await });
    let client = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    let mut buffer = [0; 32];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), client.receive(&mut buffer))
            .await
            .unwrap()
            .is_err()
    );
    network.close();
    serving.await.unwrap().unwrap();
    existing.close();
    other.close();
}

#[tokio::test]
async fn network_change_probes_and_closes_silent_connections() {
    use keywire::mux::SessionError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (existing, other, roster, _, network_id, _, peer_key) = fixtures();
    let network = Network::new(Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits: Limits {
            probe_timeout: Duration::from_millis(150),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let drop_sends = Arc::new(AtomicBool::new(false));
    let path = DroppablePath {
        inner: FramedStream::new(right),
        drop_sends: drop_sends.clone(),
    };
    let (dialed, accepted) = tokio::join!(
        network.dial_path(FramedStream::new(left), peer_key),
        other.accept_path(path),
    );
    let conn = dialed.unwrap();
    accepted.unwrap();
    drop_sends.store(true, Ordering::Release);
    network.network_changed();
    network.network_changed();
    let error = tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    assert!(matches!(error, SessionError::Timeout));
    drop_sends.store(false, Ordering::Release);
    network.close();
    existing.close();
    other.close();
}

#[tokio::test]
async fn repeated_network_change_probes_new_connections_without_waiting() {
    use keywire::mux::SessionError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (existing, peer, roster, signer, network_id, _, peer_key) = fixtures();
    let third_keypair = Keypair::from_private([3; 32]);
    let third_key = third_keypair.public;
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: (now() + 10) as u64,
            subject_noise_key: third_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "another member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 10).unwrap();
    let config = |keypair, limits| Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let local = Network::new(config(
        Keypair::from_private([1; 32]),
        Limits {
            probe_timeout: Duration::from_millis(400),
            ..Limits::default()
        },
    ))
    .unwrap();
    let third = Network::new(config(third_keypair, Limits::default())).unwrap();
    let first_stalled = Arc::new(AtomicBool::new(false));
    let (a, b) = tokio::io::duplex(131_080);
    let (first, remote) = tokio::join!(
        local.dial_path(FramedStream::new(a), peer_key),
        peer.accept_path(DroppablePath {
            inner: FramedStream::new(b),
            drop_sends: first_stalled.clone()
        }),
    );
    let first = first.unwrap();
    remote.unwrap();
    first_stalled.store(true, Ordering::Release);
    local.network_changed();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let second_stalled = Arc::new(AtomicBool::new(false));
    let (a, b) = tokio::io::duplex(131_080);
    let (second, remote) = tokio::join!(
        local.dial_path(FramedStream::new(a), third_key),
        third.accept_path(DroppablePath {
            inner: FramedStream::new(b),
            drop_sends: second_stalled.clone()
        }),
    );
    let second = second.unwrap();
    remote.unwrap();
    second_stalled.store(true, Ordering::Release);
    local.network_changed();
    assert!(matches!(
        tokio::time::timeout(Duration::from_millis(650), second.closed())
            .await
            .unwrap(),
        SessionError::Timeout
    ));
    assert!(matches!(first.closed().await, SessionError::Timeout));
    first_stalled.store(false, Ordering::Release);
    second_stalled.store(false, Ordering::Release);
    local.close();
    third.close();
    existing.close();
    peer.close();
}

#[tokio::test]
async fn passive_network_watches_silent_owner_paths_and_recovery() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (owner, existing, _, _, network_id, owner_key, member_key) = fixtures();
    let network = Network::new(Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([2; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: existing.roster().clone(),
        host_secret: None,
        limits: Limits {
            node_watch_interval: Duration::from_millis(20),
            suspect_after: Duration::from_millis(100),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let drop_sends = Arc::new(AtomicBool::new(false));
    let path = DroppablePath {
        inner: FramedStream::new(left),
        drop_sends: drop_sends.clone(),
    };
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(path, member_key),
        network.accept_path(FramedStream::new(right)),
    );
    let owner_conn = dialed.unwrap();
    let member_conn = accepted.unwrap();
    let mut watch = network.watch();
    drop_sends.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while network.path(owner_key).is_some() {
            watch.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(network.connected(owner_key));
    tokio::time::sleep(Duration::from_millis(50)).await;
    watch.borrow_and_update();
    drop_sends.store(false, Ordering::Release);
    let stream = owner_conn.open_stream().await.unwrap();
    stream.write(b"recovered").await.unwrap();
    let recovered = tokio::time::timeout(Duration::from_secs(2), async {
        while network.path(owner_key).is_none() {
            watch.changed().await.unwrap();
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "silence {:?}, error {:?}",
        member_conn.silence(),
        member_conn.session().error()
    );
    network.close();
    owner.close();
    existing.close();
}

#[tokio::test]
async fn winning_direct_attempt_cancels_stalled_endpoint() {
    use tokio::io::AsyncReadExt;

    let (a, b, _, signer, network, ak, _) = fixtures();
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow.local_addr().unwrap();
    let fast_addr = fast.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{slow_addr}/"), format!("ws://{fast_addr}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let stalled = tokio::spawn(async move {
        let (mut socket, _) = slow.accept().await.unwrap();
        accepted_tx.send(()).unwrap();
        let mut buf = [0; 1024];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    let server = a.clone();
    let serving = tokio::spawn(async move {
        accepted_rx.await.unwrap();
        server.listen(fast).await
    });
    let stream = tokio::time::timeout(Duration::from_secs(3), b.open_stream(ak, false))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), stalled)
        .await
        .unwrap()
        .unwrap();
    let (_, incoming) = a.accept_stream().await.unwrap();
    stream.write(b"race").await.unwrap();
    let mut bytes = [0; 4];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 4);
    assert_eq!(&bytes, b"race");
    a.close();
    b.close();
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn node_without_paths_is_unreachable() {
    let (owner, member, _, _, _, _, member_key) = fixtures();
    let error = owner.open_stream(member_key, false).await.unwrap_err();
    assert!(matches!(error, Error::Shared(source) if matches!(&*source, Error::Unreachable)));
    let error = member.node([1; 16]).connect().await.unwrap_err();
    assert!(matches!(error, Error::Shared(source) if matches!(&*source, Error::Unreachable)));
    assert!(matches!(
        owner.open_stream([99; 32], false).await,
        Err(Error::Unreachable)
    ));
    owner.close();
    member.close();
}

#[tokio::test]
async fn node_resolves_owner_and_reuses_existing_connection() {
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
    let node = member.node([1; 16]);
    assert_eq!(node.id(), [1; 16]);
    assert_eq!(node.key().unwrap(), owner_key);
    assert_eq!(
        node.connect().await.unwrap().handshake_hash(),
        outgoing.handshake_hash()
    );
    let stream = node.open_stream(false).await.unwrap();
    let (peer, accepted) = owner.accept_stream().await.unwrap();
    assert_eq!(peer.key, member_key);
    stream.write(b"node").await.unwrap();
    let mut bytes = [0; 4];
    assert_eq!(accepted.read(&mut bytes).await.unwrap(), 4);
    assert_eq!(&bytes, b"node");
    assert!(matches!(
        owner.node([1; 16]).connect().await,
        Err(Error::SelfPeer)
    ));
    assert!(matches!(
        member.node([99; 16]).connect().await,
        Err(Error::NotAdmitted)
    ));
    owner.close();
    member.close();
    incoming.close();
}

#[tokio::test]
async fn node_races_direct_endpoints_and_reports_conflict() {
    let (owner, member, _, signer, network, owner_key, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let update = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec!["ws://127.0.0.1:1/".into(), format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    let node = member.node([1; 16]);
    let server = owner.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let conn = tokio::time::timeout(Duration::from_secs(3), node.connect())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.peer_key(), owner_key);
    let other = Signer::from_seed(&[71; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 3) as u64,
            name: "other owner".into(),
            subject_noise_key: Keypair::from_private([72; 32]).public.to_vec().into(),
            subject_signing_key: other.public().to_vec().into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[grant], now() + 3).unwrap();
    assert!(matches!(node.key(), Err(Error::ConflictedNode)));
    assert!(matches!(node.connect().await, Err(Error::ConflictedNode)));
    assert!(matches!(
        member.open_stream(owner_key, false).await,
        Err(Error::ConflictedNode)
    ));
    owner.close();
    member.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn closed_network_preserves_stream_error_precedence() {
    use keywire::network::extension::Extension;
    let extension = Extension::new(16, |_, _| async {}).unwrap();
    let (owner, member, _, _, _, owner_key, member_key) =
        fixtures_with_extensions(vec![extension], vec![]);
    owner.close();
    assert!(matches!(owner.accept_stream().await, Err(Error::Closed)));
    assert!(matches!(owner.try_accept(), Err(Error::Closed)));
    assert!(matches!(
        owner.open_stream(member_key, false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_stream([99; 32], false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_stream(owner_key, false).await,
        Err(Error::SelfPeer)
    ));
    assert!(matches!(
        owner.open_extension_stream(member_key, 16, false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_extension_stream([99; 32], 16, false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_extension_stream(owner_key, 16, false).await,
        Err(Error::SelfPeer)
    ));
    assert!(matches!(
        owner.open_extension_stream(member_key, 17, false).await,
        Err(Error::NotExtension)
    ));
    member.close();
}

#[tokio::test]
async fn simultaneous_stream_opens_share_one_direct_dial() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};
    let (owner, member, _, signer, network, owner_key, member_key) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let update = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    let server = owner.clone();
    let listener_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let conn = server.accept_path(path).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), listener.accept())
                .await
                .is_err()
        );
        conn
    });
    let barrier = Arc::new(tokio::sync::Barrier::new(9));
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let member = member.clone();
        let barrier = barrier.clone();
        callers.spawn(async move {
            barrier.wait().await;
            let stream = member.open_stream(owner_key, false).await.unwrap();
            assert_eq!(stream.write(b"x").await.unwrap(), 1);
            stream
        });
    }
    barrier.wait().await;
    let mut streams = Vec::new();
    for _ in 0..8 {
        let (peer, stream) = tokio::time::timeout(Duration::from_secs(3), owner.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.key, member_key);
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
        assert_eq!(byte, *b"x");
        streams.push(stream);
    }
    while let Some(result) = callers.join_next().await {
        streams.push(result.unwrap());
    }
    let conn = listener_task.await.unwrap();
    owner.close();
    member.close();
    conn.close();
}

#[tokio::test]
async fn member_expiry_is_applied_at_the_admission_check() {
    let signer = Signer::from_seed(&[9; 32]);
    let network_id = network_id(&signer.public(), "keywire").unwrap();
    let owner_keypair = Keypair::from_private([1; 32]);
    let member_keypair = Keypair::from_private([2; 32]);
    let owner_key = owner_keypair.public;
    let member_key = member_keypair.public;
    let timestamp = now();
    let genesis = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_key.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: timestamp as u64,
            subject_noise_key: member_key.to_vec().into(),
            expires_ms: (timestamp - 300_000 + 1000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_roster = || {
        let (roster, _) = Roster::open(
            network_id,
            "keywire",
            Arc::new(MemoryStore::default()),
            timestamp,
        )
        .unwrap();
        let result = roster
            .apply(&[genesis.clone(), grant.clone()], timestamp)
            .unwrap();
        assert!(result.results.iter().all(|result| result.accepted));
        Arc::new(roster)
    };
    let roster = make_roster();
    let config = |keypair, roster| Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits {
            admission_check: Duration::from_secs(3),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let owner = Network::new(config(owner_keypair, roster.clone())).unwrap();
    let member = Network::new(config(member_keypair, make_roster())).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (conn, incoming) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let (conn, incoming) = (conn.unwrap(), incoming.unwrap());
    assert_eq!(incoming.peer_key(), owner_key);
    tokio::time::timeout(Duration::from_secs(2), async {
        while roster
            .snapshot()
            .unwrap()
            .admit(&member_key, now())
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(owner.connected(member_key));
    assert_eq!(owner.peers().len(), 1);
    assert!(owner.path(member_key).is_some());
    let (out, input) = tokio::join!(owner.open_stream(member_key, false), member.accept_stream());
    let (out, (_, input)) = (out.unwrap(), input.unwrap());
    out.write(b"x").await.unwrap();
    let mut data = [0; 1];
    assert_eq!(input.read(&mut data).await.unwrap(), 1);
    assert_eq!(data, *b"x");
    let (out, input) = tokio::join!(member.open_stream(owner_key, false), owner.accept_stream());
    let (out, (peer, input)) = (out.unwrap(), input.unwrap());
    assert_eq!(peer.key, member_key);
    out.write(b"y").await.unwrap();
    assert_eq!(input.read(&mut data).await.unwrap(), 1);
    assert_eq!(data, *b"y");
    tokio::time::timeout(Duration::from_secs(4), conn.closed())
        .await
        .unwrap();
    assert!(!owner.connected(member_key));
    assert!(owner.peers().is_empty());
    owner.close();
    member.close();
}

#[tokio::test]
async fn network_watch_ends_when_the_network_closes() {
    let (owner, member, _, _, _, _, _) = fixtures();
    let mut before = owner.watch();
    owner.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while before.changed().await.is_ok() {}
    })
    .await
    .unwrap();
    let mut after = owner.watch();
    assert!(after.changed().await.is_err());
    member.close();
}

#[tokio::test]
async fn dispatcher_hands_first_ik_message_to_reserved_network_acceptor() {
    use keywire::{connection, noise::Pattern};
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let dial = member.dial_path(FramedStream::new(left), owner_key);
    let accept = async {
        let permit = owner.try_accept().unwrap();
        let path = FramedStream::new(right);
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(first.pattern(), Pattern::Ik);
        permit.accept_first(path, &first).await.unwrap()
    };
    let (dialed, accepted) = tokio::join!(dial, accept);
    let (dialed, accepted) = (dialed.unwrap(), accepted);
    assert_eq!(accepted.peer_key(), member_key);
    assert!(owner.connected(member_key));
    let stream = member.open_stream(owner_key, false).await.unwrap();
    let (peer, incoming) = owner.accept_stream().await.unwrap();
    assert_eq!(peer.key, member_key);
    stream.write(b"dispatch").await.unwrap();
    let mut bytes = [0; 8];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"dispatch");
    dialed.close();
    accepted.close();
    owner.close();
    member.close();
}
