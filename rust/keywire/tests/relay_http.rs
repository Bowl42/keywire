use keywire::{
    identity::{Keypair, Signer},
    mux,
    path::{MAX_WIRE_MESSAGE, Path, WebSocketPath},
    proto::v1::{RecordPayload, RelayHello},
    relay::{
        client,
        http::{self, Host},
        server::{Config, Relay},
    },
    roster::{network_id, record},
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn start(
    config: Config,
    http: http::Config,
) -> (Relay, SocketAddr, tokio::task::JoinHandle<()>) {
    let relay = Relay::new(config).unwrap();
    let host = Host::new(relay.clone(), http).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        host.serve(listener).await.unwrap();
    });
    (relay, address, task)
}
async fn request(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        s.take(16 * 1024).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn http_health_and_network_admission() {
    let network = [7; 32];
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([3; 32])),
        http::Config {
            networks: vec![network],
            ..Default::default()
        },
    )
    .await;
    let health = request(address, "/healthz").await;
    assert!(health.starts_with("HTTP/1.1 200"));
    assert!(health.contains("Cache-Control: no-store"));
    assert!(health.contains("\"ok\":true"));
    assert!(request(address, "/").await.starts_with("HTTP/1.1 400"));
    assert!(
        request(address, &format!("/{}", "AB".repeat(32)))
            .await
            .starts_with("HTTP/1.1 400")
    );
    assert!(
        request(address, &format!("/{}/", "07".repeat(32)))
            .await
            .starts_with("HTTP/1.1 400")
    );
    assert!(
        request(address, &format!("/{}", "08".repeat(32)))
            .await
            .starts_with("HTTP/1.1 403")
    );
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn websocket_upgrade_performs_admission_and_session() {
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([1; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([3; 32])),
        http::Config::default(),
    )
    .await;
    assert!(
        WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
            .await
            .is_err()
    );
    let wrong_url = format!("ws://{address}/relay/{}", "07".repeat(32));
    let wrong = WebSocketPath::dial(&wrong_url, MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    assert!(
        keywire::relay::dial(
            &wrong,
            network,
            owner.clone(),
            Duration::from_secs(2),
            |_| RelayHello::default()
        )
        .await
        .is_err()
    );
    let url = format!("ws://{address}/relay/{}", hex::encode(network));
    let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
    let prepared = client::connect(
        path,
        network,
        owner,
        Duration::from_secs(2),
        |_| RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        mux::Config::default(),
    )
    .await
    .unwrap();
    let session = prepared.start();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        request(address, "/healthz")
            .await
            .contains("\"sessions\":1")
    );
    relay.close();
    tokio::time::timeout(Duration::from_secs(2), session.closed())
        .await
        .unwrap();
    task.await.unwrap();
}

#[tokio::test]
async fn pending_limit_is_applied_before_network_validation() {
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.pending_handshakes = 1;
    let (relay, address, task) = start(config, http::Config::default()).await;
    let path = WebSocketPath::dial(
        &format!("ws://{address}/{}", "01".repeat(32)),
        MAX_WIRE_MESSAGE,
    )
    .await
    .unwrap();
    assert!(request(address, "/").await.starts_with("HTTP/1.1 503"));
    path.close().await.unwrap();
    relay.close();
    task.await.unwrap();
    let host = Host::new(relay, http::Config::default()).unwrap();
    for path in ["/", "/healthz"] {
        let (mut client, server) = tokio::io::duplex(1024);
        let request = tokio::spawn(async move {
            client
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            reply
        });
        host.serve_connection(server, "127.0.0.1".parse().unwrap())
            .await;
        let reply = request.await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 503"));
    }
}

#[tokio::test]
async fn caller_managed_connections_obey_host_capacity() {
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let host = Host::new(
        relay.clone(),
        http::Config {
            max_connections: 1,
            ..http::Config::default()
        },
    )
    .unwrap();
    let (mut first_client, first_server) = tokio::io::duplex(1024);
    let first_host = host.clone();
    let first = tokio::spawn(async move {
        first_host
            .serve_connection(first_server, "127.0.0.1".parse().unwrap())
            .await;
    });
    first_client.write_all(b"GET ").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let (mut second_client, second_server) = tokio::io::duplex(1024);
    host.serve_connection(second_server, "127.0.0.1".parse().unwrap())
        .await;
    let mut reply = Vec::new();
    second_client.read_to_end(&mut reply).await.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 503"));
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    relay.close();
}

#[tokio::test(start_paused = true)]
async fn busy_caller_connection_has_bounded_response_time() {
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let host = Host::new(
        relay.clone(),
        http::Config {
            max_connections: 1,
            header_timeout: Duration::from_millis(100),
            ..http::Config::default()
        },
    )
    .unwrap();
    let (_first_client, first_server) = tokio::io::duplex(16);
    let first_host = host.clone();
    let first = tokio::spawn(async move {
        first_host
            .serve_connection(first_server, "127.0.0.1".parse().unwrap())
            .await;
    });
    tokio::task::yield_now().await;
    let (_unread, blocked_server) = tokio::io::duplex(1);
    tokio::time::timeout(
        Duration::from_secs(1),
        host.serve_connection(blocked_server, "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    first.abort();
    relay.close();
}

#[tokio::test]
async fn tls_host_serves_health_over_encrypted_connection() {
    use std::sync::Arc;
    use tokio_rustls::{TlsAcceptor, TlsConnector, rustls};
    let cert_data = include_bytes!("fixtures/relay_tls/cert.pem");
    let key_data = include_bytes!("fixtures/relay_tls/key.pem");
    let certs = rustls_pemfile::certs(&mut cert_data.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut key_data.as_slice())
        .unwrap()
        .unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let relay = Relay::new(Config::new(Keypair::from_private([3; 32]))).unwrap();
    let host = Host::new(relay.clone(), http::Config::default()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        host.serve_tls(listener, TlsAcceptor::from(Arc::new(server_config)))
            .await
            .unwrap();
    });
    let socket = TcpStream::connect(address).await.unwrap();
    let domain = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = TlsConnector::from(Arc::new(client_config))
        .connect(domain, socket)
        .await
        .unwrap();
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    tls.take(4096).read_to_end(&mut response).await.unwrap();
    assert!(
        String::from_utf8(response)
            .unwrap()
            .starts_with("HTTP/1.1 200")
    );
    relay.close();
    task.await.unwrap();
}

async fn raw_request(addr: SocketAddr, data: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(data.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        stream.take(16 * 1024).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8(response).unwrap()
}

#[tokio::test]
async fn discovery_http_reach_nearby_and_cors() {
    use keywire::{
        discovery::{self, Listing, Status},
        relay::discovery::{Config as DirectoryConfig, Directory},
    };
    use std::sync::Arc;
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([1; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let directory = Arc::new(
        Directory::new(DirectoryConfig {
            page: "https://site.example/path".into(),
            ..Default::default()
        })
        .unwrap(),
    );
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory.clone());
    let (relay, address, task) = start(
        config,
        http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )
    .await;
    let url = format!("ws://{address}/relay/{}", hex::encode(network));
    let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
    let session = client::connect(
        path,
        network,
        owner,
        Duration::from_secs(2),
        |_| RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        mux::Config::default(),
    )
    .await
    .unwrap()
    .start();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let listing = Listing {
        nearby: true,
        reach: "23456789".into(),
        reach_ttl_ms: 60_000,
        info: b"test".to_vec(),
        ..Default::default()
    };
    let mut stream = session.open_service_stream(6).await.unwrap();
    stream
        .write_all(&discovery::frame(&listing.encode().unwrap(), discovery::MAX_LISTING).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let size = stream.read_u32().await.unwrap() as usize;
    let mut reply = vec![0; size];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(
        discovery::decode_result(&reply).unwrap(),
        (Status::Ok, "https://site.example/path".into())
    );
    let nearby = raw_request(
        address,
        "GET /nearby HTTP/1.1\r\nHost: localhost\r\nOrigin: https://site.example\r\n\r\n",
    )
    .await;
    assert!(nearby.starts_with("HTTP/1.1 200"));
    assert!(nearby.contains("Access-Control-Allow-Origin: https://site.example"));
    let body = nearby.split("\r\n\r\n").nth(1).unwrap();
    assert_eq!(
        discovery::decode_nearby(body.as_bytes()).unwrap()[0].info,
        b"test"
    );
    let reach = raw_request(address,"POST /reach HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20\r\n\r\n{\"code\":\"2345-6789\"}").await;
    assert!(reach.starts_with("HTTP/1.1 200"), "{reach}");
    let body = reach.split("\r\n\r\n").nth(1).unwrap();
    assert_eq!(
        discovery::decode_node(body.as_bytes()).unwrap().node,
        [1; 16]
    );
    let chunked = raw_request(address,"POST /reach HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n14\r\n{\"code\":\"2345-6789\"}\r\n0\r\n\r\n").await;
    assert!(chunked.starts_with("HTTP/1.1 200"), "{chunked}");
    let invalid = raw_request(
        address,
        "POST /reach HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(invalid.starts_with("HTTP/1.1 400"));
    let preflight = raw_request(
        address,
        "OPTIONS /reach HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(preflight.starts_with("HTTP/1.1 204"));
    assert!(preflight.contains("Access-Control-Allow-Methods: POST"));
    relay.close();
    task.await.unwrap();
    session.close();
}

#[tokio::test]
async fn discovery_rejects_untrusted_forwarded_headers_and_limits_requests() {
    use keywire::relay::discovery::{Config as DirectoryConfig, Directory};
    use std::sync::Arc;
    let directory = Arc::new(
        Directory::new(DirectoryConfig {
            client_ip_header: Some("x-client-ip".into()),
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            nearby_per_minute: 1,
            ..Default::default()
        })
        .unwrap(),
    );
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory.clone());
    let (relay, address, task) = start(
        config,
        http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )
    .await;
    assert!(
        request(address, "/nearby")
            .await
            .starts_with("HTTP/1.1 400")
    );
    let good = "GET /nearby HTTP/1.1\r\nHost: localhost\r\nX-Client-IP: 192.0.2.1\r\n\r\n";
    assert!(raw_request(address, good).await.starts_with("HTTP/1.1 200"));
    assert!(raw_request(address, good).await.starts_with("HTTP/1.1 429"));
    let duplicate = "GET /nearby HTTP/1.1\r\nHost: localhost\r\nX-Client-IP: 192.0.2.1\r\nX-Client-IP: 192.0.2.2\r\n\r\n";
    assert!(
        raw_request(address, duplicate)
            .await
            .starts_with("HTTP/1.1 400")
    );
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn discovery_http_reach_body_vectors() {
    use keywire::relay::discovery::{Config as DirectoryConfig, Directory};
    use std::sync::Arc;
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/reach-bodies.json"
    ))
    .unwrap();
    let directory = Arc::new(
        Directory::new(DirectoryConfig {
            reach_per_minute: 100,
            ..Default::default()
        })
        .unwrap(),
    );
    let mut config = Config::new(Keypair::from_private([3; 32]));
    config.service = Some(directory.clone());
    let (relay, address, task) = start(
        config,
        http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )
    .await;
    for (kind, status) in [("valid", 404), ("invalid", 400)] {
        for case in vectors[kind].as_array().unwrap() {
            let body = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            let mut stream = TcpStream::connect(address).await.unwrap();
            let header = format!(
                "POST /reach HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).await.unwrap();
            stream.write_all(&body).await.unwrap();
            let mut response = Vec::new();
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                stream.take(1024).read_to_end(&mut response),
            )
            .await
            .unwrap();
            assert!(
                response.starts_with(format!("HTTP/1.1 {status}").as_bytes()),
                "{case}"
            );
        }
    }
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn replacement_sends_websocket_close_code_4001() {
    use keywire::path::WebSocketError;
    let signer = Signer::from_seed(&[19; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([11; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([13; 32])),
        http::Config::default(),
    )
    .await;
    let url = format!("ws://{address}/relay/{}", hex::encode(network));
    let old = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
    let hello = || RelayHello {
        records: vec![genesis.clone().into()],
        ..Default::default()
    };
    keywire::relay::dial(&old, network, owner.clone(), Duration::from_secs(2), |_| {
        hello()
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let new = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
    keywire::relay::dial(&new, network, owner, Duration::from_secs(2), |_| hello())
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), async {
        let mut buffer = vec![0; MAX_WIRE_MESSAGE];
        loop {
            if let Err(error) = old.receive(&mut buffer).await {
                break error;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        matches!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<WebSocketError>()),
            Some(WebSocketError::Replaced)
        ),
        "{error:?}"
    );
    new.close().await.unwrap();
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn incompatible_websocket_protocol_is_closed_with_4002() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::{
        client::IntoClientRequest,
        protocol::{Message, frame::coding::CloseCode},
    };
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([23; 32])),
        http::Config::default(),
    )
    .await;
    let url = format!("ws://{address}/relay/{}", "01".repeat(32));
    let mut request = url.into_client_request().unwrap();
    request.headers_mut().insert(
        "sec-websocket-protocol",
        "other.v1, keywire.v2, keywire.v3".parse().unwrap(),
    );
    let (mut socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(
        response.headers().get("sec-websocket-protocol").unwrap(),
        "keywire.v2"
    );
    let frame = tokio::time::timeout(Duration::from_secs(2), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(frame, Message::Close(Some(frame)) if frame.code == CloseCode::Library(4002)));
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn registration_manager_backs_off_after_replacement() {
    use keywire::{
        relay::manager::{self, Manager},
        roster::store::{MemoryStore, Roster},
    };
    use std::sync::Arc;
    let signer = Signer::from_seed(&[39; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([31; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![3; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([33; 32])),
        http::Config::default(),
    )
    .await;
    let base = format!("ws://{address}");
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), 0).unwrap();
    roster.apply(std::slice::from_ref(&genesis), 0).unwrap();
    let installed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let setup_flag = installed.clone();
    let dial = client::member_dialer(
        client::MemberDialerConfig {
            network,
            keypair: owner.clone(),
            roster: Arc::new(roster),
            timeout: Duration::from_secs(2),
            mux: mux::Config::default(),
        },
        Arc::new(move |_, session| {
            session.register_service(3, |_| {})?;
            setup_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }),
    );
    let manager = Manager::new(vec![base.clone()], manager::Config::default(), dial).unwrap();
    let mut status_changed = manager.subscribe();
    let mut registrations = manager.registrations().watch().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !manager.status()[0].connected {
            status_changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(registrations.registrations().len(), 1);
    assert!(installed.load(std::sync::atomic::Ordering::SeqCst));
    let url = format!("{base}/relay/{}", hex::encode(network));
    let second = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
    keywire::relay::dial(&second, network, owner, Duration::from_secs(2), |_| {
        RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !manager.status()[0].displaced {
            status_changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        manager.acquire(&base, Duration::from_secs(1)).await,
        Err(keywire::relay::manager::AcquireError::Replaced)
    ));
    let status = &manager.status()[0];
    assert!(!status.connected);
    assert!(status.last_error.contains("replaced"));
    assert!(
        status
            .next_attempt
            .unwrap()
            .duration_since(tokio::time::Instant::now())
            > Duration::from_secs(29)
    );
    tokio::time::timeout(Duration::from_secs(2), async {
        while !registrations.registrations().is_empty() {
            registrations.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    manager.set_urls(Vec::new()).unwrap();
    assert!(manager.status().is_empty());
    manager.close();
    second.close().await.unwrap();
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn dropping_unstarted_client_releases_relay_registration() {
    let signer = Signer::from_seed(&[49; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([41; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![4; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([43; 32])),
        http::Config::default(),
    )
    .await;
    let prepared = client::dial_url(
        &format!("ws://{address}"),
        network,
        owner,
        Duration::from_secs(2),
        |_| RelayHello {
            records: vec![genesis.into()],
            ..Default::default()
        },
        mux::Config::default(),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(prepared);
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn roster_dialer_refuses_wrong_network_and_cleans_up_failed_setup() {
    use keywire::roster::store::{MemoryStore, Roster};
    use std::sync::Arc;
    let signer = Signer::from_seed(&[59; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([51; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public().to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![5; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), 0).unwrap();
    roster.apply(std::slice::from_ref(&genesis), 0).unwrap();
    let roster = Arc::new(roster);
    let (relay, address, task) = start(
        Config::new(Keypair::from_private([53; 32])),
        http::Config::default(),
    )
    .await;
    let base = format!("ws://{address}");
    let mut config = client::MemberDialerConfig {
        network: [0; 32],
        keypair: owner,
        roster,
        timeout: Duration::from_secs(2),
        mux: mux::Config::default(),
    };
    let setup: client::SessionSetup =
        Arc::new(|_, _| Err(std::io::Error::other("setup failed").into()));
    let dial = client::member_dialer(config.clone(), setup.clone());
    assert!(
        dial(base.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("network mismatch")
    );
    config.network = network;
    let dial = client::member_dialer(config, setup);
    assert!(
        dial(base)
            .await
            .unwrap_err()
            .to_string()
            .contains("setup failed")
    );
    relay.close();
    task.await.unwrap();
    assert_eq!(relay.sessions(), 0);
}
