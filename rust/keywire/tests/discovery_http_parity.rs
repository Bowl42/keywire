use keywire::{
    identity::Keypair,
    relay::{
        discovery::{Config as DirectoryConfig, Directory},
        http::{self, Host},
        server::{Config as RelayConfig, Relay},
    },
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

async fn serve(directory: DirectoryConfig) -> (Relay, SocketAddr, JoinHandle<()>) {
    let directory = Arc::new(Directory::new(directory).unwrap());
    let mut config = RelayConfig::new(Keypair::from_private([44; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let host = Host::new(
        relay.clone(),
        http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { host.serve(listener).await.unwrap() });
    (relay, address, task)
}

async fn request(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        stream.take(16_384).read_to_end(&mut bytes),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8(bytes).unwrap()
}

#[tokio::test]
async fn cors_preflight_methods_and_fixed_window_limits() {
    let (relay, address, task) = serve(DirectoryConfig {
        origins: vec!["https://site.example".into()],
        nearby_per_minute: 2,
        reach_per_minute: 1,
        ..Default::default()
    })
    .await;
    let good = request(
        address,
        "GET /nearby HTTP/1.1\r\nHost: relay\r\nOrigin: https://site.example\r\n\r\n",
    )
    .await;
    assert!(good.starts_with("HTTP/1.1 200"));
    assert!(good.contains("Access-Control-Allow-Origin: https://site.example"));
    assert!(good.contains("Cache-Control: no-store"));
    let other = request(
        address,
        "GET /nearby HTTP/1.1\r\nHost: relay\r\nOrigin: https://site.example/\r\n\r\n",
    )
    .await;
    assert!(other.starts_with("HTTP/1.1 200"));
    assert!(!other.contains("Access-Control-Allow-Origin:"));
    assert!(
        request(address, "GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n")
            .await
            .starts_with("HTTP/1.1 429")
    );
    let preflight = request(
        address,
        "OPTIONS /reach HTTP/1.1\r\nHost: relay\r\nOrigin: https://site.example\r\n\r\n",
    )
    .await;
    assert!(preflight.starts_with("HTTP/1.1 204"));
    assert!(preflight.contains("Access-Control-Allow-Methods: POST"));
    assert!(preflight.contains("Access-Control-Allow-Headers: Content-Type"));
    assert!(
        request(address, "GET /reach HTTP/1.1\r\nHost: relay\r\n\r\n")
            .await
            .starts_with("HTTP/1.1 405")
    );
    assert!(
        request(
            address,
            "POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 2\r\n\r\n{}"
        )
        .await
        .starts_with("HTTP/1.1 400")
    );
    assert!(
        request(
            address,
            "POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 20\r\n\r\n"
        )
        .await
        .starts_with("HTTP/1.1 429")
    );
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn endpoints_cors_and_methods_match_all_go_cases() {
    let (relay, address, task) = serve(DirectoryConfig {
        origins: vec!["https://app.example".into()],
        nearby_per_minute: 100,
        reach_per_minute: 100,
        ..Default::default()
    })
    .await;
    let allowed = request(
        address,
        "GET /nearby HTTP/1.1\r\nHost: relay\r\nOrigin: https://app.example\r\n\r\n",
    )
    .await;
    assert!(allowed.starts_with("HTTP/1.1 200"), "{allowed}");
    for header in [
        "Access-Control-Allow-Origin: https://app.example",
        "Vary: Origin",
        "Content-Type: application/json",
        "Cache-Control: no-store",
    ] {
        assert!(allowed.contains(header), "{header}: {allowed}");
    }
    for origin in [
        "https://other.example",
        "https://app.example/",
        "HTTPS://APP.EXAMPLE",
        "null",
    ] {
        let response = request(
            address,
            &format!("GET /nearby HTTP/1.1\r\nHost: relay\r\nOrigin: {origin}\r\n\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200"), "{origin}: {response}");
        assert!(
            !response.contains("Access-Control-Allow-Origin:"),
            "{origin}: {response}"
        );
    }
    let reach = request(
        address,
        "OPTIONS /reach HTTP/1.1\r\nHost: relay\r\nOrigin: https://app.example\r\n\r\n",
    )
    .await;
    assert!(reach.starts_with("HTTP/1.1 204"));
    for header in [
        "Access-Control-Allow-Methods: POST",
        "Access-Control-Allow-Headers: Content-Type",
        "Access-Control-Allow-Origin: https://app.example",
    ] {
        assert!(reach.contains(header), "{header}: {reach}");
    }
    let nearby = request(address, "OPTIONS /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    assert!(nearby.starts_with("HTTP/1.1 204"));
    assert!(nearby.contains("Access-Control-Allow-Methods: GET"));
    for input in [
        "POST /nearby HTTP/1.1\r\nHost: relay\r\nContent-Length: 0\r\n\r\n",
        "GET /reach HTTP/1.1\r\nHost: relay\r\n\r\n",
    ] {
        let response = request(address, input).await;
        assert!(response.starts_with("HTTP/1.1 405"), "{response}");
    }
    for (body, status) in [
        ("{\"code\":1}", 400),
        ("{\"code\":\"not a code\"}", 404),
        ("{\"code\":\"ABCD2345\"}", 404),
    ] {
        let input = format!(
            "POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = request(address, &input).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{body}: {response}"
        );
    }
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn discovery_can_be_mounted_under_a_path_prefix() {
    let directory = Arc::new(Directory::new(DirectoryConfig::default()).unwrap());
    let mut config = RelayConfig::new(Keypair::from_private([44; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let host = Host::new(
        relay.clone(),
        http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )
    .unwrap();
    for invalid in ["discovery", "/", "/discovery/", "/a?b", "/a#b", "/a b"] {
        assert!(host.clone().with_discovery_prefix(invalid).is_err());
    }
    assert!(
        host.clone()
            .with_discovery_prefix(&"x".repeat(257))
            .is_err()
    );
    let host = host.with_discovery_prefix("/discovery").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { host.serve(listener).await.unwrap() });

    let nearby = request(
        address,
        "GET /discovery/nearby HTTP/1.1\r\nHost: relay\r\n\r\n",
    )
    .await;
    assert!(nearby.starts_with("HTTP/1.1 200"));
    assert_eq!(nearby.split_once("\r\n\r\n").unwrap().1.trim(), "[]");
    let reach = request(
        address,
        "POST /discovery/reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 19\r\n\r\n{\"code\":\"ABCD2345\"}",
    )
    .await;
    assert!(reach.starts_with("HTTP/1.1 404"));
    let preflight = request(
        address,
        "OPTIONS /discovery/reach HTTP/1.1\r\nHost: relay\r\n\r\n",
    )
    .await;
    assert!(preflight.starts_with("HTTP/1.1 204"));
    assert!(preflight.contains("Access-Control-Allow-Methods: POST"));
    let outside = request(address, "GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    assert!(!outside.starts_with("HTTP/1.1 200"));
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn slow_reach_body_is_cut_and_request_slot_is_released() {
    let (relay, address, task) = serve(DirectoryConfig {
        requests: 1,
        body_timeout: Duration::from_millis(100),
        ..Default::default()
    })
    .await;
    let mut slow = TcpStream::connect(address).await.unwrap();
    slow.write_all(b"POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 20\r\n\r\n{\"code\"")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        request(address, "GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n")
            .await
            .starts_with("HTTP/1.1 503")
    );
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        slow.take(1024).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.is_empty() || response.starts_with(b"HTTP/1.1 400"));
    assert!(
        request(address, "GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n")
            .await
            .starts_with("HTTP/1.1 200")
    );
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn trusted_proxy_address_is_required_and_counted_only_when_valid() {
    let (relay, address, task) = serve(DirectoryConfig {
        client_ip_header: Some("X-Client-IP".into()),
        trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
        nearby_per_minute: 1,
        addresses: 2,
        ..Default::default()
    })
    .await;
    for header in [
        "",
        "X-Client-IP: invalid\r\n",
        "X-Client-IP: 198.51.100.7, 198.51.100.8\r\n",
        "X-Client-IP: 198.51.100.7\r\nX-Client-IP: 198.51.100.8\r\n",
    ] {
        let response = request(
            address,
            &format!("GET /nearby HTTP/1.1\r\nHost: relay\r\n{header}\r\n"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    }
    let client =
        |ip: &str| format!("GET /nearby HTTP/1.1\r\nHost: relay\r\nX-Client-IP: {ip}\r\n\r\n");
    assert!(
        request(address, &client("198.51.100.7"))
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        request(address, &client("198.51.100.7"))
            .await
            .starts_with("HTTP/1.1 429")
    );
    assert!(
        request(address, &client("198.51.100.8"))
            .await
            .starts_with("HTTP/1.1 200")
    );
    assert!(
        request(address, &client("198.51.100.9"))
            .await
            .starts_with("HTTP/1.1 429")
    );
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn trusted_proxy_registration_and_lookup_use_the_same_client_address() {
    use keywire::{
        discovery::{self, Listing, Status},
        identity::Signer,
        mux::{self, Session},
        path::{MAX_WIRE_MESSAGE, SUBPROTOCOL, WebSocketPath},
        proto::v1::{RecordPayload, RelayHello},
        relay::client,
        roster::{network_id, record},
    };
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, protocol::WebSocketConfig};

    async fn list(session: &Session) {
        let listing = Listing {
            nearby: true,
            ..Default::default()
        };
        let mut stream = session.open_service_stream(6).await.unwrap();
        stream
            .write_all(
                &discovery::frame(&listing.encode().unwrap(), discovery::MAX_LISTING).unwrap(),
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let size = tokio::time::timeout(Duration::from_secs(2), stream.read_u32())
            .await
            .unwrap()
            .unwrap() as usize;
        assert!(size <= discovery::MAX_RESULT);
        let mut response = vec![0; size];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(discovery::decode_result(&response).unwrap().0, Status::Ok);
    }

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
    let (relay, address, task) = serve(DirectoryConfig {
        client_ip_header: Some("X-Client-IP".into()),
        trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
        ..Default::default()
    })
    .await;
    let url = format!("ws://{address}/relay/{}", hex::encode(network));
    for client_ip in [Some("198.51.100.7"), None] {
        let mut upgrade = url.as_str().into_client_request().unwrap();
        upgrade
            .headers_mut()
            .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
        if let Some(ip) = client_ip {
            upgrade
                .headers_mut()
                .insert("x-client-ip", ip.parse().unwrap());
        }
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_WIRE_MESSAGE))
            .max_frame_size(Some(MAX_WIRE_MESSAGE));
        let (socket, response) =
            tokio_tungstenite::connect_async_with_config(upgrade, Some(config), false)
                .await
                .unwrap();
        assert_eq!(
            response.headers().get("sec-websocket-protocol").unwrap(),
            SUBPROTOCOL
        );
        let path = WebSocketPath::from_upgraded(socket, SUBPROTOCOL, MAX_WIRE_MESSAGE).unwrap();
        let credentials = genesis.clone();
        let session = client::connect(
            path,
            network,
            owner.clone(),
            Duration::from_secs(2),
            |_| RelayHello {
                records: vec![credentials.into()],
                ..Default::default()
            },
            mux::Config::default(),
        )
        .await
        .unwrap()
        .start();
        list(&session).await;
        for (ip, expected) in [
            ("198.51.100.7", usize::from(client_ip.is_some())),
            ("198.51.100.8", 0),
        ] {
            let response = request(
                address,
                &format!("GET /nearby HTTP/1.1\r\nHost: relay\r\nX-Client-IP: {ip}\r\n\r\n"),
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
            let body = response.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(
                discovery::decode_nearby(body.as_bytes()).unwrap().len(),
                expected
            );
        }
        session.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while relay.sessions() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn replacement_relay_session_with_same_key_keeps_only_new_listing() {
    use keywire::{
        discovery::{self, Listing, Status},
        identity::Signer,
        mux::{self, Session},
        path::{MAX_WIRE_MESSAGE, WebSocketPath},
        proto::v1::{RecordPayload, RelayHello},
        relay::client,
        roster::{network_id, record},
    };
    async fn publish(session: &Session, code: &str) {
        let listing = Listing {
            nearby: true,
            reach: code.into(),
            reach_ttl_ms: 60_000,
            ..Default::default()
        };
        let mut stream = session.open_service_stream(6).await.unwrap();
        stream
            .write_all(
                &discovery::frame(&listing.encode().unwrap(), discovery::MAX_LISTING).unwrap(),
            )
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
        let size = tokio::time::timeout(Duration::from_secs(2), stream.read_u32())
            .await
            .unwrap()
            .unwrap() as usize;
        assert!(size <= discovery::MAX_RESULT);
        let mut response = vec![0; size];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(discovery::decode_result(&response).unwrap().0, Status::Ok);
    }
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
    let directory = Arc::new(Directory::new(DirectoryConfig::default()).unwrap());
    let mut config = RelayConfig::new(Keypair::from_private([44; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let host = Host::new(
        relay.clone(),
        http::Config {
            discovery: Some(directory.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://{}/relay/{}",
        listener.local_addr().unwrap(),
        hex::encode(network)
    );
    let task = tokio::spawn(async move { host.serve(listener).await.unwrap() });
    let connect = || async {
        let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
        let credentials = genesis.clone();
        client::connect(
            path,
            network,
            owner.clone(),
            Duration::from_secs(2),
            |_| RelayHello {
                records: vec![credentials.into()],
                ..Default::default()
            },
            mux::Config::default(),
        )
        .await
        .unwrap()
        .start()
    };
    let old = connect().await;
    publish(&old, "ABCD2345").await;
    assert!(directory.reach("ABCD2345").is_some());
    let replacement = connect().await;
    publish(&replacement, "WXYZ2345").await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 1 || directory.reach("ABCD2345").is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(directory.reach("WXYZ2345").unwrap().name, "owner");
    assert_eq!(
        directory.nearby(Some("127.0.0.1".parse().unwrap())).len(),
        1
    );
    old.close();
    replacement.close();
    relay.close();
    task.await.unwrap();
}

#[test]
fn discovery_limits_and_proxy_options_are_validated() {
    let configs = [
        DirectoryConfig {
            requests: 4097,
            ..Default::default()
        },
        DirectoryConfig {
            reach_per_minute: 1001,
            ..Default::default()
        },
        DirectoryConfig {
            nearby_per_minute: 1001,
            ..Default::default()
        },
        DirectoryConfig {
            addresses: (1 << 20) + 1,
            ..Default::default()
        },
        DirectoryConfig {
            listings_per_minute: 601,
            ..Default::default()
        },
        DirectoryConfig {
            body_timeout: Duration::from_millis(1),
            ..Default::default()
        },
        DirectoryConfig {
            write_timeout: Duration::from_secs(61),
            ..Default::default()
        },
        DirectoryConfig {
            listing_timeout: Duration::from_millis(1),
            ..Default::default()
        },
        DirectoryConfig {
            client_ip_header: Some("X-Client-IP".into()),
            ..Default::default()
        },
        DirectoryConfig {
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
            ..Default::default()
        },
        DirectoryConfig {
            origins: vec!["https://site.example".into(), "https://site.example".into()],
            ..Default::default()
        },
    ];
    for config in configs {
        assert!(Directory::new(config).is_err());
    }
}

#[test]
fn discovery_origin_and_proxy_option_matrix_matches_go() {
    let long = format!(
        "https://{}.{}.{}.example",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63)
    );
    assert!(long.len() > 200);
    for origin in [
        "*",
        "null",
        "https://app.example/",
        "https://app.example?x",
        "https://user@app.example",
        "https://app.example#x",
        "wss://app.example",
        "HTTPS://APP.EXAMPLE",
        &long,
    ] {
        assert!(
            Directory::new(DirectoryConfig {
                origins: vec![origin.into()],
                ..Default::default()
            })
            .is_err(),
            "accepted {origin:?}"
        );
    }
    for origins in [
        vec!["https://app.example".into(); 2],
        (0..17).map(|n| format!("https://a{n}.example")).collect(),
    ] {
        assert!(
            Directory::new(DirectoryConfig {
                origins,
                ..Default::default()
            })
            .is_err()
        );
    }
    let proxy = "10.0.0.0/8".parse().unwrap();
    for (header, proxies) in [
        (Some("X-Client-IP"), vec![]),
        (None, vec![proxy]),
        (Some("X Client"), vec![proxy]),
        (Some("X-Client-IP"), vec![proxy; 65]),
    ] {
        assert!(
            Directory::new(DirectoryConfig {
                client_ip_header: header.map(str::to_owned),
                trusted_proxies: proxies,
                ..Default::default()
            })
            .is_err()
        );
    }
    assert!(
        Directory::new(DirectoryConfig {
            origins: [
                "https://app.example",
                "http://localhost:8080",
                "https://[2001:db8::1]:8443",
                "http://192.0.2.1"
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            ..Default::default()
        })
        .is_ok()
    );
}

#[tokio::test]
async fn stalled_listing_is_refused_and_reach_expires_while_reading_body() {
    use keywire::{
        discovery::{self, Listing, Status},
        identity::Signer,
        mux,
        path::{MAX_WIRE_MESSAGE, WebSocketPath},
        proto::v1::{RecordPayload, RelayHello},
        relay::client,
        roster::{network_id, record},
    };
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
    let (relay, address, task) = serve(DirectoryConfig {
        listing_timeout: Duration::from_secs(1),
        listings_per_minute: 3,
        body_timeout: Duration::from_secs(2),
        ..Default::default()
    })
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

    let mut stalled = session.open_service_stream(6).await.unwrap();
    stalled.write_all(&[0, 0]).await.unwrap();
    // The second exchange is answered without sending a listing body.
    // It must not consume one of the session's minute-long allowance.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut concurrent = session.open_service_stream(6).await.unwrap();
    let size = tokio::time::timeout(Duration::from_millis(500), concurrent.read_u32())
        .await
        .unwrap()
        .unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut result = vec![0; size];
    concurrent.read_exact(&mut result).await.unwrap();
    assert_eq!(discovery::decode_result(&result).unwrap().0, Status::Busy);
    let size = tokio::time::timeout(Duration::from_secs(2), stalled.read_u32())
        .await
        .unwrap()
        .unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut result = vec![0; size];
    stalled.read_exact(&mut result).await.unwrap();
    assert_eq!(
        discovery::decode_result(&result).unwrap().0,
        Status::Invalid
    );

    let listing = Listing {
        reach: "23456789".into(),
        reach_ttl_ms: 700,
        ..Default::default()
    };
    let mut stream = session.open_service_stream(6).await.unwrap();
    stream
        .write_all(&discovery::frame(&listing.encode().unwrap(), discovery::MAX_LISTING).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let size = stream.read_u32().await.unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut result = vec![0; size];
    stream.read_exact(&mut result).await.unwrap();
    assert_eq!(discovery::decode_result(&result).unwrap().0, Status::Ok);

    // The stalled attempt and the successful listing used two of the three
    // slots; the concurrent BUSY response did not consume a slot.
    let mut third = session.open_service_stream(6).await.unwrap();
    third
        .write_all(&discovery::frame(&listing.encode().unwrap(), discovery::MAX_LISTING).unwrap())
        .await
        .unwrap();
    third.shutdown().await.unwrap();
    let size = third.read_u32().await.unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut result = vec![0; size];
    third.read_exact(&mut result).await.unwrap();
    assert_eq!(discovery::decode_result(&result).unwrap().0, Status::Ok);
    let mut limited = session.open_service_stream(6).await.unwrap();
    let size = tokio::time::timeout(Duration::from_millis(500), limited.read_u32())
        .await
        .unwrap()
        .unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut result = vec![0; size];
    limited.read_exact(&mut result).await.unwrap();
    assert_eq!(discovery::decode_result(&result).unwrap().0, Status::Busy);

    let body = b"{\"code\":\"23456789\"}";
    let mut slow = TcpStream::connect(address).await.unwrap();
    slow.write_all(
        format!(
            "POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    slow.write_all(&body[..8]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(850)).await;
    slow.write_all(&body[8..]).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(2),
        slow.take(1024).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 404"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    relay.close();
    task.await.unwrap();
    session.close();
}

#[tokio::test]
async fn name_proofs_and_malformed_listings_preserve_the_previous_listing() {
    use keywire::{
        discovery::{self, Listing, Status},
        identity::Signer,
        mux::{self, Session},
        path::{MAX_WIRE_MESSAGE, WebSocketPath},
        proto::v1::{RecordPayload, RelayHello},
        relay::client,
        roster::{network_id, record},
    };
    use prost::Message;

    async fn send(session: &Session, raw: &[u8]) -> Status {
        let mut stream = session.open_service_stream(6).await.unwrap();
        stream.write_all(raw).await.unwrap();
        stream.shutdown().await.unwrap();
        let size = tokio::time::timeout(Duration::from_secs(2), stream.read_u32())
            .await
            .unwrap()
            .unwrap() as usize;
        assert!(size <= discovery::MAX_RESULT);
        let mut result = vec![0; size];
        stream.read_exact(&mut result).await.unwrap();
        discovery::decode_result(&result).unwrap().0
    }
    fn frame(listing: &Listing) -> Vec<u8> {
        discovery::frame(&listing.encode().unwrap(), discovery::MAX_LISTING).unwrap()
    }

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
    let name = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 6,
            seq: 2,
            name: "Synthetic network".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let other = Signer::from_seed(&[10; 32]);
    let foreign_network = network_id(&other.public(), "keywire").unwrap();
    let foreign = record::sign(
        &other,
        &foreign_network,
        &RecordPayload {
            kind: 6,
            seq: 2,
            name: "Other network".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (relay, address, task) = serve(DirectoryConfig {
        listings_per_minute: 60,
        ..Default::default()
    })
    .await;
    let url = format!("ws://{address}/relay/{}", hex::encode(network));
    let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await.unwrap();
    let credentials = genesis.clone();
    let session = client::connect(
        path,
        network,
        owner,
        Duration::from_secs(2),
        |_| RelayHello {
            records: vec![credentials.into()],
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

    let valid = Listing {
        nearby: true,
        reach: "23456789".into(),
        reach_ttl_ms: 60_000,
        info: vec![1, 2, 3],
        name_records: vec![name.clone()],
    };
    assert_eq!(send(&session, &frame(&valid)).await, Status::Ok);
    let mut tampered = name.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    for proof in [
        foreign,
        tampered,
        vec![1; discovery::MIN_NAME_RECORD_SIZE],
        genesis,
    ] {
        let invalid = Listing {
            name_records: vec![proof],
            ..Default::default()
        };
        assert_eq!(send(&session, &frame(&invalid)).await, Status::Invalid);
    }
    let nearby = Listing {
        nearby: true,
        ..Default::default()
    };
    let good_frame = frame(&nearby);
    let mut trailing = good_frame.clone();
    trailing.push(0);
    let mut two = good_frame.clone();
    two.extend_from_slice(&good_frame);
    let lowercase_reach = keywire::proto::discovery::DiscoveryListing {
        reach: "abcd2345".into(),
        reach_ttl_ms: 60_000,
        ..Default::default()
    }
    .encode_to_vec();
    let invalid_frames = [
        ((discovery::MAX_LISTING + 1) as u32).to_be_bytes().to_vec(),
        trailing,
        discovery::frame(&[0xff, 0xff], discovery::MAX_LISTING).unwrap(),
        discovery::frame(&lowercase_reach, discovery::MAX_LISTING).unwrap(),
        good_frame[..4].to_vec(),
        two,
    ];
    for invalid in invalid_frames {
        assert_eq!(send(&session, &invalid).await, Status::Invalid);
    }
    let response = request(address, "GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 200"));
    let nodes =
        discovery::decode_nearby(response.split_once("\r\n\r\n").unwrap().1.as_bytes()).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].network_name, "Synthetic network");
    assert_eq!(nodes[0].info, [1, 2, 3]);
    let response = request(
        address,
        "POST /reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 19\r\n\r\n{\"code\":\"23456789\"}",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // Go checks the proof at the instant the listing stream is accepted,
    // even when its body arrives after a record crosses the retention limit.
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let expires = now_ms - 7 * 24 * 60 * 60 * 1000 + 2500;
    let member = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: expires - 1000,
            subject_noise_key: vec![5; 32].into(),
            expires_ms: expires,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let delayed = Listing {
        nearby: true,
        name_records: vec![name, member],
        ..Default::default()
    };
    let bytes = frame(&delayed);
    let mut stream = session.open_service_stream(6).await.unwrap();
    stream.write_all(&bytes[..1]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while send(&session, &frame(&Listing::default())).await != Status::Busy {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(3200)).await;
    stream.write_all(&bytes[1..]).await.unwrap();
    stream.shutdown().await.unwrap();
    let size = stream.read_u32().await.unwrap() as usize;
    assert!(size <= discovery::MAX_RESULT);
    let mut result = vec![0; size];
    stream.read_exact(&mut result).await.unwrap();
    assert_eq!(discovery::decode_result(&result).unwrap().0, Status::Ok);
    assert_eq!(send(&session, &bytes).await, Status::Invalid);
    relay.close();
    task.await.unwrap();
    session.close();
}

#[tokio::test]
async fn page_validation_and_automatic_origin_match_go() {
    use keywire::{
        discovery::{Status, decode_result, encode_result},
        proto::discovery::DiscoveryResult,
    };
    use prost::Message;
    for page in [
        "ws://pair.example/".to_string(),
        "https://pair.example/?query".to_string(),
        "https://pair.example/#fragment".to_string(),
        format!("https://pair.example/{}", "a".repeat(128)),
    ] {
        assert!(
            Directory::new(DirectoryConfig {
                page: page.clone(),
                ..Default::default()
            })
            .is_err(),
            "{page}"
        );
        assert!(encode_result(Status::Ok, &page).is_err(), "{page}");
        let wire = DiscoveryResult {
            status: Status::Ok as i32,
            page: page.clone(),
        }
        .encode_to_vec();
        assert!(decode_result(&wire).is_err(), "{page}");
    }
    let page = "https://pair.example:443/join";
    let (relay, address, task) = serve(DirectoryConfig {
        page: page.into(),
        ..Default::default()
    })
    .await;
    let response = request(
        address,
        "GET /nearby HTTP/1.1\r\nHost: relay\r\nOrigin: https://pair.example:443\r\n\r\n",
    )
    .await;
    assert!(response.contains("Access-Control-Allow-Origin: https://pair.example:443"));
    assert_eq!(
        decode_result(&encode_result(Status::Busy, page).unwrap()).unwrap(),
        (Status::Busy, page.into())
    );
    relay.close();
    task.abort();
}
