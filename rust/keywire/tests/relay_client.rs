use keywire::{
    identity::Keypair,
    mux::{self, Session},
    path::{FramedStream, NoiseTransport},
    proto::v1::RelayHello,
    relay,
};
use std::{sync::Arc, time::Duration};
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn relay_client_refuses_incoming_forward_requests() {
    let (a, b) = tokio::io::duplex(8192);
    let client_path = FramedStream::new(a);
    let server_path = FramedStream::new(b);
    let (client, server) = tokio::join!(
        relay::client::connect(
            client_path,
            [1; 32],
            Keypair::from_private([1; 32]),
            Duration::from_secs(1),
            |_| RelayHello::default(),
            mux::Config::default()
        ),
        relay::accept(
            &server_path,
            [1; 32],
            Keypair::from_private([2; 32]),
            Duration::from_secs(1)
        ),
    );
    let client = client.unwrap();
    let mut handshake = server.unwrap().handshake;
    assert_eq!(client.handshake_hash(), handshake.hash());
    assert_eq!(client.relay_key(), Keypair::from_private([2; 32]).public());
    let (send, receive) = handshake.ciphers().unwrap();
    let server = Session::new(
        Arc::new(NoiseTransport::new(
            server_path,
            send.clone(),
            receive.clone(),
        )),
        mux::Config::default(),
    )
    .unwrap();
    let client = client.start();
    let mut stream = server.open_service_stream(2).await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), 5);
    client.close();
    server.close();
}

#[tokio::test]
async fn dial_url_rejects_invalid_url_and_bounds_the_websocket_upgrade() {
    use keywire::{identity::Keypair, proto::v1::RelayHello, relay::client};
    use std::time::Duration;
    use tokio::{io::AsyncReadExt, net::TcpListener};
    for url in [
        "http://relay.test".to_owned(),
        format!("ws://{}", "a".repeat(1 << 20)),
    ] {
        let result = client::dial_url(
            &url,
            [1; 32],
            Keypair::from_private([2; 32]),
            Duration::from_secs(1),
            |_| RelayHello::default(),
            mux::Config::default(),
        )
        .await;
        let error = result.unwrap_err();
        assert!(matches!(error, client::Error::InvalidUrl));
        assert!(error.to_string().len() <= 256);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 2048];
        let mut read = 0;
        loop {
            let count = socket.read(&mut buffer[read..]).await.unwrap();
            if count == 0 {
                return;
            }
            read += count;
            if buffer[..read]
                .windows(4)
                .any(|window| window == b"\r\n\r\n")
            {
                break;
            }
            assert!(read < buffer.len());
        }
        assert!(
            std::str::from_utf8(&buffer[..read])
                .unwrap()
                .starts_with("GET /prefix/")
        );
        assert_eq!(socket.read(&mut buffer).await.unwrap(), 0);
    });
    let result = client::dial_url(
        &format!("ws://{address}/prefix"),
        [1; 32],
        Keypair::from_private([2; 32]),
        Duration::from_millis(100),
        |_| RelayHello::default(),
        mux::Config::default(),
    )
    .await;
    assert!(matches!(result, Err(client::Error::Timeout)));
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn pairing_url_checks_request_before_opening_socket() {
    use keywire::{identity::Keypair, proto::v1::PairRequest, relay::pair};
    use std::time::Duration;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("ws://{}", listener.local_addr().unwrap());
    let config = pair::Config {
        app: "example.test".into(),
        network: [1; 32],
        keypair: Keypair::from_private([2; 32]),
        remote: [3; 32],
        domain: Default::default(),
        secret: None,
        handshake_timeout: Duration::from_secs(1),
        pair_timeout: Duration::from_secs(2),
        keepalive: Duration::from_millis(20),
    };
    let verifier = pair::FreshRosterVerifier {
        network: [1; 32],
        domain: Default::default(),
        now_ms: 0,
    };
    let result = pair::dial_url(
        &base,
        &[4; 16],
        config,
        pair::Request {
            message: PairRequest {
                kind: 1,
                name: "x".repeat(65),
                ..Default::default()
            },
            signing_seed: None,
        },
        &verifier,
        |_| {},
        mux::Config::default(),
    )
    .await;
    assert!(matches!(result, Err(pair::Error::Request(_))));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
