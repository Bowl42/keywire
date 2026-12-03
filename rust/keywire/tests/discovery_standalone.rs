use keywire::relay::{
    discovery::{Config, Directory},
    http::{DiscoveryHandler, DiscoveryRequest, Error},
};
use std::{io, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn request(handler: &DiscoveryHandler, input: &[u8]) -> String {
    let (mut client, server) = tokio::io::duplex(4096);
    let handler = handler.clone();
    let task = tokio::spawn(async move {
        handler
            .serve(server, "127.0.0.1".parse().unwrap())
            .await
            .unwrap();
    });
    client.write_all(input).await.unwrap();
    client.shutdown().await.unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    task.await.unwrap();
    String::from_utf8(reply).unwrap()
}

#[tokio::test]
async fn blocked_responses_release_the_request_slot_after_write_timeout() {
    let directory = Arc::new(
        Directory::new(Config {
            requests: 1,
            write_timeout: Duration::from_millis(100),
            ..Default::default()
        })
        .unwrap(),
    );
    let handler = DiscoveryHandler::new(directory);
    for (method, path, body) in [
        ("GET", "/nearby", &b""[..]),
        ("PUT", "/nearby", &b""[..]),
        ("POST", "/reach", &b"{\"code\":\"ABCD2345\"}"[..]),
    ] {
        // One byte of capacity forces every response to wait for the reader.
        let (_reader, mut stream) = tokio::io::duplex(1);
        let headers = [("Content-Length", &b"19"[..])];
        let parsed_request = DiscoveryRequest {
            peer: "127.0.0.1".parse().unwrap(),
            method,
            path,
            headers: if body.is_empty() { &[] } else { &headers },
            buffered_body: body,
        };
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                handler.serve_request(&mut stream, parsed_request),
            )
            .await
            .unwrap()
            .unwrap()
        );
        let reply = request(&handler, b"GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    }
}

#[tokio::test]
async fn concurrent_requests_are_refused_until_a_slot_is_released() {
    let directory = Arc::new(
        Directory::new(Config {
            requests: 1,
            write_timeout: Duration::from_secs(5),
            ..Default::default()
        })
        .unwrap(),
    );
    let handler = DiscoveryHandler::new(directory);
    let (mut reader, mut stream) = tokio::io::duplex(1);
    let blocked_handler = handler.clone();
    let blocked = tokio::spawn(async move {
        let parsed_request = DiscoveryRequest {
            peer: "127.0.0.1".parse().unwrap(),
            method: "GET",
            path: "/nearby",
            headers: &[],
            buffered_body: &[],
        };
        blocked_handler
            .serve_request(&mut stream, parsed_request)
            .await
    });
    let mut first_byte = [0];
    tokio::time::timeout(Duration::from_secs(2), reader.read_exact(&mut first_byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first_byte[0], b'H');
    let reply = request(&handler, b"GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 503"), "{reply}");
    drop(reader);
    let _ = blocked.await.unwrap();
    let reply = request(&handler, b"GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
}

#[tokio::test]
async fn router_can_dispatch_parsed_requests_and_keep_unmatched_paths() {
    let directory = Arc::new(Directory::new(Config::default()).unwrap());
    let handler = DiscoveryHandler::new(directory)
        .with_prefix("/api")
        .unwrap();
    let (mut client, mut server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move {
        let peer = "127.0.0.1".parse().unwrap();
        let unknown = DiscoveryRequest {
            peer,
            method: "GET",
            path: "/other",
            headers: &[],
            buffered_body: &[],
        };
        assert!(!handler.serve_request(&mut server, unknown).await.unwrap());
        let headers = [("Content-Length", &b"19"[..])];
        let known = DiscoveryRequest {
            peer,
            method: "POST",
            path: "/api/reach",
            headers: &headers,
            buffered_body: b"{\"code\":\"ABCD2345\"}",
        };
        assert!(handler.serve_request(&mut server, known).await.unwrap());
    });
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.unwrap();
    task.await.unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 404"));
    let handler = DiscoveryHandler::new(Arc::new(Directory::new(Config::default()).unwrap()));
    let (_client, mut server) = tokio::io::duplex(1);
    let headers = [("x", &b"y"[..]); 129];
    let oversized = DiscoveryRequest {
        peer: "127.0.0.1".parse().unwrap(),
        method: "GET",
        path: "/nearby",
        headers: &headers,
        buffered_body: &[],
    };
    assert!(matches!(
        handler.serve_request(&mut server, oversized).await,
        Err(Error::Request)
    ));
    let handler = handler
        .with_header_limits(1024, Duration::from_secs(1))
        .unwrap();
    let long_header = [b'a'; 1024];
    let headers = [("x", &long_header[..])];
    let too_long = DiscoveryRequest {
        peer: "127.0.0.1".parse().unwrap(),
        method: "GET",
        path: "/nearby",
        headers: &headers,
        buffered_body: &[],
    };
    assert!(matches!(
        handler.serve_request(&mut server, too_long).await,
        Err(Error::Request)
    ));
    let too_much_body = [0; 4097];
    let oversized = DiscoveryRequest {
        peer: "127.0.0.1".parse().unwrap(),
        method: "POST",
        path: "/reach",
        headers: &[],
        buffered_body: &too_much_body,
    };
    assert!(matches!(
        handler.serve_request(&mut server, oversized).await,
        Err(Error::Request)
    ));
}

#[tokio::test]
async fn independently_serves_discovery_under_a_prefix() {
    let directory = Arc::new(
        Directory::new(Config {
            origins: vec!["https://site.example".into()],
            ..Default::default()
        })
        .unwrap(),
    );
    let handler = DiscoveryHandler::new(directory)
        .with_prefix("/discovery")
        .unwrap();
    let near = request(&handler, b"GET /discovery/nearby?x=1 HTTP/1.1\r\nHost: relay\r\nOrigin: https://site.example\r\n\r\n").await;
    assert!(near.starts_with("HTTP/1.1 200"));
    assert!(near.contains("Access-Control-Allow-Origin: https://site.example"));
    assert_eq!(near.split_once("\r\n\r\n").unwrap().1.trim(), "[]");
    let missing = request(
        &handler,
        b"GET /discovery/other HTTP/1.1\r\nHost: relay\r\n\r\n",
    )
    .await;
    assert!(missing.starts_with("HTTP/1.1 404"));
    let root = request(&handler, b"GET /nearby HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    assert!(root.starts_with("HTTP/1.1 404"));
    let preflight = request(
        &handler,
        b"OPTIONS /discovery/reach HTTP/1.1\r\nHost: relay\r\n\r\n",
    )
    .await;
    assert!(preflight.starts_with("HTTP/1.1 204"));
    assert!(preflight.contains("Access-Control-Allow-Methods: POST"));
    let reach = request(&handler, b"POST /discovery/reach HTTP/1.1\r\nHost: relay\r\nContent-Length: 19\r\n\r\n{\"code\":\"ABCD2345\"}").await;
    assert!(reach.starts_with("HTTP/1.1 404"));
}

#[tokio::test]
async fn header_limits_timeout_and_invalid_prefix_are_checked() {
    let directory = Arc::new(Directory::new(Config::default()).unwrap());
    let handler = DiscoveryHandler::new(directory);
    for prefix in ["/", "no-slash", "/a/", "/a?b", "/a#b"] {
        assert!(matches!(
            handler.clone().with_prefix(prefix),
            Err(Error::Config)
        ));
    }
    assert!(matches!(
        handler
            .clone()
            .with_header_limits(1023, Duration::from_secs(1)),
        Err(Error::Config)
    ));
    assert!(matches!(
        handler.clone().with_header_limits(1024, Duration::ZERO),
        Err(Error::Config)
    ));
    let limited = handler
        .with_header_limits(1024, Duration::from_millis(20))
        .unwrap();
    let (_client, server) = tokio::io::duplex(1024);
    let error = limited
        .serve(server, "127.0.0.1".parse().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::TimedOut));
    let (mut client, server) = tokio::io::duplex(2048);
    let task =
        tokio::spawn(async move { limited.serve(server, "127.0.0.1".parse().unwrap()).await });
    client.write_all(&[b'a'; 1024]).await.unwrap();
    let error = task.await.unwrap().unwrap_err();
    assert!(matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::InvalidData));
}
