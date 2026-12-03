use futures_util::{SinkExt, StreamExt};
use keywire::path::{
    MAX_RELAY_WIRE_MESSAGE, MAX_WIRE_MESSAGE, Path, SUBPROTOCOL, WebSocketError, WebSocketPath,
};
use tokio::{io::duplex, net::TcpListener};
use tokio_tungstenite::tungstenite::{
    Message,
    client::IntoClientRequest,
    protocol::frame::{
        Frame,
        coding::{CloseCode, Data, OpCode},
    },
};

#[tokio::test]
async fn client_server_binary_messages_and_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let path = WebSocketPath::accept(stream, MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let mut buf = vec![0; MAX_WIRE_MESSAGE];
        let n = path.receive(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        path.send(&vec![3; MAX_WIRE_MESSAGE]).await.unwrap();
    });
    let client = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    client.send(b"hello").await.unwrap();
    let mut buf = vec![0; MAX_WIRE_MESSAGE];
    let n = client.receive(&mut buf).await.unwrap();
    assert_eq!(n, MAX_WIRE_MESSAGE);
    assert!(buf.iter().all(|b| *b == 3));
    assert!(client.send(&vec![0; MAX_WIRE_MESSAGE + 1]).await.is_err());
    server.await.unwrap();
}

#[tokio::test]
async fn relay_websocket_accepts_its_larger_message_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let path = WebSocketPath::accept(stream, MAX_RELAY_WIRE_MESSAGE)
            .await
            .unwrap();
        let mut buffer = vec![0; MAX_RELAY_WIRE_MESSAGE];
        let len = path.receive(&mut buffer).await.unwrap();
        assert_eq!(len, MAX_RELAY_WIRE_MESSAGE);
        assert!(buffer.iter().all(|byte| *byte == 7));
    });
    let path = WebSocketPath::dial(&format!("ws://{address}/"), MAX_RELAY_WIRE_MESSAGE)
        .await
        .unwrap();
    path.send(&vec![7; MAX_RELAY_WIRE_MESSAGE]).await.unwrap();
    assert!(
        path.send(&vec![0; MAX_RELAY_WIRE_MESSAGE + 1])
            .await
            .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn rejects_other_versions_and_text() {
    for token in ["keywire.v2", "unrelated", SUBPROTOCOL] {
        let (a, b) = duplex(8192);
        let server = tokio::spawn(async move {
            match WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await {
                Ok(path) => {
                    assert!(path.receive(&mut [0; 100]).await.is_err());
                }
                Err(e) => {
                    if token == "keywire.v2" {
                        assert!(matches!(e, WebSocketError::IncompatibleVersion));
                    } else {
                        assert!(matches!(e, WebSocketError::Subprotocol));
                    }
                }
            }
        });
        let mut req = "ws://localhost/".into_client_request().unwrap();
        req.headers_mut()
            .insert("sec-websocket-protocol", token.parse().unwrap());
        let result = tokio_tungstenite::client_async(req, b).await;
        if token == "unrelated" {
            assert!(result.is_err());
            server.await.unwrap();
            continue;
        }
        let (mut client, _) = result.unwrap();
        if token == SUBPROTOCOL {
            client.send(Message::Text("text".into())).await.unwrap();
        } else {
            let message = client.next().await.unwrap().unwrap();
            let Message::Close(Some(frame)) = message else {
                panic!("expected close");
            };
            assert_eq!(
                frame.code,
                if token == "keywire.v2" {
                    CloseCode::Library(4002)
                } else {
                    CloseCode::Protocol
                }
            );
        }
        server.await.unwrap();
    }
}

#[tokio::test]
async fn text_message_is_refused_without_closing_the_websocket() {
    let (a, b) = duplex(8192);
    let server = tokio::spawn(async move {
        let path = WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap();
        let mut buffer = [0; 16];
        assert_eq!(
            path.receive(&mut buffer).await.unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        let length = path.receive(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"binary");
    });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (mut client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    client.send(Message::Text("text".into())).await.unwrap();
    client
        .send(Message::Binary(b"binary".to_vec().into()))
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn cancelling_read_drops_socket() {
    let (a, b) = duplex(8192);
    let server =
        tokio::spawn(async move { WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap() });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (mut client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    let path = std::sync::Arc::new(server.await.unwrap());
    let other = path.clone();
    let read = tokio::spawn(async move { other.receive(&mut [0; 8]).await });
    tokio::task::yield_now().await;
    read.abort();
    let _ = read.await;
    let message = tokio::time::timeout(std::time::Duration::from_secs(2), client.next())
        .await
        .unwrap();
    assert!(message.is_none() || message.is_some_and(|m| m.is_err()));
    assert!(path.send(&[]).await.is_err());
}

#[tokio::test]
async fn replaced_registration_sends_its_close_code_and_waits_for_reply() {
    let (a, b) = duplex(8192);
    let server =
        tokio::spawn(async move { WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap() });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (mut client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    let path = std::sync::Arc::new(server.await.unwrap());
    let closing = {
        let path = path.clone();
        tokio::spawn(async move { path.close_replaced().await })
    };
    let Some(Ok(Message::Close(Some(frame)))) = client.next().await else {
        panic!("expected a close frame");
    };
    assert_eq!(frame.code, CloseCode::Library(4001));
    assert_eq!(frame.reason, "replaced");
    assert!(!closing.is_finished());
    assert!(path.send(b"too late").await.is_err());
    client.flush().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), closing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(path.send(b"closed").await.is_err());
}

#[tokio::test(start_paused = true)]
async fn replaced_registration_close_has_a_bounded_wait() {
    let (a, b) = duplex(8192);
    let server =
        tokio::spawn(async move { WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap() });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (_client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    let path = server.await.unwrap();
    for timeout in [std::time::Duration::ZERO, std::time::Duration::MAX] {
        assert_eq!(
            path.close_replaced_with_timeout(timeout)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
    let start = tokio::time::Instant::now();
    let error = path
        .close_replaced_with_timeout(std::time::Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), std::time::Duration::from_secs(2));
    assert!(path.send(b"closed").await.is_err());
}

#[tokio::test]
async fn replaced_close_interrupts_a_pending_reader() {
    let (a, b) = duplex(8192);
    let server =
        tokio::spawn(async move { WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap() });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (mut client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    let path = std::sync::Arc::new(server.await.unwrap());
    let reader = {
        let path = path.clone();
        tokio::spawn(async move { path.receive(&mut [0; 8]).await })
    };
    tokio::task::yield_now().await;
    let closer = {
        let path = path.clone();
        tokio::spawn(async move { path.close_replaced().await })
    };
    assert!(matches!(
        client.next().await,
        Some(Ok(Message::Close(Some(_))))
    ));
    client.flush().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), closer)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(reader.await.unwrap().is_err());
}

#[tokio::test(start_paused = true)]
async fn replaced_close_times_out_behind_a_blocked_writer() {
    let (a, b) = duplex(1024);
    let server =
        tokio::spawn(async move { WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap() });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (_client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    let path = std::sync::Arc::new(server.await.unwrap());
    let writing = {
        let path = path.clone();
        tokio::spawn(async move { path.send(&vec![7; MAX_WIRE_MESSAGE]).await })
    };
    tokio::task::yield_now().await;
    assert!(!writing.is_finished());
    let error = path
        .close_replaced_with_timeout(std::time::Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    assert!(writing.await.unwrap().is_err());
}

#[tokio::test]
async fn incompatible_close_during_fragmented_message_is_distinct() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut websocket = tokio_tungstenite::accept_hdr_async(socket, |_: &tokio_tungstenite::tungstenite::handshake::server::Request, mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
            response.headers_mut().insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
            Ok(response)
        }).await.unwrap();
        websocket
            .send(Message::Frame(Frame::message(
                b"first fragment".to_vec(),
                OpCode::Data(Data::Binary),
                false,
            )))
            .await
            .unwrap();
        websocket
            .send(Message::Close(Some(
                tokio_tungstenite::tungstenite::protocol::CloseFrame {
                    code: CloseCode::Library(4002),
                    reason: "incompatible version".into(),
                },
            )))
            .await
            .unwrap();
    });
    let client = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    let error = client.receive(&mut [0; 64]).await.unwrap_err();
    assert!(matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<WebSocketError>()),
        Some(WebSocketError::IncompatibleVersion)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn upgraded_websocket_requires_bounded_settings_and_selected_protocol() {
    use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

    let (socket, _peer) = duplex(1024);
    let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(socket, Role::Server, None).await;
    assert!(matches!(
        WebSocketPath::from_upgraded(ws, SUBPROTOCOL, MAX_RELAY_WIRE_MESSAGE + 1),
        Err(WebSocketError::InvalidLimit)
    ));
    let (socket, _peer) = duplex(1024);
    let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(socket, Role::Server, None).await;
    assert!(matches!(
        WebSocketPath::from_upgraded(ws, SUBPROTOCOL, MAX_WIRE_MESSAGE),
        Err(WebSocketError::InvalidLimit)
    ));
    let (socket, _peer) = duplex(1024);
    let bounded = WebSocketConfig::default()
        .max_message_size(Some(MAX_WIRE_MESSAGE))
        .max_frame_size(Some(MAX_WIRE_MESSAGE));
    let ws =
        tokio_tungstenite::WebSocketStream::from_raw_socket(socket, Role::Server, Some(bounded))
            .await;
    assert!(matches!(
        WebSocketPath::from_upgraded(ws, "keywire.v2", MAX_WIRE_MESSAGE),
        Err(WebSocketError::Subprotocol)
    ));
}

#[tokio::test]
async fn close_interrupts_a_blocked_write_without_waiting_for_the_peer() {
    use std::{sync::Arc, time::Duration};
    let (a, b) = duplex(1024);
    let server =
        tokio::spawn(async move { WebSocketPath::accept(a, MAX_WIRE_MESSAGE).await.unwrap() });
    let mut request = "ws://localhost/".into_client_request().unwrap();
    request
        .headers_mut()
        .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
    let (_client, _) = tokio_tungstenite::client_async(request, b).await.unwrap();
    let path = Arc::new(server.await.unwrap());
    let writer = path.clone();
    let writing = tokio::spawn(async move { writer.send(&vec![5; MAX_WIRE_MESSAGE]).await });
    tokio::task::yield_now().await;
    assert!(!writing.is_finished());
    tokio::time::timeout(Duration::from_secs(2), path.close())
        .await
        .unwrap()
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), writing)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    assert!(path.send(&[]).await.is_err());
}

#[tokio::test]
async fn incompatible_selection_uses_first_valid_version_and_refuses_invalid_versions() {
    for offered in [
        "other.v1, keywire.v2, keywire.v3",
        "other.v1",
        "keywire.v",
        "keywire.vx",
        "keywire.v1234567890",
    ] {
        let (server_io, client_io) = duplex(8192);
        let server =
            tokio::spawn(async move { WebSocketPath::accept(server_io, MAX_WIRE_MESSAGE).await });
        let mut request = "ws://localhost/".into_client_request().unwrap();
        request
            .headers_mut()
            .insert("sec-websocket-protocol", offered.parse().unwrap());
        let result = tokio_tungstenite::client_async(request, client_io).await;
        if offered.starts_with("other.v1,") {
            let (mut socket, response) = result.unwrap();
            assert_eq!(
                response.headers().get("sec-websocket-protocol").unwrap(),
                "keywire.v2"
            );
            let message = socket.next().await.unwrap().unwrap();
            assert!(
                matches!(message, Message::Close(Some(frame)) if frame.code == CloseCode::Library(4002))
            );
            assert!(matches!(
                server.await.unwrap(),
                Err(WebSocketError::IncompatibleVersion)
            ));
        } else {
            assert!(result.is_err());
            assert!(matches!(
                server.await.unwrap(),
                Err(WebSocketError::Subprotocol)
            ));
        }
    }
}
