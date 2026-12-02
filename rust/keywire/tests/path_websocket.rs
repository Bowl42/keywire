use futures_util::{SinkExt, StreamExt};
use keywire::path::{MAX_WIRE_MESSAGE, Path, SUBPROTOCOL, WebSocketError, WebSocketPath};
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
