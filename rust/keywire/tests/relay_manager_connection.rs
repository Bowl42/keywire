use futures_util::{SinkExt, StreamExt};
use keywire::{
    identity::Keypair,
    mux,
    path::{SUBPROTOCOL, WebSocketError},
    relay::{
        client,
        manager::{AcquireError, Config, Dialer, Manager},
    },
};
use std::{sync::Arc, time::Duration};
use tokio_tungstenite::tungstenite::{
    Message,
    handshake::server::{Request, Response},
    protocol::{CloseFrame, frame::coding::CloseCode},
};

#[tokio::test]
async fn relay_manager_preserves_incompatible_version_from_handshake() {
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
    let dial: Dialer = Arc::new(|url| {
        Box::pin(async move {
            let prepared = client::dial_url(
                &url,
                [1; 32],
                Keypair::from_private([2; 32]),
                Duration::from_secs(2),
                |_| Default::default(),
                mux::Config::default(),
            )
            .await?;
            Ok(prepared.start())
        })
    });
    let manager = Manager::new(Vec::new(), Config::default(), dial).unwrap();
    let result = manager
        .acquire(&format!("ws://{address}/"), Duration::from_secs(3))
        .await;
    let error = result.unwrap_err();
    assert!(matches!(
        error,
        AcquireError::IncompatibleVersion(WebSocketError::IncompatibleVersion)
    ));
    let wrapped = keywire::relay::network::Error::from(error);
    let source = std::error::Error::source(&wrapped).unwrap();
    assert!(source.is::<AcquireError>());
    assert!(source.source().unwrap().is::<WebSocketError>());
    server.await.unwrap();
    manager.close();
}
