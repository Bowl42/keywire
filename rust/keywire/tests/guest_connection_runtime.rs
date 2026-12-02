use keywire::{
    connection::{self, HandshakeConfig},
    guest_connection,
    guest_runtime::Admission,
    identity::{Domain, Keypair},
    mux,
    path::FramedStream,
    proto::v1::GuestHello,
};
use std::time::Duration;

fn config(key: u8) -> HandshakeConfig {
    HandshakeConfig {
        app: "example.test".into(),
        network: [7; 32],
        keypair: Keypair::from_private([key; 32]),
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    }
}

#[tokio::test]
async fn anonymous_invite_only_connection_refuses_application_service() {
    let (a, b) = tokio::io::duplex(131_072);
    let dialer = config(1);
    let responder = config(2);
    let hello = GuestHello::default();
    let domain = Domain::default();
    let (client, server) = tokio::join!(
        guest_connection::dial_path(
            FramedStream::new(a),
            &dialer,
            responder.keypair.public,
            &hello,
            &domain,
            0,
            mux::Config::default()
        ),
        async {
            let path = FramedStream::new(b);
            let first = connection::read_first(&path, responder.timeout)
                .await
                .unwrap();
            guest_connection::accept_first(
                path,
                &responder,
                first.bytes(),
                mux::Config::default(),
                |hello, key| {
                    assert_eq!(key, dialer.keypair.public);
                    assert!(hello.network.is_empty());
                    Admission::Accept
                },
            )
            .await
        }
    );
    let client = client.unwrap();
    let (server, shared) = server.unwrap();
    assert!(!shared);
    assert!(client.grantee().anonymous);
    assert_eq!(
        client.connection().handshake_hash(),
        server.handshake_hash()
    );
    let mut stream = client
        .connection()
        .session()
        .open_service_stream(0)
        .await
        .unwrap();
    use tokio::io::AsyncReadExt;
    let mut byte = [0];
    assert!(stream.read(&mut byte).await.is_err());
    client.connection().close();
    server.close();
}
