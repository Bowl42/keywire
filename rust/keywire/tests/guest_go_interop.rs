//! Optional relay interop against the Go reference peer.
use keywire::{
    connection::HandshakeConfig,
    guest_relay,
    identity::{Domain, Keypair},
    mux,
    proto::v1::GuestHello,
};
use serde::Deserialize;
use std::{
    io::{BufRead, BufReader, Read},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GoPeer {
    #[serde(rename = "relayURL")]
    relay_url: String,
    network: String,
    forward_key: String,
    guest_share: String,
    #[serde(rename = "revocationURL")]
    revocation_url: String,
    revocation_network: String,
    revocation_key: String,
    revocation_invite: String,
    revocation_invite_seed: String,
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Set KEYWIRE_GUEST_GO_BIN to a built go/cmd/keywire-peer to run this test.
#[tokio::test]
async fn anonymous_guest_connects_to_go_node_through_go_relay() {
    let Some(binary) = std::env::var_os("KEYWIRE_GUEST_GO_BIN") else {
        return;
    };
    let key = Keypair::from_private([33; 32]);
    let mut child = Process(
        Command::new(binary)
            .arg("-loopback-secret")
            .arg(format!(
                "/private/tmp/keywire-guest-interop-{}",
                std::process::id()
            ))
            .arg("-guest")
            .arg(hex::encode(key.public))
            .arg("-allow")
            .arg(hex::encode([42; 32]))
            .arg("-invite")
            .arg(hex::encode([7; 32]))
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut reader = BufReader::new(child.0.stdout.take().unwrap()).take(65536);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let peer: GoPeer = serde_json::from_str(&line).unwrap();
    let cfg = HandshakeConfig {
        app: "interop".into(),
        network: hex::decode(peer.network).unwrap().try_into().unwrap(),
        keypair: key,
        features: 1,
        timeout: Duration::from_secs(10),
        loopback: None,
    };
    let node = hex::decode(peer.forward_key).unwrap().try_into().unwrap();
    let token = hex::decode(peer.guest_share).unwrap();
    let hello = GuestHello {
        features: cfg.features,
        ..Default::default()
    };
    let domain = Domain::default();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let conn = guest_relay::dial_endpoint(
        &peer.relay_url,
        guest_relay::Dial {
            handshake: &cfg,
            node,
            hello: &hello,
            token: &token,
            invite_key: None,
            domain: &domain,
            now_ms,
            mux: mux::Config::default(),
        },
    )
    .await
    .unwrap();
    assert!(conn.connection().compression());
    let stream = conn
        .connection()
        .open_stream_with_compression(true)
        .await
        .unwrap();
    stream.write(b"hello").await.unwrap();
    stream.close_write().await.unwrap();
    let mut output = [0; 5];
    let count = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut output))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&output[..count], b"hello");
    let (service, ext) = tokio::time::timeout(Duration::from_secs(10), conn.accept_extension())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(service, 17);
    let mut greeting = [0; 11];
    let count = ext.read(&mut greeting).await.unwrap();
    assert_eq!(&greeting[..count], b"hello guest");
    let extension = conn.open_extension(17, false).await.unwrap();
    extension.write(b"world").await.unwrap();
    extension.close_write().await.unwrap();
    let mut reply = [0; 11];
    let count = tokio::time::timeout(Duration::from_secs(10), extension.read(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[..count], b"echo: world");
    conn.connection().close();

    let guest_cfg = HandshakeConfig {
        network: hex::decode(peer.revocation_network)
            .unwrap()
            .try_into()
            .unwrap(),
        ..cfg.clone()
    };
    let node = hex::decode(peer.revocation_key)
        .unwrap()
        .try_into()
        .unwrap();
    let invite = hex::decode(peer.revocation_invite).unwrap();
    let seed: [u8; 32] = hex::decode(peer.revocation_invite_seed)
        .unwrap()
        .try_into()
        .unwrap();
    let signer = keywire::identity::Signer::from_seed(&seed);
    let options = keywire::guest_connection::AnonymousDial {
        handshake: &guest_cfg,
        node,
        share: None,
        domain: &domain,
        now_ms,
        mux: mux::Config::default(),
    };
    let invite_conn =
        keywire::guest_connection::dial_anonymous_endpoint(&peer.revocation_url, options)
            .await
            .unwrap();
    let share = invite_conn
        .accept_invite(&invite, &signer, &[], &[], now_ms, Duration::from_secs(10))
        .await
        .unwrap();
    invite_conn.connection().close();
    let options = keywire::guest_connection::AnonymousDial {
        handshake: &guest_cfg,
        node,
        share: Some(&share),
        domain: &domain,
        now_ms,
        mux: mux::Config::default(),
    };
    let share_conn =
        keywire::guest_connection::dial_anonymous_endpoint(&peer.revocation_url, options)
            .await
            .unwrap();
    let stream = share_conn.connection().open_stream().await.unwrap();
    stream.write(b"direct").await.unwrap();
    stream.close_write().await.unwrap();
    let mut direct = [0; 6];
    let count = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut direct))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&direct[..count], b"direct");
    share_conn.connection().close();
}
