use keywire::{
    connection::{self, FEATURE_ENCODINGS, HandshakeConfig},
    identity::Keypair,
    mux,
    noise::{CredentialRoster, PayloadError},
    path::FramedStream,
};
use std::time::Duration;

struct Roster {
    key: [u8; 32],
    admitted: bool,
}
impl CredentialRoster for Roster {
    fn admits(&self, peer: &[u8; 32]) -> bool {
        self.admitted && *peer == self.key
    }
    fn merge_credentials(&mut self, records: &[prost::bytes::Bytes]) -> Result<(), PayloadError> {
        self.admitted = records.len() == 1 && records[0].as_ref() == b"record";
        Ok(())
    }
}
fn config(key: u8, features: u64) -> HandshakeConfig {
    HandshakeConfig {
        app: "example.test".into(),
        network: [3; 32],
        keypair: Keypair::from_private([key; 32]),
        features,
        timeout: Duration::from_secs(2),
        loopback: None,
    }
}

#[tokio::test]
async fn empty_reads_follow_plain_and_compressed_stream_semantics() {
    let (left, right) = tokio::io::duplex(131_080);
    let dial_config = config(1, FEATURE_ENCODINGS);
    let accept_config = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: dial_config.keypair.public,
        admitted: true,
    };
    let (dialed, accepted) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &dial_config,
            accept_config.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &accept_config,
            &mut roster,
            mux::Config::default()
        ),
    );
    let dialed = dialed.unwrap();
    let accepted = accepted.unwrap();
    let (outgoing, incoming) = tokio::join!(dialed.open_stream(), accepted.accept_stream());
    let outgoing = outgoing.unwrap();
    let incoming = incoming.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(30), incoming.read(&mut []))
            .await
            .is_err()
    );
    outgoing.write(b"x").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), incoming.read(&mut []))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let mut byte = [0];
    assert_eq!(incoming.read(&mut byte).await.unwrap(), 1);
    assert_eq!(byte, *b"x");
    incoming.set_read_deadline(Some(tokio::time::Instant::now()));
    let error = incoming.read(&mut []).await.unwrap_err();
    assert!(
        matches!(error, keywire::connection_stream::StreamError::Io(ref e) if e.kind() == std::io::ErrorKind::TimedOut)
    );
    incoming.set_read_deadline(None);
    outgoing.close_write().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), incoming.read(&mut []))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let (reset_outgoing, reset_incoming) =
        tokio::join!(dialed.open_stream(), accepted.accept_stream());
    let reset_outgoing = reset_outgoing.unwrap();
    let reset_incoming = reset_incoming.unwrap();
    let (result, ()) = tokio::join!(reset_incoming.read(&mut []), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        reset_outgoing.reset(mux::CODE_CANCEL).await.unwrap();
    });
    assert!(
        matches!(result, Err(keywire::connection_stream::StreamError::Io(ref e)) if e.get_ref().and_then(|e| e.downcast_ref::<mux::ResetError>()) == Some(&mux::ResetError { code: mux::CODE_CANCEL, remote: true }))
    );
    let (outgoing, incoming) = tokio::join!(
        dialed.open_stream_with_compression(true),
        accepted.accept_stream()
    );
    let _outgoing = outgoing.unwrap();
    let incoming = incoming.unwrap();
    assert!(incoming.compressed());
    assert_eq!(
        tokio::time::timeout(Duration::from_millis(100), incoming.read(&mut []))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    dialed.close();
    accepted.close();
}

#[tokio::test]
async fn legacy_dial_refuses_payload_in_second_ik_message() {
    use keywire::{
        noise::{self, Handshake, NoisePattern, Pattern},
        path::Path,
    };

    for payload in [&[][..], &b"x"[..], &[0x08, 0x01][..]] {
        let (left, right) = tokio::io::duplex(131_080);
        let client = config(1, 0);
        let server = config(2, 0);
        let path = FramedStream::new(right);
        let reply = async {
            let mut handshake = Handshake::new(noise::Config {
                pattern: NoisePattern::Ik,
                initiator: false,
                static_key: server.keypair.clone(),
                prologue: noise::prologue(Pattern::Ik, &server.network, &server.app).unwrap(),
                remote_static: None,
                psk: None,
                ephemeral: None,
            })
            .unwrap();
            let mut buffer = vec![0; noise::MAX_MESSAGE + 2];
            let n = path.receive(&mut buffer).await.unwrap();
            let (pattern, message) = noise::parse_header(&buffer[..n]).unwrap();
            assert_eq!(pattern, Pattern::Ik);
            assert!(handshake.read_message(message).unwrap().is_empty());
            path.send(&handshake.write_message(payload).unwrap())
                .await
                .unwrap();
        };
        let (dialed, ()) = tokio::join!(
            connection::dial(
                FramedStream::new(left),
                &client,
                server.keypair.public,
                &[],
                mux::Config::default()
            ),
            reply
        );
        assert_eq!(dialed.is_ok(), payload.is_empty());
        if let Ok(conn) = dialed {
            conn.close();
        }
    }
}

#[tokio::test]
async fn credentials_features_and_application_stream() {
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let peer = b_cfg.keypair.public;
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: false,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            peer,
            &[b"record"],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.peer().is_none());
    assert!(b.peer().is_none());
    assert!(matches!(
        a.open_extension_stream(16, false).await,
        Err(keywire::network::Error::NotExtension)
    ));
    assert_eq!(a.features(), FEATURE_ENCODINGS);
    assert_eq!(b.features(), FEATURE_ENCODINGS);
    assert_eq!(b.peer_key(), a_cfg.keypair.public);
    let (out, incoming) = tokio::join!(a.open_stream(), b.accept_stream());
    let (out, incoming) = (out.unwrap(), incoming.unwrap());
    assert!(out.peer().is_none());
    assert!(incoming.peer().is_none());
    assert_eq!(out.write(b"hello").await.unwrap(), 5);
    out.close_write().await.unwrap();
    let mut data = [0; 5];
    assert_eq!(incoming.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"hello");
    out.set_write_deadline(Some(tokio::time::Instant::now()));
    out.drain().await.unwrap();
    out.reset(mux::CODE_CANCEL).await.unwrap();
    out.drain().await.unwrap();
    a.close();
    b.close();
}
#[tokio::test]
async fn rejects_unknown_peer_without_reply() {
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, 0);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: false,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    assert!(a.is_err());
    assert!(b.is_err());
}

#[tokio::test]
async fn rejects_other_network_application_and_responder_key() {
    for mismatch in 0..3 {
        let (a, b) = tokio::io::duplex(131_080);
        let mut initiator = config(1, 0);
        let responder = config(2, 0);
        let remote = match mismatch {
            0 => {
                initiator.network = [4; 32];
                responder.keypair.public
            }
            1 => {
                initiator.app = "other.example".into();
                responder.keypair.public
            }
            _ => Keypair::from_private([3; 32]).public,
        };
        let mut roster = Roster {
            key: initiator.keypair.public,
            admitted: true,
        };
        let (dialed, accepted) = tokio::join!(
            connection::dial(
                FramedStream::new(a),
                &initiator,
                remote,
                &[],
                mux::Config::default()
            ),
            connection::accept(
                FramedStream::new(b),
                &responder,
                &mut roster,
                mux::Config::default()
            ),
        );
        assert!(
            dialed.is_err(),
            "mismatch {mismatch} was accepted by dialer"
        );
        assert!(
            accepted.is_err(),
            "mismatch {mismatch} was accepted by responder"
        );
    }
}

#[tokio::test]
async fn rejects_unknown_wire_version_without_a_reply() {
    use keywire::path::Path;

    let (a, b) = tokio::io::duplex(131_080);
    let path = FramedStream::new(a);
    let responder = config(2, 0);
    let mut roster = Roster {
        key: config(1, 0).keypair.public,
        admitted: true,
    };
    let server = async {
        connection::accept(
            FramedStream::new(b),
            &responder,
            &mut roster,
            mux::Config::default(),
        )
        .await
    };
    let client = async {
        path.send(&[99, 1, 0]).await.unwrap();
        let mut response = [0; 32];
        assert!(path.receive(&mut response).await.is_err());
    };
    let (accepted, ()) = tokio::join!(server, client);
    assert!(accepted.is_err());
}

#[tokio::test]
async fn dial_reports_incompatible_close_during_handshake() {
    use futures_util::{SinkExt, StreamExt};
    use keywire::path::{MAX_WIRE_MESSAGE, SUBPROTOCOL, WebSocketPath};
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    };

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
    let path = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    let result = connection::dial(
        path,
        &config(1, 0),
        config(2, 0).keypair.public,
        &[],
        mux::Config::default(),
    )
    .await;
    assert!(matches!(
        result,
        Err(connection::Error::IncompatibleVersion)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn compression_requires_both_peers_to_advertise_it() {
    for (dial_features, accept_features) in [(0, FEATURE_ENCODINGS), (FEATURE_ENCODINGS, 0), (0, 0)]
    {
        let (left, right) = tokio::io::duplex(131_080);
        let dial_config = config(1, dial_features);
        let accept_config = config(2, accept_features);
        let mut roster = Roster {
            key: dial_config.keypair.public,
            admitted: true,
        };
        let (dialed, accepted) = tokio::join!(
            connection::dial(
                FramedStream::new(left),
                &dial_config,
                accept_config.keypair.public,
                &[],
                mux::Config::default()
            ),
            connection::accept(
                FramedStream::new(right),
                &accept_config,
                &mut roster,
                mux::Config::default()
            ),
        );
        let dialed = dialed.unwrap();
        let accepted = accepted.unwrap();
        assert!(!dialed.compression() && !accepted.compression());
        for (sender, receiver) in [(&dialed, &accepted), (&accepted, &dialed)] {
            let (outgoing, incoming) = tokio::join!(
                sender.open_stream_with_compression(true),
                receiver.accept_stream()
            );
            let outgoing = outgoing.unwrap();
            let incoming = incoming.unwrap();
            assert!(!outgoing.compressed() && !incoming.compressed());
            outgoing.write(b"plain").await.unwrap();
            let mut bytes = [0; 5];
            assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
            assert_eq!(&bytes, b"plain");
        }
        dialed.close();
        accepted.close();
    }
}

#[tokio::test]
async fn compression_off_cannot_be_overridden_on_a_peers_stream() {
    use keywire::compress::negotiation::Mode;
    use tokio::io::AsyncReadExt;

    let (left, right) = tokio::io::duplex(131_080);
    let dial_config = config(1, FEATURE_ENCODINGS);
    let accept_config = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: dial_config.keypair.public,
        admitted: true,
    };
    let (dialed, accepted) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &dial_config,
            accept_config.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &accept_config,
            &mut roster,
            mux::Config::default()
        ),
    );
    let mut dialed = dialed.unwrap();
    let mut accepted = accepted.unwrap();
    dialed.configure_compression(Mode::Off, 4 * 1024 * 1024, Duration::from_secs(1));
    accepted.configure_compression(Mode::Force, 4 * 1024 * 1024, Duration::from_secs(1));
    let (outgoing, incoming) = tokio::join!(
        dialed.open_stream_with_compression(true),
        accepted.accept_stream()
    );
    assert!(!outgoing.unwrap().compressed());
    assert!(!incoming.unwrap().compressed());
    let (raw, incoming) = tokio::join!(
        accepted
            .session()
            .open_encoded_stream(0, mux::ENCODING_DEFLATE),
        dialed.accept_stream()
    );
    let mut raw = raw.unwrap();
    let incoming = incoming.unwrap();
    assert!(incoming.compressed());
    incoming.set_write_compression(true);
    let message = [b'x'; 60];
    incoming.write(&message).await.unwrap();
    let mut block = vec![0; 1 + message.len()];
    tokio::time::timeout(Duration::from_secs(2), raw.read_exact(&mut block))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(usize::from(block[0]), message.len() * 2 + 1);
    assert_eq!(&block[1..], &message);
    dialed.close();
    accepted.close();
}

#[tokio::test]
async fn compressed_stream_roundtrip_and_plain_blocks() {
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    let (out, incoming) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
    let (out, incoming) = (out.unwrap(), incoming.unwrap());
    assert!(out.compressed() && incoming.compressed());
    let expected = vec![b'x'; 120_000];
    let writing = async {
        assert_eq!(out.write(&expected).await.unwrap(), expected.len());
        out.set_write_compression(false);
        assert_eq!(out.write(b"secret").await.unwrap(), 6);
        out.close_write().await.unwrap();
    };
    let reading = async {
        let mut got = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = incoming.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), 120_006);
        assert_eq!(&got[..120_000], vec![b'x'; 120_000]);
        assert_eq!(&got[120_000..], b"secret");
    };
    tokio::join!(writing, reading);
    let (plain, peer) = tokio::join!(a.open_stream(), b.accept_stream());
    let (plain, peer) = (plain.unwrap(), peer.unwrap());
    assert!(!plain.compressed() && !peer.compressed());
    plain.write(b"plain").await.unwrap();
    let mut payload = [0; 5];
    assert_eq!(peer.read(&mut payload).await.unwrap(), 5);
    assert_eq!(&payload, b"plain");
    a.close();
    b.close();
}

#[tokio::test]
async fn compression_memory_exhaustion_refuses_stream() {
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, mut b) = (a.unwrap(), b.unwrap());
    b.configure_compression(
        keywire::compress::negotiation::Mode::Force,
        0,
        Duration::ZERO,
    );
    let (out, incoming) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
    let (out, incoming) = (out.unwrap(), incoming.unwrap());
    out.write(&vec![b'x'; 4096]).await.unwrap();
    out.flush().await.unwrap();
    let error = incoming.read(&mut [0; 64]).await.unwrap_err();
    assert!(matches!(
        error,
        keywire::connection_stream::StreamError::CompressionMemory
    ));
    let peer_error = out.read(&mut [0]).await.unwrap_err();
    assert!(
        matches!(peer_error, keywire::connection_stream::StreamError::Io(ref e)
        if e.get_ref().and_then(|source| source.downcast_ref::<mux::ResetError>())
            == Some(&mux::ResetError { code: mux::CODE_REFUSED, remote: true }))
    );
    let (plain, peer) = tokio::join!(a.open_stream(), b.accept_stream());
    let (plain, peer) = (plain.unwrap(), peer.unwrap());
    plain.write(b"still here").await.unwrap();
    let mut data = [0; 10];
    assert_eq!(peer.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"still here");
    a.close();
    b.close();
}

#[tokio::test]
async fn direct_loopback_requires_matching_proofs_and_auto_disables_compression() {
    use keywire::{
        connection::LoopbackSecret,
        path::{MAX_WIRE_MESSAGE, WebSocketPath},
    };
    for (matching_secret, matching_host, has_secret, force, proxy) in [
        (true, true, true, false, false),
        (false, true, true, false, false),
        (true, false, true, false, false),
        (true, true, false, false, false),
        (true, true, true, true, false),
        (true, true, true, false, true),
    ] {
        let matching = matching_secret && matching_host && has_secret && !proxy;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_address = listener.local_addr().unwrap();
        let (address, proxy_task) = if proxy {
            let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = proxy_listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (mut source, _) = proxy_listener.accept().await.unwrap();
                let mut destination = tokio::net::TcpStream::connect(server_address)
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut source, &mut destination).await;
            });
            (address, Some(task))
        } else {
            (server_address, None)
        };
        let mut a_cfg = config(1, FEATURE_ENCODINGS);
        let mut b_cfg = config(2, FEATURE_ENCODINGS);
        if has_secret {
            a_cfg.loopback = Some(LoopbackSecret::new([7; 32], "host").unwrap());
            b_cfg.loopback = Some(
                LoopbackSecret::new(
                    [if matching_secret { 7 } else { 8 }; 32],
                    if matching_host { "host" } else { "other-host" },
                )
                .unwrap(),
            );
        }
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
                .await
                .unwrap();
            let mut roster = Roster {
                key: a_cfg.keypair.public,
                admitted: true,
            };
            connection::accept(path, &b_cfg, &mut roster, mux::Config::default())
                .await
                .unwrap()
        });
        let client_cfg = {
            let mut c = config(1, FEATURE_ENCODINGS);
            if has_secret {
                c.loopback = Some(LoopbackSecret::new([7; 32], "host").unwrap());
            }
            c
        };
        let path = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let mut a = connection::dial(
            path,
            &client_cfg,
            config(2, 0).keypair.public,
            &[],
            mux::Config::default(),
        )
        .await
        .unwrap();
        let b = server.await.unwrap();
        if force {
            a.configure_compression(
                keywire::compress::negotiation::Mode::Force,
                4 * 1024 * 1024,
                Duration::from_secs(1),
            );
        }
        assert_eq!(a.loopback(), matching);
        assert_eq!(b.loopback(), matching);
        let (out, incoming) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
        let (out, incoming) = (out.unwrap(), incoming.unwrap());
        assert_eq!(out.compressed(), !matching || force);
        assert_eq!(incoming.compressed(), !matching || force);
        a.close();
        b.close();
        if let Some(task) = proxy_task {
            task.abort();
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn host_secret_without_name_uses_the_system_hostname_for_loopback() {
    use keywire::{
        hostsecret::HostSecret,
        path::{MAX_WIRE_MESSAGE, WebSocketPath},
    };
    use std::{io::Write, os::unix::fs::OpenOptionsExt};

    let Ok(host) = hostname::get().and_then(|host| {
        host.into_string()
            .map_err(|_| std::io::Error::other("non-Unicode hostname"))
    }) else {
        return;
    };
    if host.is_empty() || host.len() > 255 {
        return;
    }
    let mut suffix = [0u8; 16];
    getrandom::fill(&mut suffix).unwrap();
    let directory = std::env::temp_dir().join(format!("keywire-host-{}", hex::encode(suffix)));
    std::fs::create_dir(&directory).unwrap();
    let secret_path = directory.join("secret");
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&secret_path)
        .unwrap();
    file.write_all(&[7; 32]).unwrap();
    drop(file);
    let mut client_cfg = config(1, FEATURE_ENCODINGS);
    client_cfg.loopback = HostSecret::new(&secret_path, "").unwrap().get();
    let mut server_cfg = config(2, FEATURE_ENCODINGS);
    server_cfg.loopback = HostSecret::new(&secret_path, &host).unwrap().get();
    assert!(client_cfg.loopback.is_some() && server_cfg.loopback.is_some());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let client_key = client_cfg.keypair.public;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let mut roster = Roster {
            key: client_key,
            admitted: true,
        };
        connection::accept(path, &server_cfg, &mut roster, mux::Config::default())
            .await
            .unwrap()
    });
    let path = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    let client = connection::dial(
        path,
        &client_cfg,
        config(2, 0).keypair.public,
        &[],
        mux::Config::default(),
    )
    .await
    .unwrap();
    let server = server.await.unwrap();
    assert!(client.loopback() && server.loopback());
    client.close();
    server.close();
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test]
async fn malformed_compressed_stream_is_reset() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    let (out, incoming) = tokio::join!(
        a.session().open_encoded_stream(0, mux::ENCODING_DEFLATE),
        b.accept_stream()
    );
    let (mut out, incoming) = (out.unwrap(), incoming.unwrap());
    out.write_all(&[0x02, 0x01, 0x03]).await.unwrap();
    let error = incoming.read(&mut [0; 64]).await.unwrap_err();
    assert!(matches!(
        error,
        keywire::connection_stream::StreamError::Compression
    ));
    tokio::time::timeout(Duration::from_secs(2), out.ended())
        .await
        .unwrap();
    assert!(out.failed());
    let reset = out.read(&mut [0]).await.unwrap_err();
    assert_eq!(
        reset
            .get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_CANCEL,
            remote: true
        })
    );
    let (next, peer) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
    let (next, peer) = (next.unwrap(), peer.unwrap());
    assert!(next.compressed() && peer.compressed());
    next.write(b"still connected").await.unwrap();
    next.flush().await.unwrap();
    let mut data = [0; 15];
    assert_eq!(peer.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"still connected");
    a.close();
    b.close();
}

#[tokio::test]
async fn dispatcher_can_pass_first_message_to_ik() {
    use keywire::noise::Pattern;
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, 0);
    let b_cfg = config(2, 0);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let responder = async {
        let path = FramedStream::new(b);
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(first.pattern(), Pattern::Ik);
        connection::accept_first(
            path,
            &b_cfg,
            &mut roster,
            first.bytes(),
            mux::Config::default(),
        )
        .await
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        responder
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    a.close();
    b.close();
}

#[tokio::test]
async fn compressed_read_deadline_preserves_partial_block() {
    use tokio::io::AsyncWriteExt;
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(a.compression() && b.compression());
    let (out, incoming) = tokio::join!(
        a.session().open_encoded_stream(0, mux::ENCODING_DEFLATE),
        b.accept_stream()
    );
    let (mut out, incoming) = (out.unwrap(), incoming.unwrap());
    let original: Vec<u8> = (0..5000).map(|n| (n % 251) as u8).collect();
    let block = keywire::compress::Encoder::new()
        .encode_block(&original)
        .unwrap();
    let half = block.len() / 2;
    out.write_all(&block[..half]).await.unwrap();
    incoming.set_read_deadline(Some(
        tokio::time::Instant::now() + Duration::from_millis(50),
    ));
    assert!(incoming.read(&mut [0; 10]).await.is_err());
    incoming.set_read_deadline(None);
    out.write_all(&block[half..]).await.unwrap();
    let mut result = vec![0; original.len()];
    let mut offset = 0;
    while offset < result.len() {
        let count =
            tokio::time::timeout(Duration::from_secs(2), incoming.read(&mut result[offset..]))
                .await
                .unwrap()
                .unwrap();
        assert_ne!(count, 0);
        offset += count;
    }
    assert_eq!(result, original);
    a.close();
    b.close();
}

#[tokio::test]
async fn close_and_reset_interrupt_compressed_reads_mid_block() {
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    for reset in [false, true] {
        for concurrent in [false, true] {
            let (a, b) = tokio::io::duplex(131_080);
            let a_cfg = config(1, FEATURE_ENCODINGS);
            let b_cfg = config(2, FEATURE_ENCODINGS);
            let mut roster = Roster {
                key: a_cfg.keypair.public,
                admitted: true,
            };
            let (a, b) = tokio::join!(
                connection::dial(
                    FramedStream::new(a),
                    &a_cfg,
                    b_cfg.keypair.public,
                    &[],
                    mux::Config::default()
                ),
                connection::accept(
                    FramedStream::new(b),
                    &b_cfg,
                    &mut roster,
                    mux::Config::default()
                )
            );
            let (a, b) = (a.unwrap(), b.unwrap());
            let (out, incoming) = tokio::join!(
                a.session().open_encoded_stream(0, mux::ENCODING_DEFLATE),
                b.accept_stream()
            );
            let (mut out, incoming) = (out.unwrap(), Arc::new(incoming.unwrap()));
            let block = keywire::compress::Encoder::new()
                .encode_block(&vec![42; 5000])
                .unwrap();
            out.write_all(&block[..block.len() / 2]).await.unwrap();
            let read = if concurrent {
                let incoming = incoming.clone();
                Some(tokio::spawn(
                    async move { incoming.read(&mut [0; 10]).await },
                ))
            } else {
                incoming.set_read_deadline(Some(
                    tokio::time::Instant::now() + Duration::from_millis(25),
                ));
                assert!(incoming.read(&mut [0; 10]).await.is_err());
                incoming.set_read_deadline(None);
                None
            };
            if concurrent {
                tokio::task::yield_now().await;
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                if reset {
                    incoming.reset(mux::CODE_CANCEL).await.unwrap();
                } else {
                    incoming.close().await.unwrap();
                }
            })
            .await
            .unwrap();
            if let Some(read) = read {
                assert!(
                    tokio::time::timeout(Duration::from_secs(2), read)
                        .await
                        .unwrap()
                        .unwrap()
                        .is_err()
                );
            }
            assert!(incoming.read(&mut [0; 10]).await.is_err());
            a.close();
            b.close();
        }
    }
}

#[tokio::test]
async fn peer_reset_releases_decoder_even_when_stream_handle_is_retained() {
    use keywire::compress::{CONTEXT_BYTES, DECODE_BLOCK_BYTES, negotiation::Mode};
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, mut b) = (a.unwrap(), b.unwrap());
    b.configure_compression(
        Mode::Force,
        CONTEXT_BYTES + DECODE_BLOCK_BYTES,
        Duration::ZERO,
    );
    let mut retained = Vec::new();
    for _ in 0..12 {
        let (out, incoming) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
        let (out, incoming) = (out.unwrap(), incoming.unwrap());
        out.write(&vec![42; 4000]).await.unwrap();
        out.drain().await.unwrap();
        let mut data = [0; 4000];
        let mut offset = 0;
        while offset < data.len() {
            offset += incoming.read(&mut data[offset..]).await.unwrap();
        }
        out.reset(mux::CODE_CANCEL).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !incoming_has_ended(&incoming).await {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            incoming.write(b"after reset").await,
            Err(keywire::connection_stream::StreamError::Reservation(
                mux::ReservationError::Reset(mux::ResetError { remote: true, .. })
            ))
        ));
        assert_eq!(incoming.write(&[]).await.unwrap(), 0);
        retained.push(incoming);
    }
    assert_eq!(retained.len(), 12);
    a.close();
    b.close();
}

async fn incoming_has_ended(stream: &keywire::Stream) -> bool {
    stream.read(&mut [0; 1]).await.is_err()
}

#[tokio::test]
async fn connection_inside_a_framed_mux_stream_resets_the_outer_stream() {
    use keywire::path::Path;
    use std::sync::Arc;
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut outer_roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (outer, remote_outer) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut outer_roster,
            mux::Config::default()
        )
    );
    let (outer, remote_outer) = (outer.unwrap(), remote_outer.unwrap());
    let (wire, remote_wire) = tokio::join!(
        outer.session().open_encoded_stream(0, mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let (wire, remote_wire) = (wire.unwrap(), remote_wire.unwrap());
    let observing = remote_wire.clone();
    let mut inner_roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (inner, remote_inner) = tokio::join!(
        connection::dial(
            FramedStream::from_mux(wire),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::from_mux(remote_wire),
            &b_cfg,
            &mut inner_roster,
            mux::Config::default()
        )
    );
    let (inner, remote_inner) = (inner.unwrap(), remote_inner.unwrap());
    let (out, incoming) = tokio::join!(inner.open_stream(), remote_inner.accept_stream());
    let (out, incoming) = (out.unwrap(), incoming.unwrap());
    assert_eq!(out.write(b"nested request").await.unwrap(), 14);
    out.close_write().await.unwrap();
    let mut request = [0; 14];
    assert_eq!(incoming.read(&mut request).await.unwrap(), request.len());
    assert_eq!(&request, b"nested request");
    assert_eq!(incoming.write(b"nested reply").await.unwrap(), 12);
    incoming.close_write().await.unwrap();
    let mut reply = [0; 12];
    assert_eq!(out.read(&mut reply).await.unwrap(), reply.len());
    assert_eq!(&reply, b"nested reply");
    inner.close();
    tokio::time::timeout(Duration::from_secs(2), observing.ended())
        .await
        .unwrap();
    assert!(matches!(
        observing.write_error(),
        Some(mux::ReservationError::Reset(mux::ResetError {
            code: mux::CODE_CANCEL,
            remote: true
        }))
    ));
    remote_inner.close();

    let (wire, remote_wire) = tokio::join!(
        outer.session().open_encoded_stream(0, mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let path = FramedStream::from_mux(wire.unwrap());
    let remote_wire = remote_wire.unwrap();
    path.close().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(matches!(
        remote_wire.write_error(),
        Some(mux::ReservationError::Reset(mux::ResetError {
            code: mux::CODE_CANCEL,
            remote: true
        }))
    ));

    let (wire, remote_wire) = tokio::join!(
        outer.session().open_encoded_stream(0, mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let path = Arc::new(FramedStream::from_mux(wire.unwrap()));
    let remote_wire = remote_wire.unwrap();
    let waiting = path.clone();
    let task = tokio::spawn(async move { waiting.receive(&mut [0; 16]).await });
    tokio::task::yield_now().await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(matches!(
        remote_wire.write_error(),
        Some(mux::ReservationError::Reset(mux::ResetError {
            code: mux::CODE_CANCEL,
            remote: true
        }))
    ));
    let (wire, remote_wire) = tokio::join!(
        outer.session().open_encoded_stream(0, mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let path = FramedStream::from_mux(wire.unwrap());
    let remote_wire = remote_wire.unwrap();
    drop(path);
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(matches!(
        remote_wire.write_error(),
        Some(mux::ReservationError::Reset(mux::ResetError {
            code: mux::CODE_CANCEL,
            remote: true
        }))
    ));
    outer.close();
    remote_outer.close();
}

#[tokio::test]
async fn first_message_dispatch_validates_patterns_without_consuming_the_path() {
    use keywire::{noise::Pattern, path::Path};
    for (byte, expected) in [
        (1, Pattern::Ik),
        (2, Pattern::Pair),
        (3, Pattern::Knock),
        (5, Pattern::Guest),
    ] {
        let (a, b) = tokio::io::duplex(64);
        let sender = FramedStream::new(a);
        let receiver = FramedStream::new(b);
        sender.send(&[1, byte, 42]).await.unwrap();
        let first = connection::read_first(&receiver, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(first.pattern(), expected);
        assert_eq!(first.bytes(), &[1, byte, 42]);
        sender.send(b"next").await.unwrap();
        let mut next = [0; 4];
        assert_eq!(receiver.receive(&mut next).await.unwrap(), 4);
        assert_eq!(&next, b"next");
        sender.close().await.unwrap();
        receiver.close().await.unwrap();
    }
    let (a, b) = tokio::io::duplex(keywire::path::MAX_WIRE_MESSAGE + 4);
    let sender = FramedStream::new(a);
    let receiver = FramedStream::new(b);
    let mut maximum = vec![0; keywire::path::MAX_WIRE_MESSAGE];
    maximum[..2].copy_from_slice(&[1, 2]);
    sender.send(&maximum).await.unwrap();
    let first = connection::read_first(&receiver, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(first.bytes(), maximum);
    assert_eq!(first.pattern(), Pattern::Pair);
    sender.close().await.unwrap();
    receiver.close().await.unwrap();
    for first in [&[][..], &[2, 1][..], &[1, 0][..], &[1, 4][..], &[1, 6][..]] {
        let (a, b) = tokio::io::duplex(64);
        let sender = FramedStream::new(a);
        let receiver = FramedStream::new(b);
        sender.send(first).await.unwrap();
        assert!(matches!(
            connection::read_first(&receiver, Duration::from_secs(1)).await,
            Err(connection::Error::Framing(_))
        ));
        assert!(receiver.receive(&mut [0; 1]).await.is_err());
    }
}

#[tokio::test]
async fn first_message_dispatch_timeout_closes_the_path() {
    use keywire::path::Path;
    let (a, b) = tokio::io::duplex(64);
    let sender = FramedStream::new(a);
    let receiver = FramedStream::new(b);
    assert!(matches!(
        connection::read_first(&receiver, Duration::from_millis(25)).await,
        Err(connection::Error::Timeout)
    ));
    assert!(sender.receive(&mut [0; 1]).await.is_err());
}

#[tokio::test]
async fn failed_session_setup_explicitly_closes_the_path() {
    use keywire::path::Path;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct ObservedPath {
        inner: FramedStream<tokio::io::DuplexStream>,
        closed: Arc<AtomicBool>,
    }
    impl Path for ObservedPath {
        async fn send(&self, message: &[u8]) -> std::io::Result<()> {
            self.inner.send(message).await
        }
        async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.inner.receive(buffer).await
        }
        async fn close(&self) -> std::io::Result<()> {
            self.closed.store(true, Ordering::Release);
            self.inner.close().await
        }
    }
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, 0);
    let b_cfg = config(2, 0);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let closed = Arc::new(AtomicBool::new(false));
    let path = ObservedPath {
        inner: FramedStream::new(a),
        closed: closed.clone(),
    };
    let invalid = mux::Config {
        stream_window: mux::MAX_STREAM_WINDOW + 1,
        ..Default::default()
    };
    let (dialed, accepted) = tokio::join!(
        connection::dial(path, &a_cfg, b_cfg.keypair.public, &[], invalid),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    assert!(matches!(
        dialed,
        Err(connection::Error::Session(mux::SessionError::InvalidConfig))
    ));
    assert!(closed.load(Ordering::Acquire));
    if let Ok(conn) = accepted {
        conn.close();
    }
}

#[tokio::test]
async fn ik_acceptor_refuses_other_device_patterns_without_a_reply() {
    use keywire::path::Path;
    for pattern in [2, 3, 5] {
        let (a, b) = tokio::io::duplex(64);
        let sender = FramedStream::new(a);
        let receiver = FramedStream::new(b);
        let config = config(2, 0);
        let mut roster = Roster {
            key: [0; 32],
            admitted: false,
        };
        sender.send(&[1, pattern]).await.unwrap();
        assert!(matches!(
            connection::accept(receiver, &config, &mut roster, mux::Config::default()).await,
            Err(connection::Error::UnsupportedPattern)
        ));
        assert!(sender.receive(&mut [0; 8]).await.is_err());
    }
}

#[tokio::test]
async fn path_reporting_oversized_reply_is_refused_and_closed() {
    use keywire::path::Path;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct InvalidPath(Arc<AtomicBool>);
    impl Path for InvalidPath {
        async fn send(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            Ok(buffer.len() + 1)
        }
        async fn close(&self) -> std::io::Result<()> {
            self.0.store(true, Ordering::Release);
            Ok(())
        }
    }
    let closed = Arc::new(AtomicBool::new(false));
    let result = connection::dial(
        InvalidPath(closed.clone()),
        &config(1, 0),
        config(2, 0).keypair.public,
        &[],
        mux::Config::default(),
    )
    .await;
    assert!(matches!(
        result,
        Err(connection::Error::Framing(keywire::noise::Error::TooLarge))
    ));
    assert!(closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn toggling_stream_compression_switches_between_plain_and_deflate_blocks() {
    use tokio::io::AsyncReadExt;
    let (left, right) = tokio::io::duplex(131_080);
    let dial_config = config(1, FEATURE_ENCODINGS);
    let accept_config = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: dial_config.keypair.public,
        admitted: true,
    };
    let (dialed, accepted) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &dial_config,
            accept_config.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &accept_config,
            &mut roster,
            mux::Config::default()
        )
    );
    let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
    let (raw, stream) = tokio::join!(
        dialed
            .session()
            .open_encoded_stream(0, mux::ENCODING_DEFLATE),
        accepted.accept_stream()
    );
    let (mut raw, stream) = (raw.unwrap(), stream.unwrap());
    stream.set_write_compression(false);
    let secret = b"a secret, sent as it is";
    stream.write(secret).await.unwrap();
    stream.flush().await.unwrap();
    let mut plain = vec![0; secret.len() + 1];
    tokio::time::timeout(Duration::from_secs(2), raw.read_exact(&mut plain))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(usize::from(plain[0]), secret.len() * 2 + 1);
    assert_eq!(&plain[1..], secret);
    stream.set_write_compression(true);
    stream.write(&b"compressed ".repeat(50)).await.unwrap();
    stream.flush().await.unwrap();
    let mut header = [0];
    tokio::time::timeout(Duration::from_secs(2), raw.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header[0] & 1, 0, "block must be deflated");
    dialed.close();
    accepted.close();
}

#[tokio::test]
async fn decoding_budget_is_released_for_every_stream_end() {
    use keywire::compress::{CONTEXT_BYTES, DECODE_BLOCK_BYTES, negotiation::Mode};
    let (a, b) = tokio::io::duplex(131_080);
    let a_cfg = config(1, FEATURE_ENCODINGS);
    let b_cfg = config(2, FEATURE_ENCODINGS);
    let mut roster = Roster {
        key: a_cfg.keypair.public,
        admitted: true,
    };
    let (a, b) = tokio::join!(
        connection::dial(
            FramedStream::new(a),
            &a_cfg,
            b_cfg.keypair.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(b),
            &b_cfg,
            &mut roster,
            mux::Config::default()
        )
    );
    let (a, mut b) = (a.unwrap(), b.unwrap());
    b.configure_compression(
        Mode::Force,
        CONTEXT_BYTES + DECODE_BLOCK_BYTES,
        Duration::ZERO,
    );
    let mut retained = Vec::with_capacity(200);
    for index in 0..200 {
        let (out, incoming) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
        let (out, incoming) = (out.unwrap(), incoming.unwrap());
        out.write(&vec![42; 4000]).await.unwrap();
        out.drain().await.unwrap();
        let mut data = [0; 4000];
        let mut offset = 0;
        while offset < data.len() {
            let read = incoming.read(&mut data[offset..]).await.unwrap();
            assert!(read > 0);
            offset += read;
        }
        match index % 4 {
            0 => {
                out.reset(mux::CODE_REFUSED).await.unwrap();
                assert!(incoming.read(&mut [0; 1]).await.is_err());
            }
            1 => incoming.reset(mux::CODE_REFUSED).await.unwrap(),
            2 => {
                incoming.close().await.unwrap();
                out.reset(mux::CODE_REFUSED).await.unwrap();
            }
            _ => {
                out.close_write().await.unwrap();
                incoming.close_write().await.unwrap();
                tokio::time::timeout(Duration::from_secs(2), incoming.ended())
                    .await
                    .unwrap();
            }
        }
        tokio::task::yield_now().await;
        retained.push(incoming);
    }
    assert_eq!(retained.len(), 200);
    a.close();
    b.close();
}
