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
    a.close();
    b.close();
}

#[tokio::test]
async fn direct_loopback_requires_matching_proofs_and_auto_disables_compression() {
    use keywire::{
        connection::LoopbackSecret,
        path::{MAX_WIRE_MESSAGE, WebSocketPath},
    };
    for matching in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut a_cfg = config(1, FEATURE_ENCODINGS);
        let mut b_cfg = config(2, FEATURE_ENCODINGS);
        a_cfg.loopback = Some(LoopbackSecret::new([7; 32], "host").unwrap());
        b_cfg.loopback =
            Some(LoopbackSecret::new([if matching { 7 } else { 8 }; 32], "host").unwrap());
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
            c.loopback = Some(LoopbackSecret::new([7; 32], "host").unwrap());
            c
        };
        let path = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let a = connection::dial(
            path,
            &client_cfg,
            config(2, 0).keypair.public,
            &[],
            mux::Config::default(),
        )
        .await
        .unwrap();
        let b = server.await.unwrap();
        assert_eq!(a.loopback(), matching);
        assert_eq!(b.loopback(), matching);
        let (out, incoming) = tokio::join!(a.open_stream_with_compression(true), b.accept_stream());
        let (out, incoming) = (out.unwrap(), incoming.unwrap());
        assert_eq!(out.compressed(), !matching);
        assert_eq!(incoming.compressed(), !matching);
        a.close();
        b.close();
    }
}

#[tokio::test]
async fn malformed_compressed_stream_is_reset() {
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
    let (out, incoming) = tokio::join!(
        a.session().open_encoded_stream(0, mux::ENCODING_DEFLATE),
        b.accept_stream()
    );
    let (mut out, incoming) = (out.unwrap(), incoming.unwrap());
    out.write_all(&[0]).await.unwrap();
    let error = incoming.read(&mut [0; 64]).await.unwrap_err();
    assert!(matches!(
        error,
        keywire::connection_stream::StreamError::Compression
    ));
    tokio::time::timeout(Duration::from_secs(2), out.ended())
        .await
        .unwrap();
    assert!(out.failed());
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
