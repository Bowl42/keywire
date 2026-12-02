//! Pairing handshake refusal behavior at the message-path boundary.
use keywire::{
    connection::HandshakeConfig,
    identity::{Domain, Keypair},
    noise::{self, Handshake, NoisePattern, Pattern},
    pair_connection::{self, Options},
    path::{FramedStream, Path},
    proto::v1::PairRequest,
};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[tokio::test]
async fn pairing_refuses_a_payload_in_the_responder_second_message() {
    for secret in [Some([42; 32]), None] {
        for payload in [&[][..], &b"unexpected"[..]] {
            let pattern = if secret.is_some() {
                Pattern::Pair
            } else {
                Pattern::Knock
            };
            let client = Keypair::from_private([1; 32]);
            let server = Keypair::from_private([2; 32]);
            let options = Options {
                handshake: HandshakeConfig {
                    app: "example.test".into(),
                    network: [7; 32],
                    keypair: client,
                    features: 0,
                    timeout: Duration::from_secs(2),
                    loopback: None,
                },
                domain: Domain::default(),
                pair_timeout: Duration::from_secs(2),
                pair_idle: Duration::from_secs(1),
            };
            let (left, right) = tokio::io::duplex(131_080);
            let outgoing = FramedStream::new(left);
            let incoming = FramedStream::new(right);
            let shown = AtomicBool::new(false);
            let peer = async {
                let mut responder = Handshake::new(noise::Config {
                    pattern: if secret.is_some() {
                        NoisePattern::XxPsk3
                    } else {
                        NoisePattern::Xx
                    },
                    initiator: false,
                    static_key: server.clone(),
                    prologue: noise::prologue(pattern, &[7; 32], "example.test").unwrap(),
                    remote_static: None,
                    psk: secret,
                    ephemeral: None,
                })
                .unwrap();
                let mut bytes = vec![0; noise::MAX_MESSAGE + 2];
                let first_len = incoming.receive(&mut bytes).await.unwrap();
                let (received_pattern, first) = noise::parse_header(&bytes[..first_len]).unwrap();
                assert_eq!(received_pattern, pattern);
                assert!(responder.read_message(first).unwrap().is_empty());
                incoming
                    .send(&responder.write_message(payload).unwrap())
                    .await
                    .unwrap();
                let third =
                    tokio::time::timeout(Duration::from_secs(2), incoming.receive(&mut bytes))
                        .await
                        .unwrap();
                if payload.is_empty() {
                    let len = third.unwrap();
                    assert!(!responder.read_message(&bytes[..len]).unwrap().is_empty());
                } else {
                    assert!(third.is_err(), "dialer sent a third message after refusal");
                }
                incoming.close().await.unwrap();
            };
            let dial = pair_connection::dial(
                &outgoing,
                &options,
                server.public,
                secret,
                PairRequest {
                    kind: 1,
                    name: "device".into(),
                    ..Default::default()
                },
                None,
                0,
                |_| {
                    shown.store(true, Ordering::SeqCst);
                },
            );
            let (result, ()) = tokio::join!(dial, peer);
            assert!(result.is_err()); // The responder deliberately closes before approval.
            if payload.is_empty() {
                assert!(shown.load(Ordering::SeqCst));
            } else {
                assert!(matches!(result, Err(pair_connection::Error::Message(_))));
                assert!(!shown.load(Ordering::SeqCst));
            }
        }
    }
}
