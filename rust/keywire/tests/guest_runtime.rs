use keywire::{
    connection::{self, HandshakeConfig},
    guest_runtime::{self, Admission, Error},
    identity::Keypair,
    path::FramedStream,
    proto::v1::GuestHello,
};
use std::time::Duration;

fn config(key: u8, features: u64) -> HandshakeConfig {
    HandshakeConfig {
        app: "example.test".into(),
        network: [7; 32],
        keypair: Keypair::from_private([key; 32]),
        features,
        timeout: Duration::from_secs(2),
        loopback: None,
    }
}

#[tokio::test]
async fn handshake_authenticates_and_negotiates_features() {
    let (a, b) = tokio::io::duplex(131_072);
    let dialer = FramedStream::new(a);
    let responder = FramedStream::new(b);
    let dc = config(1, 3);
    let rc = config(2, 1);
    let hello = GuestHello {
        features: dc.features,
        ..Default::default()
    };
    let (d, r) = tokio::join!(
        guest_runtime::dial(&dialer, &dc, rc.keypair.public, &hello),
        async {
            let first = connection::read_first(&responder, rc.timeout)
                .await
                .unwrap();
            guest_runtime::accept_first(&responder, &rc, first.bytes(), |hello, key| {
                assert_eq!(hello.features, 3);
                assert_eq!(key, dc.keypair.public);
                Admission::Accept
            })
            .await
        }
    );
    let d = d.unwrap();
    let r = r.unwrap();
    assert_eq!(d.features, 1);
    assert_eq!(r.features, 1);
    assert_eq!(d.handshake.hash(), r.handshake.hash());
}

#[tokio::test]
async fn ended_share_gets_reply_and_other_refusals_close() {
    for decision in [Admission::ShareEnded, Admission::Refuse] {
        let (a, b) = tokio::io::duplex(131_072);
        let dialer = FramedStream::new(a);
        let responder = FramedStream::new(b);
        let dc = config(1, 0);
        let rc = config(2, 0);
        let hello = GuestHello::default();
        let (d, r) = tokio::join!(
            guest_runtime::dial(&dialer, &dc, rc.keypair.public, &hello),
            async {
                let first = connection::read_first(&responder, rc.timeout)
                    .await
                    .unwrap();
                guest_runtime::accept_first(&responder, &rc, first.bytes(), |_, _| decision).await
            }
        );
        match decision {
            Admission::ShareEnded => {
                assert!(matches!(d, Err(Error::ShareEnded)));
                assert!(matches!(r, Err(Error::ShareEnded)));
            }
            Admission::Refuse => {
                assert!(d.is_err());
                assert!(matches!(r, Err(Error::Refused)));
            }
            Admission::Accept => unreachable!(),
        }
    }
}
