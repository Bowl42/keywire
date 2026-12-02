use keywire::{identity::Keypair, path::FramedStream, proto::v1::RelayHello, relay};
use std::time::Duration;

#[tokio::test]
async fn relay_xx_binds_network_and_hello() {
    let (a, b) = tokio::io::duplex(4096);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let network = [7; 32];
    let client = Keypair::from_private([1; 32]);
    let server = Keypair::from_private([2; 32]);
    let (outgoing, incoming) = tokio::join!(
        relay::dial(&a, network, client, Duration::from_secs(1), |_| {
            RelayHello {
                pair_node: vec![3; 16].into(),
                knock: true,
                ..Default::default()
            }
        }),
        relay::accept(&b, network, server, Duration::from_secs(1)),
    );
    let outgoing = outgoing.unwrap();
    let incoming = incoming.unwrap();
    assert_eq!(outgoing.hash(), incoming.handshake.hash());
    assert_eq!(incoming.hello.pair_node.as_ref(), &[3; 16]);
    assert!(incoming.hello.knock);
}

#[tokio::test]
async fn relay_rejects_network_mismatch() {
    let (a, b) = tokio::io::duplex(4096);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let (client, server) = tokio::join!(
        relay::dial(
            &a,
            [1; 32],
            Keypair::from_private([1; 32]),
            Duration::from_secs(1),
            |_| RelayHello::default()
        ),
        relay::accept(
            &b,
            [2; 32],
            Keypair::from_private([2; 32]),
            Duration::from_secs(1)
        ),
    );
    assert!(client.is_err());
    assert!(matches!(server, Err(relay::Error::Invalid)));
}
