use keywire::{
    identity::Keypair,
    mux::RecordTransport,
    noise::{Config, Handshake, NoisePattern},
    path::{FramedStream, NoiseTransport},
};

#[tokio::test]
async fn encrypted_records_round_trip() {
    let make = |initiator, key| {
        Handshake::new(Config {
            pattern: NoisePattern::Xx,
            initiator,
            static_key: Keypair::from_private([key; 32]),
            prologue: Vec::new(),
            remote_static: None,
            psk: None,
            ephemeral: Some(Keypair::from_private([key + 2; 32])),
        })
        .unwrap()
    };
    let (mut a, mut b) = (make(true, 1), make(false, 2));
    b.read_message(&a.write_message(&[]).unwrap()).unwrap();
    a.read_message(&b.write_message(&[]).unwrap()).unwrap();
    b.read_message(&a.write_message(&[]).unwrap()).unwrap();
    let (asend, arecv) = a.ciphers().unwrap();
    let (bsend, brecv) = b.ciphers().unwrap();
    let (left, right) = tokio::io::duplex(65540);
    let left = NoiseTransport::new(FramedStream::new(left), asend.clone(), arecv.clone());
    let right = NoiseTransport::new(FramedStream::new(right), bsend.clone(), brecv.clone());
    let mut output = [0; 32];
    left.send_record(b"hello").await.unwrap();
    let len = right.receive_record(&mut output).await.unwrap();
    assert_eq!(&output[..len], b"hello");
    right.send_record(b"reply").await.unwrap();
    let len = left.receive_record(&mut output).await.unwrap();
    assert_eq!(&output[..len], b"reply");
}
