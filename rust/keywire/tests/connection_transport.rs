use keywire::{
    identity::Keypair,
    mux::RecordTransport,
    noise::{self, Config, Handshake, NoisePattern},
    path::{NoiseTransport, Path},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct OversizedLengthPath {
    ciphertext: Vec<u8>,
    closed: Arc<AtomicBool>,
}

impl Path for OversizedLengthPath {
    async fn send(&self, _: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        buffer.copy_from_slice(&self.ciphertext);
        Ok(buffer.len() + 1)
    }
    async fn close(&self) -> std::io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn record_transport_refuses_a_path_reporting_an_oversized_message() {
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
    let (mut initiator, mut responder) = (make(true, 1), make(false, 2));
    responder
        .read_message(&initiator.write_message(&[]).unwrap())
        .unwrap();
    initiator
        .read_message(&responder.write_message(&[]).unwrap())
        .unwrap();
    responder
        .read_message(&initiator.write_message(&[]).unwrap())
        .unwrap();
    let (send, _) = initiator.ciphers().unwrap();
    let (response_send, receive) = responder.ciphers().unwrap();
    let ciphertext = send
        .clone()
        .encrypt(&vec![7; noise::MAX_MESSAGE - 16])
        .unwrap();
    assert_eq!(ciphertext.len(), noise::MAX_MESSAGE);
    let closed = Arc::new(AtomicBool::new(false));
    let path = OversizedLengthPath {
        ciphertext,
        closed: closed.clone(),
    };
    let transport = NoiseTransport::new(path, response_send.clone(), receive.clone());
    let error = transport
        .receive_record(&mut vec![0; noise::MAX_MESSAGE])
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(closed.load(Ordering::SeqCst));
}
