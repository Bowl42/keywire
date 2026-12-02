use keywire::identity::Keypair;
use keywire::noise::{Config, Handshake, NoisePattern};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    protocol_name: String,
    init_prologue: String,
    resp_prologue: String,
    init_static: String,
    resp_static: String,
    init_ephemeral: String,
    resp_ephemeral: String,
    #[serde(default)]
    init_remote_static: String,
    #[serde(default)]
    init_psks: Vec<String>,
    handshake_hash: String,
    messages: Vec<Message>,
}
#[derive(Deserialize)]
struct Message {
    payload: String,
    ciphertext: String,
}
fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn key(s: &str) -> Keypair {
    Keypair::from_private(bytes(s).try_into().unwrap())
}
fn array(s: &str) -> [u8; 32] {
    bytes(s).try_into().unwrap()
}
#[test]
fn cacophony() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/noise/cacophony.json"
    ))
    .unwrap();
    for v in vectors.vectors {
        let pattern = match v.protocol_name.as_str() {
            "Noise_IK_25519_AESGCM_SHA256" => NoisePattern::Ik,
            "Noise_XXpsk3_25519_AESGCM_SHA256" => NoisePattern::XxPsk3,
            _ => panic!("unexpected vector"),
        };
        let psk = v.init_psks.first().map(|s| array(s));
        let remote = if v.init_remote_static.is_empty() {
            None
        } else {
            Some(array(&v.init_remote_static))
        };
        let mut init = Handshake::new(Config {
            pattern,
            initiator: true,
            prologue: bytes(&v.init_prologue),
            static_key: key(&v.init_static),
            remote_static: remote,
            psk,
            ephemeral: Some(key(&v.init_ephemeral)),
        })
        .unwrap();
        let mut resp = Handshake::new(Config {
            pattern,
            initiator: false,
            prologue: bytes(&v.resp_prologue),
            static_key: key(&v.resp_static),
            remote_static: None,
            psk,
            ephemeral: Some(key(&v.resp_ephemeral)),
        })
        .unwrap();
        for (i, m) in v.messages.iter().enumerate() {
            let (sender, receiver) = if i % 2 == 0 {
                (&mut init, &mut resp)
            } else {
                (&mut resp, &mut init)
            };
            let payload = bytes(&m.payload);
            if !sender.done() {
                let ct = sender.write_message(&payload).unwrap();
                assert_eq!(ct, bytes(&m.ciphertext));
                assert_eq!(receiver.read_message(&ct).unwrap(), payload);
            } else {
                let ct = sender.ciphers().unwrap().0.encrypt(&payload).unwrap();
                assert_eq!(ct, bytes(&m.ciphertext));
                assert_eq!(receiver.ciphers().unwrap().1.decrypt(&ct).unwrap(), payload);
            }
        }
        assert_eq!(init.hash().as_slice(), bytes(&v.handshake_hash));
        assert_eq!(resp.hash(), init.hash());
        assert_eq!(resp.remote_static(), Some(key(&v.init_static).public()));
    }
}
