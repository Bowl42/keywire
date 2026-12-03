use keywire::identity::Keypair;
use keywire::pairing::{Invite, InviteError, code, validate_invites};
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    vectors: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    hash: String,
    code: String,
}

#[test]
fn pairing_codes() {
    let vectors: Vectors =
        serde_json::from_str(include_str!("../../../testdata/vectors/pairing/codes.json")).unwrap();
    for vector in vectors.vectors {
        assert_eq!(code(&hex::decode(vector.hash).unwrap()), vector.code);
    }
}

#[test]
fn invite_list_refusals() {
    let a = Invite {
        id: [1; 16],
        secret: [2; 32],
    };
    let b = Invite {
        id: [3; 16],
        secret: [4; 32],
    };
    assert_eq!(validate_invites(&[]), Err(InviteError::Empty));
    assert!(validate_invites(&[a.clone(), b.clone()]).is_ok());
    assert_eq!(
        validate_invites(&vec![a.clone(); 9]),
        Err(InviteError::TooMany)
    );
    assert_eq!(
        validate_invites(&[Invite {
            id: [0; 16],
            secret: [0; 32]
        }]),
        Err(InviteError::ZeroId)
    );
    assert_eq!(
        validate_invites(&[a.clone(), a.clone()]),
        Err(InviteError::Duplicate)
    );
    assert_eq!(
        validate_invites(&[
            a.clone(),
            Invite {
                id: b.id,
                secret: a.secret
            }
        ]),
        Err(InviteError::Duplicate)
    );
}

#[derive(Deserialize)]
struct InviteVectors {
    prologue: String,
    responder_static_private: String,
    initiator_static_private: String,
    initiator_ephemeral_private: String,
    responder_ephemeral_private: String,
    payload: String,
    ping: String,
    invite_secrets: Vec<String>,
    cases: Vec<InviteCase>,
}
#[derive(Deserialize)]
struct InviteCase {
    position: usize,
    message_1: String,
    message_2: String,
    message_3: String,
    handshake_hash: String,
    responder_ping: String,
    initiator_ping: String,
    invite_id: String,
}
fn decode(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn array32(s: &str) -> [u8; 32] {
    decode(s).try_into().unwrap()
}
#[test]
fn invite_vectors_and_replay() {
    use keywire::noise::{Config, Handshake, NoisePattern};
    use keywire::pairing::InviteTrial;
    let v: InviteVectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/pairing/invites.json"
    ))
    .unwrap();
    let invites: Vec<Invite> = v
        .invite_secrets
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let mut id = [0; 16];
            id[0] = (i + 1) as u8;
            Invite {
                id,
                secret: array32(s),
            }
        })
        .collect();
    for c in &v.cases {
        let mut initiator = Handshake::new(Config {
            pattern: NoisePattern::XxPsk3,
            initiator: true,
            static_key: Keypair::from_private(array32(&v.initiator_static_private)),
            prologue: decode(&v.prologue),
            remote_static: None,
            psk: Some(invites[c.position].secret),
            ephemeral: Some(Keypair::from_private(array32(
                &v.initiator_ephemeral_private,
            ))),
        })
        .unwrap();
        let msg1 = initiator.write_message(&[]).unwrap();
        assert_eq!(msg1, decode(&c.message_1));
        let trial = InviteTrial::with_ephemeral(
            &invites,
            &decode(&v.prologue),
            Keypair::from_private(array32(&v.responder_static_private)),
            &msg1,
            Keypair::from_private(array32(&v.responder_ephemeral_private)),
        )
        .unwrap();
        assert_eq!(trial.message2(), decode(&c.message_2));
        assert!(initiator.read_message(trial.message2()).unwrap().is_empty());
        assert_eq!(trial.binding(), initiator.hash());
        let msg3 = initiator.write_message(&decode(&v.payload)).unwrap();
        assert_eq!(msg3, decode(&c.message_3));
        let mut count = 0;
        let mut matched = trial
            .match_with_random(&msg3, |b| {
                count += 1;
                b.fill(0xff);
                Ok(())
            })
            .unwrap();
        assert_eq!(count, 8);
        assert_eq!(matched.index, c.position);
        assert_eq!(matched.id.as_slice(), decode(&c.invite_id));
        assert_eq!(matched.payload, decode(&v.payload));
        assert_eq!(
            matched.handshake.hash().as_slice(),
            decode(&c.handshake_hash)
        );
        assert_eq!(
            matched
                .handshake
                .ciphers()
                .unwrap()
                .0
                .encrypt(&decode(&v.ping))
                .unwrap(),
            decode(&c.responder_ping)
        );
        assert_eq!(
            initiator
                .ciphers()
                .unwrap()
                .0
                .encrypt(&decode(&v.ping))
                .unwrap(),
            decode(&c.initiator_ping)
        );
        let wrong = InviteTrial::with_ephemeral(
            &invites[..c.position],
            &decode(&v.prologue),
            Keypair::from_private(array32(&v.responder_static_private)),
            &msg1,
            Keypair::from_private(array32(&v.responder_ephemeral_private)),
        );
        if let Ok(wrong) = wrong {
            assert!(
                wrong
                    .match_with_random(&msg3, |b| {
                        b.fill(0xff);
                        Ok(())
                    })
                    .is_err()
            );
        }
    }
}

#[test]
fn request_validation_and_proofs() {
    use keywire::pairing::{
        decode_request, encode_request, sign_request_proof, verify_request_proof,
    };
    use keywire::proto::v1::PairRequest;
    assert!(encode_request(&PairRequest::default()).is_err());
    let signing = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let mut req = PairRequest {
        kind: 1,
        name: "Device".into(),
        signing_key: signing.verifying_key().to_bytes().to_vec().into(),
        data: vec![1; 1024].into(),
        signing_proof: Default::default(),
        features: 1,
    };
    let binding = [2; 32];
    let noise = [3; 32];
    sign_request_proof(&mut req, &[9; 32], "example", &binding, &noise).unwrap();
    let bytes = encode_request(&req).unwrap();
    let decoded = decode_request(&bytes).unwrap();
    verify_request_proof(&decoded, "example", &binding, &noise).unwrap();
    assert!(verify_request_proof(&decoded, "example", &[4; 32], &noise).is_err());
    assert!(verify_request_proof(&decoded, "example", &binding, &[4; 32]).is_err());
    assert!(verify_request_proof(&decoded, "other", &binding, &noise).is_err());
    assert!(sign_request_proof(&mut req, &[8; 32], "example", &binding, &noise).is_err());
    let mut bad = req.clone();
    bad.signing_proof = vec![0; 63].into();
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.signing_key = Default::default();
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.data = vec![0; 1025].into();
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.name = " bad".into();
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.name = "bad\u{200f}".into();
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.kind = 3;
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.kind = 2;
    bad.signing_key = Default::default();
    bad.signing_proof = Default::default();
    assert!(encode_request(&bad).is_err());
    let mut bad = req.clone();
    bad.signing_key = vec![0; 32].into();
    assert!(encode_request(&bad).is_err());
    assert!(decode_request(&[0x08, 0x01, 0x08, 0x01]).is_err());
}

#[test]
fn snapshot_padding_and_concurrent_trials() {
    use keywire::noise::{Config, Handshake, NoisePattern};
    use keywire::pairing::InviteTrial;
    use std::sync::Arc;
    let secret = [11; 32];
    let mut invites = vec![
        Invite {
            id: [1; 16],
            secret: [10; 32],
        },
        Invite {
            id: [2; 16],
            secret,
        },
    ];
    let mut client = Handshake::new(Config {
        pattern: NoisePattern::XxPsk3,
        initiator: true,
        static_key: Keypair::from_private([3; 32]),
        prologue: vec![],
        remote_static: None,
        psk: Some(secret),
        ephemeral: Some(Keypair::from_private([4; 32])),
    })
    .unwrap();
    let first = client.write_message(&[]).unwrap();
    let make_trial = |list: &[Invite]| {
        InviteTrial::with_ephemeral(
            list,
            &[],
            Keypair::from_private([5; 32]),
            &first,
            Keypair::from_private([6; 32]),
        )
        .unwrap()
    };
    let trial = make_trial(&invites);
    let single = make_trial(&invites[..1]);
    assert_eq!(trial.message2(), single.message2());
    client.read_message(trial.message2()).unwrap();
    let third = client.write_message(b"request").unwrap();
    invites[1].secret = [99; 32];
    assert_eq!(
        trial
            .match_with_random(&third, |b| {
                b.fill(0);
                Ok(())
            })
            .unwrap()
            .id,
        [2; 16]
    );
    assert!(
        single
            .match_with_random(&third, |b| {
                b.copy_from_slice(&secret);
                Ok(())
            })
            .is_err()
    );
    let shared = Arc::new(trial);
    let mut threads = Vec::new();
    for _ in 0..4 {
        let t = Arc::clone(&shared);
        let msg = third.clone();
        threads.push(std::thread::spawn(move || {
            t.match_with_random(&msg, |b| {
                b.fill(0);
                Ok(())
            })
            .unwrap()
            .id
        }));
    }
    for thread in threads {
        assert_eq!(thread.join().unwrap(), [2; 16]);
    }
    let err = shared.match_with_random(&third, |_| Err(keywire::noise::NoiseError::Random));
    assert!(err.is_err());
}

#[test]
fn pairing_message_validation_and_binding() {
    use keywire::noise::{Config, Handshake, NoisePattern};
    use keywire::pairing::{
        encode_request, read_first_message, read_request, read_second_message, sign_request_proof,
    };
    use keywire::proto::v1::PairRequest;
    for pattern in [NoisePattern::Xx, NoisePattern::XxPsk3] {
        let psk = (pattern == NoisePattern::XxPsk3).then_some([9; 32]);
        let client_key = Keypair::from_private([1; 32]);
        let client_public = client_key.public();
        let server_key = Keypair::from_private([2; 32]);
        let server_public = server_key.public();
        let make = |initiator, key| {
            Handshake::new(Config {
                pattern,
                initiator,
                static_key: key,
                prologue: vec![],
                remote_static: None,
                psk,
                ephemeral: None,
            })
            .unwrap()
        };
        let mut client = make(true, client_key.clone());
        let mut server = make(false, server_key.clone());
        let first = client.write_message(&[]).unwrap();
        read_first_message(&mut server, &first).unwrap();
        let second = server.write_message(&[]).unwrap();
        read_second_message(&mut client, &second, &server_public).unwrap();
        assert_eq!(server.hash(), client.hash());
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let mut request = PairRequest {
            kind: 2,
            name: "Node".into(),
            signing_key: signing.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        };
        sign_request_proof(
            &mut request,
            &[7; 32],
            "example",
            &client.hash(),
            &client_public,
        )
        .unwrap();
        let third = client
            .write_message(&encode_request(&request).unwrap())
            .unwrap();
        assert_eq!(
            read_request(&mut server, &third, "example").unwrap(),
            request
        );
        let mut client = make(true, client_key.clone());
        let mut server = make(false, server_key.clone());
        let first = client.write_message(&[]).unwrap();
        read_first_message(&mut server, &first).unwrap();
        let second = server.write_message(b"unexpected").unwrap();
        assert!(read_second_message(&mut client, &second, &server_public).is_err());
        let mut client = make(true, client_key.clone());
        let mut server = make(false, server_key.clone());
        let first = client.write_message(&[]).unwrap();
        read_first_message(&mut server, &first).unwrap();
        let second = server.write_message(&[]).unwrap();
        assert!(read_second_message(&mut client, &second, &[0; 32]).is_err());
        let mut client = make(true, client_key);
        let mut server = make(false, server_key);
        let first = client.write_message(b"unexpected").unwrap();
        assert!(read_first_message(&mut server, &first).is_err());
    }
}

#[test]
fn invite_request_proof_is_bound_to_message_two() {
    use keywire::noise::{Config, Handshake, NoisePattern};
    use keywire::pairing::{InviteTrial, encode_request, read_second_message, sign_request_proof};
    use keywire::proto::v1::PairRequest;
    let secret = [7; 32];
    let invite = Invite {
        id: [1; 16],
        secret,
    };
    let client_key = Keypair::from_private([3; 32]);
    let server_key = Keypair::from_private([4; 32]);
    let mut client = Handshake::new(Config {
        pattern: NoisePattern::XxPsk3,
        initiator: true,
        static_key: client_key.clone(),
        prologue: vec![],
        remote_static: None,
        psk: Some(secret),
        ephemeral: None,
    })
    .unwrap();
    let first = client.write_message(&[]).unwrap();
    let trial = InviteTrial::new(&[invite], &[], server_key.clone(), &first).unwrap();
    read_second_message(&mut client, trial.message2(), &server_key.public()).unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    let mut req = PairRequest {
        kind: 1,
        name: "Device".into(),
        signing_key: signing.verifying_key().to_bytes().to_vec().into(),
        ..Default::default()
    };
    sign_request_proof(
        &mut req,
        &[8; 32],
        "example",
        &client.hash(),
        &client_key.public(),
    )
    .unwrap();
    let third = client
        .write_message(&encode_request(&req).unwrap())
        .unwrap();
    let matched = trial
        .match_with_random(&third, |b| {
            b.fill(0);
            Ok(())
        })
        .unwrap();
    assert_eq!(matched.request(&trial.binding(), "example").unwrap(), req);
    assert!(matched.request(&[0; 32], "example").is_err());
}

#[derive(Deserialize)]
struct NameVectors {
    valid: Vec<NameVector>,
    invalid: Vec<NameVector>,
}
#[derive(Deserialize)]
struct NameVector {
    hex: String,
}
#[test]
fn pair_request_name_vectors() {
    let v: NameVectors =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/names.json")).unwrap();
    for (cases, expected) in [(&v.valid, true), (&v.invalid, false)] {
        for case in cases {
            let name = decode(&case.hex);
            let mut payload = vec![0x08, 0x01, 0x12];
            let mut length = name.len();
            while length >= 128 {
                payload.push(((length & 0x7f) as u8) | 0x80);
                length >>= 7;
            }
            payload.push(length as u8);
            payload.extend_from_slice(&name);
            assert_eq!(
                keywire::pairing::decode_request(&payload).is_ok(),
                expected,
                "name bytes {}",
                case.hex
            );
        }
    }
}

#[test]
fn pairing_confirmation_checks_credentials_and_features() {
    use keywire::pairing::{
        ExpectedGrant, PairKind, PairingCredentialVerifier, RequestError, verify_confirmation,
    };
    use keywire::proto::v1::PairAccepted;
    struct Verifier;
    impl PairingCredentialVerifier for Verifier {
        fn verify(
            &self,
            credentials: &[prost::bytes::Bytes],
            expected: &ExpectedGrant,
        ) -> Result<(), RequestError> {
            if credentials.len() == 2
                && credentials[0].as_ref() == b"chain"
                && credentials[1].as_ref() == b"grant"
                && expected.noise_key == [1; 32]
                && expected.kind == PairKind::Device
                && expected.signing_key == Some([2; 32])
            {
                Ok(())
            } else {
                Err(RequestError)
            }
        }
    }
    let expected = ExpectedGrant {
        noise_key: [1; 32],
        kind: PairKind::Device,
        signing_key: Some([2; 32]),
    };
    let encode = |records: Vec<&[u8]>, features| {
        keywire::noise::encode_payload(&PairAccepted {
            credentials: records
                .into_iter()
                .map(prost::bytes::Bytes::copy_from_slice)
                .collect(),
            features,
        })
        .unwrap()
    };
    let good = encode(vec![b"chain", b"grant"], 1);
    assert!(verify_confirmation(&good, 1, &expected, &Verifier).is_ok());
    assert!(verify_confirmation(&good, 0, &expected, &Verifier).is_err());
    let mut wrong = expected;
    wrong.noise_key = [3; 32];
    assert!(verify_confirmation(&good, 1, &wrong, &Verifier).is_err());
    wrong = expected;
    wrong.kind = PairKind::Node;
    assert!(verify_confirmation(&good, 1, &wrong, &Verifier).is_err());
    wrong = expected;
    wrong.signing_key = None;
    assert!(verify_confirmation(&good, 1, &wrong, &Verifier).is_err());
    assert!(verify_confirmation(&encode(vec![b"grant"], 0), 0, &expected, &Verifier).is_err());
    assert!(verify_confirmation(&encode(vec![], 0), 0, &expected, &Verifier).is_err());
    assert!(verify_confirmation(&encode(vec![b"x"; 17], 0), 0, &expected, &Verifier).is_err());
}

#[test]
fn request_rejects_small_order_and_noncanonical_signing_keys() {
    use keywire::pairing::encode_request;
    use keywire::proto::v1::PairRequest;
    let encodings = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000080",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    for encoding in encodings {
        let request = PairRequest {
            kind: 1,
            name: "Device".into(),
            signing_key: decode(encoding).into(),
            signing_proof: vec![1; 64].into(),
            ..Default::default()
        };
        assert!(
            encode_request(&request).is_err(),
            "accepted signing key {encoding}"
        );
    }
}

#[test]
fn pairing_ack_consumes_responder_transport_nonce_zero() {
    use keywire::noise::{Config, Handshake, NoisePattern, encode_payload};
    use keywire::pairing::{
        ExpectedGrant, PairKind, PairingCredentialVerifier, RequestError, verify_confirmation,
    };
    use keywire::proto::v1::PairAccepted;
    struct Verifier;
    impl PairingCredentialVerifier for Verifier {
        fn verify(
            &self,
            records: &[prost::bytes::Bytes],
            expected: &ExpectedGrant,
        ) -> Result<(), RequestError> {
            if records.len() == 1
                && records[0].as_ref() == b"grant"
                && expected.noise_key == [1; 32]
            {
                Ok(())
            } else {
                Err(RequestError)
            }
        }
    }
    let make = |initiator, key| {
        Handshake::new(Config {
            pattern: NoisePattern::XxPsk3,
            initiator,
            static_key: Keypair::from_private([key; 32]),
            prologue: vec![],
            remote_static: None,
            psk: Some([9; 32]),
            ephemeral: Some(Keypair::from_private([key + 2; 32])),
        })
        .unwrap()
    };
    let (mut client, mut server) = (make(true, 1), make(false, 2));
    let first = client.write_message(&[]).unwrap();
    server.read_message(&first).unwrap();
    let second = server.write_message(&[]).unwrap();
    client.read_message(&second).unwrap();
    let third = client.write_message(&[]).unwrap();
    server.read_message(&third).unwrap();
    let confirmation = encode_payload(&PairAccepted {
        credentials: vec![b"grant".as_slice().into()],
        features: 1,
    })
    .unwrap();
    let ack = server.ciphers().unwrap().0.encrypt(&confirmation).unwrap();
    let opened = client.ciphers().unwrap().1.decrypt(&ack).unwrap();
    let expected = ExpectedGrant {
        noise_key: [1; 32],
        kind: PairKind::Device,
        signing_key: None,
    };
    assert_eq!(
        verify_confirmation(&opened, 1, &expected, &Verifier)
            .unwrap()
            .features,
        1
    );
    let next = server.ciphers().unwrap().0.encrypt(b"server").unwrap();
    assert_eq!(
        client.ciphers().unwrap().1.decrypt(&next).unwrap(),
        b"server"
    );
    let next = client.ciphers().unwrap().0.encrypt(b"client").unwrap();
    assert_eq!(
        server.ciphers().unwrap().1.decrypt(&next).unwrap(),
        b"client"
    );
}
