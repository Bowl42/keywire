use keywire::identity::Keypair;
use keywire::noise::{self, Config, Handshake, MAX_MESSAGE, NoiseError, NoisePattern, Pattern};
use serde::Deserialize;
fn pair(
    pattern: NoisePattern,
    psk1: Option<[u8; 32]>,
    psk2: Option<[u8; 32]>,
    pro1: &[u8],
    pro2: &[u8],
) -> (Handshake, Handshake) {
    let a = Keypair::from_private([1; 32]);
    let b = Keypair::from_private([2; 32]);
    let remote = (pattern == NoisePattern::Ik).then(|| b.public());
    let mk = |initiator, static_key, remote_static, psk, prologue: &[u8]| {
        Handshake::new(Config {
            pattern,
            initiator,
            static_key,
            remote_static,
            psk,
            prologue: prologue.to_vec(),
            ephemeral: Some(Keypair::from_private([if initiator { 3 } else { 4 }; 32])),
        })
        .unwrap()
    };
    (
        mk(true, a, remote, psk1, pro1),
        mk(false, b, None, psk2, pro2),
    )
}
fn run(a: &mut Handshake, b: &mut Handshake) -> Result<(), NoiseError> {
    while !a.done() {
        let m = a.write_message(&[])?;
        b.read_message(&m)?;
        if !a.done() {
            let m = b.write_message(&[])?;
            a.read_message(&m)?;
        }
    }
    Ok(())
}
#[test]
fn patterns_refusals_and_limits() {
    for pattern in [NoisePattern::Ik, NoisePattern::Xx, NoisePattern::XxPsk3] {
        let psk = (pattern == NoisePattern::XxPsk3).then_some([7; 32]);
        let (mut a, mut b) = pair(pattern, psk, psk, b"same", b"same");
        assert_eq!(
            b.read_message(&vec![0; MAX_MESSAGE + 1]),
            Err(NoiseError::TooLarge)
        );
        assert!(a.read_message(&[]).is_err());
        run(&mut a, &mut b).unwrap();
        assert_eq!(a.hash(), b.hash());
        assert_eq!(
            a.remote_static(),
            Some(Keypair::from_private([2; 32]).public())
        );
        assert_eq!(
            b.remote_static(),
            Some(Keypair::from_private([1; 32]).public())
        );
        assert_eq!(
            a.ciphers().unwrap().0.encrypt(&vec![0; MAX_MESSAGE - 15]),
            Err(NoiseError::TooLarge)
        );
        let sealed = a
            .ciphers()
            .unwrap()
            .0
            .encrypt(&vec![4; MAX_MESSAGE - 16])
            .unwrap();
        assert_eq!(
            b.ciphers().unwrap().1.decrypt(&sealed).unwrap().len(),
            MAX_MESSAGE - 16
        );
        assert_eq!(
            b.ciphers().unwrap().1.decrypt(&vec![0; MAX_MESSAGE + 1]),
            Err(NoiseError::TooLarge)
        );
        let (mut a, mut b) = pair(pattern, psk, psk, b"one", b"two");
        assert!(run(&mut a, &mut b).is_err());
        let (mut a, mut b) = pair(pattern, psk, psk, b"same", b"same");
        let mut m = a.write_message(&[]).unwrap();
        let n = m.len();
        m[n - 1] ^= 1;
        if let Ok(()) = b.read_message(&m).map(|_| ()) {
            assert!(run(&mut a, &mut b).is_err());
        }
    }
    let (mut a, mut b) = pair(NoisePattern::XxPsk3, Some([7; 32]), Some([8; 32]), b"", b"");
    assert!(run(&mut a, &mut b).is_err());
}
#[test]
fn frame_and_prologues() {
    let net = [9; 32];
    for pattern in [Pattern::Ik, Pattern::Pair, Pattern::Knock, Pattern::Guest] {
        let wire = noise::first_message(pattern, &net, b"abc").unwrap();
        assert_eq!(
            noise::parse_header(&wire).unwrap(),
            (pattern, b"abc".as_slice())
        );
        let p = noise::prologue(pattern, &net, "example.app").unwrap();
        assert_eq!(
            &p[..10],
            &[
                b'k',
                b'e',
                b'y',
                b'w',
                b'i',
                b'r',
                b'e',
                0,
                1,
                pattern as u8
            ]
        );
        assert_eq!(&p[10..42], &net);
        assert_eq!(p[42], 11);
    }
    let wire = noise::first_message(Pattern::Relay, &net, b"abc").unwrap();
    assert_eq!(
        noise::parse_relay_header(&wire).unwrap(),
        (net, b"abc".as_slice())
    );
    assert!(noise::parse_header(&wire).is_err());
    assert!(noise::parse_header(&[2, 1]).is_err());
    assert!(noise::parse_header(&[1, 6]).is_err());
    assert!(noise::prologue(Pattern::Ik, &net, "ABC").is_err());
    assert!(noise::prologue(Pattern::Ik, &net, &"a".repeat(65)).is_err());
}
#[derive(Deserialize)]
struct Legacy {
    network: String,
    responder: LegacyKey,
    now_ms: u64,
    cases: Vec<LegacyCase>,
}
#[derive(Deserialize)]
struct LegacyKey {
    private: String,
    public: String,
}
#[derive(Deserialize)]
struct LegacyCase {
    dialer: LegacyKey,
    payload: String,
    responder_records: Vec<String>,
}
fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn kp(k: &LegacyKey) -> Keypair {
    let p = Keypair::from_private(bytes(&k.private).try_into().unwrap());
    assert_eq!(p.public().as_slice(), bytes(&k.public));
    p
}
// This fixture-specific verifier recognizes the genesis and member records in
// the legacy vectors. Full roster merge semantics belong to the roster module.
fn legacy_member_admitted(
    records: &[Vec<u8>],
    network: &[u8; 32],
    peer: &[u8; 32],
    now: u64,
) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use keywire::proto::{self, v1::RecordPayload};
    use sha2::{Digest, Sha256};
    let mut parsed = Vec::new();
    for envelope in records {
        if !(98..=1536).contains(&envelope.len()) || envelope[0] != 1 {
            return false;
        }
        let signer: [u8; 32] = match envelope[1..33].try_into() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let key = match VerifyingKey::from_bytes(&signer) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let sig = match Signature::from_slice(&envelope[33..97]) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let mut signed = b"keywire roster v1\0\x01".to_vec();
        signed.extend_from_slice(network);
        signed.extend_from_slice(&envelope[97..]);
        if key.verify(&signed, &sig).is_err() {
            return false;
        }
        let payload: RecordPayload = match proto::decode(&envelope[97..]) {
            Ok(v) => v,
            Err(_) => return false,
        };
        parsed.push((signer, payload));
    }
    let genesis = parsed.iter().find(|(signer, p)| {
        if p.kind != 3 || p.subject_signing_key.as_ref() != signer {
            return false;
        }
        let mut hash = Sha256::new();
        hash.update(b"keywire network v1\0");
        hash.update(signer);
        hash.finalize().as_slice() == network
    });
    let Some((owner, _)) = genesis else {
        return false;
    };
    parsed.iter().any(|(signer, p)| {
        signer == owner && p.kind == 1 && p.subject_noise_key.as_ref() == peer && p.expires_ms > now
    })
}

// The fixtures use only genesis and member records, verified by the helper above.
struct LegacyRoster {
    records: Vec<Vec<u8>>,
    network: [u8; 32],
    now: u64,
    merges: usize,
}
impl noise::CredentialRoster for LegacyRoster {
    fn admits(&self, peer: &[u8; 32]) -> bool {
        legacy_member_admitted(&self.records, &self.network, peer, self.now)
    }
    fn merge_credentials(
        &mut self,
        records: &[prost::bytes::Bytes],
    ) -> Result<(), noise::PayloadError> {
        self.merges += 1;
        self.records.extend(records.iter().map(|r| r.to_vec()));
        Ok(())
    }
}

#[test]
fn legacy_ik_payloads() {
    let v: Legacy = serde_json::from_str(include_str!(
        "../../../testdata/vectors/handshake/legacy-ik.json"
    ))
    .unwrap();
    let network: [u8; 32] = bytes(&v.network).try_into().unwrap();
    let prologue = noise::prologue(Pattern::Ik, &network, "test").unwrap();
    for case in v.cases {
        let initial_records: Vec<Vec<u8>> =
            case.responder_records.iter().map(|v| bytes(v)).collect();
        let local = kp(&case.dialer);
        let remote = kp(&v.responder);
        let mut a = Handshake::new(Config {
            pattern: NoisePattern::Ik,
            initiator: true,
            static_key: local,
            remote_static: Some(remote.public()),
            psk: None,
            ephemeral: None,
            prologue: prologue.clone(),
        })
        .unwrap();
        let mut b = Handshake::new(Config {
            pattern: NoisePattern::Ik,
            initiator: false,
            static_key: remote,
            remote_static: None,
            psk: None,
            ephemeral: None,
            prologue: prologue.clone(),
        })
        .unwrap();
        let payload = bytes(&case.payload);
        let msg = a.write_message(&payload).unwrap();
        let got = b.read_message(&msg).unwrap();
        assert_eq!(got, payload);
        let peer = b.remote_static().unwrap();
        assert!(!legacy_member_admitted(
            &initial_records,
            &network,
            &[0; 32],
            v.now_ms
        ));
        let mut corrupted = initial_records.clone();
        corrupted[0][33] ^= 1;
        assert!(!legacy_member_admitted(
            &corrupted, &network, &peer, v.now_ms
        ));
        let initially_admitted =
            legacy_member_admitted(&initial_records, &network, &peer, v.now_ms);
        let mut roster = LegacyRoster {
            records: initial_records,
            network,
            now: v.now_ms,
            merges: 0,
        };
        let credentials = noise::accept_ik_credentials(&got, &peer, &mut roster).unwrap();
        assert_eq!(credentials.features, 0);
        assert_eq!(roster.merges, usize::from(!initially_admitted));
        assert_eq!(initially_admitted, case.responder_records.len() == 2);
        assert!(noise::accept_ik_credentials(&[0x10, 1, 0x10, 1], &peer, &mut roster).is_err());
        let reply = b.write_message(&[]).unwrap();
        let reply = a.read_message(&reply).unwrap();
        assert_eq!(
            noise::decode_ik_reply(&reply, 0, false).unwrap().features,
            0
        );
    }
}

#[test]
fn payload_refusals() {
    use keywire::proto::v1::{Credentials, HandshakeReply, PairAccepted};
    let mut c = Credentials {
        records: (0..16).map(|_| vec![1].into()).collect(),
        ..Default::default()
    };
    let bytes = noise::encode_payload(&c).unwrap();
    assert_eq!(noise::decode_credentials(&bytes).unwrap().records.len(), 16);
    c.records.push(vec![1].into());
    assert!(noise::decode_credentials(&noise::encode_payload(&c).unwrap()).is_err());
    assert!(noise::decode_credentials(&[0x10, 1, 0x10, 1]).is_err());
    let mut reply = HandshakeReply {
        features: 1,
        ..Default::default()
    };
    let payload = noise::encode_payload(&reply).unwrap();
    assert!(noise::decode_ik_reply(&payload, 0, false).is_err());
    assert!(noise::decode_ik_reply(&payload, 1, false).is_ok());
    reply.loopback = vec![1; 36].into();
    assert!(noise::decode_ik_reply(&noise::encode_payload(&reply).unwrap(), 1, true).is_err());
    let accepted = PairAccepted {
        credentials: vec![vec![1].into()],
        features: 1,
    };
    assert!(noise::decode_pair_accepted(&noise::encode_payload(&accepted).unwrap(), 0).is_err());
    assert!(noise::decode_pair_accepted(&noise::encode_payload(&accepted).unwrap(), 1).is_ok());
}

#[test]
fn handshake_size_and_authentication_rollback() {
    let (mut sender, mut receiver) = pair(NoisePattern::Ik, None, None, b"", b"");
    assert_eq!(
        sender.write_message(&vec![0; MAX_MESSAGE - 95]),
        Err(NoiseError::TooLarge)
    );
    let message = sender.write_message(&vec![7; MAX_MESSAGE - 96]).unwrap();
    assert_eq!(message.len(), MAX_MESSAGE);
    let mut altered = message.clone();
    *altered.last_mut().unwrap() ^= 1;
    assert_eq!(
        receiver.read_message(&altered),
        Err(NoiseError::InvalidMessage)
    );
    assert_eq!(
        receiver.read_message(&message).unwrap(),
        vec![7; MAX_MESSAGE - 96]
    );
    let reply = receiver.write_message(&[]).unwrap();
    sender.read_message(&reply).unwrap();
    let encrypted = sender
        .ciphers()
        .unwrap()
        .0
        .encrypt_with_ad(b"associated", b"data")
        .unwrap();
    assert_eq!(
        receiver
            .ciphers()
            .unwrap()
            .1
            .decrypt_with_ad(b"wrong", &encrypted),
        Err(NoiseError::InvalidMessage)
    );
    assert_eq!(
        receiver
            .ciphers()
            .unwrap()
            .1
            .decrypt_with_ad(b"associated", &encrypted)
            .unwrap(),
        b"data"
    );
}

#[test]
fn ik_payload_encoding_limits() {
    assert!(
        noise::encode_credentials(&[], 0, &[1; 36], &[1; 32])
            .unwrap()
            .is_empty()
    );
    assert!(
        noise::encode_ik_reply(0, &[1; 36], &[1; 32])
            .unwrap()
            .is_empty()
    );
    let record = vec![8; 65_531];
    let encoded = noise::encode_credentials(&[&record], 0, &[], &[]).unwrap();
    assert_eq!(encoded.len(), MAX_MESSAGE);
    assert_eq!(
        noise::decode_credentials(&encoded).unwrap().records[0].as_ref(),
        record
    );
    assert!(noise::encode_credentials(&[&vec![0; 65_532]], 0, &[], &[]).is_err());
    let encoded = noise::encode_credentials(&[], u64::MAX, &[], &[]).unwrap();
    assert_eq!(
        noise::decode_credentials(&encoded).unwrap().features,
        u64::MAX
    );
    let reply = noise::encode_ik_reply(1, &[], &[]).unwrap();
    assert_eq!(
        noise::decode_ik_reply(&reply, 1, false).unwrap().features,
        1
    );
}

#[test]
fn transport_in_place_reuses_buffer() {
    let (mut a, mut b) = pair(NoisePattern::Xx, None, None, b"", b"");
    run(&mut a, &mut b).unwrap();
    let mut buffer = Vec::with_capacity(1024 + 16);
    buffer.resize(1024, 7);
    let address = buffer.as_ptr();
    for _ in 0..100 {
        a.ciphers()
            .unwrap()
            .0
            .encrypt_in_place(&[], &mut buffer)
            .unwrap();
        assert_eq!(buffer.len(), 1040);
        assert_eq!(buffer.as_ptr(), address);
        b.ciphers()
            .unwrap()
            .1
            .decrypt_in_place(&[], &mut buffer)
            .unwrap();
        assert_eq!(buffer, vec![7; 1024]);
        assert_eq!(buffer.as_ptr(), address);
    }
    let mut full = vec![1];
    full.shrink_to_fit();
    assert_eq!(
        a.ciphers().unwrap().0.encrypt_in_place(&[], &mut full),
        Err(NoiseError::BufferCapacity)
    );
    assert_eq!(full, [1]);
}

#[test]
fn credential_admission_refusals_and_merge_order() {
    struct Roster {
        admitted: bool,
        fail: bool,
        calls: usize,
    }
    impl noise::CredentialRoster for Roster {
        fn admits(&self, _: &[u8; 32]) -> bool {
            self.admitted
        }
        fn merge_credentials(
            &mut self,
            _: &[prost::bytes::Bytes],
        ) -> Result<(), noise::PayloadError> {
            self.calls += 1;
            if self.fail {
                Err(noise::PayloadError)
            } else {
                self.admitted = true;
                Ok(())
            }
        }
    }
    let peer = [1; 32];
    let payload = noise::encode_credentials(&[b"credential"], 0, &[], &[]).unwrap();
    let mut known = Roster {
        admitted: true,
        fail: true,
        calls: 0,
    };
    assert!(noise::accept_ik_credentials(&payload, &peer, &mut known).is_ok());
    assert_eq!(known.calls, 0);
    assert!(noise::accept_ik_credentials(&[0x10, 1, 0x10, 1], &peer, &mut known).is_err());
    assert_eq!(known.calls, 0);
    let mut unknown = Roster {
        admitted: false,
        fail: false,
        calls: 0,
    };
    assert!(noise::accept_ik_credentials(&[], &peer, &mut unknown).is_err());
    assert_eq!(unknown.calls, 0);
    assert!(noise::accept_ik_credentials(&payload, &peer, &mut unknown).is_ok());
    assert_eq!(unknown.calls, 1);
    let mut failing = Roster {
        admitted: false,
        fail: true,
        calls: 0,
    };
    assert!(noise::accept_ik_credentials(&payload, &peer, &mut failing).is_err());
    assert_eq!(failing.calls, 1);
}

#[test]
fn invalid_x25519_public_keys_are_refused() {
    let (mut initiator, mut responder) = pair(NoisePattern::Ik, None, None, b"", b"");
    let mut msg = initiator.write_message(&[]).unwrap();
    msg[..32].fill(0);
    assert_eq!(
        responder.read_message(&msg),
        Err(NoiseError::InvalidMessage)
    );
    let (mut initiator, mut responder) = pair(NoisePattern::Xx, None, None, b"", b"");
    let mut msg = initiator.write_message(&[]).unwrap();
    msg[..32].fill(0);
    responder.read_message(&msg).unwrap();
    assert_eq!(
        responder.write_message(&[]),
        Err(NoiseError::InvalidMessage)
    );
}

#[test]
fn pairing_confirmation_record_size_is_bounded() {
    use keywire::proto::v1::PairAccepted;
    let valid = PairAccepted {
        credentials: vec![vec![1; 1536].into()],
        features: 0,
    };
    let invalid = PairAccepted {
        credentials: vec![vec![1; 1537].into()],
        features: 0,
    };
    assert!(noise::decode_pair_accepted(&noise::encode_payload(&valid).unwrap(), 0).is_ok());
    assert!(noise::decode_pair_accepted(&noise::encode_payload(&invalid).unwrap(), 0).is_err());
}

#[test]
fn in_place_authentication_failure_preserves_nonce_and_ciphertext() {
    let (mut a, mut b) = pair(NoisePattern::Xx, None, None, b"", b"");
    run(&mut a, &mut b).unwrap();
    let mut msg = Vec::with_capacity(32);
    msg.extend_from_slice(b"message");
    a.ciphers()
        .unwrap()
        .0
        .encrypt_in_place(b"ad", &mut msg)
        .unwrap();
    let mut forged = msg.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let original = forged.clone();
    assert_eq!(
        b.ciphers().unwrap().1.decrypt_in_place(b"ad", &mut forged),
        Err(NoiseError::InvalidMessage)
    );
    assert_eq!(forged, original);
    b.ciphers()
        .unwrap()
        .1
        .decrypt_in_place(b"ad", &mut msg)
        .unwrap();
    assert_eq!(msg, b"message");
}

#[test]
fn guest_reply_and_relay_payload_limits() {
    use keywire::noise::GuestReplyError;
    use keywire::proto::v1::{GuestHello, GuestReply, RelayHello};
    let encoded = |reply: GuestReply| noise::encode_payload(&reply).unwrap();
    assert!(noise::decode_guest_reply(&[], 0).is_ok());
    let with_features = encoded(GuestReply {
        features: 1,
        share_ended: false,
    });
    assert_eq!(
        noise::decode_guest_reply(&with_features, 0),
        Err(GuestReplyError::UnexpectedFeatures)
    );
    assert!(noise::decode_guest_reply(&with_features, 1).is_ok());
    let ended = encoded(GuestReply {
        features: 1,
        share_ended: true,
    });
    assert_eq!(
        noise::decode_guest_reply(&ended, 0),
        Err(GuestReplyError::ShareEnded)
    );
    assert_eq!(
        noise::decode_guest_reply(&[0x08, 1, 0x08, 1], 1),
        Err(GuestReplyError::Malformed)
    );
    let hello = |records: usize, size: usize, nested: bool| {
        let list: Vec<_> = (0..records).map(|_| vec![1; size].into()).collect();
        let message = if nested {
            RelayHello {
                guest: Some(GuestHello {
                    records: list,
                    ..Default::default()
                }),
                ..Default::default()
            }
        } else {
            RelayHello {
                records: list,
                ..Default::default()
            }
        };
        noise::encode_payload(&message).unwrap()
    };
    for nested in [false, true] {
        assert!(noise::decode_relay_hello(&hello(16, 1, nested)).is_ok());
        assert!(noise::decode_relay_hello(&hello(17, 1, nested)).is_err());
        assert!(noise::decode_relay_hello(&hello(1, 1536, nested)).is_ok());
        assert!(noise::decode_relay_hello(&hello(1, 1537, nested)).is_err());
    }
}

#[test]
fn ik_rejects_a_responder_other_than_the_pinned_key() {
    let responder_key = Keypair::from_private([2; 32]);
    let mut initiator = Handshake::new(Config {
        pattern: NoisePattern::Ik,
        initiator: true,
        static_key: Keypair::from_private([1; 32]),
        prologue: vec![],
        remote_static: Some(Keypair::from_private([3; 32]).public()),
        psk: None,
        ephemeral: None,
    })
    .unwrap();
    let mut responder = Handshake::new(Config {
        pattern: NoisePattern::Ik,
        initiator: false,
        static_key: responder_key,
        prologue: vec![],
        remote_static: None,
        psk: None,
        ephemeral: None,
    })
    .unwrap();
    let first = initiator.write_message(&[]).unwrap();
    assert_eq!(
        responder.read_message(&first),
        Err(NoiseError::InvalidMessage)
    );
}
