use keywire::{
    identity::Signer,
    pairing::{decode_request, encode_request},
    proto::v1::{PairRequest, RosterSummary},
    roster::{decode_records, decode_summary, encode_frame, encode_records},
    urls::{relay_network_url, relay_url_network},
};

#[test]
fn pair_request_seed_round_trips_and_refuses_invalid_encodings() {
    let signer = Signer::from_seed(&[1; 32]);
    let requests = [
        PairRequest {
            kind: 1,
            name: "Phone".into(),
            data: b"open sesame".to_vec().into(),
            ..Default::default()
        },
        PairRequest {
            kind: 2,
            name: "Studio".into(),
            signing_key: signer.public().to_vec().into(),
            signing_proof: vec![0; 64].into(),
            ..Default::default()
        },
        PairRequest {
            kind: 2,
            name: "Studio".into(),
            signing_key: signer.public().to_vec().into(),
            signing_proof: vec![0; 64].into(),
            data: vec![0, 1, 2].into(),
            ..Default::default()
        },
    ];
    for request in requests {
        let wire = encode_request(&request).unwrap();
        let decoded = decode_request(&wire).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(encode_request(&decoded).unwrap(), wire);
        let mut with_unknown = wire.clone();
        with_unknown.extend_from_slice(&[0x98, 0x06, 0x01]);
        assert_eq!(decode_request(&with_unknown).unwrap(), request);
        let mut duplicate_kind = vec![0x08, 0x01];
        duplicate_kind.extend_from_slice(&wire);
        assert!(decode_request(&duplicate_kind).is_err());
        assert!(decode_request(&wire[..wire.len() - 1]).is_err());
    }
    assert!(decode_request(&[0x08, 0x01, 0x12, 0xff, 0xff, 0xff, 0xff, 0x0f]).is_err());
}

#[test]
fn roster_frame_fuzz_seeds_enforce_bounds() {
    let summary = encode_frame(&RosterSummary::default()).unwrap();
    let records = encode_records(&[vec![1, 2, 3]]).unwrap();
    let mut wire = summary.clone();
    wire.extend_from_slice(&records);
    let (_, consumed) = decode_summary(&wire).unwrap();
    assert_eq!(consumed, summary.len());
    let (decoded, used) = decode_records(&wire[consumed..]).unwrap();
    assert_eq!(decoded, [vec![1, 2, 3]]);
    assert_eq!(used, records.len());
    assert!(decode_summary(&[0xff; 4]).is_err());
    assert!(decode_records(&[0xff; 4]).is_err());
    let (_, consumed) = decode_summary(&[0; 4]).unwrap();
    assert_eq!(consumed, 4);
    assert!(decode_records(&[]).is_err());
}

#[test]
fn relay_path_fuzz_seeds_bind_the_network() {
    let id = [0xab; 32];
    let lower = format!("/{}", hex::encode(id));
    let upper = format!("/relay/{}", hex::encode_upper(id));
    assert_eq!(relay_url_network(&lower), Some(id));
    assert_eq!(relay_url_network(&upper), None);
    let text = hex::encode(id);
    assert_eq!(relay_url_network(&format!("/relay/{text}")), Some(id));
    for path in [
        format!("/{text}/"),
        format!("/{}", &text[..62]),
        format!("/{text}00"),
        format!("/relay/{text}?x"),
        format!("/{}", "g".repeat(64)),
        format!("/{}{}", "AB".repeat(16), &text[32..]),
    ] {
        assert_eq!(relay_url_network(&path), None, "{path}");
    }
    let url = relay_network_url("wss://relay.example/", &id).unwrap();
    assert_eq!(relay_url_network(&url), Some(id));
    assert!(url.ends_with(&lower));
}

// These are the encrypted IK inputs from Go's FuzzAcceptCredentials. The
// first has a record for the authenticated initiator; the other two contain
// no usable credentials, even though all three are valid Noise messages.
#[tokio::test]
async fn encrypted_credential_fuzz_seeds_only_admit_the_authenticated_peer() {
    use keywire::{
        connection::{self, HandshakeConfig},
        identity::Keypair,
        mux,
        noise::{self, Handshake, NoisePattern, Pattern},
        path::{FramedStream, Path},
        proto::v1::RecordPayload,
        roster::{network_id, record, state::State},
    };
    use std::time::Duration;

    let signer = Signer::from_seed(&[9; 32]);
    let initiator = Keypair::from_private([7; 32]);
    let responder = Keypair::from_private([8; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let now = 1_700_000_000_000_i64;
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: responder.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            node_id: vec![1; 16].into(),
            name: "owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: initiator.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let cfg = HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair: responder.clone(),
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    use prost::Message;
    let valid = noise::encode_credentials(&[&grant], 0, &[], &[]).unwrap();
    let mut forged = grant.clone();
    forged[33] ^= 1;
    let forged = noise::encode_credentials(&[&forged], 0, &[], &[]).unwrap();
    let foreign = record::sign(
        &signer,
        &[42; 32],
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: initiator.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let foreign = noise::encode_credentials(&[&foreign], 0, &[], &[]).unwrap();
    let oversized = keywire::proto::v1::Credentials {
        records: vec![grant.clone().into(); 17],
        ..Default::default()
    }
    .encode_to_vec();
    for (name, payload, known, expected) in [
        ("valid", valid, false, true),
        ("unknown empty", vec![], false, false),
        ("known empty", vec![], true, true),
        ("known forged record", forged.clone(), true, true),
        ("forged", forged, false, false),
        ("other network", foreign, false, false),
        ("seventeen records", oversized.clone(), false, false),
        ("known seventeen records", oversized, true, false),
        ("malformed", vec![0xff], false, false),
        ("empty record", vec![0x0a, 0], false, false),
    ] {
        let (left, right) = tokio::io::duplex(131_080);
        let path = FramedStream::new(left);
        let mut roster = State::new(network, "keywire").unwrap();
        roster.apply(std::slice::from_ref(&genesis), now).unwrap();
        if known {
            roster.apply(std::slice::from_ref(&grant), now).unwrap();
        }
        let mut admission = connection::RosterAdmission {
            roster: &mut roster,
            now_ms: now,
        };
        let mut handshake = Handshake::new(noise::Config {
            pattern: NoisePattern::Ik,
            initiator: true,
            static_key: initiator.clone(),
            prologue: noise::prologue(Pattern::Ik, &cfg.network, &cfg.app).unwrap(),
            remote_static: Some(responder.public),
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        let first = handshake.write_message(&payload).unwrap();
        let wire = noise::first_message(Pattern::Ik, &cfg.network, &first).unwrap();
        let dial = async {
            path.send(&wire).await.unwrap();
            let mut reply = vec![0; noise::MAX_MESSAGE];
            match path.receive(&mut reply).await {
                Ok(n) => handshake.read_message(&reply[..n]).is_ok(),
                Err(_) => false,
            }
        };
        let (answered, accepted) = tokio::join!(
            dial,
            connection::accept(
                FramedStream::new(right),
                &cfg,
                &mut admission,
                mux::Config::default()
            )
        );
        assert_eq!(answered, expected, "{name}");
        assert_eq!(accepted.is_ok(), expected, "{name}");
        assert_eq!(
            roster.admit(&initiator.public, now).is_some(),
            expected || known,
            "{name}"
        );
        assert!(roster.admit(&[42; 32], now).is_none());
        if let Ok(conn) = accepted {
            assert_eq!(conn.peer_key(), initiator.public);
            conn.close();
        }
    }
}

#[tokio::test]
async fn encrypted_relay_hello_fuzz_seeds_respect_authenticated_identity() {
    use keywire::{
        identity::{Domain, Keypair},
        noise::{self, Handshake, NoisePattern, Pattern},
        path::{FramedStream, Path},
        proto::v1::{GuestHello, RecordPayload, RelayHello},
        relay::{self, admission::Admission},
        roster::{network_id, record, state::Role},
    };
    use prost::Message;
    use std::time::Duration;

    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([8; 32]);
    let client = Keypair::from_private([9; 32]);
    let now = 1_700_000_000_000_i64;
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            node_id: vec![7; 16].into(),
            name: "owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: client.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let hellos = [
        RelayHello {
            records: vec![genesis.into(), member.into()],
            ..Default::default()
        },
        RelayHello {
            pair_node: vec![0; 16].into(),
            knock: true,
            ..Default::default()
        },
        RelayHello {
            guest: Some(GuestHello::default()),
            ..Default::default()
        },
    ];
    for (index, hello) in hellos.into_iter().enumerate() {
        let payload = hello.encode_to_vec();
        let (left, right) = tokio::io::duplex(131_080);
        let dial_path = FramedStream::new(left);
        let accept_path = FramedStream::new(right);
        let mut dial = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: true,
            static_key: client.clone(),
            prologue: noise::relay_prologue(&network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        let dialer = async {
            let first = dial.write_message(&[]).unwrap();
            dial_path
                .send(&noise::first_message(Pattern::Relay, &network, &first).unwrap())
                .await
                .unwrap();
            let mut buffer = vec![0; noise::MAX_MESSAGE];
            let n = dial_path.receive(&mut buffer).await.unwrap();
            assert!(dial.read_message(&buffer[..n]).unwrap().is_empty());
            dial_path
                .send(&dial.write_message(&payload).unwrap())
                .await
                .unwrap();
        };
        let (_, incoming) = tokio::join!(
            dialer,
            relay::accept(&accept_path, network, owner.clone(), Duration::from_secs(2))
        );
        let incoming = incoming.unwrap();
        let peer = incoming.handshake.remote_static().unwrap();
        assert_eq!(peer, client.public);
        let admitted = relay::admission::verify(
            &incoming.hello,
            network,
            peer,
            &incoming.binding,
            now,
            &Domain::default(),
        );
        match index {
            0 => {
                assert!(matches!(
                    admitted,
                    Ok(Admission::Device {
                        role: Role::Member,
                        ..
                    })
                ));
                assert!(
                    relay::admission::verify(
                        &incoming.hello,
                        network,
                        owner.public,
                        &incoming.binding,
                        now,
                        &Domain::default(),
                    )
                    .is_ok()
                );
                assert!(
                    relay::admission::verify(
                        &incoming.hello,
                        network,
                        [42; 32],
                        &incoming.binding,
                        now,
                        &Domain::default(),
                    )
                    .is_err()
                );
            }
            1 => assert!(
                matches!(admitted, Ok(Admission::Pairing { node, knock: true }) if node == [0; 16])
            ),
            _ => assert!(admitted.is_err()),
        }
    }
}
