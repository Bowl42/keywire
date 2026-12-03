use keywire::{guest, identity::Domain};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    name: String,
    network: String,
    now_ms: i64,
    token: String,
    accepted: bool,
}

#[test]
fn token_vectors() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    for c in cases {
        let network = hex::decode(c.network).unwrap().try_into().unwrap();
        let token = hex::decode(c.token).unwrap();
        assert_eq!(
            guest::verify_token(&token, network, c.now_ms, &Domain::default()).is_ok(),
            c.accepted,
            "{}",
            c.name
        );
    }
}

#[test]
fn valid_invite_and_share_report_kind_and_owner_key() {
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let mut owner = None;
    for (name, kind) in [("invite", 1), ("share", 2)] {
        let c = cases.iter().find(|c| c.name == name).unwrap();
        let network = hex::decode(&c.network).unwrap().try_into().unwrap();
        let token = guest::verify_token(
            &hex::decode(&c.token).unwrap(),
            network,
            c.now_ms,
            &Domain::default(),
        )
        .unwrap();
        assert_eq!(token.payload.kind, kind);
        assert_ne!(token.node_key, [0; 32]);
        if let Some(expected) = owner {
            assert_eq!(token.node_key, expected);
        } else {
            owner = Some(token.node_key);
        }
    }
}

#[test]
fn signing_and_canonical_refusals() {
    use keywire::{
        identity::Signer,
        proto::{self, v1},
    };
    use prost::Message;
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let c = cases.iter().find(|c| c.name == "share").unwrap();
    let network = hex::decode(&c.network).unwrap().try_into().unwrap();
    let wire: v1::Token = proto::decode(&hex::decode(&c.token).unwrap()).unwrap();
    let payload = guest::decode_payload(&wire.envelope[97..]).unwrap();
    let node_key = guest::verify_wire_token(&wire, network, c.now_ms, &Domain::default())
        .unwrap()
        .node_key;
    let mut seed = [0; 32];
    seed[0] = 10;
    let signer = Signer::from_seed(&seed);
    let chain: Vec<Vec<u8>> = wire.chain.iter().map(|r| r.to_vec()).collect();
    let signed = guest::sign_token(
        &payload,
        network,
        c.now_ms,
        &Domain::default(),
        &signer,
        &chain,
        node_key,
    )
    .unwrap();
    assert_eq!(signed, hex::decode(&c.token).unwrap());
    assert!(
        guest::sign_token(
            &payload,
            network,
            c.now_ms,
            &Domain::default(),
            &signer,
            &chain,
            [0; 32]
        )
        .is_err()
    );
    let original = payload.encode_to_vec();
    let variants = [
        [original.as_slice(), &[0x48, 1]].concat(),
        [original.as_slice(), &[0x40, 0]].concat(),
        [original.as_slice(), &[0x40, 2]].concat(),
        [original.as_slice(), &[0x40, 1, 0x40, 1]].concat(),
        [original.as_slice(), &[0x40, 0x81, 0]].concat(),
        [original.as_slice(), &[0x08, 2]].concat(),
        [&[0x88, 0], &original[1..]].concat(),
        [&[8, 0x82, 0x80, 0x80, 0x80, 0x10], &original[2..]].concat(),
        [&[8, 0x82, 0], &original[2..]].concat(),
        [original.as_slice(), &[0x80]].concat(),
        [&[10, 1, 2], &original[2..]].concat(),
        [&original[..20], &[0x22, 0], &original[20..]].concat(),
    ];
    for v in variants {
        assert!(guest::decode_payload(&v).is_err());
        // Sign the ambiguous encoding so refusal cannot be attributed to a
        // bad signature: the verifier must enforce canonical encoding itself.
        let mut message = Vec::new();
        message.extend_from_slice(Domain::default().as_str().as_bytes());
        message.extend_from_slice(keywire::identity::TOKEN_DOMAIN.as_bytes());
        message.extend_from_slice(&[0, 1]);
        message.extend_from_slice(&network);
        message.extend_from_slice(&v);
        let mut envelope = wire.envelope[..33].to_vec();
        envelope.extend_from_slice(&signer.sign(&message));
        envelope.extend_from_slice(&v);
        let mut modified = wire.clone();
        modified.envelope = envelope.into();
        assert!(
            guest::verify_wire_token(&modified, network, c.now_ms, &Domain::default()).is_err()
        );
    }
    for i in 0..wire.envelope.len() {
        let mut modified = wire.clone();
        let mut envelope = modified.envelope.to_vec();
        envelope[i] ^= 1;
        modified.envelope = envelope.into();
        assert!(
            guest::verify_wire_token(&modified, network, c.now_ms, &Domain::default()).is_err(),
            "byte {i}"
        );
    }
    let mut large = payload.clone();
    large.grant = vec![0; 4097].into();
    assert!(
        guest::sign_token(
            &large,
            network,
            c.now_ms,
            &Domain::default(),
            &signer,
            &chain,
            node_key,
        )
        .is_err()
    );
    let wrong = Signer::from_seed(&[77; 32]);
    assert!(
        guest::sign_token(
            &payload,
            network,
            c.now_ms,
            &Domain::default(),
            &wrong,
            &chain,
            node_key,
        )
        .is_err()
    );
}

#[test]
fn verifier_refuses_signed_invalid_fields_and_credentials() {
    use keywire::{
        identity::Signer,
        proto::{self, v1},
    };
    use prost::Message;

    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let mut seed = [0; 32];
    seed[0] = 10;
    let signer = Signer::from_seed(&seed);
    for name in ["invite", "share"] {
        let case = cases.iter().find(|case| case.name == name).unwrap();
        let network: [u8; 32] = hex::decode(&case.network).unwrap().try_into().unwrap();
        let wire: v1::Token = proto::decode(&hex::decode(&case.token).unwrap()).unwrap();
        let payload = guest::decode_payload(&wire.envelope[97..]).unwrap();
        let signed = |payload: &v1::TokenPayload| {
            let encoded = payload.encode_to_vec();
            let mut message = Vec::new();
            message.extend_from_slice(Domain::default().as_str().as_bytes());
            message.extend_from_slice(keywire::identity::TOKEN_DOMAIN.as_bytes());
            message.extend_from_slice(&[0, 1]);
            message.extend_from_slice(&network);
            message.extend_from_slice(&encoded);
            let mut envelope = wire.envelope[..33].to_vec();
            envelope.extend_from_slice(&signer.sign(&message));
            envelope.extend_from_slice(&encoded);
            let mut result = wire.clone();
            result.envelope = envelope.into();
            result
        };
        let mut variants = Vec::new();
        let mut add = |mutate: &dyn Fn(&mut v1::TokenPayload)| {
            let mut value = payload.clone();
            mutate(&mut value);
            variants.push(value);
        };
        add(&|p| p.kind = 0);
        add(&|p| p.node_id = vec![].into());
        add(&|p| p.node_id = vec![0; 16].into());
        add(&|p| p.node_id = vec![1; 15].into());
        add(&|p| p.share_id = vec![].into());
        add(&|p| p.share_id = vec![1; 15].into());
        add(&|p| p.grant = vec![].into());
        add(&|p| p.grant = vec![1; 4097].into());
        add(&|p| p.expires_ms = case.now_ms);
        add(&|p| p.expires_ms = -1);
        if name == "invite" {
            add(&|p| p.anonymous = true);
            add(&|p| p.expires_ms = 0);
            add(&|p| p.invite_key = vec![].into());
            add(&|p| p.invite_key = vec![0; 32].into());
            add(&|p| p.grantee = vec![1; 32].into());
            add(&|p| p.expires_ms = case.now_ms + 48 * 60 * 60 * 1000);
        } else {
            add(&|p| p.grantee = vec![].into());
            add(&|p| p.grantee = vec![1; 31].into());
            add(&|p| p.invite_key = vec![1; 32].into());
        }
        for (index, value) in variants.iter().enumerate() {
            assert!(
                guest::verify_wire_token(&signed(value), network, case.now_ms, &Domain::default())
                    .is_err(),
                "{name} variant {index}"
            );
        }
        for index in 0..wire.envelope.len() {
            let mut modified = wire.clone();
            let mut envelope = modified.envelope.to_vec();
            envelope[index] ^= 1;
            modified.envelope = envelope.into();
            assert!(
                guest::verify_wire_token(&modified, network, case.now_ms, &Domain::default())
                    .is_err(),
                "{name} byte {index}"
            );
        }
        for chain in [vec![], vec![Default::default(); 17]] {
            let mut modified = wire.clone();
            modified.chain = chain;
            assert!(
                guest::verify_wire_token(&modified, network, case.now_ms, &Domain::default())
                    .is_err()
            );
        }
        for envelope in [vec![1], vec![0; 8193]] {
            let mut modified = wire.clone();
            modified.envelope = envelope.into();
            assert!(
                guest::verify_wire_token(&modified, network, case.now_ms, &Domain::default())
                    .is_err()
            );
        }
        assert!(guest::verify_wire_token(&wire, [0; 32], case.now_ms, &Domain::default()).is_err());
        let foreign = Signer::from_seed(&[77; 32]);
        let encoded = payload.encode_to_vec();
        let mut message = Vec::new();
        message.extend_from_slice(Domain::default().as_str().as_bytes());
        message.extend_from_slice(keywire::identity::TOKEN_DOMAIN.as_bytes());
        message.extend_from_slice(&[0, 1]);
        message.extend_from_slice(&network);
        message.extend_from_slice(&encoded);
        let mut envelope = vec![1];
        envelope.extend_from_slice(&foreign.public());
        envelope.extend_from_slice(&foreign.sign(&message));
        envelope.extend_from_slice(&encoded);
        let mut modified = wire.clone();
        modified.envelope = envelope.into();
        assert!(
            guest::verify_wire_token(&modified, network, case.now_ms, &Domain::default()).is_err()
        );
    }
}

#[test]
fn removed_owner_cannot_authenticate_an_existing_token() {
    use keywire::{
        identity::{Keypair, Signer},
        proto::{self, v1},
        roster::{record, state::State},
    };
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let case = cases.iter().find(|case| case.name == "share").unwrap();
    let network: [u8; 32] = hex::decode(&case.network).unwrap().try_into().unwrap();
    let wire: v1::Token = proto::decode(&hex::decode(&case.token).unwrap()).unwrap();
    let mut seed = [0; 32];
    seed[0] = 10;
    let root = Signer::from_seed(&seed);
    let child = Signer::from_seed(&[78; 32]);
    let child_noise = Keypair::from_private([79; 32]).public();
    let mut state = State::new(network, "keywire").unwrap();
    let initial: Vec<Vec<u8>> = wire.chain.iter().map(|r| r.to_vec()).collect();
    assert!(
        state
            .apply(&initial, case.now_ms)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let add = record::sign(
        &root,
        &network,
        &v1::RecordPayload {
            kind: 3,
            seq: case.now_ms as u64 + 1,
            subject_noise_key: child_noise.to_vec().into(),
            subject_signing_key: child.public().to_vec().into(),
            node_id: vec![78; 16].into(),
            name: "Child".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[add], case.now_ms).unwrap().results[0].accepted);
    let mut payload = guest::decode_payload(&wire.envelope[97..]).unwrap();
    payload.node_id = vec![78; 16].into();
    let encoded = guest::sign_token(
        &payload,
        network,
        case.now_ms,
        &Domain::default(),
        &child,
        &state.records(),
        child_noise,
    )
    .unwrap();
    let mut child_token: v1::Token = proto::decode(&encoded).unwrap();
    let remove = record::sign(
        &root,
        &network,
        &v1::RecordPayload {
            kind: 4,
            seq: case.now_ms as u64 + 2,
            subject_signing_key: child.public().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[remove], case.now_ms).unwrap().results[0].accepted);
    child_token.chain = state.records().into_iter().map(Into::into).collect();
    assert!(
        guest::verify_wire_token(&child_token, network, case.now_ms, &Domain::default()).is_err()
    );
}

#[test]
fn token_signing_enforces_lifetime_and_owner_authority() {
    use keywire::{
        identity::Signer,
        proto::{self, v1},
    };
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/tokens.json")).unwrap();
    let mut seed = [0; 32];
    seed[0] = 10;
    let signer = Signer::from_seed(&seed);
    for name in ["invite", "share"] {
        let case = cases.iter().find(|case| case.name == name).unwrap();
        let network: [u8; 32] = hex::decode(&case.network).unwrap().try_into().unwrap();
        let wire: v1::Token = proto::decode(&hex::decode(&case.token).unwrap()).unwrap();
        let mut payload = guest::decode_payload(&wire.envelope[97..]).unwrap();
        let node = guest::verify_wire_token(&wire, network, case.now_ms, &Domain::default())
            .unwrap()
            .node_key;
        let chain: Vec<Vec<u8>> = wire.chain.iter().map(|r| r.to_vec()).collect();
        for expiry in if name == "invite" {
            vec![0, case.now_ms - 60_000, case.now_ms + 25 * 3_600_000]
        } else {
            vec![case.now_ms - 60_000]
        } {
            payload.expires_ms = expiry;
            assert!(
                guest::sign_token(
                    &payload,
                    network,
                    case.now_ms,
                    &Domain::default(),
                    &signer,
                    &chain,
                    node
                )
                .is_err()
            );
        }
        for expiry in if name == "invite" {
            vec![case.now_ms + 3_600_000]
        } else {
            vec![0, case.now_ms + 3_600_000]
        } {
            payload.expires_ms = expiry;
            let encoded = guest::sign_token(
                &payload,
                network,
                case.now_ms,
                &Domain::default(),
                &signer,
                &chain,
                node,
            )
            .unwrap();
            assert_eq!(
                guest::verify_token(&encoded, network, case.now_ms, &Domain::default())
                    .unwrap()
                    .payload
                    .expires_ms,
                expiry
            );
        }
        let foreign = Signer::from_seed(&[77; 32]);
        assert!(
            guest::sign_token(
                &payload,
                network,
                case.now_ms,
                &Domain::default(),
                &foreign,
                &chain,
                node
            )
            .is_err()
        );
    }
}
