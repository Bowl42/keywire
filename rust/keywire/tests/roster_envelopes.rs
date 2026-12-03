use keywire::roster::record;
use serde_json::Value;

#[test]
fn envelopes() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/envelopes.json"
    ))
    .unwrap();
    let network: [u8; 32] = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let env = hex::decode(case["envelope"].as_str().unwrap()).unwrap();
        let result = record::parse(&env, &network, "keywire");
        let expect = &case["expect"];
        if ["not_owner", "genesis", "expired"].contains(&expect["code"].as_str().unwrap_or("")) {
            assert!(result.is_ok(), "{}", case["name"]);
            continue;
        }
        if expect["ok"].as_bool().unwrap() {
            let r = result.unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
            assert_eq!(
                hex::encode(r.id),
                expect["record_id"].as_str().unwrap(),
                "{}",
                case["name"]
            );
            assert_eq!(
                hex::encode(r.signer),
                expect["signer"].as_str().unwrap(),
                "{}",
                case["name"]
            );
            let p = &expect["payload"];
            assert_eq!(r.payload.kind as u64, p["kind"].as_u64().unwrap());
            assert_eq!(r.payload.seq, p["seq"].as_u64().unwrap());
            assert_eq!(
                hex::encode(&r.payload.subject_noise_key),
                p["subject_noise_key"].as_str().unwrap_or("")
            );
            assert_eq!(
                hex::encode(&r.payload.subject_signing_key),
                p["subject_signing_key"].as_str().unwrap_or("")
            );
            assert_eq!(r.payload.expires_ms, p["expires_ms"].as_u64().unwrap_or(0));
            assert_eq!(r.payload.name, p["name"].as_str().unwrap_or(""));
            assert_eq!(
                hex::encode(&r.payload.node_id),
                p["node_id"].as_str().unwrap_or("")
            );
            assert_eq!(
                hex::encode(&r.payload.meta),
                p["meta"].as_str().unwrap_or("")
            );
            assert_eq!(
                r.payload.temporary,
                p["temporary"].as_bool().unwrap_or(false)
            );
            for (actual, field) in [
                (&r.payload.endpoints, "endpoints"),
                (&r.payload.relays, "relays"),
            ] {
                let expected: Vec<&str> = p[field]
                    .as_array()
                    .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect())
                    .unwrap_or_default();
                assert_eq!(
                    actual.iter().map(String::as_str).collect::<Vec<_>>(),
                    expected
                );
            }
        } else {
            assert_eq!(
                result
                    .err()
                    .unwrap_or_else(|| panic!("accepted {}", case["name"]))
                    .code(),
                expect["code"].as_str().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

#[test]
fn envelope_state_vectors() {
    use keywire::identity::Signer as SigningKey;
    use keywire::{proto::v1::RecordPayload, roster::state::State};
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/envelopes.json"
    ))
    .unwrap();
    let network: [u8; 32] = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let seed: [u8; 32] = hex::decode(vectors["keys"][0]["seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let noise = hex::decode(vectors["keys"][0]["noise"].as_str().unwrap()).unwrap();
    let key = SigningKey::from_seed(&seed);
    let payload = RecordPayload {
        kind: 3,
        seq: 1,
        subject_noise_key: noise.into(),
        subject_signing_key: key.public().to_vec().into(),
        name: "owner".into(),
        node_id: vec![1; 16].into(),
        ..Default::default()
    };
    let genesis = record::sign(&key, &network, &payload, "keywire").unwrap();
    let now = vectors["now"].as_i64().unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let mut state = State::new(network, "keywire").unwrap();
        assert!(
            state
                .apply(std::slice::from_ref(&genesis), now)
                .unwrap()
                .results[0]
                .accepted
        );
        let env = hex::decode(case["envelope"].as_str().unwrap()).unwrap();
        let result = state.apply(&[env], now).unwrap();
        let expected = &case["expect"];
        assert_eq!(
            result.results[0].accepted,
            expected["ok"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        assert_eq!(
            result.results[0].code,
            expected["code"].as_str(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn signing_checks_payloads_and_binds_domain_and_network() {
    use keywire::identity::Signer as SigningKey;
    use keywire::proto::v1::RecordPayload;
    let key = SigningKey::from_seed(&[7; 32]);
    let network = [8; 32];
    let payload = RecordPayload {
        kind: 2,
        seq: 1,
        subject_noise_key: vec![9; 32].into(),
        ..Default::default()
    };
    let env = record::sign(&key, &network, &payload, "example.domain").unwrap();
    assert_eq!(
        record::parse(&env, &network, "example.domain")
            .unwrap()
            .payload,
        payload
    );
    assert_eq!(
        record::parse(&env, &network, "keywire").unwrap_err().code(),
        "signature"
    );
    assert_eq!(
        record::parse(&env, &[9; 32], "example.domain")
            .unwrap_err()
            .code(),
        "signature"
    );
    assert_eq!(
        record::sign(&key, &network, &RecordPayload::default(), "keywire")
            .unwrap_err()
            .code(),
        "size"
    );
    let missing = RecordPayload {
        kind: 2,
        seq: 1,
        ..Default::default()
    };
    assert_eq!(
        record::sign(&key, &network, &missing, "keywire")
            .unwrap_err()
            .code(),
        "field_missing"
    );
    let oversized = RecordPayload {
        meta: vec![3; 2000].into(),
        ..payload
    };
    assert_eq!(
        record::sign(&key, &network, &oversized, "keywire")
            .unwrap_err()
            .code(),
        "size"
    );
}

#[test]
fn all_noncanonical_signing_key_encodings_are_refused() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/envelopes.json"
    ))
    .unwrap();
    let network: [u8; 32] = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut envelope = hex::decode(vectors["cases"][0]["envelope"].as_str().unwrap()).unwrap();
    for sign in [0, 0x80] {
        for delta in 0..19u8 {
            let mut key = [0xff; 32];
            key[0] = 0xed + delta;
            key[31] = 0x7f | sign;
            envelope[1..33].copy_from_slice(&key);
            assert_eq!(
                record::parse(&envelope, &network, "keywire")
                    .unwrap_err()
                    .code(),
                "signer_key"
            );
        }
    }
}

#[test]
fn small_order_signing_keys_are_refused_for_both_sign_bits() {
    use ed25519_dalek::VerifyingKey;
    use keywire::identity::valid_signing_key;
    for encoded in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ] {
        for sign in [0, 0x80] {
            let mut key: [u8; 32] = hex::decode(encoded).unwrap().try_into().unwrap();
            key[31] |= sign;
            assert!(!valid_signing_key(&key));
            assert!(
                VerifyingKey::from_bytes(&key).unwrap().is_weak(),
                "{encoded}, sign {sign}"
            );
        }
    }
}
