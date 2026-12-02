use keywire::identity::{self, Domain};
use serde_json::Value;
#[test]
fn shared_identity_vectors() {
    let names: Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/names.json")).unwrap();
    for (group, expected) in [("valid", true), ("invalid", false)] {
        for case in names[group].as_array().unwrap() {
            let b = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            assert_eq!(identity::valid_name(&b), expected, "{case}");
        }
    }
    let ids: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/network_id.json"
    ))
    .unwrap();
    for k in ids["keys"].as_array().unwrap() {
        let seed: [u8; 32] = hex::decode(k["seed"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let signer = identity::Signer::from_seed(&seed);
        assert_eq!(hex::encode(signer.public()), k["pub"].as_str().unwrap());
        assert!(identity::verify_signature(
            &signer.public(),
            b"test",
            &signer.sign(b"test")
        ));
    }
    for case in ids["cases"].as_array().unwrap() {
        let key: [u8; 32] = hex::decode(case["genesis_pub"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            hex::encode(Domain::default().network_id(&key)),
            case["network_id"].as_str().unwrap()
        );
    }
}

#[test]
fn domain_app_and_keys() {
    for s in ["", "a b", "a\0b", "é", &"x".repeat(65)] {
        assert!(Domain::new(s).is_err());
    }
    for s in ["keywire", "Example.v1", "!~"] {
        assert!(Domain::new(s).is_ok());
    }
    for s in ["app", "example.chat", "x-1_2"] {
        assert!(identity::valid_app(s));
    }
    for s in ["", "A", "a b", "é", &"x".repeat(65)] {
        assert!(!identity::valid_app(s));
    }
    let kp = identity::Keypair::generate().unwrap();
    assert!(kp.valid());
    let mut bad = identity::Keypair::from_private(*kp.private());
    bad.public[0] ^= 1;
    assert!(!bad.valid());
    assert_ne!(identity::generate_node_id().unwrap(), [0; 16]);
    let seed = [42; 32];
    let key = identity::signing_public_key(&seed);
    assert!(identity::valid_signing_key(&key));
    use ed25519_dalek::Signer;
    let signature = ed25519_dalek::SigningKey::from_bytes(&seed)
        .sign(b"message")
        .to_bytes();
    assert!(identity::verify_signature(&key, b"message", &signature));
    assert!(!identity::verify_signature(&key, b"other", &signature));
}

#[test]
fn signing_key_refusals() {
    for s in [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ] {
        let mut key: [u8; 32] = hex::decode(s).unwrap().try_into().unwrap();
        assert!(!identity::valid_signing_key(&key));
        key[31] |= 0x80;
        assert!(!identity::valid_signing_key(&key));
    }
    for delta in 0..19 {
        for sign in [0, 0x80] {
            let mut key = [0xff; 32];
            key[0] = 0xed + delta;
            key[31] = 0x7f | sign;
            assert!(!identity::valid_signing_key(&key));
        }
    }
}

#[test]
fn x25519_exchange_and_low_order() {
    let secret: [u8; 32] =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap()
            .try_into()
            .unwrap();
    let peer: [u8; 32] =
        hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
            .unwrap()
            .try_into()
            .unwrap();
    let key = identity::Keypair::from_private(secret);
    assert_eq!(
        hex::encode(key.public),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        hex::encode(key.shared_secret(&peer).unwrap()),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    assert!(key.shared_secret(&[0; 32]).is_err());
    assert!(!identity::valid_subject_key(&[0; 32]));
    assert!(!identity::valid_node_id(&[0; 16]));
    assert!(identity::valid_subject_key(&key.public));
    assert!(identity::valid_node_id(&[1; 16]));
}

#[test]
fn custom_domain_separates_network_ids() {
    let key = [0; 32];
    let custom = Domain::new("example.domain").unwrap();
    assert_eq!(
        hex::encode(custom.network_id(&key)),
        "9fc31dd359b4cf027b9f7c07a25898734f0dd428043f76ba16b8ba9970e6760d"
    );
    assert_ne!(custom.network_id(&key), Domain::default().network_id(&key));
    assert!(identity::Signer::generate().is_ok());
}

#[test]
fn secret_keypair_and_identifier_text() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<identity::Keypair>();
    let secret = [42; 32];
    let kp = identity::Keypair::from_private(secret);
    assert_eq!(kp.private(), &secret);
    let debug = format!("{kp:?}");
    assert!(debug.contains("public"));
    assert!(!debug.contains("private"));
    assert!(!debug.contains(&format!("{secret:?}")));
    let key = [0xab; 32];
    let id = [0xcd; 16];
    assert_eq!(
        identity::parse_key_hex(&identity::key_to_hex(&key)).unwrap(),
        key
    );
    assert_eq!(
        identity::parse_node_id_hex(&identity::node_id_to_hex(&id)).unwrap(),
        id
    );
    for input in [
        "AB".repeat(32),
        "ab".repeat(31),
        "ag".repeat(32),
        "é".repeat(32),
    ] {
        assert!(identity::parse_key_hex(&input).is_err());
    }
    for input in [
        "CD".repeat(16),
        "cd".repeat(15),
        "cg".repeat(16),
        "é".repeat(16),
    ] {
        assert!(identity::parse_node_id_hex(&input).is_err());
    }
}
