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
        [&[8, 0x82, 0], &original[2..]].concat(),
        [original.as_slice(), &[0x80]].concat(),
        [&[10, 1, 2], &original[2..]].concat(),
    ];
    for v in variants {
        assert!(guest::decode_payload(&v).is_err());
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
