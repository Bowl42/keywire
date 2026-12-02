//! testdata/vectors/proto: each valid message decodes, each refused one is
//! malformed.

use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    message: String,
    hex: String,
    why: String,
}

#[derive(Deserialize)]
struct Vectors {
    valid: Vec<Case>,
    refuse: Vec<Case>,
}

#[test]
fn proto_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/proto/messages.json"
    );
    let v: Vectors = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for c in &v.valid {
        let md = keywire::proto::descriptor(&c.message).expect(&c.message);
        let b = hex::decode(&c.hex).unwrap();
        assert!(
            keywire::proto::check(&b, &md).is_ok(),
            "valid refused: {}",
            c.why
        );
    }
    for c in &v.refuse {
        let md = keywire::proto::descriptor(&c.message).expect(&c.message);
        let b = hex::decode(&c.hex).unwrap();
        assert!(
            keywire::proto::check(&b, &md).is_err(),
            "refuse accepted: {}",
            c.why
        );
    }
    assert!(!v.valid.is_empty() && !v.refuse.is_empty());
}
