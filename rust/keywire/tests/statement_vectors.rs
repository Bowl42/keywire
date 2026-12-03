use keywire::identity::Signer as SigningKey;
use keywire::statement::Statement;
use serde::Deserialize;

#[derive(Deserialize)]
struct Vectors {
    signed: Vec<Vector>,
}
#[derive(Deserialize)]
struct Vector {
    domain: Option<String>,
    seed: String,
    network_id: String,
    purpose: String,
    data: String,
    statement: String,
    id: String,
}

#[test]
fn signed_vectors() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/statement/statements.json"
    ))
    .unwrap();
    for v in vectors.signed {
        let seed: [u8; 32] = hex::decode(v.seed).unwrap().try_into().unwrap();
        let network: [u8; 32] = hex::decode(v.network_id).unwrap().try_into().unwrap();
        let data = hex::decode(v.data).unwrap();
        let expected = hex::decode(v.statement).unwrap();
        let domain = v.domain.as_deref().unwrap_or("keywire");
        let statement = Statement::sign(
            &SigningKey::from_seed(&seed),
            &network,
            &v.purpose,
            &data,
            domain,
        )
        .unwrap();
        assert_eq!(statement.to_bytes().unwrap(), expected);
        assert_eq!(hex::encode(statement.id().unwrap()), v.id);
        assert_eq!(Statement::parse(&expected).unwrap(), statement);
        statement.check(&network, &v.purpose, domain).unwrap();
    }
}

#[test]
fn read_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/statement/statements.json"
    ))
    .unwrap();
    for v in vectors["read"].as_array().unwrap() {
        let raw = hex::decode(v["statement"].as_str().unwrap()).unwrap();
        let result = Statement::parse(&raw);
        let expect = &v["expect"];
        if expect["ok"].as_bool().unwrap() {
            let statement = result.unwrap();
            assert_eq!(
                hex::encode(statement.signer),
                expect["signer"].as_str().unwrap(),
                "{}",
                v["name"]
            );
            assert_eq!(
                statement.purpose,
                expect["purpose"].as_str().unwrap(),
                "{}",
                v["name"]
            );
            assert_eq!(
                hex::encode(statement.data),
                expect["data"].as_str().unwrap_or(""),
                "{}",
                v["name"]
            );
        } else {
            assert_eq!(
                result.unwrap_err().to_string(),
                format!("statement: {}", expect["code"].as_str().unwrap()),
                "{}",
                v["name"]
            );
        }
    }
}

#[test]
fn roster_and_proof_vectors() {
    use keywire::roster::state::{Role, State, verify_statement_proof};
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/statement/statements.json"
    ))
    .unwrap();
    let network: [u8; 32] = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    for group in ["verify", "proofs"] {
        for c in vectors[group].as_array().unwrap() {
            let domain = c["domain"].as_str().unwrap_or("keywire");
            let now = c["now"].as_i64().unwrap();
            let st =
                Statement::parse(&hex::decode(c["statement"].as_str().unwrap()).unwrap()).unwrap();
            let records: Vec<_> = c[if group == "verify" { "roster" } else { "proof" }]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| hex::decode(v.as_str().unwrap()).unwrap())
                .collect();
            let purpose = c["purpose"].as_str().unwrap();
            let result = if group == "verify" {
                let mut state = State::new(network, domain).unwrap();
                let merged = state.apply(&records, now).unwrap();
                assert!(merged.results.iter().all(|r| r.accepted), "{}", c["name"]);
                let proof: Vec<_> = state
                    .signer_proof(&st.signer, now)
                    .iter()
                    .map(hex::encode)
                    .collect();
                let expected: Vec<_> = c["signer_proof"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                assert_eq!(proof, expected, "{}", c["name"]);
                state.verify_statement(&st, purpose, now)
            } else {
                verify_statement_proof(network, domain, &st, purpose, &records, now)
            };
            let expect = &c["expect"];
            if expect["ok"].as_bool().unwrap() {
                let who = result.unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
                assert_eq!(
                    who.role,
                    if expect["role"].as_u64().unwrap() == 1 {
                        Role::Member
                    } else {
                        Role::Owner
                    }
                );
                assert_eq!(hex::encode(who.noise), expect["noise"].as_str().unwrap());
                assert_eq!(who.name, expect["name"].as_str().unwrap());
                if who.role == Role::Owner {
                    assert_eq!(hex::encode(who.node), expect["node"].as_str().unwrap());
                }
            } else {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    format!("statement: {}", expect["code"].as_str().unwrap()),
                    "{}",
                    c["name"]
                );
            }
        }
    }
}

#[test]
fn statement_signing_and_encoding_bounds() {
    use keywire::statement::{Error, MAX_DATA, MAX_PURPOSE, MAX_SIZE};
    let key = SigningKey::from_seed(&[4; 32]);
    let network = [5; 32];
    for purpose in ["", "A", "with space", "a/b"] {
        assert_eq!(
            Statement::sign(&key, &network, purpose, &[], "keywire").unwrap_err(),
            Error::Purpose
        );
    }
    assert!(
        Statement::sign(
            &key,
            &network,
            &"a".repeat(MAX_PURPOSE),
            &vec![0; MAX_DATA],
            "keywire"
        )
        .is_ok()
    );
    assert_eq!(
        Statement::sign(&key, &network, &"a".repeat(MAX_PURPOSE + 1), &[], "keywire").unwrap_err(),
        Error::Purpose
    );
    assert_eq!(
        Statement::sign(&key, &network, "a", &vec![0; MAX_DATA + 1], "keywire").unwrap_err(),
        Error::Data
    );
    let mut input = vec![1, 2];
    let mut st = Statement::sign(&key, &network, "a", &input, "keywire").unwrap();
    input[0] = 9;
    assert_eq!(st.data, [1, 2]);
    assert!(st.to_bytes().unwrap().len() <= MAX_SIZE);
    for purpose in [
        "".to_owned(),
        "A".to_owned(),
        "a".repeat(MAX_PURPOSE + 1),
        "a".repeat(256),
    ] {
        st.purpose = purpose;
        assert_eq!(st.to_bytes().unwrap_err(), Error::Purpose);
        assert_eq!(st.id().unwrap_err(), Error::Purpose);
    }
    st.purpose = "a".into();
    for size in [MAX_DATA + 1, 1 << 20] {
        st.data = vec![0; size];
        assert_eq!(st.to_bytes().unwrap_err(), Error::Data);
        assert_eq!(st.id().unwrap_err(), Error::Data);
    }
}

#[test]
fn statement_vectors_cover_each_refusal_code() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/statement/statements.json"
    ))
    .unwrap();
    let mut codes = std::collections::HashSet::new();
    for group in ["read", "verify", "proofs"] {
        for case in vectors[group].as_array().unwrap() {
            if let Some(code) = case["expect"]["code"].as_str() {
                codes.insert(code);
            }
        }
    }
    for code in [
        "size",
        "version",
        "purpose",
        "data",
        "signer_key",
        "signature",
        "proof",
        "conflict",
        "not_signer",
    ] {
        assert!(codes.contains(code), "missing {code}");
    }
}
