use keywire::roster::state::{Role, State};
use serde_json::Value;
use sha2::{Digest, Sha256};
fn bytes32(s: &str) -> [u8; 32] {
    hex::decode(s).unwrap().try_into().unwrap()
}
#[test]
fn merge_vectors() {
    let v: Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/merge.json")).unwrap();
    let network = bytes32(v["network_id"].as_str().unwrap());
    for scenario in v["scenarios"].as_array().unwrap() {
        let mut state = State::new(network, "keywire").unwrap();
        for step in scenario["steps"].as_array().unwrap() {
            let now = step["now"].as_i64().unwrap();
            let input: Vec<_> = step["apply"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| hex::decode(s.as_str().unwrap()).unwrap())
                .collect();
            let expected = &step["expect"];
            let got = state.apply(&input, now);
            if let Some(error) = expected["error"].as_str() {
                assert_eq!(got.unwrap_err().code(), error, "{}", scenario["name"]);
                continue;
            }
            let result = got.unwrap();
            assert_eq!(
                result.changed,
                expected["changed"].as_bool().unwrap(),
                "{}",
                scenario["name"]
            );
            for (a, b) in result
                .results
                .iter()
                .zip(expected["results"].as_array().unwrap())
            {
                assert_eq!(
                    a.accepted,
                    b["accepted"].as_bool().unwrap(),
                    "{}",
                    scenario["name"]
                );
                assert_eq!(
                    a.changed,
                    b["changed"].as_bool().unwrap_or(false),
                    "{}",
                    scenario["name"]
                );
                assert_eq!(a.code, b["code"].as_str(), "{}", scenario["name"]);
            }
            let ids: Vec<_> = state
                .records()
                .iter()
                .map(|e| hex::encode(Sha256::digest(e)))
                .collect();
            let expected_ids: Vec<_> = expected["retained"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert_eq!(ids, expected_ids, "{}", scenario["name"]);
            for a in expected["admitted"].as_array().unwrap() {
                let noise = bytes32(a["noise"].as_str().unwrap());
                let (role, name) = state.admit(&noise, now).unwrap();
                assert_eq!(
                    role,
                    if a["role"].as_u64().unwrap() == 1 {
                        Role::Member
                    } else {
                        Role::Owner
                    }
                );
                assert_eq!(name, a["name"].as_str().unwrap());
            }
            for a in expected["not_admitted"].as_array().unwrap() {
                assert!(state.admit(&bytes32(a.as_str().unwrap()), now).is_none());
            }
            assert_eq!(
                state.network_name(),
                expected["network_name"].as_str(),
                "{}",
                scenario["name"]
            );
            let owners = state.owners();
            let expected_owners = expected["owners"].as_array().unwrap();
            assert_eq!(owners.len(), expected_owners.len(), "{}", scenario["name"]);
            for (a, b) in owners.iter().zip(expected_owners) {
                assert_eq!(hex::encode(a.signing_key), b["signing"].as_str().unwrap());
                assert_eq!(hex::encode(a.noise_key), b["noise"].as_str().unwrap());
                assert_eq!(hex::encode(a.node_id), b["node_id"].as_str().unwrap());
                assert_eq!(a.name, b["name"].as_str().unwrap());
                let endpoints: Vec<_> = b["endpoints"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|e| e.as_str().unwrap())
                    .collect();
                assert_eq!(
                    a.endpoints.iter().map(String::as_str).collect::<Vec<_>>(),
                    endpoints
                );
                assert_eq!(a.conflict, b["conflict"].as_bool().unwrap());
            }
            let members = state.members(now);
            let expected_members = expected["members"].as_array().unwrap();
            assert_eq!(
                members.len(),
                expected_members.len(),
                "{}",
                scenario["name"]
            );
            for (a, b) in members.iter().zip(expected_members) {
                assert_eq!(hex::encode(a.noise_key), b["noise"].as_str().unwrap());
                assert_eq!(a.name, b["name"].as_str().unwrap());
                assert_eq!(a.expires_ms, b["expires"].as_u64().unwrap());
                assert_eq!(hex::encode(a.signer), b["signer"].as_str().unwrap());
                if let Some(key) = b["signing_key"].as_str() {
                    assert_eq!(hex::encode(a.signing_key), key);
                }
            }
            let digests = state.digests();
            let expected_digests = expected["digests"].as_array().unwrap();
            assert_eq!(digests.len(), expected_digests.len());
            for (a, b) in digests.iter().zip(expected_digests) {
                assert_eq!(hex::encode(a.signer), b["signer"].as_str().unwrap());
                assert_eq!(a.max_seq, b["max_seq"].as_u64().unwrap());
                assert_eq!(hex::encode(a.digest), b["digest"].as_str().unwrap());
            }
        }
    }
}

#[test]
fn credentials_vectors() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/credentials.json"
    ))
    .unwrap();
    let mut state = State::new(bytes32(v["network_id"].as_str().unwrap()), "keywire").unwrap();
    let now = v["now"].as_i64().unwrap();
    let records: Vec<_> = v["roster"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| hex::decode(s.as_str().unwrap()).unwrap())
        .collect();
    assert!(
        state
            .apply(&records, now)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    for c in v["cases"].as_array().unwrap() {
        let actual: Vec<_> = state
            .credentials(&bytes32(c["noise"].as_str().unwrap()), now)
            .iter()
            .map(hex::encode)
            .collect();
        let expected: Vec<_> = c["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        assert_eq!(actual, expected, "{}", c["name"]);
    }
}

#[test]
fn unordered_batches_converge() {
    let v: Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/merge.json")).unwrap();
    let network = bytes32(v["network_id"].as_str().unwrap());
    let scenario = v["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "sticky-revoke")
        .unwrap();
    let first = &scenario["steps"][0];
    let now = first["now"].as_i64().unwrap();
    let records: Vec<Vec<u8>> = first["apply"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
        .collect();
    let mut expected = None;
    for reverse in [false, true] {
        for offset in 0..records.len() {
            let mut batch = records.clone();
            batch.rotate_left(offset);
            if reverse {
                batch.reverse();
            }
            let mut state = State::new(network, "keywire").unwrap();
            assert!(
                state
                    .apply(&batch, now)
                    .unwrap()
                    .results
                    .iter()
                    .all(|r| r.accepted)
            );
            if let Some(ids) = &expected {
                assert_eq!(&state.records(), ids);
            } else {
                expected = Some(state.records());
            }
        }
    }
}
