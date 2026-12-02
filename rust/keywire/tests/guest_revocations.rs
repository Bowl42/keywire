use keywire::{
    guest,
    roster::state::{Role, State},
};
use serde::Deserialize;
#[derive(Deserialize)]
struct Vectors {
    sets: Vec<Set>,
    merges: Vec<Merge>,
}
#[derive(Deserialize)]
struct Set {
    name: String,
    network: String,
    now_ms: i64,
    records: Vec<String>,
    revocations: Vec<String>,
    batches: Vec<String>,
}
#[derive(Deserialize)]
struct Merge {
    name: String,
    network: String,
    now_ms: i64,
    guest_roster: Vec<String>,
    message: String,
    accepted: bool,
    credentials: Vec<String>,
    remote_static: String,
    admitted: bool,
}
fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn records(v: &[String]) -> Vec<Vec<u8>> {
    v.iter().map(|s| bytes(s)).collect()
}
#[test]
fn revocation_vectors() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/guest/revocations.json"
    ))
    .unwrap();
    for v in vectors.sets {
        let network = bytes(&v.network).try_into().unwrap();
        let (state, _) =
            State::restore(network, "keywire", &records(&v.records), v.now_ms).unwrap();
        let set = state.revocations();
        assert_eq!(set, records(&v.revocations), "{}", v.name);
        let frames = guest::revocation_frames(&set).unwrap();
        assert_eq!(
            frames.iter().map(|f| f[4..].to_vec()).collect::<Vec<_>>(),
            records(&v.batches),
            "{}",
            v.name
        );
    }
    for v in vectors.merges {
        let network = bytes(&v.network).try_into().unwrap();
        let (state, _) =
            State::restore_revocations(network, "keywire", &records(&v.guest_roster), v.now_ms)
                .unwrap();
        let msg = bytes(&v.message);
        let mut frame = (msg.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&msg);
        let result = guest::decode_revocations(&frame)
            .and_then(|(r, _)| guest::merge_revocations(&state, &r, v.now_ms));
        assert_eq!(result.is_ok(), v.accepted, "{}", v.name);
        let mut state = result.map(|r| r.0).unwrap_or(state);
        let credentials = records(&v.credentials);
        let merged = state
            .apply(&credentials, v.now_ms)
            .is_ok_and(|r| r.results.iter().all(|r| r.accepted));
        let key = bytes(&v.remote_static).try_into().unwrap();
        let admitted = merged
            && matches!(state.admit(&key, v.now_ms), Some((Role::Member, _)))
            && state
                .members(v.now_ms)
                .iter()
                .any(|m| m.noise_key == key && m.expires_ms > v.now_ms as u64);
        assert_eq!(admitted, v.admitted, "{}", v.name);
    }
}
