use keywire::roster::state::State;
use keywire::roster_sync::{apply_records, differing_records, summary};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[test]
fn merge_vectors_cover_sync_changes_and_refusals() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/merge.json")).unwrap();
    let network: [u8; 32] = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    for scenario in vectors["scenarios"].as_array().unwrap() {
        let name = scenario["name"].as_str().unwrap();
        let mut state = State::new(network, "keywire").unwrap();
        for step in scenario["steps"].as_array().unwrap() {
            let now = step["now"].as_i64().unwrap();
            let input: Vec<Vec<u8>> = step["apply"]
                .as_array()
                .unwrap()
                .iter()
                .map(|record| hex::decode(record.as_str().unwrap()).unwrap())
                .collect();
            let expected = &step["expect"];
            if input.is_empty() {
                // The sync reference does not merge an empty transfer, so it
                // does not run the ordinary merge's time-based retention.
                let before = state.records();
                assert!(!apply_records(&mut state, &input, now).unwrap(), "{name}");
                assert_eq!(state.records(), before, "{name}");
                state.apply(&[], now).unwrap();
                continue;
            }
            if expected["error"].as_str().is_some() {
                // Sync splits the ordinary merge's over-limit batch into bounded chunks.
                assert_eq!(name, "over-limit-batch");
                assert_eq!(input.len(), 513);
                assert!(input.iter().all(|record| record == &input[0]));
                let mut reference = state.clone();
                let result = reference.apply(&input[..1], now).unwrap();
                assert_eq!(
                    apply_records(&mut state, &input, now).unwrap(),
                    result.changed
                );
                assert_eq!(state.records(), reference.records(), "{name}");
                continue;
            }
            assert_eq!(
                apply_records(&mut state, &input, now).unwrap(),
                expected["changed"].as_bool().unwrap(),
                "{name}"
            );
            let actual: Vec<_> = state
                .records()
                .iter()
                .map(|record| hex::encode(Sha256::digest(record)))
                .collect();
            let retained: Vec<_> = expected["retained"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap())
                .collect();
            assert_eq!(actual, retained, "{name}");
            let local = summary(&state);
            assert!(differing_records(&state, &local).is_empty(), "{name}");
            for index in 0..local.signers.len() {
                let signer: [u8; 32] = local.signers[index].signer.as_ref().try_into().unwrap();
                let expected = state.signer_records(&signer);
                let mut missing = local.clone();
                missing.signers.remove(index);
                assert_eq!(
                    differing_records(&state, &missing),
                    expected,
                    "missing signer in {name}"
                );
                let mut different_sequence = local.clone();
                let current = different_sequence.signers[index].max_seq;
                different_sequence.signers[index].max_seq = if current == 1 { 2 } else { 1 };
                assert_eq!(
                    differing_records(&state, &different_sequence),
                    expected,
                    "sequence in {name}"
                );
                let mut different_digest = local.clone();
                let mut digest = different_digest.signers[index].digest.to_vec();
                digest[0] ^= 1;
                different_digest.signers[index].digest = digest.into();
                assert_eq!(
                    differing_records(&state, &different_digest),
                    expected,
                    "digest in {name}"
                );
            }
            let mut all = differing_records(&state, &Default::default());
            all.sort();
            let mut records = state.records();
            records.sort();
            assert_eq!(all, records, "{name}");
        }
    }
}
