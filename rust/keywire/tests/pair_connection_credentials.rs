//! Pairing credential verification with the complete roster implementation.
use keywire::{
    noise::encode_payload,
    pair_connection::RosterVerifier,
    pairing::{ExpectedGrant, PairKind, PairingCredentialVerifier, verify_confirmation},
    proto::{
        self,
        v1::{PairAccepted, RecordPayload},
    },
};
use serde::Deserialize;
#[derive(Deserialize)]
struct Vectors {
    network_id: String,
    now: u64,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    name: String,
    noise: String,
    expect: Vec<String>,
}

fn bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}
fn array(s: &str) -> [u8; 32] {
    bytes(s).try_into().unwrap()
}
fn wire(records: &[Vec<u8>]) -> Vec<u8> {
    encode_payload(&PairAccepted {
        credentials: records.iter().map(|r| r.clone().into()).collect(),
        features: 0,
    })
    .unwrap()
}
#[test]
fn signed_credential_fixtures_admit_the_expected_pairing_identity() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/roster/credentials.json"
    ))
    .unwrap();
    let verifier = RosterVerifier {
        network: array(&vectors.network_id),
        domain: "keywire",
        now_ms: vectors.now as i64,
    };
    for case in vectors.cases {
        let records: Vec<Vec<u8>> = case.expect.iter().map(|s| bytes(s)).collect();
        if records.is_empty() {
            let expected = ExpectedGrant {
                noise_key: array(&case.noise),
                kind: PairKind::Device,
                signing_key: None,
            };
            assert!(
                verify_confirmation(&wire(&records), 0, &expected, &verifier).is_err(),
                "{}",
                case.name
            );
            continue;
        }
        let target = &records[0];
        let payload: RecordPayload = proto::decode(&target[97..]).unwrap();
        let kind = if payload.kind == 3 {
            PairKind::Node
        } else {
            PairKind::Device
        };
        let signing_key = if payload.subject_signing_key.is_empty() {
            None
        } else {
            Some(payload.subject_signing_key.as_ref().try_into().unwrap())
        };
        let expected = ExpectedGrant {
            noise_key: array(&case.noise),
            kind,
            signing_key,
        };
        assert!(
            verify_confirmation(&wire(&records), 0, &expected, &verifier).is_ok(),
            "{}",
            case.name
        );
        let mut malformed = records.clone();
        malformed.push(vec![1]);
        assert!(
            verify_confirmation(&wire(&malformed), 0, &expected, &verifier).is_err(),
            "{} accepted a malformed extra record",
            case.name
        );
        let mut too_many = records.clone();
        too_many.extend((0..16).map(|_| records[0].clone()));
        let repeated = too_many.iter().cloned().map(Into::into).collect::<Vec<_>>();
        assert!(verifier.verify(&repeated, &expected).is_err());
        assert!(
            verify_confirmation(&wire(&too_many), 0, &expected, &verifier).is_err(),
            "{} accepted too many records",
            case.name
        );
        let mut reordered = records.clone();
        reordered.reverse();
        assert!(
            verify_confirmation(&wire(&reordered), 0, &expected, &verifier).is_ok(),
            "{}",
            case.name
        );
        let mut wrong = expected;
        wrong.noise_key = [0; 32];
        assert!(
            verify_confirmation(&wire(&records), 0, &wrong, &verifier).is_err(),
            "{}",
            case.name
        );
        wrong = expected;
        wrong.signing_key = Some([0; 32]);
        assert!(
            verify_confirmation(&wire(&records), 0, &wrong, &verifier).is_err(),
            "{}",
            case.name
        );
        wrong = expected;
        wrong.kind = if kind == PairKind::Node {
            PairKind::Device
        } else {
            PairKind::Node
        };
        assert!(
            verify_confirmation(&wire(&records), 0, &wrong, &verifier).is_err(),
            "{}",
            case.name
        );
        let mut tampered = records.clone();
        tampered[0][33] ^= 1;
        assert!(
            verify_confirmation(&wire(&tampered), 0, &expected, &verifier).is_err(),
            "{}",
            case.name
        );
        if records.len() > 1 {
            assert!(
                verify_confirmation(
                    &wire(&records[..records.len() - 1]),
                    0,
                    &expected,
                    &verifier
                )
                .is_err(),
                "{}",
                case.name
            );
        }
    }
}
