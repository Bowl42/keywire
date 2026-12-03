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
        assert!(verify_confirmation(&wire(&[vec![1]]), 0, &expected, &verifier).is_err());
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

#[test]
fn member_credentials_must_carry_exactly_the_stated_signing_key() {
    use keywire::{
        identity::{Domain, Keypair, Signer},
        roster::record,
    };
    let owner = Signer::from_seed(&[9; 32]);
    let subject_signer = Signer::from_seed(&[46; 32]);
    let other_signer = Signer::from_seed(&[45; 32]);
    let owner_noise = Keypair::from_private([1; 32]);
    let device = Keypair::from_private([2; 32]);
    let network = Domain::default().network_id(&owner.public());
    let now = 1_800_000_000_000;
    let genesis = record::sign(
        &owner,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_noise.public.to_vec().into(),
            subject_signing_key: owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let verifier = RosterVerifier {
        network,
        domain: "keywire",
        now_ms: now,
    };
    for carries_key in [false, true] {
        let member = record::sign(
            &owner,
            &network,
            &RecordPayload {
                kind: 1,
                seq: now as u64,
                subject_noise_key: device.public.to_vec().into(),
                subject_signing_key: if carries_key {
                    subject_signer.public().to_vec().into()
                } else {
                    Default::default()
                },
                name: "Phone".into(),
                expires_ms: (now + 3_600_000) as u64,
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let records = vec![member, genesis.clone()];
        for expected_key in [
            None,
            Some(subject_signer.public()),
            Some(other_signer.public()),
            Some([0; 32]),
        ] {
            let expected = ExpectedGrant {
                noise_key: device.public,
                kind: PairKind::Device,
                signing_key: expected_key,
            };
            let accepted = verify_confirmation(&wire(&records), 0, &expected, &verifier).is_ok();
            assert_eq!(
                accepted,
                expected_key == carries_key.then(|| subject_signer.public()),
                "carried {carries_key}, expected {expected_key:?}"
            );
        }
    }
}
