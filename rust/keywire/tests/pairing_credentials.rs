//! Integration checks for pairing confirmations using the shared credential fixtures.
//! The fixture verifier below covers only the owner-add and member records present
//! in these fixtures; the full roster implementation owns general merge semantics.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use keywire::{
    noise::encode_payload,
    pairing::{
        ExpectedGrant, PairKind, PairingCredentialVerifier, RequestError, verify_confirmation,
    },
    proto::{
        self,
        v1::{PairAccepted, RecordPayload},
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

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

struct FixtureRoster {
    network: [u8; 32],
    now: u64,
}
impl PairingCredentialVerifier for FixtureRoster {
    fn verify(
        &self,
        records: &[prost::bytes::Bytes],
        expected: &ExpectedGrant,
    ) -> Result<(), RequestError> {
        let mut parsed = Vec::with_capacity(records.len());
        for record in records {
            if !(98..=1536).contains(&record.len()) || record[0] != 1 {
                return Err(RequestError);
            }
            let signer: [u8; 32] = record[1..33].try_into().map_err(|_| RequestError)?;
            let key = VerifyingKey::from_bytes(&signer).map_err(|_| RequestError)?;
            let signature = Signature::from_slice(&record[33..97]).map_err(|_| RequestError)?;
            let mut message = b"keywire roster v1\0\x01".to_vec();
            message.extend_from_slice(&self.network);
            message.extend_from_slice(&record[97..]);
            key.verify(&message, &signature).map_err(|_| RequestError)?;
            let payload: RecordPayload = proto::decode(&record[97..]).map_err(|_| RequestError)?;
            if !matches!(payload.kind, 1 | 3) {
                return Err(RequestError);
            }
            parsed.push((signer, payload));
        }
        let mut owners = Vec::<([u8; 32], usize)>::new();
        for (signer, payload) in &parsed {
            if payload.kind != 3 || payload.subject_signing_key.as_ref() != signer {
                continue;
            }
            let mut hash = Sha256::new();
            hash.update(b"keywire network v1\0");
            hash.update(signer);
            if hash.finalize().as_slice() == self.network {
                owners.push((*signer, 0));
            }
        }
        for _ in 0..8 {
            for (signer, payload) in &parsed {
                if payload.kind != 3 {
                    continue;
                }
                let Some((_, depth)) = owners.iter().find(|(key, _)| key == signer) else {
                    continue;
                };
                if *depth >= 8 {
                    continue;
                }
                let subject: [u8; 32] = payload
                    .subject_signing_key
                    .as_ref()
                    .try_into()
                    .map_err(|_| RequestError)?;
                if !owners.iter().any(|(key, _)| key == &subject) {
                    owners.push((subject, depth + 1));
                }
            }
        }
        if parsed
            .iter()
            .any(|(signer, _)| !owners.iter().any(|(key, _)| key == signer))
        {
            return Err(RequestError);
        }
        let wanted_kind = match expected.kind {
            PairKind::Device => 1,
            PairKind::Node => 3,
        };
        let granted = parsed.iter().any(|(_, payload)| {
            payload.kind == wanted_kind
                && (wanted_kind != 3
                    || owners
                        .iter()
                        .any(|(key, _)| payload.subject_signing_key.as_ref() == key))
                && payload.subject_noise_key.as_ref() == expected.noise_key
                && (wanted_kind != 1 || payload.expires_ms > self.now)
                && match expected.signing_key {
                    Some(signing) => payload.subject_signing_key.as_ref() == signing,
                    None => payload.subject_signing_key.is_empty(),
                }
        });
        if granted { Ok(()) } else { Err(RequestError) }
    }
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
    let verifier = FixtureRoster {
        network: array(&vectors.network_id),
        now: vectors.now,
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
