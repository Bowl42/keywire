use keywire::{
    guest::{
        self, GuestRosterStore, MemoryGuestRosterStore, StoreError,
        rosters::{AdmissionContext, GuestRosters, RosterError, ShareDecision, ShareGrant},
    },
    identity::Domain,
};
use serde::Deserialize;
use std::sync::{Arc, Mutex};
#[derive(Deserialize)]
struct Vectors {
    merges: Vec<Merge>,
}
#[derive(Deserialize)]
struct Merge {
    name: String,
    network: String,
    now_ms: i64,
    guest_roster: Vec<String>,
    message: String,
    accepted: bool,
    code: String,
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
fn revocation_codes_and_admission_vectors() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/guest/revocations.json"
    ))
    .unwrap();
    for v in vectors.merges {
        let id = bytes(&v.network).try_into().unwrap();
        let store = FaultStore {
            inner: Arc::new(MemoryGuestRosterStore::new(2).unwrap()),
            fail: Arc::new(Mutex::new(None)),
        };
        store.save(id, &records(&v.guest_roster)).unwrap();
        let before = store.load(id).unwrap();
        let mut mgr = GuestRosters::new(store.clone(), [0; 32], Domain::default(), 2).unwrap();
        let msg = bytes(&v.message);
        let mut frame = (msg.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&msg);
        let result = mgr.apply_frame(id, &frame, v.now_ms);
        assert_eq!(result.is_ok(), v.accepted, "{}", v.name);
        if let Err(e) = result {
            assert_eq!(e.code(), Some(v.code.as_str()), "{}", v.name);
            assert_eq!(store.load(id).unwrap(), before, "{}", v.name);
        }
        let state = mgr.snapshot(id, v.now_ms).unwrap();
        assert_eq!(
            guest::roster_admits(
                &state,
                &records(&v.credentials),
                bytes(&v.remote_static).try_into().unwrap(),
                v.now_ms
            ),
            v.admitted,
            "{}",
            v.name
        );
    }
}

#[derive(Debug, Clone)]
struct FaultStore {
    inner: Arc<MemoryGuestRosterStore>,
    fail: Arc<Mutex<Option<&'static str>>>,
}
impl GuestRosterStore for FaultStore {
    fn networks(&self) -> Result<Vec<[u8; 32]>, StoreError> {
        self.inner.networks()
    }
    fn load(&self, id: [u8; 32]) -> Result<Vec<Vec<u8>>, StoreError> {
        if *self.fail.lock().unwrap() == Some("load") {
            return Err(StoreError::Missing);
        }
        self.inner.load(id)
    }
    fn save(&self, id: [u8; 32], records: &[Vec<u8>]) -> Result<(), StoreError> {
        if *self.fail.lock().unwrap() == Some("save") {
            return Err(StoreError::Failure("injected".into()));
        }
        self.inner.save(id, records)
    }
    fn delete(&self, id: [u8; 32]) -> Result<(), StoreError> {
        if *self.fail.lock().unwrap() == Some("delete") {
            return Err(StoreError::Failure("injected".into()));
        }
        self.inner.delete(id)
    }
}
#[test]
fn save_delete_and_load_fail_closed() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/guest/revocations.json"
    ))
    .unwrap();
    let v = vectors
        .merges
        .iter()
        .find(|v| v.name == "a revoke of the device")
        .unwrap();
    let id = bytes(&v.network).try_into().unwrap();
    let inner = Arc::new(MemoryGuestRosterStore::new(4).unwrap());
    inner.save(id, &records(&v.guest_roster)).unwrap();
    let fail = Arc::new(Mutex::new(None));
    let store = FaultStore {
        inner: inner.clone(),
        fail: fail.clone(),
    };
    let mut mgr = GuestRosters::new(store, [0; 32], Domain::default(), 1).unwrap();
    let msg = bytes(&v.message);
    let mut frame = (msg.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&msg);
    let original = inner.load(id).unwrap();
    *fail.lock().unwrap() = Some("save");
    assert_eq!(
        mgr.apply_frame(id, &frame, v.now_ms).unwrap_err().code(),
        Some("save")
    );
    assert_eq!(inner.load(id).unwrap(), original);
    assert_eq!(mgr.generation(), 0);
    *fail.lock().unwrap() = Some("load");
    assert_eq!(mgr.snapshot(id, v.now_ms).unwrap_err().code(), Some("load"));
    *fail.lock().unwrap() = Some("delete");
    assert_eq!(mgr.forget(id).unwrap_err().code(), Some("delete"));
    assert_eq!(mgr.networks(), vec![id]);
    *fail.lock().unwrap() = None;
    assert!(mgr.apply_frame(id, &frame, v.now_ms).unwrap().0);
    assert!(!mgr.apply_frame(id, &frame, v.now_ms).unwrap().0);
    assert!(mgr.forget(id).unwrap());
    assert!(!mgr.forget(id).unwrap());
}

#[derive(Deserialize)]
struct Hello {
    name: String,
    serving_network: String,
    now_ms: i64,
    remote_static: String,
    guest_hello: String,
}
#[test]
fn track_restart_full_and_forget() {
    let cases: Vec<Hello> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    let c = cases.iter().find(|c| c.name == "valid-share").unwrap();
    let serving = bytes(&c.serving_network).try_into().unwrap();
    let hello = guest::decode_hello(&bytes(&c.guest_hello)).unwrap();
    let key = bytes(&c.remote_static).try_into().unwrap();
    let ctx = AdmissionContext {
        hello: &hello,
        key,
        node: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        now_ms: c.now_ms,
        anonymous_only: false,
    };
    let inner = Arc::new(MemoryGuestRosterStore::new(4).unwrap());
    let fail = Arc::new(Mutex::new(None));
    let store = FaultStore {
        inner: inner.clone(),
        fail: fail.clone(),
    };
    let mut mgr = GuestRosters::new(store.clone(), serving, Domain::default(), 1).unwrap();
    assert!(matches!(
        mgr.admit(&ctx, |_, _| ShareDecision {
            honored: false,
            value: ShareGrant {
                grant: vec![],
                expires_ms: 0
            }
        }),
        Err(RosterError::ShareEnded)
    ));
    assert!(mgr.networks().is_empty());
    *fail.lock().unwrap() = Some("save");
    assert!(matches!(
        mgr.admit(&ctx, |_, _| ShareDecision {
            honored: true,
            value: ShareGrant {
                grant: vec![],
                expires_ms: 0
            }
        }),
        Err(RosterError::Save(_))
    ));
    assert!(mgr.networks().is_empty());
    *fail.lock().unwrap() = None;
    let admission = mgr
        .admit(&ctx, |_, _| ShareDecision {
            honored: true,
            value: ShareGrant {
                grant: vec![1],
                expires_ms: c.now_ms + 10,
            },
        })
        .unwrap();
    assert_eq!(admission.expires_ms, c.now_ms + 10);
    assert_eq!(mgr.networks(), vec![admission.grantee.id]);
    let restarted = GuestRosters::new(store, serving, Domain::default(), 1).unwrap();
    assert_eq!(restarted.networks(), mgr.networks());
    assert!(mgr.forget(admission.grantee.id).unwrap());
    assert!(!mgr.readmit(&admission, &[], key, c.now_ms).unwrap());
}

#[test]
fn stored_networks_above_limit_and_missing_records() {
    let store = FaultStore {
        inner: Arc::new(MemoryGuestRosterStore::new(4).unwrap()),
        fail: Arc::new(Mutex::new(None)),
    };
    store.save([1; 32], &[]).unwrap();
    store.save([2; 32], &[]).unwrap();
    let mut mgr = GuestRosters::new(store.clone(), [0; 32], Domain::default(), 1).unwrap();
    assert_eq!(mgr.networks(), vec![[1; 32], [2; 32]]);
    store.delete([1; 32]).unwrap();
    assert_eq!(mgr.snapshot([1; 32], 0).unwrap_err().code(), Some("load"));
    assert!(mgr.forget([1; 32]).unwrap());
    assert_eq!(mgr.networks(), vec![[2; 32]]);
}

#[test]
fn statement_proofs_against_tracked_networks() {
    use keywire::statement::Statement;
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/statement/statements.json"
    ))
    .unwrap();
    let network: [u8; 32] = bytes(vectors["network_id"].as_str().unwrap())
        .try_into()
        .unwrap();
    for c in vectors["proofs"].as_array().unwrap() {
        let domain = Domain::new(c["domain"].as_str().unwrap_or("keywire")).unwrap();
        let store = MemoryGuestRosterStore::new(1).unwrap();
        store.save(network, &[]).unwrap();
        let mgr = GuestRosters::new(store, [0; 32], domain, 1).unwrap();
        let statement = Statement::parse(&bytes(c["statement"].as_str().unwrap())).unwrap();
        let proof: Vec<_> = c["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| bytes(v.as_str().unwrap()))
            .collect();
        let result = mgr.verify_statement(
            network,
            &statement,
            c["purpose"].as_str().unwrap(),
            &proof,
            c["now"].as_i64().unwrap(),
        );
        assert_eq!(
            result.is_ok(),
            c["expect"]["ok"].as_bool().unwrap(),
            "{}",
            c["name"]
        );
    }
}

#[test]
fn revocation_changes_statement_and_live_admission() {
    use keywire::identity::Signer;
    use keywire::{
        proto::v1::RecordPayload,
        roster::{network_id, record},
        statement::{self, Statement},
    };
    let now = 1_900_000_000_000i64;
    let owner = Signer::from_seed(&[41; 32]);
    let member_signer = Signer::from_seed(&[42; 32]);
    let network = network_id(&owner.public(), "keywire").unwrap();
    let key = [43; 32];
    let genesis = record::sign(
        &owner,
        &network,
        &RecordPayload {
            kind: 3,
            seq: now as u64 - 10,
            subject_noise_key: vec![1; 32].into(),
            subject_signing_key: owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = record::sign(
        &owner,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now as u64 - 9,
            subject_noise_key: key.to_vec().into(),
            subject_signing_key: member_signer.public().to_vec().into(),
            name: "member".into(),
            expires_ms: now as u64 + 100_000,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let revoke = record::sign(
        &owner,
        &network,
        &RecordPayload {
            kind: 2,
            seq: now as u64 - 8,
            subject_noise_key: key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let proof = vec![member, genesis.clone()];
    let store = MemoryGuestRosterStore::new(1).unwrap();
    store.save(network, &[genesis]).unwrap();
    let mut mgr = GuestRosters::new(store, [0; 32], Domain::default(), 1).unwrap();
    let st = Statement::sign(&member_signer, &network, "test", b"data", "keywire").unwrap();
    assert!(
        mgr.verify_statement(network, &st, "test", &proof, now)
            .is_ok()
    );
    assert!(guest::roster_admits(
        &mgr.snapshot(network, now).unwrap(),
        &proof,
        key,
        now
    ));
    assert!(mgr.apply(network, &[revoke], now).unwrap());
    assert!(!guest::roster_admits(
        &mgr.snapshot(network, now).unwrap(),
        &proof,
        key,
        now
    ));
    assert!(matches!(
        mgr.verify_statement(network, &st, "test", &proof, now),
        Err(RosterError::Statement(statement::Error::NotSigner))
    ));
    assert!(
        keywire::roster::state::verify_statement_proof(
            network, "keywire", &st, "test", &proof, now
        )
        .is_ok()
    );
    assert!(matches!(
        mgr.verify_statement([8; 32], &st, "test", &proof, now),
        Err(RosterError::Statement(statement::Error::Signature))
    ));
    mgr.forget(network).unwrap();
    assert!(matches!(
        mgr.verify_statement(network, &st, "test", &proof, now),
        Err(RosterError::Untracked)
    ));
}

#[test]
fn full_store_and_anonymous_only() {
    let cases: Vec<Hello> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    let c = cases.iter().find(|c| c.name == "valid-share").unwrap();
    let serving = bytes(&c.serving_network).try_into().unwrap();
    let hello = guest::decode_hello(&bytes(&c.guest_hello)).unwrap();
    let key = bytes(&c.remote_static).try_into().unwrap();
    let ctx = AdmissionContext {
        hello: &hello,
        key,
        node: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        now_ms: c.now_ms,
        anonymous_only: false,
    };
    let store = MemoryGuestRosterStore::new(2).unwrap();
    store.save([1; 32], &[]).unwrap();
    let mut mgr = GuestRosters::new(store, serving, Domain::default(), 1).unwrap();
    let decision = |_: &guest::Token, _: guest::Grantee| ShareDecision {
        honored: true,
        value: ShareGrant {
            grant: vec![],
            expires_ms: 0,
        },
    };
    assert!(matches!(mgr.admit(&ctx, decision), Err(RosterError::Full)));
    assert!(mgr.forget([1; 32]).unwrap());
    assert!(mgr.admit(&ctx, decision).is_ok());
    let restricted = AdmissionContext {
        anonymous_only: true,
        ..ctx
    };
    assert!(matches!(
        mgr.admit(&restricted, decision),
        Err(RosterError::Refused)
    ));
    let anonymous = keywire::proto::v1::GuestHello::default();
    let anonymous_ctx = AdmissionContext {
        hello: &anonymous,
        ..restricted
    };
    let result =
        guest::rosters::admit_anonymous(&anonymous_ctx, serving, &Domain::default(), decision)
            .unwrap();
    assert!(result.grantee.anonymous);
    assert!(result.token.is_none());
    assert_eq!(result.grantee.id, key);
}

#[derive(Debug)]
struct ListedNetworks {
    values: Vec<[u8; 32]>,
    fail: bool,
}
impl GuestRosterStore for ListedNetworks {
    fn networks(&self) -> Result<Vec<[u8; 32]>, StoreError> {
        if self.fail {
            Err(StoreError::Failure("injected".into()))
        } else {
            Ok(self.values.clone())
        }
    }
    fn load(&self, _: [u8; 32]) -> Result<Vec<Vec<u8>>, StoreError> {
        Err(StoreError::Missing)
    }
    fn save(&self, _: [u8; 32], _: &[Vec<u8>]) -> Result<(), StoreError> {
        Ok(())
    }
    fn delete(&self, _: [u8; 32]) -> Result<(), StoreError> {
        Ok(())
    }
}

#[test]
fn configuration_rejects_invalid_store_lists_and_network_limits() {
    let serving = [1; 32];
    for (values, fail) in [
        (vec![serving], false),
        (vec![[2; 32], [2; 32]], false),
        (Vec::new(), true),
    ] {
        assert!(
            GuestRosters::new(
                ListedNetworks { values, fail },
                serving,
                Domain::default(),
                1,
            )
            .is_err()
        );
    }
    let store = || ListedNetworks {
        values: Vec::new(),
        fail: false,
    };
    assert!(
        GuestRosters::new(
            store(),
            serving,
            Domain::default(),
            guest::MAX_GUEST_NETWORKS + 1
        )
        .is_err()
    );
    assert!(
        GuestRosters::new(
            store(),
            serving,
            Domain::default(),
            guest::MAX_GUEST_NETWORKS
        )
        .is_ok()
    );
    assert_eq!(guest::DEFAULT_GUEST_NETWORKS, 64);
}

#[test]
fn overfull_restarted_store_keeps_revocations_and_refuses_new_networks() {
    let vectors: Vectors = serde_json::from_str(include_str!(
        "../../../testdata/vectors/guest/revocations.json"
    ))
    .unwrap();
    let revoke = vectors
        .merges
        .iter()
        .find(|v| v.name == "a revoke of the device")
        .unwrap();
    let revoked_network: [u8; 32] = bytes(&revoke.network).try_into().unwrap();
    let cases: Vec<Hello> =
        serde_json::from_str(include_str!("../../../testdata/vectors/guest/hello.json")).unwrap();
    let valid = cases
        .iter()
        .find(|case| case.name == "valid-share")
        .unwrap();
    let serving: [u8; 32] = bytes(&valid.serving_network).try_into().unwrap();
    let hello = guest::decode_hello(&bytes(&valid.guest_hello)).unwrap();
    let key = bytes(&valid.remote_static).try_into().unwrap();
    let context = AdmissionContext {
        hello: &hello,
        key,
        node: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        now_ms: valid.now_ms,
        anonymous_only: false,
    };
    let store = FaultStore {
        inner: Arc::new(MemoryGuestRosterStore::new(4).unwrap()),
        fail: Arc::new(Mutex::new(None)),
    };
    store
        .save(revoked_network, &records(&revoke.guest_roster))
        .unwrap();
    let mut original = GuestRosters::new(store.clone(), serving, Domain::default(), 3).unwrap();
    let message = bytes(&revoke.message);
    let mut frame = (message.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&message);
    original
        .apply_frame(revoked_network, &frame, revoke.now_ms)
        .unwrap();
    drop(original);
    use keywire::{
        identity::{Keypair, Signer},
        proto::v1::RecordPayload,
        roster::{network_id, record},
    };
    let mut additional = Vec::new();
    for seed in [31_u8, 32] {
        let signer = Signer::from_seed(&[seed; 32]);
        let network = network_id(&signer.public(), "keywire").unwrap();
        let owner = Keypair::from_private([seed; 32]);
        let member = Keypair::from_private([seed + 10; 32]);
        let genesis = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 3,
                seq: 1,
                subject_noise_key: owner.public.to_vec().into(),
                subject_signing_key: signer.public().to_vec().into(),
                node_id: vec![seed; 16].into(),
                name: "owner".into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let membership = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 1,
                seq: valid.now_ms as u64,
                subject_noise_key: member.public.to_vec().into(),
                expires_ms: (valid.now_ms + 3_600_000) as u64,
                name: "member".into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let revoked = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 2,
                seq: (valid.now_ms + 1) as u64,
                subject_noise_key: member.public.to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        store.save(network, &[genesis.clone(), revoked]).unwrap();
        additional.push((network, vec![genesis, membership], member.public));
    }
    let mut restarted = GuestRosters::new(store, serving, Domain::default(), 2).unwrap();
    assert_eq!(restarted.networks().len(), 3);
    let retained = restarted.snapshot(revoked_network, revoke.now_ms).unwrap();
    assert!(!guest::roster_admits(
        &retained,
        &records(&revoke.credentials),
        bytes(&revoke.remote_static).try_into().unwrap(),
        revoke.now_ms
    ));
    for (network, credentials, key) in &additional {
        let retained = restarted.snapshot(*network, valid.now_ms + 1).unwrap();
        assert!(!guest::roster_admits(
            &retained,
            credentials,
            *key,
            valid.now_ms + 1
        ));
    }
    let decision = |_: &guest::Token, _: guest::Grantee| ShareDecision {
        honored: true,
        value: ShareGrant {
            grant: vec![],
            expires_ms: 0,
        },
    };
    assert!(matches!(
        restarted.admit(&context, decision),
        Err(RosterError::Full)
    ));
    assert!(restarted.forget(additional[0].0).unwrap());
    assert!(matches!(
        restarted.admit(&context, decision),
        Err(RosterError::Full)
    ));
    assert!(restarted.forget(additional[1].0).unwrap());
    let admitted = restarted.admit(&context, decision).unwrap();
    assert!(restarted.networks().contains(&admitted.grantee.id));
    assert!(restarted.networks().contains(&revoked_network));
}
