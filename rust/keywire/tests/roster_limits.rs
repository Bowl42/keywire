use ed25519_dalek::SigningKey;
use keywire::{
    proto::v1::RecordPayload,
    roster::{
        network_id, record,
        state::{MAX_BATCH, MAX_MEMBERS, MAX_OWNERS, MAX_RECORDS, MAX_ROSTER_SIZE, State},
    },
};
const NOW: i64 = 1_800_000_000_000;
fn make_key(n: u32) -> SigningKey {
    let mut seed = [0; 32];
    seed[..4].copy_from_slice(&n.to_be_bytes());
    SigningKey::from_bytes(&seed)
}
fn genesis() -> (State, SigningKey, [u8; 32], Vec<u8>) {
    let key = make_key(1);
    let network = network_id(&key.verifying_key().to_bytes(), "keywire").unwrap();
    let payload = RecordPayload {
        kind: 3,
        seq: 1,
        subject_noise_key: vec![1; 32].into(),
        subject_signing_key: key.verifying_key().to_bytes().to_vec().into(),
        name: "owner".into(),
        node_id: vec![1; 16].into(),
        ..Default::default()
    };
    let env = record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        &network,
        &payload,
        "keywire",
    )
    .unwrap();
    let mut state = State::new(network, "keywire").unwrap();
    state.apply(std::slice::from_ref(&env), NOW).unwrap();
    (state, key, network, env)
}
fn noise(n: u32) -> Vec<u8> {
    let mut b = vec![0; 32];
    b[..4].copy_from_slice(&n.to_be_bytes());
    b[31] = 1;
    b
}
fn member(key: &SigningKey, network: &[u8; 32], n: u32, expires: u64) -> Vec<u8> {
    record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        network,
        &RecordPayload {
            kind: 1,
            seq: NOW as u64,
            subject_noise_key: noise(n).into(),
            expires_ms: expires,
            name: format!("member-{n}"),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap()
}
#[test]
fn batch_and_member_limits_are_atomic() {
    let (mut state, key, network, genesis) = genesis();
    let original = state.records();
    let error = state.apply(&vec![genesis; MAX_BATCH + 1], NOW).unwrap_err();
    assert_eq!(error.code(), "limit");
    assert!(!error.result().changed);
    assert!(
        error
            .result()
            .results
            .iter()
            .all(|input| !input.accepted && !input.changed && input.code == Some("limit"))
    );
    assert_eq!(state.records(), original);
    let records: Vec<_> = (1..=MAX_MEMBERS as u32)
        .map(|n| member(&key, &network, n, NOW as u64 + 1))
        .collect();
    assert!(
        state
            .apply(&records, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    assert_eq!(state.members(NOW).len(), MAX_MEMBERS);
    let before = state.records();
    let error = state
        .apply(&[member(&key, &network, 1000, NOW as u64 + 1)], NOW)
        .unwrap_err();
    assert_eq!(error.code(), "limit");
    assert_eq!(error.result().results[0].code, Some("limit"));
    assert!(!error.result().results[0].accepted && !error.result().changed);
    assert_eq!(state.records(), before);
}
#[test]
fn owner_limit_is_atomic() {
    let (mut state, key, network, _) = genesis();
    let grants: Vec<_> = (2..=MAX_OWNERS as u32)
        .map(|n| {
            let owner = make_key(n);
            record::sign(
                &keywire::identity::Signer::from_seed(&key.to_bytes()),
                &network,
                &RecordPayload {
                    kind: 3,
                    seq: n as u64,
                    subject_noise_key: noise(n).into(),
                    subject_signing_key: owner.verifying_key().to_bytes().to_vec().into(),
                    node_id: vec![n as u8; 16].into(),
                    name: format!("owner-{n}"),
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap()
        })
        .collect();
    assert!(
        state
            .apply(&grants, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    assert_eq!(state.owners().len(), MAX_OWNERS);
    let extra = make_key(1234);
    let grant = record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        &network,
        &RecordPayload {
            kind: 3,
            seq: 100,
            subject_noise_key: noise(1234).into(),
            subject_signing_key: extra.verifying_key().to_bytes().to_vec().into(),
            node_id: vec![99; 16].into(),
            name: "extra".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let before = state.records();
    assert_eq!(state.apply(&[grant], NOW).unwrap_err().code(), "limit");
    assert_eq!(state.records(), before);
}
#[test]
fn restore_validates_limits_and_drops_old_members() {
    let (_, key, network, genesis) = genesis();
    let old = member(&key, &network, 123, NOW as u64 + 1);
    let mut invalid = old.clone();
    invalid[33] ^= 1;
    let failure = State::restore(network, "keywire", &[invalid, genesis.clone()], NOW).unwrap_err();
    assert_eq!(failure.code(), "signature");
    assert_eq!(failure.result().results[0].code, Some("signature"));
    assert!(State::restore(network, "keywire", &[vec![1], genesis.clone()], NOW).is_err());
    let later = NOW + 8 * 24 * 60 * 60 * 1000;
    let (restored, result) =
        State::restore(network, "keywire", &[old, genesis.clone()], later).unwrap();
    assert_eq!(result.results[0].code, Some("expired"));
    assert_eq!(restored.records(), vec![genesis.clone()]);
    assert_eq!(
        State::restore(network, "keywire", &vec![genesis; MAX_RECORDS + 1], NOW)
            .unwrap_err()
            .code(),
        "limit"
    );
    assert_eq!(
        State::restore(network, "keywire", &[vec![0; MAX_ROSTER_SIZE + 1]], NOW)
            .unwrap_err()
            .code(),
        "limit"
    );
}

fn revoke(key: &SigningKey, network: &[u8; 32], n: u32, seq: u64) -> Vec<u8> {
    record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        network,
        &RecordPayload {
            kind: 2,
            seq,
            subject_noise_key: noise(n).into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap()
}
#[test]
fn revocation_limit_is_atomic() {
    use keywire::roster::state::MAX_REVOKES;
    let (mut state, key, network, _) = genesis();
    let records: Vec<_> = (1..=MAX_REVOKES as u32)
        .map(|n| revoke(&key, &network, n, NOW as u64))
        .collect();
    assert!(
        state
            .apply(&records, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    assert_eq!(state.records().len(), MAX_REVOKES + 1);
    assert!(state.members(NOW).is_empty());
    let before = state.records();
    let error = state
        .apply(&[revoke(&key, &network, 9999, NOW as u64)], NOW)
        .unwrap_err();
    assert_eq!(error.code(), "limit");
    assert!(!error.result().changed);
    assert!(
        error
            .result()
            .results
            .iter()
            .all(|input| !input.accepted && !input.changed && input.code == Some("limit"))
    );
    assert_eq!(state.records(), before);
}
#[test]
fn revocation_retention_boundary_and_subject() {
    let (mut state, key, network, _) = genesis();
    let seq = NOW as u64;
    let env = revoke(&key, &network, 5, seq);
    state.apply(std::slice::from_ref(&env), NOW).unwrap();
    let boundary = NOW + 60 * 24 * 60 * 60 * 1000;
    state.apply(&[], boundary - 1).unwrap();
    assert!(state.revoked(&noise(5).try_into().unwrap()));
    state.apply(&[], boundary).unwrap();
    assert!(!state.revoked(&noise(5).try_into().unwrap()));
    state.apply(&[], boundary + 1).unwrap();
    assert!(!state.revoked(&noise(5).try_into().unwrap()));

    let (mut state, key, network, _) = genesis();
    let member = member(&key, &network, 5, NOW as u64 + 31 * 24 * 60 * 60 * 1000);
    state.apply(&[member, env], NOW).unwrap();
    state.apply(&[], boundary).unwrap();
    // The expired member aged out, so the unreferenced revoke also ages out.
    assert!(!state.revoked(&noise(5).try_into().unwrap()));
}

fn owner_grant(signer: &SigningKey, network: &[u8; 32], subject: &SigningKey, n: u32) -> Vec<u8> {
    record::sign(
        &keywire::identity::Signer::from_seed(&signer.to_bytes()),
        network,
        &RecordPayload {
            kind: 3,
            seq: NOW as u64 + n as u64,
            subject_noise_key: noise(n).into(),
            subject_signing_key: subject.verifying_key().to_bytes().to_vec().into(),
            name: format!("owner-{n}"),
            node_id: vec![n as u8; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap()
}
#[test]
fn removal_preserves_dependent_grants_and_orders_revocations() {
    let (mut state, root, network, _) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let grant_b = owner_grant(&root, &network, &b, 2);
    let grant_c = owner_grant(&b, &network, &c, 3);
    let member = member(&b, &network, 44, NOW as u64 + 10000);
    let result = state
        .apply(&[grant_c.clone(), member, grant_b.clone()], NOW)
        .unwrap();
    assert!(result.results.iter().all(|r| r.accepted));
    let grants = state
        .removal_grants(
            &root.verifying_key().to_bytes(),
            &b.verifying_key().to_bytes(),
            NOW,
        )
        .unwrap();
    assert_eq!(grants.len(), 2);
    assert!(grants.iter().any(|p| p.kind == 1));
    assert!(
        grants
            .iter()
            .any(|p| p.kind == 3 && p.subject_signing_key.as_ref() == c.verifying_key().as_bytes())
    );
    assert!(
        state
            .removal_grants(
                &c.verifying_key().to_bytes(),
                &b.verifying_key().to_bytes(),
                NOW
            )
            .is_err()
    );
    let records = state.revocations();
    assert_eq!(records.len(), 3);
    assert_eq!(records[1], grant_b);
    assert_eq!(records[2], grant_c);
}

#[test]
fn revocation_only_roster_rejects_other_kinds() {
    let (original, key, network, genesis) = genesis();
    let member = member(&key, &network, 45, NOW as u64 + 1000);
    let node = record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        &network,
        &RecordPayload {
            kind: 5,
            seq: NOW as u64 + 3,
            name: "node".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut state = State::new(network, "keywire").unwrap();
    let result = state
        .apply_revocations(&[genesis.clone(), member.clone(), node], NOW)
        .unwrap();
    assert!(result.results[0].accepted);
    assert_eq!(result.results[1].code, Some("kind"));
    assert_eq!(result.results[2].code, Some("kind"));
    assert_eq!(
        State::restore_revocations(network, "keywire", &[genesis.clone(), member.clone()], NOW)
            .unwrap_err()
            .code(),
        "kind"
    );
    assert!(State::restore_revocations(network, "keywire", &[genesis], NOW).is_ok());
    let mut copy = original.clone();
    assert!(copy.apply(&[member], NOW).unwrap().results[0].accepted);
    assert_eq!(original.records().len(), 1);
    assert_eq!(copy.records().len(), 2);
}

#[test]
fn concurrent_merge_is_serialized_and_notifications_coalesce() {
    use keywire::roster::store::{MemoryStore, Roster};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (_, key, network, genesis) = genesis();
    let store = Arc::new(MemoryStore::default());
    let (roster, changed) = Roster::open(network, "keywire", store, NOW).unwrap();
    let roster = Arc::new(roster);
    let notifications = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&notifications);
    let weak = Arc::downgrade(&roster);
    roster
        .watch(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            assert!(weak.upgrade().unwrap().snapshot().is_ok());
        }))
        .unwrap();
    let mut threads = Vec::new();
    for _ in 0..16 {
        let r = Arc::clone(&roster);
        let env = genesis.clone();
        threads.push(std::thread::spawn(move || r.apply(&[env], NOW).unwrap()));
    }
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.changed).count(), 1);
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    assert_eq!(changed.try_recv(), Ok(()));
    assert!(changed.try_recv().is_err());
    let member = member(&key, &network, 999, NOW as u64 + 1000);
    roster.apply(&[member], NOW).unwrap();
    assert_eq!(notifications.load(Ordering::SeqCst), 2);
}

#[test]
fn failed_store_does_not_publish_merge() {
    use keywire::roster::store::{Roster, RosterStore, StoreError};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    #[derive(Debug)]
    struct FailingStore(AtomicBool);
    impl RosterStore for FailingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            Ok(Vec::new())
        }
        fn save(&self, _: &[Vec<u8>]) -> Result<(), StoreError> {
            self.0.store(true, Ordering::SeqCst);
            Err(StoreError::Failure("failure".into()))
        }
    }
    let (_, _, network, genesis) = genesis();
    let store = Arc::new(FailingStore(AtomicBool::new(false)));
    let (roster, changed) = Roster::open(network, "keywire", store.clone(), NOW).unwrap();
    assert!(roster.apply(&[genesis], NOW).is_err());
    assert!(store.0.load(Ordering::SeqCst));
    assert!(roster.snapshot().unwrap().records().is_empty());
    assert!(changed.try_recv().is_err());
}

#[test]
fn member_grace_and_retention_boundaries() {
    let (mut state, key, network, _) = genesis();
    let expires = NOW as u64 + 1000;
    let env = member(&key, &network, 77, expires);
    state.apply(&[env], NOW).unwrap();
    let noise: [u8; 32] = noise(77).try_into().unwrap();
    assert!(
        state
            .admit(&noise, expires as i64 + 5 * 60 * 1000 - 1)
            .is_some()
    );
    assert!(
        state
            .admit(&noise, expires as i64 + 5 * 60 * 1000)
            .is_none()
    );
    assert_eq!(
        state
            .admit(&[1; 32], expires as i64 + 5 * 60 * 1000)
            .map(|(role, _)| role),
        Some(keywire::roster::state::Role::Owner)
    );
    for delta in [-1, 0, 1] {
        let now = expires as i64 + 5 * 60 * 1000 + delta;
        assert_eq!(state.admit(&noise, now).is_some(), delta < 0);
        assert_eq!(state.members(now).len() == 1, delta < 0);
    }
    let retention = expires as i64 + 7 * 24 * 60 * 60 * 1000;
    state.apply(&[], retention).unwrap();
    assert_eq!(state.records().len(), 2);
    state.apply(&[], retention + 1).unwrap();
    assert_eq!(state.records().len(), 1);
}

#[test]
fn watcher_capacity_and_removal() {
    use keywire::roster::store::{MemoryStore, Roster};
    use std::sync::Arc;
    let (_, _, network, _) = genesis();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let mut ids = Vec::new();
    for _ in 0..64 {
        ids.push(roster.watch(Arc::new(|| {})).unwrap());
    }
    assert!(roster.watch(Arc::new(|| {})).is_err());
    roster.unwatch(ids[0]).unwrap();
    roster.unwatch(ids[0]).unwrap();
    assert!(roster.watch(Arc::new(|| {})).is_ok());
}

#[test]
fn watcher_can_read_roster_and_stops_after_removal() {
    use keywire::roster::store::{MemoryStore, Roster};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (_, root, network, genesis) = genesis();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    let roster = Arc::new(roster);
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let read_roster = roster.clone();
    let watch = roster
        .watch(Arc::new(move || {
            assert!(!read_roster.snapshot().unwrap().records().is_empty());
            observed.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    roster
        .apply(&[member(&root, &network, 3, NOW as u64 + 10_000)], NOW)
        .unwrap();
    roster.unwatch(watch).unwrap();
    roster
        .apply(&[member(&root, &network, 4, NOW as u64 + 10_000)], NOW)
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn issued_grants_and_owner_removal_are_atomic() {
    use keywire::roster::store::{Grant, GrantKind, MemoryStore, Roster};
    use std::sync::Arc;
    let root = make_key(1);
    let network = network_id(&root.verifying_key().to_bytes(), "keywire").unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let mut genesis = Grant::new(GrantKind::OwnerAdd);
    genesis.noise = Some(x25519_dalek::PublicKey::from([1; 32]));
    genesis.signing = Some(root.verifying_key());
    genesis.name = "root".into();
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &genesis,
            NOW,
        )
        .unwrap();
    assert_ne!(roster.snapshot().unwrap().owners()[0].node_id, [0; 16]);
    let child = make_key(2);
    let mut grant = Grant::new(GrantKind::OwnerAdd);
    grant.noise = Some(x25519_dalek::PublicKey::from([2; 32]));
    grant.signing = Some(child.verifying_key());
    grant.name = "child".into();
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &grant,
            NOW,
        )
        .unwrap();
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from([3; 32]));
    member.name = "member".into();
    member.expires_ms = NOW as u64 + 10000;
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&child.to_bytes()),
            &member,
            NOW,
        )
        .unwrap();
    assert_eq!(roster.snapshot().unwrap().members(NOW).len(), 1);
    roster
        .remove_owner(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &child.verifying_key(),
            NOW,
        )
        .unwrap();
    let state = roster.snapshot().unwrap();
    assert_eq!(state.owners().len(), 1);
    assert_eq!(state.members(NOW).len(), 1);
    assert_eq!(
        state.members(NOW)[0].signer,
        root.verifying_key().to_bytes()
    );
}

#[test]
fn caller_limits_are_preserved_across_merges() {
    use keywire::roster::state::Limits;
    let (_, key, network, genesis) = genesis();
    let limits = Limits {
        batch: 1,
        members: 1,
        member_grace_ms: 0,
        ..Limits::default()
    };
    let mut state = State::with_limits(network, "keywire", limits).unwrap();
    state.apply(&[genesis], NOW).unwrap();
    let first = member(&key, &network, 42, NOW as u64 + 1);
    state.apply(std::slice::from_ref(&first), NOW).unwrap();
    assert!(
        state
            .admit(&noise(42).try_into().unwrap(), NOW + 1)
            .is_none()
    );
    assert_eq!(
        state
            .apply(&[first.clone(), first], NOW)
            .unwrap_err()
            .code(),
        "limit"
    );
    assert_eq!(
        state
            .apply(&[member(&key, &network, 43, NOW as u64 + 1)], NOW)
            .unwrap_err()
            .code(),
        "limit"
    );
    assert_eq!(state.limits(), limits);
    assert!(
        State::with_limits(
            network,
            "keywire",
            Limits {
                batch: MAX_BATCH + 1,
                ..limits
            }
        )
        .is_err()
    );
}

#[test]
fn retained_record_limit_and_reverse_restore() {
    let (mut state, root, network, genesis) = genesis();
    let mut all = vec![genesis];
    let mut owners = vec![root.clone()];
    for n in 2..=MAX_OWNERS as u32 {
        let owner = make_key(n);
        all.push(owner_grant(&root, &network, &owner, n));
        owners.push(owner);
    }
    for (i, owner) in owners.iter().enumerate() {
        for n in 1..=63 {
            let payload = RecordPayload {
                kind: 1,
                seq: NOW as u64 + 100 + (i * 63 + n) as u64,
                subject_noise_key: noise(n as u32).into(),
                expires_ms: NOW as u64 + 60_000,
                name: format!("member-{n}"),
                ..Default::default()
            };
            all.push(
                record::sign(
                    &keywire::identity::Signer::from_seed(&owner.to_bytes()),
                    &network,
                    &payload,
                    "keywire",
                )
                .unwrap(),
            );
        }
    }
    assert_eq!(all.len(), MAX_RECORDS);
    for batch in all[1..].chunks(MAX_BATCH) {
        assert!(
            state
                .apply(batch, NOW)
                .unwrap()
                .results
                .iter()
                .all(|r| r.accepted)
        );
    }
    assert_eq!(state.records().len(), MAX_RECORDS);
    let extra = member(&owners[31], &network, 64, NOW as u64 + 60_000);
    let before = state.records();
    let error = state.apply(&[extra], NOW).unwrap_err();
    assert_eq!(error.code(), "limit");
    assert!(!error.result().changed);
    assert!(
        error
            .result()
            .results
            .iter()
            .all(|input| !input.accepted && !input.changed && input.code == Some("limit"))
    );
    assert_eq!(state.records(), before);
    all.reverse();
    let (restored, result) = State::restore(network, "keywire", &all, NOW).unwrap();
    assert!(result.changed);
    assert_eq!(restored.records(), before);
}

#[test]
fn credential_depth_limit_and_member_grace() {
    let (mut state, root, network, _) = genesis();
    let mut parent = root;
    let mut records = Vec::new();
    for n in 2..=11 {
        let child = make_key(n);
        records.push(owner_grant(&parent, &network, &child, n));
        parent = child;
    }
    // The deepest permitted owner chain still carries a member credential.
    records.push(member(&make_key(9), &network, 98, NOW as u64 + 1000));
    records.push(member(&make_key(10), &network, 97, NOW as u64 + 1000));
    let subject = member(&parent, &network, 99, NOW as u64 + 1000);
    records.push(subject);
    assert!(
        state
            .apply(&records, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let shallow: [u8; 32] = noise(8).try_into().unwrap();
    let deep: [u8; 32] = noise(11).try_into().unwrap();
    let member: [u8; 32] = noise(99).try_into().unwrap();
    let permitted_member: [u8; 32] = noise(98).try_into().unwrap();
    let over_depth_member: [u8; 32] = noise(97).try_into().unwrap();
    assert_eq!(state.credentials(&permitted_member, NOW).len(), 10);
    assert!(state.credentials(&over_depth_member, NOW).is_empty());
    assert!(!state.credentials(&shallow, NOW).is_empty());
    assert!(state.credentials(&deep, NOW).is_empty());
    assert!(state.credentials(&member, NOW).is_empty());
}

#[test]
fn concurrent_grants_assign_distinct_sequences() {
    use keywire::roster::store::{Grant, GrantKind, MemoryStore, Roster};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (_, root, network, genesis) = genesis();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    let roster = Arc::new(roster);
    let count = Arc::new(AtomicUsize::new(0));
    let notified = Arc::clone(&count);
    roster
        .watch(Arc::new(move || {
            notified.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    let mut threads = Vec::new();
    for n in 1..=32u32 {
        let roster = Arc::clone(&roster);
        let key = root.clone();
        threads.push(std::thread::spawn(move || {
            let mut grant = Grant::new(GrantKind::Member);
            grant.noise = Some(x25519_dalek::PublicKey::from(
                <[u8; 32]>::try_from(noise(n)).unwrap(),
            ));
            grant.name = format!("member-{n}");
            grant.expires_ms = NOW as u64 + 10_000;
            roster
                .grant(
                    &keywire::identity::Signer::from_seed(&key.to_bytes()),
                    &grant,
                    NOW,
                )
                .unwrap();
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    let members = roster.snapshot().unwrap().members(NOW);
    assert_eq!(members.len(), 32);
    assert_eq!(count.load(Ordering::SeqCst), 32);
    let sequences: std::collections::BTreeSet<_> = members.iter().map(|m| m.seq).collect();
    assert_eq!(sequences.len(), 32);
}

#[test]
fn network_rename_supersedes_other_owner_and_survives_restore() {
    use keywire::roster::store::{Grant, GrantKind, MemoryStore, Roster};
    use std::sync::Arc;
    let (_, root, network, genesis) = genesis();
    let store = Arc::new(MemoryStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), NOW).unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    let other = make_key(2);
    let mut add = Grant::new(GrantKind::OwnerAdd);
    add.noise = Some(x25519_dalek::PublicKey::from([2; 32]));
    add.signing = Some(other.verifying_key());
    add.name = "second".into();
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &add,
            NOW,
        )
        .unwrap();
    let mut name = Grant::new(GrantKind::Network);
    name.name = "first".into();
    for _ in 0..3 {
        roster
            .grant(
                &keywire::identity::Signer::from_seed(&root.to_bytes()),
                &name,
                NOW,
            )
            .unwrap();
    }
    name.name = "renamed".into();
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&other.to_bytes()),
            &name,
            NOW,
        )
        .unwrap();
    assert_eq!(roster.snapshot().unwrap().network_name(), Some("renamed"));
    let (restored, _) = Roster::open(network, "keywire", store, NOW).unwrap();
    assert_eq!(restored.snapshot().unwrap().network_name(), Some("renamed"));
}

#[test]
fn discarded_revocations_do_not_reuse_issued_sequences() {
    use keywire::roster::store::{Grant, GrantKind, MemoryStore, Roster};
    use std::sync::Arc;
    let (_, key, network, _) = genesis();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let mut add = Grant::new(GrantKind::OwnerAdd);
    add.noise = Some(x25519_dalek::PublicKey::from([1; 32]));
    add.signing = Some(key.verifying_key());
    add.name = "owner".into();
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&key.to_bytes()),
            &add,
            NOW,
        )
        .unwrap();
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some(x25519_dalek::PublicKey::from([2; 32]));
    for _ in 0..10 {
        roster
            .grant(
                &keywire::identity::Signer::from_seed(&key.to_bytes()),
                &revoke,
                NOW,
            )
            .unwrap();
    }
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from([3; 32]));
    member.name = "member".into();
    member.expires_ms = NOW as u64 + 60_000;
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&key.to_bytes()),
            &member,
            NOW,
        )
        .unwrap();
    assert_eq!(
        roster.snapshot().unwrap().members(NOW)[0].seq,
        NOW as u64 + 11
    );
}

#[test]
fn old_revoke_is_retained_when_new_membership_mentions_subject() {
    let (mut state, key, network, _) = genesis();
    let later = NOW + 60 * 24 * 60 * 60 * 1000;
    let revocation = revoke(&key, &network, 123, NOW as u64);
    let renewed = record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        &network,
        &RecordPayload {
            kind: 1,
            seq: later as u64,
            subject_noise_key: noise(123).into(),
            expires_ms: later as u64 + 1000,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(
        state
            .apply(&[revocation, renewed], later)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    assert!(state.revoked(&noise(123).try_into().unwrap()));
    assert!(
        state
            .admit(&noise(123).try_into().unwrap(), later)
            .is_none()
    );

    let (mut state, key, network, _) = genesis();
    let revocation = revoke(&key, &network, 124, NOW as u64);
    let child = make_key(124);
    let grant = owner_grant(&key, &network, &child, 124);
    let mut payload = record::parse(&grant, &network, "keywire").unwrap().payload;
    payload.seq = later as u64;
    let renewed = record::sign(
        &keywire::identity::Signer::from_seed(&key.to_bytes()),
        &network,
        &payload,
        "keywire",
    )
    .unwrap();
    assert!(
        state
            .apply(&[revocation, renewed], later)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    assert!(state.revoked(&noise(124).try_into().unwrap()));
    assert!(
        state
            .admit(&noise(124).try_into().unwrap(), later)
            .is_none()
    );
}

#[test]
fn credential_parent_prefers_shortest_then_highest_grant() {
    let (mut state, root, network, genesis) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let d = make_key(4);
    let add_b = owner_grant(&root, &network, &b, 2);
    let add_c = owner_grant(&b, &network, &c, 3);
    let add_d = owner_grant(&c, &network, &d, 4);
    let mut short_payload = record::parse(&add_c, &network, "keywire").unwrap().payload;
    short_payload.seq = NOW as u64 + 100;
    let short = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &short_payload,
        "keywire",
    )
    .unwrap();
    short_payload.seq += 1;
    let newest = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &short_payload,
        "keywire",
    )
    .unwrap();
    let mut long_payload = record::parse(&add_b, &network, "keywire").unwrap().payload;
    long_payload.seq = NOW as u64 + 1000;
    let long = record::sign(
        &keywire::identity::Signer::from_seed(&d.to_bytes()),
        &network,
        &long_payload,
        "keywire",
    )
    .unwrap();
    let membership = member(&c, &network, 77, NOW as u64 + 10000);
    assert!(
        state
            .apply(
                &[
                    add_b,
                    add_c,
                    add_d.clone(),
                    short,
                    newest.clone(),
                    long.clone(),
                    membership.clone()
                ],
                NOW
            )
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    assert_eq!(
        state.credentials(&noise(77).try_into().unwrap(), NOW),
        vec![membership, newest.clone(), genesis.clone()]
    );
    assert_eq!(
        state.credentials(&noise(2).try_into().unwrap(), NOW),
        vec![long, add_d, newest, genesis]
    );
}

#[test]
fn owner_removal_save_failure_keeps_original_state() {
    use keywire::roster::store::{Grant, GrantKind, Roster, RosterStore, StoreError};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    #[derive(Debug, Default)]
    struct TestStore {
        fail: AtomicBool,
        records: Mutex<Vec<Vec<u8>>>,
    }
    impl RosterStore for TestStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            Ok(self.records.lock().unwrap().clone())
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(StoreError::Failure("failure".into()));
            }
            *self.records.lock().unwrap() = records.to_vec();
            Ok(())
        }
    }
    let (_, root, network, genesis) = genesis();
    let store = Arc::new(TestStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), NOW).unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    let child = make_key(2);
    let mut grant = Grant::new(GrantKind::OwnerAdd);
    grant.noise = Some(x25519_dalek::PublicKey::from([2; 32]));
    grant.signing = Some(child.verifying_key());
    grant.name = "child".into();
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &grant,
            NOW,
        )
        .unwrap();
    let before = roster.snapshot().unwrap().records();
    store.fail.store(true, Ordering::SeqCst);
    assert!(
        roster
            .remove_owner(
                &keywire::identity::Signer::from_seed(&root.to_bytes()),
                &child.verifying_key(),
                NOW
            )
            .is_err()
    );
    assert_eq!(roster.snapshot().unwrap().records(), before);
}

#[test]
fn superseded_owner_key_does_not_keep_old_revocation() {
    let (mut state, root, network, _) = genesis();
    let child = make_key(2);
    let original = owner_grant(&root, &network, &child, 2);
    let revocation = revoke(&root, &network, 2, NOW as u64);
    state.apply(&[original.clone(), revocation], NOW).unwrap();
    let mut updated = record::parse(&original, &network, "keywire")
        .unwrap()
        .payload;
    updated.seq += 1;
    updated.subject_noise_key = noise(200).into();
    let newer = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &updated,
        "keywire",
    )
    .unwrap();
    let later = NOW + 60 * 24 * 60 * 60 * 1000;
    state.apply(&[newer], later).unwrap();
    assert!(!state.revoked(&noise(2).try_into().unwrap()));
    assert!(
        state
            .admit(&noise(200).try_into().unwrap(), later)
            .is_some()
    );
}

#[test]
fn alternate_owner_chain_allows_removal_without_regrant() {
    let (mut state, root, network, _) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let add_b = owner_grant(&root, &network, &b, 2);
    let add_c = owner_grant(&b, &network, &c, 3);
    let mut alternate = record::parse(&add_c, &network, "keywire").unwrap().payload;
    alternate.seq += 100;
    let alternate = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &alternate,
        "keywire",
    )
    .unwrap();
    state.apply(&[add_b, add_c, alternate], NOW).unwrap();
    assert!(
        state
            .removal_grants(
                &c.verifying_key().to_bytes(),
                &b.verifying_key().to_bytes(),
                NOW
            )
            .unwrap()
            .is_empty()
    );
    assert!(
        state
            .removal_grants(
                &root.verifying_key().to_bytes(),
                &c.verifying_key().to_bytes(),
                NOW
            )
            .unwrap()
            .is_empty()
    );
}

#[test]
fn owner_removal_refusals_cover_self_genesis_unknown_and_dependency() {
    use keywire::roster::state::RemovalError;
    let (mut state, root, network, _) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let outside = make_key(77);
    state
        .apply(
            &[
                owner_grant(&root, &network, &b, 2),
                owner_grant(&b, &network, &c, 3),
            ],
            NOW,
        )
        .unwrap();
    let root = root.verifying_key().to_bytes();
    let b = b.verifying_key().to_bytes();
    let c = c.verifying_key().to_bytes();
    let outside = outside.verifying_key().to_bytes();
    assert_eq!(
        state.removal_grants(&b, &b, NOW).unwrap_err(),
        RemovalError::SelfRemoval
    );
    assert_eq!(
        state.removal_grants(&b, &root, NOW).unwrap_err(),
        RemovalError::Genesis
    );
    assert_eq!(
        state.removal_grants(&c, &b, NOW).unwrap_err(),
        RemovalError::Dependent
    );
    assert_eq!(
        state.removal_grants(&root, &outside, NOW).unwrap_err(),
        RemovalError::UnknownOwner
    );
    assert_eq!(
        state.removal_grants(&outside, &b, NOW).unwrap_err(),
        RemovalError::NotOwner
    );
}

#[test]
fn node_grant_sets_display_and_rejects_invalid_endpoints() {
    use keywire::roster::store::{Grant, GrantKind, MemoryStore, Roster};
    use std::sync::Arc;
    let (_, root, network, genesis) = genesis();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    let mut node = Grant::new(GrantKind::Node);
    node.name = "renamed".into();
    node.endpoints = vec!["wss://host.example/path".into()];
    node.relays = vec!["ws://relay.example".into()];
    node.meta = vec![1, 2, 3];
    roster
        .grant(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &node,
            NOW,
        )
        .unwrap();
    let snapshot = roster.snapshot().unwrap();
    let owner = &snapshot.owners()[0];
    assert_eq!(owner.name, "renamed");
    assert_eq!(owner.endpoints, node.endpoints);
    assert_eq!(owner.relays, node.relays);
    assert_eq!(owner.meta, node.meta);
    node.endpoints = vec!["https://host.example".into()];
    assert!(
        roster
            .grant(
                &keywire::identity::Signer::from_seed(&root.to_bytes()),
                &node,
                NOW
            )
            .is_err()
    );
}

#[test]
fn name_proof_excludes_device_credentials_and_honors_bound() {
    let (mut state, root, network, _) = genesis();
    let member = member(&root, &network, 44, NOW as u64 + 1000);
    let name = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 6,
            seq: NOW as u64,
            name: "network".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    state.apply(&[member, name.clone()], NOW).unwrap();
    let noise: [u8; 32] = noise(44).try_into().unwrap();
    assert_eq!(state.name_proof(&noise, NOW, 1), vec![name]);
    assert!(state.name_proof(&noise, NOW, 0).is_empty());
    assert!(state.name_proof(&[9; 32], NOW, 5).is_empty());
}

#[test]
fn member_lifetime_is_checked_during_scan_sign_and_apply() {
    use keywire::identity::Signer;
    use prost::Message;
    let lifetime = 31 * 24 * 60 * 60 * 1000u64;
    for extra in [0, 1] {
        let (mut state, key, network, _) = genesis();
        let signer = Signer::from_seed(&key.to_bytes());
        let payload = RecordPayload {
            kind: 1,
            seq: NOW as u64,
            subject_noise_key: noise(77).into(),
            expires_ms: NOW as u64 + lifetime + extra,
            name: "member".into(),
            ..Default::default()
        };
        let bytes = payload.encode_to_vec();
        assert_eq!(record::scan(&bytes).is_ok(), extra == 0);
        assert_eq!(
            record::sign(&signer, &network, &payload, "keywire").is_ok(),
            extra == 0
        );
        let mut message = b"keywire roster v1\0\x01".to_vec();
        message.extend_from_slice(&network);
        message.extend_from_slice(&bytes);
        let mut envelope = Vec::with_capacity(97 + bytes.len());
        envelope.push(1);
        envelope.extend_from_slice(&signer.public());
        envelope.extend_from_slice(&signer.sign(&message));
        envelope.extend_from_slice(&bytes);
        let before = state.records();
        let applied = state.apply(&[envelope], NOW).unwrap();
        assert_eq!(applied.results[0].accepted, extra == 0);
        assert_eq!(
            applied.results[0].code,
            if extra == 0 { None } else { Some("range") }
        );
        assert_eq!(applied.changed, extra == 0);
        if extra != 0 {
            assert_eq!(state.records(), before);
        }
        let subject: [u8; 32] = noise(77).try_into().unwrap();
        assert_eq!(state.admit(&subject, NOW).is_some(), extra == 0);
    }
    let max = (1u64 << 53) - 1;
    let payload = RecordPayload {
        kind: 1,
        seq: max - 1,
        expires_ms: max,
        subject_noise_key: noise(77).into(),
        name: "member".into(),
        ..Default::default()
    };
    assert!(record::scan(&payload.encode_to_vec()).is_ok());
}

#[test]
fn maximum_roster_size_matches_record_and_envelope_limits() {
    assert_eq!(MAX_RECORDS * record::MAX_ENVELOPE_SIZE, MAX_ROSTER_SIZE);
    assert_eq!(record::MAX_PAYLOAD_SIZE, record::MAX_ENVELOPE_SIZE - 97);
}

#[test]
fn referenced_revocations_reach_the_limit_atomically() {
    use keywire::roster::state::MAX_REVOKES;
    let (mut state, key, network, _) = genesis();
    for batch in 0..2 {
        let mut records = Vec::with_capacity(MAX_BATCH);
        for offset in 0..MAX_BATCH / 2 {
            let index = (batch * (MAX_BATCH / 2) + offset + 1) as u32;
            records.push(member(&key, &network, index, NOW as u64 + 60_000));
            records.push(revoke(&key, &network, index, NOW as u64 + 1));
        }
        assert!(
            state
                .apply(&records, NOW)
                .unwrap()
                .results
                .iter()
                .all(|result| result.accepted)
        );
    }
    assert_eq!(
        state
            .records()
            .iter()
            .filter(|envelope| record::scan(&envelope[97..]).unwrap().kind == 2)
            .count(),
        MAX_REVOKES
    );
    let before = state.records();
    let extra = [
        member(&key, &network, 9999, NOW as u64 + 60_000),
        revoke(&key, &network, 9999, NOW as u64 + 1),
    ];
    let error = state.apply(&extra, NOW).unwrap_err();
    assert_eq!(error.code(), "limit");
    assert!(!error.result().changed);
    assert_eq!(error.result().results.len(), 2);
    assert!(
        error
            .result()
            .results
            .iter()
            .all(|input| !input.accepted && !input.changed && input.code == Some("limit"))
    );
    assert_eq!(state.records(), before);
}

#[test]
fn removed_owner_does_not_free_ever_owner_capacity() {
    let (mut state, root, network, _) = genesis();
    let mut parent = root.clone();
    let mut owners = Vec::with_capacity(MAX_OWNERS - 1);
    for index in 2..=MAX_OWNERS as u32 {
        let next = make_key(index);
        owners.push(owner_grant(&parent, &network, &next, index));
        parent = next;
    }
    assert!(
        state
            .apply(&owners, NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    assert_eq!(state.owners().len(), MAX_OWNERS);
    let extra = make_key(1234);
    let extra_grant = owner_grant(&root, &network, &extra, 1234);
    let before = state.records();
    let error = state
        .apply(std::slice::from_ref(&extra_grant), NOW)
        .unwrap_err();
    assert_eq!(error.code(), "limit");
    assert!(!error.result().changed);
    assert_eq!(state.records(), before);
    let removed = make_key(2);
    let remove = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 100,
            subject_signing_key: removed.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[remove], NOW).unwrap().results[0].accepted);
    assert_eq!(state.owners().len(), 1);
    let before = state.records();
    let error = state.apply(&[extra_grant], NOW).unwrap_err();
    assert_eq!(error.code(), "limit");
    assert!(!error.result().changed);
    assert_eq!(state.records(), before);
}

#[test]
fn cloned_roster_merges_do_not_modify_the_original() {
    let (state, key, network, _) = genesis();
    let before = state.records();
    let mut copy = state.clone();
    let grant = member(&key, &network, 77, NOW as u64 + 60_000);
    assert!(copy.apply(&[grant], NOW).unwrap().results[0].accepted);
    assert_eq!(state.records(), before);
    let subject = noise(77).try_into().unwrap();
    assert!(state.admit(&subject, NOW).is_none());
    let members = copy.members(NOW);
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].seq, NOW as u64);
}

#[test]
fn duplicate_grants_do_not_change_state_and_expire_after_retention() {
    let (mut state, key, network, genesis) = genesis();
    let grant = member(&key, &network, 77, NOW as u64 + 60_000);
    let result = state
        .apply(&[genesis, grant.clone(), grant.clone()], NOW)
        .unwrap();
    assert!(result.changed);
    assert!(!result.results[0].changed);
    assert!(result.results[1].changed);
    assert!(!result.results[2].changed);
    let before = state.records();
    let result = state.apply(std::slice::from_ref(&grant), NOW).unwrap();
    assert!(!result.changed && !result.results[0].changed);
    assert_eq!(state.records(), before);
    let later = NOW + 60_000 + 7 * 24 * 60 * 60 * 1000 + 1;
    let result = state.apply(std::slice::from_ref(&grant), later).unwrap();
    assert!(result.changed && !result.results[0].changed);
    assert_eq!(state.records().len(), 1);
    let result = state.apply(&[grant], later).unwrap();
    assert_eq!(result.results[0].code, Some("expired"));
}

#[test]
fn signer_digests_hash_sorted_retained_ids_and_latest_sequence() {
    use keywire::roster::state::SignerDigest;
    use sha2::{Digest, Sha256};
    let (mut state, root, network, genesis) = genesis();
    let child = make_key(2);
    let add = owner_grant(&root, &network, &child, 2);
    let signer = keywire::identity::Signer::from_seed(&child.to_bytes());
    let node = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: NOW as u64 + 10,
            name: "node".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut payload = record::parse(
        &member(&child, &network, 77, NOW as u64 + 60_000),
        &network,
        "keywire",
    )
    .unwrap()
    .payload;
    payload.seq = NOW as u64 + 20;
    let member = record::sign(&signer, &network, &payload, "keywire").unwrap();
    assert!(
        state
            .apply(&[member.clone(), node.clone(), add.clone()], NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let digest = |envelopes: &[&Vec<u8>]| {
        let mut ids: Vec<[u8; 32]> = envelopes
            .iter()
            .map(|envelope| Sha256::digest(envelope).into())
            .collect();
        ids.sort_unstable();
        let mut hasher = Sha256::new();
        for id in ids {
            hasher.update(id);
        }
        <[u8; 32]>::from(hasher.finalize())
    };
    let mut expected = vec![
        SignerDigest {
            signer: root.verifying_key().to_bytes(),
            max_seq: NOW as u64 + 2,
            digest: digest(&[&genesis, &add]),
        },
        SignerDigest {
            signer: signer.public(),
            max_seq: NOW as u64 + 20,
            digest: digest(&[&node, &member]),
        },
    ];
    expected.sort_unstable_by_key(|item| item.signer);
    assert_eq!(state.digests(), expected);
    payload.seq += 1;
    payload.expires_ms += 1;
    let superseding = record::sign(&signer, &network, &payload, "keywire").unwrap();
    assert!(
        state
            .apply(std::slice::from_ref(&superseding), NOW)
            .unwrap()
            .results[0]
            .accepted
    );
    let child_digest = state
        .digests()
        .into_iter()
        .find(|item| item.signer == signer.public())
        .unwrap();
    assert_eq!(child_digest.max_seq, NOW as u64 + 21);
    assert_eq!(child_digest.digest, digest(&[&node, &superseding]));
}

#[test]
fn earlier_revocation_remains_when_member_arrives_later() {
    let (mut state, root, network, _) = genesis();
    let revocation = revoke(&root, &network, 77, NOW as u64 + 3);
    assert!(
        state
            .apply(std::slice::from_ref(&revocation), NOW)
            .unwrap()
            .results[0]
            .accepted
    );
    assert!(state.records().contains(&revocation));
    assert!(
        state
            .apply(&[member(&root, &network, 77, NOW as u64 + 60_000)], NOW)
            .unwrap()
            .results[0]
            .accepted
    );
    assert!(state.admit(&noise(77).try_into().unwrap(), NOW).is_none());
}

#[test]
fn removed_owner_noise_cannot_fall_back_to_a_member_grant() {
    use keywire::roster::state::Role;
    let (mut state, root, network, _) = genesis();
    let child = make_key(2);
    let add = owner_grant(&root, &network, &child, 2);
    let grant = member(&root, &network, 2, NOW as u64 + 60_000);
    assert!(
        state
            .apply(&[add, grant], NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let subject = noise(2).try_into().unwrap();
    assert_eq!(state.admit(&subject, NOW).unwrap().0, Role::Owner);
    let remove = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 4,
            subject_signing_key: child.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[remove], NOW).unwrap().results[0].accepted);
    assert!(state.admit(&subject, NOW).is_none());
}

#[test]
fn revoked_owner_noise_stays_revoked_without_removing_signing_authority() {
    let (mut state, root, network, _) = genesis();
    let child = make_key(2);
    let add = owner_grant(&root, &network, &child, 2);
    let revocation = revoke(&root, &network, 2, NOW as u64 + 3);
    assert!(
        state
            .apply(&[add, revocation.clone()], NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let later = NOW + 3 + 60 * 24 * 60 * 60 * 1000 + 1;
    state.apply(&[], later).unwrap();
    assert!(state.records().contains(&revocation));
    assert!(state.admit(&noise(2).try_into().unwrap(), later).is_none());
    assert!(
        state
            .owners()
            .iter()
            .any(|owner| owner.signing_key == child.verifying_key().to_bytes())
    );
}

#[test]
fn member_selection_prefers_expiry_then_record_identifier() {
    use sha2::{Digest, Sha256};
    let (mut state, root, network, _) = genesis();
    let signer = keywire::identity::Signer::from_seed(&root.to_bytes());
    let mut payload = record::parse(
        &member(&root, &network, 77, NOW as u64 + 60_000),
        &network,
        "keywire",
    )
    .unwrap()
    .payload;
    payload.seq = NOW as u64 + 100;
    let old = record::sign(&signer, &network, &payload, "keywire").unwrap();
    payload.seq = NOW as u64 + 1;
    payload.expires_ms += 1;
    payload.name = "renewed".into();
    let renewed = record::sign(&signer, &network, &payload, "keywire").unwrap();
    assert!(
        state
            .apply(&[renewed.clone(), old], NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let subject = noise(77).try_into().unwrap();
    assert_eq!(state.admit(&subject, NOW).unwrap().1, "renewed");
    payload.name = "other".into();
    let other = record::sign(&signer, &network, &payload, "keywire").unwrap();
    assert!(
        state
            .apply(std::slice::from_ref(&other), NOW)
            .unwrap()
            .results[0]
            .accepted
    );
    let expected = if Sha256::digest(&other) > Sha256::digest(&renewed) {
        "other"
    } else {
        "renewed"
    };
    assert_eq!(state.admit(&subject, NOW).unwrap().1, expected);
}

#[test]
fn input_records_owner_views_and_credentials_are_independent_copies() {
    let (mut state, root, network, mut genesis) = genesis();
    let before = state.records();
    genesis[1] ^= 1;
    let mut returned = state.records();
    returned[0][1] ^= 1;
    assert_eq!(state.records(), before);
    let node = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 5,
            seq: NOW as u64 + 2,
            name: "node".into(),
            endpoints: vec!["ws://node.example:8443/ws".into()],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[node], NOW).unwrap().results[0].accepted);
    let mut owners = state.owners().to_vec();
    owners[0].name = "changed".into();
    owners[0].endpoints[0] = "ws://changed.example".into();
    assert_eq!(state.owners()[0].name, "node");
    assert_ne!(state.owners()[0].endpoints[0], owners[0].endpoints[0]);
    let mut credentials = state.credentials(&[1; 32], NOW);
    credentials[0][1] ^= 1;
    assert_ne!(credentials[0], state.credentials(&[1; 32], NOW)[0]);
}

#[test]
fn membership_authorization_tracks_batch_owner_add_and_removal() {
    use keywire::roster::state::Role;
    let (mut state, root, network, _) = genesis();
    let child = make_key(2);
    let grant = member(&child, &network, 77, NOW as u64 + 60_000);
    let refused = state.apply(std::slice::from_ref(&grant), NOW).unwrap();
    assert_eq!(refused.results[0].code, Some("not_owner"));
    assert!(!refused.changed);
    let add = owner_grant(&root, &network, &child, 2);
    assert!(
        state
            .apply(&[grant.clone(), add], NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let subject = noise(77).try_into().unwrap();
    assert_eq!(state.admit(&subject, NOW).unwrap().0, Role::Member);
    let remove = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 5,
            subject_signing_key: child.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[remove], NOW).unwrap().results[0].accepted);
    assert!(state.admit(&subject, NOW).is_none());
    state.apply(&[grant], NOW).unwrap();
    assert!(state.admit(&subject, NOW).is_none());
    let genesis_remove = record::sign(
        &keywire::identity::Signer::from_seed(&child.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 6,
            subject_signing_key: root.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let before = state.records();
    let result = state.apply(&[genesis_remove], NOW).unwrap();
    assert_eq!(result.results[0].code, Some("genesis"));
    assert!(!result.changed);
    assert_eq!(state.records(), before);
}

#[test]
fn removed_owner_revocation_remains_sticky_until_unreferenced_retention_ends() {
    let (mut state, root, network, _) = genesis();
    let child = make_key(2);
    let add = owner_grant(&root, &network, &child, 2);
    let grant = member(&root, &network, 77, NOW as u64 + 60_000);
    let revocation = revoke(&child, &network, 77, NOW as u64 + 4);
    assert!(
        state
            .apply(&[add, grant, revocation.clone()], NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let remove = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 5,
            subject_signing_key: child.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[remove], NOW).unwrap().results[0].accepted);
    let subject = noise(77).try_into().unwrap();
    assert!(state.admit(&subject, NOW).is_none());
    assert!(state.records().contains(&revocation));
    let signer = keywire::identity::Signer::from_seed(&root.to_bytes());
    let mut renewed = record::parse(
        &member(&root, &network, 77, NOW as u64 + 60_000),
        &network,
        "keywire",
    )
    .unwrap()
    .payload;
    renewed.seq = NOW as u64 + 6;
    let renewed = record::sign(&signer, &network, &renewed, "keywire").unwrap();
    assert!(state.apply(&[renewed], NOW).unwrap().results[0].accepted);
    assert!(state.admit(&subject, NOW).is_none());
    state
        .apply(&[], NOW + 60_000 + 7 * 24 * 60 * 60 * 1000 + 1)
        .unwrap();
    assert_eq!(state.records().len(), 4);
    state
        .apply(&[], NOW + 4 + 60 * 24 * 60 * 60 * 1000 + 1)
        .unwrap();
    assert_eq!(state.records().len(), 3);
}

#[test]
fn owner_display_record_survives_grant_update_that_changes_noise() {
    let (mut state, root, network, _) = genesis();
    let child = make_key(2);
    let add = owner_grant(&root, &network, &child, 2);
    assert!(
        state
            .apply(std::slice::from_ref(&add), NOW)
            .unwrap()
            .results[0]
            .accepted
    );
    let node = record::sign(
        &keywire::identity::Signer::from_seed(&child.to_bytes()),
        &network,
        &RecordPayload {
            kind: 5,
            seq: NOW as u64 + 3,
            name: "node-display".into(),
            endpoints: vec!["ws://node-b.example:8443/ws".into()],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[node], NOW).unwrap().results[0].accepted);
    let mut updated = record::parse(&add, &network, "keywire").unwrap().payload;
    updated.seq = NOW as u64 + 4;
    updated.name = "node-grant-name".into();
    updated.subject_noise_key = noise(99).into();
    let update = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &updated,
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[update], NOW).unwrap().results[0].accepted);
    let owner = state
        .owners()
        .iter()
        .find(|owner| owner.signing_key == child.verifying_key().to_bytes())
        .unwrap();
    assert_eq!(owner.name, "node-display");
    assert_eq!(owner.endpoints, ["ws://node-b.example:8443/ws"]);
    assert!(state.admit(&noise(2).try_into().unwrap(), NOW).is_none());
    assert!(state.admit(&noise(99).try_into().unwrap(), NOW).is_some());
}

#[test]
fn competing_network_names_order_by_sequence_then_signer_and_drop_removed_owner() {
    for reverse in [false, true] {
        let (mut state, root, network, genesis) = genesis();
        let child = make_key(2);
        let add = owner_grant(&root, &network, &child, 2);
        let sign_name = |key: &SigningKey, seq, name: &str| {
            record::sign(
                &keywire::identity::Signer::from_seed(&key.to_bytes()),
                &network,
                &RecordPayload {
                    kind: 6,
                    seq: NOW as u64 + seq,
                    name: name.into(),
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap()
        };
        let first = sign_name(&root, 10, "first");
        let second = sign_name(&child, 11, "second");
        let tied = sign_name(&root, 11, "first-tied");
        assert!(
            State::new(network, "keywire")
                .unwrap()
                .network_name()
                .is_none()
        );
        assert!(
            state
                .apply(&[add.clone(), first.clone()], NOW)
                .unwrap()
                .results
                .iter()
                .all(|r| r.accepted)
        );
        assert!(
            state
                .apply(std::slice::from_ref(&second), NOW)
                .unwrap()
                .results[0]
                .accepted
        );
        assert_eq!(state.network_name(), Some("second"));
        if reverse {
            state = State::new(network, "keywire").unwrap();
            assert!(
                state
                    .apply(&[tied.clone(), first, add, genesis], NOW)
                    .unwrap()
                    .results
                    .iter()
                    .all(|r| r.accepted)
            );
            assert!(state.apply(&[second], NOW).unwrap().results[0].accepted);
        } else {
            assert!(state.apply(&[tied], NOW).unwrap().results[0].accepted);
        }
        let expected = if child.verifying_key().to_bytes() > root.verifying_key().to_bytes() {
            "second"
        } else {
            "first-tied"
        };
        assert_eq!(state.network_name(), Some(expected));
        let winner = sign_name(&child, 12, "winner");
        assert!(
            state
                .apply(std::slice::from_ref(&winner), NOW)
                .unwrap()
                .results[0]
                .accepted
        );
        let remove = record::sign(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &network,
            &RecordPayload {
                kind: 4,
                seq: NOW as u64 + 13,
                subject_signing_key: child.verifying_key().to_bytes().to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        assert!(state.apply(&[remove], NOW).unwrap().results[0].accepted);
        state.apply(&[winner], NOW).unwrap();
        assert_eq!(state.network_name(), Some("first-tied"));
    }
}

#[test]
fn revocation_export_orders_owner_ancestry_removals_and_revokes() {
    let (mut state, root, network, genesis) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let d = make_key(4);
    let add_b = owner_grant(&root, &network, &b, 2);
    let add_c = owner_grant(&b, &network, &c, 3);
    let add_d = owner_grant(&c, &network, &d, 4);
    assert!(
        state
            .apply(&[add_b.clone(), add_c.clone(), add_d.clone()], NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let remove = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 10,
            subject_signing_key: d.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let revoked = revoke(&c, &network, 77, NOW as u64 + 11);
    let grant = member(&b, &network, 77, NOW as u64 + 60_000);
    let node = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 5,
            seq: NOW as u64 + 13,
            name: "node".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(
        state
            .apply(&[grant, node, remove.clone(), revoked.clone()], NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let expected = vec![genesis, add_b, add_c, add_d, remove, revoked];
    assert_eq!(state.revocations(), expected);
    let mut fresh = State::new(network, "keywire").unwrap();
    for record in expected {
        assert!(fresh.apply_revocations(&[record], NOW).unwrap().results[0].accepted);
    }
}

#[test]
fn removal_planning_preserves_descendants_and_members_without_restoring_revoked_devices() {
    let (mut state, root, network, _) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let d = make_key(4);
    let adds = [
        owner_grant(&root, &network, &b, 2),
        owner_grant(&b, &network, &c, 3),
        owner_grant(&c, &network, &d, 4),
    ];
    assert!(
        state
            .apply(&adds, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let member_grant = member(&b, &network, 77, NOW as u64 + 60_000);
    let revoked = member(&d, &network, 78, NOW as u64 + 60_000);
    let revoke = revoke(&root, &network, 78, NOW as u64 + 12);
    assert!(
        state
            .apply(&[member_grant, revoked, revoke], NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let before = state.records();
    let mut grants = state
        .removal_grants(
            &root.verifying_key().to_bytes(),
            &b.verifying_key().to_bytes(),
            NOW,
        )
        .unwrap();
    assert_eq!(grants.len(), 3);
    assert_eq!(state.records(), before);
    let signer = keywire::identity::Signer::from_seed(&root.to_bytes());
    let remove = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 20,
            subject_signing_key: b.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut records = vec![remove];
    for (index, grant) in grants.iter_mut().enumerate() {
        if grant.kind == 1 {
            assert_eq!(grant.name, "member-77");
            assert_eq!(grant.expires_ms, NOW as u64 + 60_000);
            assert_eq!(grant.seq, NOW as u64);
        } else {
            assert_eq!(grant.kind, 3);
            assert!(
                grant.subject_signing_key.as_ref() == c.verifying_key().as_bytes()
                    || grant.subject_signing_key.as_ref() == d.verifying_key().as_bytes()
            );
        }
        grant.seq = NOW as u64 + 21 + index as u64;
        records.push(record::sign(&signer, &network, grant, "keywire").unwrap());
    }
    assert_eq!(state.records(), before);
    assert!(
        state
            .apply(&records, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    assert!(state.admit(&noise(2).try_into().unwrap(), NOW).is_none());
    for n in [3, 4, 77] {
        assert!(state.admit(&noise(n).try_into().unwrap(), NOW).is_some());
    }
    assert!(state.admit(&noise(78).try_into().unwrap(), NOW).is_none());
}

#[test]
fn removed_owner_retains_descendant_adds_but_drops_member_and_node_records() {
    let (mut state, root, network, _) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let add_b = owner_grant(&root, &network, &b, 2);
    let descendant = owner_grant(&b, &network, &c, 3);
    let grant = member(&b, &network, 78, NOW as u64 + 60_000);
    let root_member = member(&root, &network, 77, NOW as u64 + 60_000);
    let sticky = revoke(&c, &network, 77, NOW as u64 + 5);
    let node = record::sign(
        &keywire::identity::Signer::from_seed(&b.to_bytes()),
        &network,
        &RecordPayload {
            kind: 5,
            seq: NOW as u64 + 5,
            name: "node".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(
        state
            .apply(
                &[
                    add_b,
                    descendant.clone(),
                    root_member,
                    grant.clone(),
                    sticky.clone(),
                    node.clone()
                ],
                NOW
            )
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let remove = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &RecordPayload {
            kind: 4,
            seq: NOW as u64 + 6,
            subject_signing_key: b.verifying_key().to_bytes().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    assert!(state.apply(&[remove], NOW).unwrap().results[0].accepted);
    assert!(state.records().contains(&descendant));
    assert!(!state.records().contains(&grant));
    assert!(!state.records().contains(&node));
    assert!(state.admit(&noise(3).try_into().unwrap(), NOW).is_none());
    for n in [2, 3, 77, 78] {
        assert!(state.admit(&noise(n).try_into().unwrap(), NOW).is_none());
    }
    assert!(state.records().contains(&sticky));
    let mut reloaded = State::new(network, "keywire").unwrap();
    assert!(
        reloaded
            .apply(&state.records(), NOW)
            .unwrap()
            .results
            .iter()
            .all(|result| result.accepted)
    );
    let descendant_revoke = revoke(&c, &network, 78, NOW as u64 + 8);
    assert!(reloaded.apply(&[descendant_revoke], NOW).unwrap().results[0].accepted);
    let mut direct = record::parse(&owner_grant(&root, &network, &c, 3), &network, "keywire")
        .unwrap()
        .payload;
    direct.seq = NOW as u64 + 9;
    let direct = record::sign(
        &keywire::identity::Signer::from_seed(&root.to_bytes()),
        &network,
        &direct,
        "keywire",
    )
    .unwrap();
    assert!(reloaded.apply(&[direct], NOW).unwrap().results[0].accepted);
    assert!(reloaded.admit(&noise(3).try_into().unwrap(), NOW).is_some());
    assert!(
        reloaded
            .admit(&noise(77).try_into().unwrap(), NOW)
            .is_none()
    );
}

#[test]
fn retention_selects_latest_per_signer_and_lowest_removal_and_revocation_id() {
    use sha2::{Digest, Sha256};
    let (mut state, root, network, genesis) = genesis();
    let b = make_key(2);
    let root_signer = keywire::identity::Signer::from_seed(&root.to_bytes());
    let child_signer = keywire::identity::Signer::from_seed(&b.to_bytes());
    let old_add = owner_grant(&root, &network, &b, 2);
    let mut payload = record::parse(&old_add, &network, "keywire")
        .unwrap()
        .payload;
    payload.seq += 1;
    let add = record::sign(&root_signer, &network, &payload, "keywire").unwrap();
    let member_a = member(&root, &network, 77, NOW as u64 + 60_000);
    let member_b = member(&b, &network, 77, NOW as u64 + 60_000);
    let node = |seq| {
        record::sign(
            &root_signer,
            &network,
            &RecordPayload {
                kind: 5,
                seq: NOW as u64 + seq,
                name: "node".into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let node_old = node(6);
    let node_new = node(7);
    let revoke_a = revoke(&root, &network, 77, NOW as u64 + 8);
    let revoke_b = revoke(&b, &network, 77, NOW as u64 + 9);
    let remove = |signer: &keywire::identity::Signer, seq| {
        record::sign(
            signer,
            &network,
            &RecordPayload {
                kind: 4,
                seq: NOW as u64 + seq,
                subject_signing_key: b.verifying_key().to_bytes().to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let remove_a = remove(&root_signer, 10);
    let remove_b = remove(&child_signer, 11);
    let batch = [
        old_add,
        add.clone(),
        member_a.clone(),
        member_b,
        node_old,
        node_new.clone(),
        revoke_a.clone(),
        revoke_b.clone(),
        remove_a.clone(),
        remove_b.clone(),
    ];
    assert!(
        state
            .apply(&batch, NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let lowest = |a: Vec<u8>, b: Vec<u8>| {
        if Sha256::digest(&a) < Sha256::digest(&b) {
            a
        } else {
            b
        }
    };
    let mut expected = vec![
        genesis,
        add,
        member_a,
        node_new,
        lowest(revoke_a, revoke_b),
        lowest(remove_a, remove_b),
    ];
    expected.sort_unstable_by_key(|bytes| <[u8; 32]>::from(Sha256::digest(bytes)));
    assert_eq!(state.records(), expected);
}

#[test]
fn permuted_multi_owner_batches_produce_identical_records_and_owners() {
    let (_, root, network, genesis) = genesis();
    let b = make_key(2);
    let c = make_key(3);
    let d = make_key(4);
    let keys = [&root, &b, &c, &d];
    let mut records = vec![
        genesis,
        owner_grant(&root, &network, &b, 2),
        owner_grant(&b, &network, &c, 3),
        owner_grant(&c, &network, &d, 4),
    ];
    for (index, key) in keys.iter().enumerate() {
        let signer = keywire::identity::Signer::from_seed(&key.to_bytes());
        let mut payload = record::parse(
            &member(key, &network, 77, NOW as u64 + 60_000),
            &network,
            "keywire",
        )
        .unwrap()
        .payload;
        payload.seq = NOW as u64 + 10 + index as u64;
        records.push(record::sign(&signer, &network, &payload, "keywire").unwrap());
        records.push(
            record::sign(
                &signer,
                &network,
                &RecordPayload {
                    kind: 5,
                    seq: NOW as u64 + 20,
                    name: format!("node-{index}"),
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap(),
        );
    }
    records.push(
        record::sign(
            &keywire::identity::Signer::from_seed(&root.to_bytes()),
            &network,
            &RecordPayload {
                kind: 4,
                seq: NOW as u64 + 30,
                subject_signing_key: c.verifying_key().to_bytes().to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap(),
    );
    let mut random = 0x12345678u32;
    let mut expected = None;
    for _ in 0..30 {
        for index in (1..records.len()).rev() {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            records.swap(index, random as usize % (index + 1));
        }
        let mut state = State::new(network, "keywire").unwrap();
        assert!(
            state
                .apply(&records, NOW)
                .unwrap()
                .results
                .iter()
                .all(|result| result.accepted)
        );
        let actual = (state.records(), state.owners().to_vec());
        if let Some(expected) = &expected {
            assert_eq!(&actual, expected);
        } else {
            expected = Some(actual);
        }
        assert!(!state.apply(&[], NOW).unwrap().changed);
    }
}

#[test]
fn statement_signing_key_conflicts_change_without_affecting_connection_admission() {
    use keywire::{
        roster::state::Role,
        statement::{Error, Statement},
    };
    let (mut state, root, network, _) = genesis();
    let root_signer = keywire::identity::Signer::from_seed(&root.to_bytes());
    let phone_signer = keywire::identity::Signer::from_seed(&[60; 32]);
    let signed_member = |n, signer: &[u8; 32], expiry| {
        let mut grant = record::parse(&member(&root, &network, n, expiry), &network, "keywire")
            .unwrap()
            .payload;
        grant.subject_signing_key = signer.to_vec().into();
        record::sign(&root_signer, &network, &grant, "keywire").unwrap()
    };
    let phone = signed_member(4, &phone_signer.public(), NOW as u64 + 60_000);
    let tablet = signed_member(5, &phone_signer.public(), NOW as u64 + 60_000);
    assert!(
        state
            .apply(&[phone, tablet], NOW)
            .unwrap()
            .results
            .iter()
            .all(|r| r.accepted)
    );
    let statement =
        Statement::sign(&phone_signer, &network, "doc.approve", b"v1", "keywire").unwrap();
    assert_eq!(
        state
            .verify_statement(&statement, "doc.approve", NOW)
            .unwrap_err(),
        Error::Conflict
    );
    for n in [4, 5] {
        assert_eq!(
            state.admit(&noise(n).try_into().unwrap(), NOW).unwrap().0,
            Role::Member
        );
    }
    let renewal = signed_member(5, &root_signer.public(), NOW as u64 + 120_000);
    assert!(state.apply(&[renewal], NOW).unwrap().results[0].accepted);
    assert!(
        state
            .verify_statement(&statement, "doc.approve", NOW)
            .is_ok()
    );
    let owner_statement =
        Statement::sign(&root_signer, &network, "doc.approve", &[], "keywire").unwrap();
    assert_eq!(
        state
            .verify_statement(&owner_statement, "doc.approve", NOW)
            .unwrap_err(),
        Error::Conflict
    );
}

#[test]
fn removal_reissues_member_signing_key_and_later_plain_grant_drops_it() {
    use keywire::{
        roster::store::{Grant, GrantKind, MemoryStore, Roster},
        statement::{Error, Statement},
    };
    use std::sync::Arc;
    let (_, root, network, genesis) = genesis();
    let root_signer = keywire::identity::Signer::from_seed(&root.to_bytes());
    let child = keywire::identity::Signer::from_seed(&[2; 32]);
    let phone = keywire::identity::Signer::from_seed(&[60; 32]);
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    roster.apply(&[genesis], NOW).unwrap();
    let mut add = Grant::new(GrantKind::OwnerAdd);
    add.noise = Some(x25519_dalek::PublicKey::from(
        <[u8; 32]>::try_from(noise(2)).unwrap(),
    ));
    add.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&child.public()).unwrap());
    add.name = "child".into();
    roster.grant(&root_signer, &add, NOW).unwrap();
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(
        <[u8; 32]>::try_from(noise(4)).unwrap(),
    ));
    member.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&phone.public()).unwrap());
    member.name = "phone".into();
    member.expires_ms = NOW as u64 + 60_000;
    roster.grant(&root_signer, &member, NOW).unwrap();
    member.expires_ms += 60_000;
    roster.grant(&child, &member, NOW).unwrap();
    roster
        .remove_owner(
            &root_signer,
            &ed25519_dalek::VerifyingKey::from_bytes(&child.public()).unwrap(),
            NOW,
        )
        .unwrap();
    let statement = Statement::sign(&phone, &network, "doc.approve", &[], "keywire").unwrap();
    assert_eq!(
        roster
            .snapshot()
            .unwrap()
            .verify_statement(&statement, "doc.approve", NOW)
            .unwrap()
            .noise,
        noise(4).as_slice()
    );
    member.signing = None;
    member.expires_ms += 60_000;
    roster.grant(&root_signer, &member, NOW).unwrap();
    assert_eq!(
        roster
            .snapshot()
            .unwrap()
            .verify_statement(&statement, "doc.approve", NOW)
            .unwrap_err(),
        Error::NotSigner
    );
    let mut invalid_key = [0; 32];
    invalid_key[0] = 1;
    member.raw_signing = Some(invalid_key);
    member.expires_ms += 60_000;
    assert!(roster.grant(&root_signer, &member, NOW).is_err());
}

#[test]
fn opening_a_large_reversed_store_restores_the_whole_roster() {
    use keywire::roster::store::{MemoryStore, Roster, RosterStore};
    use std::sync::Arc;
    let signers = [make_key(1), make_key(2), make_key(3)];
    let network = network_id(&signers[0].verifying_key().to_bytes(), "keywire").unwrap();
    let mut records = Vec::new();
    for (index, signer) in signers.iter().enumerate() {
        records.push(owner_grant(&signers[0], &network, signer, index as u32 + 1));
    }
    for signer in &signers {
        for index in 0..180 {
            let payload = RecordPayload {
                kind: 1,
                seq: NOW as u64 + 10 + index as u64,
                subject_noise_key: noise(index + 10).into(),
                name: "member".into(),
                expires_ms: NOW as u64 + 3_600_000,
                ..Default::default()
            };
            records.push(
                record::sign(
                    &keywire::identity::Signer::from_seed(&signer.to_bytes()),
                    &network,
                    &payload,
                    "keywire",
                )
                .unwrap(),
            );
        }
    }
    records.reverse();
    let store = Arc::new(MemoryStore::default());
    store.save(&records).unwrap();
    let (roster, _) = Roster::open(network, "keywire", store, NOW).unwrap();
    let state = roster.snapshot().unwrap();
    assert_eq!(state.records().len(), 543);
    assert_eq!(state.members(NOW).len(), 180);
    assert_eq!(state.owners().len(), 3);
}

#[test]
fn generated_owner_nodes_are_distinct_and_conflicts_resolve_on_removal() {
    use keywire::{
        identity::Signer,
        roster::store::{Grant, GrantKind, MemoryStore, Roster},
    };
    use std::sync::Arc;
    let signers = [
        Signer::from_seed(&[1; 32]),
        Signer::from_seed(&[2; 32]),
        Signer::from_seed(&[3; 32]),
    ];
    let keys = [[1; 32], [2; 32], [3; 32]];
    let network = network_id(&signers[0].public(), "keywire").unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let grant = |index: usize, node_id| {
        let mut grant = Grant::new(GrantKind::OwnerAdd);
        grant.noise = Some(x25519_dalek::PublicKey::from(keys[index]));
        grant.signing =
            Some(ed25519_dalek::VerifyingKey::from_bytes(&signers[index].public()).unwrap());
        grant.name = "node".into();
        grant.node_id = node_id;
        roster.grant(&signers[0], &grant, NOW).unwrap();
    };
    grant(0, [0; 16]);
    grant(1, [0; 16]);
    let root_node = roster.node_of(&keys[0]).unwrap().unwrap();
    let shared_node = roster.node_of(&keys[1]).unwrap().unwrap();
    assert_ne!(root_node, [0; 16]);
    assert_ne!(shared_node, [0; 16]);
    assert_ne!(root_node, shared_node);
    grant(2, shared_node);
    let snapshot = roster.snapshot().unwrap();
    for owner in snapshot.owners() {
        assert_eq!(owner.conflict, owner.node_id == shared_node);
        assert_eq!(
            snapshot.node_of(&owner.noise_key),
            (!owner.conflict).then_some(owner.node_id)
        );
    }
    assert_eq!(roster.node_of(&[99; 32]).unwrap(), None);
    assert!(snapshot.admit(&keys[0], NOW).is_some());
    assert!(snapshot.admit(&keys[1], NOW).is_none());
    assert!(snapshot.admit(&keys[2], NOW).is_none());
    roster
        .remove_owner(
            &signers[0],
            &ed25519_dalek::VerifyingKey::from_bytes(&signers[1].public()).unwrap(),
            NOW,
        )
        .unwrap();
    assert_eq!(roster.node_of(&keys[2]).unwrap(), Some(shared_node));
    assert!(roster.snapshot().unwrap().admit(&keys[2], NOW).is_some());
}

#[test]
fn removing_an_owner_publishes_and_saves_the_complete_regrant_once() {
    use keywire::{
        identity::Signer,
        roster::store::{Grant, GrantKind, Roster, RosterStore, StoreError},
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    #[derive(Debug, Default)]
    struct CountingStore {
        records: Mutex<Vec<Vec<u8>>>,
        saves: AtomicUsize,
    }
    impl RosterStore for CountingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            Ok(self.records.lock().unwrap().clone())
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
            *self.records.lock().unwrap() = records.to_vec();
            self.saves.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }
    let signers = [
        Signer::from_seed(&[1; 32]),
        Signer::from_seed(&[2; 32]),
        Signer::from_seed(&[3; 32]),
    ];
    let network = network_id(&signers[0].public(), "keywire").unwrap();
    let store = Arc::new(CountingStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), NOW).unwrap();
    let roster = Arc::new(roster);
    for index in 0..3 {
        let mut grant = Grant::new(GrantKind::OwnerAdd);
        grant.noise = Some(x25519_dalek::PublicKey::from([(index + 1) as u8; 32]));
        grant.signing =
            Some(ed25519_dalek::VerifyingKey::from_bytes(&signers[index].public()).unwrap());
        grant.name = format!("owner-{index}");
        roster
            .grant(&signers[index.saturating_sub(1)], &grant, NOW)
            .unwrap();
    }
    for index in 0..2 {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(x25519_dalek::PublicKey::from([(index + 4) as u8; 32]));
        grant.name = format!("member-{index}");
        grant.expires_ms = (NOW + (index as i64 + 1) * 3_600_000) as u64;
        roster.grant(&signers[index + 1], &grant, NOW).unwrap();
    }
    let count = Arc::new(AtomicUsize::new(0));
    let weak = Arc::downgrade(&roster);
    let observed = count.clone();
    roster
        .watch(Arc::new(move || {
            let state = weak.upgrade().unwrap().snapshot().unwrap();
            assert!(state.admit(&[2; 32], NOW).is_none());
            for key in [[3; 32], [4; 32], [5; 32]] {
                assert!(state.admit(&key, NOW).is_some());
            }
            observed.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    let before_saves = store.saves.load(Ordering::SeqCst);
    roster
        .remove_owner(
            &signers[0],
            &ed25519_dalek::VerifyingKey::from_bytes(&signers[1].public()).unwrap(),
            NOW,
        )
        .unwrap();
    assert_eq!(store.saves.load(Ordering::SeqCst), before_saves + 1);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let snapshot = roster.snapshot().unwrap();
    let members = snapshot.members(NOW);
    assert_eq!(members.len(), 2);
    assert!(
        members
            .iter()
            .any(|m| m.name == "member-0" && m.expires_ms == (NOW + 3_600_000) as u64)
    );
    let (restored, _) = Roster::open(network, "keywire", store, NOW).unwrap();
    let restored = restored.snapshot().unwrap();
    assert_eq!(restored.owners().len(), 2);
    assert_eq!(restored.members(NOW).len(), 2);
}

#[test]
fn issued_owner_member_and_revocation_control_admission() {
    use keywire::{
        identity::Signer,
        roster::{
            state::Role,
            store::{Grant, GrantKind, MemoryStore, Roster},
        },
    };
    use std::sync::Arc;
    let signer = Signer::from_seed(&[1; 32]);
    assert_eq!(signer.public(), Signer::from_seed(&[1; 32]).public());
    let network = network_id(&signer.public(), "keywire").unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
    let mut owner = Grant::new(GrantKind::OwnerAdd);
    owner.noise = Some([1; 32].into());
    owner.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&signer.public()).unwrap());
    owner.name = "node".into();
    roster.grant(&signer, &owner, NOW).unwrap();
    assert_eq!(
        roster.snapshot().unwrap().admit(&[1; 32], NOW),
        Some((Role::Owner, "node"))
    );
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some([2; 32].into());
    member.name = "device".into();
    member.expires_ms = (NOW + 3_600_000) as u64;
    roster.grant(&signer, &member, NOW).unwrap();
    let snapshot = roster.snapshot().unwrap();
    assert_eq!(
        snapshot.admit(&[2; 32], NOW),
        Some((Role::Member, "device"))
    );
    let members = snapshot.members(NOW);
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].seq, NOW as u64 + 1);
    assert_eq!(members[0].signer, signer.public());
    let credentials = snapshot.credentials(&[2; 32], NOW);
    for target in [network, [99; 32]] {
        let (fresh, _) =
            Roster::open(target, "keywire", Arc::new(MemoryStore::default()), NOW).unwrap();
        fresh.apply(&credentials, NOW).unwrap();
        assert_eq!(
            fresh.snapshot().unwrap().admit(&[2; 32], NOW).is_some(),
            target == network
        );
    }
    let mut revoke = Grant::new(GrantKind::Revoke);
    revoke.noise = Some([2; 32].into());
    roster.grant(&signer, &revoke, NOW).unwrap();
    assert!(roster.snapshot().unwrap().admit(&[2; 32], NOW).is_none());
}

#[test]
fn persistence_failure_never_publishes_or_notifies_and_duplicates_skip_save() {
    use keywire::{
        identity::Signer,
        roster::store::{Grant, GrantKind, Roster, RosterStore, StoreError},
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    #[derive(Debug, Default)]
    struct FailingStore {
        fail: AtomicBool,
        records: Mutex<Vec<Vec<u8>>>,
    }
    impl RosterStore for FailingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            Ok(self.records.lock().unwrap().clone())
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(StoreError::Failure("save failed".into()));
            }
            *self.records.lock().unwrap() = records.to_vec();
            Ok(())
        }
    }
    let (_, key, network, genesis) = genesis();
    let signer = Signer::from_seed(&key.to_bytes());
    let store = Arc::new(FailingStore::default());
    store.fail.store(true, Ordering::SeqCst);
    let (roster, changed) = Roster::open(network, "keywire", store.clone(), NOW).unwrap();
    assert!(roster.apply(std::slice::from_ref(&genesis), NOW).is_err());
    assert!(roster.snapshot().unwrap().records().is_empty());
    let mut owner = Grant::new(GrantKind::OwnerAdd);
    owner.noise = Some([1; 32].into());
    owner.signing = Some(key.verifying_key());
    owner.name = "owner".into();
    assert!(roster.grant(&signer, &owner, NOW).is_err());
    assert!(roster.snapshot().unwrap().admit(&[1; 32], NOW).is_none());
    assert!(changed.try_recv().is_err());
    store.fail.store(false, Ordering::SeqCst);
    assert!(
        roster
            .apply(std::slice::from_ref(&genesis), NOW)
            .unwrap()
            .changed
    );
    let before = store.load().unwrap();
    store.fail.store(true, Ordering::SeqCst);
    assert!(!roster.apply(&[genesis], NOW).unwrap().changed);
    assert_eq!(store.load().unwrap(), before);
}
