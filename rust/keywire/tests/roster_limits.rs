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
    assert_eq!(
        state
            .apply(&vec![genesis; MAX_BATCH + 1], NOW)
            .unwrap_err()
            .code(),
        "limit"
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
    let before = state.records();
    assert_eq!(
        state
            .apply(&[revoke(&key, &network, 9999, NOW as u64)], NOW)
            .unwrap_err()
            .code(),
        "limit"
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
    let (mut state, key, network, _) = genesis();
    let result = state
        .apply_revocations(&[member(&key, &network, 45, NOW as u64 + 1000)], NOW)
        .unwrap();
    assert_eq!(result.results[0].code, Some("kind"));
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
    assert_eq!(state.apply(&[extra], NOW).unwrap_err().code(), "limit");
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
