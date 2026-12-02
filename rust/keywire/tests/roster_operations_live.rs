use keywire::{
    identity::{Keypair, Signer},
    roster::{
        network_id,
        store::{Grant, GrantKind, MemoryStore, Roster},
    },
    roster_operations::RosterExt,
};
use std::sync::Arc;

#[test]
fn pristine_and_network_name_follow_roster_changes() {
    let genesis = Signer::from_seed(&[17; 32]);
    let key = Keypair::from_private([19; 32]);
    let network = network_id(&genesis.public(), "keywire").unwrap();
    let now = 1_800_000_000_000;
    let store = Arc::new(MemoryStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), now).unwrap();
    assert!(roster.pristine(&genesis.public(), &key.public).unwrap());
    assert!(!roster.pristine(&[0; 32], &key.public).unwrap());
    assert_eq!(roster.network_name().unwrap(), None);
    let mut owner = Grant::new(GrantKind::OwnerAdd);
    owner.noise = Some(x25519_dalek::PublicKey::from(key.public));
    owner.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&genesis.public()).unwrap());
    owner.name = "owner".into();
    roster.grant(&genesis, &owner, now).unwrap();
    assert!(roster.pristine(&genesis.public(), &key.public).unwrap());
    assert!(!roster.pristine(&genesis.public(), &[2; 32]).unwrap());
    let mut name = Grant::new(GrantKind::Network);
    name.name = "network name".into();
    roster.grant(&genesis, &name, now + 1).unwrap();
    assert!(roster.pristine(&genesis.public(), &key.public).unwrap());
    assert_eq!(
        roster.network_name().unwrap().as_deref(),
        Some("network name")
    );
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(
        Keypair::from_private([20; 32]).public,
    ));
    member.name = "member".into();
    member.expires_ms = (now + 3_600_000) as u64;
    roster.grant(&genesis, &member, now + 2).unwrap();
    assert!(!roster.pristine(&genesis.public(), &key.public).unwrap());
    let other = Signer::from_seed(&[22; 32]);
    let mut other_owner = Grant::new(GrantKind::OwnerAdd);
    other_owner.noise = Some(x25519_dalek::PublicKey::from(
        Keypair::from_private([23; 32]).public,
    ));
    other_owner.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&other.public()).unwrap());
    other_owner.name = "other owner".into();
    roster.grant(&genesis, &other_owner, now + 3).unwrap();
    for offset in 4..7 {
        roster.grant(&genesis, &name, now + offset).unwrap();
    }
    name.name = "other owner's name".into();
    roster.grant(&other, &name, now + 7).unwrap();
    assert_eq!(
        roster.network_name().unwrap().as_deref(),
        Some("other owner's name")
    );
    let (restored, _) = Roster::open(network, "keywire", store, now + 7).unwrap();
    assert!(!restored.pristine(&genesis.public(), &key.public).unwrap());
    assert_eq!(
        restored.network_name().unwrap().as_deref(),
        Some("other owner's name")
    );
}

#[derive(Debug, Default)]
struct CountingStore {
    inner: MemoryStore,
    saves: std::sync::atomic::AtomicUsize,
    fail: std::sync::atomic::AtomicBool,
}
impl keywire::roster::store::RosterStore for CountingStore {
    fn load(&self) -> Result<Vec<Vec<u8>>, keywire::roster::store::StoreError> {
        self.inner.load()
    }
    fn save(&self, records: &[Vec<u8>]) -> Result<(), keywire::roster::store::StoreError> {
        use std::sync::atomic::Ordering;
        self.saves.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(keywire::roster::store::StoreError::Failure(
                "save failed".into(),
            ));
        }
        self.inner.save(records)
    }
}

#[test]
fn owner_removal_publishes_replacement_grants_atomically() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let root = Signer::from_seed(&[31; 32]);
    let child = Signer::from_seed(&[32; 32]);
    let grandchild = Signer::from_seed(&[33; 32]);
    let keys: Vec<_> = (31..=35)
        .map(|v| Keypair::from_private([v; 32]).public)
        .collect();
    let network = network_id(&root.public(), "keywire").unwrap();
    let store = Arc::new(CountingStore::default());
    let now = 1_800_000_000_000;
    let (roster, _) = Roster::open(network, "keywire", store.clone(), now).unwrap();
    let roster = Arc::new(roster);
    for (signer, subject, noise) in [
        (&root, &root, keys[0]),
        (&root, &child, keys[1]),
        (&child, &grandchild, keys[2]),
    ] {
        let mut grant = Grant::new(GrantKind::OwnerAdd);
        grant.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&subject.public()).unwrap());
        grant.noise = Some(x25519_dalek::PublicKey::from(noise));
        grant.name = "owner".into();
        roster.grant(signer, &grant, now).unwrap();
    }
    for (signer, noise) in [(&child, keys[3]), (&grandchild, keys[4])] {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(x25519_dalek::PublicKey::from(noise));
        grant.name = "member".into();
        grant.expires_ms = (now + 3_600_000) as u64;
        roster.grant(signer, &grant, now).unwrap();
    }
    let before_saves = store.saves.load(Ordering::SeqCst);
    let notifications = Arc::new(AtomicUsize::new(0));
    let count = notifications.clone();
    let watched = roster.clone();
    let observed = keys.clone();
    let token = roster
        .watch(Arc::new(move || {
            let state = watched.snapshot().unwrap();
            assert!(state.admit(&observed[1], now).is_none());
            for key in &observed[2..] {
                assert!(state.admit(key, now).is_some());
            }
            count.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    let child_key = ed25519_dalek::VerifyingKey::from_bytes(&child.public()).unwrap();
    roster.remove_owner(&root, &child_key, now).unwrap();
    assert_eq!(store.saves.load(Ordering::SeqCst), before_saves + 1);
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    let (restored, _) = Roster::open(network, "keywire", store, now).unwrap();
    let state = restored.snapshot().unwrap();
    assert_eq!(state.owners().len(), 2);
    assert_eq!(state.members(now).len(), 2);
    roster.unwatch(token).unwrap();
}

#[test]
fn owner_removal_save_failure_keeps_state_and_watchers_unchanged() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let root = Signer::from_seed(&[41; 32]);
    let child = Signer::from_seed(&[42; 32]);
    let network = network_id(&root.public(), "keywire").unwrap();
    let store = Arc::new(CountingStore::default());
    let now = 1_800_000_000_000;
    let (roster, changed) = Roster::open(network, "keywire", store.clone(), now).unwrap();
    for (subject, seed) in [(&root, 41), (&child, 42)] {
        let mut grant = Grant::new(GrantKind::OwnerAdd);
        grant.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&subject.public()).unwrap());
        grant.noise = Some(x25519_dalek::PublicKey::from(
            Keypair::from_private([seed; 32]).public,
        ));
        grant.name = "owner".into();
        roster.grant(&root, &grant, now).unwrap();
    }
    while changed.try_recv().is_ok() {}
    let before = roster.snapshot().unwrap().records();
    let notifications = Arc::new(AtomicUsize::new(0));
    let count = notifications.clone();
    let token = roster
        .watch(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    store.fail.store(true, Ordering::SeqCst);
    let child_key = ed25519_dalek::VerifyingKey::from_bytes(&child.public()).unwrap();
    assert!(roster.remove_owner(&root, &child_key, now).is_err());
    assert_eq!(roster.snapshot().unwrap().records(), before);
    assert_eq!(notifications.load(Ordering::SeqCst), 0);
    assert!(changed.try_recv().is_err());
    roster.unwatch(token).unwrap();
}

#[test]
fn owner_removal_refuses_unreissuable_member_without_publishing() {
    let root = Signer::from_seed(&[51; 32]);
    let child = Signer::from_seed(&[52; 32]);
    let network = network_id(&root.public(), "keywire").unwrap();
    let store = Arc::new(CountingStore::default());
    let now = 1_800_000_000_000;
    let day = 24 * 60 * 60 * 1000;
    let (roster, changed) = Roster::open(network, "keywire", store.clone(), now).unwrap();
    for (subject, seed) in [(&root, 51), (&child, 52)] {
        let mut grant = Grant::new(GrantKind::OwnerAdd);
        grant.signing = Some(ed25519_dalek::VerifyingKey::from_bytes(&subject.public()).unwrap());
        grant.noise = Some(x25519_dalek::PublicKey::from(
            Keypair::from_private([seed; 32]).public,
        ));
        grant.name = "owner".into();
        roster.grant(&root, &grant, now).unwrap();
    }
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(
        Keypair::from_private([53; 32]).public,
    ));
    member.name = "member".into();
    member.expires_ms = (now + 32 * day) as u64;
    roster.grant(&child, &member, now + day).unwrap();
    while changed.try_recv().is_ok() {}
    let before = roster.snapshot().unwrap().records();
    let child_key = ed25519_dalek::VerifyingKey::from_bytes(&child.public()).unwrap();
    assert!(roster.remove_owner(&root, &child_key, now).is_err());
    assert_eq!(roster.snapshot().unwrap().records(), before);
    assert!(changed.try_recv().is_err());
}
