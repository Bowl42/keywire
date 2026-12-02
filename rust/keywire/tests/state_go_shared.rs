//! Shared-index behavior ported from the Go shared collection tests.
use keywire::state::{
    limits::{Limits, SharedLimits},
    shared::{self, Entry, Index, Outcome},
};
use sha2::{Digest, Sha256};

const NOW: i64 = 1_800_000_000_000;
fn entry(id: &str, counter: u32) -> Entry {
    Entry {
        id: id.into(),
        value: b"v".to_vec(),
        deleted: false,
        time_ms: NOW as u64,
        counter,
        writer: [1; 32],
    }
}
fn scratch(index: &Index) -> [[u8; 32]; 16] {
    let mut states: [Sha256; 16] = std::array::from_fn(|_| Sha256::new());
    for e in index.entries() {
        states[shared::bucket(index.collection(), &e.id)]
            .update(shared::hash(index.collection(), e));
    }
    states.map(|h| h.finalize().into())
}
#[test]
fn digests_follow_changes() {
    let mut index = Index::new("settings".into(), SharedLimits::default()).unwrap();
    assert_eq!(index.digests(), scratch(&index));
    for i in 0..40 {
        let id = format!("{}x", char::from(b'a' + (i % 26) as u8));
        let mut stage = index.stage();
        assert_eq!(stage.merge(entry(&id, i), NOW, false), Outcome::Applied);
        stage.commit();
        assert_eq!(index.digests(), scratch(&index));
    }
    index.remove("bx");
    assert_eq!(index.digests(), scratch(&index));
    let mut e = entry("cx", 0);
    e.time_ms += 1;
    e.deleted = true;
    e.value.clear();
    let mut stage = index.stage();
    assert_eq!(stage.merge(e, NOW, false), Outcome::Applied);
    stage.commit();
    assert_eq!(index.digests(), scratch(&index));
    let equal = index.digests();
    assert_eq!(index.differing(&equal).count(), 0);
    let mut different = equal;
    different[shared::bucket("settings", "cx")][0] ^= 1;
    assert!(index.differing(&different).any(|e| e.id == "cx"));
}
#[test]
fn staged_writes_count_and_preserve_first_changed_order() {
    let limits = SharedLimits {
        max_entries: 2,
        ..SharedLimits::default()
    }
    .with_defaults(Limits::default())
    .unwrap();
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut stage = index.stage();
    assert_eq!(stage.merge(entry("a", 0), NOW, true), Outcome::Applied);
    assert_eq!(stage.merge(entry("b", 0), NOW, true), Outcome::Applied);
    assert_eq!(stage.merge(entry("a", 1), NOW, true), Outcome::Applied);
    assert_eq!(stage.merge(entry("c", 0), NOW, true), Outcome::Full);
    assert_eq!(stage.next(NOW), (NOW as u64, 2));
    assert_eq!(
        stage
            .changed()
            .map(|e| (e.id.as_str(), e.counter))
            .collect::<Vec<_>>(),
        [("a", 1), ("b", 0)]
    );
    stage.commit();
    assert_eq!((index.len(), index.bytes()), (2, 4));
    assert_eq!(
        index
            .lapsed(NOW + limits.retention_ms as i64 + 3600000)
            .count(),
        0
    );
    let mut deletion = entry("a", 2);
    deletion.deleted = true;
    deletion.value.clear();
    let mut stage = index.stage();
    assert_eq!(stage.merge(deletion, NOW, false), Outcome::Applied);
    stage.commit();
    assert_eq!(
        index
            .lapsed(NOW + limits.retention_ms as i64 + 1)
            .collect::<Vec<_>>(),
        ["a"]
    );
}
#[test]
fn entries_are_convergent_when_merged_in_different_orders() {
    let mut a = Index::new("settings".into(), SharedLimits::default()).unwrap();
    let mut b = Index::new("settings".into(), SharedLimits::default()).unwrap();
    let candidates = [
        entry("a", 0),
        entry("b", 0),
        entry("a", 2),
        entry("a", 1),
        entry("c", 3),
    ];
    for e in &candidates {
        let mut s = a.stage();
        s.merge(e.clone(), NOW, false);
        s.commit();
    }
    for e in candidates.iter().rev() {
        let mut s = b.stage();
        s.merge(e.clone(), NOW, false);
        s.commit();
    }
    assert_eq!(
        a.entries().collect::<Vec<_>>(),
        b.entries().collect::<Vec<_>>()
    );
    assert_eq!(a.digests(), b.digests());
}

#[test]
fn rebuilding_accepts_old_writes_and_enforces_capacity() {
    let limits = SharedLimits {
        max_entries: 1,
        ..SharedLimits::default()
    };
    let mut index = Index::new("settings".into(), limits).unwrap();
    let mut future = entry("a", 2);
    future.time_ms += 1000;
    assert_eq!(index.set(future), Outcome::Applied);
    let old = entry("a", 0);
    assert_eq!(index.set(old.clone()), Outcome::Applied);
    assert_eq!(index.get("a"), Some(&old));
    assert_eq!(index.set(entry("b", 0)), Outcome::Full);
    assert_eq!(index.len(), 1);
}
