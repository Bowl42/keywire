use keywire::nodekit::invites::{DEFAULT_MAX_TTL, Error, Invites, MIN_TTL, TTL_CEILING};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[test]
fn lifetimes_capacity_reclaim_and_single_use() {
    assert!(matches!(
        Invites::new(TTL_CEILING + Duration::from_nanos(1)),
        Err(Error::Ttl)
    ));
    let store = Invites::default();
    let now = Instant::now();
    for ttl in [
        Duration::ZERO,
        MIN_TTL - Duration::from_nanos(1),
        DEFAULT_MAX_TTL + Duration::from_nanos(1),
    ] {
        assert!(matches!(store.open(ttl), Err(Error::Ttl)));
    }
    let (first, end) = store
        .open_with(MIN_TTL, now, |bytes| {
            bytes.fill(1);
            Ok(())
        })
        .unwrap();
    assert_eq!(end, now + MIN_TTL);
    assert!(matches!(
        store.open_with(MIN_TTL, now, |bytes| {
            bytes.fill(1);
            Ok(())
        }),
        Err(Error::Random)
    ));
    assert!(store.use_invite(first.id, now).unwrap());
    assert!(!store.use_invite(first.id, now).unwrap());
    for i in 1..=8 {
        store
            .open_with(MIN_TTL, now, |bytes| {
                bytes.fill(i);
                Ok(())
            })
            .unwrap();
    }
    assert!(matches!(store.open(MIN_TTL), Err(Error::Full)));
    assert!(store.list(end).unwrap().is_empty());
    assert!(!store.use_invite([1; 16], end).unwrap());
    assert!(
        store
            .open_with(MIN_TTL, end, |_| Err(Error::Random))
            .is_err()
    );
    assert!(store.list(end).unwrap().is_empty());
}
#[test]
fn simultaneous_spenders_only_one_wins() {
    let store = Arc::new(Invites::default());
    let (invite, _) = store.open(Duration::from_secs(60)).unwrap();
    let mut threads = Vec::new();
    for _ in 0..16 {
        let store = store.clone();
        let id = invite.id;
        threads.push(std::thread::spawn(move || {
            store.use_invite(id, Instant::now()).unwrap()
        }));
    }
    assert_eq!(
        threads
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum::<usize>(),
        1
    );
}
