use keywire::nodekit::invites::{DEFAULT_MAX_TTL, Error, Invites, MIN_TTL, TTL_CEILING};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[test]
fn configured_maximum_ttl_matches_go_boundaries() {
    let max = Duration::from_secs(7 * 24 * 60 * 60);
    let store = Invites::new(max).unwrap();
    let now = Instant::now();
    let (_, expiry) = store
        .open_with(max, now, |bytes| {
            bytes.fill(1);
            Ok(())
        })
        .unwrap();
    assert_eq!(expiry, now + max);
    assert!(matches!(
        store.open(max + Duration::from_nanos(1)),
        Err(Error::Ttl)
    ));
    for invalid in [
        MIN_TTL - Duration::from_nanos(1),
        TTL_CEILING + Duration::from_nanos(1),
    ] {
        assert!(matches!(Invites::new(invalid), Err(Error::Ttl)));
    }
    // Duration cannot represent Go's negative configuration values.
    assert!(Invites::new(Duration::ZERO).is_ok());
}

#[test]
fn lifetimes_capacity_reclaim_and_single_use() {
    assert!(matches!(
        Invites::new(TTL_CEILING + Duration::from_nanos(1)),
        Err(Error::Ttl)
    ));
    let store = Invites::default();
    let now = Instant::now();
    assert!(store.list(now).unwrap().is_empty());
    assert!(!store.use_invite([1; 16], now).unwrap());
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
    let (second, _) = store
        .open_with(DEFAULT_MAX_TTL, now, |bytes| {
            bytes.fill(2);
            Ok(())
        })
        .unwrap();
    let mut listed = store.list(now).unwrap();
    assert_eq!(
        listed.iter().map(|invite| invite.id).collect::<Vec<_>>(),
        [first.id, second.id]
    );
    listed[0].secret[0] ^= 1;
    assert_eq!(store.list(now).unwrap()[0].secret, first.secret);
    assert!(store.use_invite(first.id, now).unwrap());
    assert!(!store.use_invite(first.id, now).unwrap());
    store.close(second.id).unwrap();
    store.close(second.id).unwrap();
    assert!(!store.use_invite(second.id, now).unwrap());
    assert!(store.list(now).unwrap().is_empty());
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
    let (reclaimed, reclaimed_end) = store
        .open_with(MIN_TTL, end, |bytes| {
            bytes.fill(10);
            Ok(())
        })
        .unwrap();
    assert_eq!(reclaimed_end, end + MIN_TTL);
    assert_eq!(store.list(end).unwrap().len(), 1);
    assert!(!store.use_invite(reclaimed.id, reclaimed_end).unwrap());
    assert!(store.list(reclaimed_end).unwrap().is_empty());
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

#[test]
fn concurrent_open_list_use_and_close_keep_invites_independent() {
    let store = Arc::new(Invites::default());
    let mut threads = Vec::new();
    for _ in 0..8 {
        let store = store.clone();
        threads.push(std::thread::spawn(move || {
            for _ in 0..8 {
                let (invite, _) = match store.open(Duration::from_secs(60)) {
                    Ok(invite) => invite,
                    Err(Error::Full) => continue,
                    Err(error) => panic!("unexpected invitation error: {error}"),
                };
                store.list(Instant::now()).unwrap();
                assert!(store.use_invite(invite.id, Instant::now()).unwrap());
                store.close(invite.id).unwrap();
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(store.list(Instant::now()).unwrap().is_empty());
}

#[test]
fn refusal_does_not_draw_randomness_or_change_existing_invitations() {
    use keywire::pairing::MAX_INVITES;

    let store = Invites::default();
    let now = Instant::now();
    for byte in 1..=MAX_INVITES as u8 {
        store
            .open_with(MIN_TTL, now, |bytes| {
                bytes.fill(byte);
                Ok(())
            })
            .unwrap();
    }
    let before = store.list(now).unwrap();
    let mut calls = 0;
    assert_eq!(
        store
            .open_with(MIN_TTL, now, |_| {
                calls += 1;
                Ok(())
            })
            .unwrap_err(),
        Error::Full
    );
    assert_eq!(
        store
            .open_with(Duration::ZERO, now, |_| {
                calls += 1;
                Ok(())
            })
            .unwrap_err(),
        Error::Ttl
    );
    assert_eq!(calls, 0);
    let after = store.list(now).unwrap();
    assert_eq!(after.len(), before.len());
    for (actual, expected) in after.iter().zip(&before) {
        assert_eq!(actual.id, expected.id);
        assert_eq!(actual.secret, expected.secret);
    }

    let expiry = now + MIN_TTL;
    let mut draws = 0;
    assert_eq!(
        store
            .open_with(MIN_TTL, expiry, |bytes| {
                draws += 1;
                bytes.fill(42);
                if draws == 2 {
                    Err(Error::Random)
                } else {
                    Ok(())
                }
            })
            .unwrap_err(),
        Error::Random
    );
    assert_eq!(draws, 2);
    assert!(store.list(expiry).unwrap().is_empty());
    let (new, _) = store
        .open_with(MIN_TTL, expiry, |bytes| {
            bytes.fill(42);
            Ok(())
        })
        .unwrap();
    assert_eq!(new.id, [42; 16]);
}
