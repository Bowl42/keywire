use keywire::{
    guest::Grantee,
    relay::{
        admission::{Admission, Claim},
        sessions::{Error, Limits, Sessions},
    },
    roster::state::{Rank, Role},
};
use std::time::{Duration, Instant};

fn owner(signing: u8, seq: u64) -> Admission {
    Admission::Device {
        role: Role::Owner,
        name: String::new(),
        claim: Some(Claim {
            node: [1; 16],
            signing_key: [signing; 32],
            rank: Rank { seq, id: [0; 32] },
        }),
    }
}
fn member() -> Admission {
    Admission::Device {
        role: Role::Member,
        name: String::new(),
        claim: None,
    }
}
fn pair() -> Admission {
    Admission::Pairing {
        node: [1; 16],
        knock: false,
    }
}
fn guest(id: u8, anonymous: bool) -> Admission {
    Admission::Guest {
        grantee: Grantee {
            id: [id; 32],
            anonymous,
        },
        node: [1; 16],
        expires_ms: None,
    }
}

#[test]
fn replacement_is_atomic_and_obeys_owner_rank() {
    let mut sessions = Sessions::new(Limits {
        sessions: 1,
        sessions_per_network: 1,
        ..Default::default()
    })
    .unwrap();
    let now = Instant::now();
    let a = sessions
        .attach([1; 32], [1; 32], owner(1, 1), now)
        .unwrap()
        .id;
    assert!(matches!(
        sessions.attach([1; 32], [2; 32], owner(2, 5), now),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        sessions.attach([1; 32], [2; 32], owner(1, 1), now),
        Err(Error::Conflict)
    ));
    let b = sessions.attach([1; 32], [2; 32], owner(1, 2), now).unwrap();
    assert_eq!(b.replaced, Some(a));
    assert!(!sessions.remove(a));
    assert_eq!(sessions.node([1; 32], [1; 16]), Some(b.id));
    assert!(matches!(
        sessions.attach([1; 32], [3; 32], member(), now),
        Err(Error::Full)
    ));
    assert!(sessions.remove(b.id));
    assert!(sessions.is_empty());
}

#[test]
fn pairing_requires_target_and_enforces_limits_and_rate() {
    let now = Instant::now();
    let mut sessions = Sessions::new(Limits {
        pairings_per_node: 1,
        pairings_per_node_minute: 2,
        ..Default::default()
    })
    .unwrap();
    assert!(matches!(
        sessions.attach([1; 32], [3; 32], pair(), now),
        Err(Error::Unreachable)
    ));
    sessions.attach([1; 32], [1; 32], owner(1, 1), now).unwrap();
    let a = sessions.attach([1; 32], [3; 32], pair(), now).unwrap().id;
    assert!(matches!(
        sessions.attach([1; 32], [4; 32], pair(), now),
        Err(Error::Full)
    ));
    sessions.remove(a);
    let b = sessions.attach([1; 32], [4; 32], pair(), now).unwrap().id;
    sessions.remove(b);
    assert!(matches!(
        sessions.attach([1; 32], [5; 32], pair(), now),
        Err(Error::Full)
    ));
    assert!(
        sessions
            .attach([1; 32], [5; 32], pair(), now + Duration::from_secs(60))
            .is_ok()
    );
}

#[test]
fn anonymous_guests_share_the_grantee_quota() {
    let now = Instant::now();
    let mut sessions = Sessions::new(Limits {
        guests_per_grantee: 1,
        ..Default::default()
    })
    .unwrap();
    sessions
        .attach([1; 32], [1; 32], guest(1, true), now)
        .unwrap();
    assert!(matches!(
        sessions.attach([1; 32], [2; 32], guest(2, true), now),
        Err(Error::Full)
    ));
    assert!(
        sessions
            .attach([1; 32], [3; 32], guest(1, false), now)
            .is_ok()
    );
    assert!(matches!(
        sessions.attach([1; 32], [4; 32], guest(1, false), now),
        Err(Error::Full)
    ));
    assert!(
        sessions
            .attach([2; 32], [5; 32], guest(2, true), now)
            .is_ok()
    );
}
