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
    let restarted = sessions.attach([1; 32], [1; 32], owner(1, 1), now).unwrap();
    assert_eq!(restarted.replaced, Some(a));
    assert_eq!(sessions.node([1; 32], [1; 16]), Some(restarted.id));
    let a = restarted.id;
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
        sessions.attach([1; 32], [1; 32], owner(1, 1), now),
        Err(Error::Conflict)
    ));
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
    assert!(matches!(
        sessions.attach([2; 32], [3; 32], pair(), now),
        Err(Error::Unreachable)
    ));
    let mut second_owner = owner(2, 1);
    let Admission::Device {
        claim: Some(claim), ..
    } = &mut second_owner
    else {
        unreachable!()
    };
    claim.node = [2; 16];
    sessions
        .attach([1; 32], [2; 32], second_owner, now)
        .unwrap();
    let a = sessions.attach([1; 32], [3; 32], pair(), now).unwrap().id;
    assert!(matches!(
        sessions.attach([1; 32], [4; 32], pair(), now),
        Err(Error::Full)
    ));
    let second_pair = Admission::Pairing {
        node: [2; 16],
        knock: false,
    };
    let other = sessions
        .attach([1; 32], [4; 32], second_pair.clone(), now)
        .unwrap()
        .id;
    sessions.remove(other);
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

#[test]
fn member_sessions_do_not_register_a_node() {
    let mut sessions = Sessions::new(Limits::default()).unwrap();
    let network = [9; 32];
    let attached = sessions
        .attach(network, [2; 32], member(), Instant::now())
        .unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions.node(network, [0; 16]), None);
    assert_eq!(sessions.node(network, [1; 16]), None);
    assert!(sessions.remove(attached.id));
}

#[test]
fn total_pairing_limit_applies_across_nodes() {
    let mut sessions = Sessions::new(Limits {
        pairings: 1,
        ..Limits::default()
    })
    .unwrap();
    let now = Instant::now();
    sessions.attach([1; 32], [1; 32], owner(1, 1), now).unwrap();
    let mut second_owner = owner(2, 1);
    let Admission::Device {
        claim: Some(claim), ..
    } = &mut second_owner
    else {
        unreachable!()
    };
    claim.node = [2; 16];
    sessions
        .attach([1; 32], [2; 32], second_owner, now)
        .unwrap();
    let held = sessions.attach([1; 32], [3; 32], pair(), now).unwrap().id;
    let other = Admission::Pairing {
        node: [2; 16],
        knock: false,
    };
    assert!(matches!(
        sessions.attach([1; 32], [4; 32], other.clone(), now),
        Err(Error::Full)
    ));
    assert!(sessions.remove(held));
    assert!(sessions.attach([1; 32], [4; 32], other, now).is_ok());
}
