//! Role-feed transitions and bounded generations.
use super::{MAX_GENERATION, RoleFeed};
use crate::roster::state::Role;

#[tokio::test]
async fn role_changes_coalesce_and_preserve_the_since_generations() {
    let feed = RoleFeed::new(Some(Role::Owner));
    let mut events = feed.subscribe();
    feed.set(Some(Role::Member), false);
    feed.set(Some(Role::Owner), false);
    events.changed().await.unwrap();
    let state = feed.state();
    assert_eq!(
        (
            state.role,
            state.generation,
            state.owner_since,
            state.admitted_since,
            state.roster
        ),
        (Some(Role::Owner), 3, 3, 1, 1)
    );
    assert!(!events.has_changed().unwrap());
}

#[tokio::test]
async fn generation_and_roster_counters_end_the_feed_only_past_the_bound() {
    for roster_counter in [false, true] {
        let feed = RoleFeed::new(Some(Role::Member));
        let mut events = feed.subscribe();
        {
            let mut inner = feed.0.lock().unwrap();
            if roster_counter {
                inner.state.roster = MAX_GENERATION - 1;
            } else {
                inner.state.generation = MAX_GENERATION - 1;
            }
        }
        feed.set(
            if roster_counter {
                Some(Role::Member)
            } else {
                Some(Role::Owner)
            },
            roster_counter,
        );
        events.changed().await.unwrap();
        let boundary = feed.state();
        assert!(!boundary.closed);
        assert_eq!(
            if roster_counter {
                boundary.roster
            } else {
                boundary.generation
            },
            MAX_GENERATION
        );
        feed.set(Some(Role::Member), roster_counter);
        events.changed().await.unwrap();
        assert!(feed.state().closed);
        assert_eq!(feed.state().role, boundary.role);
        assert_eq!(feed.state().generation, boundary.generation);
        assert_eq!(feed.state().roster, boundary.roster);
        assert!(events.changed().await.is_err());
    }
}

#[test]
fn concurrent_readers_observe_initialized_generations() {
    let feed = RoleFeed::new(None);
    let mut readers = Vec::new();
    for _ in 0..4 {
        let feed = feed.clone();
        readers.push(std::thread::spawn(move || {
            for _ in 0..1000 {
                assert!(feed.state().generation > 0);
            }
        }));
    }
    for index in 0..1000 {
        feed.set(
            if index % 2 == 0 {
                Some(Role::Member)
            } else {
                None
            },
            false,
        );
    }
    for reader in readers {
        reader.join().unwrap();
    }
    assert_eq!(feed.state().generation, 1001);
}

#[tokio::test]
async fn update_between_snapshot_and_wait_is_delivered() {
    let feed = RoleFeed::new(None);
    let mut events = feed.subscribe();
    let before = feed.state();
    feed.set(Some(Role::Member), true);
    events.changed().await.unwrap();
    assert!(feed.state().generation > before.generation);
}

#[tokio::test]
async fn ended_feed_keeps_its_last_role_and_generation() {
    let feed = RoleFeed::new(Some(Role::Member));
    let mut events = feed.subscribe();
    feed.end();
    events.changed().await.unwrap();
    assert!(feed.state().closed);
    assert!(events.changed().await.is_err());
    feed.set(Some(Role::Owner), false);
    assert_eq!(
        (feed.state().role, feed.state().generation),
        (Some(Role::Member), 1)
    );
}
