use keywire::peer_scheduler::{MAX_OWNERS, Owner, Scheduler};
use std::time::{Duration, Instant};
fn owner(n: u8) -> Owner {
    let mut key = [0; 32];
    key[0] = n;
    Owner {
        key,
        endpoints: vec!["ws://node.test/ws".into()],
        live: false,
        indirect: false,
        relays: vec![],
    }
}
#[test]
fn backoff_and_jitter() {
    for random in [0.0, 0.5, 1.0] {
        let mut now = Instant::now();
        let mut s = Scheduler::new([0; 32]);
        let o = owner(1);
        s.update(std::slice::from_ref(&o), now, random).unwrap();
        for i in 0..12 {
            assert_eq!(s.due(now).0.len(), 1);
            assert!(s.due(now).0.is_empty());
            s.complete(&o.key, false, now, random);
            let (rounds, next) = s.due(now);
            assert!(rounds.is_empty());
            let want = Duration::from_secs((2u64 << i).min(300));
            let delay = next.unwrap().duration_since(now);
            assert!(delay >= want.mul_f64(0.8) && delay <= want.mul_f64(1.2));
            now = next.unwrap();
        }
    }
}
#[test]
fn selection_reset_and_round_order() {
    let now = Instant::now();
    let mut s = Scheduler::new(owner(1).key);
    let self_owner = owner(1);
    let mut live = owner(2);
    live.live = true;
    let mut unreachable = owner(3);
    unreachable.endpoints.clear();
    let mut target = owner(4);
    target.endpoints = [
        "https://ignored.test",
        "ws://first.test/ws",
        "file:///ignored",
        "wss://second.test/ws",
        "ws://third.test/ws",
    ]
    .iter()
    .map(|x| (*x).into())
    .collect();
    s.update(&[self_owner, live, unreachable, target.clone()], now, 0.5)
        .unwrap();
    let (mut rounds, next) = s.due(now);
    assert_eq!(rounds.len(), 1);
    assert!(next.is_none());
    let r = &mut rounds[0];
    assert_eq!(r.key, target.key);
    assert_eq!(r.next_endpoint(false), Some("ws://first.test/ws"));
    assert_eq!(r.next_endpoint(false), Some("wss://second.test/ws"));
    assert_eq!(r.next_endpoint(true), None);
    s.complete(&target.key, false, now, 0.5);
    s.reset_all();
    assert_eq!(s.due(now).0.len(), 1);
    s.reset_all();
    assert!(s.due(now).0.is_empty());
    s.complete(&target.key, false, now, 0.5);
    assert_eq!(
        s.due(now).1.unwrap().duration_since(now),
        Duration::from_secs(2)
    );
}
#[test]
fn roster_churn_preserves_inflight_limit() {
    let now = Instant::now();
    let mut s = Scheduler::new([0; 32]);
    let owners: Vec<_> = (1..=40).map(owner).collect();
    s.update(&owners, now, 0.5).unwrap();
    let rounds = s.due(now).0;
    assert_eq!(rounds.len(), MAX_OWNERS);
    s.update(&owners[8..], now, 0.5).unwrap();
    assert!(s.due(now).0.is_empty());
    for round in rounds {
        s.complete(&round.key, false, now, 0.5);
    }
    s.update(&owners[8..], now, 0.5).unwrap();
    assert_eq!(s.due(now).0.len(), 8);
}
#[test]
fn close_backoff_resets_after_stability() {
    let mut now = Instant::now();
    let mut s = Scheduler::new([0; 32]);
    let mut o = owner(1);
    for delay in [2, 4, 8] {
        o.live = false;
        s.update(&[o.clone()], now, 0.5).unwrap();
        assert_eq!(s.due(now).0.len(), 1);
        s.complete(&o.key, true, now, 0.5);
        o.live = true;
        s.update(&[o.clone()], now, 0.5).unwrap();
        now += Duration::from_secs(1);
        s.closed(&o.key, now, 0.5);
        o.live = false;
        s.update(&[o.clone()], now, 0.5).unwrap();
        let (rounds, next) = s.due(now);
        assert!(rounds.is_empty());
        assert_eq!(
            next.unwrap().duration_since(now),
            Duration::from_secs(delay)
        );
        now = next.unwrap();
    }
    assert_eq!(s.due(now).0.len(), 1);
    s.complete(&o.key, true, now, 0.5);
    o.live = true;
    s.update(&[o.clone()], now, 0.5).unwrap();
    now += Duration::from_secs(30);
    s.closed(&o.key, now, 0.5);
    o.live = false;
    s.update(&[o.clone()], now, 0.5).unwrap();
    assert_eq!(s.due(now).0.len(), 1);
}
#[test]
fn indirect_upgrade_and_owner_limits() {
    let mut now = Instant::now();
    let mut s = Scheduler::new([0; 32]);
    let mut o = owner(1);
    o.endpoints.clear();
    s.update(&[o.clone()], now, 0.5).unwrap();
    assert!(s.due(now).0.is_empty());
    o.indirect = true;
    s.update(&[o.clone()], now, 0.5).unwrap();
    assert_eq!(
        s.due(now).1.unwrap().duration_since(now),
        Duration::from_secs(2)
    );
    now += Duration::from_secs(2);
    assert_eq!(s.due(now).0.len(), 1);
    s.complete(&o.key, false, now, 0.5);
    assert_eq!(
        s.due(now).1.unwrap().duration_since(now),
        Duration::from_secs(30)
    );
    o.endpoints = vec!["x".into(); 7];
    assert!(s.update(&[o], now, 0.5).is_err());
}

#[test]
fn endpoint_selection_uses_go_url_parsing() {
    let cases = [
        ("ws://host/space here", true),
        ("WS://host", true),
        ("ws://%zz", false),
        ("ws://bad:port/", false),
        ("ws://[::1", false),
        ("ws://user@/path", false),
        ("ws://host/%zz", false),
        ("ws://host/?a=%zz", true),
        ("ws://host/#%zz", false),
        ("ws://user@:80", true),
        ("ws://@host", true),
        ("ws://host:99999", true),
        ("ws://a b", false),
        ("ws://host\\x", false),
        ("ws://[not-ip]", false),
        ("ws://host:0", true),
        ("wss://host/#a b", true),
        ("ws://host/#\n", true),
        ("ws://host/a\n", false),
        ("ws://[::1%25%FF]/", false),
        ("ws://[::1%25foo%25bar]/", true),
    ];
    let now = Instant::now();
    for (url, accepted) in cases {
        let mut scheduler = Scheduler::new([0; 32]);
        let mut peer = owner(1);
        peer.endpoints = vec![url.into()];
        scheduler.update(&[peer], now, 0.5).unwrap();
        let (mut rounds, _) = scheduler.due(now);
        assert_eq!(!rounds.is_empty(), accepted, "{url}");
        if accepted {
            assert_eq!(rounds[0].next_endpoint(false), Some(url));
        }
    }
}

#[test]
fn duplicate_owner_updates_retain_transitions_for_existing_state() {
    let now = Instant::now();
    let mut scheduler = Scheduler::new([0; 32]);
    let mut peer = owner(1);
    peer.endpoints.clear();
    scheduler.update(&[peer.clone()], now, 0.5).unwrap();
    let mut indirect = peer.clone();
    indirect.indirect = true;
    peer.endpoints.push("ws://node.test/".into());
    scheduler.update(&[indirect, peer], now, 0.5).unwrap();
    let (rounds, retry) = scheduler.due(now);
    assert!(rounds.is_empty());
    assert_eq!(retry.unwrap().duration_since(now), Duration::from_secs(2));
}

#[test]
fn retry_jitter_truncates_fractional_nanoseconds_like_go() {
    let now = Instant::now();
    let mut scheduler = Scheduler::new([0; 32]);
    let peer = owner(1);
    scheduler
        .update(std::slice::from_ref(&peer), now, 0.5)
        .unwrap();
    assert_eq!(scheduler.due(now).0.len(), 1);
    scheduler.complete(&peer.key, false, now, 0.333333333333);
    assert_eq!(
        scheduler.due(now).1.unwrap().duration_since(now),
        Duration::from_nanos(1_866_666_666)
    );
}
