//! Bounded scheduling of peer connection attempts.
use crate::identity::Key;
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

/// Maximum owner states and concurrent rounds retained by the scheduler.
pub const MAX_OWNERS: usize = 32;
/// Maximum endpoints carried by one roster owner.
pub const MAX_ENDPOINTS: usize = 6;
/// Maximum relay addresses carried by one roster owner.
pub const MAX_RELAYS: usize = 2;
const MAX_URL: usize = 128;
const STABLE_AFTER: Duration = Duration::from_secs(30);
const FIRST_UPGRADE: Duration = Duration::from_secs(2);
const UPGRADE_EVERY: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(300);

/// One roster owner and its current connection state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// The owner's Noise public key.
    pub key: Key,
    /// Direct endpoint URLs in preference order.
    pub endpoints: Vec<String>,
    /// Whether a direct connection is live.
    pub live: bool,
    /// Whether only an indirect connection is live.
    pub indirect: bool,
    /// Relay base URLs in preference order.
    pub relays: Vec<String>,
}
/// An owner exceeds the roster's endpoint bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("peer owner exceeds endpoint limits")]
pub struct OwnerLimit;
#[derive(Debug, Clone)]
struct State {
    owner: Owner,
    flight: bool,
    delay: Duration,
    due: Option<Instant>,
    since: Option<Instant>,
}

/// Peer dial scheduler. Calls receive the clock and random jitter explicitly.
#[derive(Debug)]
pub struct Scheduler {
    local: Key,
    states: BTreeMap<Key, State>,
    order: Vec<Key>,
    reset_all: bool,
    first_upgrade: Duration,
    upgrade_every: Duration,
}
impl Scheduler {
    /// Create a scheduler for a local device key.
    pub fn new(local: Key) -> Self {
        Self {
            local,
            states: BTreeMap::new(),
            order: Vec::new(),
            reset_all: false,
            first_upgrade: FIRST_UPGRADE,
            upgrade_every: UPGRADE_EVERY,
        }
    }
    pub(crate) fn set_upgrade_timing(&mut self, first: Duration, every: Duration) {
        self.first_upgrade = first;
        self.upgrade_every = every;
    }
    /// Replace the roster snapshot, retaining in-flight rounds across changes.
    /// The first 32 entries are considered; their endpoint bounds are checked
    /// before cloning any of them.
    pub fn update(
        &mut self,
        owners: &[Owner],
        now: Instant,
        random: f64,
    ) -> Result<(), OwnerLimit> {
        self.update_with_random(owners, now, || random)
    }
    /// Replace the roster snapshot with independent jitter for each upgrade.
    pub(crate) fn update_with_random(
        &mut self,
        owners: &[Owner],
        now: Instant,
        mut random: impl FnMut() -> f64,
    ) -> Result<(), OwnerLimit> {
        let owners = &owners[..owners.len().min(MAX_OWNERS)];
        if owners.iter().any(|o| {
            o.endpoints.len() > MAX_ENDPOINTS
                || o.relays.len() > MAX_RELAYS
                || o.endpoints
                    .iter()
                    .chain(&o.relays)
                    .any(|url| url.len() > MAX_URL)
        }) {
            return Err(OwnerLimit);
        }
        let mut next = BTreeMap::new();
        for (key, state) in &self.states {
            if state.flight {
                let mut state = state.clone();
                state.owner.endpoints.clear();
                next.insert(*key, state);
            }
        }
        self.order.clear();
        for owner in owners {
            if owner.key == self.local {
                continue;
            }
            if !next.contains_key(&owner.key) && next.len() == MAX_OWNERS {
                continue;
            }
            let mut state = self
                .states
                .get(&owner.key)
                .map(|previous| next.get(&owner.key).unwrap_or(previous).clone())
                .unwrap_or_else(|| State {
                    owner: Owner {
                        key: owner.key,
                        endpoints: Vec::new(),
                        live: false,
                        indirect: false,
                        relays: Vec::new(),
                    },
                    flight: false,
                    delay: Duration::ZERO,
                    due: None,
                    since: None,
                });
            if owner.live && !state.owner.live {
                state.since = Some(now);
            }
            if owner.indirect && !state.owner.indirect && !self.reset_all {
                state.due = now.checked_add(jitter(self.first_upgrade, random()));
            }
            state.owner = owner.clone();
            next.insert(owner.key, state);
            self.order.push(owner.key);
        }
        self.reset_all = false;
        self.states = next;
        Ok(())
    }
    /// Record that a connection ended, backing off short-lived connections.
    pub fn closed(&mut self, key: &Key, now: Instant, random: f64) {
        if let Some(p) = self.states.get_mut(key) {
            if p.since
                .is_some_and(|since| now.saturating_duration_since(since) >= STABLE_AFTER)
            {
                p.delay = Duration::ZERO;
                p.due = None;
            } else {
                backoff(p, now, random);
            }
        }
    }
    /// Clear all retry delays without starting duplicate in-flight rounds.
    pub fn reset_all(&mut self) {
        self.reset_all = true;
        for state in self.states.values_mut() {
            state.delay = Duration::ZERO;
            state.due = None;
        }
    }
    /// Return due rounds in roster order and the earliest future retry.
    pub fn due(&mut self, now: Instant) -> (Vec<Round>, Option<Instant>) {
        let mut rounds = Vec::with_capacity(self.order.len());
        let mut next = None;
        for key in &self.order {
            let Some(state) = self.states.get_mut(key) else {
                continue;
            };
            if state.flight || state.owner.live {
                continue;
            }
            let endpoints: Vec<_> = state
                .owner
                .endpoints
                .iter()
                .filter(|url| websocket_endpoint(url))
                .cloned()
                .collect();
            if endpoints.is_empty() && state.owner.relays.is_empty() && !state.owner.indirect {
                continue;
            }
            if let Some(due) = state.due.filter(|due| *due > now) {
                next = Some(next.map_or(due, |earlier: Instant| earlier.min(due)));
                continue;
            }
            state.flight = true;
            rounds.push(Round {
                key: *key,
                endpoints,
                relays: state.owner.relays.clone(),
                index: 0,
            });
        }
        (rounds, next)
    }
    /// Complete a round, scheduling a retry or the next indirect upgrade.
    pub fn complete(&mut self, key: &Key, success: bool, now: Instant, random: f64) {
        if let Some(state) = self.states.get_mut(key) {
            state.flight = false;
            if state.owner.indirect {
                state.due = now.checked_add(jitter(self.upgrade_every, random));
            } else if success {
                state.since = Some(now);
            } else {
                backoff(state, now, random);
            }
        }
    }
}
fn jitter(delay: Duration, random: f64) -> Duration {
    let random = if random.is_finite() {
        random.clamp(0.0, 1.0)
    } else {
        0.5
    };
    Duration::from_nanos((delay.as_nanos() as f64 * (0.8 + 0.4 * random)) as u64)
}
fn backoff(state: &mut State, now: Instant, random: f64) {
    state.delay = state
        .delay
        .saturating_mul(2)
        .max(Duration::from_secs(2))
        .min(MAX_BACKOFF);
    state.due = now.checked_add(jitter(state.delay, random));
}
fn websocket_endpoint(endpoint: &str) -> bool {
    let Some((scheme, rest)) = endpoint.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("ws") && !scheme.eq_ignore_ascii_case("wss") {
        return false;
    }
    let (main, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    if main.bytes().any(|byte| byte.is_ascii_control()) {
        return false;
    }
    let before_query = main.split('?').next().unwrap_or("");
    let (authority, path) = before_query
        .split_once('/')
        .map_or((before_query, ""), |(host, path)| (host, path));
    if !valid_escapes(path) || !valid_escapes(fragment) {
        return false;
    }
    let host = if let Some((user, host)) = authority.rsplit_once('@') {
        if !user
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte))
            || !valid_escapes(user)
        {
            return false;
        }
        host
    } else {
        authority
    };
    if host.is_empty() {
        return false;
    }
    if let Some(bracketed) = host.strip_prefix('[') {
        let Some(end) = bracketed.rfind(']') else {
            return false;
        };
        let (address, suffix) = bracketed.split_at(end);
        let suffix = &suffix[1..];
        if !valid_port(suffix) {
            return false;
        }
        let (address, zone) = address
            .split_once("%25")
            .map_or((address, None), |(address, zone)| (address, Some(zone)));
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return zone.is_none_or(|zone| !zone.is_empty() && valid_zone(zone));
    }
    if host.contains('[') {
        return false;
    }
    let hostname = match host.rfind(':') {
        Some(index) if valid_port(&host[index..]) => &host[..index],
        Some(_) => return false,
        None => host,
    };
    valid_host(hostname)
}

fn valid_port(port: &str) -> bool {
    port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|number| number.bytes().all(|byte| byte.is_ascii_digit()))
}

fn valid_escapes(value: &str) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%'
            && !(bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
        {
            return false;
        }
    }
    true
}

fn valid_host_byte(byte: u8) -> bool {
    byte >= 128 || byte.is_ascii_alphanumeric() || b"!\"$&'()*+,-.:;<=>]_~".contains(&byte)
}

fn valid_escaped_host(value: &str, zone: bool) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (Some(high), Some(low)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            let (Some(high), Some(low)) = ((high as char).to_digit(16), (low as char).to_digit(16))
            else {
                return false;
            };
            let decoded = (high * 16 + low) as u8;
            if if zone {
                decoded != b'%' && decoded != b' ' && (decoded >= 128 || !valid_host_byte(decoded))
            } else {
                decoded < 128 && decoded != b'%'
            } {
                return false;
            }
        } else if !valid_host_byte(byte) {
            return false;
        }
    }
    true
}

fn valid_host(host: &str) -> bool {
    valid_escaped_host(host, false)
}

fn valid_zone(zone: &str) -> bool {
    valid_escaped_host(zone, true)
}

/// An in-flight round and its bounded candidate endpoints.
#[derive(Debug, Clone)]
pub struct Round {
    /// Destination Noise key.
    pub key: Key,
    /// Relay URLs, in roster order.
    pub relays: Vec<String>,
    endpoints: Vec<String>,
    index: usize,
}
impl Round {
    /// Return the next direct candidate, stopping once one succeeds.
    pub fn next_endpoint(&mut self, success: bool) -> Option<&str> {
        if success {
            return None;
        }
        let result = self.endpoints.get(self.index)?;
        self.index += 1;
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_owner_upgrade_timing_controls_both_rounds() {
        let now = Instant::now();
        let mut scheduler = Scheduler::new([0; 32]);
        scheduler.set_upgrade_timing(Duration::from_secs(7), Duration::from_secs(11));
        let key = [1; 32];
        let owner = Owner {
            key,
            endpoints: vec![],
            live: false,
            indirect: true,
            relays: vec![],
        };
        scheduler.update(&[owner], now, 0.5).unwrap();
        let (rounds, next) = scheduler.due(now + Duration::from_secs(6));
        assert!(rounds.is_empty());
        assert_eq!(next, Some(now + Duration::from_secs(7)));
        let (rounds, _) = scheduler.due(now + Duration::from_secs(7));
        assert_eq!(rounds.len(), 1);
        scheduler.complete(&key, false, now + Duration::from_secs(7), 0.5);
        let (rounds, next) = scheduler.due(now + Duration::from_secs(17));
        assert!(rounds.is_empty());
        assert_eq!(next, Some(now + Duration::from_secs(18)));
        assert_eq!(scheduler.due(now + Duration::from_secs(18)).0.len(), 1);
    }

    #[test]
    fn indirect_upgrades_draw_independent_jitter_in_roster_order() {
        let now = Instant::now();
        let mut scheduler = Scheduler::new([0; 32]);
        let owner = |key| Owner {
            key: [key; 32],
            endpoints: vec![],
            live: false,
            indirect: true,
            relays: vec![],
        };
        let mut values = [0.0, 1.0].into_iter();
        scheduler
            .update_with_random(&[owner(1), owner(2)], now, || values.next().unwrap())
            .unwrap();
        assert!(values.next().is_none());
        let (rounds, next) = scheduler.due(now + Duration::from_secs(2));
        assert_eq!(rounds.len(), 1);
        assert_eq!(rounds[0].key, [1; 32]);
        assert_eq!(next, Some(now + Duration::from_millis(2400)));
    }
}
