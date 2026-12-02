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
}
impl Scheduler {
    /// Create a scheduler for a local device key.
    pub fn new(local: Key) -> Self {
        Self {
            local,
            states: BTreeMap::new(),
            order: Vec::new(),
            reset_all: false,
        }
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
                .cloned()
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
                state.due = now.checked_add(jitter(FIRST_UPGRADE, random));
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
                state.due = now.checked_add(jitter(UPGRADE_EVERY, random));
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
    Duration::from_secs_f64(delay.as_secs_f64() * (0.8 + 0.4 * random))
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
    let Some(authority) = endpoint
        .strip_prefix("ws://")
        .or_else(|| endpoint.strip_prefix("wss://"))
    else {
        return false;
    };
    let host = authority.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !endpoint.bytes().any(|b| b <= b' ' || b == 0x7f)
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
