//! Renewal of active member grants.

use super::node::Node;
use crate::roster::{
    state::Member,
    store::{Grant, GrantKind},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
/// Default lifetime of a renewed member.
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(30 * 24 * 3600);
/// Default remaining lifetime below which renewal is due.
pub const DEFAULT_RENEW_BEFORE: Duration = Duration::from_secs(15 * 24 * 3600);
/// Default minimum time between renewal attempts.
pub const DEFAULT_EVERY: Duration = Duration::from_secs(24 * 3600);
/// Default minimum interval for temporary members.
pub const DEFAULT_TEMPORARY_EVERY: Duration = Duration::from_secs(3600);
/// Lifetime of a temporary member.
pub const TEMPORARY_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Renewal timing settings; zero fields select their defaults.
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// Renewed regular member lifetime.
    pub lifetime: Duration,
    /// Remaining regular lifetime at which renewal becomes due.
    pub renew_before: Duration,
    /// Minimum interval between regular renewal attempts.
    pub every: Duration,
    /// Minimum interval between temporary renewal attempts and periodic scans.
    pub temporary_every: Duration,
}
/// Renewal failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A duration cannot be represented in milliseconds.
    #[error("invalid renewal configuration")]
    Config,
    /// A roster operation failed.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
    /// A member grant was attempted but could not be committed.
    ///
    /// This preserves Go's `true, error` result for `Renew` and `Keep`.
    #[error("member grant attempt failed: {0}")]
    GrantAttempt(#[source] crate::roster::store::Error),
    /// The renewal lock was poisoned.
    #[error("renewal lock poisoned")]
    Poisoned,
}
/// Renews members that remain in use and tracks failed attempts as well as successes.
#[derive(Debug)]
pub struct Renewal {
    node: Arc<Node>,
    lifetime: Duration,
    renew_before: Duration,
    every: Duration,
    temporary_every: Duration,
    attempted: Mutex<BTreeMap<[u8; 32], i64>>,
}
impl Renewal {
    /// Creates a renewal helper with caller-selected timing.
    pub fn new(node: Arc<Node>, config: Config) -> Result<Self, Error> {
        fn checked(v: Duration, default: Duration) -> Result<Duration, Error> {
            let d = if v.is_zero() { default } else { v };
            if d.as_millis() > i64::MAX as u128
                || tokio::time::Instant::now().checked_add(d).is_none()
            {
                Err(Error::Config)
            } else {
                Ok(d)
            }
        }
        Ok(Self {
            node,
            lifetime: checked(config.lifetime, DEFAULT_LIFETIME)?,
            renew_before: checked(config.renew_before, DEFAULT_RENEW_BEFORE)?,
            every: checked(config.every, DEFAULT_EVERY)?,
            temporary_every: checked(config.temporary_every, DEFAULT_TEMPORARY_EVERY)?,
            attempted: Mutex::new(BTreeMap::new()),
        })
    }
    fn grant(
        &self,
        member: &Member,
        now: i64,
        lifetime: Duration,
        temporary: bool,
    ) -> Result<(), crate::roster::store::Error> {
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(member.noise_key.into());
        grant.raw_signing = Some(member.signing_key);
        grant.name.clone_from(&member.name);
        grant.meta.clone_from(&member.meta);
        grant.expires_ms = (now.max(0) as u64).saturating_add(lifetime.as_millis() as u64);
        grant.temporary = temporary;
        self.node
            .roster
            .grant(&self.node.identity.signer(), &grant, now)?;
        Ok(())
    }
    /// Renews a running member when due; reports whether an attempt was made.
    /// A failed grant attempt returns [`Error::GrantAttempt`].
    pub fn renew(&self, key: [u8; 32], now_ms: i64) -> Result<bool, Error> {
        self.renew_with_clock(key, || now_ms)
    }
    /// Renews a member using a clock sampled after the renewal lock is acquired.
    pub fn renew_with_clock(
        &self,
        key: [u8; 32],
        clock: impl FnOnce() -> i64,
    ) -> Result<bool, Error> {
        let mut attempted = self.attempted.lock().map_err(|_| Error::Poisoned)?;
        let snapshot = self.node.roster.snapshot()?;
        let now_ms = clock();
        let members = snapshot.members(now_ms);
        Self::prune(&mut attempted, &members);
        self.renew_member(key, &mut attempted, &members, now_ms)
    }
    /// Renews with separate roster and renewal clocks, sampled in Go's order.
    pub fn renew_with_clocks(
        &self,
        key: [u8; 32],
        roster_clock: impl FnOnce() -> i64,
        renewal_clock: impl FnOnce() -> i64,
    ) -> Result<bool, Error> {
        let mut attempted = self.attempted.lock().map_err(|_| Error::Poisoned)?;
        let members = self.node.roster.members_with_clock(roster_clock)?;
        Self::prune(&mut attempted, &members);
        self.renew_member(key, &mut attempted, &members, renewal_clock())
    }
    fn prune(attempted: &mut BTreeMap<[u8; 32], i64>, members: &[Member]) {
        if attempted.len() > members.len() {
            attempted.retain(|k, _| members.iter().any(|m| &m.noise_key == k));
        }
    }
    fn renew_member(
        &self,
        key: [u8; 32],
        attempted: &mut BTreeMap<[u8; 32], i64>,
        members: &[Member],
        now_ms: i64,
    ) -> Result<bool, Error> {
        if now_ms < 0 {
            return Ok(false);
        }
        let Some(member) = members
            .iter()
            .find(|m| m.noise_key == key && m.expires_ms > now_ms.max(0) as u64)
        else {
            return Ok(false);
        };
        let left = Duration::from_millis(member.expires_ms - now_ms.max(0) as u64);
        let (every, due, lifetime) = if member.temporary {
            (
                self.temporary_every,
                left < TEMPORARY_LIFETIME.saturating_sub(self.temporary_every),
                TEMPORARY_LIFETIME,
            )
        } else {
            (self.every, left < self.renew_before, self.lifetime)
        };
        if !due
            || attempted.get(&key).is_some_and(|last| {
                Duration::from_millis(now_ms.saturating_sub(*last).max(0) as u64) < every
            })
        {
            return Ok(false);
        }
        attempted.insert(key, now_ms);
        self.grant(member, now_ms, lifetime, member.temporary)
            .map_err(Error::GrantAttempt)?;
        Ok(true)
    }
    /// Converts an unexpired temporary member to regular membership.
    /// A failed grant attempt returns [`Error::GrantAttempt`].
    pub fn keep(&self, key: [u8; 32], now_ms: i64) -> Result<bool, Error> {
        self.keep_with_clock(key, || now_ms)
    }
    /// Keeps a temporary member using a clock sampled after the renewal lock is acquired.
    pub fn keep_with_clock(
        &self,
        key: [u8; 32],
        clock: impl FnOnce() -> i64,
    ) -> Result<bool, Error> {
        let _guard = self.attempted.lock().map_err(|_| Error::Poisoned)?;
        let now_ms = clock();
        let members = self.node.roster.snapshot()?.members(now_ms);
        self.keep_member(key, &members, now_ms)
    }
    /// Keeps a member using separate renewal and roster clocks, sampled in Go's order.
    pub fn keep_with_clocks(
        &self,
        key: [u8; 32],
        renewal_clock: impl FnOnce() -> i64,
        roster_clock: impl FnOnce() -> i64,
    ) -> Result<bool, Error> {
        let _guard = self.attempted.lock().map_err(|_| Error::Poisoned)?;
        let now_ms = renewal_clock();
        let members = self.node.roster.members_with_clock(roster_clock)?;
        self.keep_member(key, &members, now_ms)
    }
    fn keep_member(&self, key: [u8; 32], members: &[Member], now_ms: i64) -> Result<bool, Error> {
        if now_ms < 0 {
            return Ok(false);
        }
        let Some(member) = members
            .iter()
            .find(|m| m.noise_key == key && m.temporary && m.expires_ms > now_ms.max(0) as u64)
        else {
            return Ok(false);
        };
        self.grant(member, now_ms, self.lifetime, false)
            .map_err(Error::GrantAttempt)?;
        Ok(true)
    }
    /// Periodically renews connected members until the future is dropped.
    pub async fn run(&self, connected: impl Fn([u8; 32]) -> bool, failed: impl FnMut(Error)) {
        self.run_with_clock(
            connected,
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            },
            failed,
        )
        .await;
    }
    /// Periodically renews connected members using a caller-supplied wall clock.
    ///
    /// The clock returns milliseconds since the Unix epoch. Scheduling uses a
    /// monotonic timer independently of that clock.
    pub async fn run_with_clock(
        &self,
        connected: impl Fn([u8; 32]) -> bool,
        clock: impl Fn() -> i64,
        failed: impl FnMut(Error),
    ) {
        self.run_with_clocks(connected, &clock, &clock, failed)
            .await;
    }
    /// Periodically renews connected members with separate roster and renewal clocks.
    pub async fn run_with_clocks(
        &self,
        connected: impl Fn([u8; 32]) -> bool,
        roster_clock: impl Fn() -> i64,
        renewal_clock: impl Fn() -> i64,
        mut failed: impl FnMut(Error),
    ) {
        let interval = self.temporary_every;
        let Some(start) = tokio::time::Instant::now().checked_add(interval) else {
            failed(Error::Config);
            return;
        };
        let mut ticks = tokio::time::interval_at(start, interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticks.tick().await;
            match self.node.roster.members_with_clock(&roster_clock) {
                Ok(members) => {
                    for member in members {
                        if connected(member.noise_key)
                            && let Err(e) = self.renew_with_clocks(
                                member.noise_key,
                                &roster_clock,
                                &renewal_clock,
                            )
                        {
                            failed(e);
                        }
                    }
                }
                Err(e) => failed(e.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        identity::Domain,
        nodekit::{identity::MemoryIdentity, node::SelfInfo},
        roster::store::MemoryStore,
    };

    #[test]
    fn renewal_reads_its_clock_after_acquiring_the_attempt_lock() {
        let now = 1_800_000_000_000;
        let node = Arc::new(
            Node::open(
                &MemoryIdentity::default(),
                Arc::new(MemoryStore::default()),
                &SelfInfo {
                    name: "owner".into(),
                    meta: Vec::new(),
                },
                &Domain::default(),
                now,
            )
            .unwrap(),
        );
        let renewal = Renewal::new(node, Config::default()).unwrap();
        assert!(
            !renewal
                .renew_with_clock([3; 32], || {
                    assert!(renewal.attempted.try_lock().is_err());
                    now
                })
                .unwrap()
        );
    }

    #[test]
    fn keeping_samples_the_clock_under_lock_and_refuses_an_expired_member() {
        let now = 1_800_000_000_000;
        let node = Arc::new(
            Node::open(
                &MemoryIdentity::default(),
                Arc::new(MemoryStore::default()),
                &SelfInfo {
                    name: "owner".into(),
                    meta: Vec::new(),
                },
                &Domain::default(),
                now,
            )
            .unwrap(),
        );
        let key = [3; 32];
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(key.into());
        grant.name = "temporary".into();
        grant.expires_ms = (now + 1000) as u64;
        grant.temporary = true;
        node.roster
            .grant(&node.identity.signer(), &grant, now)
            .unwrap();
        let renewal = Renewal::new(node.clone(), Config::default()).unwrap();
        assert!(
            !renewal
                .keep_with_clock(key, || {
                    assert!(renewal.attempted.try_lock().is_err());
                    now + 1000
                })
                .unwrap()
        );
        assert!(
            renewal
                .keep_with_clock(key, || {
                    assert!(renewal.attempted.try_lock().is_err());
                    now + 1
                })
                .unwrap()
        );
        let members = node.roster.snapshot().unwrap().members(now + 1);
        let member = members
            .iter()
            .find(|member| member.noise_key == key)
            .unwrap();
        assert!(!member.temporary);
        assert_eq!(
            member.expires_ms,
            (now + 1 + DEFAULT_LIFETIME.as_millis() as i64) as u64
        );
    }

    #[test]
    fn separate_roster_and_renewal_clocks_follow_go_order() {
        use std::cell::RefCell;
        let now = 1_800_000_000_000;
        let node = Arc::new(
            Node::open(
                &MemoryIdentity::default(),
                Arc::new(MemoryStore::default()),
                &SelfInfo {
                    name: "owner".into(),
                    meta: Vec::new(),
                },
                &Domain::default(),
                now,
            )
            .unwrap(),
        );
        let key = [4; 32];
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(key.into());
        grant.name = "temporary".into();
        grant.expires_ms = (now + 1000) as u64;
        grant.temporary = true;
        node.roster
            .grant(&node.identity.signer(), &grant, now)
            .unwrap();
        let renewal = Renewal::new(node, Config::default()).unwrap();
        let order = RefCell::new(Vec::new());
        assert!(
            !renewal
                .renew_with_clocks(
                    key,
                    || {
                        order.borrow_mut().push("roster");
                        now + 400_000
                    },
                    || {
                        order.borrow_mut().push("renewal");
                        now + 1
                    },
                )
                .unwrap()
        );
        assert_eq!(*order.borrow(), ["roster", "renewal"]);
        order.borrow_mut().clear();
        assert!(
            !renewal
                .keep_with_clocks(
                    key,
                    || {
                        order.borrow_mut().push("renewal");
                        now + 1000
                    },
                    || {
                        order.borrow_mut().push("roster");
                        now
                    },
                )
                .unwrap()
        );
        assert_eq!(*order.borrow(), ["renewal", "roster"]);
        assert!(renewal.keep_with_clocks(key, || now + 1, || now).unwrap());
    }
}
