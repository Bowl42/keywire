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
    ) -> Result<(), Error> {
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
    pub fn renew(&self, key: [u8; 32], now_ms: i64) -> Result<bool, Error> {
        let mut attempted = self.attempted.lock().map_err(|_| Error::Poisoned)?;
        let members = self.node.roster.snapshot()?.members(now_ms);
        if attempted.len() > members.len() {
            attempted.retain(|k, _| members.iter().any(|m| &m.noise_key == k));
        }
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
        self.grant(member, now_ms, lifetime, member.temporary)?;
        Ok(true)
    }
    /// Converts an unexpired temporary member to regular membership.
    pub fn keep(&self, key: [u8; 32], now_ms: i64) -> Result<bool, Error> {
        let _guard = self.attempted.lock().map_err(|_| Error::Poisoned)?;
        let members = self.node.roster.snapshot()?.members(now_ms);
        if now_ms < 0 {
            return Ok(false);
        }
        let Some(member) = members
            .iter()
            .find(|m| m.noise_key == key && m.temporary && m.expires_ms > now_ms.max(0) as u64)
        else {
            return Ok(false);
        };
        self.grant(member, now_ms, self.lifetime, false)?;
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
            let now = clock();
            match self.node.roster.snapshot() {
                Ok(state) => {
                    for member in state.members(now) {
                        if connected(member.noise_key)
                            && let Err(e) = self.renew(member.noise_key, now)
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
