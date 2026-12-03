//! Debounced publication of an owner's node record.

use super::{
    MAX_ENDPOINTS,
    node::{Node, SelfInfo},
    relays::check_relays,
};
use crate::roster::store::{Grant, GrantKind};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::watch, time::Instant};

/// Default delay after the last record change.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_secs(5);
/// Default minimum interval between publications.
pub const DEFAULT_THROTTLE: Duration = Duration::from_secs(10);
/// Contents of an owner's node record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Display name and application metadata.
    pub info: SelfInfo,
    /// Ordered direct endpoints.
    pub endpoints: Vec<String>,
    /// Ordered relay endpoints.
    pub relays: Vec<String>,
}
/// Publication failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A field does not satisfy node record rules.
    #[error("invalid node record")]
    Invalid,
    /// Publishing the signed record failed.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
    /// The publisher lock was poisoned.
    #[error("publisher lock poisoned")]
    Poisoned,
}
#[derive(Debug, Default)]
struct State {
    record: Option<Record>,
    last: Option<Instant>,
}
/// Holds the latest desired node record and publishes it on request.
#[derive(Debug)]
pub struct Publisher {
    node: Arc<Node>,
    debounce: Duration,
    throttle: Duration,
    state: Mutex<State>,
    signing: Mutex<()>,
    changed: watch::Sender<u64>,
}
impl Publisher {
    /// Creates a publisher; zero durations select the Go defaults.
    pub fn new(node: Arc<Node>, debounce: Duration, throttle: Duration) -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            node,
            debounce: if debounce.is_zero() {
                DEFAULT_DEBOUNCE
            } else {
                debounce
            },
            throttle: if throttle.is_zero() {
                DEFAULT_THROTTLE
            } else {
                throttle
            },
            state: Mutex::new(State::default()),
            signing: Mutex::new(()),
            changed,
        }
    }
    /// Validates and replaces the desired record, coalescing pending changes.
    pub fn set(&self, record: Record) -> Result<(), Error> {
        if record.info.validate().is_err()
            || record.endpoints.len() > MAX_ENDPOINTS
            || check_relays(&record.relays).is_err()
        {
            return Err(Error::Invalid);
        }
        for (i, endpoint) in record.endpoints.iter().enumerate() {
            if !crate::urls::endpoint(endpoint) || record.endpoints[..i].contains(endpoint) {
                return Err(Error::Invalid);
            }
        }
        self.state.lock().map_err(|_| Error::Poisoned)?.record = Some(record);
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
        Ok(())
    }
    /// Signs the latest desired record immediately if it differs from the roster.
    pub fn flush(&self, now_ms: i64) -> Result<(), Error> {
        let _serial = self.signing.lock().map_err(|_| Error::Poisoned)?;
        let Some(record) = self
            .state
            .lock()
            .map_err(|_| Error::Poisoned)?
            .record
            .clone()
        else {
            return Ok(());
        };
        let snapshot = self.node.roster.snapshot()?;
        let current = snapshot
            .owners()
            .iter()
            .find(|owner| owner.noise_key == self.node.identity.keypair.public());
        if current.is_some_and(|owner| {
            owner.name == record.info.name
                && owner.meta == record.info.meta
                && owner.endpoints == record.endpoints
                && owner.relays == record.relays
        }) {
            return Ok(());
        }
        let mut grant = Grant::new(GrantKind::Node);
        grant.name = record.info.name;
        grant.meta = record.info.meta;
        grant.endpoints = record.endpoints;
        grant.relays = record.relays;
        self.node
            .roster
            .grant(&self.node.identity.signer(), &grant, now_ms)?;
        self.state.lock().map_err(|_| Error::Poisoned)?.last = Some(Instant::now());
        Ok(())
    }
    /// Publishes after changes settle, until the future is dropped.
    /// The callback receives errors from attempted publications.
    pub async fn run(&self, failed: impl FnMut(Error)) {
        self.run_with_clock(
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            },
            failed,
        )
        .await;
    }
    /// Publishes settled changes using a caller-supplied roster clock.
    ///
    /// The clock returns milliseconds since the Unix epoch. Debounce and
    /// throttle deadlines use monotonic time independently of that clock.
    pub async fn run_with_clock(&self, clock: impl Fn() -> i64, mut failed: impl FnMut(Error)) {
        let mut changes = self.changed.subscribe();
        let mut pending = self
            .state
            .lock()
            .map(|s| s.record.is_some())
            .unwrap_or(false);
        loop {
            if !pending && changes.changed().await.is_err() {
                return;
            }
            loop {
                let now = Instant::now();
                let Some(mut due) = now.checked_add(self.debounce) else {
                    failed(Error::Invalid);
                    return;
                };
                if let Ok(state) = self.state.lock() {
                    if let Some(last) = state.last {
                        let Some(throttle) = last.checked_add(self.throttle) else {
                            failed(Error::Invalid);
                            return;
                        };
                        due = due.max(throttle);
                    }
                } else {
                    failed(Error::Poisoned);
                    return;
                }
                tokio::select! {
                    changed = changes.changed() => { if changed.is_err() { return; } },
                    _ = tokio::time::sleep_until(due) => { break; }
                }
            }
            let now = clock();
            if let Err(error) = self.flush(now) {
                failed(error);
            }
            pending = false;
        }
    }
}
