//! Opening kept member identities and reporting their standing.
use super::identity::{self, Identity, IdentityStore};
use crate::{
    identity::Domain,
    roster::{
        state::Role,
        store::{Roster, RosterStore},
    },
    statement::Statement,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Default remaining grant lifetime considered lapsing.
pub const DEFAULT_LAPSING: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Default interval between standing checks.
pub const DEFAULT_STANDING_EVERY: Duration = Duration::from_secs(60);

/// A member's standing in its network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The roster admits this device.
    Ok,
    /// Its grant has lapsed or is missing.
    Expired,
    /// An owner revoked this device.
    Revoked,
}
impl std::fmt::Display for Standing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ok => "ok",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        })
    }
}
/// Current member standing and grant expiration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// Current standing.
    pub standing: Standing,
    /// Admitting grant expiration as Unix milliseconds, if admitted.
    pub expires_ms: Option<u64>,
    /// Whether the grant has less than the requested interval left.
    pub lapsing: bool,
}
/// Failure opening or querying a member.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No member identity has been kept.
    #[error("no member identity; join first")]
    Missing,
    /// The stored identity is an owner and must be opened as a node.
    #[error("identity is an owner")]
    Owner,
    /// Identity storage failed.
    #[error(transparent)]
    Identity(#[from] identity::Error),
    /// Opening or querying the roster failed.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
    /// The standing check interval cannot be represented by the runtime clock.
    #[error("invalid standing check interval")]
    Timing,
}
/// A kept member identity and synchronized roster.
#[derive(Debug)]
pub struct Member {
    /// Member keys and network.
    pub identity: Identity,
    /// The member's roster.
    pub roster: Arc<Roster>,
    domain: Domain,
}
impl Member {
    pub(super) fn from_join(identity: Identity, roster: Arc<Roster>, domain: Domain) -> Self {
        Self {
            identity,
            roster,
            domain,
        }
    }
    /// Opens a kept member, even if its membership has expired.
    pub fn open(
        ids: &dyn IdentityStore,
        store: Arc<dyn RosterStore>,
        domain: &Domain,
        now_ms: i64,
    ) -> Result<Self, Error> {
        let identity = ids.load()?.ok_or(Error::Missing)?;
        let (roster, _) = Roster::open(identity.network, domain.as_str(), store, now_ms)?;
        if roster
            .snapshot()?
            .admit(&identity.keypair.public(), now_ms)
            .is_some_and(|(role, _)| role == Role::Owner)
        {
            return Err(Error::Owner);
        }
        Ok(Self {
            identity,
            roster: Arc::new(roster),
            domain: domain.clone(),
        })
    }
    /// Builds a network configuration for this identity and roster.
    pub fn network_config(
        &self,
        app: &str,
        limits: crate::Limits,
    ) -> Result<crate::network::Config, super::node::Error> {
        super::node::network_config(
            &self.identity,
            self.roster.clone(),
            app,
            &self.domain,
            limits,
        )
    }
    /// Signs an application statement using this member's signing identity.
    pub fn sign_statement(
        &self,
        purpose: &str,
        data: &[u8],
    ) -> Result<Statement, crate::statement::Error> {
        Statement::sign(
            &self.identity.signer(),
            &self.identity.network,
            purpose,
            data,
            self.domain.as_str(),
        )
    }
    /// Computes standing, expiration and lapsing status at a caller-supplied time.
    pub fn status(&self, now_ms: i64, lapsing: Duration) -> Result<Status, Error> {
        self.status_with_clocks(now_ms, now_ms, lapsing)
    }
    /// Computes admission and lapsing using separate Unix-millisecond clocks.
    pub fn status_with_clocks(
        &self,
        roster_now_ms: i64,
        lapsing_now_ms: i64,
        lapsing: Duration,
    ) -> Result<Status, Error> {
        self.status_with_lapsing_clock(|| roster_now_ms, || lapsing_now_ms, lapsing)
    }
    fn standing_with_clock(&self, clock: &mut impl FnMut() -> i64) -> Result<Standing, Error> {
        let key = self.identity.keypair.public();
        Ok(if self.roster.revoked(&key)? {
            Standing::Revoked
        } else if self.roster.admits_with_clock(&key, clock)? {
            Standing::Ok
        } else {
            Standing::Expired
        })
    }
    fn status_with_lapsing_clock(
        &self,
        mut roster_clock: impl FnMut() -> i64,
        lapsing_clock: impl FnOnce() -> i64,
        lapsing: Duration,
    ) -> Result<Status, Error> {
        let key = self.identity.keypair.public();
        let standing = self.standing_with_clock(&mut roster_clock)?;
        let expires_ms = if self.standing_with_clock(&mut roster_clock)? == Standing::Ok {
            self.roster
                .members_with_clock(&mut roster_clock)?
                .into_iter()
                .find(|m| m.noise_key == key)
                .map(|m| m.expires_ms)
        } else {
            None
        };
        let lapse = if lapsing.is_zero() {
            DEFAULT_LAPSING
        } else {
            lapsing
        };
        Ok(Status {
            standing,
            expires_ms,
            lapsing: expires_ms.is_some_and(|expires| {
                let remaining_ms =
                    (i128::from(expires) - i128::from(lapsing_clock())).max(0) as u128;
                remaining_ms.saturating_mul(1_000_000) < lapse.as_nanos()
            }),
        })
    }
    /// Calls `changed` initially and when standing changes, until cancelled.
    pub async fn watch(
        &self,
        lapsing: Duration,
        every: Duration,
        changed: impl FnMut(Status),
    ) -> Result<(), Error> {
        self.watch_with_clock(
            lapsing,
            every,
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            },
            changed,
        )
        .await
    }
    /// Watches status using a caller-supplied clock returning Unix milliseconds.
    pub async fn watch_with_clock(
        &self,
        lapsing: Duration,
        every: Duration,
        mut clock: impl FnMut() -> i64,
        changed: impl FnMut(Status),
    ) -> Result<(), Error> {
        let clock = std::cell::RefCell::new(&mut clock);
        self.watch_status(
            every,
            move || {
                self.status_with_lapsing_clock(
                    || (clock.borrow_mut())(),
                    || (clock.borrow_mut())(),
                    lapsing,
                )
            },
            changed,
        )
        .await
    }
    /// Watches status using separate admission and lapsing clocks.
    pub async fn watch_with_clocks(
        &self,
        lapsing: Duration,
        every: Duration,
        mut roster_clock: impl FnMut() -> i64,
        mut lapsing_clock: impl FnMut() -> i64,
        changed: impl FnMut(Status),
    ) -> Result<(), Error> {
        self.watch_status(
            every,
            || self.status_with_lapsing_clock(&mut roster_clock, &mut lapsing_clock, lapsing),
            changed,
        )
        .await
    }
    async fn watch_status(
        &self,
        every: Duration,
        status: impl FnMut() -> Result<Status, Error>,
        mut changed: impl FnMut(Status),
    ) -> Result<(), Error> {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let token = self.roster.watch(Arc::new(move || {
            let _ = tx.try_send(());
        }))?;
        struct Guard<'a> {
            roster: &'a Roster,
            token: u64,
        }
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                let _ = self.roster.unwatch(self.token);
            }
        }
        let _guard = Guard {
            roster: &self.roster,
            token,
        };
        let interval = if every.is_zero() {
            DEFAULT_STANDING_EVERY
        } else {
            every
        };
        if tokio::time::Instant::now().checked_add(interval).is_none() {
            return Err(Error::Timing);
        }
        watch_loop(&mut rx, interval, status, &mut changed).await
    }
}

async fn watch_loop(
    rx: &mut tokio::sync::mpsc::Receiver<()>,
    interval: Duration,
    mut status: impl FnMut() -> Result<Status, Error>,
    mut changed: impl FnMut(Status),
) -> Result<(), Error> {
    let start = tokio::time::Instant::now()
        .checked_add(interval)
        .ok_or(Error::Timing)?;
    let mut ticks = tokio::time::interval_at(start, interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = None;
    loop {
        let next = status()?;
        if last != Some(next) {
            last = Some(next);
            changed(next);
        }
        tokio::select! { _ = rx.recv() => {}, _ = ticks.tick() => {} }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn status_reads_admission_again_before_reading_expiration() {
        use crate::{
            nodekit::{
                identity::MemoryIdentity,
                node::{Node, SelfInfo},
            },
            roster::store::{Grant, GrantKind, MemoryStore},
        };
        let now = 1_800_000_000_000;
        let domain = Domain::default();
        let node = Node::open(
            &MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: Vec::new(),
            },
            &domain,
            now,
        )
        .unwrap();
        let identity = Identity::from_private([7; 32], [8; 32], node.identity.network);
        let mut grant = Grant::new(GrantKind::Member);
        grant.noise = Some(identity.keypair.public().into());
        grant.name = "member".into();
        grant.expires_ms = (now + 1_000) as u64;
        node.roster
            .grant(&node.identity.signer(), &grant, now)
            .unwrap();
        let member = Member::from_join(identity, node.roster.clone(), domain);
        for expired_at in [1, 2] {
            let mut reads = 0;
            let status = member
                .status_with_lapsing_clock(
                    || {
                        let result = if reads >= expired_at {
                            now + 400_000
                        } else {
                            now
                        };
                        reads += 1;
                        result
                    },
                    || panic!("no expiration means no lapsing clock read"),
                    Duration::ZERO,
                )
                .unwrap();
            assert_eq!(status.standing, Standing::Ok);
            assert_eq!(status.expires_ms, None);
            assert!(!status.lapsing);
            assert_eq!(reads, expired_at + 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn roster_notifications_do_not_restart_the_clock() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let task = tokio::spawn(async move {
            watch_loop(
                &mut rx,
                Duration::from_secs(10),
                || {
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok(Status {
                        standing: Standing::Ok,
                        expires_ms: None,
                        lapsing: false,
                    })
                },
                |_| {},
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(9)).await;
        tx.send(()).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        task.abort();
    }
}
