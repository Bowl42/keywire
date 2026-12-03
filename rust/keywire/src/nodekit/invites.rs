//! Concurrent, expiring, one-use pairing invitations.

use crate::pairing::{Invite, MAX_INVITES};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};
use zeroize::Zeroize;

/// Minimum invitation lifetime.
pub const MIN_TTL: Duration = Duration::from_secs(1);
/// Default maximum invitation lifetime.
pub const DEFAULT_MAX_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Largest configurable invitation lifetime.
pub const TTL_CEILING: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Invitation operation failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// A lifetime is outside its permitted range or its expiry cannot be represented.
    #[error("invite lifetime out of range")]
    Ttl,
    /// All invitation slots are occupied.
    #[error("too many open invites")]
    Full,
    /// Randomness was unavailable or repeated an open identifier or secret.
    #[error("invalid invitation randomness")]
    Random,
    /// Internal lock is poisoned.
    #[error("invitation lock poisoned")]
    Poisoned,
}
#[derive(Debug)]
struct OpenInvite {
    invite: Invite,
    expires: Instant,
}
fn clear_removed(open: &mut [OpenInvite], mut index: usize) {
    while index + 1 < open.len() {
        open.swap(index, index + 1);
        index += 1;
    }
    if let Some(last) = open.last_mut() {
        last.invite.zeroize();
    }
}
fn remove(open: &mut Vec<OpenInvite>, index: usize) {
    clear_removed(open, index);
    open.pop();
}
fn reclaim(open: &mut Vec<OpenInvite>, now: Instant) {
    let mut i = 0;
    while i < open.len() {
        if now >= open[i].expires {
            remove(open, i);
        } else {
            i += 1;
        }
    }
}
/// A bounded collection of expiring single-use invitations.
#[derive(Debug)]
pub struct Invites {
    max_ttl: Duration,
    open: Mutex<Vec<OpenInvite>>,
}
impl Invites {
    /// Creates an empty collection with a bounded maximum TTL.
    pub fn new(max_ttl: Duration) -> Result<Self, Error> {
        let max_ttl = if max_ttl.is_zero() {
            DEFAULT_MAX_TTL
        } else {
            max_ttl
        };
        if !(MIN_TTL..=TTL_CEILING).contains(&max_ttl) {
            return Err(Error::Ttl);
        }
        Ok(Self {
            max_ttl,
            open: Mutex::new(Vec::with_capacity(MAX_INVITES)),
        })
    }
    /// Opens an invitation, drawing its identifier and secret from the OS.
    pub fn open(&self, ttl: Duration) -> Result<(Invite, Instant), Error> {
        self.open_with_clock(ttl, Instant::now, |bytes| {
            getrandom::fill(bytes).map_err(|_| Error::Random)
        })
    }
    /// Opens an invitation with an explicit clock and random source.
    pub fn open_with(
        &self,
        ttl: Duration,
        now: Instant,
        random: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(Invite, Instant), Error> {
        self.open_with_clock(ttl, || now, random)
    }
    /// Opens an invitation using a clock sampled after the collection is locked.
    pub fn open_with_clock(
        &self,
        ttl: Duration,
        clock: impl FnOnce() -> Instant,
        mut random: impl FnMut(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(Invite, Instant), Error> {
        if !(MIN_TTL..=self.max_ttl).contains(&ttl) {
            return Err(Error::Ttl);
        }
        let mut open = self.open.lock().map_err(|_| Error::Poisoned)?;
        let now = clock();
        reclaim(&mut open, now);
        if open.len() >= MAX_INVITES {
            return Err(Error::Full);
        }
        let mut invite = Invite {
            id: [0; 16],
            secret: [0; 32],
        };
        random(&mut invite.id)?;
        random(&mut invite.secret)?;
        if invite.id == [0; 16]
            || open
                .iter()
                .any(|entry| entry.invite.id == invite.id || entry.invite.secret == invite.secret)
        {
            return Err(Error::Random);
        }
        let expires = now.checked_add(ttl).ok_or(Error::Ttl)?;
        open.push(OpenInvite {
            invite: invite.clone(),
            expires,
        });
        Ok((invite, expires))
    }
    /// Spends an unexpired invitation, returning whether it was still open.
    pub fn use_invite(&self, id: [u8; 16], now: Instant) -> Result<bool, Error> {
        self.use_invite_with_clock(id, || now)
    }
    /// Spends an invitation using a clock sampled after the collection is locked.
    pub fn use_invite_with_clock(
        &self,
        id: [u8; 16],
        clock: impl FnOnce() -> Instant,
    ) -> Result<bool, Error> {
        let mut open = self.open.lock().map_err(|_| Error::Poisoned)?;
        reclaim(&mut open, clock());
        if let Some(index) = open.iter().position(|entry| entry.invite.id == id) {
            remove(&mut open, index);
            Ok(true)
        } else {
            Ok(false)
        }
    }
    /// Withdraws an invitation if it is open.
    pub fn close(&self, id: [u8; 16]) -> Result<(), Error> {
        let mut open = self.open.lock().map_err(|_| Error::Poisoned)?;
        if let Some(index) = open.iter().position(|entry| entry.invite.id == id) {
            remove(&mut open, index);
        }
        Ok(())
    }
    /// Returns copies of the unexpired invitations in creation order.
    pub fn list(&self, now: Instant) -> Result<Vec<Invite>, Error> {
        self.list_with_clock(|| now)
    }
    /// Lists unexpired invitations using a clock sampled after the collection is locked.
    pub fn list_with_clock(&self, clock: impl FnOnce() -> Instant) -> Result<Vec<Invite>, Error> {
        let mut open = self.open.lock().map_err(|_| Error::Poisoned)?;
        reclaim(&mut open, clock());
        Ok(open.iter().map(|entry| entry.invite.clone()).collect())
    }
}
impl Default for Invites {
    fn default() -> Self {
        Self {
            max_ttl: DEFAULT_MAX_TTL,
            open: Mutex::new(Vec::with_capacity(MAX_INVITES)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_reads_the_clock_after_locking_and_reclaims_expired_invites() {
        let invites = Invites::default();
        let start = Instant::now();
        let ttl = Duration::from_secs(1);
        let draw = |bytes: &mut [u8]| {
            bytes.fill(5);
            Ok(())
        };
        let (first, _) = invites.open_with(ttl, start, draw).unwrap();
        let later = start + Duration::from_secs(2);
        let (second, expires) = invites
            .open_with_clock(
                ttl,
                || {
                    assert!(invites.open.try_lock().is_err());
                    later
                },
                draw,
            )
            .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(expires, later + ttl);
        assert_eq!(invites.list(later).unwrap().len(), 1);
    }

    #[test]
    fn spending_and_listing_sample_the_clock_under_the_lock() {
        let invites = Invites::default();
        let start = Instant::now();
        let ttl = Duration::from_secs(1);
        let draw = |bytes: &mut [u8]| {
            bytes.fill(5);
            Ok(())
        };
        let (first, expires) = invites.open_with(ttl, start, draw).unwrap();
        assert!(
            !invites
                .use_invite_with_clock(first.id, || {
                    assert!(invites.open.try_lock().is_err());
                    expires
                })
                .unwrap()
        );

        invites.open_with(ttl, start, draw).unwrap();
        assert!(
            invites
                .list_with_clock(|| {
                    assert!(invites.open.try_lock().is_err());
                    expires
                })
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn full_and_reclaimed_invites_take_precedence_over_expiry_overflow() {
        let start = Instant::now();
        // Find the last Instant reachable from start on this platform. If its
        // range exceeds Duration's, there is no boundary to exercise here.
        if start.checked_add(Duration::MAX).is_some() {
            return;
        }
        let (mut low, mut high) = (0_u128, Duration::MAX.as_nanos());
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            let duration =
                Duration::new((mid / 1_000_000_000) as u64, (mid % 1_000_000_000) as u32);
            if start.checked_add(duration).is_some() {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        let offset = Duration::new((low / 1_000_000_000) as u64, (low % 1_000_000_000) as u32);
        let latest = start.checked_add(offset).unwrap();
        let before = latest.checked_sub(Duration::from_nanos(1)).unwrap();
        assert!(before.checked_add(MIN_TTL).is_none());

        let invites = Invites::default();
        {
            let mut open = invites.open.lock().unwrap();
            for value in 1..=MAX_INVITES {
                open.push(OpenInvite {
                    invite: Invite {
                        id: [value as u8; 16],
                        secret: [value as u8; 32],
                    },
                    expires: latest,
                });
            }
        }
        assert!(matches!(
            invites.open_with(MIN_TTL, before, |_| panic!("full store drew randomness")),
            Err(Error::Full)
        ));

        let mut draws = 0;
        assert!(matches!(
            invites.open_with(MIN_TTL, latest, |bytes| {
                draws += 1;
                bytes.fill(9);
                Ok(())
            }),
            Err(Error::Ttl)
        ));
        assert_eq!(draws, 2);
        assert!(invites.open.lock().unwrap().is_empty());
    }

    #[test]
    fn removed_slot_is_cleared_before_shrinking() {
        let now = Instant::now();
        let mut open = Vec::with_capacity(MAX_INVITES);
        for byte in 1..=4 {
            open.push(OpenInvite {
                invite: Invite {
                    id: [byte; 16],
                    secret: [byte + 10; 32],
                },
                expires: now,
            });
        }
        clear_removed(&mut open, 1);
        assert_eq!(
            open.iter()
                .map(|entry| entry.invite.id[0])
                .collect::<Vec<_>>(),
            [1, 3, 4, 0]
        );
        assert_eq!(open.last().unwrap().invite.secret, [0; 32]);
        open.pop();
        clear_removed(&mut open, 0);
        assert_eq!(
            open.iter()
                .map(|entry| entry.invite.id[0])
                .collect::<Vec<_>>(),
            [3, 4, 0]
        );
        assert_eq!(open.last().unwrap().invite.secret, [0; 32]);
    }

    #[test]
    fn failed_or_repeated_randomness_does_not_open_invites() {
        let invites = Invites::default();
        let now = Instant::now();
        let ttl = Duration::from_secs(30);
        assert_eq!(
            invites
                .open_with(ttl, now, |_| Err(Error::Random))
                .unwrap_err(),
            Error::Random
        );
        assert!(invites.list(now).unwrap().is_empty());
        let first = invites
            .open_with(ttl, now, |bytes| {
                bytes.fill(5);
                Ok(())
            })
            .unwrap()
            .0;
        assert_eq!(
            invites
                .open_with(ttl, now, |bytes| {
                    bytes.fill(5);
                    Ok(())
                })
                .unwrap_err(),
            Error::Random
        );
        let open = invites.list(now).unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].id, first.id);
        let mut draws = 0;
        assert_eq!(
            invites
                .open_with(ttl, now, |bytes| {
                    draws += 1;
                    bytes.fill(if draws == 1 { 7 } else { 5 });
                    Ok(())
                })
                .unwrap_err(),
            Error::Random
        );
        assert_eq!(invites.list(now).unwrap().len(), 1);
    }
}
