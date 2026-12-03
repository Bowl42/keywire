//! Bounded pending pairing decisions.

use crate::pair_connection::{Approval, Pairing};
use std::{
    sync::{Arc, Mutex},
    time::SystemTime,
};
use tokio::sync::{oneshot, watch};

/// Default number of pending pairing decisions.
pub const DEFAULT_MAX_PAIRINGS: usize = 4;
/// Maximum configurable number of pending pairing decisions.
pub const MAX_PAIRINGS: usize = 1024;
/// A decision cannot be matched to exactly one pending request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No pairing has the requested code.
    #[error("no pairing with that code")]
    NoPairing,
    /// More than one pairing has the requested code.
    #[error("more than one pairing has that code")]
    AmbiguousCode,
    /// The configured pending count is invalid.
    #[error("invalid pairing limit")]
    Limit,
    /// The pending-pairings lock was poisoned.
    #[error("pairings lock poisoned")]
    Poisoned,
}
/// Information presented to a person deciding whether to admit a device.
#[derive(Debug, Clone)]
pub struct Pending {
    /// Random local identifier used to answer this request.
    pub id: [u8; 16],
    /// Authenticated request and displayed code.
    pub pairing: Pairing,
    /// When the request entered the list.
    pub started: SystemTime,
    /// The caller's deadline, if known.
    pub expires: Option<SystemTime>,
}
#[derive(Debug)]
struct Entry {
    info: Pending,
    answer: oneshot::Sender<bool>,
}
#[derive(Debug)]
struct Inner {
    limit: usize,
    waiting: Mutex<Vec<Entry>>,
    changed: watch::Sender<u64>,
}
/// A bounded list of pairing requests awaiting a decision.
#[derive(Debug, Clone)]
pub struct Pairings(Arc<Inner>);
impl Pairings {
    /// Creates an empty list; zero selects the default bound.
    pub fn new(max: usize) -> Result<Self, Error> {
        let max = if max == 0 { DEFAULT_MAX_PAIRINGS } else { max };
        if max > MAX_PAIRINGS {
            return Err(Error::Limit);
        }
        let (changed, _) = watch::channel(0);
        Ok(Self(Arc::new(Inner {
            limit: max,
            waiting: Mutex::new(Vec::new()),
            changed,
        })))
    }
    /// Subscribes to coalesced list-change notifications.
    pub fn watch(&self) -> watch::Receiver<u64> {
        self.0.changed.subscribe()
    }
    fn changed(&self) {
        self.0.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
    /// Returns pending requests ordered by start time and then by identifier.
    pub fn list(&self) -> Result<Vec<Pending>, Error> {
        let waiting = self.0.waiting.lock().map_err(|_| Error::Poisoned)?;
        let mut pending: Vec<_> = waiting.iter().map(|entry| entry.info.clone()).collect();
        pending.sort_unstable_by(|a, b| a.started.cmp(&b.started).then_with(|| a.id.cmp(&b.id)));
        Ok(pending)
    }
    /// Waits for an answer; dropping this future removes the request.
    pub async fn approve(&self, pairing: Pairing, expires: Option<SystemTime>) -> Approval {
        self.approve_with_clock(pairing, expires, SystemTime::now)
            .await
    }
    /// Waits for an answer and timestamps the request with the supplied clock.
    pub async fn approve_with_clock(
        &self,
        pairing: Pairing,
        expires: Option<SystemTime>,
        clock: impl Fn() -> SystemTime,
    ) -> Approval {
        if pairing.request.name.len() > 64
            || pairing.request.data.len() > 1024
            || pairing.request.signing_key.len() > 32
            || pairing.request.signing_proof.len() > 64
            || pairing.code.len() > 6
        {
            return Approval::default();
        }
        let mut id = [0; 16];
        if getrandom::fill(&mut id).is_err() || id == [0; 16] {
            return Approval::default();
        }
        let started = clock();
        let (tx, rx) = oneshot::channel();
        {
            let Ok(mut waiting) = self.0.waiting.lock() else {
                return Approval::default();
            };
            if waiting.len() >= self.0.limit || waiting.iter().any(|entry| entry.info.id == id) {
                return Approval::default();
            }
            waiting.push(Entry {
                info: Pending {
                    id,
                    pairing,
                    started,
                    expires,
                },
                answer: tx,
            });
        }
        self.changed();
        struct Guard {
            owner: Pairings,
            id: [u8; 16],
        }
        impl Drop for Guard {
            fn drop(&mut self) {
                let removed = if let Ok(mut waiting) = self.owner.0.waiting.lock() {
                    if let Some(index) = waiting.iter().position(|entry| entry.info.id == self.id) {
                        waiting.remove(index);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if removed {
                    self.owner.changed();
                }
            }
        }
        let _guard = Guard {
            owner: self.clone(),
            id,
        };
        Approval {
            allow: rx.await.unwrap_or(false),
            ..Approval::default()
        }
    }
    /// Answers one pending ID, removing it before waking its waiter.
    pub fn answer(&self, id: [u8; 16], allow: bool) -> Result<bool, Error> {
        let mut waiting = self.0.waiting.lock().map_err(|_| Error::Poisoned)?;
        let Some(index) = waiting
            .iter()
            .position(|entry| entry.info.id == id && !entry.answer.is_closed())
        else {
            return Ok(false);
        };
        let entry = waiting.remove(index);
        drop(waiting);
        let _ = entry.answer.send(allow);
        self.changed();
        Ok(true)
    }
    /// Answers the unique request with this code.
    pub fn answer_code(&self, code: &str, allow: bool) -> Result<(), Error> {
        let mut waiting = self.0.waiting.lock().map_err(|_| Error::Poisoned)?;
        let mut matches = waiting
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.info.pairing.code == code && !entry.answer.is_closed());
        let index = matches
            .next()
            .map(|(index, _)| index)
            .ok_or(Error::NoPairing)?;
        if matches.next().is_some() {
            return Err(Error::AmbiguousCode);
        }
        let entry = waiting.remove(index);
        drop(waiting);
        let _ = entry.answer.send(allow);
        self.changed();
        Ok(())
    }
}
impl Default for Pairings {
    fn default() -> Self {
        let (changed, _) = watch::channel(0);
        Self(Arc::new(Inner {
            limit: DEFAULT_MAX_PAIRINGS,
            waiting: Mutex::new(Vec::new()),
            changed,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{noise::Pattern, proto::v1::PairRequest};
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn list_orders_by_start_time_then_identifier() {
        let pairings = Pairings::default();
        let mut receivers = Vec::new();
        {
            let mut waiting = pairings.0.waiting.lock().unwrap();
            for (id, seconds) in [(3, 10), (2, 5), (1, 5), (4, 15)] {
                let (answer, receiver) = oneshot::channel();
                receivers.push(receiver);
                waiting.push(Entry {
                    info: Pending {
                        id: [id; 16],
                        pairing: Pairing {
                            pattern: Pattern::Knock,
                            key: [0; 32],
                            request: PairRequest::default(),
                            code: String::new(),
                            invite: [0; 16],
                            relayed: false,
                        },
                        started: UNIX_EPOCH + Duration::from_secs(seconds),
                        expires: None,
                    },
                    answer,
                });
            }
        }
        let ids: Vec<_> = pairings.list().unwrap().iter().map(|p| p.id[0]).collect();
        assert_eq!(ids, [1, 2, 3, 4]);
        drop(receivers);
    }
}
