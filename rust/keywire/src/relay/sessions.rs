//! Bounded relay session registration and pairing admission.

use crate::{
    identity::{Key, NetworkId, NodeId},
    relay::admission::Admission,
};
use std::time::{Duration, Instant};

/// Limits on live sessions and pairing attempts.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Member and owner sessions across all Networks.
    pub sessions: usize,
    /// Member and owner sessions in one Network.
    pub sessions_per_network: usize,
    /// Guest sessions across all Networks.
    pub guests: usize,
    /// Guests entering one Network.
    pub guests_per_network: usize,
    /// Guests of one grantee entering one Network; anonymous guests share one grantee.
    pub guests_per_grantee: usize,
    /// Pairing sessions across all Networks.
    pub pairings: usize,
    /// Pairing sessions targeting one Node.
    pub pairings_per_node: usize,
    /// New pairing sessions per Node per minute.
    pub pairings_per_node_minute: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: 1024,
            sessions_per_network: 64,
            guests: 256,
            guests_per_network: 16,
            guests_per_grantee: 8,
            pairings: 32,
            pairings_per_node: 2,
            pairings_per_node_minute: 6,
        }
    }
}

/// A registration refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A limit is zero or the total cannot be represented.
    #[error("invalid relay session limits")]
    InvalidLimits,
    /// The corresponding session or pairing rate limit is full.
    #[error("relay session limit reached")]
    Full,
    /// An owner with a different claim already registered this Node.
    #[error("relay Node registration conflicts")]
    Conflict,
    /// The Node to pair with is not registered.
    #[error("relay Node is not registered")]
    Unreachable,
    /// No more session identifiers are available.
    #[error("relay session identifier exhausted")]
    Exhausted,
}

/// An opaque identity for a live relay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Id(u64);

/// The result of admitting a new session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attached {
    /// Identity of the newly admitted session.
    pub id: Id,
    /// Replaced registration, if the caller must close an older session.
    pub replaced: Option<Id>,
}

#[derive(Debug)]
struct Entry {
    id: Id,
    network: NetworkId,
    key: Key,
    admission: Admission,
    pair_since: Instant,
    pair_count: usize,
}

/// Live relay session accounting. Synchronize access when shared between tasks.
#[derive(Debug)]
pub struct Sessions {
    limits: Limits,
    entries: Vec<Entry>,
    next_id: u64,
}
impl Sessions {
    /// Create a bounded registry with limits fixed before it allocates entries.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        if [
            limits.sessions,
            limits.sessions_per_network,
            limits.guests,
            limits.guests_per_network,
            limits.guests_per_grantee,
            limits.pairings,
            limits.pairings_per_node,
            limits.pairings_per_node_minute,
        ]
        .contains(&0)
        {
            return Err(Error::InvalidLimits);
        }
        limits
            .sessions
            .checked_add(limits.guests)
            .and_then(|n| n.checked_add(limits.pairings))
            .ok_or(Error::InvalidLimits)?;
        Ok(Self {
            limits,
            entries: Vec::new(),
            next_id: 1,
        })
    }
    /// Return the number of live sessions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Return whether no sessions are registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Find the current owner registration for a Node in a Network.
    pub fn node(&self, network: NetworkId, node: NodeId) -> Option<Id> {
        self.entries.iter().find(|e| e.network == network && matches!(&e.admission, Admission::Device { claim: Some(c), .. } if c.node == node)).map(|e| e.id)
    }
    /// Admit a verified identity. A replaced entry is removed atomically.
    pub fn attach(
        &mut self,
        network: NetworkId,
        key: Key,
        admission: Admission,
        now: Instant,
    ) -> Result<Attached, Error> {
        let next = self.next_id.checked_add(1).ok_or(Error::Exhausted)?;
        let old = match &admission {
            Admission::Device { claim: Some(claim), .. } => self.entries.iter().position(|e| e.network == network && matches!(&e.admission, Admission::Device { claim: Some(c), .. } if c.node == claim.node)),
            _ => None,
        };
        if let Some(i) = old {
            let previous = &self.entries[i];
            let allowed = previous.key == key
                || match (&admission, &previous.admission) {
                    (
                        Admission::Device {
                            claim: Some(new), ..
                        },
                        Admission::Device {
                            claim: Some(old), ..
                        },
                    ) => new.signing_key == old.signing_key && new.rank > old.rank,
                    _ => false,
                };
            if !allowed {
                return Err(Error::Conflict);
            }
        }
        match &admission {
            Admission::Device { .. } => {
                let total = self
                    .entries
                    .iter()
                    .filter(|e| matches!(e.admission, Admission::Device { .. }))
                    .count()
                    - usize::from(old.is_some());
                let per = self
                    .entries
                    .iter()
                    .filter(|e| {
                        e.network == network && matches!(e.admission, Admission::Device { .. })
                    })
                    .count()
                    - usize::from(old.is_some());
                if total >= self.limits.sessions || per >= self.limits.sessions_per_network {
                    return Err(Error::Full);
                }
            }
            Admission::Guest { grantee, .. } => {
                let guests = self
                    .entries
                    .iter()
                    .filter(|e| matches!(e.admission, Admission::Guest { .. }));
                let total = guests.clone().count();
                let per = guests.clone().filter(|e| e.network == network).count();
                let grantees = guests.filter(|e| e.network == network && matches!(&e.admission, Admission::Guest { grantee: g, .. } if (grantee.anonymous && g.anonymous) || (!grantee.anonymous && *g == *grantee))).count();
                if total >= self.limits.guests
                    || per >= self.limits.guests_per_network
                    || grantees >= self.limits.guests_per_grantee
                {
                    return Err(Error::Full);
                }
            }
            Admission::Pairing { node, .. } => {
                let target = self.entries.iter().position(|e| e.network == network && matches!(&e.admission, Admission::Device { claim: Some(c), .. } if c.node == *node)).ok_or(Error::Unreachable)?;
                let total = self
                    .entries
                    .iter()
                    .filter(|e| matches!(e.admission, Admission::Pairing { .. }))
                    .count();
                let per = self.entries.iter().filter(|e| e.network == network && matches!(&e.admission, Admission::Pairing { node: n, .. } if n == node)).count();
                if total >= self.limits.pairings || per >= self.limits.pairings_per_node {
                    return Err(Error::Full);
                }
                let target = &mut self.entries[target];
                if now.saturating_duration_since(target.pair_since) >= Duration::from_secs(60) {
                    target.pair_since = now;
                    target.pair_count = 0;
                }
                if target.pair_count >= self.limits.pairings_per_node_minute {
                    return Err(Error::Full);
                }
                target.pair_count += 1;
            }
        }
        let id = Id(self.next_id);
        self.next_id = next;
        let replaced = old.map(|i| self.entries.swap_remove(i).id);
        self.entries.push(Entry {
            id,
            network,
            key,
            admission,
            pair_since: now,
            pair_count: 0,
        });
        Ok(Attached { id, replaced })
    }
    /// Remove a session; removing an old replaced ID leaves its successor intact.
    pub fn remove(&mut self, id: Id) -> bool {
        if let Some(index) = self.entries.iter().position(|e| e.id == id) {
            self.entries.swap_remove(index);
            true
        } else {
            false
        }
    }
}
