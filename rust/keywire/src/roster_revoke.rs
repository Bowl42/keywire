//! Bounded links that fail both legs of a forward when a peer is revoked.

use crate::mux;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
};

/// Default maximum forward links registered on one connection.
///
/// A requester may hold eight forwards and a carrier may hold 64.
pub const MAX_FORWARD_LINKS: usize = 72;

/// Failure to register a forward for revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// The connection has already begun revocation or closed.
    #[error("connection has been revoked or closed")]
    Revoked,
    /// The connection already has the maximum number of forward links.
    #[error("too many forward links")]
    Capacity,
    /// Both legs have already been registered.
    #[error("forward already has two legs")]
    AlreadyAttached,
}

#[derive(Debug, Default)]
struct State {
    revoked: bool,
    next: u64,
    links: BTreeMap<u64, (mux::Stream, Option<mux::Stream>)>,
}

/// A registration that unlinks a forward when dropped.
///
/// Keep this value for as long as the forward is active. When the associated
/// connection is revoked, both registered streams fail before the roster
/// change returns, even if one of them is still being set up.
#[derive(Debug)]
pub struct ForwardLink {
    links: Weak<ForwardLinks>,
    id: u64,
}
impl ForwardLink {
    /// Registers the second leg of a forward that is being established.
    ///
    /// If revocation won the race, the supplied stream is reset immediately.
    pub fn attach_right(&mut self, mut right: mux::Stream) -> Result<(), LinkError> {
        let Some(links) = self.links.upgrade() else {
            let _ = right.reset(mux::CODE_REFUSED);
            return Err(LinkError::Revoked);
        };
        let mut state = links.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.revoked {
            let _ = right.reset(mux::CODE_REFUSED);
            return Err(LinkError::Revoked);
        }
        let Some((_, slot)) = state.links.get_mut(&self.id) else {
            let _ = right.reset(mux::CODE_REFUSED);
            return Err(LinkError::Revoked);
        };
        if slot.is_some() {
            return Err(LinkError::AlreadyAttached);
        }
        *slot = Some(right);
        Ok(())
    }
}
impl Drop for ForwardLink {
    fn drop(&mut self) {
        if let Some(links) = self.links.upgrade() {
            links
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .links
                .remove(&self.id);
        }
    }
}

/// Registrations for a forward that depends on two connections.
///
/// Keep this value until the forward ends. Revocation or closure of either
/// connection resets both legs, including a leg attached during setup.
#[derive(Debug)]
pub struct ForwardPair {
    first: ForwardLink,
    second: ForwardLink,
}

impl ForwardPair {
    pub(crate) fn new(first: ForwardLink, second: ForwardLink) -> Self {
        Self { first, second }
    }

    /// Registers the second leg on both connections.
    ///
    /// If either connection has been revoked, the supplied stream is reset.
    pub fn attach_right(&mut self, right: mux::Stream) -> Result<(), LinkError> {
        self.first.attach_right(right.clone())?;
        self.second.attach_right(right)
    }
}

#[derive(Debug)]
pub(crate) struct ForwardLinks {
    state: Mutex<State>,
    limit: usize,
}
impl Default for ForwardLinks {
    fn default() -> Self {
        Self::new(MAX_FORWARD_LINKS)
    }
}
impl ForwardLinks {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            limit,
        }
    }
    pub(crate) fn link(
        self: &Arc<Self>,
        mut left: mux::Stream,
        right: Option<mux::Stream>,
    ) -> Result<ForwardLink, LinkError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.revoked {
            let _ = left.reset(mux::CODE_REFUSED);
            if let Some(mut right) = right {
                let _ = right.reset(mux::CODE_REFUSED);
            }
            return Err(LinkError::Revoked);
        }
        if state.links.len() >= self.limit {
            let _ = left.reset(mux::CODE_REFUSED);
            if let Some(mut right) = right {
                let _ = right.reset(mux::CODE_REFUSED);
            }
            return Err(LinkError::Capacity);
        }
        let id = loop {
            let id = state.next;
            state.next = state.next.wrapping_add(1);
            if !state.links.contains_key(&id) {
                break id;
            }
        };
        state.links.insert(id, (left, right));
        Ok(ForwardLink {
            links: Arc::downgrade(self),
            id,
        })
    }

    pub(crate) fn revoke(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.revoked {
            return;
        }
        state.revoked = true;
        for (_, (mut left, right)) in std::mem::take(&mut state.links) {
            let _ = left.reset(mux::CODE_REFUSED);
            if let Some(mut right) = right {
                let _ = right.reset(mux::CODE_REFUSED);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn revoke_with(&self, after_begin: impl FnOnce()) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.revoked {
            return;
        }
        state.revoked = true;
        after_begin();
        for (_, (mut left, right)) in std::mem::take(&mut state.links) {
            let _ = left.reset(mux::CODE_REFUSED);
            if let Some(mut right) = right {
                let _ = right.reset(mux::CODE_REFUSED);
            }
        }
    }
}
