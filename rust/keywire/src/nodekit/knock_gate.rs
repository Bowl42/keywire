//! Serializes knocks and applies a cooldown after a refusal.

use crate::{
    noise::Pattern,
    pair_connection::{Approval, Pairing},
};
use std::{
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Default delay after a rejected knock.
pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(10);
#[derive(Debug, Default)]
struct State {
    busy: bool,
    until: Option<Instant>,
    indefinitely: bool,
}
/// Allows at most one knock at a time while allowing invites through.
#[derive(Debug)]
pub struct KnockGate {
    cooldown: Duration,
    state: Mutex<State>,
}
impl Default for KnockGate {
    fn default() -> Self {
        Self {
            cooldown: DEFAULT_COOLDOWN,
            state: Mutex::new(State::default()),
        }
    }
}
impl KnockGate {
    /// Creates a gate; zero uses the default cooldown.
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown: if cooldown.is_zero() {
                DEFAULT_COOLDOWN
            } else {
                cooldown
            },
            state: Mutex::new(State::default()),
        }
    }
    /// Runs an approver if the request is an invite or the knock gate is open.
    /// Cancellation of an admitted knock releases the gate and starts its cooldown.
    pub async fn approve<F, Fut>(&self, pairing: Pairing, approve: F) -> Approval
    where
        F: FnOnce(Pairing) -> Fut,
        Fut: Future<Output = Approval>,
    {
        self.approve_with_clock(pairing, Instant::now, approve)
            .await
    }
    /// Runs an approver using a caller-supplied clock for the cooldown.
    pub async fn approve_with_clock<F, Fut>(
        &self,
        pairing: Pairing,
        clock: impl Fn() -> Instant + Sync,
        approve: F,
    ) -> Approval
    where
        F: FnOnce(Pairing) -> Fut,
        Fut: Future<Output = Approval>,
    {
        if pairing.pattern != Pattern::Knock {
            return approve(pairing).await;
        }
        {
            let Ok(mut state) = self.state.lock() else {
                return Approval::default();
            };
            if state.busy || state.indefinitely {
                return Approval::default();
            }
            let now = clock();
            if state.until.is_some_and(|until| now < until) {
                return Approval::default();
            }
            state.busy = true;
        }
        struct Guard<'a> {
            gate: &'a KnockGate,
            allowed: bool,
            clock: &'a (dyn Fn() -> Instant + Sync),
        }
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if let Ok(mut state) = self.gate.state.lock() {
                    state.busy = false;
                    if !self.allowed {
                        state.until = (self.clock)().checked_add(self.gate.cooldown);
                        state.indefinitely = state.until.is_none();
                    }
                }
            }
        }
        let mut guard = Guard {
            gate: self,
            allowed: false,
            clock: &clock,
        };
        let result = approve(pairing).await;
        guard.allowed = result.allow;
        result
    }
}
