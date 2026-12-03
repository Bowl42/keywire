//! Synchronous command execution over persistent owned transactions.
//!
//! Authorization and transport are the caller's responsibility. Blocking
//! callers from an asynchronous runtime should use a blocking worker.
use super::{Error as StateError, OwnedState, Tx};
use crate::state::{
    store::{CommandKey, Outcome, OutcomeMeta, StoreError},
    wire,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Condvar, Mutex, atomic::Ordering},
    time::Instant,
};

/// A command handler's refusal or internal failure.
#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    /// Discard the transaction and record a rejection.
    #[error("command rejected: {code}: {message}")]
    Rejected {
        /// A protocol rejection code.
        code: String,
        /// A protocol rejection message.
        message: String,
    },
    /// Discard the transaction without recording an outcome.
    #[error(transparent)]
    Failed(#[from] StateError),
}
/// Failure to execute or inspect a command.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The owned state or store failed.
    #[error(transparent)]
    State(#[from] StateError),
    /// This state already has a command coordinator.
    #[error("command coordinator already open")]
    AlreadyOpen,
    /// Invalid command name or payload.
    #[error("invalid command")]
    Invalid,
    /// The same key identifies a different command.
    #[error("command key conflict")]
    Conflict,
    /// The configured concurrency or outcome capacity is exhausted.
    #[error("command coordinator busy")]
    Busy,
    /// The deadline passed with no possibility of this command committing.
    #[error("command timed out before committing")]
    Timeout,
    /// A prior execution of the same command could still commit.
    #[error("command outcome is unknown after timeout")]
    TimeoutUnknown,
    /// A handler failed without committing an outcome.
    #[error("command handler failed: {0}")]
    Handler(#[source] StateError),
    /// A handler returned an invalid rejection.
    #[error("invalid command rejection")]
    InvalidRejection,
    /// A synchronization lock was poisoned.
    #[error("command coordinator lock poisoned")]
    Poisoned,
}
/// Parameters identifying one command.
#[derive(Debug)]
pub struct Command<'a> {
    /// Peer and client-chosen command ID.
    pub key: CommandKey,
    /// Registered command name.
    pub name: &'a str,
    /// Command payload, bounded before use.
    pub payload: &'a [u8],
    /// Optional handler deadline on the monotonic clock.
    pub deadline: Option<Instant>,
}
/// The outcome visible without waiting for an active handler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// No outcome or active command was found.
    Unknown,
    /// A command is currently running under this key.
    Pending {
        /// Name used for authorization.
        name: String,
    },
    /// A committed outcome was found.
    Recorded(Outcome),
}
struct Flight {
    name: String,
    digest: [u8; 32],
    result: Mutex<Option<Option<Outcome>>>,
    done: Condvar,
}
struct Book {
    flights: BTreeMap<CommandKey, Arc<Flight>>,
    reserved: usize,
}
/// A bounded coordinator for commands against one owned state.
///
/// Only one coordinator may be open for a given `OwnedState` at once.
pub struct Commands {
    state: Arc<OwnedState>,
    book: Mutex<Book>,
    epoch: [u8; 16],
    base: u64,
    opened: Instant,
    age_ms: u64,
}
impl std::fmt::Debug for Commands {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Commands")
            .field("epoch", &self.epoch)
            .field("age_ms", &self.age_ms)
            .finish_non_exhaustive()
    }
}
struct FlightLease<'a> {
    commands: &'a Commands,
    key: CommandKey,
    flight: Arc<Flight>,
    result: Option<Outcome>,
}
impl Drop for FlightLease<'_> {
    fn drop(&mut self) {
        let mut book = self.commands.book.lock().unwrap_or_else(|e| e.into_inner());
        book.flights.remove(&self.key);
        let mut result = self.flight.result.lock().unwrap_or_else(|e| e.into_inner());
        *result = Some(self.result.take());
        self.flight.done.notify_all();
    }
}
struct Reservation<'a> {
    commands: &'a Commands,
    held: bool,
}
impl Reservation<'_> {
    fn release(&mut self) {
        if self.held {
            let mut book = self.commands.book.lock().unwrap_or_else(|e| e.into_inner());
            book.reserved -= 1;
            self.held = false;
        }
    }
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.release();
    }
}
impl Drop for Commands {
    fn drop(&mut self) {
        self.state.commands_open.store(false, Ordering::Release);
    }
}
impl Commands {
    /// Open outcome metadata and clear incompatible retained outcomes.
    pub fn open(state: Arc<OwnedState>) -> Result<Self, Error> {
        if state
            .commands_open
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(Error::AlreadyOpen);
        }
        let result = Self::open_inner(state.clone());
        if result.is_err() {
            state.commands_open.store(false, Ordering::Release);
        }
        result
    }
    fn open_inner(state: Arc<OwnedState>) -> Result<Self, Error> {
        let age_ms = state.limits.outcome_age.as_millis() as u64;
        let mut epoch = [0; 16];
        let mut base = 0;
        state.update(|tx| {
            let old = tx.store.outcome_meta()?;
            if let Some(meta) = &old {
                base = meta.clock;
            }
            if let Some(meta) =
                old.filter(|meta| meta.store_epoch == state.epoch && meta.age_ms <= age_ms)
            {
                epoch = meta.epoch;
            } else {
                tx.store.drop_all_outcomes()?;
                getrandom::fill(&mut epoch).map_err(|_| StateError::Store(StoreError::Random))?;
            }
            tx.store.set_outcome_meta(OutcomeMeta {
                epoch,
                store_epoch: state.epoch,
                clock: base,
                age_ms,
            })?;
            Ok(())
        })?;
        Ok(Self {
            state,
            book: Mutex::new(Book {
                flights: BTreeMap::new(),
                reserved: 0,
            }),
            epoch,
            base,
            opened: Instant::now(),
            age_ms,
        })
    }
    /// The validated limits used by the underlying state.
    pub fn limits(&self) -> crate::state::limits::Limits {
        self.state.limits
    }
    /// The epoch associated with retained command outcomes.
    pub fn epoch(&self) -> [u8; 16] {
        self.epoch
    }
    pub(crate) fn stop_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.state.stop_signal()
    }
    pub(crate) fn closed_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.state.closed_signal()
    }
    pub(crate) fn begin_work(&self) -> Option<super::WorkGuard> {
        self.state.begin_work()
    }
    pub(crate) fn view_signal(&self) -> tokio::sync::watch::Receiver<u64> {
        self.state.view_signal()
    }
    fn clock(&self) -> u64 {
        self.base
            .saturating_add(self.opened.elapsed().as_millis().min(u64::MAX as u128) as u64)
    }
    fn meta(&self) -> OutcomeMeta {
        OutcomeMeta {
            epoch: self.epoch,
            store_epoch: self.state.epoch,
            clock: self.clock(),
            age_ms: self.age_ms,
        }
    }
    /// Inspect a key without waiting for a command handler or authorizing it.
    pub fn status(&self, key: CommandKey) -> Result<Status, Error> {
        self.state.check()?;
        if let Some(flight) = self
            .book
            .lock()
            .map_err(|_| Error::Poisoned)?
            .flights
            .get(&key)
        {
            return Ok(Status::Pending {
                name: flight.name.clone(),
            });
        }
        Ok(
            match self.state.store.outcome(key).map_err(StateError::from)? {
                Some(outcome) => Status::Recorded(outcome),
                None => Status::Unknown,
            },
        )
    }
    /// Run a handler at most once per key, recording its result atomically.
    ///
    /// The caller must check registration and authorization before invoking
    /// this method, including for replays. A successful handler is committed
    /// even when its deadline passed during execution.
    pub fn execute<F>(&self, command: Command<'_>, handler: F) -> Result<Outcome, Error>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<(), HandlerError>,
    {
        self.execute_marked(command, handler, None)
    }

    pub(crate) fn execute_marked<F>(
        &self,
        command: Command<'_>,
        handler: F,
        indeterminate: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Outcome, Error>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<(), HandlerError>,
    {
        self.state.check()?;
        if !crate::state::shared::valid_name(command.name, self.state.limits.max_name as usize)
            || command.payload.len() as u64 > self.state.limits.max_payload
        {
            return Err(Error::Invalid);
        }
        let digest =
            wire::command_digest(command.name, command.payload).map_err(|_| Error::Invalid)?;
        let mut handler = Some(handler);
        loop {
            let mut book = self.book.lock().map_err(|_| Error::Poisoned)?;
            if let Some(flight) = book.flights.get(&command.key).cloned() {
                drop(book);
                if flight.digest != digest {
                    return Err(Error::Conflict);
                }
                let mut result = flight.result.lock().map_err(|_| Error::Poisoned)?;
                while result.is_none() {
                    if let Some(deadline) = command.deadline {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(Error::TimeoutUnknown);
                        }
                        let (next, _) = flight
                            .done
                            .wait_timeout(result, left)
                            .map_err(|_| Error::Poisoned)?;
                        result = next;
                    } else {
                        result = flight.done.wait(result).map_err(|_| Error::Poisoned)?;
                    }
                }
                if let Some(Some(outcome)) = &*result {
                    return Ok(outcome.clone());
                }
                continue;
            }
            if book.flights.len() >= self.state.limits.commanding as usize {
                return Err(Error::Busy);
            }
            let flight = Arc::new(Flight {
                name: command.name.to_owned(),
                digest,
                result: Mutex::new(None),
                done: Condvar::new(),
            });
            book.flights.insert(command.key, flight.clone());
            drop(book);
            let mut lease = FlightLease {
                commands: self,
                key: command.key,
                flight,
                result: None,
            };
            let result = self.run(&command, digest, &mut handler, indeterminate);
            if let Ok(outcome) = &result {
                lease.result = Some(outcome.clone());
            }
            return result;
        }
    }
    fn run<F>(
        &self,
        command: &Command<'_>,
        digest: [u8; 32],
        handler: &mut Option<F>,
        indeterminate: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<Outcome, Error>
    where
        F: FnOnce(&mut Tx<'_>) -> Result<(), HandlerError>,
    {
        let mut reservation = Reservation {
            commands: self,
            held: false,
        };
        let mut expired = false;
        loop {
            let mut existing = None;
            let mut no_room = false;
            let mut timed_out = false;
            let mut rejected = None;
            let mut failed = None;
            let mut made = None;
            let result = self.state.update_marked(
                |tx| {
                    if let Some(outcome) = tx.store.outcome(command.key)? {
                        existing = Some(outcome);
                        return Err(StateError::Invalid);
                    }
                    if command.deadline.is_some_and(|d| Instant::now() >= d) {
                        timed_out = true;
                        return Err(StateError::Invalid);
                    }
                    let mut book = self.book.lock().map_err(|_| StateError::Poisoned)?;
                    if tx.store.outcomes()?.saturating_add(book.reserved)
                        >= self.state.limits.max_outcomes as usize
                    {
                        no_room = true;
                        return Err(StateError::Full);
                    }
                    book.reserved += 1;
                    reservation.held = true;
                    drop(book);
                    let Some(callback) = handler.take() else {
                        return Err(StateError::Invalid);
                    };
                    match callback(tx) {
                        Ok(()) => {}
                        Err(HandlerError::Rejected { code, message }) => {
                            rejected = Some((code, message));
                            return Err(StateError::Invalid);
                        }
                        Err(HandlerError::Failed(err)) => {
                            failed = Some(err);
                            return Err(StateError::Invalid);
                        }
                    }
                    tx.store.seal_native();
                    let outcome = Outcome {
                        name: command.name.to_owned(),
                        digest,
                        at: self.clock(),
                        ..Default::default()
                    };
                    tx.store.put_outcome(command.key, outcome.clone())?;
                    tx.store.set_outcome_meta(self.meta())?;
                    made = Some(outcome);
                    reservation.release();
                    Ok(())
                },
                indeterminate,
            );
            if matches!(result, Err(StateError::Store(StoreError::Indeterminate(_)))) {
                return Err(Error::State(result.err().unwrap_or(StateError::Stopped)));
            }
            if let Some(outcome) = existing {
                return if outcome.digest == digest {
                    Ok(outcome)
                } else {
                    Err(Error::Conflict)
                };
            }
            if timed_out {
                return Err(Error::Timeout);
            }
            if no_room {
                if expired {
                    return Err(Error::Busy);
                }
                self.expire_marked(indeterminate)?;
                expired = true;
                continue;
            }
            if let Some(err) = failed {
                return if command.deadline.is_some_and(|d| Instant::now() >= d) {
                    Err(Error::Timeout)
                } else {
                    Err(Error::Handler(err))
                };
            }
            if let Some((code, message)) = rejected {
                if !wire::valid_code(&code) || !wire::valid_message(&message) {
                    return Err(Error::InvalidRejection);
                }
                let mut outcome = Outcome {
                    name: command.name.to_owned(),
                    digest,
                    rejected: true,
                    code,
                    message,
                    at: self.clock(),
                };
                self.state.update_marked(
                    |tx| {
                        tx.store.seal_native();
                        outcome.at = self.clock();
                        tx.store.put_outcome(command.key, outcome.clone())?;
                        tx.store.set_outcome_meta(self.meta())?;
                        reservation.release();
                        Ok(())
                    },
                    indeterminate,
                )?;
                return Ok(outcome);
            }
            result?;
            return made.ok_or(Error::Invalid);
        }
    }
    /// Drop at most 64 outcomes older than the configured retention age.
    pub fn expire(&self) -> Result<usize, Error> {
        self.expire_marked(None)
    }
    fn expire_marked(
        &self,
        indeterminate: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<usize, Error> {
        let mut dropped = 0;
        self.state.update_marked(
            |tx| {
                dropped = tx
                    .store
                    .drop_outcomes(self.clock().saturating_sub(self.age_ms), 64)?;
                tx.store.set_outcome_meta(self.meta())?;
                Ok(())
            },
            indeterminate,
        )?;
        Ok(dropped)
    }
}

#[cfg(test)]
mod close_tests {
    use super::*;
    use crate::state::{
        collections::{Collection, Declarations},
        config::Access,
        limits::Limits,
        store::{MemLimits, MemStore, Store},
    };
    use std::{sync::mpsc, time::Duration};

    #[test]
    fn close_stops_new_requests_but_allows_started_owned_command_to_commit() {
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let declarations =
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap();
        let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
        let commands = Arc::new(Commands::open(state.clone()).unwrap());
        let key = CommandKey {
            peer: [1; 32],
            id: [2; 16],
        };
        let (entered_tx, entered_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let worker = {
            let commands = commands.clone();
            std::thread::spawn(move || {
                commands.execute(
                    Command {
                        key,
                        name: "change",
                        payload: b"body",
                        deadline: None,
                    },
                    |tx| {
                        tx.put("items", "row", b"value")?;
                        entered_tx.send(()).unwrap();
                        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        Ok(())
                    },
                )
            })
        };
        entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let closing = {
            let state = state.clone();
            std::thread::spawn(move || state.close())
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !state.is_stopped() {
            assert!(Instant::now() < deadline, "close did not stop State");
            std::thread::yield_now();
        }
        assert!(matches!(
            state.get("items", "row"),
            Err(StateError::Stopped)
        ));
        release_tx.send(()).unwrap();
        assert!(!worker.join().unwrap().unwrap().rejected);
        closing.join().unwrap().unwrap();
        assert!(store.outcome(key).unwrap().is_some());
    }
}
