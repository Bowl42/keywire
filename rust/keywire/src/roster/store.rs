//! Synchronized, persistent roster access.
use super::state::{ApplyResult, State};
use std::collections::BTreeMap;
use std::sync::{
    Arc, Mutex,
    mpsc::{self, Receiver, SyncSender},
};

/// A roster snapshot whose null records are distinct from empty byte records.
pub type StoredRecords = Vec<Option<Vec<u8>>>;

/// Storage for complete roster snapshots.
pub trait RosterStore: Send + Sync + std::fmt::Debug {
    /// Loads stored envelopes. Null records are represented as empty bytes.
    fn load(&self) -> Result<Vec<Vec<u8>>, StoreError>;
    /// Atomically replaces stored envelopes.
    fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError>;
    /// Loads records with null entries preserved, if supported by the store.
    ///
    /// The default wraps each record and reports a present snapshot. Stores
    /// that distinguish an absent snapshot override this method.
    fn load_optional_records(&self) -> Result<Option<StoredRecords>, StoreError> {
        Ok(Some(self.load()?.into_iter().map(Some).collect()))
    }
    /// Atomically replaces a snapshot while preserving null records.
    ///
    /// The default refuses null entries because the basic interface cannot
    /// represent them. Stores with a lossless representation can override it.
    fn save_optional_records(&self, records: &[Option<Vec<u8>>]) -> Result<(), StoreError> {
        if records.len() > super::state::MAX_RECORDS
            || records.iter().any(|record| {
                record
                    .as_ref()
                    .is_none_or(|record| record.len() > super::record::MAX_ENVELOPE_SIZE)
            })
        {
            return Err(StoreError::Failure(
                "unsupported or excessive records".into(),
            ));
        }
        let records: Vec<_> = records.iter().flatten().cloned().collect();
        self.save(&records)
    }
}

/// Storage failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The backing store failed with this description.
    #[error("roster storage: {0}")]
    Failure(String),
}
/// In-memory snapshot storage.
#[derive(Debug, Default)]
pub struct MemoryStore {
    records: Mutex<Option<StoredRecords>>,
}
impl RosterStore for MemoryStore {
    fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        Ok(self
            .load_optional_records()?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect())
    }
    fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
        if records.len() > super::state::MAX_RECORDS
            || records
                .iter()
                .any(|record| record.len() > super::record::MAX_ENVELOPE_SIZE)
        {
            return Err(StoreError::Failure("limit".into()));
        }
        *self
            .records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))? =
            Some(records.iter().cloned().map(Some).collect());
        Ok(())
    }
    fn load_optional_records(&self) -> Result<Option<StoredRecords>, StoreError> {
        self.records
            .lock()
            .map(|records| records.clone())
            .map_err(|_| StoreError::Failure("lock poisoned".into()))
    }
    fn save_optional_records(&self, records: &[Option<Vec<u8>>]) -> Result<(), StoreError> {
        if records.len() > super::state::MAX_RECORDS
            || records
                .iter()
                .flatten()
                .any(|record| record.len() > super::record::MAX_ENVELOPE_SIZE)
        {
            return Err(StoreError::Failure("limit".into()));
        }
        *self
            .records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))? = Some(records.to_vec());
        Ok(())
    }
}
/// A synchronized roster operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Stored records or a merge were refused.
    #[error(transparent)]
    Record(#[from] super::record::Error),
    /// Restoring persisted records was refused.
    #[error(transparent)]
    Restore(#[from] super::state::RestoreError),
    /// A merge was refused, with per-input results.
    #[error(transparent)]
    Apply(#[from] super::state::ApplyError),
    /// A synchronization transfer exceeds its bounds.
    #[error(transparent)]
    Sync(#[from] crate::roster_sync::Error),
    /// Storage failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A lock was poisoned.
    #[error("roster lock poisoned")]
    Poisoned,
    /// Watcher capacity was reached.
    #[error("too many roster watchers")]
    WatchLimit,
    /// A signed grant was refused.
    #[error("grant rejected: {0}")]
    Rejected(&'static str),
    /// An owner removal was refused.
    #[error(transparent)]
    Removal(#[from] super::state::RemovalError),
    /// Randomness was unavailable.
    #[error("unable to generate a node identifier")]
    Random,
}
type Watcher = Arc<dyn Fn() + Send + Sync>;
struct Inner {
    state: State,
    watchers: Vec<(u64, Watcher)>,
    next_watcher: u64,
    issued: BTreeMap<[u8; 32], u64>,
}
impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("state", &self.state)
            .field("watchers", &self.watchers.len())
            .finish()
    }
}
/// A synchronized roster that saves changes before publishing them.
#[derive(Debug)]
pub struct Roster {
    inner: Mutex<Inner>,
    store: Arc<dyn RosterStore>,
    changed: SyncSender<()>,
}
impl Roster {
    /// Loads a roster and returns its coalescing one-slot change receiver.
    pub fn open(
        network: [u8; 32],
        domain: &str,
        store: Arc<dyn RosterStore>,
        now: i64,
    ) -> Result<(Self, Receiver<()>), Error> {
        Self::open_with_limits(network, domain, store, now, super::state::Limits::default())
    }
    /// Loads a roster with caller-selected bounds and retention durations.
    pub fn open_with_limits(
        network: [u8; 32],
        domain: &str,
        store: Arc<dyn RosterStore>,
        now: i64,
        limits: super::state::Limits,
    ) -> Result<(Self, Receiver<()>), Error> {
        let records = store.load()?;
        let (state, _) = State::restore_with_limits(network, domain, &records, now, limits)?;
        let (changed, receiver) = mpsc::sync_channel(1);
        Ok((
            Self {
                inner: Mutex::new(Inner {
                    state,
                    watchers: Vec::new(),
                    next_watcher: 0,
                    issued: BTreeMap::new(),
                }),
                store,
                changed,
            },
            receiver,
        ))
    }
    /// Returns a consistent, independent snapshot.
    pub fn snapshot(&self) -> Result<State, Error> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| Error::Poisoned)?
            .state
            .clone())
    }
    pub(crate) fn members_with_clock(
        &self,
        clock: impl FnOnce() -> i64,
    ) -> Result<Vec<super::state::Member>, Error> {
        let inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
        Ok(inner.state.members(clock()))
    }
    pub(crate) fn revoked(&self, key: &[u8; 32]) -> Result<bool, Error> {
        let inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
        Ok(inner.state.revoked(key))
    }
    pub(crate) fn admits_with_clock(
        &self,
        key: &[u8; 32],
        clock: impl FnOnce() -> i64,
    ) -> Result<bool, Error> {
        let inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
        Ok(inner.state.admit(key, clock()).is_some())
    }
    /// Returns the stable node ID for an owner whose node ID is not in conflict.
    pub fn node_of(&self, noise: &[u8; 32]) -> Result<Option<[u8; 16]>, Error> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| Error::Poisoned)?
            .state
            .node_of(noise))
    }
    /// Merges and persists a batch. A failed save leaves the visible state unchanged.
    pub fn apply(&self, records: &[Vec<u8>], now: i64) -> Result<ApplyResult, Error> {
        let (result, watchers) = {
            let mut inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
            let mut next = inner.state.clone();
            let result = next.apply(records, now)?;
            if !result.changed {
                return Ok(result);
            }
            self.store.save(&next.records())?;
            inner.state = next;
            let _ = self.changed.try_send(());
            let watchers: Vec<_> = inner.watchers.iter().map(|(_, w)| Arc::clone(w)).collect();
            (result, watchers)
        };
        for watcher in watchers {
            watcher();
        }
        Ok(result)
    }
    /// Atomically merges a complete bounded sync exchange, retrying rejected
    /// records once after all batches have been processed.
    ///
    /// A changed roster is saved and published once. A failed save leaves the
    /// previously visible roster untouched and sends no notifications.
    pub fn apply_sync(&self, records: &[Vec<u8>], now: i64) -> Result<bool, Error> {
        if records.len() > super::RECORD_LIMIT
            || records
                .iter()
                .any(|record| record.len() > super::FRAME_LIMIT)
        {
            return Err(crate::roster_sync::Error::Limit.into());
        }
        let watchers = {
            let mut inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
            let mut next = inner.state.clone();
            if !crate::roster_sync::apply_records(&mut next, records, now)? {
                return Ok(false);
            }
            self.store.save(&next.records())?;
            inner.state = next;
            let _ = self.changed.try_send(());
            inner
                .watchers
                .iter()
                .map(|(_, w)| Arc::clone(w))
                .collect::<Vec<_>>()
        };
        for watcher in watchers {
            watcher();
        }
        Ok(true)
    }
    /// Registers a change callback and returns its removal token.
    pub fn watch(&self, callback: Arc<dyn Fn() + Send + Sync>) -> Result<u64, Error> {
        let mut inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
        if inner.watchers.len() >= inner.state.limits().watchers {
            return Err(Error::WatchLimit);
        }
        let mut id = inner.next_watcher;
        while inner.watchers.iter().any(|(other, _)| *other == id) {
            id = id.wrapping_add(1);
        }
        inner.next_watcher = id.wrapping_add(1);
        inner.watchers.push((id, callback));
        Ok(id)
    }
    /// Removes a registered callback. Repeated removal is harmless.
    pub fn unwatch(&self, token: u64) -> Result<(), Error> {
        let mut inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
        if let Some(index) = inner.watchers.iter().position(|(id, _)| *id == token) {
            inner.watchers.remove(index);
        }
        Ok(())
    }
}

/// A kind of owner-issued roster grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantKind {
    /// Admit a member until its expiration.
    Member,
    /// Revoke a Noise key.
    Revoke,
    /// Add an owner.
    OwnerAdd,
    /// Remove an owner signing key.
    OwnerRemove,
    /// Publish this owner's node information.
    Node,
    /// Publish the network name.
    Network,
}
/// Fields from which an owner creates a roster record.
#[derive(Debug, Clone)]
pub struct Grant {
    /// Record kind.
    pub kind: GrantKind,
    /// Subject Noise key, where required.
    pub noise: Option<x25519_dalek::PublicKey>,
    /// Subject signing key, where applicable.
    pub signing: Option<ed25519_dalek::VerifyingKey>,
    /// Raw signing-key encoding, used when `signing` is absent. This supports
    /// canonical encodings that are not curve points, as in the reference.
    pub raw_signing: Option<[u8; 32]>,
    /// Owner node ID; all zero requests a fresh ID.
    pub node_id: [u8; 16],
    /// Device or network name.
    pub name: String,
    /// Opaque metadata.
    pub meta: Vec<u8>,
    /// Member expiration in Unix milliseconds.
    pub expires_ms: u64,
    /// Node endpoints.
    pub endpoints: Vec<String>,
    /// Node relays.
    pub relays: Vec<String>,
    /// Whether a membership is temporary.
    pub temporary: bool,
}
impl Grant {
    /// Creates an empty grant of the given kind.
    pub fn new(kind: GrantKind) -> Self {
        Self {
            kind,
            noise: None,
            signing: None,
            raw_signing: None,
            node_id: [0; 16],
            name: String::new(),
            meta: Vec::new(),
            expires_ms: 0,
            endpoints: Vec::new(),
            relays: Vec::new(),
            temporary: false,
        }
    }
}
fn grant_size(grant: &Grant, seq: u64) -> usize {
    fn scalar(n: u64) -> usize {
        if n == 0 {
            0
        } else {
            1 + ((64 - n.leading_zeros() as usize).div_ceil(7))
        }
    }
    fn bytes(n: usize) -> usize {
        if n == 0 {
            0
        } else {
            1usize
                .saturating_add(prost::length_delimiter_len(n))
                .saturating_add(n)
        }
    }
    let mut size = 2usize.saturating_add(scalar(seq));
    match grant.kind {
        GrantKind::Member => {
            size = size
                .saturating_add(bytes(32))
                .saturating_add(bytes(
                    if grant
                        .signing
                        .as_ref()
                        .map_or_else(|| grant.raw_signing.unwrap_or([0; 32]), |k| k.to_bytes())
                        != [0; 32]
                    {
                        32
                    } else {
                        0
                    },
                ))
                .saturating_add(scalar(grant.expires_ms))
                .saturating_add(bytes(grant.name.len()))
                .saturating_add(bytes(grant.meta.len()))
                .saturating_add(if grant.temporary { 2 } else { 0 });
        }
        GrantKind::Revoke => size = size.saturating_add(bytes(32)),
        GrantKind::OwnerAdd => {
            size = size
                .saturating_add(bytes(32) * 2)
                .saturating_add(bytes(grant.name.len()))
                .saturating_add(bytes(16))
        }
        GrantKind::OwnerRemove => size = size.saturating_add(bytes(32)),
        GrantKind::Node => {
            size = size
                .saturating_add(bytes(grant.name.len()))
                .saturating_add(bytes(grant.meta.len()));
            for endpoint in grant.endpoints.iter().chain(&grant.relays) {
                size = size
                    .saturating_add(1)
                    .saturating_add(prost::length_delimiter_len(endpoint.len()))
                    .saturating_add(endpoint.len());
            }
        }
        GrantKind::Network => size = size.saturating_add(bytes(grant.name.len())),
    }
    size
}
impl Roster {
    /// Signs and applies an owner grant, preserving monotonically issued sequences.
    pub fn grant(
        &self,
        key: &crate::identity::Signer,
        grant: &Grant,
        now: i64,
    ) -> Result<(), Error> {
        use crate::proto::v1::RecordPayload;
        let (watchers, result) = {
            let mut inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
            let public = key.public();
            let mut seq = *inner.issued.get(&public).unwrap_or(&0);
            for digest in inner.state.digests() {
                if digest.signer == public || grant.kind == GrantKind::Network {
                    seq = seq.max(digest.max_seq);
                }
            }
            let seq = super::record::next_seq(seq, now.max(0) as u64);
            if grant_size(grant, seq) > super::record::MAX_PAYLOAD_SIZE {
                return Err(super::record::Error::Code("size").into());
            }
            let mut payload = RecordPayload {
                seq,
                ..Default::default()
            };
            let noise = grant.noise.as_ref().map_or([0; 32], |k| *k.as_bytes());
            let signing = grant
                .signing
                .as_ref()
                .map_or_else(|| grant.raw_signing.unwrap_or([0; 32]), |k| k.to_bytes());
            match grant.kind {
                GrantKind::Member => {
                    if grant.name.len() > 64 {
                        return Err(super::record::Error::Code("name").into());
                    }
                    if grant.meta.len() > 256 {
                        return Err(super::record::Error::Code("meta").into());
                    }
                    payload.kind = 1;
                    payload.subject_noise_key = noise.to_vec().into();
                    payload.expires_ms = grant.expires_ms;
                    payload.name = grant.name.clone();
                    payload.meta = grant.meta.clone().into();
                    payload.temporary = grant.temporary;
                    if signing != [0; 32] {
                        payload.subject_signing_key = signing.to_vec().into();
                    }
                }
                GrantKind::Revoke => {
                    payload.kind = 2;
                    payload.subject_noise_key = noise.to_vec().into();
                }
                GrantKind::OwnerAdd => {
                    if grant.name.len() > 64 {
                        return Err(super::record::Error::Code("name").into());
                    }
                    let mut node = grant.node_id;
                    if node == [0; 16] {
                        loop {
                            crate::identity::random_fill(&mut node).map_err(|_| Error::Random)?;
                            if node != [0; 16]
                                && inner.state.owners().iter().all(|o| o.node_id != node)
                            {
                                break;
                            }
                        }
                    }
                    payload.kind = 3;
                    payload.subject_noise_key = noise.to_vec().into();
                    payload.subject_signing_key = signing.to_vec().into();
                    payload.name = grant.name.clone();
                    payload.node_id = node.to_vec().into();
                }
                GrantKind::OwnerRemove => {
                    payload.kind = 4;
                    payload.subject_signing_key = signing.to_vec().into();
                }
                GrantKind::Node => {
                    if grant.name.len() > 64 {
                        return Err(super::record::Error::Code("name").into());
                    }
                    if grant.meta.len() > 256 {
                        return Err(super::record::Error::Code("meta").into());
                    }
                    if grant.endpoints.len() > 6
                        || grant.relays.len() > 2
                        || grant
                            .endpoints
                            .iter()
                            .chain(&grant.relays)
                            .any(|s| s.len() > 128)
                    {
                        return Err(super::record::Error::Code("endpoint").into());
                    }
                    payload.kind = 5;
                    payload.name = grant.name.clone();
                    payload.meta = grant.meta.clone().into();
                    payload.endpoints = grant.endpoints.clone();
                    payload.relays = grant.relays.clone();
                }
                GrantKind::Network => {
                    if grant.name.len() > 64 {
                        return Err(super::record::Error::Code("name").into());
                    }
                    payload.kind = 6;
                    payload.name = grant.name.clone();
                }
            }
            let env = super::record::sign(
                key,
                &inner.state.network_id(),
                &payload,
                inner.state.domain(),
            )?;
            let mut next = inner.state.clone();
            let result = next.apply(&[env], now)?;
            let Some(input) = result.results.first() else {
                return Err(Error::Rejected("limit"));
            };
            if !input.accepted {
                return Err(Error::Rejected(input.code.unwrap_or("invalid")));
            }
            if result.changed {
                self.store.save(&next.records())?;
                inner.state = next;
                let _ = self.changed.try_send(());
            }
            inner.issued.insert(public, seq);
            let watchers = if result.changed {
                inner
                    .watchers
                    .iter()
                    .map(|(_, w)| Arc::clone(w))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            (watchers, result)
        };
        if result.changed {
            for watcher in watchers {
                watcher();
            }
        }
        Ok(())
    }
    /// Atomically publishes replacement grants and an owner removal.
    pub fn remove_owner(
        &self,
        key: &crate::identity::Signer,
        target: &ed25519_dalek::VerifyingKey,
        now: i64,
    ) -> Result<(), Error> {
        let watchers = {
            let mut inner = self.inner.lock().map_err(|_| Error::Poisoned)?;
            let public = key.public();
            let mut payloads = inner
                .state
                .removal_grants(&public, target.as_bytes(), now)?;
            payloads.push(crate::proto::v1::RecordPayload {
                kind: 4,
                subject_signing_key: target.as_bytes().to_vec().into(),
                ..Default::default()
            });
            let mut seq = *inner.issued.get(&public).unwrap_or(&0);
            for digest in inner.state.digests() {
                if digest.signer == public {
                    seq = seq.max(digest.max_seq);
                }
            }
            let mut records = Vec::with_capacity(payloads.len());
            for mut payload in payloads {
                seq = super::record::next_seq(seq, now.max(0) as u64);
                payload.seq = seq;
                records.push(super::record::sign(
                    key,
                    &inner.state.network_id(),
                    &payload,
                    inner.state.domain(),
                )?);
            }
            let mut next = inner.state.clone();
            let result = next.apply(&records, now)?;
            if let Some(input) = result.results.iter().find(|r| !r.accepted) {
                return Err(Error::Rejected(input.code.unwrap_or("invalid")));
            }
            self.store.save(&next.records())?;
            inner.state = next;
            inner.issued.insert(public, seq);
            if result.changed {
                let _ = self.changed.try_send(());
                inner
                    .watchers
                    .iter()
                    .map(|(_, w)| Arc::clone(w))
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            }
        };
        for watcher in watchers {
            watcher();
        }
        Ok(())
    }
}

#[cfg(test)]
mod member_clock_tests {
    use super::*;

    #[test]
    fn member_scan_samples_time_while_the_roster_is_locked() {
        let (roster, _) = Roster::open(
            [3; 32],
            "keywire",
            Arc::new(MemoryStore::default()),
            1_800_000_000_000,
        )
        .unwrap();
        let mut calls = 0;
        assert!(
            roster
                .members_with_clock(|| {
                    assert!(roster.inner.try_lock().is_err());
                    calls += 1;
                    1_800_000_000_000
                })
                .unwrap()
                .is_empty()
        );
        assert_eq!(calls, 1);
        assert!(!roster.revoked(&[7; 32]).unwrap());
        assert!(
            !roster
                .admits_with_clock(&[7; 32], || {
                    assert!(roster.inner.try_lock().is_err());
                    calls += 1;
                    1_800_000_000_000
                })
                .unwrap()
        );
        assert_eq!(calls, 2);
    }
}
