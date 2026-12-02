//! Guest network tracking and persistent revocation decisions.

use super::{
    Error, Grantee, GuestRosterStore, MAX_GRANT, MAX_GUEST_NETWORKS, StoreError, Token,
    admit_hello, roster_admits,
};
use crate::{
    identity::{Domain, Key, NetworkId, NodeId},
    proto::v1,
    roster::{
        record,
        state::{MAX_RECORDS, Signatory, State},
    },
    statement,
};
use std::collections::BTreeSet;

/// Guest roster operation failure, with the reporting code used by Go.
#[derive(Debug, thiserror::Error)]
pub enum RosterError {
    /// The configured maximum is outside the permitted range.
    #[error("invalid guest network limit")]
    Limit,
    /// Stored network IDs include the serving network or a duplicate.
    #[error("invalid tracked guest network list")]
    Networks,
    /// The tracked network limit has been reached.
    #[error("guest network capacity reached")]
    Full,
    /// A tracked network is missing or its records cannot be restored.
    #[error("guest roster load: {0}")]
    Load(#[source] StoreError),
    /// Saving the guest roster failed.
    #[error("guest roster save: {0}")]
    Save(#[source] StoreError),
    /// Forgetting the guest roster failed.
    #[error("guest roster delete: {0}")]
    Delete(#[source] StoreError),
    /// A pushed batch was refused with a roster refusal code.
    #[error("guest revocation batch: {0}")]
    Batch(&'static str),
    /// The network is not tracked.
    #[error("guest network not tracked")]
    Untracked,
    /// The guest identity, credentials, or token was refused.
    #[error("guest admission refused")]
    Refused,
    /// A valid share is no longer honored by the application.
    #[error("guest share ended")]
    ShareEnded,
    /// Statement verification failed.
    #[error(transparent)]
    Statement(#[from] statement::Error),
}
impl RosterError {
    /// Returns the guest roster reporting code, when applicable.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Full => Some("full"),
            Self::Load(_) => Some("load"),
            Self::Save(_) => Some("save"),
            Self::Delete(_) => Some("delete"),
            Self::Batch(code) => Some(code),
            _ => None,
        }
    }
}

/// A share that the application currently honors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareGrant {
    /// Application data; at most 4096 bytes.
    pub grant: Vec<u8>,
    /// Expiry in Unix milliseconds, or zero for no expiry.
    pub expires_ms: i64,
}

/// The application’s decision about a share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareDecision {
    /// Whether the share is still honored.
    pub honored: bool,
    /// Application grant and expiry.
    pub value: ShareGrant,
}

/// Result of a guest admission decision.
#[derive(Debug, Clone, PartialEq)]
pub struct Admission {
    /// Authenticated guest identity.
    pub grantee: Grantee,
    /// Verified share, absent for an invite-only connection.
    pub token: Option<Token>,
    /// Application grant, absent for an invite-only connection.
    pub grant: Option<ShareGrant>,
    /// Earliest expiration, or zero when none applies.
    pub expires_ms: i64,
    /// Tracking generation, for detecting changes before connecting.
    pub generation: u64,
    /// Whether the guest network was tracked at admission.
    pub tracked: bool,
}

/// Inputs for a guest admission decision.
#[derive(Debug)]
pub struct AdmissionContext<'a> {
    /// Hello received from the guest.
    pub hello: &'a v1::GuestHello,
    /// Authenticated remote Noise key.
    pub key: Key,
    /// Serving node ID.
    pub node: NodeId,
    /// Current Unix time in milliseconds.
    pub now_ms: i64,
    /// Reject all network guests when true.
    pub anonymous_only: bool,
}

/// Synchronous pure guest roster manager. Callers serialize operations on a
/// manager; storage is loaded lazily and is never held between operations.
#[derive(Debug)]
pub struct GuestRosters<S: GuestRosterStore> {
    store: S,
    serving: NetworkId,
    domain: Domain,
    max: usize,
    networks: BTreeSet<NetworkId>,
    generation: u64,
}
impl<S: GuestRosterStore> GuestRosters<S> {
    /// Opens a store, retaining all its existing networks even above `max`.
    /// A zero maximum selects the default.
    pub fn new(
        store: S,
        serving: NetworkId,
        domain: Domain,
        max: usize,
    ) -> Result<Self, RosterError> {
        let max = if max == 0 {
            super::DEFAULT_GUEST_NETWORKS
        } else {
            max
        };
        if max > MAX_GUEST_NETWORKS {
            return Err(RosterError::Limit);
        }
        let ids = store.networks().map_err(RosterError::Load)?;
        let mut networks = BTreeSet::new();
        for id in ids {
            if id == serving || !networks.insert(id) {
                return Err(RosterError::Networks);
            }
        }
        Ok(Self {
            store,
            serving,
            domain,
            max,
            networks,
            generation: 0,
        })
    }
    /// Returns tracked networks in bytewise order.
    pub fn networks(&self) -> Vec<NetworkId> {
        self.networks.iter().copied().collect()
    }
    /// Returns the current change generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// Borrows the backing store.
    pub fn store(&self) -> &S {
        &self.store
    }
    fn load(&self, id: NetworkId, now: i64) -> Result<State, RosterError> {
        let records = self.store.load(id).map_err(RosterError::Load)?;
        if records.len() > MAX_RECORDS
            || records.iter().any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
        {
            return Err(RosterError::Load(StoreError::Failure(
                "record bounds".into(),
            )));
        }
        State::restore_revocations(id, self.domain.as_str(), &records, now)
            .map(|r| r.0)
            .map_err(|e| RosterError::Load(StoreError::Failure(e.code().into())))
    }
    /// Loads the current roster of a tracked network.
    pub fn snapshot(&self, id: NetworkId, now: i64) -> Result<State, RosterError> {
        if !self.networks.contains(&id) {
            return Err(RosterError::Untracked);
        }
        self.load(id, now)
    }
    /// Merges a decoded batch and saves it before making it effective.
    pub fn apply(
        &mut self,
        id: NetworkId,
        records: &[Vec<u8>],
        now: i64,
    ) -> Result<bool, RosterError> {
        if !self.networks.contains(&id) {
            return Err(RosterError::Untracked);
        }
        if records.is_empty()
            || records.len() > 512
            || records
                .iter()
                .any(|r| !(98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
        {
            return Err(RosterError::Batch("decode"));
        }
        let mut next = self.load(id, now)?;
        let result = next
            .apply_revocations(records, now)
            .map_err(|e| RosterError::Batch(e.code()))?;
        if let Some(refused) = result.results.iter().find(|r| !r.accepted) {
            return Err(RosterError::Batch(refused.code.unwrap_or("decode")));
        }
        if result.changed {
            self.store
                .save(id, &next.records())
                .map_err(RosterError::Save)?;
            self.generation = self.generation.wrapping_add(1);
        }
        Ok(result.changed)
    }
    /// Decodes and applies one length-prefixed revocation frame.
    pub fn apply_frame(
        &mut self,
        id: NetworkId,
        frame: &[u8],
        now: i64,
    ) -> Result<(bool, usize), RosterError> {
        let (records, consumed) =
            super::decode_revocations(frame).map_err(|_| RosterError::Batch("decode"))?;
        Ok((self.apply(id, &records, now)?, consumed))
    }
    /// Deletes a tracked network only after its store deletion succeeds.
    pub fn forget(&mut self, id: NetworkId) -> Result<bool, RosterError> {
        if !self.networks.contains(&id) {
            return Ok(false);
        }
        self.store.delete(id).map_err(RosterError::Delete)?;
        self.networks.remove(&id);
        self.generation = self.generation.wrapping_add(1);
        Ok(true)
    }
    /// Judges a guest and saves a newly tracked network before returning it.
    /// The application callback is called only for a valid share.
    pub fn admit<F>(
        &mut self,
        context: &AdmissionContext<'_>,
        honor: F,
    ) -> Result<Admission, RosterError>
    where
        F: FnOnce(&Token, Grantee) -> ShareDecision,
    {
        let (grantee, token) = admit_hello(
            context.hello,
            self.serving,
            context.node,
            context.key,
            context.now_ms,
            &self.domain,
            context.anonymous_only,
        )
        .map_err(|_| RosterError::Refused)?;
        let (_, member_expiry) = super::guest_identity(
            context.hello,
            self.serving,
            context.key,
            context.now_ms,
            &self.domain,
        )
        .map_err(|_| RosterError::Refused)?;
        let tracked = !grantee.anonymous && self.networks.contains(&grantee.id);
        if !grantee.anonymous && (tracked || token.is_some()) {
            if !tracked && self.networks.len() >= self.max {
                return Err(RosterError::Full);
            }
            let state = if tracked {
                self.load(grantee.id, context.now_ms)?
            } else {
                State::new(grantee.id, self.domain.as_str()).map_err(|_| RosterError::Refused)?
            };
            let records: Vec<Vec<u8>> = context.hello.records.iter().map(|r| r.to_vec()).collect();
            if !roster_admits(&state, &records, context.key, context.now_ms) {
                return Err(RosterError::Refused);
            }
        }
        let mut expiry = member_expiry
            .and_then(|n| i64::try_from(n).ok())
            .unwrap_or(0);
        let grant = if let Some(t) = &token {
            let decision = honor(t, grantee);
            let grant = decision.value;
            if grant.grant.len() > MAX_GRANT {
                return Err(RosterError::Refused);
            }
            if !decision.honored || grant.expires_ms != 0 && grant.expires_ms <= context.now_ms {
                return Err(RosterError::ShareEnded);
            }
            expiry = sooner(expiry, sooner(t.payload.expires_ms, grant.expires_ms));
            if !grantee.anonymous && !tracked {
                self.store
                    .save(grantee.id, &[])
                    .map_err(RosterError::Save)?;
                self.networks.insert(grantee.id);
                self.generation = self.generation.wrapping_add(1);
            }
            Some(grant)
        } else {
            None
        };
        let tracked = !grantee.anonymous && (tracked || token.is_some());
        Ok(Admission {
            grantee,
            token,
            grant,
            expires_ms: expiry,
            generation: self.generation,
            tracked,
        })
    }
    /// Rechecks network credentials when the generation changes.
    pub fn readmit(
        &self,
        admission: &Admission,
        credentials: &[Vec<u8>],
        key: Key,
        now: i64,
    ) -> Result<bool, RosterError> {
        if admission.grantee.anonymous {
            return Ok(true);
        }
        if !self.networks.contains(&admission.grantee.id) {
            return Ok(!admission.tracked);
        }
        Ok(roster_admits(
            &self.load(admission.grantee.id, now)?,
            credentials,
            key,
            now,
        ))
    }
    /// Verifies a statement against the tracked roster and supplied proof.
    pub fn verify_statement(
        &self,
        id: NetworkId,
        statement: &statement::Statement,
        purpose: &str,
        proof: &[Vec<u8>],
        now: i64,
    ) -> Result<Signatory, RosterError> {
        statement.check(&id, purpose, self.domain.as_str())?;
        let mut state = self.snapshot(id, now)?;
        if proof.is_empty()
            || proof.len() > statement::MAX_SIGNER_PROOF
            || proof
                .iter()
                .any(|r| !(98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
        {
            return Err(statement::Error::Proof.into());
        }
        let result = state
            .apply(proof, now)
            .map_err(|_| statement::Error::Proof)?;
        if result.results.iter().any(|r| !r.accepted) {
            return Err(statement::Error::Proof.into());
        }
        Ok(state.statement_signer(&statement.signer, now)?)
    }
}
fn sooner(a: i64, b: i64) -> i64 {
    if a == 0 || b != 0 && b < a { b } else { a }
}
impl From<Error> for RosterError {
    fn from(_: Error) -> Self {
        Self::Refused
    }
}

/// Admits an anonymous guest without a guest roster store.
/// The application callback is called only for a valid share.
pub fn admit_anonymous<F>(
    context: &AdmissionContext<'_>,
    serving: NetworkId,
    domain: &Domain,
    honor: F,
) -> Result<Admission, RosterError>
where
    F: FnOnce(&Token, Grantee) -> ShareDecision,
{
    if !context.hello.network.is_empty() {
        return Err(RosterError::Refused);
    }
    let (grantee, token) = admit_hello(
        context.hello,
        serving,
        context.node,
        context.key,
        context.now_ms,
        domain,
        true,
    )
    .map_err(|_| RosterError::Refused)?;
    let (grant, expires_ms) = if let Some(t) = &token {
        let decision = honor(t, grantee);
        if decision.value.grant.len() > MAX_GRANT {
            return Err(RosterError::Refused);
        }
        if !decision.honored
            || decision.value.expires_ms != 0 && decision.value.expires_ms <= context.now_ms
        {
            return Err(RosterError::ShareEnded);
        }
        let expiry = sooner(t.payload.expires_ms, decision.value.expires_ms);
        (Some(decision.value), expiry)
    } else {
        (None, 0)
    };
    Ok(Admission {
        grantee,
        token,
        grant,
        expires_ms,
        generation: 0,
        tracked: false,
    })
}
