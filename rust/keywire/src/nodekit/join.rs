//! Join a network as an owner or member and persist the resulting identity.

use super::{
    identity::{self, Identity, IdentityStore},
    member::{self, Member},
    node::{self, Node, SelfInfo},
};
use crate::{
    compress::negotiation::{FEATURE_STREAM_ENCODING, Mode},
    connection::HandshakeConfig,
    identity::{Domain, Key, NetworkId, NodeId},
    limits::Limits,
    network::Network,
    proto::v1::PairRequest,
    roster::{
        state::State,
        store::{self, Grant, GrantKind, MemoryStore, Roster, RosterStore},
    },
    roster_sync::{self, Backend, Session, SessionConfig},
};
use std::sync::{Arc, Mutex};

/// A clock returning Unix milliseconds for roster validation during a join.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// How to reach a node and identify the joining device.
#[derive(Debug, Clone)]
pub struct Options {
    /// Application identifier bound into the handshake.
    pub app: String,
    /// Signature namespace.
    pub domain: Domain,
    /// Direct node or relay URL.
    pub url: String,
    /// Expected node Noise key.
    pub remote: Key,
    /// Network to join.
    pub network: NetworkId,
    /// Target node ID for relay pairing; zero selects direct pairing.
    pub node: NodeId,
    /// Invite secret, or none to knock.
    pub secret: Option<[u8; 32]>,
    /// Application data included in the pairing request, at most 1024 bytes.
    pub data: Vec<u8>,
    /// Name and metadata for the new device.
    pub info: SelfInfo,
    /// Publish a member signing key; owners always publish one.
    pub signing: bool,
    /// Network bounds and timeouts.
    pub limits: Limits,
    /// Permit replacing a network with other retained devices.
    pub force: bool,
    /// Fixed Unix time in milliseconds for [`owner`] and [`member`].
    /// Clock-driven joins use their supplied clock instead.
    pub now_ms: i64,
}
/// Joining failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The retained network contains other devices.
    #[error("device already holds a network with other devices")]
    Held,
    /// A joining request has invalid name, metadata, or data.
    #[error("invalid joining request")]
    Invalid,
    /// Identity persistence failed.
    #[error(transparent)]
    Identity(#[from] identity::Error),
    /// Identity generation failed.
    #[error(transparent)]
    Random(#[from] crate::identity::RandomError),
    /// Persistent roster storage failed.
    #[error(transparent)]
    Store(#[from] store::StoreError),
    /// Roster verification or updates failed.
    #[error(transparent)]
    Roster(#[from] store::Error),
    /// The retained roster could not be restored.
    #[error(transparent)]
    Restore(#[from] crate::roster::state::RestoreError),
    /// The pairing or connection failed.
    #[error(transparent)]
    Network(#[from] crate::network::Error),
    /// The roster pull failed.
    #[error(transparent)]
    Sync(#[from] roster_sync::ExchangeError),
    /// The resulting roster does not admit the new identity.
    #[error("joined identity was not admitted")]
    NotAdmitted,
    /// Opening the saved owner failed.
    #[error(transparent)]
    Node(#[from] node::Error),
    /// Opening the saved member failed.
    #[error(transparent)]
    Member(#[from] member::Error),
    /// Saving the identity failed, and restoring the prior roster also failed.
    #[error("identity save failed: {identity}; roster rollback failed: {rollback}")]
    Rollback {
        /// Identity store error.
        identity: identity::Error,
        /// Previous roster could not be restored.
        rollback: store::StoreError,
    },
}
fn retained(
    ids: &dyn IdentityStore,
    records: &[Option<Vec<u8>>],
    domain: &Domain,
    clock: &Clock,
) -> Result<(), Error> {
    if records.is_empty() {
        return Ok(());
    }
    let identity = ids.load()?.ok_or(Error::Held)?;
    let now = clock();
    if records.len() > crate::roster::state::MAX_RECORDS
        || records
            .iter()
            .flatten()
            .any(|record| record.len() > crate::roster::record::MAX_ENVELOPE_SIZE)
    {
        return Err(store::StoreError::Failure("limit".into()).into());
    }
    let decoded: Vec<_> = records
        .iter()
        .map(|record| record.clone().unwrap_or_default())
        .collect();
    let (roster, _) = State::restore(identity.network, domain.as_str(), &decoded, now)?;
    if roster.records().len() == records.len()
        && roster.pristine(&identity.signer().public(), &identity.keypair.public())
    {
        Ok(())
    } else {
        Err(Error::Held)
    }
}
fn prepare(
    ids: &dyn IdentityStore,
    store: &dyn RosterStore,
    options: &Options,
    member: bool,
    clock: &Clock,
) -> Result<(Identity, store::StoredRecords), Error> {
    options.info.validate().map_err(|_| Error::Invalid)?;
    if member && !options.info.meta.is_empty() {
        return Err(Error::Invalid);
    }
    let old = store.load_optional_records()?.unwrap_or_default();
    let held = retained(ids, &old, &options.domain, clock);
    if !options.force {
        held?;
    }
    let mut identity = Identity::generate(&options.domain)?;
    identity.network = options.network;
    Ok((identity, old))
}
struct SyncMemory {
    state: Mutex<State>,
    clock: Clock,
}
impl Backend for SyncMemory {
    fn snapshot(&self) -> Result<State, store::Error> {
        Ok(self
            .state
            .lock()
            .map_err(|_| store::Error::Poisoned)?
            .clone())
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), store::Error> {
        let mut state = self.state.lock().map_err(|_| store::Error::Poisoned)?;
        let mut next = state.clone();
        roster_sync::apply_records(&mut next, records, (self.clock)())
            .map_err(|_| store::Error::Rejected("invalid roster sync"))?;
        *state = next;
        Ok(())
    }
}
struct CloseNetwork(Network);
impl Drop for CloseNetwork {
    fn drop(&mut self) {
        self.0.close();
    }
}
async fn pair_and_pull<F: FnOnce(&str)>(
    identity: &Identity,
    options: &Options,
    member: bool,
    clock: Clock,
    show_code: F,
) -> Result<Arc<Roster>, Error> {
    let memory: Arc<dyn RosterStore> = Arc::new(MemoryStore::default());
    let (roster, _) = Roster::open(options.network, options.domain.as_str(), memory, clock())?;
    let roster = Arc::new(roster);
    let config = crate::network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: options.app.clone(),
            network: options.network,
            keypair: identity.keypair.clone(),
            features: FEATURE_STREAM_ENCODING,
            timeout: options.limits.handshake_timeout,
            loopback: None,
        },
        host_secret: None,
        domain: options.domain.clone(),
        roster: roster.clone(),
        limits: options.limits.clone(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let network = CloseNetwork(Network::new_with_clock(config, clock.clone())?);
    let signing = !member || options.signing;
    let request = PairRequest {
        kind: if member { 1 } else { 2 },
        name: options.info.name.clone(),
        signing_key: if signing {
            identity.signer().public().to_vec().into()
        } else {
            Default::default()
        },
        // Retain one excess byte so the pairing layer refuses oversized data
        // after dialing, without copying an unbounded caller-supplied buffer.
        data: options.data[..options.data.len().min(1025)].to_vec().into(),
        ..Default::default()
    };
    let seed = signing.then(|| identity.seed());
    if options.node == [0; 16] {
        network
            .0
            .pair(
                &options.url,
                options.remote,
                options.secret,
                request,
                seed,
                show_code,
            )
            .await?;
    } else {
        network
            .0
            .pair_relay(
                &options.url,
                options.node,
                options.remote,
                options.secret,
                request,
                seed,
                show_code,
            )
            .await?;
    }
    let initial = roster.snapshot()?;
    let owner = initial
        .owners()
        .iter()
        .find(|owner| owner.noise_key == options.remote)
        .ok_or(Error::NotAdmitted)?;
    let connection = network.0.node(owner.node_id).connect().await?;
    let backend = Arc::new(SyncMemory {
        state: Mutex::new(initial),
        clock: clock.clone(),
    });
    Session::new(backend.clone(), SessionConfig::default())?
        .sync_connection(&connection)
        .await?;
    let records = backend.snapshot()?.records();
    let memory: Arc<dyn RosterStore> = Arc::new(MemoryStore::default());
    memory.save(&records)?;
    let (roster, _) = Roster::open(options.network, options.domain.as_str(), memory, clock())?;
    Ok(Arc::new(roster))
}
fn persist(
    ids: &dyn IdentityStore,
    store: &dyn RosterStore,
    identity: &Identity,
    records: &[Vec<u8>],
    old: &[Option<Vec<u8>>],
) -> Result<(), Error> {
    store.save(records)?;
    if let Err(identity_error) = ids.save(identity) {
        if let Err(rollback) = store.save_optional_records(old) {
            return Err(Error::Rollback {
                identity: identity_error,
                rollback,
            });
        }
        return Err(Error::Identity(identity_error));
    }
    Ok(())
}
fn save_and_reopen(
    ids: &dyn IdentityStore,
    identity: &Identity,
    store: Arc<dyn RosterStore>,
    records: &[Vec<u8>],
    old: &[Option<Vec<u8>>],
    domain: &Domain,
    clock: &Clock,
) -> Result<Arc<Roster>, Error> {
    persist(ids, store.as_ref(), identity, records, old)?;
    let (roster, _) = Roster::open(identity.network, domain.as_str(), store, clock())?;
    Ok(Arc::new(roster))
}
fn member_admitted(state: &State, key: &Key, clock: impl FnOnce() -> i64) -> bool {
    !state.revoked(key) && state.admit(key, clock()).is_some()
}
/// Joins a network as an owner, pulls the roster, then saves roster and identity.
pub async fn owner<F: FnOnce(&str)>(
    ids: &dyn IdentityStore,
    store: Arc<dyn RosterStore>,
    options: &Options,
    show_code: F,
) -> Result<Node, Error> {
    let fixed = options.now_ms;
    owner_with_clock(ids, store, options, Arc::new(move || fixed), show_code).await
}
/// Joins as an owner using `clock` for nodekit roster checks and updates.
///
pub async fn owner_with_clock<F: FnOnce(&str)>(
    ids: &dyn IdentityStore,
    store: Arc<dyn RosterStore>,
    options: &Options,
    clock: Clock,
    show_code: F,
) -> Result<Node, Error> {
    let (identity, old) = prepare(ids, store.as_ref(), options, false, &clock)?;
    let roster = pair_and_pull(&identity, options, false, clock.clone(), show_code).await?;
    let state = roster.snapshot()?;
    if !state
        .admit(&identity.keypair.public(), clock())
        .is_some_and(|(role, _)| role == crate::roster::state::Role::Owner)
        || !state.owners().iter().any(|owner| {
            owner.noise_key == identity.keypair.public()
                && owner.signing_key == identity.signer().public()
        })
    {
        return Err(Error::NotAdmitted);
    }
    let mut grant = Grant::new(GrantKind::Node);
    grant.name.clone_from(&options.info.name);
    grant.meta.clone_from(&options.info.meta);
    roster.grant(&identity.signer(), &grant, clock())?;
    let roster = save_and_reopen(
        ids,
        &identity,
        store,
        &roster.snapshot()?.records(),
        &old,
        &options.domain,
        &clock,
    )?;
    Ok(Node { identity, roster })
}
/// Joins a network as a member, pulls the roster, then saves roster and identity.
pub async fn member<F: FnOnce(&str)>(
    ids: &dyn IdentityStore,
    store: Arc<dyn RosterStore>,
    options: &Options,
    show_code: F,
) -> Result<Member, Error> {
    let fixed = options.now_ms;
    member_with_clock(ids, store, options, Arc::new(move || fixed), show_code).await
}
/// Joins as a member using `clock` for nodekit roster checks and updates.
///
pub async fn member_with_clock<F: FnOnce(&str)>(
    ids: &dyn IdentityStore,
    store: Arc<dyn RosterStore>,
    options: &Options,
    clock: Clock,
    show_code: F,
) -> Result<Member, Error> {
    let (identity, old) = prepare(ids, store.as_ref(), options, true, &clock)?;
    let roster = pair_and_pull(&identity, options, true, clock.clone(), show_code).await?;
    let state = roster.snapshot()?;
    let key = identity.keypair.public();
    if !member_admitted(&state, &key, || clock()) {
        return Err(Error::NotAdmitted);
    }
    let roster = save_and_reopen(
        ids,
        &identity,
        store,
        &roster.snapshot()?.records(),
        &old,
        &options.domain,
        &clock,
    )?;
    Ok(Member::from_join(identity, roster, options.domain.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct MissingIdentity {
        loads: AtomicUsize,
    }
    impl IdentityStore for MissingIdentity {
        fn load(&self) -> Result<Option<Identity>, identity::Error> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
        fn save(&self, _: &Identity) -> Result<(), identity::Error> {
            unreachable!("preparing a join does not save an identity")
        }
    }

    #[test]
    fn retained_roster_failures_take_precedence_over_oversized_pair_data() {
        #[derive(Debug)]
        struct FailedLoad;
        impl RosterStore for FailedLoad {
            fn load(&self) -> Result<Vec<Vec<u8>>, store::StoreError> {
                Err(store::StoreError::Failure("load failed".into()))
            }
            fn save(&self, _: &[Vec<u8>]) -> Result<(), store::StoreError> {
                unreachable!("preparing a join does not save the roster")
            }
        }
        let ids = MissingIdentity::default();
        let clock: Clock = Arc::new(|| 1_800_000_000_000);
        let mut options = Options {
            app: "example.test".into(),
            domain: Domain::default(),
            url: "ws://node.example".into(),
            remote: [1; 32],
            network: [2; 32],
            node: [0; 16],
            secret: None,
            data: vec![0; 1025],
            info: SelfInfo {
                name: "device".into(),
                meta: Vec::new(),
            },
            signing: false,
            limits: Limits::default(),
            force: false,
            now_ms: 0,
        };
        assert!(matches!(
            prepare(&ids, &FailedLoad, &options, false, &clock),
            Err(Error::Store(store::StoreError::Failure(message))) if message == "load failed"
        ));
        let store = MemoryStore::default();
        store.save(&[vec![1]]).unwrap();
        assert!(matches!(
            prepare(&ids, &store, &options, false, &clock),
            Err(Error::Held)
        ));
        assert_eq!(ids.loads.load(Ordering::SeqCst), 1);
        options.force = true;
        assert!(prepare(&ids, &store, &options, false, &clock).is_ok());
        assert_eq!(ids.loads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn joined_identity_is_not_reloaded_and_member_standing_accepts_an_owner() {
        #[derive(Debug, Default)]
        struct SaveOnlyIdentity {
            saves: AtomicUsize,
            loads: AtomicUsize,
        }
        impl IdentityStore for SaveOnlyIdentity {
            fn load(&self) -> Result<Option<Identity>, identity::Error> {
                self.loads.fetch_add(1, Ordering::SeqCst);
                Err(identity::Error::Poisoned)
            }
            fn save(&self, _: &Identity) -> Result<(), identity::Error> {
                self.saves.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let now = 1_800_000_000_000;
        let domain = Domain::default();
        let node = Node::open(
            &identity::MemoryIdentity::default(),
            Arc::new(MemoryStore::default()),
            &SelfInfo {
                name: "owner".into(),
                meta: Vec::new(),
            },
            &domain,
            now,
        )
        .unwrap();
        let snapshot = node.roster.snapshot().unwrap();
        let key = node.identity.keypair.public();
        assert!(member_admitted(&snapshot, &key, || now));
        assert!(!member_admitted(&snapshot, &[9; 32], || now));

        let ids = SaveOnlyIdentity::default();
        let clock: Clock = Arc::new(move || now);
        let roster = save_and_reopen(
            &ids,
            &node.identity,
            Arc::new(MemoryStore::default()),
            &snapshot.records(),
            &[],
            &domain,
            &clock,
        )
        .unwrap();
        assert_eq!(ids.saves.load(Ordering::SeqCst), 1);
        assert_eq!(ids.loads.load(Ordering::SeqCst), 0);
        assert_eq!(roster.snapshot().unwrap().records(), snapshot.records());
        let member = Member::from_join(node.identity, roster, domain);
        assert_eq!(
            member
                .status(now, std::time::Duration::ZERO)
                .unwrap()
                .standing,
            member::Standing::Ok
        );
    }

    #[test]
    fn forced_join_checks_a_retained_identity_without_reading_an_unneeded_clock() {
        let ids = MissingIdentity::default();
        let store = MemoryStore::default();
        store.save(&[vec![1]]).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let clock: Clock = {
            let calls = calls.clone();
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                1_800_000_000_000
            })
        };
        let mut options = Options {
            app: "example.test".into(),
            domain: Domain::default(),
            url: "ws://node.example".into(),
            remote: [1; 32],
            network: [2; 32],
            node: [0; 16],
            secret: None,
            data: Vec::new(),
            info: SelfInfo {
                name: "device".into(),
                meta: Vec::new(),
            },
            signing: false,
            limits: Limits::default(),
            force: false,
            now_ms: 0,
        };
        assert!(matches!(
            prepare(&ids, &store, &options, false, &clock),
            Err(Error::Held)
        ));
        assert_eq!(ids.loads.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        options.force = true;
        let (_, old) = prepare(&ids, &store, &options, false, &clock).unwrap();
        assert_eq!(old, [Some(vec![1])]);
        assert_eq!(ids.loads.load(Ordering::SeqCst), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let empty = MemoryStore::default();
        assert!(prepare(&ids, &empty, &options, false, &clock).is_ok());
        assert_eq!(ids.loads.load(Ordering::SeqCst), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn persistence_reports_both_failures_and_never_saves_identity_after_roster_failure() {
        #[derive(Debug, Default)]
        struct FailedIdentity(AtomicUsize);
        impl IdentityStore for FailedIdentity {
            fn load(&self) -> Result<Option<Identity>, identity::Error> {
                Ok(None)
            }
            fn save(&self, _: &Identity) -> Result<(), identity::Error> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(identity::Error::Poisoned)
            }
        }
        #[derive(Debug)]
        struct FailedRoster {
            fail_first: bool,
            saves: AtomicUsize,
            rollbacks: AtomicUsize,
        }
        impl RosterStore for FailedRoster {
            fn load(&self) -> Result<Vec<Vec<u8>>, store::StoreError> {
                Ok(Vec::new())
            }
            fn save(&self, _: &[Vec<u8>]) -> Result<(), store::StoreError> {
                self.saves.fetch_add(1, Ordering::SeqCst);
                if self.fail_first {
                    Err(store::StoreError::Failure("save failed".into()))
                } else {
                    Ok(())
                }
            }
            fn save_optional_records(
                &self,
                records: &[Option<Vec<u8>>],
            ) -> Result<(), store::StoreError> {
                assert_eq!(records, [None, Some(vec![7])]);
                self.rollbacks.fetch_add(1, Ordering::SeqCst);
                Err(store::StoreError::Failure("rollback failed".into()))
            }
        }

        let identity = Identity::from_private([1; 32], [2; 32], [3; 32]);
        let ids = FailedIdentity::default();
        let old = [None, Some(vec![7])];
        let roster = FailedRoster {
            fail_first: true,
            saves: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
        };
        assert!(matches!(
            persist(&ids, &roster, &identity, &[vec![1]], &old),
            Err(Error::Store(store::StoreError::Failure(message))) if message == "save failed"
        ));
        assert_eq!(roster.saves.load(Ordering::SeqCst), 1);
        assert_eq!(roster.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(ids.0.load(Ordering::SeqCst), 0);

        let roster = FailedRoster {
            fail_first: false,
            saves: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
        };
        assert!(matches!(
            persist(&ids, &roster, &identity, &[vec![1]], &old),
            Err(Error::Rollback {
                identity: identity::Error::Poisoned,
                rollback: store::StoreError::Failure(message),
            }) if message == "rollback failed"
        ));
        assert_eq!(roster.saves.load(Ordering::SeqCst), 1);
        assert_eq!(roster.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(ids.0.load(Ordering::SeqCst), 1);
    }
}
