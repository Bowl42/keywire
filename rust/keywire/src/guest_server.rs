//! Serving guest handshakes, connections, and revocation streams.

use crate::{
    connection::{self, Conn, HandshakeConfig},
    guest::{
        self, Grantee, GuestRosterStore, StoreError, Token,
        rosters::{self, Admission, AdmissionContext, GuestRosters, RosterError, ShareDecision},
    },
    guest_invite_runtime::{self, AcceptError, AcceptRequest, InviteGate},
    guest_revocation_runtime, guest_runtime,
    identity::{Domain, Key, NetworkId},
    limits::Limits,
    mux,
    path::Path,
    roster::store::Roster,
};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, Semaphore, watch};

/// Application authority for shares and invite redemptions.
pub trait Authority: Send + Sync + std::fmt::Debug {
    /// Decide whether a validated share remains honored.
    fn admit(&self, token: &Token, grantee: Grantee) -> ShareDecision;
    /// Redeem an authenticated invite and return a signed share token.
    fn accept(
        &self,
        request: AcceptRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>>;
}

type ExtensionHandler = Arc<
    dyn Fn(
            GuestPeer,
            Conn,
            crate::connection_stream::Stream,
        ) -> Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// A service offered to guests admitted with a share.
#[derive(Clone)]
pub struct Extension {
    service: u8,
    handler: ExtensionHandler,
    connected: Option<Arc<dyn Fn(GuestPeer, Conn) + Send + Sync>>,
    ended: Option<Arc<dyn Fn(GuestPeer, Conn) + Send + Sync>>,
}
impl std::fmt::Debug for Extension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extension")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}
impl Extension {
    /// Creates an extension for a service number from 16 through 255.
    pub fn new<F, Fut>(service: u8, handler: F) -> Result<Self, Error>
    where
        F: Fn(GuestPeer, Conn, crate::connection_stream::Stream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if service < 16 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            service,
            handler: Arc::new(move |peer, conn, stream| Box::pin(handler(peer, conn, stream))),
            connected: None,
            ended: None,
        })
    }
    /// Registers a nonblocking callback before this extension serves a guest.
    pub fn on_connected<F: Fn(GuestPeer, Conn) + Send + Sync + 'static>(
        mut self,
        callback: F,
    ) -> Self {
        self.connected = Some(Arc::new(callback));
        self
    }
    /// Registers a nonblocking callback after an announced guest connection ends.
    pub fn on_ended<F: Fn(GuestPeer, Conn) + Send + Sync + 'static>(mut self, callback: F) -> Self {
        self.ended = Some(Arc::new(callback));
        self
    }
    /// The claimed extension service number.
    pub fn service(&self) -> u8 {
        self.service
    }
}

/// Callback invoked after a guest roster event fails.
pub type ErrorHook = Arc<dyn Fn(NetworkId, &'static str, &RosterError) + Send + Sync>;

/// Configuration for a guest-serving node.
#[derive(Clone)]
pub struct Config {
    /// Serving network handshake configuration.
    pub handshake: HandshakeConfig,
    /// Serving network membership roster.
    pub roster: Arc<Roster>,
    /// Signature domain for guests and tokens.
    pub domain: Domain,
    /// Application share authority.
    pub authority: Arc<dyn Authority>,
    /// Persistent guest rosters, required unless anonymous-only.
    pub guest_rosters: Option<Arc<dyn GuestRosterStore>>,
    /// Refuse all network guests.
    pub anonymous_only: bool,
    /// Limits governing handshakes, sessions, and tracked networks.
    pub limits: Limits,
    /// Outgoing stream compression policy.
    pub compression: crate::compress::negotiation::Mode,
    /// Invite service deadline; zero selects the default.
    pub invite_timeout: Duration,
    /// Revocation push deadline; zero selects the default.
    pub revocation_timeout: Duration,
    /// Optional guest-roster error callback.
    pub on_roster_error: Option<ErrorHook>,
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("handshake", &self.handshake)
            .field("anonymous_only", &self.anonymous_only)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct Store(Arc<dyn GuestRosterStore>);
impl GuestRosterStore for Store {
    fn networks(&self) -> Result<Vec<NetworkId>, StoreError> {
        self.0.networks()
    }
    fn load(&self, n: NetworkId) -> Result<Vec<Vec<u8>>, StoreError> {
        self.0.load(n)
    }
    fn save(&self, n: NetworkId, r: &[Vec<u8>]) -> Result<(), StoreError> {
        self.0.save(n, r)
    }
    fn delete(&self, n: NetworkId) -> Result<(), StoreError> {
        self.0.delete(n)
    }
}

/// Guest-serving error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Guest configuration or local owner identity is invalid.
    #[error("invalid guest server configuration")]
    Configuration,
    /// Guest handshake or connection capacity is exhausted.
    #[error("guest server busy")]
    Busy,
    /// The server has closed.
    #[error("guest server closed")]
    Closed,
    /// The guest was refused.
    #[error("guest refused")]
    Refused,
    /// A guest roster operation failed.
    #[error(transparent)]
    Roster(#[from] RosterError),
    /// The guest handshake failed.
    #[error(transparent)]
    Handshake(#[from] guest_runtime::Error),
    /// A connection could not start.
    #[error(transparent)]
    Connection(#[from] connection::Error),
    /// The configured limits are invalid.
    #[error(transparent)]
    Limits(#[from] crate::limits::LimitsError),
}

/// Identity and share information for an admitted guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestPeer {
    /// Authenticated Noise key.
    pub key: Key,
    /// The name proved by a network guest's credentials; empty for anonymous guests.
    pub name: String,
    /// Guest network or anonymous key.
    pub grantee: Grantee,
    /// Share identifier, absent for an invite-only connection.
    pub share: Option<[u8; 16]>,
    /// Application-provided grant, if a share admitted the guest.
    pub grant: Option<Vec<u8>>,
    /// Earliest expiry in Unix milliseconds, or zero for none.
    pub expires_ms: i64,
    /// Whether a relay or forwarder carries the connection.
    pub forwarded: bool,
    /// Whether a relay carries the connection.
    pub relayed: bool,
}
#[derive(Debug, Clone)]
struct Live {
    conn: Conn,
    peer: GuestPeer,
    admission: Admission,
    credentials: Vec<Vec<u8>>,
    node: [u8; 16],
    roster_epoch: Option<u64>,
}
#[derive(Debug, Default)]
struct GuestInbox {
    queues: BTreeMap<Key, VecDeque<(u64, crate::connection_stream::Stream)>>,
    turns: VecDeque<Key>,
    total: usize,
}
impl GuestInbox {
    fn push(
        &mut self,
        key: Key,
        id: u64,
        stream: crate::connection_stream::Stream,
        per_peer: usize,
        max: usize,
    ) -> Option<crate::connection_stream::Stream> {
        let count = self.queues.get(&key).map_or(0, VecDeque::len);
        if self.total >= max || count >= per_peer {
            return Some(stream);
        }
        if count == 0 {
            self.turns.push_back(key);
        }
        self.queues.entry(key).or_default().push_back((id, stream));
        self.total += 1;
        None
    }
    fn pop(&mut self) -> Option<(u64, crate::connection_stream::Stream)> {
        let key = self.turns.pop_front()?;
        let queue = self.queues.get_mut(&key)?;
        let item = queue.pop_front()?;
        if queue.is_empty() {
            self.queues.remove(&key);
        } else {
            self.turns.push_back(key);
        }
        self.total -= 1;
        Some(item)
    }
    fn remove(&mut self, id: u64) {
        self.queues.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|(owner, _)| *owner != id);
            self.total -= before - queue.len();
            !queue.is_empty()
        });
        self.turns.retain(|key| self.queues.contains_key(key));
    }
}
#[derive(Debug, Default)]
struct State {
    closed: bool,
    next: u64,
    epoch: u64,
    next_roster_epoch: u64,
    roster_epochs: BTreeMap<NetworkId, u64>,
    tracked_count: usize,
    next_reservation: u64,
    reservations: BTreeMap<NetworkId, (u64, usize)>,
    connections: BTreeMap<u64, Live>,
    inbox: GuestInbox,
}
pub(crate) struct Inner {
    config: Config,
    rosters: Option<Mutex<GuestRosters<Store>>>,
    pending: Arc<Semaphore>,
    gate: InviteGate,
    state: Mutex<State>,
    ready: Notify,
    shutdown: watch::Sender<bool>,
    watcher: Mutex<Option<u64>>,
    extensions: std::sync::RwLock<BTreeMap<u8, Extension>>,
    event_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    test_push_started: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(test)]
    test_forgotten: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}
impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(id) = self
            .watcher
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = self.config.roster.unwatch(id);
        }
        for live in self
            .state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .connections
            .values()
        {
            live.conn.close();
        }
    }
}
struct Reservation {
    inner: Arc<Inner>,
    network: NetworkId,
    generation: u64,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((generation, count)) = state.reservations.get_mut(&self.network)
            && *generation == self.generation
        {
            *count -= 1;
            if *count == 0 {
                state.reservations.remove(&self.network);
            }
        }
    }
}
impl Inner {
    pub(crate) fn guest_current(&self, id: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        !state.closed
            && state
                .connections
                .get(&id)
                .is_some_and(|live| live.peer.share.is_some() && live.conn.error().is_none())
    }
    pub(crate) fn authorize_extension(
        &self,
        id: u64,
        service: u8,
    ) -> Result<(), crate::network::Error> {
        if service < 16
            || !self
                .extensions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&service)
        {
            return Err(crate::network::Error::NotExtension);
        }
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed
            || !state
                .connections
                .get(&id)
                .is_some_and(|live| live.peer.share.is_some() && live.conn.error().is_none())
        {
            return Err(crate::network::Error::NotExtension);
        }
        Ok(())
    }
}
impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
/// A bounded guest server. Its connections are independent of the serving
/// network's member-connection roster and can be accepted by the caller.
#[derive(Debug, Clone)]
pub struct GuestServer(Arc<Inner>);

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
impl GuestServer {
    /// Opens the guest-roster store and validates serving configuration.
    pub fn new(mut config: Config) -> Result<Self, Error> {
        config.limits = config.limits.normalized()?;
        if config.invite_timeout.is_zero() {
            config.invite_timeout = guest::INVITE_TIMEOUT;
        }
        if config.revocation_timeout.is_zero() {
            config.revocation_timeout = guest::REVOCATION_TIMEOUT;
        }
        guest::validate_config(
            true,
            config.anonymous_only,
            config.guest_rosters.is_some(),
            config.on_roster_error.is_some(),
        )
        .map_err(|_| Error::Configuration)?;
        let snapshot = config.roster.snapshot().map_err(|_| Error::Configuration)?;
        if snapshot.network_id() != config.handshake.network
            || snapshot.domain() != config.domain.as_str()
            || !config.handshake.keypair.valid()
            || config.limits.guest_handshakes > Semaphore::MAX_PERMITS
            || config.limits.extension_streams > Semaphore::MAX_PERMITS
        {
            return Err(Error::Configuration);
        }
        let rosters = config
            .guest_rosters
            .as_ref()
            .map(|store| {
                GuestRosters::new(
                    Store(store.clone()),
                    config.handshake.network,
                    config.domain.clone(),
                    config.limits.max_guest_networks,
                )
                .map(Mutex::new)
            })
            .transpose()?;
        let tracked_count = rosters
            .as_ref()
            .map(|rosters| {
                rosters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .networks()
                    .len()
            })
            .unwrap_or(0);
        let gate = InviteGate::new(config.limits.guest_conns).map_err(|_| Error::Configuration)?;
        let pending = Arc::new(Semaphore::new(config.limits.guest_handshakes));
        let (shutdown, _) = watch::channel(false);
        let inner = Arc::new(Inner {
            config,
            rosters,
            pending,
            gate,
            state: Mutex::new(State {
                tracked_count,
                ..State::default()
            }),
            ready: Notify::new(),
            shutdown,
            watcher: Mutex::new(None),
            extensions: std::sync::RwLock::new(BTreeMap::new()),
            event_hook: Mutex::new(None),
            #[cfg(test)]
            test_push_started: Mutex::new(None),
            #[cfg(test)]
            test_forgotten: Mutex::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let id = inner
            .config
            .roster
            .watch(Arc::new(move || {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                let node = inner.config.roster.snapshot().ok().and_then(|snapshot| {
                    guest::serving_node(&snapshot, &inner.config.handshake.keypair.public).ok()
                });
                let conns: Vec<_> = inner
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .connections
                    .values()
                    .filter(|live| Some(live.node) != node)
                    .map(|live| live.conn.clone())
                    .collect();
                for conn in conns {
                    conn.close();
                }
            }))
            .map_err(|_| Error::Configuration)?;
        *inner.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
        Ok(Self(inner))
    }
    fn precheck_guest(
        &self,
        hello: &crate::proto::v1::GuestHello,
        grantee: Grantee,
        key: Key,
        has_share: bool,
        now: i64,
    ) -> Result<Option<Reservation>, RosterError> {
        if grantee.anonymous {
            return Ok(None);
        }
        let rosters = self.0.rosters.as_ref().ok_or(RosterError::Refused)?;
        let rosters = rosters.lock().unwrap_or_else(|e| e.into_inner());
        match rosters.snapshot(grantee.id, now) {
            Ok(state) => {
                let credentials: Vec<Vec<u8>> = hello.records.iter().map(|r| r.to_vec()).collect();
                if !guest::roster_admits(&state, &credentials, key, now) {
                    return Err(RosterError::Refused);
                }
                Ok(None)
            }
            Err(RosterError::Untracked) if !has_share => Ok(None),
            Err(RosterError::Untracked) => {
                let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                if !state.reservations.contains_key(&grantee.id)
                    && state.tracked_count.saturating_add(state.reservations.len())
                        >= self.0.config.limits.max_guest_networks
                {
                    return Err(RosterError::Full);
                }
                let generation =
                    if let Some((generation, count)) = state.reservations.get_mut(&grantee.id) {
                        *count += 1;
                        *generation
                    } else {
                        let generation = state.next_reservation;
                        state.next_reservation = state.next_reservation.wrapping_add(1);
                        state.reservations.insert(grantee.id, (generation, 1));
                        generation
                    };
                Ok(Some(Reservation {
                    inner: self.0.clone(),
                    network: grantee.id,
                    generation,
                }))
            }
            Err(error) => Err(error),
        }
    }
    fn report(&self, n: NetworkId, error: &RosterError) {
        if let (Some(hook), Some(code)) = (&self.0.config.on_roster_error, error.code()) {
            hook(n, code, error);
        }
    }
    pub(crate) fn matches(
        &self,
        handshake: &HandshakeConfig,
        roster: &Arc<Roster>,
        domain: &Domain,
    ) -> bool {
        let cfg = &self.0.config;
        cfg.handshake.app == handshake.app
            && cfg.handshake.network == handshake.network
            && cfg.handshake.keypair.public == handshake.keypair.public
            && Arc::ptr_eq(&cfg.roster, roster)
            && cfg.domain.as_str() == domain.as_str()
    }
    /// Registers a distinct guest extension for future connections.
    pub fn register_extension(&self, extension: Extension) -> Result<(), Error> {
        self.register_extensions(vec![extension])
    }
    pub(crate) fn register_extensions(&self, incoming: Vec<Extension>) -> Result<(), Error> {
        let mut extensions = self.0.extensions.write().unwrap_or_else(|e| e.into_inner());
        let mut seen = [false; 256];
        for extension in &incoming {
            let slot = &mut seen[usize::from(extension.service)];
            if *slot || extensions.contains_key(&extension.service) {
                return Err(Error::Configuration);
            }
            *slot = true;
        }
        for extension in incoming {
            extensions.insert(extension.service, extension);
        }
        Ok(())
    }
    pub(crate) fn set_event_hook(
        &self,
        callback: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<(), Error> {
        let mut hook = self.0.event_hook.lock().unwrap_or_else(|e| e.into_inner());
        if hook.is_some() {
            return Err(Error::Configuration);
        }
        *hook = Some(callback);
        Ok(())
    }
    /// Opens a registered extension stream to a guest admitted with a share.
    pub async fn open_extension(
        &self,
        conn: &Conn,
        service: u8,
        compressed: bool,
    ) -> Result<crate::connection_stream::Stream, Error> {
        if !self
            .0
            .extensions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&service)
        {
            return Err(Error::Refused);
        }
        let permitted = {
            let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            !state.closed
                && state.connections.values().any(|live| {
                    live.peer.share.is_some()
                        && live.conn.handshake_hash() == conn.handshake_hash()
                        && live.conn.error().is_none()
                })
        };
        if !permitted {
            return Err(Error::Refused);
        }
        conn.open_service(service, compressed)
            .await
            .map_err(|error| Error::Connection(connection::Error::Session(error)))
    }
    /// Returns sorted tracked guest networks.
    pub fn guest_networks(&self) -> Vec<NetworkId> {
        self.0
            .rosters
            .as_ref()
            .map(|r| r.lock().unwrap_or_else(|e| e.into_inner()).networks())
            .unwrap_or_default()
    }
    /// Verifies a guest statement against its tracked revocation roster.
    pub fn verify_guest_statement(
        &self,
        network: NetworkId,
        statement: &crate::statement::Statement,
        purpose: &str,
        proof: &[Vec<u8>],
        now: i64,
    ) -> Result<crate::roster::state::Signatory, Error> {
        let Some(rosters) = &self.0.rosters else {
            statement
                .check(&network, purpose, self.0.config.domain.as_str())
                .map_err(RosterError::Statement)?;
            return Err(RosterError::Untracked.into());
        };
        let result = rosters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify_statement(network, statement, purpose, proof, now);
        match result {
            Ok(signer) => Ok(signer),
            Err(error) => {
                self.report(network, &error);
                Err(error.into())
            }
        }
    }
    /// Deletes a tracked guest roster, then closes that network's guests.
    pub fn forget_guest_network(&self, network: NetworkId) -> Result<(), Error> {
        let Some(rosters) = &self.0.rosters else {
            return Ok(());
        };
        let mut guard = rosters.lock().unwrap_or_else(|e| e.into_inner());
        match guard.forget(network) {
            Ok(true) => {
                let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                state.tracked_count = state.tracked_count.saturating_sub(1);
                state.roster_epochs.remove(&network);
                let ids: Vec<_> = state
                    .connections
                    .iter()
                    .filter(|(_, live)| {
                        !live.peer.grantee.anonymous && live.peer.grantee.id == network
                    })
                    .map(|(id, _)| *id)
                    .collect();
                for id in &ids {
                    state.inbox.remove(*id);
                }
                let conns: Vec<_> = ids
                    .into_iter()
                    .filter_map(|id| state.connections.remove(&id))
                    .map(|live| live.conn)
                    .collect();
                drop(state);
                drop(guard);
                #[cfg(test)]
                if let Some(hook) = self
                    .0
                    .test_forgotten
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                {
                    hook();
                }
                for conn in conns {
                    conn.close();
                }
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(e) => {
                drop(guard);
                self.report(network, &e);
                Err(e.into())
            }
        }
    }
    /// Closes every live guest admitted by the given share and invalidates
    /// any overlapping guest handshake.
    pub fn close_guests(&self, share: [u8; 16]) {
        let conns = {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            state.epoch = state.epoch.wrapping_add(1);
            state
                .connections
                .values()
                .filter(|live| live.peer.share.unwrap_or_default() == share)
                .map(|live| live.conn.clone())
                .collect::<Vec<_>>()
        };
        let hook = self
            .0
            .event_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
        for conn in conns {
            conn.close();
        }
    }
    /// Returns current guest peers and their connections.
    pub fn guests(&self) -> Vec<(GuestPeer, Conn)> {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .connections
            .values()
            .filter(|x| x.conn.error().is_none())
            .map(|x| (x.peer.clone(), x.conn.clone()))
            .collect()
    }
    /// Receives guest application streams in round-robin order by Noise key.
    pub async fn accept_stream(
        &self,
    ) -> Result<(GuestPeer, crate::connection_stream::Stream), Error> {
        loop {
            let notified = self.0.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let item = {
                let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.closed {
                    return Err(Error::Closed);
                }
                let mut found = None;
                while let Some((id, stream)) = state.inbox.pop() {
                    if let Some(live) = state.connections.get(&id) {
                        found = Some((live.peer.clone(), stream));
                        break;
                    }
                }
                found
            };
            if let Some(item) = item {
                return Ok(item);
            }
            notified.await;
        }
    }
    /// Applies and persists one revocation batch and closes guests it disqualifies.
    pub fn apply_revocations(
        &self,
        network: NetworkId,
        records: &[Vec<u8>],
        now: i64,
    ) -> Result<bool, Error> {
        self.apply_checked(None, network, records, now)
    }
    fn apply_checked(
        &self,
        roster_epoch: Option<u64>,
        network: NetworkId,
        records: &[Vec<u8>],
        now: i64,
    ) -> Result<bool, Error> {
        let rosters = self.0.rosters.as_ref().ok_or(Error::Refused)?;
        let mut rosters = rosters.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(epoch) = roster_epoch {
            let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.roster_epochs.get(&network) != Some(&epoch) {
                return Err(Error::Refused);
            }
        }
        let result = rosters.apply(network, records, now);
        let changed = match result {
            Ok(v) => v,
            Err(e) => {
                drop(rosters);
                self.report(network, &e);
                return Err(e.into());
            }
        };
        if changed {
            let mut load_error = None;
            let mut conns = Vec::new();
            {
                let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                for live in state
                    .connections
                    .values()
                    .filter(|live| !live.peer.grantee.anonymous && live.peer.grantee.id == network)
                {
                    match rosters.readmit(&live.admission, &live.credentials, live.peer.key, now) {
                        Ok(true) => {}
                        Ok(false) => conns.push(live.conn.clone()),
                        Err(error) => {
                            conns.push(live.conn.clone());
                            if load_error.is_none() {
                                load_error = Some(error);
                            }
                        }
                    }
                }
            }
            drop(rosters);
            for conn in conns {
                conn.close();
            }
            if let Some(error) = load_error {
                self.report(network, &error);
            }
        }
        Ok(changed)
    }
    /// Closes all guests and refuses future handshakes.
    pub fn close(&self) {
        let conns = {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            state.inbox = GuestInbox::default();
            state
                .connections
                .values()
                .map(|live| live.conn.clone())
                .collect::<Vec<_>>()
        };
        self.0.pending.close();
        self.0.shutdown.send_replace(true);
        self.0.ready.notify_waiters();
        for conn in conns {
            conn.close();
        }
    }
}

impl GuestServer {
    /// Reads and accepts a guest handshake from an established path.
    pub async fn accept_path<P: Path + 'static>(
        &self,
        path: P,
    ) -> Result<(GuestPeer, Conn), Error> {
        let permit = match self.0.pending.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(match error {
                    tokio::sync::TryAcquireError::Closed => Error::Closed,
                    tokio::sync::TryAcquireError::NoPermits => Error::Busy,
                });
            }
        };
        let mut shutdown = self.0.shutdown.subscribe();
        if *shutdown.borrow() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let first = tokio::select! {
            result = connection::read_first(&path, self.0.config.handshake.timeout) => Some(result),
            _ = shutdown.changed() => None,
        };
        let Some(first) = first else {
            let _ = path.close().await;
            return Err(Error::Closed);
        };
        let first = first?;
        let remaining = self
            .0
            .config
            .handshake
            .timeout
            .saturating_sub(first.elapsed());
        if remaining.is_zero() {
            let _ = path.close().await;
            return Err(connection::Error::Timeout.into());
        }
        let result = tokio::time::timeout(
            remaining,
            self.accept_permitted(path, first.bytes(), permit, false),
        )
        .await;
        result.map_err(|_| Error::Connection(connection::Error::Timeout))?
    }

    /// Accepts a first message already read by a handshake dispatcher.
    pub async fn accept_first<P: Path + 'static>(
        &self,
        path: P,
        first: &[u8],
    ) -> Result<(GuestPeer, Conn), Error> {
        let permit = match self.0.pending.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(match error {
                    tokio::sync::TryAcquireError::Closed => Error::Closed,
                    tokio::sync::TryAcquireError::NoPermits => Error::Busy,
                });
            }
        };
        self.accept_permitted(path, first, permit, false).await
    }

    pub(crate) async fn accept_relayed_first<P: Path + 'static>(
        &self,
        path: P,
        first: &[u8],
    ) -> Result<(GuestPeer, Conn), Error> {
        let permit = match self.0.pending.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(match error {
                    tokio::sync::TryAcquireError::Closed => Error::Closed,
                    tokio::sync::TryAcquireError::NoPermits => Error::Busy,
                });
            }
        };
        self.accept_permitted(path, first, permit, true).await
    }

    pub(crate) async fn accept_first_handoff<P: Path + 'static>(
        &self,
        path: P,
        first: &[u8],
        relayed: bool,
        ordinary: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<(GuestPeer, Conn), Error> {
        let permit = match self.0.pending.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(match error {
                    tokio::sync::TryAcquireError::Closed => Error::Closed,
                    tokio::sync::TryAcquireError::NoPermits => Error::Busy,
                });
            }
        };
        drop(ordinary);
        self.accept_permitted(path, first, permit, relayed).await
    }

    async fn accept_permitted<P: Path + 'static>(
        &self,
        path: P,
        first: &[u8],
        _permit: tokio::sync::OwnedSemaphorePermit,
        relayed: bool,
    ) -> Result<(GuestPeer, Conn), Error> {
        let cfg = &self.0.config;
        let epoch = {
            let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            (!state.closed).then_some(state.epoch)
        };
        let Some(epoch) = epoch else {
            let _ = path.close().await;
            return Err(Error::Closed);
        };
        let node = cfg.roster.snapshot().ok().and_then(|snapshot| {
            guest::serving_node(&snapshot, &cfg.handshake.keypair.public).ok()
        });
        let Some(node) = node else {
            let _ = path.close().await;
            return Err(Error::Configuration);
        };
        let mut admitted = None;
        let mut admission_epoch = None;
        let mut credentials = Vec::new();
        let mut failure = None;
        let mut shutdown = self.0.shutdown.subscribe();
        if *shutdown.borrow() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let operation = guest_runtime::accept_first(&path, &cfg.handshake, first, |hello, key| {
            let now = now_ms();
            let preliminary = guest::admit_hello(
                hello,
                cfg.handshake.network,
                node,
                key,
                now,
                &cfg.domain,
                cfg.anonymous_only,
            );
            let Ok((grantee, token)) = preliminary else {
                return guest_runtime::Admission::Refuse;
            };
            let reservation = match self.precheck_guest(hello, grantee, key, token.is_some(), now) {
                Ok(reservation) => reservation,
                Err(error) => {
                    failure = Some((grantee.id, error));
                    return guest_runtime::Admission::Refuse;
                }
            };
            let decision = token
                .as_ref()
                .map(|token| cfg.authority.admit(token, grantee));
            let context = AdmissionContext {
                hello,
                key,
                node,
                now_ms: now,
                anonymous_only: cfg.anonymous_only,
            };
            let result = if let Some(rosters) = &self.0.rosters {
                let mut rosters = rosters.lock().unwrap_or_else(|e| e.into_inner());
                let untracked_before = !grantee.anonymous
                    && matches!(
                        rosters.snapshot(grantee.id, now),
                        Err(RosterError::Untracked)
                    );
                let result = rosters.admit(&context, |_, _| {
                    decision.clone().unwrap_or_else(|| rosters::ShareDecision {
                        honored: false,
                        value: rosters::ShareGrant {
                            grant: Vec::new(),
                            expires_ms: 0,
                        },
                    })
                });
                if result.as_ref().is_ok_and(|admission| admission.tracked) {
                    let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
                    if untracked_before {
                        state.tracked_count += 1;
                        state.reservations.remove(&grantee.id);
                    }
                    let epoch = if let Some(epoch) = state.roster_epochs.get(&grantee.id) {
                        *epoch
                    } else {
                        let epoch = state.next_roster_epoch;
                        state.next_roster_epoch = state.next_roster_epoch.wrapping_add(1);
                        state.roster_epochs.insert(grantee.id, epoch);
                        epoch
                    };
                    admission_epoch = Some(epoch);
                }
                result
            } else {
                rosters::admit_anonymous(&context, cfg.handshake.network, &cfg.domain, |_, _| {
                    decision.clone().unwrap_or_else(|| rosters::ShareDecision {
                        honored: false,
                        value: rosters::ShareGrant {
                            grant: Vec::new(),
                            expires_ms: 0,
                        },
                    })
                })
            };
            drop(reservation);
            match result {
                Ok(value) => {
                    credentials = hello.records.iter().map(|r| r.to_vec()).collect();
                    admitted = Some(value);
                    guest_runtime::Admission::Accept
                }
                Err(RosterError::ShareEnded) => guest_runtime::Admission::ShareEnded,
                Err(e) => {
                    failure = Some((grantee.id, e));
                    guest_runtime::Admission::Refuse
                }
            }
        });
        let handshake =
            tokio::select! { result = operation => Some(result), _ = shutdown.changed() => None };
        let Some(handshake) = handshake else {
            let _ = path.close().await;
            return Err(Error::Closed);
        };
        if let Some((network, error)) = failure {
            self.report(network, &error);
        }
        let established = handshake?;
        let admission = admitted.ok_or(Error::Refused)?;
        let share = admission
            .token
            .as_ref()
            .and_then(|token| token.payload.share_id.as_ref().try_into().ok());
        let peer = GuestPeer {
            key: established.peer,
            name: guest::guest_device_name(
                admission.grantee,
                &credentials,
                established.peer,
                now_ms(),
                &cfg.domain,
            )
            .map_err(|_| Error::Refused)?,
            grantee: admission.grantee,
            share,
            grant: admission.grant.as_ref().map(|grant| grant.grant.clone()),
            expires_ms: admission.expires_ms,
            forwarded: relayed,
            relayed,
        };
        let binding = established.handshake.hash();
        let mut mux_config = cfg.limits.mux_config()?;
        mux_config.refuse_application = share.is_none();
        let (ready, _) = watch::channel(None::<u64>);
        let extensions: Vec<_> = if share.is_some() {
            self.0
                .extensions
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if share.is_some() {
            // Count handlers independently of mux stream lifetime: a reset
            // does not necessarily stop application code already serving it.
            mux_config.max_extension_streams = mux_config.max_streams;
            let table = Arc::new(mux::ExtensionTable::new());
            let slots = Arc::new(Semaphore::new(cfg.limits.extension_streams));
            for extension in &extensions {
                let extension = extension.clone();
                let ready = ready.subscribe();
                let server = Arc::downgrade(&self.0);
                let slots = slots.clone();
                table
                    .register(extension.service, move |mut stream| {
                        let Ok(permit) = slots.clone().try_acquire_owned() else {
                            let _ = stream.reset(mux::CODE_REFUSED);
                            return;
                        };
                        let extension = extension.clone();
                        let server = server.clone();
                        let mut ready = ready.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let id = tokio::select! {
                                id = wait_ready(&mut ready) => id,
                                _ = stream.ended() => None,
                            };
                            let Some(id) = id else {
                                let _ = stream.reset(mux::CODE_REFUSED);
                                return;
                            };
                            let Some(server) = server.upgrade() else {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            };
                            let live = server
                                .state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .connections
                                .get(&id)
                                .cloned();
                            if let Some(live) = live.filter(|live| {
                                live.peer.share.is_some() && live.conn.error().is_none()
                            }) {
                                let wrapped = live.conn.wrap_stream(stream);
                                (extension.handler)(live.peer, live.conn, wrapped).await;
                            } else {
                                let _ = stream.reset(mux::CODE_REFUSED);
                            }
                        });
                    })
                    .map_err(|error| Error::Connection(connection::Error::Session(error)))?;
            }
            mux_config.extensions = Some(table);
        }
        let server = Arc::downgrade(&self.0);
        let handler_peer = peer.clone();
        let handler_credentials = credentials.clone();
        let handlers_ready = ready.clone();
        let mut connection = connection::setup(
            path,
            established.handshake,
            established.peer,
            established.features,
            (false, false),
            mux_config,
            move |session| {
                if handler_peer.share.is_none() {
                    let attempted = Arc::new(AtomicBool::new(false));
                    let server = server.clone();
                    let ready = handlers_ready.clone();
                    session.register_service(4, move |mut stream| {
                        if attempted.swap(true, Ordering::AcqRel) {
                            let _ = stream.reset(mux::CODE_CANCEL);
                            return;
                        }
                        let server = server.clone();
                        let peer = handler_peer.clone();
                        let credentials = handler_credentials.clone();
                        let mut ready = ready.subscribe();
                        tokio::spawn(async move {
                            let Some(id) = wait_ready(&mut ready).await else {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            };
                            let Some(inner) = server.upgrade() else {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            };
                            let server = GuestServer(inner);
                            let context = guest_invite_runtime::Context {
                                serving: server.0.config.handshake.network,
                                node,
                                grantee: peer.grantee,
                                device: peer.key,
                                credentials: &credentials,
                                binding: &binding,
                                now_ms: now_ms(),
                                domain: &server.0.config.domain,
                            };
                            let authority = server.0.config.authority.clone();
                            let conn = server
                                .0
                                .state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .connections
                                .get(&id)
                                .map(|live| live.conn.clone());
                            let Some(conn) = conn else {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            };
                            let result = tokio::select! {
                                result = guest_invite_runtime::serve(
                                    stream.clone(),
                                    &server.0.gate,
                                    &context,
                                    server.0.config.invite_timeout,
                                    |request| async move { authority.accept(request).await },
                                ) => result.is_ok(),
                                _ = conn.closed() => false,
                            };
                            if !result {
                                let _ = stream.reset(mux::CODE_CANCEL);
                            }
                        });
                    })?;
                } else if !handler_peer.grantee.anonymous {
                    let receiver = Arc::new(guest_revocation_runtime::Receiver::default());
                    let network = handler_peer.grantee.id;
                    let ready = handlers_ready.clone();
                    session.register_service(8, move |mut stream| {
                        let server = server.clone();
                        let receiver = receiver.clone();
                        let mut ready = ready.subscribe();
                        tokio::spawn(async move {
                            let Some(id) = wait_ready(&mut ready).await else {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            };
                            let Some(inner) = server.upgrade() else {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            };
                            let server = GuestServer(inner);
                            let epoch = server
                                .0
                                .state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .connections
                                .get(&id)
                                .and_then(|live| live.roster_epoch);
                            let Some(epoch) = epoch else {
                                let _ = stream.reset(mux::CODE_REFUSED);
                                return;
                            };
                            #[cfg(test)]
                            if let Some(hook) = server
                                .0
                                .test_push_started
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone()
                            {
                                hook();
                            }
                            let apply_server = server.clone();
                            let result = receiver
                                .serve(stream, server.0.config.revocation_timeout, move |batch| {
                                    apply_server.apply_from(epoch, network, batch)
                                })
                                .await;
                            if matches!(result, Err(guest_revocation_runtime::Error::Decode)) {
                                server.report(network, &RosterError::Batch("decode"));
                            }
                        });
                    })?;
                }
                Ok(())
            },
        )
        .await?;
        connection.configure_compression(
            cfg.compression,
            cfg.limits.compression_memory,
            cfg.limits.compression_idle,
        );
        let roster_guard = self
            .0
            .rosters
            .as_ref()
            .map(|rosters| rosters.lock().unwrap_or_else(|e| e.into_inner()));
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || (peer.share.is_some() && state.epoch != epoch) {
            connection.close();
            return Err(Error::Closed);
        }
        if admission_epoch.is_some()
            && state.roster_epochs.get(&peer.grantee.id).copied() != admission_epoch
        {
            connection.close();
            return Err(Error::Refused);
        }
        let current_node = cfg.roster.snapshot().ok().and_then(|snapshot| {
            guest::serving_node(&snapshot, &cfg.handshake.keypair.public).ok()
        });
        if current_node != Some(node) {
            connection.close();
            return Err(Error::Refused);
        }
        let stale: Vec<_> = state
            .connections
            .iter()
            .filter(|(_, live)| live.conn.error().is_some())
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            state.connections.remove(&id);
            state.inbox.remove(id);
        }
        let active = state.connections.values();
        let mut total = 0;
        let mut same = 0;
        for live in active {
            total += 1;
            if guest::same_guest(live.peer.grantee, live.peer.share, peer.grantee, peer.share) {
                same += 1;
            }
        }
        if total >= cfg.limits.guest_conns || same >= cfg.limits.guest_conns_per_network {
            connection.close();
            return Err(Error::Busy);
        }
        if let Some(rosters) = &roster_guard
            && !peer.grantee.anonymous
            && rosters.generation() != admission.generation
        {
            match rosters.readmit(&admission, &credentials, peer.key, now_ms()) {
                Ok(true) => {}
                Ok(false) => {
                    connection.close();
                    return Err(Error::Refused);
                }
                Err(error) => {
                    connection.close();
                    drop(state);
                    drop(roster_guard);
                    self.report(peer.grantee.id, &error);
                    return Err(error.into());
                }
            }
        }
        let roster_epoch = admission_epoch;
        let id = state.next;
        state.next = state.next.wrapping_add(1);
        connection.attach_guest(Arc::downgrade(&self.0), id, peer.clone());
        state.connections.insert(
            id,
            Live {
                conn: connection.clone(),
                peer: peer.clone(),
                admission,
                credentials,
                node,
                roster_epoch,
            },
        );
        drop(state);
        drop(roster_guard);
        let hook = self
            .0
            .event_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
        let mut announced = Vec::new();
        for extension in extensions {
            if connection.error().is_some() {
                break;
            }
            if let Some(callback) = &extension.connected {
                callback(peer.clone(), connection.clone());
            }
            announced.push(extension);
        }
        ready.send_replace(Some(id));
        let ended_peer = peer.clone();
        let server = Arc::downgrade(&self.0);
        let worker = connection.clone();
        let expires = peer.expires_ms;
        tokio::spawn(async move {
            let deadline = async {
                if expires == 0 {
                    std::future::pending::<()>().await;
                }
                let remaining =
                    Duration::from_millis(expires.saturating_sub(now_ms()).max(0) as u64);
                tokio::time::sleep(remaining).await;
            };
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => { worker.close(); break; },
                    _ = worker.closed() => break,
                    stream = worker.accept_stream() => {
                        let Ok(stream) = stream else { break; };
                        let Some(inner) = server.upgrade() else { let _ = stream.reset(mux::CODE_CANCEL).await; break; };
                        let rejected = {
                            let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                            if state.closed || !state.connections.contains_key(&id) { Some(stream) }
                            else { state.inbox.push(ended_peer.key, id, stream, inner.config.limits.accept_backlog, inner.config.limits.accept_queue) }
                        };
                        if let Some(stream) = rejected { let _ = stream.reset(mux::CODE_REFUSED).await; }
                        else { inner.ready.notify_one(); }
                    }
                }
            }
            for extension in announced {
                if let Some(callback) = extension.ended {
                    callback(ended_peer.clone(), worker.clone());
                }
            }
            if let Some(server) = server.upgrade() {
                {
                    let mut state = server.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.connections.remove(&id);
                    state.inbox.remove(id);
                }
                let hook = server
                    .event_hook
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(hook) = hook {
                    hook();
                }
            }
        });
        Ok((peer, connection))
    }

    fn apply_from(
        &self,
        epoch: u64,
        network: NetworkId,
        records: &[Vec<u8>],
    ) -> Result<(), &'static str> {
        self.apply_checked(Some(epoch), network, records, now_ms())
            .map(|_| ())
            .map_err(|error| match error {
                Error::Roster(ref e) => e.code().unwrap_or("refused"),
                _ => "refused",
            })
    }
}

async fn wait_ready(ready: &mut watch::Receiver<Option<u64>>) -> Option<u64> {
    loop {
        if let Some(id) = *ready.borrow_and_update() {
            return Some(id);
        }
        if ready.changed().await.is_err() {
            return None;
        }
    }
}

#[cfg(test)]
mod epoch_tests {
    use super::*;
    use crate::{
        guest::{MemoryGuestRosterStore, rosters::ShareGrant},
        identity::{Keypair, Signer},
        proto::v1::RecordPayload,
        roster::{network_id, record, store::MemoryStore},
    };

    #[derive(Debug)]
    struct TestAuthority;
    impl Authority for TestAuthority {
        fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
            ShareDecision {
                honored: true,
                value: ShareGrant {
                    grant: Vec::new(),
                    expires_ms: 0,
                },
            }
        }
        fn accept(
            &self,
            _: AcceptRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>> {
            Box::pin(async { Err(AcceptError::Refused) })
        }
    }

    #[test]
    fn push_from_forgotten_roster_cannot_modify_retracked_roster() {
        let now = now_ms();
        let owner = Signer::from_seed(&[91; 32]);
        let serving = network_id(&owner.public(), "keywire").unwrap();
        let key = Keypair::from_private([92; 32]);
        let (roster, _) =
            Roster::open(serving, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        let guest_owner = Signer::from_seed(&[93; 32]);
        let guest_network = network_id(&guest_owner.public(), "keywire").unwrap();
        let store = Arc::new(MemoryGuestRosterStore::new(4).unwrap());
        store.save(guest_network, &[]).unwrap();
        let server = GuestServer::new(Config {
            handshake: HandshakeConfig {
                app: "test".into(),
                network: serving,
                keypair: key,
                features: 0,
                timeout: Duration::from_secs(1),
                loopback: None,
            },
            roster: Arc::new(roster),
            domain: Domain::default(),
            authority: Arc::new(TestAuthority),
            guest_rosters: Some(store.clone()),
            anonymous_only: false,
            limits: Limits::default(),
            compression: crate::compress::negotiation::Mode::Auto,
            invite_timeout: Duration::ZERO,
            revocation_timeout: Duration::ZERO,
            on_roster_error: None,
        })
        .unwrap();
        server
            .0
            .state
            .lock()
            .unwrap()
            .roster_epochs
            .insert(guest_network, 1);
        server.forget_guest_network(guest_network).unwrap();
        store.save(guest_network, &[]).unwrap();
        {
            let mut rosters = server.0.rosters.as_ref().unwrap().lock().unwrap();
            *rosters =
                GuestRosters::new(Store(store.clone()), serving, Domain::default(), 4).unwrap();
        }
        server
            .0
            .state
            .lock()
            .unwrap()
            .roster_epochs
            .insert(guest_network, 2);
        let genesis = record::sign(
            &guest_owner,
            &guest_network,
            &RecordPayload {
                kind: 3,
                seq: (now - 10) as u64,
                subject_noise_key: Keypair::from_private([94; 32]).public.to_vec().into(),
                subject_signing_key: guest_owner.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![2; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let revoke = record::sign(
            &guest_owner,
            &guest_network,
            &RecordPayload {
                kind: 2,
                seq: (now - 9) as u64,
                subject_noise_key: Keypair::from_private([95; 32]).public.to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let batch = [genesis, revoke];
        assert!(matches!(
            server.apply_checked(Some(1), guest_network, &batch, now),
            Err(Error::Refused)
        ));
        assert!(store.load(guest_network).unwrap().is_empty());
        assert!(
            server
                .apply_checked(Some(2), guest_network, &batch, now)
                .unwrap()
        );
        assert!(!store.load(guest_network).unwrap().is_empty());
    }
}

#[cfg(test)]
mod forget_race_tests {
    use super::*;
    use crate::{
        guest::{MemoryGuestRosterStore, rosters::ShareGrant},
        guest_connection, guest_revocation_runtime,
        identity::{Keypair, Signer},
        path::FramedStream,
        proto::{
            self,
            v1::{GuestHello, RecordPayload, TokenPayload},
        },
        roster::{network_id, record, store::MemoryStore},
    };

    #[derive(Debug)]
    struct AuthorityImpl;
    impl Authority for AuthorityImpl {
        fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
            ShareDecision {
                honored: true,
                value: ShareGrant {
                    grant: b"grant".to_vec(),
                    expires_ms: 0,
                },
            }
        }
        fn accept(
            &self,
            _: AcceptRequest,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>> {
            Box::pin(async { Err(AcceptError::Refused) })
        }
    }
    #[derive(Default)]
    struct Gate {
        entered: Notify,
        released: Mutex<bool>,
        resume: std::sync::Condvar,
    }
    impl Gate {
        fn hold(&self) {
            self.entered.notify_one();
            let mut released = self.released.lock().unwrap_or_else(|e| e.into_inner());
            while !*released {
                released = self
                    .resume
                    .wait(released)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }
        fn release(&self) {
            *self.released.lock().unwrap_or_else(|e| e.into_inner()) = true;
            self.resume.notify_all();
        }
    }
    struct Cleanup(Vec<Arc<Gate>>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for gate in &self.0 {
                gate.release();
            }
        }
    }
    async fn connect(
        server: &GuestServer,
        cfg: &HandshakeConfig,
        hello: &GuestHello,
        node: Key,
    ) -> (guest_connection::GuestConn, Conn) {
        let (a, b) = tokio::io::duplex(131_072);
        let domain = Domain::default();
        let (client, accepted) = tokio::join!(
            guest_connection::dial_path(
                FramedStream::new(a),
                cfg,
                node,
                hello,
                &domain,
                now_ms(),
                mux::Config::default()
            ),
            server.accept_path(FramedStream::new(b))
        );
        (client.unwrap(), accepted.unwrap().1)
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn revocation_push_after_forget_and_retrack_is_refused() {
        let stamp = now_ms();
        let serving_owner = Signer::from_seed(&[9; 32]);
        let serving = network_id(&serving_owner.public(), "keywire").unwrap();
        let serving_key = Keypair::from_private([1; 32]);
        let serving_genesis = record::sign(
            &serving_owner,
            &serving,
            &RecordPayload {
                kind: 3,
                seq: 1,
                subject_noise_key: serving_key.public.to_vec().into(),
                subject_signing_key: serving_owner.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![1; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let (roster, _) =
            Roster::open(serving, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
        roster
            .apply(std::slice::from_ref(&serving_genesis), stamp)
            .unwrap();
        let root = Signer::from_seed(&[21; 32]);
        let guest_network = network_id(&root.public(), "keywire").unwrap();
        let first_key = Keypair::from_private([2; 32]);
        let second_key = Keypair::from_private([3; 32]);
        let guest_genesis = record::sign(
            &root,
            &guest_network,
            &RecordPayload {
                kind: 3,
                seq: (stamp - 10) as u64,
                subject_noise_key: Keypair::from_private([22; 32]).public.to_vec().into(),
                subject_signing_key: root.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![2; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let member = |key: &Keypair, seq| {
            record::sign(
                &root,
                &guest_network,
                &RecordPayload {
                    kind: 1,
                    seq,
                    subject_noise_key: key.public.to_vec().into(),
                    name: "member".into(),
                    expires_ms: (stamp + 60_000) as u64,
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap()
        };
        let first_member = member(&first_key, (stamp - 9) as u64);
        let second_member = member(&second_key, (stamp - 8) as u64);
        let revoke = record::sign(
            &root,
            &guest_network,
            &RecordPayload {
                kind: 2,
                seq: (stamp - 7) as u64,
                subject_noise_key: Keypair::from_private([50; 32]).public.to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let token = guest::sign_token(
            &TokenPayload {
                kind: 2,
                node_id: vec![1; 16].into(),
                share_id: vec![3; 16].into(),
                grantee: guest_network.to_vec().into(),
                grant: b"grant".to_vec().into(),
                ..Default::default()
            },
            serving,
            stamp,
            &Domain::default(),
            &serving_owner,
            &[serving_genesis],
            serving_key.public,
        )
        .unwrap();
        let share: proto::v1::Token = proto::decode(&token).unwrap();
        let hello = |member: Vec<u8>| GuestHello {
            network: guest_network.to_vec().into(),
            records: vec![member.into(), guest_genesis.clone().into()],
            share: Some(share.clone()),
            features: 0,
        };
        let handshake = HandshakeConfig {
            app: "example.test".into(),
            network: serving,
            keypair: serving_key.clone(),
            features: 0,
            timeout: Duration::from_secs(3),
            loopback: None,
        };
        let first_cfg = HandshakeConfig {
            keypair: first_key,
            ..handshake.clone()
        };
        let second_cfg = HandshakeConfig {
            keypair: second_key,
            ..handshake.clone()
        };
        let store = Arc::new(MemoryGuestRosterStore::new(4).unwrap());
        let server = GuestServer::new(Config {
            handshake,
            roster: Arc::new(roster),
            domain: Domain::default(),
            authority: Arc::new(AuthorityImpl),
            guest_rosters: Some(store.clone()),
            anonymous_only: false,
            limits: Limits::default(),
            compression: crate::compress::negotiation::Mode::Auto,
            invite_timeout: Duration::ZERO,
            revocation_timeout: Duration::from_secs(5),
            on_roster_error: None,
        })
        .unwrap();
        let push_gate = Arc::new(Gate::default());
        let forget_gate = Arc::new(Gate::default());
        let _cleanup = Cleanup(vec![push_gate.clone(), forget_gate.clone()]);
        let gate = push_gate.clone();
        *server.0.test_push_started.lock().unwrap() = Some(Arc::new(move || gate.hold()));
        let gate = forget_gate.clone();
        *server.0.test_forgotten.lock().unwrap() = Some(Arc::new(move || gate.hold()));
        let (first, old_server_conn) = connect(
            &server,
            &first_cfg,
            &hello(first_member),
            serving_key.public,
        )
        .await;
        let session = first.connection().session().clone();
        let batch = vec![guest_genesis.clone(), revoke];
        let pushed = tokio::spawn(async move {
            guest_revocation_runtime::push(&session, &batch, Duration::from_secs(5)).await
        });
        tokio::time::timeout(Duration::from_secs(2), push_gate.entered.notified())
            .await
            .unwrap();
        let copy = server.clone();
        let forgotten =
            tokio::task::spawn_blocking(move || copy.forget_guest_network(guest_network));
        tokio::time::timeout(Duration::from_secs(2), forget_gate.entered.notified())
            .await
            .unwrap();
        assert!(server.guest_networks().is_empty());
        assert!(old_server_conn.error().is_none());
        let (second, second_server_conn) = connect(
            &server,
            &second_cfg,
            &hello(second_member),
            serving_key.public,
        )
        .await;
        assert_eq!(server.guest_networks(), vec![guest_network]);
        push_gate.release();
        let result = tokio::time::timeout(Duration::from_secs(2), pushed)
            .await
            .unwrap()
            .unwrap();
        let Err(guest_revocation_runtime::Error::Io(error)) = result else {
            panic!("old push was not refused");
        };
        assert_eq!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<mux::ResetError>())
                .map(|reset| reset.code),
            Some(mux::CODE_REFUSED)
        );
        assert!(store.load(guest_network).unwrap().is_empty());
        forget_gate.release();
        forgotten.await.unwrap().unwrap();
        assert!(second_server_conn.error().is_none());
        second.connection().close();
        first.connection().close();
    }
}
