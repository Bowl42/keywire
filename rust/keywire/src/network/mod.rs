//! Direct-path network management for authenticated devices.
/// Extension service definitions.
pub mod extension;
mod guest_relays;
use crate::{
    compress::negotiation::Mode,
    connection::{self, Conn, HandshakeConfig},
    connection_stream::Stream,
    identity::Key,
    limits::{Limits, LimitsError},
    mux,
    noise::{self, CredentialRoster},
    path::{MAX_WIRE_MESSAGE, Path, WebSocketPath},
    roster::{
        state::{self, Role},
        store::{self, Roster},
    },
};
use futures_util::{StreamExt, stream::FuturesUnordered};
pub use guest_relays::{GuestRelayRetry, GuestRelayStatus};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Arc, Mutex, MutexGuard, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore, watch},
};

/// Configuration for a network using authenticated direct paths.
#[derive(Debug, Clone)]
pub struct Config {
    /// IK application, network identifier, local key, features and host secret.
    pub handshake: HandshakeConfig,
    /// Optional host-secret override; `None` uses the user cache default.
    pub host_secret: Option<Arc<crate::hostsecret::HostSecret>>,
    /// Signature namespace used by the network roster.
    pub domain: crate::identity::Domain,
    /// Persistent and synchronized membership roster.
    pub roster: Arc<Roster>,
    /// Connection limits and timeouts.
    pub limits: Limits,
    /// Outgoing stream compression policy.
    pub compression: Mode,
    /// Disable automatic connection attempts to owner nodes.
    pub passive: bool,
    /// Distinct extension services this device serves.
    pub extensions: Vec<extension::Extension>,
}
/// A network configuration, path, handshake, or stream error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Limits are invalid.
    #[error(transparent)]
    Limits(#[from] LimitsError),
    /// The configuration does not match the roster or local key.
    #[error("invalid network configuration")]
    Configuration,
    /// The network is closed.
    #[error("network closed")]
    Closed,
    /// The requested peer is this device itself.
    #[error("cannot connect to self")]
    SelfPeer,
    /// A shared connection attempt failed.
    #[error(transparent)]
    Shared(Arc<Error>),
    /// More than one owner claims the requested node identifier.
    #[error("node identifier is in conflict")]
    ConflictedNode,
    /// No connection currently reaches the requested device.
    #[error("peer unreachable")]
    Unreachable,
    /// Every direct attempt failed; the final attempt remains available as a source.
    #[error("peer unreachable: {0}")]
    UnreachableCause(#[source] Box<Error>),
    /// An extension declined attachment.
    #[error(transparent)]
    Attach(#[from] extension::AttachError),
    /// A peer is no longer admitted.
    #[error("peer not admitted")]
    NotAdmitted,
    /// The requested service is not a registered extension.
    #[error("extension service not registered")]
    NotExtension,
    /// The pending handshake limit has been reached.
    #[error("too many pending handshakes")]
    Busy,
    /// A path or socket failed.
    #[error("path: {0}")]
    Io(#[from] std::io::Error),
    /// WebSocket setup failed.
    #[error(transparent)]
    WebSocket(#[from] crate::path::WebSocketError),
    /// The device handshake failed.
    #[error(transparent)]
    Handshake(#[from] connection::Error),
    /// A multiplexed stream operation failed.
    #[error(transparent)]
    Session(#[from] mux::SessionError),
    /// A guest handshake or guest server operation failed.
    #[error(transparent)]
    Guest(#[from] crate::guest_server::Error),
    /// A guest connection operation failed.
    #[error(transparent)]
    GuestDial(#[from] crate::guest_connection::Error),
    /// A guest relay operation failed.
    #[error(transparent)]
    GuestRelay(#[from] crate::guest_relay::Error),
    /// A roster operation failed.
    #[error(transparent)]
    Roster(#[from] store::Error),
    /// A direct dial or upgrade timed out.
    #[error("dial timed out")]
    Timeout,
}

/// A currently admitted peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Authenticated Noise key.
    pub key: Key,
    /// Current role in the roster.
    pub role: Role,
    /// Current roster name.
    pub name: String,
    /// Stable node identifier for an owner, or zero for a member.
    pub node: crate::identity::NodeId,
    /// Whether a forwarding node carries this connection.
    pub forwarded: bool,
    /// Whether a relay carries this connection.
    pub relayed: bool,
}
fn roster_peer(roster: &state::State, key: Key, role: Role, name: &str) -> Peer {
    let node = if role == Role::Owner {
        roster
            .owners()
            .iter()
            .find(|owner| owner.noise_key == key)
            .map_or([0; 16], |owner| owner.node_id)
    } else {
        [0; 16]
    };
    Peer {
        key,
        role,
        name: name.to_owned(),
        node,
        forwarded: false,
        relayed: false,
    }
}
/// A peer that opened an application stream to this network.
#[derive(Debug, Clone)]
pub enum AcceptedPeer {
    /// An admitted member or owner.
    Member(Peer),
    /// A guest admitted by the attached guest server.
    Guest(crate::guest_server::GuestPeer),
}
/// How a connection reaches a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// The connection uses a direct path of its own.
    Direct,
    /// A future forwarding extension carries the connection.
    Forwarded,
    /// A future relay extension carries the connection.
    Relayed,
}
/// The path used for new streams and its measured latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    /// How the peer is reached.
    pub kind: PathKind,
    /// Forwarder or relay identifier, empty for a direct connection.
    pub via: String,
    /// Smoothed round-trip time, zero until measured.
    pub rtt: Duration,
}
/// A connected peer's current direct-path state.
#[derive(Debug, Clone)]
pub struct PeerState {
    /// The admitted device.
    pub peer: Peer,
    /// Path selected for new streams.
    pub path: PathInfo,
    /// Connection's last measured round-trip time.
    pub rtt: Duration,
    /// When the chosen connection was established.
    pub since: Instant,
}

// Match the HTTP server's bounded request-header read before refusing a
// request. Keep no request body or dynamically sized header buffer.
async fn refuse_busy(mut socket: TcpStream) -> std::io::Result<()> {
    const MAX_HEADER: usize = (1 << 20) + 4096;
    let mut buffer = [0_u8; 1024];
    let mut count = 0_usize;
    let mut tail = 0_u32;
    loop {
        let n = socket.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        for byte in &buffer[..n] {
            count += 1;
            if count > MAX_HEADER {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP request header too large",
                ));
            }
            tail = (tail << 8) | u32::from(*byte);
            if tail == u32::from_be_bytes(*b"\r\n\r\n") || tail & 0xffff == 0x0a0a {
                let response = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Length: 5\r\nConnection: close\r\n\r\nbusy\n";
                return socket.write_all(response).await;
            }
        }
    }
}
#[derive(Debug, Clone)]
struct Tracked {
    id: u64,
    conn: Conn,
    since: Instant,
    extensions: Arc<Mutex<ExtensionState>>,
    start_lock: Arc<tokio::sync::Mutex<()>>,
    suspect: Arc<AtomicBool>,
}
#[derive(Debug)]
struct ExtensionState {
    ended: bool,
    // 0: not announced, 1: Connected in progress, 2: announced, 3: ended.
    services: [u8; 256],
}
impl Tracked {
    fn silent(&self, after: Duration) -> bool {
        self.conn
            .peer()
            .is_some_and(|peer| peer.role == Role::Owner)
            && self.conn.silence() > after
    }
}
#[derive(Debug)]
struct Queued<T> {
    conn: u64,
    item: T,
}
#[derive(Debug)]
struct Inbox<T> {
    queues: BTreeMap<Key, VecDeque<Queued<T>>>,
    turns: VecDeque<Key>,
    total: usize,
}
impl<T> Default for Inbox<T> {
    fn default() -> Self {
        Self {
            queues: BTreeMap::new(),
            turns: VecDeque::new(),
            total: 0,
        }
    }
}
impl<T> Inbox<T> {
    fn push(&mut self, key: Key, conn: u64, item: T, per_peer: usize, max: usize) -> Result<(), T> {
        let count = self.queues.get(&key).map_or(0, VecDeque::len);
        if self.total >= max || count >= per_peer {
            return Err(item);
        }
        if count == 0 {
            self.turns.push_back(key);
        }
        self.queues
            .entry(key)
            .or_default()
            .push_back(Queued { conn, item });
        self.total += 1;
        Ok(())
    }
    fn pop(&mut self) -> Option<(Key, T)> {
        let key = self.turns.pop_front()?;
        let queue = self.queues.get_mut(&key)?;
        let entry = queue.pop_front()?;
        if queue.is_empty() {
            self.queues.remove(&key);
        } else {
            self.turns.push_back(key);
        }
        self.total -= 1;
        Some((key, entry.item))
    }
    fn remove(&mut self, key: Key, conn: Option<u64>) {
        if let Some(queue) = self.queues.get_mut(&key) {
            let before = queue.len();
            queue.retain(|entry| conn.is_some_and(|id| entry.conn != id));
            self.total -= before - queue.len();
            if queue.is_empty() {
                self.queues.remove(&key);
                self.turns.retain(|turn| *turn != key);
            }
        }
    }
    fn clear(&mut self) {
        self.queues.clear();
        self.turns.clear();
        self.total = 0;
    }
}
type DialResult = Option<Result<Conn, Arc<Error>>>;
#[derive(Debug, Default)]
struct State {
    closed: bool,
    next_id: u64,
    conns: BTreeMap<Key, VecDeque<Tracked>>,
    guest_dials: BTreeMap<u64, crate::guest_connection::GuestConn>,
    relay_carriers: BTreeMap<u64, Conn>,
    dialing: BTreeMap<Key, watch::Sender<DialResult>>,
    inbox: Inbox<Stream>,
}
#[derive(Debug)]
struct FeedState {
    digest: [u8; 32],
    feeds: Vec<Option<extension::RoleFeed>>,
}
#[derive(Debug, Default)]
struct ProbeWork {
    running: bool,
    pending: bool,
}
fn admissions_digest(snapshot: &state::State, now: i64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for owner in snapshot.owners() {
        hash.update(b"o");
        hash.update(owner.noise_key);
        hash.update([u8::from(owner.conflict)]);
    }
    for member in snapshot.members(now) {
        hash.update(b"m");
        hash.update(member.noise_key);
        hash.update(member.expires_ms.to_be_bytes());
        hash.update([u8::from(member.temporary)]);
    }
    hash.finalize().into()
}
#[derive(Debug)]
pub(crate) struct Inner {
    cfg: Config,
    guest_server: Mutex<Option<crate::guest_server::GuestServer>>,
    managed_guest_relays: Mutex<guest_relays::ManagedRelays>,
    state: Mutex<State>,
    ready: Notify,
    changed: Mutex<Option<watch::Sender<u64>>>,
    pending: Arc<Semaphore>,
    probes: Arc<Semaphore>,
    watcher: Mutex<Option<u64>>,
    checking: AtomicBool,
    probe_work: Mutex<ProbeWork>,
    probe_notify: Notify,
    scheduling: AtomicBool,
    watching: AtomicBool,
    reset_scheduler: AtomicBool,
    extension_gate: RwLock<()>,
    feeds: Mutex<FeedState>,
}
impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn changed(&self) {
        if let Some(changed) = self
            .changed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            changed.send_modify(|generation| *generation = generation.wrapping_add(1));
        }
    }
    fn update_feeds(&self, snapshot: &state::State, now: i64) {
        let mut feeds = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
        let digest = admissions_digest(snapshot, now);
        let changed = digest != feeds.digest;
        feeds.digest = digest;
        let role = snapshot
            .admit(&self.cfg.handshake.keypair.public, now)
            .map(|(role, _)| role);
        for feed in feeds.feeds.iter().flatten() {
            feed.set(role, changed);
        }
    }
    fn guest_changed(&self) {
        if let Ok(snapshot) = self.cfg.roster.snapshot() {
            let role = snapshot
                .admit(&self.cfg.handshake.keypair.public, now_ms())
                .map(|(role, _)| role);
            let feeds = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
            for feed in feeds.feeds.iter().flatten() {
                feed.set(role, true);
            }
        }
        self.changed();
    }
    fn end_feeds(&self) {
        let feeds = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
        for feed in feeds.feeds.iter().flatten() {
            feed.end();
        }
    }
    fn reconcile(&self) {
        let _gate = self
            .extension_gate
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = self.lock();
        let Ok(snapshot) = self.cfg.roster.snapshot() else {
            return;
        };
        let now = now_ms();
        if crate::guest::serving_node(&snapshot, &self.cfg.handshake.keypair.public).is_err() {
            for carrier in std::mem::take(&mut state.relay_carriers).into_values() {
                carrier.close();
            }
        }
        let removed: Vec<_> = state
            .conns
            .keys()
            .filter(|key| snapshot.admit(key, now).is_none())
            .copied()
            .collect();
        let mut ended = Vec::new();
        for key in removed {
            if let Some(conns) = state.conns.remove(&key) {
                for conn in conns {
                    conn.conn.close();
                    ended.push(conn);
                }
            }
            state.inbox.remove(key, None);
        }
        drop(state);
        drop(_gate);
        self.update_feeds(&snapshot, now);
        for conn in ended {
            self.notify_ended(conn);
        }
        self.ready.notify_waiters();
        self.changed();
    }
    fn remove(&self, key: Key, id: u64) {
        let mut state = self.lock();
        let tracked = state
            .conns
            .get(&key)
            .and_then(|cs| cs.iter().find(|c| c.id == id))
            .cloned();
        if let Some(conns) = state.conns.get_mut(&key) {
            conns.retain(|c| c.id != id);
            if conns.is_empty() {
                state.conns.remove(&key);
            }
        }
        state.inbox.remove(key, Some(id));
        drop(state);
        if let Some(tracked) = tracked {
            self.notify_ended(tracked);
        }
        self.changed();
    }
    fn notify_ended(&self, tracked: Tracked) {
        let callbacks = {
            let mut state = tracked.extensions.lock().unwrap_or_else(|e| e.into_inner());
            if state.ended {
                return;
            }
            state.ended = true;
            let mut callbacks = Vec::with_capacity(self.cfg.extensions.len());
            for extension in &self.cfg.extensions {
                let service = &mut state.services[usize::from(extension.service)];
                if *service == 2 {
                    *service = 3;
                    if let Some(callback) = &extension.ended {
                        callbacks.push(callback.clone());
                    }
                }
            }
            callbacks
        };
        for callback in callbacks {
            callback(tracked.conn.clone());
        }
    }
    async fn start_extensions(&self, id: u64) {
        let tracked = {
            let state = self.lock();
            if state.closed {
                return;
            }
            state
                .conns
                .values()
                .flat_map(|cs| cs.iter())
                .find(|c| c.id == id)
                .cloned()
        };
        let Some(tracked) = tracked else { return };
        let _start = tracked.start_lock.lock().await;
        for extension in &self.cfg.extensions {
            if self.extension_roles(id).is_err() {
                break;
            }
            let should_announce = {
                let mut state = tracked.extensions.lock().unwrap_or_else(|e| e.into_inner());
                let ended = state.ended;
                let slot = &mut state.services[usize::from(extension.service)];
                if ended || *slot != 0 {
                    false
                } else {
                    *slot = 1;
                    true
                }
            };
            if should_announce {
                if let Some(callback) = &extension.connected {
                    callback(tracked.conn.clone(), tracked.conn.is_dialer());
                }
                let ended = {
                    let mut state = tracked.extensions.lock().unwrap_or_else(|e| e.into_inner());
                    let ended = state.ended;
                    state.services[usize::from(extension.service)] = if ended { 3 } else { 2 };
                    ended
                };
                if ended && let Some(callback) = &extension.ended {
                    callback(tracked.conn.clone());
                }
            }
        }
    }
    pub(crate) fn extension_roles(&self, id: u64) -> Result<(Role, Role), Error> {
        let _gate = self
            .extension_gate
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let peer = {
            let state = self.lock();
            if state.closed {
                return Err(Error::Closed);
            }
            state
                .conns
                .values()
                .flat_map(|cs| cs.iter())
                .find(|c| c.id == id)
                .ok_or(Error::NotAdmitted)?
                .conn
                .peer_key()
        };
        let roster = self.cfg.roster.snapshot()?;
        let now = now_ms();
        let local = roster
            .admit(&self.cfg.handshake.keypair.public, now)
            .ok_or(Error::NotAdmitted)?
            .0;
        let remote = roster.admit(&peer, now).ok_or(Error::NotAdmitted)?.0;
        Ok((local, remote))
    }
    pub(crate) fn authorize_extension(&self, id: u64, service: u8) -> Result<(), Error> {
        if service < 16 || !self.cfg.extensions.iter().any(|e| e.service == service) {
            return Err(Error::NotExtension);
        }
        self.extension_roles(id)?;
        Ok(())
    }
    fn extension_connection(&self, id: u64) -> Option<Conn> {
        let _gate = self
            .extension_gate
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let conn = {
            let state = self.lock();
            if state.closed {
                return None;
            }
            state
                .conns
                .values()
                .flat_map(|cs| cs.iter())
                .find(|c| c.id == id)?
                .conn
                .clone()
        };
        let roster = self.cfg.roster.snapshot().ok()?;
        let now = now_ms();
        roster.admit(&self.cfg.handshake.keypair.public, now)?;
        roster.admit(&conn.peer_key(), now)?;
        Some(conn)
    }
    fn push(&self, key: Key, id: u64, stream: Stream) -> Option<Stream> {
        let mut state = self.lock();
        let valid = state
            .conns
            .get(&key)
            .is_some_and(|conns| conns.iter().any(|c| c.id == id));
        if state.closed || !valid {
            return Some(stream);
        }
        if let Err(stream) = state.inbox.push(
            key,
            id,
            stream,
            self.cfg.limits.accept_backlog,
            self.cfg.limits.accept_queue,
        ) {
            return Some(stream);
        }
        drop(state);
        self.ready.notify_one();
        None
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.end_feeds();
        if let Some(id) = self
            .watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = self.cfg.roster.unwatch(id);
        }
        for carrier in self
            .state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .relay_carriers
            .values()
        {
            carrier.close();
        }
        for guest in self
            .state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .guest_dials
            .values()
        {
            guest.connection().close();
        }
        for conns in self
            .state
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .conns
            .values()
        {
            for conn in conns {
                conn.conn.close();
            }
        }
    }
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
fn jitter_random() -> f64 {
    let mut bytes = [0; 8];
    if getrandom::fill(&mut bytes).is_err() {
        return 0.5;
    }
    (u64::from_be_bytes(bytes) >> 11) as f64 / ((1u64 << 53) as f64)
}
struct Admission {
    roster: Arc<Roster>,
}
impl CredentialRoster for Admission {
    fn admits(&self, key: &Key) -> bool {
        self.roster
            .snapshot()
            .ok()
            .is_some_and(|r| r.admit(key, now_ms()).is_some())
    }
    fn merge_credentials(
        &mut self,
        records: &[prost::bytes::Bytes],
    ) -> Result<(), noise::PayloadError> {
        if records.len() > state::MAX_CREDENTIALS
            || records
                .iter()
                .try_fold(0usize, |n, r| n.checked_add(r.len()))
                .is_none_or(|n| n > noise::MAX_MESSAGE)
        {
            return Err(noise::PayloadError);
        }
        let records: Vec<_> = records.iter().map(|r| r.to_vec()).collect();
        self.roster
            .apply(&records, now_ms())
            .map_err(|_| noise::PayloadError)?;
        Ok(())
    }
}

/// A bounded set of authenticated connections to a network's devices.
#[derive(Debug, Clone)]
pub struct Network(Arc<Inner>);
/// A node identifier resolved against the network's current roster.
///
/// Resolving on each operation allows a node's owner and endpoints to change
/// without leaving this handle bound to a stale device key.
#[derive(Debug, Clone)]
pub struct Node {
    network: Network,
    id: crate::identity::NodeId,
}
impl Node {
    /// The stable identifier of this owner node.
    pub fn id(&self) -> crate::identity::NodeId {
        self.id
    }
    fn resolve(&self) -> Result<Key, Error> {
        let roster = self.network.0.cfg.roster.snapshot()?;
        let owners = roster.owners();
        let owner = owners
            .iter()
            .find(|owner| owner.node_id == self.id)
            .ok_or(Error::NotAdmitted)?;
        if owner.noise_key == self.network.0.cfg.handshake.keypair.public {
            return Err(Error::SelfPeer);
        }
        if owner.conflict {
            return Err(Error::ConflictedNode);
        }
        Ok(owner.noise_key)
    }
    /// Return the current Noise key, refusing unknown, local, or conflicted nodes.
    pub fn key(&self) -> Result<Key, Error> {
        self.resolve()
    }
    /// Reuse an existing connection or race the node's direct endpoints.
    pub async fn connect(&self) -> Result<Conn, Error> {
        let key = self.resolve()?;
        self.network.connect(key).await
    }
    /// Open an application stream using the currently selected connection.
    pub async fn open_stream(&self, compressed: bool) -> Result<Stream, Error> {
        let key = self.resolve()?;
        self.network.open_stream(key, compressed).await
    }
}
/// A reserved incoming-handshake slot for an HTTP server's upgrade handler.
///
/// Obtain this before upgrading so an overloaded server can return HTTP 503.
/// Dropping the reservation releases the slot, including when an upgrade fails.
#[derive(Debug)]
pub struct AcceptPermit {
    network: Network,
    permit: tokio::sync::OwnedSemaphorePermit,
}
impl AcceptPermit {
    /// Authenticate an upgraded or otherwise established incoming path.
    pub async fn accept_path<P: Path + 'static>(self, path: P) -> Result<Conn, Error> {
        let Self { network, permit } = self;
        let result = network.accept_path_inner(path).await;
        drop(permit);
        result
    }
    /// Accept an IK message already read by a handshake dispatcher.
    ///
    /// The reservation remains held through admission and tracking. Other
    /// patterns can be handed to their own handlers before using this method.
    pub async fn accept_first<P: Path + 'static>(
        self,
        path: P,
        first: &connection::FirstMessage,
    ) -> Result<Conn, Error> {
        let Self { network, permit } = self;
        let result = network.accept_first_inner(path, first).await;
        drop(permit);
        result
    }
}
impl Network {
    /// Address an owner node by its stable identifier.
    ///
    /// Admission and conflicts are checked when the handle is used.
    pub fn node(&self, id: crate::identity::NodeId) -> Node {
        Node {
            network: self.clone(),
            id,
        }
    }
    /// Validate configuration and watch the supplied roster for changes.
    pub fn new(mut cfg: Config) -> Result<Self, Error> {
        cfg.limits = cfg.limits.normalized()?;
        if cfg.extensions.len() > 240 {
            return Err(Error::Configuration);
        }
        let mut claimed = [false; 256];
        for extension in &cfg.extensions {
            let slot = &mut claimed[usize::from(extension.service)];
            if extension.service < 16 || *slot {
                return Err(Error::Configuration);
            }
            *slot = true;
        }
        if cfg.limits.pending_handshakes > Semaphore::MAX_PERMITS
            || cfg
                .limits
                .peer_conns
                .checked_mul(state::MAX_OWNERS + state::MAX_MEMBERS)
                .is_none()
            || !cfg.handshake.keypair.valid()
        {
            return Err(Error::Configuration);
        }
        noise::prologue(
            noise::Pattern::Ik,
            &cfg.handshake.network,
            &cfg.handshake.app,
        )
        .map_err(|_| Error::Configuration)?;
        let snapshot = cfg.roster.snapshot()?;
        if snapshot.network_id() != cfg.handshake.network
            || snapshot.domain() != cfg.domain.as_str()
        {
            return Err(Error::Configuration);
        }
        let now = now_ms();
        let role = snapshot
            .admit(&cfg.handshake.keypair.public, now)
            .map(|(role, _)| role);
        let feeds = cfg
            .extensions
            .iter()
            .map(|e| e.attach.as_ref().map(|_| extension::RoleFeed::new(role)))
            .collect();
        let feed_state = FeedState {
            digest: admissions_digest(&snapshot, now),
            feeds,
        };
        cfg.handshake.timeout = cfg.limits.handshake_timeout;
        if cfg.host_secret.is_none() {
            cfg.host_secret = crate::hostsecret::HostSecret::user_default().map(Arc::new);
        }
        let (changed, _) = watch::channel(0);
        let inner = Arc::new(Inner {
            pending: Arc::new(Semaphore::new(cfg.limits.pending_handshakes)),
            probes: Arc::new(Semaphore::new(cfg.limits.pending_handshakes)),
            cfg,
            guest_server: Mutex::new(None),
            managed_guest_relays: Mutex::new(guest_relays::ManagedRelays::default()),
            state: Mutex::new(State::default()),
            ready: Notify::new(),
            changed: Mutex::new(Some(changed)),
            watcher: Mutex::new(None),
            checking: AtomicBool::new(false),
            probe_work: Mutex::new(ProbeWork::default()),
            probe_notify: Notify::new(),
            scheduling: AtomicBool::new(false),
            watching: AtomicBool::new(false),
            reset_scheduler: AtomicBool::new(false),
            extension_gate: RwLock::new(()),
            feeds: Mutex::new(feed_state),
        });
        let weak = Arc::downgrade(&inner);
        let token = inner.cfg.roster.watch(Arc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.reset_scheduler.store(true, Ordering::Release);
                inner.reconcile();
            }
        }))?;
        *inner.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(token);
        let network = Self(inner);
        let snapshot = network.0.cfg.roster.snapshot()?;
        network.0.update_feeds(&snapshot, now_ms());
        let feeds = network
            .0
            .feeds
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .feeds
            .clone();
        for (extension, feed) in network.0.cfg.extensions.iter().zip(feeds) {
            if let (Some(attach), Some(role)) = (&extension.attach, feed) {
                let attachment = extension::Attachment {
                    local_key: network.0.cfg.handshake.keypair.public,
                    role,
                };
                if let Err(error) = attach(attachment) {
                    network.close();
                    return Err(error.into());
                }
            }
        }
        network.start();
        Ok(network)
    }
    /// Attach a guest server for this network's identity and roster.
    /// Incoming guest handshakes are dispatched to it; the server exposes
    /// their connections and guest-specific lifecycle operations.
    pub fn attach_guest_server(
        &self,
        server: crate::guest_server::GuestServer,
    ) -> Result<(), Error> {
        if !server.matches(
            &self.0.cfg.handshake,
            &self.0.cfg.roster,
            &self.0.cfg.domain,
        ) {
            return Err(Error::Configuration);
        }
        let state = self.0.lock();
        if state.closed {
            return Err(Error::Closed);
        }
        let mut slot = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_some() || !server.guests().is_empty() {
            return Err(Error::Configuration);
        }
        let mut guest_extensions = Vec::new();
        for extension in self
            .0
            .cfg
            .extensions
            .iter()
            .filter(|extension| extension.guests)
        {
            let handler = extension.serve.clone();
            let mut guest =
                crate::guest_server::Extension::new(extension.service, move |_, conn, stream| {
                    handler(conn, stream)
                })
                .map_err(|_| Error::Configuration)?;
            if let Some(callback) = &extension.connected {
                let callback = callback.clone();
                guest = guest.on_connected(move |_, conn| callback(conn, false));
            }
            if let Some(callback) = &extension.ended {
                let callback = callback.clone();
                guest = guest.on_ended(move |_, conn| callback(conn));
            }
            guest_extensions.push(guest);
        }
        server.register_extensions(guest_extensions)?;
        let weak = Arc::downgrade(&self.0);
        server.set_event_hook(Arc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.guest_changed();
            }
        }))?;
        *slot = Some(server);
        Ok(())
    }
    /// Accepts an application stream from either a network peer or a guest.
    pub async fn accept_any_stream(&self) -> Result<(AcceptedPeer, Stream), Error> {
        let server = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match server {
            Some(server) => tokio::select! {
                result = self.accept_stream() => result.map(|(peer, stream)| (AcceptedPeer::Member(peer), stream)),
                result = server.accept_stream() => result.map(|(peer, stream)| (AcceptedPeer::Guest(peer), stream)).map_err(Error::from),
            },
            None => self
                .accept_stream()
                .await
                .map(|(peer, stream)| (AcceptedPeer::Member(peer), stream)),
        }
    }
    /// Accepts an application stream from an attached guest server.
    pub async fn accept_guest_stream(
        &self,
    ) -> Result<(crate::guest_server::GuestPeer, Stream), Error> {
        let server = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or(Error::Configuration)?;
        server.accept_stream().await.map_err(Error::from)
    }
    /// Returns the sorted networks whose guest revocations are tracked.
    pub fn guest_networks(&self) -> Vec<crate::identity::NetworkId> {
        self.0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|server| server.guest_networks())
            .unwrap_or_default()
    }
    /// Forgets a tracked guest network and closes its guest connections.
    pub fn forget_guest_network(&self, network: crate::identity::NetworkId) -> Result<(), Error> {
        let server = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(server) = server {
            server.forget_guest_network(network)?;
        }
        Ok(())
    }
    /// Closes guest connections admitted by a share.
    pub fn close_guests(&self, share: [u8; 16]) {
        let server = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(server) = server {
            server.close_guests(share);
        }
    }
    /// Verifies a statement against a tracked guest network's revocations.
    pub fn verify_guest_statement(
        &self,
        network: crate::identity::NetworkId,
        statement: &crate::statement::Statement,
        purpose: &str,
        proof: &[Vec<u8>],
        now_ms: i64,
    ) -> Result<state::Signatory, Error> {
        let server = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(server) = server {
            return server
                .verify_guest_statement(network, statement, purpose, proof, now_ms)
                .map_err(Error::from);
        }
        statement
            .check(&network, purpose, self.0.cfg.domain.as_str())
            .map_err(crate::guest::rosters::RosterError::Statement)
            .map_err(crate::guest_server::Error::from)?;
        Err(
            crate::guest_server::Error::Roster(crate::guest::rosters::RosterError::Untracked)
                .into(),
        )
    }
    /// Start automatic owner dialing on the current Tokio runtime.
    /// Calling this again is harmless; passive networks do not dial automatically.
    pub fn start(&self) {
        self.start_path_watch();
        if self.0.cfg.passive
            || tokio::runtime::Handle::try_current().is_err()
            || self.0.scheduling.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        let mut changes = self.watch();
        let local = self.0.cfg.handshake.keypair.public;
        tokio::spawn(async move {
            let mut scheduler = crate::peer_scheduler::Scheduler::new(local);
            let mut live = BTreeMap::new();
            let (tx, mut rx) = tokio::sync::mpsc::channel(crate::peer_scheduler::MAX_OWNERS);
            loop {
                let Some(inner) = weak.upgrade() else { break };
                let network = Network(inner);
                if network.is_closed() {
                    break;
                }
                if network.0.reset_scheduler.swap(false, Ordering::AcqRel) {
                    scheduler.reset_all();
                }
                let snapshot = match network.0.cfg.roster.snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(_) => break,
                };
                let owners: Vec<_> = snapshot
                    .owners()
                    .iter()
                    .filter(|owner| !owner.conflict)
                    .map(|owner| crate::peer_scheduler::Owner {
                        key: owner.noise_key,
                        endpoints: owner.endpoints.clone(),
                        live: network.primary(owner.noise_key).ok().flatten().is_some(),
                        indirect: false,
                        relays: Vec::new(),
                    })
                    .collect();
                let now = Instant::now();
                let random = jitter_random();
                let moved = owners
                    .iter()
                    .any(|owner| live.get(&owner.key).is_some_and(|was| *was != owner.live));
                for owner in &owners {
                    if live.get(&owner.key) == Some(&true) && !owner.live {
                        scheduler.closed(&owner.key, now, random);
                    }
                }
                if moved {
                    network.0.changed();
                }
                live = owners.iter().map(|owner| (owner.key, owner.live)).collect();
                if scheduler.update(&owners, now, random).is_err() {
                    break;
                }
                let (rounds, next) = scheduler.due(now);
                let next = now
                    .checked_add(network.0.cfg.limits.node_watch_interval)
                    .map(|watch| next.map_or(watch, |retry| retry.min(watch)))
                    .or(next);
                for round in rounds {
                    let network = network.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let success = network.connect(round.key).await.is_ok();
                        let _ = tx.send((round.key, success)).await;
                    });
                }
                drop(network);
                let timer = async {
                    match next {
                        Some(instant) => tokio::time::sleep_until(instant.into()).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    result = changes.changed() => if result.is_err() { break; },
                    result = rx.recv() => if let Some((key, success)) = result { scheduler.complete(&key, success, Instant::now(), jitter_random()); },
                    _ = timer => {},
                }
            }
        });
    }
    fn start_path_watch(&self) {
        if tokio::runtime::Handle::try_current().is_err()
            || self.0.watching.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        let interval = self.0.cfg.limits.node_watch_interval;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(inner) = weak.upgrade() else { break };
                let state = inner.lock();
                if state.closed {
                    break;
                }
                let mut moved = false;
                for conns in state.conns.values() {
                    for tracked in conns {
                        let suspect = tracked.silent(inner.cfg.limits.suspect_after);
                        moved |= tracked.suspect.swap(suspect, Ordering::AcqRel) != suspect;
                    }
                }
                drop(state);
                if moved {
                    inner.changed();
                }
            }
        });
    }
    /// The synchronized roster used for admission.
    pub fn roster(&self) -> &Arc<Roster> {
        &self.0.cfg.roster
    }
    fn is_closed(&self) -> bool {
        self.0.lock().closed
    }
    fn permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        self.0
            .pending
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)
    }
    /// Reserve an incoming-handshake slot before accepting a path.
    ///
    /// HTTP handlers can map [`Error::Busy`] to status 503, then upgrade and
    /// pass the resulting path to [`AcceptPermit::accept_path`].
    pub fn try_accept(&self) -> Result<AcceptPermit, Error> {
        self.start();
        Ok(AcceptPermit {
            network: self.clone(),
            permit: self.permit()?,
        })
    }
    fn peer(&self, key: Key) -> Result<Peer, Error> {
        let roster = self.0.cfg.roster.snapshot()?;
        let (role, name) = roster.admit(&key, now_ms()).ok_or(Error::NotAdmitted)?;
        Ok(roster_peer(&roster, key, role, name))
    }
    // A device absent from the roster cannot currently be reached. An
    // owner whose node ID is contested has a distinct, actionable refusal.
    fn require_dial_peer(&self, key: Key) -> Result<(), Error> {
        let roster = self.0.cfg.roster.snapshot()?;
        if roster
            .owners()
            .iter()
            .any(|owner| owner.noise_key == key && owner.conflict)
        {
            return Err(Error::ConflictedNode);
        }
        if roster.admit(&key, now_ms()).is_none() {
            return Err(Error::Unreachable);
        }
        Ok(())
    }
    fn mux_config(&self) -> Result<(mux::Config, watch::Sender<Option<u64>>), Error> {
        let mut config = self.0.cfg.limits.mux_config()?;
        let (ready, _) = watch::channel(None);
        if !self.0.cfg.extensions.is_empty() {
            let table = Arc::new(mux::ExtensionTable::new());
            for extension in &self.0.cfg.extensions {
                let weak = Arc::downgrade(&self.0);
                let ready = ready.clone();
                let handler = extension.serve.clone();
                table.register(extension.service, move |mut raw| {
                    let weak = weak.clone();
                    let mut ready = ready.subscribe();
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        let id = loop {
                            let current = *ready.borrow_and_update();
                            if let Some(id) = current { break id; }
                            tokio::select! {
                                _ = raw.ended() => return,
                                result = ready.changed() => if result.is_err() { let _ = raw.reset(mux::CODE_REFUSED); return; },
                            }
                        };
                        let Some(inner) = weak.upgrade() else { let _ = raw.reset(mux::CODE_REFUSED); return };
                        inner.start_extensions(id).await;
                        let conn = inner.extension_connection(id);
                        if let Some(conn) = conn {
                            let stream = conn.wrap_stream(raw);
                            handler(conn, stream).await;
                        } else { let _ = raw.reset(mux::CODE_REFUSED); }
                    });
                })?;
            }
            config.extensions = Some(table);
        }
        Ok((config, ready))
    }
    fn configure_peer_mux(&self, key: Key, config: &mut mux::Config) {
        if self.peer(key).is_ok_and(|peer| peer.role == Role::Owner) {
            config.keep_alive = config.keep_alive.min(self.0.cfg.limits.node_watch_interval);
        }
    }
    fn handshake_config<P: Path>(&self, path: &P) -> HandshakeConfig {
        let mut config = self.0.cfg.handshake.clone();
        if config.features != 0 && config.loopback.is_none() && path.loopback_view().is_some() {
            config.loopback = self
                .0
                .cfg
                .host_secret
                .as_ref()
                .and_then(|secret| secret.get());
        }
        config
    }
    /// Accept an incoming IK handshake on a message path.
    pub async fn accept_path<P: Path + 'static>(&self, path: P) -> Result<Conn, Error> {
        self.try_accept()?.accept_path(path).await
    }
    async fn accept_path_inner<P: Path + 'static>(&self, path: P) -> Result<Conn, Error> {
        let timeout = self.0.cfg.handshake.timeout;
        let first = tokio::select! {
            result = connection::read_first(&path, timeout) => result?,
            _ = self.wait_closed() => return Err(Error::Closed),
        };
        self.accept_first_inner(path, &first).await
    }
    async fn accept_first_inner<P: Path + 'static>(
        &self,
        path: P,
        first: &connection::FirstMessage,
    ) -> Result<Conn, Error> {
        self.accept_first_context(path, first, false).await
    }
    async fn accept_first_context<P: Path + 'static>(
        &self,
        path: P,
        first: &connection::FirstMessage,
        relayed: bool,
    ) -> Result<Conn, Error> {
        let handshake = self.handshake_config(&path);
        let remaining = handshake.timeout.saturating_sub(first.elapsed());
        if remaining.is_zero() {
            let _ = path.close().await;
            return Err(connection::Error::Timeout.into());
        }
        if first.pattern() == noise::Pattern::Guest {
            let server = self
                .0
                .guest_server
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(server) = server else {
                let _ = path.close().await;
                return Err(connection::Error::UnsupportedPattern.into());
            };
            return tokio::select! {
                result = tokio::time::timeout(remaining, server.accept_first(path, first.bytes())) => result.map_err(|_| connection::Error::Timeout)?.map(|(_, conn)| conn).map_err(Error::from),
                _ = self.wait_closed() => Err(Error::Closed),
            };
        }
        let mut admission = Admission {
            roster: self.0.cfg.roster.clone(),
        };
        let (mux_config, ready) = self.mux_config()?;
        let conn = tokio::select! {
            result = tokio::time::timeout(remaining, connection::accept_first_with(path, &handshake, &mut admission, first.bytes(), mux_config, |peer, config| self.configure_peer_mux(peer, config))) => result.map_err(|_| connection::Error::Timeout)??,
            _ = self.wait_closed() => return Err(Error::Closed),
        };
        self.track_context(conn, ready, relayed)
    }
    fn track_guest_dial(
        &self,
        mut conn: crate::guest_connection::GuestConn,
    ) -> Result<crate::guest_connection::GuestConn, Error> {
        conn.configure_compression(
            self.0.cfg.compression,
            self.0.cfg.limits.compression_memory,
            self.0.cfg.limits.compression_idle,
        );
        let mut state = self.0.lock();
        state
            .guest_dials
            .retain(|_, guest| guest.connection().error().is_none());
        if state.closed {
            conn.connection().close();
            return Err(Error::Closed);
        }
        if state.guest_dials.len() >= self.0.cfg.limits.guest_conns {
            conn.connection().close();
            return Err(Error::Busy);
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.guest_dials.insert(id, conn.clone());
        drop(state);
        let weak = Arc::downgrade(&self.0);
        let worker = conn.connection().clone();
        tokio::spawn(async move {
            let _ = worker.closed().await;
            if let Some(inner) = weak.upgrade() {
                inner.lock().guest_dials.remove(&id);
            }
        });
        Ok(conn)
    }

    /// Dials another network's node as a member guest over an established path.
    /// An absent share creates an invite-only connection.
    pub async fn dial_guest_path<P: Path + 'static>(
        &self,
        path: P,
        serving: crate::identity::NetworkId,
        node: Key,
        share: Option<&[u8]>,
    ) -> Result<crate::guest_connection::GuestConn, Error> {
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let encoded = share.filter(|share| !share.is_empty());
        let wire = if let Some(encoded) = encoded {
            crate::guest::verify_token(encoded, serving, now_ms(), &self.0.cfg.domain)
                .map_err(|_| crate::guest_connection::Error::Refused)?;
            Some(
                crate::proto::decode(encoded)
                    .map_err(|_| crate::guest_connection::Error::Refused)?,
            )
        } else {
            None
        };
        let mut handshake = self.0.cfg.handshake.clone();
        handshake.network = serving;
        let options = crate::guest_connection::NetworkDial {
            handshake: &handshake,
            node,
            roster: self.0.cfg.roster.clone(),
            share: wire.as_ref(),
            domain: &self.0.cfg.domain,
            now_ms: now_ms(),
            revocation_timeout: Duration::ZERO,
            revocation_debounce: Duration::ZERO,
            mux: self.0.cfg.limits.mux_config()?,
        };
        let guest = tokio::select! {
            result = crate::guest_connection::dial_network_path(path, options) => result?,
            _ = self.wait_closed() => return Err(Error::Closed),
        };
        self.track_guest_dial(guest)
    }

    /// Dials a network guest over a direct WebSocket endpoint.
    pub async fn dial_guest_endpoint(
        &self,
        url: &str,
        serving: crate::identity::NetworkId,
        node: Key,
        share: Option<&[u8]>,
    ) -> Result<crate::guest_connection::GuestConn, Error> {
        if !crate::urls::endpoint(url) {
            return Err(Error::Configuration);
        }
        if let Some(encoded) = share.filter(|share| !share.is_empty()) {
            let token = crate::guest::verify_token(encoded, serving, now_ms(), &self.0.cfg.domain)
                .map_err(|_| crate::guest_connection::Error::Refused)?;
            if token.payload.kind != 2
                || token.node_key != node
                || token.payload.anonymous
                || token.payload.grantee.as_ref() != self.0.cfg.handshake.network
            {
                return Err(crate::guest_connection::Error::Refused.into());
            }
        }
        tokio::select! {
            result = tokio::time::timeout(self.0.cfg.limits.handshake_timeout, async {
                let path = WebSocketPath::dial(url, MAX_WIRE_MESSAGE).await?;
                self.dial_guest_path(path, serving, node, share).await
            }) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }

    /// Registers this owner at a relay over an established path and accepts
    /// forwarded member and guest handshakes on its service 3 streams.
    pub async fn register_guest_relay_path<P: Path + 'static>(
        &self,
        path: P,
    ) -> Result<Conn, Error> {
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let snapshot = self.0.cfg.roster.snapshot()?;
        if crate::guest::serving_node(&snapshot, &self.0.cfg.handshake.keypair.public).is_err() {
            let _ = path.close().await;
            return Err(Error::NotAdmitted);
        }
        let records = snapshot.credentials(&self.0.cfg.handshake.keypair.public, now_ms());
        let slots = Arc::new(Semaphore::new(32));
        let (carrier_done, _) = watch::channel(false);
        let weak_network = Arc::downgrade(&self.0);
        let done_for_handler = carrier_done.clone();
        let handler = move |mut stream: mux::Stream| {
            let Some(inner) = weak_network.upgrade() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let network = Network(inner);
            let is_owner = network
                .0
                .cfg
                .roster
                .snapshot()
                .ok()
                .and_then(|snapshot| {
                    crate::guest::serving_node(&snapshot, &network.0.cfg.handshake.keypair.public)
                        .ok()
                })
                .is_some();
            if !is_owner {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            }
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let Ok(permit) = network.try_accept() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let mut carrier_done = done_for_handler.subscribe();
            tokio::spawn(async move {
                let _slot = slot;
                let path = crate::path::FramedStream::from_mux(stream);
                let first =
                    match connection::read_first(&path, network.0.cfg.limits.handshake_timeout)
                        .await
                    {
                        Ok(first) => first,
                        Err(_) => return,
                    };
                let result = if first.pattern() == noise::Pattern::Guest {
                    let server = network
                        .0
                        .guest_server
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let remaining = network
                        .0
                        .cfg
                        .limits
                        .handshake_timeout
                        .saturating_sub(first.elapsed());
                    let result = match server {
                        Some(server) => tokio::time::timeout(
                            remaining,
                            server.accept_relayed_first(path, first.bytes()),
                        )
                        .await
                        .map_err(|_| Error::Timeout)
                        .and_then(|result| result.map(|(_, conn)| conn).map_err(Error::from)),
                        None => {
                            let _ = path.close().await;
                            Err(Error::Configuration)
                        }
                    };
                    drop(permit);
                    result
                } else {
                    let result = network.accept_first_context(path, &first, true).await;
                    drop(permit);
                    result
                };
                let Ok(conn) = result else {
                    return;
                };
                drop(network);
                if *carrier_done.borrow() {
                    conn.close();
                    return;
                }
                tokio::select! {
                    _ = conn.closed() => {},
                    _ = carrier_done.changed() => conn.close(),
                }
            });
        };
        let carrier = tokio::select! {
            result = crate::guest_relay::register_owner_path(path, &self.0.cfg.handshake, &records, self.0.cfg.limits.mux_config()?, handler) => result?,
            _ = self.wait_closed() => return Err(Error::Closed),
        };
        let mut state = self.0.lock();
        state
            .relay_carriers
            .retain(|_, conn| conn.error().is_none());
        if state.closed {
            carrier.close();
            return Err(Error::Closed);
        }
        let owner = self
            .0
            .cfg
            .roster
            .snapshot()
            .ok()
            .and_then(|snapshot| {
                crate::guest::serving_node(&snapshot, &self.0.cfg.handshake.keypair.public).ok()
            })
            .is_some();
        if !owner {
            carrier.close();
            return Err(Error::NotAdmitted);
        }
        if state.relay_carriers.len() >= 66 {
            carrier.close();
            return Err(Error::Busy);
        }
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        state.relay_carriers.insert(id, carrier.clone());
        drop(state);
        let weak = Arc::downgrade(&self.0);
        let worker = carrier.clone();
        tokio::spawn(async move {
            let _ = worker.closed().await;
            carrier_done.send_replace(true);
            if let Some(inner) = weak.upgrade() {
                inner.lock().relay_carriers.remove(&id);
            }
        });
        Ok(carrier)
    }

    /// Registers this owner with a relay WebSocket endpoint.
    pub async fn register_guest_relay_endpoint(&self, url: &str) -> Result<Conn, Error> {
        if !crate::urls::endpoint(url) {
            return Err(Error::Configuration);
        }
        let url = crate::urls::relay_network_url(url, &self.0.cfg.handshake.network)
            .ok_or(Error::Configuration)?;
        tokio::select! {
            result = tokio::time::timeout(self.0.cfg.limits.handshake_timeout, async {
                let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await?;
                self.register_guest_relay_path(path).await
            }) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }

    /// Dials a network guest through an established relay path.
    pub async fn dial_guest_relay_path<P: Path + 'static>(
        &self,
        path: P,
        serving: crate::identity::NetworkId,
        node: Key,
        token: &[u8],
        invite_key: Option<&crate::identity::Signer>,
    ) -> Result<crate::guest_connection::GuestConn, Error> {
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let verified = crate::guest::verify_token(token, serving, now_ms(), &self.0.cfg.domain)
            .map_err(|_| Error::Configuration)?;
        let roster = self.0.cfg.roster.snapshot()?;
        let hello = crate::guest::make_hello(
            self.0.cfg.handshake.keypair.public,
            Some(&roster),
            None,
            self.0.cfg.handshake.features,
            now_ms(),
        )
        .map_err(|_| Error::Configuration)?;
        let mut handshake = self.0.cfg.handshake.clone();
        handshake.network = serving;
        let options = crate::guest_relay::Dial {
            handshake: &handshake,
            node,
            hello: &hello,
            token,
            invite_key,
            domain: &self.0.cfg.domain,
            now_ms: now_ms(),
            mux: self.0.cfg.limits.mux_config()?,
        };
        let guest = tokio::select! {
            result = crate::guest_relay::dial_path(path, options) => result?,
            _ = self.wait_closed() => return Err(Error::Closed),
        };
        if verified.payload.kind == 2 {
            match guest.start_revocations(
                self.0.cfg.roster.clone(),
                crate::guest::REVOCATION_TIMEOUT,
                crate::guest::REVOCATION_DEBOUNCE,
            ) {
                Ok(worker) => drop(worker),
                Err(error) => {
                    guest.connection().close();
                    return Err(error.into());
                }
            }
        }
        self.track_guest_dial(guest)
    }

    /// Dials a network guest through a relay WebSocket endpoint.
    pub async fn dial_guest_relay_endpoint(
        &self,
        url: &str,
        serving: crate::identity::NetworkId,
        node: Key,
        token: &[u8],
        invite_key: Option<&crate::identity::Signer>,
    ) -> Result<crate::guest_connection::GuestConn, Error> {
        if !crate::urls::endpoint(url) {
            return Err(Error::Configuration);
        }
        let verified = crate::guest::verify_token(token, serving, now_ms(), &self.0.cfg.domain)
            .map_err(|_| crate::guest_relay::Error::Refused)?;
        let valid = verified.node_key == node
            && match verified.payload.kind {
                1 => invite_key
                    .is_some_and(|key| verified.payload.invite_key.as_ref() == key.public()),
                2 => {
                    invite_key.is_none()
                        && !verified.payload.anonymous
                        && verified.payload.grantee.as_ref() == self.0.cfg.handshake.network
                }
                _ => false,
            };
        if !valid {
            return Err(crate::guest_relay::Error::Refused.into());
        }
        let url = crate::urls::relay_network_url(url, &serving).ok_or(Error::Configuration)?;
        tokio::select! {
            result = tokio::time::timeout(self.0.cfg.limits.handshake_timeout, async {
                let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await?;
                self.dial_guest_relay_path(path, serving, node, token, invite_key).await
            }) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }

    /// Dial an admitted peer over an established path.
    pub async fn dial_path<P: Path + 'static>(&self, path: P, key: Key) -> Result<Conn, Error> {
        self.start();
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if key == self.0.cfg.handshake.keypair.public {
            return Err(Error::SelfPeer);
        }
        tokio::select! {
            result = self.dial_path_inner(path, key) => result,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }
    async fn dial_path_inner<P: Path + 'static>(&self, path: P, key: Key) -> Result<Conn, Error> {
        self.peer(key)?;
        let snapshot = self.0.cfg.roster.snapshot()?;
        let records = snapshot.credentials(&self.0.cfg.handshake.keypair.public, now_ms());
        let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let handshake = self.handshake_config(&path);
        let (mut mux_config, ready) = self.mux_config()?;
        self.configure_peer_mux(key, &mut mux_config);
        let conn = connection::dial(path, &handshake, key, &refs, mux_config).await?;
        self.track(conn, ready)
    }
    /// Dial an admitted peer's direct WebSocket endpoint.
    pub async fn dial_endpoint(&self, url: &str, key: Key) -> Result<Conn, Error> {
        self.start();
        if key == self.0.cfg.handshake.keypair.public {
            return Err(Error::SelfPeer);
        }
        if !crate::urls::endpoint(url) {
            return Err(Error::Configuration);
        }
        if self.is_closed() {
            return Err(Error::Closed);
        }
        tokio::select! {
            result = tokio::time::timeout(self.0.cfg.limits.handshake_timeout, async {
                let path = WebSocketPath::dial(url, MAX_WIRE_MESSAGE).await?;
                self.dial_path_inner(path, key).await
            }) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }
    fn start_admission_checks(&self) {
        if self.0.checking.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        let interval = self.0.cfg.limits.admission_check;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(inner) = weak.upgrade() else { break };
                if inner.lock().closed {
                    break;
                }
                inner.reconcile();
            }
        });
    }
    fn track(&self, conn: Conn, ready: watch::Sender<Option<u64>>) -> Result<Conn, Error> {
        self.track_context(conn, ready, false)
    }
    fn track_context(
        &self,
        mut conn: Conn,
        ready: watch::Sender<Option<u64>>,
        relayed: bool,
    ) -> Result<Conn, Error> {
        self.start_admission_checks();
        let key = conn.peer_key();
        conn.configure_compression(
            self.0.cfg.compression,
            self.0.cfg.limits.compression_memory,
            self.0.cfg.limits.compression_idle,
        );
        let mut state = self.0.lock();
        let mut peer = match self.peer(key) {
            Ok(peer) => peer,
            Err(err) => {
                conn.close();
                return Err(err);
            }
        };
        if state.closed {
            conn.close();
            return Err(Error::Closed);
        }
        peer.forwarded = relayed;
        peer.relayed = relayed;
        let id = state.next_id;
        state.next_id = state.next_id.wrapping_add(1);
        conn.attach_network(Arc::downgrade(&self.0), id, peer);
        let conns = state.conns.entry(key).or_default();
        let evicted = if conns.len() >= self.0.cfg.limits.peer_conns {
            conns.pop_front()
        } else {
            None
        };
        if let Some(old) = &evicted {
            old.conn.close();
        }
        conns.push_back(Tracked {
            id,
            conn: conn.clone(),
            since: Instant::now(),
            extensions: Arc::new(Mutex::new(ExtensionState {
                ended: false,
                services: [0; 256],
            })),
            start_lock: Arc::new(tokio::sync::Mutex::new(())),
            suspect: Arc::new(AtomicBool::new(false)),
        });
        drop(state);
        if let Some(old) = evicted {
            self.0.notify_ended(old);
        }
        let weak_for_ready = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            if let Some(inner) = weak_for_ready.upgrade() {
                inner.start_extensions(id).await;
            }
            ready.send_replace(Some(id));
        });
        let weak = Arc::downgrade(&self.0);
        let worker = conn.clone();
        tokio::spawn(async move {
            let mut saw_goaway = false;
            loop {
                tokio::select! {
                    result = worker.accept_stream() => {
                        let Ok(stream) = result else { break };
                        match weak.upgrade() {
                            Some(inner) => {
                                if let Some(stream) = inner.push(key, id, stream) {
                                    let _ = stream.reset(mux::CODE_REFUSED).await;
                                }
                            }
                            None => {
                                let _ = stream.reset(mux::CODE_CANCEL).await;
                                break;
                            }
                        }
                    }
                    result = worker.session().peer_goaway(), if !saw_goaway => {
                        saw_goaway = true;
                        if result.is_ok() {
                            if let Some(inner) = weak.upgrade() {
                                inner.changed();
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
            if let Some(inner) = weak.upgrade() {
                inner.remove(key, id);
            }
        });
        self.0.changed();
        self.probe_peer(key, id);
        Ok(conn)
    }
    fn probe_peer(&self, key: Key, newest: u64) {
        let Ok(permit) = self.0.probes.clone().try_acquire_owned() else {
            return;
        };
        let older: Vec<_> = {
            let state = self.0.lock();
            state
                .conns
                .get(&key)
                .into_iter()
                .flatten()
                .filter(|c| c.id < newest)
                .cloned()
                .collect()
        };
        if older.is_empty() {
            self.retire(key, newest);
            return;
        }
        let weak = Arc::downgrade(&self.0);
        let timeout = self.0.cfg.limits.probe_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let probes = FuturesUnordered::new();
            for tracked in older {
                probes.push(async move {
                    let _ = tracked.conn.probe(timeout).await;
                });
            }
            futures_util::pin_mut!(probes);
            while probes.next().await.is_some() {}
            if let Some(inner) = weak.upgrade() {
                Network(inner).retire(key, newest);
            }
        });
    }
    fn retire(&self, key: Key, newest: u64) {
        let Ok(snapshot) = self.0.cfg.roster.snapshot() else {
            return;
        };
        let now = now_ms();
        let local_owner = snapshot
            .admit(&self.0.cfg.handshake.keypair.public, now)
            .is_some_and(|(role, _)| role == Role::Owner);
        let state = self.0.lock();
        let Some(conns) = state.conns.get(&key) else {
            return;
        };
        let shared = local_owner
            && conns
                .iter()
                .find(|conn| conn.id == newest)
                .and_then(|conn| conn.conn.peer())
                .is_some_and(|peer| peer.role == Role::Owner);
        let live: Vec<_> = conns
            .iter()
            .filter(|c| c.conn.session().error().is_none())
            .cloned()
            .collect();
        drop(state);
        let eligible: Vec<_> = live
            .iter()
            .filter(|c| !c.conn.session().going_away())
            .collect();
        let best = eligible
            .iter()
            .copied()
            .filter(|c| !c.silent(self.0.cfg.limits.suspect_after))
            .max_by_key(|c| c.conn.handshake_hash())
            .or_else(|| {
                eligible
                    .iter()
                    .copied()
                    .max_by_key(|c| c.conn.handshake_hash())
            });
        let Some(best) = best else { return };
        let retiring: Vec<_> = eligible
            .iter()
            .copied()
            .filter(|c| c.id != best.id && (shared || c.conn.is_dialer()))
            .collect();
        let busy = live
            .iter()
            .filter(|c| {
                (shared || c.conn.is_dialer())
                    && c.conn.session().going_away()
                    && c.conn.session().stream_count() > 0
            })
            .count()
            + retiring
                .iter()
                .filter(|c| c.conn.session().stream_count() > 0)
                .count();
        if best.id == newest && busy > 2 && (shared || best.conn.is_dialer()) {
            best.conn.close();
        } else {
            for conn in retiring {
                conn.conn.session().go_away();
            }
        }
        self.0.changed();
    }
    /// Receive an application stream, serving peers in round-robin order.
    pub async fn accept_stream(&self) -> Result<(Peer, Stream), Error> {
        loop {
            let notified = self.0.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let found = {
                let mut state = self.0.lock();
                if state.closed {
                    return Err(Error::Closed);
                }
                state.inbox.pop()
            };
            if let Some((_key, stream)) = found {
                if let Some(peer) = stream.peer().cloned() {
                    return Ok((peer, stream));
                }
                let _ = stream.reset(mux::CODE_REFUSED).await;
                continue;
            }
            notified.await;
        }
    }
    async fn wait_closed(&self) {
        let mut changes = self.watch();
        loop {
            if self.is_closed() {
                return;
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    }
    async fn connect(&self, key: Key) -> Result<Conn, Error> {
        if key == self.0.cfg.handshake.keypair.public {
            return Err(Error::SelfPeer);
        }
        if self.is_closed() {
            return Err(Error::Closed);
        }
        self.require_dial_peer(key)?;
        let mut result = {
            let mut state = self.0.lock();
            if state.closed {
                return Err(Error::Closed);
            }
            if let Some(conn) = state
                .conns
                .get(&key)
                .and_then(|cs| {
                    cs.iter().rev().find(|c| {
                        c.conn.session().error().is_none()
                            && !c.conn.session().going_away()
                            && !c.silent(self.0.cfg.limits.suspect_after)
                    })
                })
                .map(|c| c.conn.clone())
            {
                return Ok(conn);
            }
            if let Some(sender) = state.dialing.get(&key) {
                sender.subscribe()
            } else {
                if state.dialing.len() >= state::MAX_OWNERS + state::MAX_MEMBERS {
                    return Err(Error::Busy);
                }
                let (sender, receiver) = watch::channel(None);
                state.dialing.insert(key, sender.clone());
                let network = self.clone();
                tokio::spawn(async move {
                    let result = tokio::select! {
                        result = network.dial_owner(key) => result.map_err(Arc::new),
                        _ = network.wait_closed() => Err(Arc::new(Error::Closed)),
                    };
                    network.0.lock().dialing.remove(&key);
                    sender.send_replace(Some(result));
                });
                receiver
            }
        };
        loop {
            let current = result.borrow_and_update().clone();
            if let Some(result) = current {
                return result.map_err(Error::Shared);
            }
            result.changed().await.map_err(|_| Error::Closed)?;
        }
    }
    fn primary(&self, key: Key) -> Result<Option<Conn>, Error> {
        let state = self.0.lock();
        if state.closed {
            return Err(Error::Closed);
        }
        Ok(state
            .conns
            .get(&key)
            .and_then(|cs| {
                cs.iter().rev().find(|c| {
                    c.conn.session().error().is_none()
                        && !c.conn.session().going_away()
                        && !c.silent(self.0.cfg.limits.suspect_after)
                })
            })
            .map(|c| c.conn.clone()))
    }
    async fn dial_owner(&self, key: Key) -> Result<Conn, Error> {
        let snapshot = self.0.cfg.roster.snapshot()?;
        let endpoints = snapshot
            .owners()
            .iter()
            .find(|owner| owner.noise_key == key && !owner.conflict)
            .map(|owner| owner.endpoints.clone())
            .ok_or(Error::Unreachable)?;
        if endpoints.is_empty() {
            return Err(Error::Unreachable);
        }
        // Each completed handshake must be allowed to register its connection,
        // even when another endpoint wins the race at the same time.
        let (cancel, _) = tokio::sync::watch::channel(false);
        let (results, mut received) = tokio::sync::mpsc::channel(endpoints.len());
        for endpoint in endpoints {
            let network = self.clone();
            let mut cancelled = cancel.subscribe();
            let results = results.clone();
            tokio::spawn(async move {
                let attempt = tokio::time::timeout(
                    network.0.cfg.limits.direct_attempt,
                    network.dial_endpoint(&endpoint, key),
                );
                tokio::select! {
                    biased;
                    result = attempt => {
                        let result = result.unwrap_or(Err(Error::Timeout));
                        let _ = results.try_send(result);
                    }
                    _ = cancelled.changed() => {}
                }
            });
        }
        drop(results);
        let mut last = None;
        while let Some(result) = received.recv().await {
            match result {
                Ok(conn) => {
                    cancel.send_replace(true);
                    return Ok(conn);
                }
                Err(error) => last = Some(error),
            }
        }
        Err(match last {
            Some(error) => Error::UnreachableCause(Box::new(error)),
            None => Error::Unreachable,
        })
    }
    /// Open a stream to an admitted peer, racing its direct endpoints when needed.
    pub async fn open_stream(&self, key: Key, compressed: bool) -> Result<Stream, Error> {
        if key == self.0.cfg.handshake.keypair.public {
            return Err(Error::SelfPeer);
        }
        if self.is_closed() {
            return Err(Error::Closed);
        }
        for _ in 0..3 {
            let conn = match self.primary(key)? {
                Some(conn) => conn,
                None => self.connect(key).await?,
            };
            match conn.open_stream_with_compression(compressed).await {
                Ok(stream) => return Ok(stream),
                Err(
                    mux::SessionError::GoingAway
                    | mux::SessionError::Closed
                    | mux::SessionError::Drained,
                ) => continue,
                Err(error) if conn.session().error().is_some() => {
                    let _ = error;
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::Unreachable)
    }
    /// Return local and remote roles when both devices are currently admitted.
    pub fn admitted(&self, key: Key) -> Result<(Role, Role), Error> {
        let roster = self.0.cfg.roster.snapshot()?;
        let now = now_ms();
        let local = roster
            .admit(&self.0.cfg.handshake.keypair.public, now)
            .ok_or(Error::NotAdmitted)?
            .0;
        let remote = roster.admit(&key, now).ok_or(Error::NotAdmitted)?.0;
        Ok((local, remote))
    }
    /// Open a registered extension service to an admitted device.
    pub async fn open_extension_stream(
        &self,
        key: Key,
        service: u8,
        compressed: bool,
    ) -> Result<Stream, Error> {
        if service < 16 || !self.0.cfg.extensions.iter().any(|e| e.service == service) {
            return Err(Error::NotExtension);
        }
        if key == self.0.cfg.handshake.keypair.public {
            return Err(Error::SelfPeer);
        }
        if self.is_closed() {
            return Err(Error::Closed);
        }
        for _ in 0..3 {
            let conn = match self.primary(key)? {
                Some(conn) => conn,
                None => self.connect(key).await?,
            };
            match conn.open_extension_stream(service, compressed).await {
                Ok(stream) => return Ok(stream),
                Err(Error::Session(
                    mux::SessionError::GoingAway
                    | mux::SessionError::Closed
                    | mux::SessionError::Drained,
                )) => continue,
                Err(Error::Session(_)) if conn.session().error().is_some() => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Unreachable)
    }
    /// Report whether a peer has a live connection.
    pub fn connected(&self, key: Key) -> bool {
        let state = self.0.lock();
        !state.closed
            && state
                .conns
                .get(&key)
                .is_some_and(|cs| cs.iter().any(|c| c.conn.session().error().is_none()))
    }
    /// Return the direct path currently selected for new streams, if any.
    pub fn path(&self, key: Key) -> Option<PathInfo> {
        let conn = self.primary(key).ok().flatten()?;
        Some(PathInfo {
            kind: if conn.peer().is_some_and(|peer| peer.relayed) {
                PathKind::Relayed
            } else {
                PathKind::Direct
            },
            via: String::new(),
            rtt: conn.rtt(),
        })
    }
    /// Return connected admitted peers ordered by Noise key.
    pub fn peers(&self) -> Vec<PeerState> {
        let state = self.0.lock();
        state
            .conns
            .values()
            .filter_map(|cs| {
                let conn = cs.iter().rev().find(|c| {
                    c.conn.session().error().is_none()
                        && !c.conn.session().going_away()
                        && !c.silent(self.0.cfg.limits.suspect_after)
                })?;
                Some(PeerState {
                    peer: conn.conn.peer()?.clone(),
                    path: PathInfo {
                        kind: if conn.conn.peer().is_some_and(|peer| peer.relayed) {
                            PathKind::Relayed
                        } else {
                            PathKind::Direct
                        },
                        via: String::new(),
                        rtt: conn.conn.rtt(),
                    },
                    rtt: conn.conn.rtt(),
                    since: conn.since,
                })
            })
            .collect()
    }
    /// Subscribe to coalesced connection or roster change notifications.
    /// The channel closes when the network closes.
    pub fn watch(&self) -> watch::Receiver<u64> {
        let changed = self.0.changed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = changed.as_ref() {
            sender.subscribe()
        } else {
            let (sender, receiver) = watch::channel(0);
            drop(sender);
            receiver
        }
    }
    /// Retry direct paths and probe existing connections after a network change.
    ///
    /// Overlapping calls share in-flight probes; newly added connections are
    /// also checked. An unanswered probe closes its session at the timeout.
    pub fn network_changed(&self) {
        self.0
            .managed_guest_relays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .wake();
        self.0.reset_scheduler.store(true, Ordering::Release);
        self.0.changed();
        self.start();
        if self.is_closed() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        {
            let mut work = self.0.probe_work.lock().unwrap_or_else(|e| e.into_inner());
            work.pending = true;
            if work.running {
                self.0.probe_notify.notify_one();
                return;
            }
            work.running = true;
        }
        let network = self.clone();
        tokio::spawn(async move {
            let mut probes = FuturesUnordered::new();
            let mut active = BTreeSet::new();
            let max_probes =
                network.0.cfg.limits.peer_conns * (state::MAX_OWNERS + state::MAX_MEMBERS);
            loop {
                let refresh = {
                    let mut work = network
                        .0
                        .probe_work
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut work.pending)
                };
                if refresh {
                    let conns: Vec<_> =
                        network.0.lock().conns.values().flatten().cloned().collect();
                    for tracked in conns {
                        if active.contains(&tracked.id) {
                            continue;
                        }
                        if active.len() == max_probes {
                            network
                                .0
                                .probe_work
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .pending = true;
                            break;
                        }
                        active.insert(tracked.id);
                        let timeout = network.0.cfg.limits.probe_timeout;
                        probes.push(async move {
                            let _ = tracked.conn.probe(timeout).await;
                            tracked.id
                        });
                    }
                }
                if probes.is_empty() {
                    let mut work = network
                        .0
                        .probe_work
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if work.pending {
                        continue;
                    }
                    work.running = false;
                    break;
                }
                tokio::select! {
                    result = probes.next() => if let Some(id) = result { active.remove(&id); },
                    _ = network.0.probe_notify.notified() => {},
                    _ = network.wait_closed() => {
                        let mut work = network.0.probe_work.lock().unwrap_or_else(|e| e.into_inner());
                        work.running = false;
                        work.pending = false;
                        break;
                    },
                }
            }
            network.0.changed();
        });
    }
    /// Serve direct WebSocket connections on an already-bound listener.
    pub async fn listen(&self, listener: TcpListener) -> Result<(), Error> {
        self.start();
        let mut changed = self.watch();
        // Refusal writes must not create an unbounded number of waiting tasks.
        let refusals = Arc::new(Semaphore::new(self.0.cfg.limits.pending_handshakes));
        loop {
            if self.is_closed() {
                return Ok(());
            }
            tokio::select! {
                _ = changed.changed() => continue,
                result = listener.accept() => {
                    let (socket, _) = result?;
                    let network = self.clone();
                    let permit = match self.permit() {
                        Ok(permit) => permit,
                        Err(Error::Busy) => {
                            if let Ok(refusal) = refusals.clone().try_acquire_owned() {
                                tokio::spawn(async move {
                                    tokio::select! {
                                        _ = tokio::time::timeout(network.0.cfg.limits.handshake_timeout, refuse_busy(socket)) => {},
                                        _ = network.wait_closed() => {},
                                    }
                                    drop(refusal);
                                });
                            }
                            continue;
                        }
                        Err(_) => continue,
                    };
                    tokio::spawn(async move {
                        let operation = tokio::time::timeout(network.0.cfg.limits.handshake_timeout, async {
                            let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE).await?;
                            network.accept_path_inner(path).await
                        });
                        tokio::select! { result = operation => drop(result), _ = network.wait_closed() => {} }
                        drop(permit);
                    });
                }
            }
        }
    }
    /// Close all connections and wake stream and listener waiters.
    pub fn close(&self) {
        let mut managed_relays = self
            .0
            .managed_guest_relays
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = self.0.lock();
        if state.closed {
            return;
        }
        state.closed = true;
        managed_relays.clear();
        drop(managed_relays);
        let conns = std::mem::take(&mut state.conns);
        let guests = std::mem::take(&mut state.guest_dials);
        let carriers = std::mem::take(&mut state.relay_carriers);
        for carrier in carriers.values() {
            carrier.close();
        }
        for guest in guests.values() {
            guest.connection().close();
        }
        for conn in conns.values().flatten() {
            conn.conn.close();
        }
        state.inbox.clear();
        drop(state);
        self.0.end_feeds();
        for conn in conns.into_values().flatten() {
            self.0.notify_ended(conn);
        }
        if let Some(token) = self
            .0
            .watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = self.0.cfg.roster.unwatch(token);
        }
        if let Some(server) = self
            .0
            .guest_server
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            server.close();
        }
        self.0.pending.close();
        self.0.probes.close();
        self.0.ready.notify_waiters();
        self.0.changed();
        self.0
            .changed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

#[cfg(test)]
mod inbox_tests {
    use super::Inbox;

    #[test]
    fn peers_take_turns_and_both_limits_are_enforced() {
        let mut inbox = Inbox::default();
        let one = [1; 32];
        let two = [2; 32];
        let three = [3; 32];
        assert_eq!(inbox.push(one, 1, 10, 2, 3), Ok(()));
        assert_eq!(inbox.push(one, 1, 11, 2, 3), Ok(()));
        assert_eq!(inbox.push(one, 1, 12, 2, 3), Err(12));
        assert_eq!(inbox.push(two, 2, 20, 2, 3), Ok(()));
        assert_eq!(inbox.push(three, 3, 30, 2, 3), Err(30));
        assert_eq!(inbox.pop(), Some((one, 10)));
        assert_eq!(inbox.pop(), Some((two, 20)));
        assert_eq!(inbox.pop(), Some((one, 11)));
        assert_eq!(inbox.pop(), None);
        assert_eq!(inbox.push(three, 3, 30, 2, 3), Ok(()));
        assert_eq!(inbox.pop(), Some((three, 30)));
    }

    #[test]
    fn removing_one_connection_keeps_other_queued_streams() {
        let mut inbox = Inbox::default();
        let one = [1; 32];
        let two = [2; 32];
        for (key, conn, item) in [(one, 1, 10), (one, 2, 20), (one, 1, 11), (two, 3, 30)] {
            assert_eq!(inbox.push(key, conn, item, 4, 8), Ok(()));
        }
        inbox.remove(one, Some(1));
        inbox.remove(two, Some(3));
        assert_eq!(inbox.total, 1);
        assert_eq!(inbox.turns.len(), 1);
        assert_eq!(inbox.pop(), Some((one, 20)));
        assert_eq!(inbox.pop(), None);
        assert_eq!(inbox.push(one, 2, 21, 4, 8), Ok(()));
        inbox.remove(one, None);
        assert_eq!(inbox.total, 0);
        assert_eq!(inbox.pop(), None);
    }
}
