//! Direct-path network management for authenticated devices.
mod clock;
mod diagnostics;
/// Extension service definitions.
pub mod extension;
mod forward;
mod guest_relays;
/// Pairing configuration and network helpers.
pub mod pair;
mod race;
mod rtc;
mod rtc_accept;
mod rtc_policy;
mod rtc_signal;
mod stun_config;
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
pub use clock::Clock;
use futures_util::{StreamExt, stream::FuturesUnordered};
pub use guest_relays::{GuestRelayRetry, GuestRelayStatus};
pub use rtc_signal::{MAX_RTC_DESCRIPTION, RtcSignal, RtcSignalError};
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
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

const MAX_RELAY_CARRIERS: usize = 66;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ProbeKey {
    Device(u64),
    Carrier(u64),
    Registration(String),
}

/// Configuration for a network using authenticated paths.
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
    /// Up to eight distinct canonical STUN host and port addresses.
    pub stun: Vec<String>,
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
    #[error("{0}")]
    Shared(#[source] Arc<Error>),
    /// More than one owner claims the requested node identifier.
    #[error("node identifier is in conflict")]
    ConflictedNode,
    /// No connection currently reaches the requested device.
    #[error("peer unreachable")]
    Unreachable,
    /// Every path attempt failed; the final attempt remains available as a source.
    #[error("peer unreachable: {0}")]
    UnreachableCause(#[source] Box<Error>),
    /// A relay attempt failed while connecting to the indicated URL.
    #[error("relay {url}: {source}")]
    RelayDial {
        /// Relay base URL.
        url: String,
        /// Failure opening or using the relay session.
        #[source]
        source: Box<crate::relay::network::Error>,
    },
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
    /// A forwarding node refused the request.
    #[error("forward refused")]
    Refused,
    /// A forwarding node returned an unrecognized status byte.
    #[error("unknown forward status {0}")]
    UnknownForwardStatus(u8),
    /// A forwarding node refused a request to the named device.
    #[error("forwarding to {target}: {source}")]
    Forward {
        /// Target Noise key, encoded as lowercase hexadecimal.
        target: String,
        /// Status returned by the forwarding node.
        #[source]
        source: Box<Error>,
    },
    /// A path or socket failed.
    #[error("path: {0}")]
    Io(#[from] std::io::Error),
    /// WebSocket setup failed.
    #[error(transparent)]
    WebSocket(#[from] crate::path::WebSocketError),
    /// The peer-to-peer transport setup failed.
    #[error(transparent)]
    Rtc(#[from] crate::rtc_transport::Error),
    /// The device handshake failed.
    #[error(transparent)]
    Handshake(#[from] connection::Error),
    /// A multiplexed stream operation failed.
    #[error(transparent)]
    Session(#[from] mux::SessionError),
    /// A pairing exchange failed.
    #[error(transparent)]
    Pairing(#[from] crate::pair_connection::Error),
    /// The relay refused or could not establish a pairing session.
    #[error(transparent)]
    RelayPairing(#[from] pair::RelayError),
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
    /// Share and grantee information for a guest connection.
    pub guest: Option<crate::guest_server::GuestPeer>,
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
        guest: None,
    }
}
/// The connection-time role of a peer that opened a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPeerRole {
    /// The peer was not admitted in the local roster when it connected.
    Unknown,
    /// The peer was admitted as a member.
    Member,
    /// The peer was admitted as an owner.
    Owner,
    /// The peer was admitted through a guest share.
    Guest,
}
impl PartialEq<Role> for StreamPeerRole {
    fn eq(&self, other: &Role) -> bool {
        matches!(
            (self, other),
            (Self::Member, Role::Member) | (Self::Owner, Role::Owner) | (Self::Guest, Role::Guest)
        )
    }
}
/// Connection-time identity of a peer, including one not yet admitted locally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPeer {
    /// Authenticated Noise key.
    pub key: Key,
    /// Role when the connection was established.
    pub role: StreamPeerRole,
    /// Roster name at connection time, empty for an unknown peer.
    pub name: String,
    /// Owner node identifier, or zero for other peers.
    pub node: crate::identity::NodeId,
    /// Whether the connection is forwarded.
    pub forwarded: bool,
    /// Whether the connection is relayed.
    pub relayed: bool,
}
impl From<Peer> for StreamPeer {
    fn from(peer: Peer) -> Self {
        Self {
            key: peer.key,
            role: match peer.role {
                Role::Member => StreamPeerRole::Member,
                Role::Owner => StreamPeerRole::Owner,
                Role::Guest => StreamPeerRole::Guest,
            },
            name: peer.name,
            node: peer.node,
            forwarded: peer.forwarded,
            relayed: peer.relayed,
        }
    }
}
impl StreamPeer {
    fn from_connection(conn: &Conn) -> Self {
        conn.state_peer().map(Self::from).unwrap_or_else(|| Self {
            key: conn.peer_key(),
            role: StreamPeerRole::Unknown,
            name: String::new(),
            node: [0; 16],
            forwarded: conn.forwarded(),
            relayed: conn.relayed(),
        })
    }
}
/// A peer that opened an application stream to this network.
#[derive(Debug, Clone)]
pub enum AcceptedPeer {
    /// A network device, including a peer unknown when it connected.
    Member(StreamPeer),
    /// A guest admitted by the attached guest server.
    Guest(crate::guest_server::GuestPeer),
}
/// How a connection reaches a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// The connection uses a direct path of its own.
    Direct,
    /// A forwarding node carries the connection.
    Forwarded,
    /// A relay carries the connection.
    Relayed,
}
/// The carrier of an already established forwarded mux stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardVia {
    /// A forwarding node identified by its Noise public key.
    Node(Key),
    /// A relay identified by its base WebSocket URL.
    Relay(String),
}
impl ForwardVia {
    fn into_route(self) -> Result<(String, bool), Error> {
        match self {
            Self::Node(key) => Ok((key_hex(&key), false)),
            Self::Relay(url) if crate::urls::endpoint(&url) => Ok((url, true)),
            Self::Relay(_) => Err(Error::Configuration),
        }
    }
}
fn key_hex(key: &Key) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(64);
    for byte in key {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
/// The path used for new streams and its measured latency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathInfo {
    /// How the peer is reached.
    pub kind: PathKind,
    /// Forwarder or relay identifier, empty for a direct connection.
    pub via: String,
    /// Whether this connection uses a WebRTC data channel.
    pub webrtc: bool,
    /// Smoothed round-trip time, zero until measured.
    pub rtt: Duration,
}
/// The selected connection to a peer, including one not yet in the local roster.
#[derive(Debug, Clone)]
pub struct PeerConnectionState {
    /// The peer's authenticated Noise key.
    pub key: Key,
    /// Peer details at connection time, or `None` when not admitted then.
    pub peer: Option<Peer>,
    /// Path selected for new streams.
    pub path: PathInfo,
    /// When the selected connection was established.
    pub since: Instant,
}
/// A connected peer's current path state.
#[derive(Debug, Clone)]
pub struct PeerState {
    /// The device's connection-time identity and role.
    pub peer: StreamPeer,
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
pub(crate) type RevokeCompletion = Box<dyn FnOnce() + Send + 'static>;
pub(crate) type RevokeHandler = Arc<dyn Fn(RevokeCompletion) + Send + Sync>;

#[derive(Default)]
struct RevokeSlot(Mutex<Option<RevokeHandler>>);
impl std::fmt::Debug for RevokeSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevokeSlot").finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
struct PathOrigin {
    kind: PathKind,
    via: String,
}
impl PathOrigin {
    fn carried(kind: PathKind, via: &str) -> Result<Self, Error> {
        if kind == PathKind::Direct || via.is_empty() || via.len() > crate::urls::MAX_ENDPOINT {
            return Err(Error::Configuration);
        }
        if kind == PathKind::Relayed && !crate::urls::endpoint(via) {
            return Err(Error::Configuration);
        }
        Ok(Self {
            kind,
            via: via.to_owned(),
        })
    }
    fn route(self) -> Option<(String, bool)> {
        (self.kind != PathKind::Direct).then(|| (self.via, self.kind == PathKind::Relayed))
    }
}
#[derive(Debug, Clone)]
struct Tracked {
    id: u64,
    conn: Conn,
    since: Instant,
    ever_admitted: bool,
    extensions: Arc<Mutex<ExtensionState>>,
    start_lock: Arc<tokio::sync::Mutex<()>>,
    suspect: Arc<AtomicBool>,
    revoke: Arc<RevokeSlot>,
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
    fn class(&self) -> u8 {
        if self.conn.relayed() {
            1
        } else if self.conn.forwarded() {
            2
        } else {
            3
        }
    }
}

fn primary_tracked(conns: &VecDeque<Tracked>, suspect_after: Duration) -> Option<&Tracked> {
    conns
        .iter()
        .filter(|tracked| {
            tracked.conn.error().is_none()
                && !tracked.conn.session().going_away()
                && !tracked.silent(suspect_after)
        })
        .max_by_key(|tracked| (tracked.class(), tracked.id))
}

fn path_info(conn: &Conn) -> PathInfo {
    let kind = if conn.relayed() {
        PathKind::Relayed
    } else if conn.forwarded() {
        PathKind::Forwarded
    } else {
        PathKind::Direct
    };
    PathInfo {
        kind,
        via: conn.via().to_owned(),
        webrtc: conn.is_webrtc(),
        rtt: conn.rtt(),
    }
}

// A requested forward must be reset on refusal, timeout, cancellation, or
// when a different carrier wins a member race.
struct ForwardStream(Option<mux::Stream>);
impl ForwardStream {
    fn take(&mut self) -> Result<mux::Stream, Error> {
        self.0.take().ok_or(Error::Closed)
    }
}
impl Drop for ForwardStream {
    fn drop(&mut self) {
        if let Some(stream) = &mut self.0 {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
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
    fn pop(&mut self) -> Option<(Key, u64, T)> {
        let key = self.turns.pop_front()?;
        let queue = self.queues.get_mut(&key)?;
        let entry = queue.pop_front()?;
        if queue.is_empty() {
            self.queues.remove(&key);
        } else {
            self.turns.push_back(key);
        }
        self.total -= 1;
        Some((key, entry.conn, entry.item))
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
pub(crate) type SyncStreamHandler = Arc<dyn Fn(mux::Stream) + Send + Sync>;
pub(crate) type SyncAttach = Arc<dyn Fn(Conn) -> Result<SyncStreamHandler, ()> + Send + Sync>;
pub(crate) type SyncRequest = Arc<
    dyn Fn(
            Network,
            Key,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), crate::roster_sync::ExchangeError>>
                    + Send,
            >,
        > + Send
        + Sync,
>;
#[derive(Clone, Default)]
struct SyncBinding(Option<(SyncAttach, usize, SyncRequest)>);
impl std::fmt::Debug for SyncBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SyncBinding")
            .field(&self.0.is_some())
            .finish()
    }
}
type MuxSetup = (mux::Config, watch::Sender<Option<u64>>, Option<SyncSetup>);
struct SyncSetup {
    ready: watch::Sender<Option<SyncStreamHandler>>,
    hook: connection::SessionSetup,
}
type DialResult = Option<Result<Conn, Arc<Error>>>;
#[derive(Debug, Default)]
struct State {
    closed: bool,
    sync_binding: SyncBinding,
    sync_setup_started: bool,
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
#[derive(Debug, Default)]
struct RetirementWork {
    running: bool,
    pending: BTreeMap<Key, u64>,
}
// Nine failures are sufficient to reach the five-minute backoff cap.
// Keep at most one bounded counter for each owner in the roster.
#[derive(Debug, Default)]
struct ClosedOwners(BTreeMap<Key, u8>);
impl ClosedOwners {
    fn record(&mut self, key: Key) {
        if self.0.len() < crate::peer_scheduler::MAX_OWNERS || self.0.contains_key(&key) {
            let count = self.0.entry(key).or_default();
            *count = count.saturating_add(1).min(9);
        }
    }
    fn apply(
        &mut self,
        scheduler: &mut crate::peer_scheduler::Scheduler,
        now: Instant,
        mut random: impl FnMut() -> f64,
    ) -> BTreeMap<Key, u8> {
        let closed = std::mem::take(&mut self.0);
        for (key, count) in &closed {
            for _ in 0..*count {
                scheduler.closed(key, now, random());
            }
        }
        closed
    }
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
    clock: clock::Source,
    relay_manager: Mutex<Option<crate::relay::manager::WeakManager>>,
    relay_registrations: crate::relay::watch::Registrations,
    guest_server: Mutex<Option<crate::guest_server::GuestServer>>,
    managed_guest_relays: Mutex<guest_relays::ManagedRelays>,
    state: Mutex<State>,
    ready: Notify,
    changed: Mutex<Option<watch::Sender<u64>>>,
    scheduler_changed: watch::Sender<u64>,
    pending: Arc<Semaphore>,
    rtc: RwLock<Arc<rtc::Runtime>>,
    forwards: Arc<Semaphore>,
    probes: Arc<Semaphore>,
    watcher: Mutex<Option<u64>>,
    checking: AtomicBool,
    probe_work: Mutex<ProbeWork>,
    probe_notify: Notify,
    retirement_work: Mutex<RetirementWork>,
    closed_owners: Mutex<ClosedOwners>,
    scheduling: AtomicBool,
    watching: AtomicBool,
    reset_scheduler: AtomicBool,
    extension_gate: RwLock<()>,
    feeds: Mutex<FeedState>,
    pairing: RwLock<Option<Arc<pair::Service>>>,
}
impl Inner {
    fn now_ms(&self) -> i64 {
        self.clock.now_ms()
    }
    pub(crate) fn matches_sync_context(&self, roster: &Arc<Roster>, local: Key) -> bool {
        Arc::ptr_eq(&self.cfg.roster, roster) && self.cfg.handshake.keypair.public == local
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn changed(&self) {
        self.wake_scheduler();
        if let Some(changed) = self
            .changed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            changed.send_modify(|generation| *generation = generation.wrapping_add(1));
        }
    }
    fn wake_scheduler(&self) {
        self.scheduler_changed
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }
    fn owner_closed(&self, conn: &Conn) {
        if self.cfg.passive || conn.error() == Some(mux::SessionError::Drained) {
            return;
        }
        let key = conn.peer_key();
        let Ok(snapshot) = self.cfg.roster.snapshot() else {
            return;
        };
        let owners = snapshot.owners();
        if !owners.iter().any(|owner| owner.noise_key == key) {
            return;
        }
        let mut pending = self.closed_owners.lock().unwrap_or_else(|e| e.into_inner());
        pending
            .0
            .retain(|key, _| owners.iter().any(|owner| owner.noise_key == *key));
        pending.record(key);
    }
    fn update_feeds(&self) -> Result<(), store::Error> {
        let mut feeds = self.feeds.lock().unwrap_or_else(|e| e.into_inner());
        // Obtain the snapshot while holding the feed lock: otherwise a slow
        // older notification can overwrite a newer role and admission view.
        let snapshot = self.cfg.roster.snapshot()?;
        let now = self.now_ms();
        let digest = admissions_digest(&snapshot, now);
        let changed = digest != feeds.digest;
        feeds.digest = digest;
        let role = snapshot
            .admit(&self.cfg.handshake.keypair.public, now)
            .map(|(role, _)| role);
        for feed in feeds.feeds.iter().flatten() {
            feed.set(role, changed);
        }
        Ok(())
    }
    fn guest_changed(&self) {
        if let Ok(snapshot) = self.cfg.roster.snapshot() {
            let role = snapshot
                .admit(&self.cfg.handshake.keypair.public, self.now_ms())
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
    fn reconcile(self: &Arc<Self>) {
        let _gate = self
            .extension_gate
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = self.lock();
        let Ok(snapshot) = self.cfg.roster.snapshot() else {
            return;
        };
        let now = self.now_ms();
        if crate::guest::serving_node(&snapshot, &self.cfg.handshake.keypair.public).is_err() {
            for carrier in std::mem::take(&mut state.relay_carriers).into_values() {
                carrier.close();
            }
        }
        let keys: Vec<_> = state.conns.keys().copied().collect();
        let mut ended = Vec::new();
        for key in keys {
            let admitted = snapshot.admit(&key, now).is_some();
            let revoked = snapshot.revoked(&key);
            let mut removed = Vec::new();
            let mut empty = false;
            if let Some(conns) = state.conns.get_mut(&key) {
                conns.retain_mut(|tracked| {
                    if admitted {
                        tracked.ever_admitted = true;
                        true
                    } else if tracked.ever_admitted || revoked {
                        removed.push(tracked.clone());
                        false
                    } else {
                        true
                    }
                });
                empty = conns.is_empty();
            }
            if empty {
                state.conns.remove(&key);
            }
            for tracked in removed {
                tracked.conn.revoke_forwards();
                for _ in 0..=self.cfg.limits.max_streams {
                    if tracked.conn.session().restrict_to_roster().is_ok() {
                        break;
                    }
                }
                let handler = tracked
                    .revoke
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if handler.is_none() {
                    tracked.conn.close();
                }
                self.owner_closed(&tracked.conn);
                state.inbox.remove(key, Some(tracked.id));
                ended.push((tracked, handler));
            }
        }
        if !ended.is_empty() {
            self.ready.notify_waiters();
            self.changed();
        }
        drop(state);
        drop(_gate);
        let _ = self.update_feeds();
        for (conn, handler) in ended {
            if let Some(handler) = handler {
                let inner = Arc::clone(self);
                handler(Box::new(move || inner.notify_ended(conn)));
            } else {
                self.notify_ended(conn);
            }
        }
    }
    fn remove(&self, key: Key, id: u64) {
        let mut state = self.lock();
        let tracked = state
            .conns
            .get(&key)
            .and_then(|cs| cs.iter().find(|c| c.id == id))
            .cloned();
        if let Some(tracked) = &tracked {
            self.owner_closed(&tracked.conn);
        }
        if let Some(conns) = state.conns.get_mut(&key) {
            conns.retain(|c| c.id != id);
            if conns.is_empty() {
                state.conns.remove(&key);
            }
        }
        state.inbox.remove(key, Some(id));
        drop(state);
        if let Some(tracked) = tracked {
            tracked.conn.revoke_forwards();
            self.notify_ended(tracked);
            self.changed();
        }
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
    pub(crate) fn install_revoke_handler(
        &self,
        id: u64,
        handler: RevokeHandler,
    ) -> Result<(), Error> {
        let state = self.lock();
        let tracked = state
            .conns
            .values()
            .flatten()
            .find(|conn| conn.id == id)
            .ok_or(Error::NotAdmitted)?;
        let mut slot = tracked.revoke.0.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return Err(Error::Configuration);
        }
        *slot = Some(handler);
        Ok(())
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
        let now = self.now_ms();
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
    fn tracked_connection(&self, id: u64) -> Option<Conn> {
        let state = self.lock();
        if state.closed {
            return None;
        }
        state
            .conns
            .values()
            .flat_map(|conns| conns.iter())
            .find(|tracked| tracked.id == id && tracked.conn.error().is_none())
            .map(|tracked| tracked.conn.clone())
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
        let now = self.now_ms();
        roster.admit(&self.cfg.handshake.keypair.public, now)?;
        roster.admit(&conn.peer_key(), now)?;
        Some(conn)
    }
    fn push(&self, key: Key, id: u64, stream: Stream) -> Option<Stream> {
        let mut state = self.lock();
        let valid = state
            .conns
            .get(&key)
            .is_some_and(|conns| conns.iter().any(|c| c.id == id && c.conn.error().is_none()));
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
        self.relay_registrations.close();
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
    clock: clock::Source,
    failure: Option<store::Error>,
}
impl CredentialRoster for Admission {
    fn admits(&self, key: &Key) -> bool {
        self.roster
            .snapshot()
            .ok()
            .is_some_and(|r| r.admit(key, self.clock.now_ms()).is_some())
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
        if let Err(error) = self.roster.apply(&records, self.clock.now_ms()) {
            self.failure = Some(error);
            return Err(noise::PayloadError);
        }
        Ok(())
    }
}

/// A bounded set of authenticated connections to a network's devices.
#[derive(Debug, Clone)]
pub struct Network(Arc<Inner>);

// Keep a handle to the path while a handshake is being cancelled,
// so cancellation can explicitly close paths without relying on their Drop.
struct SharedPath<P>(Arc<P>);
impl<P: Path> Path for SharedPath<P> {
    async fn send(&self, message: &[u8]) -> std::io::Result<()> {
        self.0.send(message).await
    }
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.0.receive(buffer).await
    }
    fn loopback_view(&self) -> Option<crate::compress::loopback::View> {
        self.0.loopback_view()
    }
    fn is_webrtc(&self) -> bool {
        self.0.is_webrtc()
    }
    async fn close(&self) -> std::io::Result<()> {
        self.0.close().await
    }
}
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
            .rfind(|owner| owner.node_id == self.id)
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
        network
            .accept_path_route_elapsed(path, None, Duration::ZERO, Some(permit))
            .await
    }
    /// Serve an upgraded path until it closes or its request is cancelled.
    ///
    /// This retains the pre-upgrade reservation through the handshake and
    /// closes the established connection when `shutdown` completes.
    pub async fn serve_path<P, F>(self, path: P, shutdown: F) -> Result<(), Error>
    where
        P: Path + 'static,
        F: Future<Output = ()> + Send,
    {
        let path = Arc::new(path);
        tokio::pin!(shutdown);
        let conn = tokio::select! {
            biased;
            _ = &mut shutdown => {
                let _ = path.close().await;
                return Ok(());
            }
            result = self.accept_path(SharedPath(path.clone())) => result?,
        };
        tokio::select! {
            biased;
            _ = &mut shutdown => conn.close(),
            _ = conn.closed() => {},
        }
        Ok(())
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
        network
            .accept_first_route_elapsed(path, first, None, Duration::ZERO, Some(permit), None)
            .await
    }
    /// Authenticate a delivered path and record its forwarding origin.
    pub async fn accept_carried<P: Path + 'static>(
        self,
        path: P,
        kind: PathKind,
        via: &str,
    ) -> Result<Conn, Error> {
        let origin = match PathOrigin::carried(kind, via) {
            Ok(origin) => origin,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        let Self { network, permit } = self;
        network
            .accept_path_route_elapsed(path, origin.route(), Duration::ZERO, Some(permit))
            .await
    }
    pub(crate) async fn accept_paired<P: Path + 'static>(
        self,
        path: P,
        handshake: crate::noise::Handshake,
        peer: Key,
        features: u64,
        via: &str,
    ) -> Result<Conn, Error> {
        let origin = match PathOrigin::carried(PathKind::Relayed, via) {
            Ok(origin) => origin,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        let Self { network, permit } = self;
        if handshake.remote_static() != Some(peer) {
            let _ = path.close().await;
            return Err(Error::Configuration);
        }
        if let Err(error) = network.peer(peer) {
            let _ = path.close().await;
            return Err(error);
        }
        let (mut config, ready, sync) = match network.mux_config() {
            Ok(config) => config,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        network.configure_peer_mux(peer, &mut config);
        let path = Arc::new(path);
        let conn = tokio::select! {
            result = connection::setup(SharedPath(path.clone()), handshake, peer, features, (false, false), config, |session| network.prepare_services(session, ready.clone(), sync.as_ref())) => result?,
            _ = network.wait_closed() => { let _ = path.close().await; return Err(Error::Closed); },
        };
        let result = network.track_route(conn, ready, origin.route(), sync);
        drop(permit);
        result
    }
    /// Accept a delivered IK first message and record its forwarding origin.
    pub async fn accept_first_carried<P: Path + 'static>(
        self,
        path: P,
        first: &connection::FirstMessage,
        kind: PathKind,
        via: &str,
    ) -> Result<Conn, Error> {
        let origin = match PathOrigin::carried(kind, via) {
            Ok(origin) => origin,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        let Self { network, permit } = self;
        network
            .accept_first_route_elapsed(
                path,
                first,
                origin.route(),
                Duration::ZERO,
                Some(permit),
                None,
            )
            .await
    }
    /// Accept a previously dispatched IK message on a forwarded path.
    ///
    /// The carrier must have authenticated the forwarding node or relay.
    pub async fn accept_forwarded_first<P: Path + 'static>(
        self,
        path: P,
        first: &connection::FirstMessage,
        via: ForwardVia,
    ) -> Result<Conn, Error> {
        let Self { network, permit } = self;
        let route = match via.into_route() {
            Ok(route) => route,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        network
            .accept_first_route_elapsed(
                path,
                first,
                Some(route),
                Duration::ZERO,
                Some(permit),
                None,
            )
            .await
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
    pub fn new(cfg: Config) -> Result<Self, Error> {
        Self::build(cfg, Arc::new(now_ms), crate::rtc::Config::default())
    }
    /// Validate configuration with explicit WebRTC setup limits.
    pub fn new_with_rtc(cfg: Config, rtc_config: crate::rtc::Config) -> Result<Self, Error> {
        Self::build(cfg, Arc::new(now_ms), rtc_config)
    }
    /// Validate configuration using a caller-supplied wall clock in milliseconds.
    ///
    /// The callback must be fast and must not call back into this network.
    pub fn new_with_clock(cfg: Config, clock: Clock) -> Result<Self, Error> {
        Self::build(cfg, clock, crate::rtc::Config::default())
    }
    fn build(mut cfg: Config, clock: Clock, rtc_config: crate::rtc::Config) -> Result<Self, Error> {
        if cfg.stun.len() > stun_config::MAX_CONFIGURED
            || cfg.stun.iter().enumerate().any(|(index, address)| {
                !crate::urls::host_port(address) || cfg.stun[..index].contains(address)
            })
        {
            return Err(Error::Configuration);
        }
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
            || cfg.limits.forwarded_per_conn > Semaphore::MAX_PERMITS
            || cfg.limits.forwards_per_conn > Semaphore::MAX_PERMITS
            || cfg.limits.forwards_per_network > Semaphore::MAX_PERMITS
            || cfg.limits.max_streams > Semaphore::MAX_PERMITS
            || cfg.limits.extension_streams > Semaphore::MAX_PERMITS
            || cfg.limits.relay_pairings > Semaphore::MAX_PERMITS
            || cfg
                .limits
                .peer_conns
                .checked_mul(state::MAX_OWNERS + state::MAX_MEMBERS)
                .and_then(|count| count.checked_add(cfg.limits.unadmitted_conns))
                .and_then(|count| count.checked_add(MAX_RELAY_CARRIERS))
                .and_then(|count| count.checked_add(crate::relay::manager::MAX_SESSIONS))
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
        let now = (clock)();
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
        let (scheduler_changed, _) = watch::channel(0);
        let inner = Arc::new(Inner {
            clock: clock::Source(clock),
            pending: Arc::new(Semaphore::new(cfg.limits.pending_handshakes)),
            rtc: RwLock::new(Arc::new(rtc::Runtime::new(rtc_config)?)),
            forwards: Arc::new(Semaphore::new(cfg.limits.forwards_per_network)),
            probes: Arc::new(Semaphore::new(cfg.limits.pending_handshakes)),
            cfg,
            relay_manager: Mutex::new(None),
            relay_registrations: crate::relay::watch::Registrations::new(Vec::new())
                .map_err(|_| Error::Configuration)?,
            guest_server: Mutex::new(None),
            managed_guest_relays: Mutex::new(guest_relays::ManagedRelays::default()),
            state: Mutex::new(State::default()),
            ready: Notify::new(),
            changed: Mutex::new(Some(changed)),
            scheduler_changed,
            watcher: Mutex::new(None),
            checking: AtomicBool::new(false),
            probe_work: Mutex::new(ProbeWork::default()),
            probe_notify: Notify::new(),
            retirement_work: Mutex::new(RetirementWork::default()),
            closed_owners: Mutex::new(ClosedOwners::default()),
            scheduling: AtomicBool::new(false),
            watching: AtomicBool::new(false),
            reset_scheduler: AtomicBool::new(false),
            extension_gate: RwLock::new(()),
            feeds: Mutex::new(feed_state),
            pairing: RwLock::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let token = inner.cfg.roster.watch(Arc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.reset_scheduler.store(true, Ordering::Release);
                inner.reconcile();
                inner.wake_scheduler();
            }
        }))?;
        *inner.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(token);
        let network = Self(inner);
        network.0.update_feeds()?;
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
    pub async fn accept_stream_with_guests(&self) -> Result<(AcceptedPeer, Stream), Error> {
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
        } else {
            self.0.guest_changed();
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
        if tokio::runtime::Handle::try_current().is_ok() {
            self.start_admission_checks();
        }
        if !self.0.cfg.passive {
            self.start_path_watch();
        }
        if self.0.cfg.passive
            || tokio::runtime::Handle::try_current().is_err()
            || self.0.scheduling.swap(true, Ordering::AcqRel)
        {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        let mut changes = self.0.scheduler_changed.subscribe();
        let local = self.0.cfg.handshake.keypair.public;
        tokio::spawn(async move {
            let mut scheduler = crate::peer_scheduler::Scheduler::new(local);
            let mut live = BTreeMap::new();
            let mut relay_turns: BTreeMap<Key, usize> = BTreeMap::new();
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
                let (first_upgrade, upgrade_every) = network.rtc_owner_upgrade_timing();
                scheduler.set_upgrade_timing(first_upgrade, upgrade_every);
                let snapshot = match network.0.cfg.roster.snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(_) => break,
                };
                let owners: Vec<_> = snapshot
                    .owners()
                    .iter()
                    .filter(|owner| !owner.conflict)
                    .map(|owner| {
                        let selected = network.primary(owner.noise_key).ok().flatten();
                        let indirect = selected.as_ref().is_some_and(Conn::forwarded);
                        crate::peer_scheduler::Owner {
                            key: owner.noise_key,
                            endpoints: owner.endpoints.clone(),
                            live: selected.is_some() && !indirect,
                            indirect,
                            relays: owner.relays.clone(),
                        }
                    })
                    .collect();
                let now = Instant::now();
                let closed = network
                    .0
                    .closed_owners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .apply(&mut scheduler, now, jitter_random);
                let moved = owners
                    .iter()
                    .any(|owner| live.get(&owner.key).is_some_and(|was| *was != owner.live));
                for owner in &owners {
                    if live.get(&owner.key) == Some(&true)
                        && !owner.live
                        && !closed.contains_key(&owner.key)
                    {
                        scheduler.closed(&owner.key, now, jitter_random());
                    }
                }
                if moved {
                    network.0.changed();
                }
                live = owners.iter().map(|owner| (owner.key, owner.live)).collect();
                relay_turns.retain(|key, _| owners.iter().any(|owner| owner.key == *key));
                if scheduler
                    .update_with_random(&owners, now, jitter_random)
                    .is_err()
                {
                    break;
                }
                let (rounds, next) = scheduler.due(now);
                let next = now
                    .checked_add(network.0.cfg.limits.node_watch_interval)
                    .map(|watch| next.map_or(watch, |retry| retry.min(watch)))
                    .or(next);
                for mut round in rounds {
                    let mut endpoints = Vec::with_capacity(crate::peer_scheduler::MAX_ENDPOINTS);
                    while let Some(endpoint) = round.next_endpoint(false) {
                        endpoints.push(endpoint.to_owned());
                    }
                    let has_manager = network
                        .0
                        .relay_manager
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .and_then(|manager| manager.upgrade())
                        .is_some();
                    let relay = if has_manager
                        && network.primary(round.key).ok().flatten().is_none()
                        && !round.relays.is_empty()
                    {
                        let turn = relay_turns.get(&round.key).copied().unwrap_or(0);
                        Some(round.relays[turn % round.relays.len()].clone())
                    } else {
                        None
                    };
                    let network = network.clone();
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let tried_relay = relay.is_some();
                        let success = network
                            .dial_owner_with_forwarding(
                                round.key,
                                false,
                                Some(relay.into_iter().collect()),
                                Some(endpoints),
                            )
                            .await
                            .is_ok();
                        let _ = tx.send((round.key, success, tried_relay)).await;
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
                    result = rx.recv() => if let Some((key, success, tried_relay)) = result {
                        if !success && tried_relay && owners.iter().any(|owner| owner.key == key) {
                            let turn = relay_turns.entry(key).or_default();
                            *turn = turn.wrapping_add(1);
                        }
                        scheduler.complete(&key, success, Instant::now(), jitter_random());
                    },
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
    pub(crate) fn local_features(&self) -> u64 {
        self.0.cfg.handshake.features
    }
    pub(crate) fn application(&self) -> &str {
        &self.0.cfg.handshake.app
    }
    /// The local device's public Noise key.
    pub fn local_key(&self) -> Key {
        self.0.cfg.handshake.keypair.public
    }
    /// The identifier of this network.
    pub fn network_id(&self) -> crate::identity::NetworkId {
        self.0.cfg.handshake.network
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
        let (role, name) = roster
            .admit(&key, self.0.now_ms())
            .ok_or(Error::NotAdmitted)?;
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
        if roster.admit(&key, self.0.now_ms()).is_none() {
            return Err(Error::Unreachable);
        }
        Ok(())
    }
    pub(crate) fn install_sync(
        &self,
        attach: SyncAttach,
        concurrent: usize,
        request: SyncRequest,
    ) -> Result<(), Error> {
        let mut state = self.0.lock();
        if state.closed {
            return Err(Error::Closed);
        }
        if state.sync_binding.0.is_some()
            || state.sync_setup_started
            || !state.conns.is_empty()
            || !state.dialing.is_empty()
        {
            return Err(Error::Configuration);
        }
        state.sync_binding.0 = Some((attach, concurrent, request));
        Ok(())
    }
    /// Waits for a complete roster exchange with an admitted peer.
    ///
    /// A roster sync coordinator must be bound before network operations start.
    /// The best existing connection is used, or a new one is established.
    /// Dropping this future cancels an exchange that has already started.
    pub async fn sync_roster(&self, key: Key) -> Result<(), crate::roster_sync::ExchangeError> {
        if key == self.local_key() {
            return Err(Error::SelfPeer.into());
        }
        let request = {
            let state = self.0.lock();
            if state.closed {
                return Err(Error::Closed.into());
            }
            state
                .sync_binding
                .0
                .as_ref()
                .map(|binding| binding.2.clone())
                .ok_or(crate::roster_sync::ExchangeError::Unavailable)?
        };
        request(self.clone(), key).await
    }
    fn mux_config(&self) -> Result<MuxSetup, Error> {
        let mut config = self.0.cfg.limits.mux_config()?;
        let (ready, _) = watch::channel(None);
        if !self.0.cfg.extensions.is_empty() {
            // Handler permits below, rather than the lifetime of a stream,
            // determine the extension limit. The mux still bounds all streams.
            config.max_extension_streams = config.max_streams;
            let table = Arc::new(mux::ExtensionTable::new());
            let slots = Arc::new(Semaphore::new(self.0.cfg.limits.extension_streams));
            for extension in &self.0.cfg.extensions {
                let weak = Arc::downgrade(&self.0);
                let ready = ready.clone();
                let handler = extension.serve.clone();
                let slots = slots.clone();
                table.register(extension.service, move |mut raw| {
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        let _ = raw.reset(mux::CODE_REFUSED);
                        return;
                    };
                    let weak = weak.clone();
                    let mut ready = ready.subscribe();
                    let handler = handler.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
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
        let concurrent = {
            let mut state = self.0.lock();
            state.sync_setup_started = true;
            state.sync_binding.0.as_ref().map(|binding| binding.1)
        };
        let sync = if let Some(concurrent) = concurrent {
            let (sender, receiver) = watch::channel::<Option<SyncStreamHandler>>(None);
            let slots = Arc::new(Semaphore::new(concurrent));
            let hook: connection::SessionSetup = Arc::new(move |session| {
                let receiver = receiver.clone();
                let slots = slots.clone();
                let _ = session.register_service(1, move |mut stream| {
                    let Ok(permit) = slots.clone().try_acquire_owned() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                    let mut receiver = receiver.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        loop {
                            let handler = receiver.borrow_and_update().clone();
                            if let Some(handler) = handler { handler(stream); return; }
                            tokio::select! {
                                _ = stream.ended() => return,
                                result = receiver.changed() => if result.is_err() { let _ = stream.reset(mux::CODE_CANCEL); return; },
                            }
                        }
                    });
                });
            });
            Some(SyncSetup {
                ready: sender,
                hook,
            })
        } else {
            None
        };
        Ok((config, ready, sync))
    }
    fn prepare_services(
        &self,
        session: &mux::Session,
        ready: watch::Sender<Option<u64>>,
        sync: Option<&SyncSetup>,
    ) -> Result<(), mux::SessionError> {
        self.install_forward_accept(session, ready)?;
        if let Some(sync) = sync {
            (sync.hook)(session);
        }
        Ok(())
    }
    fn install_forward_accept(
        &self,
        session: &mux::Session,
        ready: watch::Sender<Option<u64>>,
    ) -> Result<(), mux::SessionError> {
        self.install_forward_service(session, ready.clone())?;
        self.install_rtc_service(session, ready.clone())?;
        let weak = Arc::downgrade(&self.0);
        let slots = Arc::new(Semaphore::new(self.0.cfg.limits.forwarded_per_conn));
        session.register_service(3, move |mut stream| {
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let weak = weak.clone();
            let mut ready = ready.subscribe();
            tokio::spawn(async move {
                let id = loop {
                    if let Some(id) = *ready.borrow_and_update() { break id; }
                    tokio::select! {
                        _ = stream.ended() => return,
                        result = ready.changed() => if result.is_err() { let _ = stream.reset(mux::CODE_CANCEL); return; },
                    }
                };
                let Some(inner) = weak.upgrade() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                let Some(carrier) = inner.tracked_connection(id) else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                let admitted_owner = inner.cfg.roster.snapshot().ok().is_some_and(|roster| roster.admit(&carrier.peer_key(), inner.now_ms()).is_some_and(|(role, _)| role == Role::Owner));
                if !admitted_owner || (carrier.forwarded() && !carrier.relayed()) {
                    let _ = stream.reset(mux::CODE_CANCEL);
                    return;
                }
                let network = Network(inner);
                let Ok(pending) = network.permit() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                let via = key_hex(&carrier.peer_key());
                let path = crate::path::FramedStream::from_mux(stream);
                let result = network.accept_path_route(path, Some((via, false))).await;
                drop(pending);
                if let Ok(conn) = result {
                    tokio::select! {
                        _ = conn.closed() => {},
                        _ = carrier.closed() => {},
                        _ = network.wait_closed() => {},
                    }
                    conn.close();
                }
                drop(slot);
            });
        })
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
        match self.try_accept() {
            Ok(permit) => permit.accept_path(path).await,
            Err(error) => {
                let _ = path.close().await;
                Err(error)
            }
        }
    }
    /// Serve one incoming path until it closes or the supplied shutdown future
    /// completes. This binds an HTTP request's lifetime to its connection.
    ///
    /// Cancellation during the handshake closes the path and releases its
    /// handshake slot. Cancellation after admission closes the connection.
    pub async fn serve_path<P, F>(&self, path: P, shutdown: F) -> Result<(), Error>
    where
        P: Path + 'static,
        F: Future<Output = ()> + Send,
    {
        match self.try_accept() {
            Ok(permit) => permit.serve_path(path, shutdown).await,
            Err(error) => {
                let _ = path.close().await;
                Err(error)
            }
        }
    }
    async fn accept_path_elapsed<P: Path + 'static>(
        &self,
        path: P,
        elapsed: Duration,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<Conn, Error> {
        self.accept_path_route_elapsed(path, None, elapsed, Some(permit))
            .await
    }
    async fn accept_path_route<P: Path + 'static>(
        &self,
        path: P,
        route: Option<(String, bool)>,
    ) -> Result<Conn, Error> {
        self.accept_path_route_elapsed(path, route, Duration::ZERO, None)
            .await
    }
    async fn accept_path_route_elapsed<P: Path + 'static>(
        &self,
        path: P,
        route: Option<(String, bool)>,
        elapsed: Duration,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<Conn, Error> {
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        // Binding a sync coordinator must precede any in-flight handshake.
        self.0.lock().sync_setup_started = true;
        let remaining = self.0.cfg.limits.handshake_timeout.saturating_sub(elapsed);
        let first = tokio::select! {
            result = connection::read_first(&path, remaining) => result?,
            _ = self.wait_closed() => { let _ = path.close().await; return Err(Error::Closed); }
        };
        self.accept_first_route_elapsed(path, &first, route, elapsed, permit, None)
            .await
    }
    async fn accept_first_route<P: Path + 'static>(
        &self,
        path: P,
        first: &connection::FirstMessage,
        route: Option<(String, bool)>,
    ) -> Result<Conn, Error> {
        self.accept_first_route_elapsed(path, first, route, Duration::ZERO, None, None)
            .await
    }
    async fn accept_first_route_elapsed<P: Path + 'static>(
        &self,
        path: P,
        first: &connection::FirstMessage,
        route: Option<(String, bool)>,
        elapsed: Duration,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
        expected_peer: Option<Key>,
    ) -> Result<Conn, Error> {
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        if matches!(
            first.pattern(),
            noise::Pattern::Pair | noise::Pattern::Knock
        ) && route.is_none()
        {
            return self
                .accept_pair_first(path, first, false, true, false, elapsed, "")
                .await;
        }
        let mut admission = Admission {
            clock: self.0.clock.clone(),
            roster: self.0.cfg.roster.clone(),
            failure: None,
        };
        let handshake = self.handshake_config(&path);
        let remaining = handshake
            .timeout
            .saturating_sub(elapsed)
            .saturating_sub(first.elapsed());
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
            if route.as_ref().is_some_and(|(_, relayed)| !relayed) {
                let _ = path.close().await;
                return Err(connection::Error::UnsupportedPattern.into());
            }
            let relayed = route.is_some();
            let path = Arc::new(path);
            return tokio::select! {
                result = tokio::time::timeout(remaining, async {
                    if let Some(permit) = permit {
                        server.accept_first_handoff(SharedPath(path.clone()), first.bytes(), relayed, permit).await
                    } else if relayed { server.accept_relayed_first(SharedPath(path.clone()), first.bytes()).await } else { server.accept_first(SharedPath(path.clone()), first.bytes()).await }
                }) => match result {
                    Ok(result) => result.map(|(_, conn)| conn).map_err(Error::from),
                    Err(_) => { let _ = path.close().await; Err(connection::Error::Timeout.into()) },
                },
                _ = self.wait_closed() => { let _ = path.close().await; Err(Error::Closed) },
            };
        }
        let _permit = permit;
        let (mux_config, ready, sync) = match self.mux_config() {
            Ok(config) => config,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        let path = Arc::new(path);
        let result = tokio::select! {
            result = tokio::time::timeout(remaining, connection::accept_first_with(SharedPath(path.clone()), &handshake, &mut admission, first.bytes(), mux_config, |peer, config| self.configure_peer_mux(peer, config), |session| self.prepare_services(session, ready.clone(), sync.as_ref()))) => match result {
                Ok(result) => result,
                Err(_) => { let _ = path.close().await; return Err(connection::Error::Timeout.into()); },
            },
            _ = self.wait_closed() => { let _ = path.close().await; return Err(Error::Closed); },
        };
        let conn = match result {
            Ok(conn) => conn,
            Err(error) => {
                return Err(admission
                    .failure
                    .map(Error::Roster)
                    .unwrap_or_else(|| error.into()));
            }
        };
        if expected_peer.is_some_and(|expected| conn.peer_key() != expected) {
            conn.close();
            return Err(Error::Refused);
        }
        self.track_route(conn, ready, route, sync)
    }
    /// Dial a peer over an established path using its pinned Noise key.
    /// The local roster need not yet admit the peer.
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
        let records = snapshot.credentials(&self.0.cfg.handshake.keypair.public, self.0.now_ms());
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
                    match server {
                        Some(server) => tokio::time::timeout(
                            remaining,
                            server.accept_first_handoff(path, first.bytes(), true, permit.permit),
                        )
                        .await
                        .map_err(|_| Error::Timeout)
                        .and_then(|result| result.map(|(_, conn)| conn).map_err(Error::from)),
                        None => {
                            let _ = path.close().await;
                            Err(Error::Configuration)
                        }
                    }
                } else {
                    let result = network
                        .accept_first_route(path, &first, Some((String::new(), true)))
                        .await;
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
        if state.relay_carriers.len() >= MAX_RELAY_CARRIERS {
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

    pub async fn dial_path<P: Path + 'static>(&self, path: P, key: Key) -> Result<Conn, Error> {
        self.start();
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        if key == self.0.cfg.handshake.keypair.public {
            let _ = path.close().await;
            return Err(Error::SelfPeer);
        }
        let path = Arc::new(path);
        tokio::select! {
            result = self.dial_path_inner(SharedPath(path.clone()), key) => result,
            _ = self.wait_closed() => { let _ = path.close().await; Err(Error::Closed) },
        }
    }
    /// Dial a peer on a path carried by a Node or relay.
    pub async fn dial_carried_path<P: Path + 'static>(
        &self,
        path: P,
        key: Key,
        kind: PathKind,
        via: &str,
    ) -> Result<Conn, Error> {
        let origin = match PathOrigin::carried(kind, via) {
            Ok(origin) => origin,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        self.start();
        if self.is_closed() || key == self.local_key() {
            let _ = path.close().await;
            return Err(if self.is_closed() {
                Error::Closed
            } else {
                Error::SelfPeer
            });
        }
        let path = Arc::new(path);
        tokio::select! {
            result = self.dial_path_route(SharedPath(path.clone()), key, origin.route()) => result,
            _ = self.wait_closed() => { let _ = path.close().await; Err(Error::Closed) },
        }
    }
    pub(crate) async fn dial_paired<P: Path + 'static>(
        &self,
        path: P,
        handshake: crate::noise::Handshake,
        peer: Key,
        features: u64,
        via: &str,
    ) -> Result<Conn, Error> {
        let origin = match PathOrigin::carried(PathKind::Relayed, via) {
            Ok(origin) => origin,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        self.start();
        if self.is_closed() || handshake.remote_static() != Some(peer) {
            let _ = path.close().await;
            return Err(if self.is_closed() {
                Error::Closed
            } else {
                Error::Configuration
            });
        }
        let (mut config, ready, sync) = match self.mux_config() {
            Ok(config) => config,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        self.configure_peer_mux(peer, &mut config);
        let conn = connection::setup(
            path,
            handshake,
            peer,
            features,
            (false, true),
            config,
            |session| self.prepare_services(session, ready.clone(), sync.as_ref()),
        )
        .await?;
        self.track_route(conn, ready, origin.route(), sync)
    }
    async fn dial_path_inner<P: Path + 'static>(&self, path: P, key: Key) -> Result<Conn, Error> {
        self.dial_path_route(path, key, None).await
    }
    async fn dial_path_route<P: Path + 'static>(
        &self,
        path: P,
        key: Key,
        route: Option<(String, bool)>,
    ) -> Result<Conn, Error> {
        let snapshot = match self.0.cfg.roster.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                let _ = path.close().await;
                return Err(error.into());
            }
        };
        let records = snapshot.credentials(&self.0.cfg.handshake.keypair.public, self.0.now_ms());
        let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let handshake = self.handshake_config(&path);
        let (mut mux_config, ready, sync) = match self.mux_config() {
            Ok(config) => config,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        self.configure_peer_mux(key, &mut mux_config);
        let conn = connection::dial_with(path, &handshake, key, &refs, mux_config, |session| {
            self.install_forward_accept(session, ready.clone())
        })
        .await?;
        self.track_route(conn, ready, route, sync)
    }
    /// Authenticate a peer over an established forwarded mux stream.
    ///
    /// The stream must already have been accepted by the forwarding carrier.
    /// The caller must authenticate and authorize that carrier before handoff.
    /// It is reset if the handshake fails or the connection later closes.
    pub fn dial_forwarded_stream(
        &self,
        stream: mux::Stream,
        key: Key,
        via: ForwardVia,
    ) -> impl std::future::Future<Output = Result<Conn, Error>> + Send + '_ {
        let path = crate::path::FramedStream::from_mux(stream);
        async move {
            let route = match via.into_route() {
                Ok(route) => route,
                Err(error) => {
                    let _ = path.close().await;
                    return Err(error);
                }
            };
            self.start();
            if self.is_closed() {
                let _ = path.close().await;
                return Err(Error::Closed);
            }
            if key == self.0.cfg.handshake.keypair.public {
                let _ = path.close().await;
                return Err(Error::SelfPeer);
            }
            tokio::select! {
                result = self.dial_path_route(path, key, Some(route)) => result,
                _ = self.wait_closed() => Err(Error::Closed),
            }
        }
    }
    /// Accept an authenticated device over an established forwarded mux stream.
    ///
    /// A pending-handshake slot is held until admission and tracking complete.
    /// The caller must authenticate and authorize the carrier before handoff.
    pub fn accept_forwarded_stream(
        &self,
        stream: mux::Stream,
        via: ForwardVia,
    ) -> impl std::future::Future<Output = Result<Conn, Error>> + Send + '_ {
        let path = crate::path::FramedStream::from_mux(stream);
        async move {
            let route = match via.into_route() {
                Ok(route) => route,
                Err(error) => {
                    let _ = path.close().await;
                    return Err(error);
                }
            };
            self.start();
            let permit = match self.permit() {
                Ok(permit) => permit,
                Err(error) => {
                    let _ = path.close().await;
                    return Err(error);
                }
            };
            self.accept_path_route_elapsed(path, Some(route), Duration::ZERO, Some(permit))
                .await
        }
    }
    async fn request_forward(&self, carrier: &Conn, target: Key) -> Result<ForwardStream, Error> {
        let (network, id) = carrier.network_context().ok_or(Error::NotAdmitted)?;
        let network = network.upgrade().ok_or(Error::Closed)?;
        if !Arc::ptr_eq(&network, &self.0) {
            return Err(Error::NotAdmitted);
        }
        let tracked = network.tracked_connection(id).ok_or(Error::NotAdmitted)?;
        if tracked.peer_key() != carrier.peer_key() {
            return Err(Error::NotAdmitted);
        }
        let roster = network.cfg.roster.snapshot()?;
        let remote = roster
            .admit(&carrier.peer_key(), network.now_ms())
            .map(|(role, _)| role);
        if remote != Some(Role::Owner) || (carrier.forwarded() && !carrier.relayed()) {
            return Err(Error::Refused);
        }
        if carrier.error().is_some()
            || carrier.session().going_away()
            || (carrier.peer().is_some_and(|peer| peer.role == Role::Owner)
                && carrier.silence() > self.0.cfg.limits.suspect_after)
        {
            return Err(Error::Unreachable);
        }
        match crate::forward::request(
            carrier.session(),
            &target,
            self.0.cfg.limits.handshake_timeout,
        )
        .await
        {
            Ok(stream) => Ok(ForwardStream(Some(stream))),
            Err(error) => {
                let cause = match error {
                    crate::forward::Error::NotAdmitted => Error::NotAdmitted,
                    crate::forward::Error::Unreachable => Error::Unreachable,
                    crate::forward::Error::Busy => Error::Busy,
                    crate::forward::Error::Refused => Error::Refused,
                    crate::forward::Error::UnknownStatus(status) => {
                        Error::UnknownForwardStatus(status)
                    }
                    crate::forward::Error::Timeout => return Err(Error::Timeout),
                    crate::forward::Error::Mux(error) => return Err(error.into()),
                    crate::forward::Error::Handshake(error) => return Err(error.into()),
                    crate::forward::Error::Io(error) => return Err(error.into()),
                };
                Err(Error::Forward {
                    target: key_hex(&target),
                    source: Box::new(cause),
                })
            }
        }
    }
    /// Ask an authenticated owner node to forward a connection to `target`.
    ///
    /// The forwarding request and end-to-end handshake share the configured
    /// handshake timeout. A refused or cancelled request resets its stream.
    /// The node reports whether the target is admitted and reachable, including
    /// when the target is the requester or the forwarding node itself.
    pub async fn dial_via_node(&self, carrier: &Conn, target: Key) -> Result<Conn, Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        let operation = async {
            let mut stream = self.request_forward(carrier, target).await?;
            self.dial_forwarded_stream(stream.take()?, target, ForwardVia::Node(carrier.peer_key()))
                .await
        };
        tokio::select! {
            result = tokio::time::timeout(self.0.cfg.limits.handshake_timeout, operation) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }
    /// Dial a peer's direct WebSocket endpoint using its pinned Noise key.
    /// The local roster need not yet admit the peer.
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
    fn track_route(
        &self,
        mut conn: Conn,
        ready: watch::Sender<Option<u64>>,
        route: Option<(String, bool)>,
        sync: Option<SyncSetup>,
    ) -> Result<Conn, Error> {
        self.start_admission_checks();
        if conn.is_dialer() {
            // Reap ended unknown connections before counting the bounded pool;
            // their asynchronous stream workers may not have run yet.
            let stale: Vec<_> = {
                let state = self.0.lock();
                state
                    .conns
                    .iter()
                    .flat_map(|(key, conns)| {
                        conns
                            .iter()
                            .filter(|tracked| {
                                !tracked.ever_admitted && tracked.conn.error().is_some()
                            })
                            .map(|tracked| (*key, tracked.id))
                    })
                    .collect()
            };
            for (key, id) in stale {
                self.0.remove(key, id);
            }
        }
        let key = conn.peer_key();
        conn.configure_compression(
            self.0.cfg.compression,
            self.0.cfg.limits.compression_memory,
            self.0.cfg.limits.compression_idle,
        );
        // Registration and installing the final-sync handler are one admission
        // operation with respect to concurrent roster revocation.
        let gate = self
            .0
            .extension_gate
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut state = self.0.lock();
        if state.closed {
            conn.close();
            return Err(Error::Closed);
        }
        let snapshot = match self.0.cfg.roster.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                conn.close();
                return Err(error.into());
            }
        };
        let mut peer = snapshot
            .admit(&key, self.0.now_ms())
            .map(|(role, name)| roster_peer(&snapshot, key, role, name));
        if peer.is_none() && (!conn.is_dialer() || snapshot.revoked(&key)) {
            conn.close();
            return Err(Error::NotAdmitted);
        }
        if peer.is_none() {
            let count = state
                .conns
                .values()
                .flatten()
                .filter(|tracked| !tracked.ever_admitted)
                .count();
            let replacing = state.conns.get(&key).is_some_and(|conns| {
                conns.len() >= self.0.cfg.limits.peer_conns
                    && conns.front().is_some_and(|old| !old.ever_admitted)
            });
            if count >= self.0.cfg.limits.unadmitted_conns && !replacing {
                conn.close();
                return Err(Error::Busy);
            }
        }
        let mut id = state.next_id;
        while state
            .conns
            .values()
            .flatten()
            .any(|tracked| tracked.id == id)
        {
            id = id.wrapping_add(1);
        }
        state.next_id = id.wrapping_add(1);
        if let (Some(peer), Some((_, relayed))) = (&mut peer, &route) {
            peer.forwarded = true;
            peer.relayed = *relayed;
        }
        let ever_admitted = peer.is_some();
        conn.set_forward_limit(
            self.0
                .cfg
                .limits
                .forwards_per_conn
                .saturating_add(self.0.cfg.limits.forwards_per_network),
        );
        conn.attach_network(Arc::downgrade(&self.0), id, peer, route);
        let conns = state.conns.entry(key).or_default();
        let evicted = if conns.len() >= self.0.cfg.limits.peer_conns {
            conns.pop_front()
        } else {
            None
        };
        if let Some(old) = &evicted {
            old.conn.close();
            self.0.owner_closed(&old.conn);
        }
        conns.push_back(Tracked {
            id,
            conn: conn.clone(),
            since: Instant::now(),
            ever_admitted,
            extensions: Arc::new(Mutex::new(ExtensionState {
                ended: false,
                services: [0; 256],
            })),
            start_lock: Arc::new(tokio::sync::Mutex::new(())),
            suspect: Arc::new(AtomicBool::new(false)),
            revoke: Arc::new(RevokeSlot::default()),
        });
        if let Some(old) = &evicted {
            state.inbox.remove(key, Some(old.id));
        }
        let attach = state
            .sync_binding
            .0
            .as_ref()
            .map(|binding| binding.0.clone());
        drop(state);
        if let Some(attach) = attach {
            match attach(conn.clone()) {
                Ok(handler) => {
                    if let Some(sync) = sync {
                        sync.ready.send_replace(Some(handler));
                    }
                }
                Err(()) => {
                    conn.close();
                    drop(gate);
                    self.0.remove(key, id);
                    if let Some(old) = evicted {
                        self.0.notify_ended(old);
                    }
                    return Err(Error::Configuration);
                }
            }
        }
        drop(gate);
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
        self.maybe_upgrade_rtc(&conn);
        Ok(conn)
    }
    fn probe_peer(&self, key: Key, newest: u64) {
        match self.0.probes.clone().try_acquire_owned() {
            Ok(permit) => self.probe_peer_with_permit(key, newest, permit),
            Err(tokio::sync::TryAcquireError::Closed) => {}
            Err(tokio::sync::TryAcquireError::NoPermits) => self.defer_probe_peer(key, newest),
        }
    }
    fn defer_probe_peer(&self, key: Key, newest: u64) {
        // Only peers still tracked can need ranking. Prune stale entries before
        // inserting so roster churn cannot grow this queue beyond its bound.
        let state = self.0.lock();
        if state.closed || !state.conns.contains_key(&key) {
            return;
        }
        let mut work = self
            .0
            .retirement_work
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        work.pending
            .retain(|peer, _| state.conns.contains_key(peer));
        if work.pending.len()
            >= state::MAX_OWNERS + state::MAX_MEMBERS + self.0.cfg.limits.unadmitted_conns
            && !work.pending.contains_key(&key)
        {
            return;
        }
        work.pending
            .entry(key)
            .and_modify(|id| *id = (*id).max(newest))
            .or_insert(newest);
        if work.running {
            return;
        }
        work.running = true;
        drop(work);
        drop(state);
        let weak = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            loop {
                let Some(inner) = weak.upgrade() else { return };
                let permit = match inner.probes.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        let mut work = inner
                            .retirement_work
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        work.pending.clear();
                        work.running = false;
                        return;
                    }
                };
                let next = {
                    let mut work = inner
                        .retirement_work
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    match work.pending.pop_first() {
                        Some(next) => next,
                        None => {
                            work.running = false;
                            return;
                        }
                    }
                };
                Network(inner).probe_peer_with_permit(next.0, next.1, permit);
            }
        });
    }
    fn probe_peer_with_permit(
        &self,
        key: Key,
        newest: u64,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let (newest, older): (u64, Vec<_>) = {
            let state = self.0.lock();
            let Some(conns) = state.conns.get(&key) else {
                return;
            };
            if state.closed {
                return;
            }
            let newest = if conns.iter().any(|conn| conn.id == newest) {
                newest
            } else if let Some(conn) = conns.back() {
                conn.id
            } else {
                return;
            };
            let older = conns.iter().filter(|c| c.id < newest).cloned().collect();
            (newest, older)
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
        let now = self.0.now_ms();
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
                .or_else(|| conns.back())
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
            .max_by_key(|c| (c.class(), c.conn.handshake_hash()))
            .or_else(|| {
                eligible
                    .iter()
                    .copied()
                    .max_by_key(|c| (c.class(), c.conn.handshake_hash()))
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
        if best.id == newest && busy > 2 {
            if shared || best.conn.is_dialer() {
                best.conn.close();
            }
        } else {
            for conn in retiring {
                conn.conn.session().go_away();
            }
        }
        self.0.changed();
    }
    /// Receive an application stream, including from a peer unknown at connection time.
    pub async fn accept_stream(&self) -> Result<(StreamPeer, Stream), Error> {
        let (peer, stream) = self.accept_any_stream().await?;
        let peer = peer.map(StreamPeer::from).unwrap_or_else(|| {
            let (forwarded, relayed) = stream.route();
            StreamPeer {
                key: stream.peer_key(),
                role: StreamPeerRole::Unknown,
                name: String::new(),
                node: [0; 16],
                forwarded,
                relayed,
            }
        });
        Ok((peer, stream))
    }
    /// Receive an application stream in round-robin order, including streams
    /// on connections dialed before their peer was locally admitted.
    ///
    /// The peer is `None` when it was unknown at connection time; its
    /// authenticated key remains available through [`Stream::peer_key`].
    pub async fn accept_any_stream(&self) -> Result<(Option<Peer>, Stream), Error> {
        loop {
            let notified = self.0.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let found = {
                let mut state = self.0.lock();
                if state.closed {
                    return Err(Error::Closed);
                }
                state.inbox.pop().map(|(key, id, stream)| {
                    let live = state.conns.get(&key).is_some_and(|conns| {
                        conns
                            .iter()
                            .any(|conn| conn.id == id && conn.conn.error().is_none())
                    });
                    (live, stream)
                })
            };
            if let Some((live, stream)) = found {
                if live {
                    return Ok((stream.peer().cloned(), stream));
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
    pub(crate) async fn connect(&self, key: Key) -> Result<Conn, Error> {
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
                .and_then(|cs| primary_tracked(cs, self.0.cfg.limits.suspect_after))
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
                        result = network.dial_peer(key) => result.map_err(Arc::new),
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
    pub(crate) fn primary(&self, key: Key) -> Result<Option<Conn>, Error> {
        let state = self.0.lock();
        if state.closed {
            return Err(Error::Closed);
        }
        Ok(state
            .conns
            .get(&key)
            .and_then(|cs| primary_tracked(cs, self.0.cfg.limits.suspect_after))
            .map(|c| c.conn.clone()))
    }
    pub(crate) fn handshake_timeout(&self) -> Duration {
        self.0.cfg.limits.handshake_timeout
    }
    #[cfg(test)]
    pub(crate) fn attach_relay_manager(&self, manager: crate::relay::manager::WeakManager) {
        *self
            .0
            .relay_manager
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(manager);
    }
    pub(crate) fn carrier(&self, key: Key) -> Option<Conn> {
        let state = self.0.lock();
        state
            .conns
            .get(&key)?
            .iter()
            .filter(|entry| {
                entry.conn.error().is_none()
                    && !entry.conn.session().going_away()
                    && !entry.silent(self.0.cfg.limits.suspect_after)
                    && (!entry.conn.forwarded() || entry.conn.relayed())
            })
            .max_by_key(|entry| (entry.class(), entry.id))
            .map(|entry| entry.conn.clone())
    }
    fn forwarders(&self, target: Key) -> Result<Vec<Conn>, Error> {
        let snapshot = self.0.cfg.roster.snapshot()?;
        let owners = snapshot.owners();
        let state = self.0.lock();
        let mut result = Vec::with_capacity(owners.len().min(crate::peer_scheduler::MAX_OWNERS));
        for owner in owners {
            if owner.conflict
                || owner.noise_key == target
                || owner.noise_key == self.0.cfg.handshake.keypair.public
            {
                continue;
            }
            let Some(conns) = state.conns.get(&owner.noise_key) else {
                continue;
            };
            let carrier = conns
                .iter()
                .filter(|tracked| {
                    tracked.conn.error().is_none()
                        && !tracked.conn.session().going_away()
                        && !tracked.silent(self.0.cfg.limits.suspect_after)
                        && (!tracked.conn.forwarded() || tracked.conn.relayed())
                })
                .max_by_key(|tracked| (tracked.class(), tracked.id));
            if let Some(carrier) = carrier {
                result.push(carrier.conn.clone());
            }
        }
        Ok(result)
    }
    async fn dial_peer(&self, key: Key) -> Result<Conn, Error> {
        let snapshot = self.0.cfg.roster.snapshot()?;
        match snapshot.admit(&key, self.0.now_ms()).map(|(role, _)| role) {
            Some(Role::Owner) => self.dial_owner_with_forwarding(key, true, None, None).await,
            Some(Role::Member) => self.dial_member(key).await,
            Some(Role::Guest) => Err(Error::Unreachable),
            None => Err(Error::Unreachable),
        }
    }
    async fn dial_member(&self, key: Key) -> Result<Conn, Error> {
        let carriers = self.forwarders(key)?;
        if carriers.is_empty() {
            return Err(Error::Unreachable);
        }
        let timeout = self.0.cfg.limits.handshake_timeout;
        let attempt = async {
            let mut candidates = Vec::with_capacity(carriers.len());
            for carrier in carriers {
                let network = self.clone();
                candidates.push(race::Candidate {
                    indirect: false,
                    dial: Box::new(move |mut cancelled| Box::pin(async move {
                        tokio::select! {
                            biased;
                            result = network.request_forward(&carrier, key) => result.map(|stream| (carrier, stream)),
                            _ = cancelled.changed() => Err(Error::Closed),
                        }
                    })),
                });
            }
            let (carrier, mut stream) = race::race(candidates, Duration::ZERO, timeout, timeout)
                .await
                .map_err(|error| Error::UnreachableCause(Box::new(error)))?;
            self.dial_forwarded_stream(stream.take()?, key, ForwardVia::Node(carrier.peer_key()))
                .await
        };
        tokio::time::timeout(timeout, attempt)
            .await
            .map_err(|_| Error::Timeout)?
    }
    async fn dial_owner_with_forwarding(
        &self,
        key: Key,
        include_forwarders: bool,
        selected_relays: Option<Vec<String>>,
        selected_endpoints: Option<Vec<String>>,
    ) -> Result<Conn, Error> {
        let snapshot = self.0.cfg.roster.snapshot()?;
        let owner = snapshot
            .owners()
            .iter()
            .find(|owner| owner.noise_key == key && !owner.conflict)
            .cloned()
            .ok_or(Error::Unreachable)?;
        let scheduler_round = selected_endpoints.is_some();
        let endpoints = selected_endpoints.unwrap_or(owner.endpoints);
        let relays = selected_relays.unwrap_or(owner.relays);
        let manager = self
            .0
            .relay_manager
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|manager| manager.upgrade());
        let carriers = if include_forwarders {
            self.forwarders(key)?
        } else {
            Vec::new()
        };
        let rtc = if scheduler_round {
            self.owner_rtc_candidate(key)
        } else {
            None
        };
        let mut candidates = Vec::with_capacity(
            endpoints.len()
                + carriers.len()
                + usize::from(rtc.is_some())
                + if manager.is_some() { relays.len() } else { 0 },
        );
        for endpoint in endpoints {
            let network = self.clone();
            candidates.push(race::Candidate {
                indirect: false,
                dial: Box::new(move |mut cancelled| {
                    Box::pin(async move {
                        tokio::select! {
                            biased;
                            result = network.dial_endpoint(&endpoint, key) => result,
                            _ = cancelled.changed() => Err(Error::Closed),
                        }
                    })
                }),
            });
        }
        if let Some(rtc) = rtc {
            candidates.push(rtc);
        }
        for carrier in carriers {
            let network = self.clone();
            candidates.push(race::Candidate {
                indirect: true,
                dial: Box::new(move |mut cancelled| {
                    Box::pin(async move {
                        tokio::select! {
                            biased;
                            result = network.dial_via_node(&carrier, key) => result,
                            _ = cancelled.changed() => Err(Error::Closed),
                        }
                    })
                }),
            });
        }
        if let Some(manager) = manager {
            for url in relays {
                let network = self.clone();
                let manager = manager.clone();
                let node = owner.node_id;
                candidates.push(race::Candidate {
                indirect: true,
                dial: Box::new(move |mut cancelled| Box::pin(async move {
                    tokio::select! {
                        biased;
                            result = crate::relay::network::dial_with_manager(&network, &manager, &url, node, key, network.0.cfg.limits.handshake_timeout) => result.map_err(|source| Error::RelayDial { url, source: Box::new(source) }),
                        _ = cancelled.changed() => Err(Error::Closed),
                    }
                })),
            });
            }
        }
        if candidates.is_empty() {
            return Err(Error::Unreachable);
        }
        race::race(
            candidates,
            self.0.cfg.limits.race_head_start,
            self.0.cfg.limits.direct_attempt,
            self.0.cfg.limits.indirect_attempt,
        )
        .await
        .map_err(|error| Error::UnreachableCause(Box::new(error)))
    }
    /// Open a stream over an existing connection, or connect to an admitted peer.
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
        let now = self.0.now_ms();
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
            #[cfg(test)]
            extension_open_tests::selected(self, &conn);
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
    /// Return the path currently selected for new streams, if any.
    pub fn path(&self, key: Key) -> Option<PathInfo> {
        let conn = self.primary(key).ok().flatten()?;
        Some(path_info(&conn))
    }
    /// Return connected peers ordered by Noise key.
    pub fn peers(&self) -> Vec<PeerState> {
        let state = self.0.lock();
        state
            .conns
            .values()
            .filter_map(|cs| {
                let conn = primary_tracked(cs, self.0.cfg.limits.suspect_after)?;
                Some(PeerState {
                    peer: StreamPeer::from_connection(&conn.conn),
                    path: path_info(&conn.conn),
                    rtt: conn.conn.rtt(),
                    since: conn.since,
                })
            })
            .collect()
    }
    /// Return selected connections in key order, including peers that were
    /// not locally admitted when their connections were dialed.
    pub fn peer_connections(&self) -> Vec<PeerConnectionState> {
        let state = self.0.lock();
        state
            .conns
            .iter()
            .filter_map(|(key, conns)| {
                let conn = primary_tracked(conns, self.0.cfg.limits.suspect_after)?;
                Some(PeerConnectionState {
                    key: *key,
                    peer: conn.conn.peer().cloned(),
                    path: path_info(&conn.conn),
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
        self.reset_rtc_mapper();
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
            let mut active = BTreeMap::new();
            let max_probes = network.0.cfg.limits.peer_conns
                * (state::MAX_OWNERS + state::MAX_MEMBERS)
                + network.0.cfg.limits.unadmitted_conns
                + MAX_RELAY_CARRIERS
                + crate::relay::manager::MAX_SESSIONS;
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
                    let mut conns: Vec<_> =
                        {
                            let state = network.0.lock();
                            state
                                .conns
                                .values()
                                .flatten()
                                .map(|tracked| {
                                    (ProbeKey::Device(tracked.id), tracked.conn.session().clone())
                                })
                                .chain(state.relay_carriers.iter().map(|(&id, conn)| {
                                    (ProbeKey::Carrier(id), conn.session().clone())
                                }))
                                .collect()
                        };
                    let manager = network
                        .0
                        .relay_manager
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .and_then(|manager| manager.upgrade());
                    if let Some(manager) = manager {
                        conns.extend(
                            manager
                                .active_sessions()
                                .into_iter()
                                .map(|(url, session)| (ProbeKey::Registration(url), session)),
                        );
                    }
                    for (id, session) in conns {
                        if let Some(previous) = active.get(&id) {
                            if matches!(id, ProbeKey::Registration(_))
                                && !session.same_session(previous)
                            {
                                network
                                    .0
                                    .probe_work
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .pending = true;
                            }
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
                        active.insert(id.clone(), session.clone());
                        let timeout = network.0.cfg.limits.probe_timeout;
                        probes.push(async move {
                            let _ = session.probe(timeout).await;
                            id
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
                                    let operation = async {
                            let started = tokio::time::Instant::now();
                            let path = tokio::time::timeout(network.0.cfg.limits.handshake_timeout, WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE))
                                .await.map_err(|_| Error::Timeout)??;
                            network.accept_path_elapsed(path, started.elapsed(), permit).await
                        };
                                    tokio::select! { result = operation => drop(result), _ = network.wait_closed() => {} }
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
        let binding = state.sync_binding.0.take();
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
        self.0.relay_registrations.close();
        drop(binding);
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
        assert_eq!(inbox.pop(), Some((one, 1, 10)));
        assert_eq!(inbox.pop(), Some((two, 2, 20)));
        assert_eq!(inbox.pop(), Some((one, 1, 11)));
        assert_eq!(inbox.pop(), None);
        assert_eq!(inbox.push(three, 3, 30, 2, 3), Ok(()));
        assert_eq!(inbox.pop(), Some((three, 3, 30)));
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
        assert_eq!(inbox.pop(), Some((one, 2, 20)));
        assert_eq!(inbox.pop(), None);
        assert_eq!(inbox.push(one, 2, 21, 4, 8), Ok(()));
        inbox.remove(one, None);
        assert_eq!(inbox.total, 0);
        assert_eq!(inbox.pop(), None);
    }
}

#[cfg(test)]
mod extension_open_tests;

#[cfg(test)]
mod closed_owner_tests {
    use super::ClosedOwners;
    use crate::peer_scheduler::{MAX_OWNERS, Owner, Scheduler};
    use std::time::{Duration, Instant};

    #[test]
    fn short_lived_connection_backs_off_before_it_is_observed_live() {
        let now = Instant::now();
        let key = [1; 32];
        let owner = Owner {
            key,
            endpoints: vec!["ws://example.test/".into()],
            live: false,
            indirect: false,
            relays: vec![],
        };
        let mut scheduler = Scheduler::new([0; 32]);
        scheduler.update(&[owner], now, 0.5).unwrap();
        assert_eq!(scheduler.due(now).0.len(), 1);
        let mut pending = ClosedOwners::default();
        pending.record(key);
        assert_eq!(
            pending.apply(&mut scheduler, now, || 0.5).get(&key),
            Some(&1)
        );
        scheduler.complete(&key, true, now, 0.5);
        let (due, next) = scheduler.due(now);
        assert!(due.is_empty());
        assert_eq!(next, Some(now + Duration::from_secs(2)));
        assert_eq!(scheduler.due(now + Duration::from_secs(2)).0.len(), 1);
    }

    #[test]
    fn closure_queue_is_bounded_and_backoff_counts_saturate() {
        let mut pending = ClosedOwners::default();
        for byte in 1..=(MAX_OWNERS as u8 + 1) {
            pending.record([byte; 32]);
        }
        assert_eq!(pending.0.len(), MAX_OWNERS);
        assert!(!pending.0.contains_key(&[MAX_OWNERS as u8 + 1; 32]));
        for _ in 0..100 {
            pending.record([1; 32]);
        }
        assert_eq!(pending.0.get(&[1; 32]), Some(&9));
    }
}

#[cfg(test)]
mod feed_order_tests {
    use super::*;
    use crate::{
        identity::{Keypair, Signer},
        proto::v1::RecordPayload,
        roster::{network_id, record, store::MemoryStore},
    };

    struct SilentRelay;
    impl mux::RecordTransport for SilentRelay {
        async fn send_record(&self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        async fn receive_record(&self, _: &mut [u8]) -> std::io::Result<usize> {
            std::future::pending().await
        }
        async fn close(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn network_change_probes_configured_manager_registrations() {
        use crate::relay::manager::{self, Dialer};

        let signer = Signer::from_seed(&[9; 32]);
        let network_id = network_id(&signer.public(), "keywire").unwrap();
        let local = Keypair::from_private([1; 32]);
        let genesis = record::sign(
            &signer,
            &network_id,
            &RecordPayload {
                kind: 3,
                seq: 1,
                subject_noise_key: local.public.to_vec().into(),
                subject_signing_key: signer.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![1; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let (roster, _) = Roster::open(
            network_id,
            "keywire",
            Arc::new(MemoryStore::default()),
            now_ms(),
        )
        .unwrap();
        roster.apply(&[genesis], now_ms()).unwrap();
        let network = Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: network_id,
                keypair: local,
                features: 0,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: Arc::new(roster),
            domain: Default::default(),
            host_secret: None,
            limits: Limits {
                probe_timeout: Duration::from_millis(100),
                ..Limits::default()
            },
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let session = mux::Session::new(Arc::new(SilentRelay), mux::Config::default()).unwrap();
        let on_demand = mux::Session::new(Arc::new(SilentRelay), mux::Config::default()).unwrap();
        let dial_session = session.clone();
        let other_session = on_demand.clone();
        let dial: Dialer = Arc::new(move |url| {
            let session = if url.contains("on-demand") {
                other_session.clone()
            } else {
                dial_session.clone()
            };
            Box::pin(async move { Ok(session) })
        });
        let manager = manager::Manager::new(
            vec!["ws://relay.example/".into()],
            manager::Config::default(),
            dial,
        )
        .unwrap();
        network.attach_relay_manager(manager.downgrade());
        tokio::time::timeout(Duration::from_secs(2), async {
            while !manager.status()[0].connected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let lease = manager
            .acquire("ws://on-demand.example/", Duration::from_secs(2))
            .await
            .unwrap();
        let registrations = manager.registrations();
        let watches: Vec<_> = (0..crate::relay::watch::MAX_WATCHES)
            .map(|_| registrations.watch().unwrap())
            .collect();
        assert!(matches!(
            registrations.watch(),
            Err(crate::relay::watch::Error::Busy)
        ));
        network.network_changed();
        let error = tokio::time::timeout(Duration::from_secs(2), session.closed())
            .await
            .unwrap();
        assert!(matches!(error, mux::SessionError::Timeout));
        let error = tokio::time::timeout(Duration::from_secs(2), on_demand.closed())
            .await
            .unwrap();
        assert!(matches!(error, mux::SessionError::Timeout));
        drop((lease, watches));
        network.close();
        manager.close();
    }

    struct ResponsiveRelay {
        pending: tokio::sync::mpsc::Sender<[u8; 8]>,
        replies: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<[u8; 8]>>,
        first_received: tokio::sync::Notify,
        release_first: tokio::sync::Notify,
        count: std::sync::atomic::AtomicUsize,
    }
    impl mux::RecordTransport for ResponsiveRelay {
        async fn send_record(&self, mut record: &[u8]) -> std::io::Result<()> {
            while !record.is_empty() {
                let (frame, rest) = mux::decode_frame(record).map_err(std::io::Error::other)?;
                if let mux::Frame::Ping(payload) = frame {
                    self.count.fetch_add(1, Ordering::SeqCst);
                    self.pending
                        .send(payload)
                        .await
                        .map_err(std::io::Error::other)?;
                }
                record = rest;
            }
            Ok(())
        }
        async fn receive_record(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let mut replies = self.replies.lock().await;
            let payload = replies
                .recv()
                .await
                .ok_or_else(|| std::io::Error::other("closed"))?;
            if self.count.load(Ordering::SeqCst) == 2 {
                self.first_received.notify_one();
                self.release_first.notified().await;
            }
            let record =
                mux::encode_frame(&mux::Frame::Pong(payload)).map_err(std::io::Error::other)?;
            buffer[..record.len()].copy_from_slice(&record);
            Ok(record.len())
        }
        async fn close(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn overlapping_network_changes_do_not_repeat_probes_for_active_registrations() {
        use crate::relay::manager::{self, Dialer};
        let signer = Signer::from_seed(&[9; 32]);
        let network_id = network_id(&signer.public(), "keywire").unwrap();
        let local = Keypair::from_private([1; 32]);
        let genesis = record::sign(
            &signer,
            &network_id,
            &RecordPayload {
                kind: 3,
                seq: 1,
                subject_noise_key: local.public.to_vec().into(),
                subject_signing_key: signer.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![1; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let (roster, _) = Roster::open(
            network_id,
            "keywire",
            Arc::new(MemoryStore::default()),
            now_ms(),
        )
        .unwrap();
        roster.apply(&[genesis], now_ms()).unwrap();
        let network = Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: network_id,
                keypair: local,
                features: 0,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: Arc::new(roster),
            domain: Default::default(),
            host_secret: None,
            limits: Limits {
                probe_timeout: Duration::from_secs(2),
                ..Limits::default()
            },
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let (sender, receiver) = tokio::sync::mpsc::channel(8);
        let transport = Arc::new(ResponsiveRelay {
            pending: sender,
            replies: tokio::sync::Mutex::new(receiver),
            first_received: tokio::sync::Notify::new(),
            release_first: tokio::sync::Notify::new(),
            count: std::sync::atomic::AtomicUsize::new(0),
        });
        let responsive = mux::Session::new(transport.clone(), mux::Config::default()).unwrap();
        let silent = mux::Session::new(Arc::new(SilentRelay), mux::Config::default()).unwrap();
        let session_view = responsive.clone();
        let dial: Dialer = Arc::new(move |url| {
            let session = if url.contains("fast") {
                responsive.clone()
            } else {
                silent.clone()
            };
            Box::pin(async move { Ok(session) })
        });
        let manager = manager::Manager::new(
            vec!["ws://fast.example/".into(), "ws://silent.example/".into()],
            manager::Config::default(),
            dial,
        )
        .unwrap();
        network.attach_relay_manager(manager.downgrade());
        tokio::time::timeout(Duration::from_secs(2), async {
            while manager
                .status()
                .iter()
                .filter(|status| status.connected)
                .count()
                != 2
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while session_view.rtt().is_zero() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        network.network_changed();
        tokio::time::timeout(Duration::from_secs(2), transport.first_received.notified())
            .await
            .unwrap();
        network.network_changed();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if !network.0.probe_work.lock().unwrap().pending {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        transport.release_first.notify_one();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(transport.count.load(Ordering::SeqCst), 2);
        network.close();
        manager.close();
    }

    #[test]
    fn waiting_feed_update_reads_the_latest_roster() {
        let signer = Signer::from_seed(&[9; 32]);
        let network_id = network_id(&signer.public(), "keywire").unwrap();
        let local = Keypair::from_private([1; 32]);
        let owner = Keypair::from_private([2; 32]);
        let genesis = record::sign(
            &signer,
            &network_id,
            &RecordPayload {
                kind: 3,
                seq: 1,
                subject_noise_key: owner.public.to_vec().into(),
                subject_signing_key: signer.public().to_vec().into(),
                name: "owner".into(),
                node_id: vec![1; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let grant = record::sign(
            &signer,
            &network_id,
            &RecordPayload {
                kind: 1,
                seq: now_ms() as u64,
                subject_noise_key: local.public.to_vec().into(),
                expires_ms: (now_ms() + 3_600_000) as u64,
                name: "member".into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        let (roster, _) = Roster::open(
            network_id,
            "keywire",
            Arc::new(MemoryStore::default()),
            now_ms(),
        )
        .unwrap();
        roster.apply(&[genesis], now_ms()).unwrap();
        let roster = Arc::new(roster);
        let captured = Arc::new(Mutex::new(None));
        let captured_feed = captured.clone();
        let extension = extension::Extension::new(16, |_, _| async {})
            .unwrap()
            .on_attach(move |attachment| {
                *captured_feed.lock().unwrap() = Some(attachment.role);
                Ok(())
            });
        let local_key = local.public;
        let network = Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: network_id,
                keypair: local,
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: roster.clone(),
            domain: Default::default(),
            host_secret: None,
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![extension],
        })
        .unwrap();
        let feeds = network.0.feeds.lock().unwrap();
        let (started, waiting) = std::sync::mpsc::sync_channel(1);
        let inner = network.0.clone();
        let updater = std::thread::spawn(move || {
            started.send(()).unwrap();
            inner.update_feeds().unwrap();
        });
        waiting.recv().unwrap();
        let changing_roster = roster.clone();
        let applying = std::thread::spawn(move || {
            changing_roster.apply(&[grant], now_ms()).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        while roster
            .snapshot()
            .unwrap()
            .admit(&local_key, now_ms())
            .is_none()
        {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        drop(feeds);
        updater.join().unwrap();
        applying.join().unwrap();
        let feed = captured.lock().unwrap().clone().unwrap();
        assert_eq!(feed.state().role, Some(Role::Member));
        assert_eq!(feed.state().generation, 2);
        assert_eq!(feed.state().roster, 2);
        network.close();
    }
}
