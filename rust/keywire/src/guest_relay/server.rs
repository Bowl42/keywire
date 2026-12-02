//! Relay handshake admission and bounded forwarding for guest sessions.
use super::{GuestSessionLimits, GuestSessionPermit, GuestSessionSlots, RelayGuest, admit_guest};
use crate::{
    connection::{self, Conn},
    identity::{Domain, Key, Keypair},
    mux,
    noise::{self, Handshake, NoisePattern},
    path::Path,
    roster::state::{Rank, Role, State as RosterState},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, watch},
};

/// Limits and identity for a relay serving guest and member sessions.
#[derive(Debug, Clone)]
pub struct Config {
    /// Relay Noise keypair.
    pub keypair: Keypair,
    /// Signature domain used for device and guest credentials.
    pub domain: Domain,
    /// Limits on relay guest sessions.
    pub guests: GuestSessionLimits,
    /// Maximum pending handshakes; zero selects 64.
    pub pending_handshakes: usize,
    /// Maximum member and owner sessions; zero selects 1024.
    pub sessions: usize,
    /// Maximum member and owner sessions per network; zero selects 64.
    pub sessions_per_network: usize,
    /// Maximum forwarded streams per session; zero selects 8.
    pub forwards_per_session: usize,
    /// Maximum simultaneous incoming forwards per owner; zero selects 64.
    pub forwards_per_node: usize,
    /// Maximum duration for the complete handshake; zero selects 10 seconds.
    pub handshake_timeout: Duration,
    /// Maximum duration to establish a forwarded stream; zero selects 30 seconds.
    pub forward_timeout: Duration,
    /// Maximum session lifetime; zero selects 24 hours.
    pub max_lifetime: Duration,
    /// Multiplexer limits for each session.
    pub mux: mux::Config,
}
/// A relay setup, admission, or transport failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration contains a value the runtime cannot use.
    #[error("invalid relay configuration")]
    Configuration,
    /// The relay has closed.
    #[error("relay closed")]
    Closed,
    /// A session limit has been reached.
    #[error("relay session limit reached")]
    Busy,
    /// The peer's handshake or credentials were refused.
    #[error("relay handshake refused")]
    Refused,
    /// The handshake exceeded its deadline.
    #[error("relay handshake timed out")]
    Timeout,
    /// The transport failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Session setup failed.
    #[error(transparent)]
    Connection(#[from] connection::Error),
}
#[derive(Debug, Clone, Copy)]
struct Claim {
    signing: Key,
    rank: Rank,
}
#[derive(Debug, Clone)]
enum Peer {
    Guest(RelayGuest),
    Member,
    Owner { node: [u8; 16], claim: Claim },
}
struct Entry {
    network: [u8; 32],
    key: Key,
    peer: Peer,
    conn: Option<Conn>,
    _guest_permit: Option<GuestSessionPermit>,
    incoming: Arc<Semaphore>,
}
#[derive(Default)]
struct State {
    closed: bool,
    next: u64,
    sessions: BTreeMap<u64, Entry>,
    owners: BTreeMap<([u8; 32], [u8; 16]), u64>,
    registering: BTreeSet<([u8; 32], [u8; 16])>,
}
struct Inner {
    cfg: Config,
    guests: GuestSessionSlots,
    state: Mutex<State>,
    pending: Arc<Semaphore>,
    shutdown: watch::Sender<bool>,
}
impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for entry in state.sessions.values() {
            if let Some(conn) = &entry.conn {
                conn.close();
            }
        }
    }
}
/// A bounded relay accepting owner, member, and guest paths.
#[derive(Clone)]
pub struct Relay(Arc<Inner>);
impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay").finish_non_exhaustive()
    }
}
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}
fn nonzero(value: usize, default: usize) -> usize {
    if value == 0 { default } else { value }
}
fn default_duration(value: Duration, default: Duration) -> Duration {
    if value.is_zero() { default } else { value }
}
impl Relay {
    /// Creates the relay, normalizing zero limits to Go defaults.
    pub fn new(mut cfg: Config) -> Result<Self, Error> {
        if !cfg.keypair.valid() {
            return Err(Error::Configuration);
        }
        cfg.sessions = nonzero(cfg.sessions, 1024);
        cfg.pending_handshakes = nonzero(cfg.pending_handshakes, 64);
        cfg.sessions_per_network = nonzero(cfg.sessions_per_network, 64);
        cfg.forwards_per_session = nonzero(cfg.forwards_per_session, 8);
        cfg.forwards_per_node = nonzero(cfg.forwards_per_node, 64);
        if cfg.pending_handshakes > Semaphore::MAX_PERMITS
            || cfg.forwards_per_session > Semaphore::MAX_PERMITS
            || cfg.forwards_per_node > Semaphore::MAX_PERMITS
        {
            return Err(Error::Configuration);
        }
        cfg.handshake_timeout = default_duration(cfg.handshake_timeout, Duration::from_secs(10));
        cfg.forward_timeout = default_duration(cfg.forward_timeout, Duration::from_secs(30));
        cfg.max_lifetime = default_duration(cfg.max_lifetime, Duration::from_secs(24 * 3600));
        let now = std::time::Instant::now();
        if [cfg.handshake_timeout, cfg.forward_timeout, cfg.max_lifetime]
            .into_iter()
            .any(|duration| now.checked_add(duration).is_none())
        {
            return Err(Error::Configuration);
        }
        let guests = GuestSessionSlots::new(cfg.guests);
        let (shutdown, _) = watch::channel(false);
        let pending = Arc::new(Semaphore::new(cfg.pending_handshakes));
        Ok(Self(Arc::new(Inner {
            cfg,
            guests,
            state: Mutex::new(State::default()),
            pending,
            shutdown,
        })))
    }
    /// Accepts a relay path for the network named by its endpoint.
    /// A failed handshake closes the path. The returned connection remains
    /// owned by the relay until it ends or the relay closes.
    pub async fn accept_path<P: Path + 'static>(
        &self,
        path: P,
        network: [u8; 32],
    ) -> Result<Conn, Error> {
        let permit = match self.0.pending.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _ = path.close().await;
                return Err(Error::Busy);
            }
        };
        let timeout = self.0.cfg.handshake_timeout;
        let mut bytes = vec![0; noise::MAX_MESSAGE + 34];
        let mut shutdown = self.0.shutdown.subscribe();
        if *shutdown.borrow() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let result = tokio::select! {
            _ = shutdown.changed() => { let _ = path.close().await; return Err(Error::Closed); },
            result = tokio::time::timeout(timeout, async {
            let n = path.receive(&mut bytes).await?;
            let (named, first) = noise::parse_relay_header(bytes.get(..n).ok_or(Error::Refused)?)
                .map_err(|_| Error::Refused)?;
            if named != network {
                return Err(Error::Refused);
            }
            let mut hs = Handshake::new(noise::Config {
                pattern: NoisePattern::Xx,
                initiator: false,
                static_key: self.0.cfg.keypair.clone(),
                prologue: noise::relay_prologue(&network),
                remote_static: None,
                psk: None,
                ephemeral: None,
            })
            .map_err(|_| Error::Refused)?;
            if !hs
                .read_message(first)
                .map_err(|_| Error::Refused)?
                .is_empty()
            {
                return Err(Error::Refused);
            }
            let welcome = noise::encode_payload(&crate::proto::v1::RelayWelcome::default())
                .map_err(|_| Error::Refused)?;
            path.send(&hs.write_message(&welcome).map_err(|_| Error::Refused)?)
                .await?;
            let binding = hs.hash();
            let n = path.receive(&mut bytes[..noise::MAX_MESSAGE]).await?;
            let payload = hs
                .read_message(bytes.get(..n).ok_or(Error::Refused)?)
                .map_err(|_| Error::Refused)?;
            let hello = noise::decode_relay_hello(&payload).map_err(|_| Error::Refused)?;
            let key = hs.remote_static().ok_or(Error::Refused)?;
            let now = now_ms();
            let (peer, guest_permit) = if hello.guest.is_some() {
                let guest = admit_guest(&hello, network, key, &binding, now, &self.0.cfg.domain)
                    .map_err(|_| Error::Refused)?;
                let permit = self
                    .0
                    .guests
                    .try_acquire(network, &guest)
                    .map_err(|_| Error::Busy)?;
                (Peer::Guest(guest), Some(permit))
            } else {
                if hello.invite.is_some()
                    || !hello.invite_signature.is_empty()
                    || hello.knock
                    || !hello.pair_node.is_empty()
                {
                    return Err(Error::Refused);
                }
                let records: Vec<Vec<u8>> =
                    hello.records.iter().map(|record| record.to_vec()).collect();
                let mut roster = RosterState::new(network, self.0.cfg.domain.as_str())
                    .map_err(|_| Error::Refused)?;
                let result = roster.apply(&records, now).map_err(|_| Error::Refused)?;
                if result.results.iter().any(|result| !result.accepted) {
                    return Err(Error::Refused);
                }
                let role = roster.admit(&key, now).ok_or(Error::Refused)?.0;
                let peer = match role {
                    Role::Member => {
                        if roster.members(now).iter().any(|member| {
                            member.noise_key == key && member.expires_ms <= now.max(0) as u64
                        }) {
                            return Err(Error::Refused);
                        }
                        Peer::Member
                    }
                    Role::Owner => {
                        let owner = roster
                            .owners()
                            .iter()
                            .find(|owner| owner.noise_key == key && !owner.conflict)
                            .ok_or(Error::Refused)?;
                        let (signing, rank) = roster.owner_rank(&key).ok_or(Error::Refused)?;
                        Peer::Owner {
                            node: owner.node_id,
                            claim: Claim { signing, rank },
                        }
                    }
                };
                (peer, None)
            };
            Ok((hs, key, peer, guest_permit))
            }) => result,
        };
        drop(permit);
        let (hs, key, peer, guest_permit) = match result {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                let _ = path.close().await;
                return Err(error);
            }
            Err(_) => {
                let _ = path.close().await;
                return Err(Error::Timeout);
            }
        };
        self.attach(path, network, hs, key, peer, guest_permit)
            .await
    }
    async fn attach<P: Path + 'static>(
        &self,
        path: P,
        network: [u8; 32],
        hs: Handshake,
        key: Key,
        peer: Peer,
        guest_permit: Option<GuestSessionPermit>,
    ) -> Result<Conn, Error> {
        let owner_key = match &peer {
            Peer::Owner { node, .. } if *node != [0; 16] => Some((network, *node)),
            _ => None,
        };
        let reservation_result = (|| {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return Err(Error::Closed);
            }
            if owner_key.is_some_and(|owner| state.registering.contains(&owner)) {
                return Err(Error::Busy);
            }
            let old = owner_key.and_then(|owner| state.owners.get(&owner).copied());
            if let Some(old_id) = old {
                let old_entry = state.sessions.get(&old_id).ok_or(Error::Refused)?;
                let replace = match (&peer, &old_entry.peer) {
                    (
                        Peer::Owner { claim, .. },
                        Peer::Owner {
                            claim: previous, ..
                        },
                    ) => {
                        key == old_entry.key
                            || (claim.signing == previous.signing && claim.rank > previous.rank)
                    }
                    _ => false,
                };
                if !replace {
                    return Err(Error::Refused);
                }
            }
            if !matches!(peer, Peer::Guest(_)) {
                let total = state
                    .sessions
                    .values()
                    .filter(|entry| !matches!(entry.peer, Peer::Guest(_)))
                    .count();
                let per_network = state
                    .sessions
                    .values()
                    .filter(|entry| {
                        entry.network == network && !matches!(entry.peer, Peer::Guest(_))
                    })
                    .count();
                let replacement = usize::from(old.is_some());
                if total.saturating_sub(replacement) >= self.0.cfg.sessions
                    || per_network.saturating_sub(replacement) >= self.0.cfg.sessions_per_network
                {
                    return Err(Error::Busy);
                }
            }
            let id = state.next;
            state.next = state.next.wrapping_add(1);
            if let Some(owner) = owner_key {
                state.registering.insert(owner);
            }
            state.sessions.insert(
                id,
                Entry {
                    network,
                    key,
                    peer: peer.clone(),
                    conn: None,
                    _guest_permit: guest_permit,
                    incoming: Arc::new(Semaphore::new(self.0.cfg.forwards_per_node)),
                },
            );
            Ok((id, old))
        })();
        let (id, old) = match reservation_result {
            Ok(result) => result,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        struct Reservation {
            inner: Weak<Inner>,
            id: u64,
            owner: Option<([u8; 32], [u8; 16])>,
            active: bool,
        }
        impl Drop for Reservation {
            fn drop(&mut self) {
                if self.active
                    && let Some(inner) = self.inner.upgrade()
                {
                    let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.sessions.remove(&self.id);
                    if let Some(owner) = self.owner {
                        state.registering.remove(&owner);
                    }
                }
            }
        }
        let mut reservation = Reservation {
            inner: Arc::downgrade(&self.0),
            id,
            owner: owner_key,
            active: true,
        };
        let mut mux_config = self.0.cfg.mux.clone();
        mux_config.refuse_application = true;
        mux_config.extensions = None;
        let (ready, _) = watch::channel(false);
        let handler_ready = ready.clone();
        let weak = Arc::downgrade(&self.0);
        let forward_slots = Arc::new(Semaphore::new(self.0.cfg.forwards_per_session));
        let handler_peer = peer.clone();
        let conn = connection::setup_with(
            path,
            hs,
            key,
            0,
            (false, false),
            mux_config,
            move |session| {
                session.register_service(2, move |mut stream| {
                    let Ok(slot) = forward_slots.clone().try_acquire_owned() else {
                        tokio::spawn(async move {
                            let _ = stream.write_all(&[4]).await;
                            let _ = stream.close_write();
                        });
                        return;
                    };
                    let inner = weak.clone();
                    let peer = handler_peer.clone();
                    let mut ready = handler_ready.subscribe();
                    tokio::spawn(async move {
                        let _slot = slot;
                        while !*ready.borrow_and_update() {
                            if ready.changed().await.is_err() {
                                let _ = stream.reset(mux::CODE_CANCEL);
                                return;
                            }
                        }
                        let Some(inner) = inner.upgrade() else {
                            let _ = stream.reset(mux::CODE_CANCEL);
                            return;
                        };
                        forward(inner, id, peer, stream).await;
                    });
                })
            },
        )
        .await?;
        let replaced = {
            let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                conn.close();
                return Err(Error::Closed);
            }
            let Some(entry) = state.sessions.get_mut(&id) else {
                conn.close();
                return Err(Error::Closed);
            };
            entry.conn = Some(conn.clone());
            if let Some(owner) = owner_key {
                state.registering.remove(&owner);
                state.owners.insert(owner, id);
            }
            old.and_then(|old| state.sessions.remove(&old))
                .and_then(|entry| entry.conn)
        };
        reservation.active = false;
        ready.send_replace(true);
        if let Some(old) = replaced {
            old.close();
        }
        let weak = Arc::downgrade(&self.0);
        let worker = conn.clone();
        let lifetime = self.0.cfg.max_lifetime;
        let expiry = match &peer {
            Peer::Guest(guest) if guest.expires_ms != 0 => Some(Duration::from_millis(
                guest.expires_ms.saturating_sub(now_ms()).max(0) as u64,
            )),
            _ => None,
        };
        tokio::spawn(async move {
            let expiry = expiry.unwrap_or(lifetime).min(lifetime);
            tokio::select! { _ = worker.closed() => {}, _ = tokio::time::sleep(expiry) => worker.close() }
            if let Some(inner) = weak.upgrade() {
                let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                state.sessions.remove(&id);
                if let Some(owner) = owner_key
                    && state.owners.get(&owner) == Some(&id)
                {
                    state.owners.remove(&owner);
                }
            }
        });
        Ok(conn)
    }
    /// Close all live sessions and refuse subsequent paths.
    pub fn close(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        self.0.shutdown.send_replace(true);
        for entry in state.sessions.values() {
            if let Some(conn) = &entry.conn {
                conn.close();
            }
        }
    }
    /// Return the number of live or currently attaching relay sessions.
    pub fn sessions(&self) -> usize {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }
}
async fn forward(inner: Arc<Inner>, source: u64, peer: Peer, mut stream: mux::Stream) {
    let timeout = inner.cfg.forward_timeout;
    let setup = tokio::time::timeout(timeout, async {
        let mut node = [0; 16];
        stream.read_exact(&mut node).await?;
        if let Peer::Guest(guest) = &peer
            && !guest.permits_target(node)
        {
            stream.write_all(&[5]).await?;
            let _ = stream.close_write();
            return Ok(None);
        }
        let target = {
            let state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .sessions
                .get(&source)
                .and_then(|source| state.owners.get(&(source.network, node)))
                .and_then(|target_id| state.sessions.get(target_id))
                .and_then(|target| {
                    target
                        .conn
                        .clone()
                        .map(|conn| (conn, target.incoming.clone()))
                })
        };
        let Some((target, incoming)) = target else {
            stream.write_all(&[3]).await?;
            let _ = stream.close_write();
            return Ok(None);
        };
        let Ok(permit) = incoming.try_acquire_owned() else {
            stream.write_all(&[4]).await?;
            let _ = stream.close_write();
            return Ok(None);
        };
        let outbound = match target.session().open_service_stream(3).await {
            Ok(outbound) => outbound,
            Err(_) => {
                stream.write_all(&[3]).await?;
                let _ = stream.close_write();
                return Ok(None);
            }
        };
        stream.write_all(&[1]).await?;
        Ok::<_, std::io::Error>(Some((target, permit, outbound)))
    })
    .await;
    drop(inner);
    if let Ok(Ok(Some((target, _permit, mut outbound)))) = setup {
        tokio::select! { _ = tokio::io::copy_bidirectional(&mut stream, &mut outbound) => {}, _ = target.closed() => {} }
        let _ = outbound.reset(mux::CODE_CANCEL);
    } else if !matches!(setup, Ok(Ok(None))) {
        let _ = stream.reset(mux::CODE_CANCEL);
    }
}
