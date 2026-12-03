//! Relay session serving over established message paths.
//!
//! This layer performs the relay handshake, admission, session accounting,
//! and forwarding. An HTTP host is responsible for validating the request
//! path and upgrading it to a bounded WebSocket path before calling `serve`.

use crate::{
    forward,
    identity::{Domain, Key, Keypair, NetworkId, NodeId},
    mux::{self, Session, Stream},
    path::{NoiseTransport, Path},
    relay::{
        self,
        admission::{self, Admission},
        sessions::{self, Id, Sessions},
    },
};
use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::AsyncWriteExt,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

/// The service on which an owner publishes a discovery listing to a relay.
pub const DISCOVERY_SERVICE: u8 = 6;

/// An owner registration passed to a relay service.
#[derive(Debug, Clone)]
pub struct Registration {
    /// The identity of this particular session.
    pub id: Id,
    /// The Network entered by the owner.
    pub network: NetworkId,
    /// The registered Node identifier.
    pub node: NodeId,
    /// The owner's Noise static key.
    pub key: Key,
    /// The owner's admitted name.
    pub name: String,
    /// Client address supplied by the host, if it trusts a resolver.
    pub from: Option<IpAddr>,
    /// Time when the session registered.
    pub since: SystemTime,
    credentials: Vec<Vec<u8>>,
}
impl Registration {
    /// Copy the credentials the owner presented to the relay.
    pub fn credentials(&self) -> Vec<Vec<u8>> {
        self.credentials.clone()
    }

    #[cfg(test)]
    pub(super) fn for_test(id: Id, byte: u8, name: &str) -> Self {
        Self {
            id,
            network: [byte; 32],
            node: [byte; 16],
            key: [byte; 32],
            name: name.to_owned(),
            from: None,
            since: SystemTime::now(),
            credentials: Vec::new(),
        }
    }
}

/// A generic owner-to-relay service. Lifecycle callbacks must not block.
pub trait Service: std::fmt::Debug + Send + Sync + 'static {
    /// Called before any stream for this registration is served.
    fn registered(&self, registration: Arc<Registration>);
    /// Called once after the registered session ends, including replacement.
    fn ended(&self, registration: Arc<Registration>);
    /// Handle a service stream. The handler owns the stream and must close it.
    fn serve(
        &self,
        registration: Arc<Registration>,
        stream: Stream,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// Limits and identity for a continuously running relay.
/// Zero limits and timeouts take their default values.
#[derive(Debug, Clone)]
pub struct Config {
    /// Signature domain admitted by the relay.
    pub domain: Domain,
    /// Relay Noise static key; devices do not pin it.
    pub keypair: Keypair,
    /// Session accounting limits.
    pub sessions: sessions::Limits,
    /// Maximum concurrent handshakes.
    pub pending_handshakes: usize,
    /// Maximum concurrent forwards from an ordinary session.
    pub forwards_per_session: usize,
    /// Maximum concurrent forwards to one registered Node.
    pub forwards_per_node: usize,
    /// Time allowed for the Noise handshake.
    pub handshake_timeout: Duration,
    /// Time allowed to set up a forward.
    pub forward_timeout: Duration,
    /// Maximum session lifetime.
    pub max_lifetime: Duration,
    /// Maximum pairing session lifetime.
    pub pair_lifetime: Duration,
    /// Optional handler for owner service 6.
    pub service: Option<Arc<dyn Service>>,
}
impl Config {
    /// Make a relay configuration with a fresh random key and Go defaults.
    pub fn random() -> Result<Self, crate::identity::RandomError> {
        Keypair::generate().map(Self::new)
    }

    /// Make a relay configuration with the Go defaults and the supplied key.
    pub fn new(keypair: Keypair) -> Self {
        Self {
            domain: Domain::default(),
            keypair,
            sessions: sessions::Limits::default(),
            pending_handshakes: 64,
            forwards_per_session: 8,
            forwards_per_node: 64,
            handshake_timeout: Duration::from_secs(10),
            forward_timeout: Duration::from_secs(5),
            max_lifetime: Duration::from_secs(24 * 60 * 60),
            pair_lifetime: Duration::from_secs(3 * 60),
            service: None,
        }
    }

    fn normalize(&mut self) {
        let defaults = Self::new(self.keypair.clone());
        fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
            *value == T::default()
        }
        macro_rules! default_zero {
            ($target:expr, $default:expr) => {
                if is_zero(&$target) {
                    $target = $default;
                }
            };
        }
        default_zero!(self.pending_handshakes, defaults.pending_handshakes);
        default_zero!(self.forwards_per_session, defaults.forwards_per_session);
        default_zero!(self.forwards_per_node, defaults.forwards_per_node);
        default_zero!(self.handshake_timeout, defaults.handshake_timeout);
        default_zero!(self.forward_timeout, defaults.forward_timeout);
        default_zero!(self.max_lifetime, defaults.max_lifetime);
        default_zero!(self.pair_lifetime, defaults.pair_lifetime);
        default_zero!(self.sessions.sessions, defaults.sessions.sessions);
        default_zero!(
            self.sessions.sessions_per_network,
            defaults.sessions.sessions_per_network
        );
        default_zero!(self.sessions.guests, defaults.sessions.guests);
        default_zero!(
            self.sessions.guests_per_network,
            defaults.sessions.guests_per_network
        );
        default_zero!(
            self.sessions.guests_per_grantee,
            defaults.sessions.guests_per_grantee
        );
        default_zero!(self.sessions.pairings, defaults.sessions.pairings);
        default_zero!(
            self.sessions.pairings_per_node,
            defaults.sessions.pairings_per_node
        );
        default_zero!(
            self.sessions.pairings_per_node_minute,
            defaults.sessions.pairings_per_node_minute
        );
    }
}

/// Failure to start or serve a relay session.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A configured limit or key was invalid.
    #[error("invalid relay configuration")]
    Config,
    /// The relay is closed.
    #[error("relay is closed")]
    Closed,
    /// The handshake limit is full.
    #[error("relay is busy")]
    Busy,
    /// Noise or path handshake failure.
    #[error(transparent)]
    Handshake(#[from] relay::Error),
    /// The peer's credentials were refused.
    #[error(transparent)]
    Admission(#[from] admission::Refused),
    /// A session limit or registration conflict refused the peer.
    #[error(transparent)]
    Sessions(#[from] sessions::Error),
    /// Multiplexer setup failed.
    #[error(transparent)]
    Mux(#[from] mux::SessionError),
    /// The system clock is not representable as Unix milliseconds.
    #[error("invalid system time")]
    Clock,
}

#[derive(Debug)]
struct Live {
    network: NetworkId,
    admission: Admission,
    session: Session,
    forwards: Arc<Semaphore>,
    incoming: Arc<Semaphore>,
    replaced: watch::Sender<bool>,
}
#[derive(Debug)]
struct State {
    closed: bool,
    sessions: Sessions,
    live: HashMap<Id, Arc<Live>>,
}
#[derive(Debug)]
struct Core {
    config: Config,
    pending: Arc<Semaphore>,
    shutdown: watch::Sender<bool>,
    state: Mutex<State>,
}
impl Core {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}
/// A continuously running relay for established message paths.
#[derive(Debug, Clone)]
pub struct Relay(Arc<Core>);

fn millis() -> Result<i64, Error> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Clock)?;
    i64::try_from(elapsed.as_millis()).map_err(|_| Error::Clock)
}

struct AttachedGuard {
    core: Weak<Core>,
    id: Id,
    session: Session,
    registration: Option<(Arc<dyn Service>, Arc<Registration>)>,
}
impl Drop for AttachedGuard {
    fn drop(&mut self) {
        self.session.close();
        if let Some(core) = self.core.upgrade() {
            let mut state = core.lock();
            state.sessions.remove(self.id);
            state.live.remove(&self.id);
        }
        if let Some((service, registration)) = self.registration.take() {
            service.ended(registration);
        }
    }
}

impl Relay {
    /// Construct a relay with fixed limits.
    pub fn new(mut config: Config) -> Result<Self, Error> {
        config.normalize();
        if !config.keypair.valid()
            || [
                config.pending_handshakes,
                config.forwards_per_session,
                config.forwards_per_node,
            ]
            .into_iter()
            .any(|v| v == 0 || v > Semaphore::MAX_PERMITS)
            || [
                config.handshake_timeout,
                config.forward_timeout,
                config.max_lifetime,
                config.pair_lifetime,
            ]
            .into_iter()
            .any(|d| d.as_nanos() > i64::MAX as u128 || Instant::now().checked_add(d).is_none())
        {
            return Err(Error::Config);
        }
        let sessions = Sessions::new(config.sessions)?;
        let pending = Arc::new(Semaphore::new(config.pending_handshakes));
        let (shutdown, _) = watch::channel(false);
        Ok(Self(Arc::new(Core {
            config,
            pending,
            shutdown,
            state: Mutex::new(State {
                closed: false,
                sessions,
                live: HashMap::new(),
            }),
        })))
    }
    /// Return the number of admitted sessions.
    pub fn sessions(&self) -> usize {
        self.0.lock().sessions.len()
    }
    /// Close every live session and refuse new sessions.
    pub fn close(&self) {
        let mut state = self.0.lock();
        state.closed = true;
        for live in state.live.values() {
            live.session.close();
        }
        self.0.pending.close();
        self.0.shutdown.send_replace(true);
    }
    /// Admit and serve a path addressed to `network` until the session ends.
    ///
    /// The caller must validate the URL Network and authorize it before calling.
    /// Cancelling this future closes the session and removes its registration.
    pub async fn serve<P: Path + 'static>(&self, path: P, network: NetworkId) -> Result<(), Error> {
        self.serve_from(path, network, None).await
    }

    /// Serve a path with the client address resolved by a trusted host.
    pub async fn serve_from<P: Path + 'static>(
        &self,
        path: P,
        network: NetworkId,
        from: Option<IpAddr>,
    ) -> Result<(), Error> {
        let permit = match self.try_reserve() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        self.serve_reserved(path, network, permit, from, None, None)
            .await
    }

    /// Admit a path and return its session once it is registered.
    /// The relay retains the session until it closes or expires.
    pub async fn start<P: Path + 'static>(
        &self,
        path: P,
        network: NetworkId,
    ) -> Result<Session, Error> {
        let permit = match self.try_reserve() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let relay = self.clone();
        let mut worker = tokio::spawn(async move {
            relay
                .serve_reserved(path, network, permit, None, None, Some(sender))
                .await
        });
        struct Abort(tokio::task::AbortHandle, bool);
        impl Drop for Abort {
            fn drop(&mut self) {
                if self.1 {
                    self.0.abort();
                }
            }
        }
        let mut guard = Abort(worker.abort_handle(), true);
        let result = tokio::select! {
            result = receiver => match result { Ok(session) => Ok(session), Err(_) => match worker.await { Ok(Err(error)) => Err(error), _ => Err(Error::Closed) } },
            result = &mut worker => match result { Ok(Err(error)) => Err(error), _ => Err(Error::Closed) },
        };
        if result.is_ok() {
            guard.1 = false;
        }
        result
    }

    pub(crate) fn try_reserve(&self) -> Result<OwnedSemaphorePermit, Error> {
        if self.0.lock().closed {
            return Err(Error::Closed);
        }
        self.0.pending.clone().try_acquire_owned().map_err(|_| {
            if self.0.lock().closed {
                Error::Closed
            } else {
                Error::Busy
            }
        })
    }

    pub(crate) fn shutdown(&self) -> watch::Receiver<bool> {
        self.0.shutdown.subscribe()
    }

    pub(crate) async fn serve_reserved<P: Path + 'static>(
        &self,
        path: P,
        network: NetworkId,
        permit: OwnedSemaphorePermit,
        from: Option<IpAddr>,
        replacement: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
        started: Option<tokio::sync::oneshot::Sender<Session>>,
    ) -> Result<(), Error> {
        let mut shutdown = self.0.shutdown.subscribe();
        if *shutdown.borrow() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let incoming = tokio::select! {
            result = relay::accept(&path, network, self.0.config.keypair.clone(), self.0.config.handshake_timeout) => result?,
            _ = shutdown.changed() => {
                let _ = path.close().await;
                return Err(Error::Closed);
            }
        };
        let now = millis()?;
        let key = incoming
            .handshake
            .remote_static()
            .ok_or(relay::Error::Invalid)?;
        let admission = match admission::verify(
            &incoming.hello,
            network,
            key,
            &incoming.binding,
            now,
            &self.0.config.domain,
        ) {
            Ok(v) => v,
            Err(e) => {
                let _ = path.close().await;
                return Err(e.into());
            }
        };
        let lifetime = match &admission {
            Admission::Pairing { .. } => {
                self.0.config.max_lifetime.min(self.0.config.pair_lifetime)
            }
            Admission::Guest {
                expires_ms: Some(expiry),
                ..
            } => self
                .0
                .config
                .max_lifetime
                .min(Duration::from_millis(expiry.saturating_sub(now as u64))),
            _ => self.0.config.max_lifetime,
        };
        let registration_details = match (&admission, &self.0.config.service) {
            (
                Admission::Device {
                    name,
                    claim: Some(claim),
                    ..
                },
                Some(service),
            ) => Some((service.clone(), *claim, name.clone())),
            _ => None,
        };
        let credentials = if registration_details.is_some() {
            incoming.hello.records.iter().map(|r| r.to_vec()).collect()
        } else {
            Vec::new()
        };
        let is_owner = matches!(
            &admission,
            Admission::Device {
                role: crate::roster::state::Role::Owner,
                ..
            }
        );
        let limit = if matches!(admission, Admission::Pairing { .. }) {
            1
        } else {
            self.0.config.forwards_per_session
        };
        let mut handshake = incoming.handshake;
        let (send, receive) = handshake.ciphers().ok_or(relay::Error::Invalid)?;
        let transport = Arc::new(NoiseTransport::new(path, send.clone(), receive.clone()));
        let prepared = Session::prepare(
            transport,
            mux::Config {
                refuse_application: true,
                keep_alive: if is_owner {
                    Duration::from_secs(2)
                } else {
                    Duration::from_secs(15)
                },
                ..Default::default()
            },
        )?;
        let session = prepared.session().clone();
        let (replaced_tx, mut replaced_rx) = watch::channel(false);
        let (id, replaced) = {
            let mut state = self.0.lock();
            if state.closed {
                session.close();
                return Err(Error::Closed);
            }
            let attached =
                match state
                    .sessions
                    .attach(network, key, admission.clone(), Instant::now())
                {
                    Ok(v) => v,
                    Err(e) => {
                        session.close();
                        return Err(e.into());
                    }
                };
            let previous = attached.replaced.and_then(|id| state.live.remove(&id));
            state.live.insert(
                attached.id,
                Arc::new(Live {
                    network,
                    admission,
                    session: session.clone(),
                    forwards: Arc::new(Semaphore::new(limit)),
                    incoming: Arc::new(Semaphore::new(self.0.config.forwards_per_node)),
                    replaced: replaced_tx,
                }),
            );
            (attached.id, previous)
        };
        let mut guard = AttachedGuard {
            core: Arc::downgrade(&self.0),
            id,
            session: session.clone(),
            registration: None,
        };
        let core = Arc::downgrade(&self.0);
        session.register_service(forward::SERVICE_REQUEST, move |stream| {
            if let Some(core) = core.upgrade() {
                start_forward(core, id, stream);
            } else {
                let _ = stream.clone().reset(mux::CODE_CANCEL);
            }
        })?;
        if let Some((service, claim, name)) = registration_details {
            let registration = Arc::new(Registration {
                id,
                network,
                node: claim.node,
                key,
                name,
                from,
                since: SystemTime::now(),
                credentials,
            });
            let handler = service.clone();
            let registered = registration.clone();
            session.register_service(DISCOVERY_SERVICE, move |stream| {
                let handler = handler.clone();
                let registration = registered.clone();
                tokio::spawn(async move { handler.serve(registration, stream).await });
            })?;
            service.registered(registration.clone());
            guard.registration = Some((service, registration));
        }
        let session = prepared.start();
        if let Some(started) = started {
            let _ = started.send(session.clone());
        }
        if let Some(old) = replaced {
            old.replaced.send_replace(true);
        }
        drop(permit);
        tokio::select! {
            biased;
            _ = replaced_rx.changed() => {
                if let Some(replacement) = replacement {
                    let _ = tokio::time::timeout(Duration::from_secs(1), replacement).await;
                }
            },
            _ = session.closed() => {},
            _ = tokio::time::sleep(lifetime) => {},
        }
        drop(guard);
        Ok(())
    }
}

struct Reset(Option<Stream>);
impl Drop for Reset {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}
fn reject(stream: &Stream, reset: &mut Reset, status: u8) {
    let _ = stream.reply_and_close(status);
    reset.0 = None;
}
fn start_forward(core: Arc<Core>, id: Id, mut stream: Stream) {
    let live = { core.lock().live.get(&id).cloned() };
    let Some(live) = live else {
        let _ = stream.reset(mux::CODE_CANCEL);
        return;
    };
    let permit = match live.forwards.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let _ = stream.reply_and_close(4);
            return;
        }
    };
    tokio::spawn(async move {
        let _permit = permit;
        let mut reset = Reset(Some(stream.clone()));
        let timeout = core.config.forward_timeout;
        let setup = tokio::time::timeout(timeout, async {
            let node = forward::read_target::<16>(&mut stream, timeout)
                .await
                .ok()?;
            let service = match &live.admission {
                Admission::Guest { node: allowed, .. } if *allowed != node => {
                    reject(&stream, &mut reset, 5);
                    return None;
                }
                Admission::Pairing { node: allowed, .. } if *allowed != node => {
                    reject(&stream, &mut reset, 5);
                    return None;
                }
                Admission::Pairing { knock: true, .. } => forward::SERVICE_KNOCK,
                Admission::Pairing { .. } => forward::SERVICE_PAIR,
                _ => forward::SERVICE_DELIVER,
            };
            let target = {
                let state = core.lock();
                state
                    .sessions
                    .node(live.network, node)
                    .and_then(|id| state.live.get(&id).cloned())
            };
            let Some(target) = target else {
                reject(&stream, &mut reset, 3);
                return None;
            };
            let incoming = match target.incoming.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    reject(&stream, &mut reset, 4);
                    return None;
                }
            };
            let target_stream = match target.session.open_service_stream(service).await {
                Ok(s) => s,
                Err(_) => {
                    reject(&stream, &mut reset, 3);
                    return None;
                }
            };
            let target_reset = Reset(Some(target_stream.clone()));
            if stream.write_all(&[1]).await.is_err() {
                return None;
            }
            Some((target_stream, target_reset, incoming))
        })
        .await;
        if let Ok(Some((target, mut target_reset, _incoming))) = setup {
            reset.0 = None;
            target_reset.0 = None;
            forward::pipe(stream, target).await;
        }
    });
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn random_configuration_draws_a_fresh_valid_relay_key() {
        let first = Config::random().unwrap();
        let second = Config::random().unwrap();
        assert!(first.keypair.valid());
        assert!(second.keypair.valid());
        assert_ne!(first.keypair.public, second.keypair.public);
    }

    #[test]
    fn zero_limits_take_go_defaults_before_validation() {
        let key = Keypair::from_private([91; 32]);
        let defaults = Config::new(key.clone());
        let mut input = Config::new(key);
        input.pending_handshakes = 0;
        input.forwards_per_session = 0;
        input.forwards_per_node = 0;
        input.handshake_timeout = Duration::ZERO;
        input.forward_timeout = Duration::ZERO;
        input.max_lifetime = Duration::ZERO;
        input.pair_lifetime = Duration::ZERO;
        input.sessions = sessions::Limits {
            sessions: 0,
            sessions_per_network: 0,
            guests: 0,
            guests_per_network: 0,
            guests_per_grantee: 0,
            pairings: 0,
            pairings_per_node: 0,
            pairings_per_node_minute: 0,
        };
        let relay = Relay::new(input).unwrap();
        let actual = &relay.0.config;
        assert_eq!(actual.pending_handshakes, defaults.pending_handshakes);
        assert_eq!(actual.forwards_per_session, defaults.forwards_per_session);
        assert_eq!(actual.forwards_per_node, defaults.forwards_per_node);
        assert_eq!(actual.handshake_timeout, defaults.handshake_timeout);
        assert_eq!(actual.forward_timeout, defaults.forward_timeout);
        assert_eq!(actual.max_lifetime, defaults.max_lifetime);
        assert_eq!(actual.pair_lifetime, defaults.pair_lifetime);
        let actual = actual.sessions;
        let defaults = defaults.sessions;
        assert_eq!(actual.sessions, defaults.sessions);
        assert_eq!(actual.sessions_per_network, defaults.sessions_per_network);
        assert_eq!(actual.guests, defaults.guests);
        assert_eq!(actual.guests_per_network, defaults.guests_per_network);
        assert_eq!(actual.guests_per_grantee, defaults.guests_per_grantee);
        assert_eq!(actual.pairings, defaults.pairings);
        assert_eq!(actual.pairings_per_node, defaults.pairings_per_node);
        assert_eq!(
            actual.pairings_per_node_minute,
            defaults.pairings_per_node_minute
        );
    }

    #[test]
    fn normalization_keeps_custom_values_and_refuses_unrepresentable_bounds() {
        let mut config = Config::new(Keypair::from_private([92; 32]));
        config.pending_handshakes = 0;
        config.forwards_per_session = 3;
        config.sessions.pairings_per_node = 7;
        config.handshake_timeout = Duration::from_secs(13);
        let relay = Relay::new(config.clone()).unwrap();
        assert_eq!(relay.0.config.pending_handshakes, 64);
        assert_eq!(relay.0.config.forwards_per_session, 3);
        assert_eq!(relay.0.config.sessions.pairings_per_node, 7);
        assert_eq!(relay.0.config.handshake_timeout, Duration::from_secs(13));
        config.pending_handshakes = Semaphore::MAX_PERMITS + 1;
        assert!(matches!(Relay::new(config.clone()), Err(Error::Config)));
        config.pending_handshakes = 1;
        config.handshake_timeout = Duration::from_secs(10_000_000_000);
        assert!(matches!(Relay::new(config), Err(Error::Config)));
        let mut invalid_key = Config::new(Keypair::from_private([93; 32]));
        invalid_key.keypair.public[0] ^= 1;
        assert!(matches!(Relay::new(invalid_key), Err(Error::Config)));
    }
}
