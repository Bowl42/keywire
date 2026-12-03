//! Network integration for pairing and knocks.
use super::*;
use crate::{
    identity::Signer,
    pair_connection::{self, Approval, Pairing},
    pairing::Invite,
    proto::v1::PairRequest,
};
use std::{future::Future, pin::Pin};

fn incompatible_path_error(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<crate::path::WebSocketError>()),
        Some(crate::path::WebSocketError::IncompatibleVersion)
    )
}

fn relay_path_error(error: std::io::Error) -> Error {
    if incompatible_path_error(&error) {
        Error::Handshake(connection::Error::IncompatibleVersion)
    } else {
        Error::Io(error)
    }
}

/// Asynchronous application decision for one authenticated pairing.
pub type Decision = Pin<Box<dyn Future<Output = Approval> + Send>>;
/// Supplies the current bounded invite snapshot.
pub type Invites = Arc<dyn Fn() -> Vec<Invite> + Send + Sync>;
/// Decides whether an authenticated pairing is admitted.
pub type Approve = Arc<dyn Fn(Pairing) -> Decision + Send + Sync>;

/// Pairing service installed on a network's direct accept dispatcher.
#[derive(Clone)]
pub struct Service {
    /// Local owner signer used to issue grants.
    pub signer: Arc<Signer>,
    /// Current open invitations; read once per invite handshake.
    pub invites: Invites,
    /// Application's asynchronous decision.
    pub approve: Approve,
    /// Whether direct endpoints accept knocks.
    pub knocks: bool,
}
impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service")
            .field("knocks", &self.knocks)
            .finish_non_exhaustive()
    }
}
impl Network {
    /// Install or remove the pairing service for incoming direct paths.
    pub fn set_pairing(&self, service: Option<Service>) {
        *self
            .0
            .pairing
            .write()
            .unwrap_or_else(|error| error.into_inner()) = service.map(Arc::new);
    }
    fn pairing_options<P: Path>(&self, path: &P) -> pair_connection::Options {
        pair_connection::Options {
            handshake: self.handshake_config(path),
            domain: self.0.cfg.domain.clone(),
            pair_timeout: self.0.cfg.limits.pair_timeout,
            pair_idle: self.0.cfg.limits.pair_idle,
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn accept_pair_first<P: Path + 'static>(
        &self,
        path: P,
        first: &connection::FirstMessage,
        relayed: bool,
        permit_knocks: bool,
        designated: bool,
        elapsed: Duration,
        via: &str,
    ) -> Result<Conn, Error> {
        let service = self
            .0
            .pairing
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let Some(service) = service else {
            let _ = path.close().await;
            return Err(connection::Error::UnsupportedPattern.into());
        };
        let invites = if first.pattern() == noise::Pattern::Pair {
            (service.invites)()
        } else {
            Vec::new()
        };
        let mut options = self.pairing_options(&path);
        options.handshake.timeout = options.handshake.timeout.saturating_sub(elapsed);
        let take_knocks = permit_knocks && (relayed || designated || service.knocks);
        let completed = tokio::select! {
            result = pair_connection::accept_with_clock(&path, &options, first, &invites, take_knocks, relayed, &self.0.cfg.roster, &service.signer, || self.0.now_ms(), |pairing| (service.approve)(pairing.clone())) => result?,
            _ = self.wait_closed() => { let _ = path.close().await; return Err(Error::Closed); }
        };
        let (mut mux, ready, sync) = self.mux_config()?;
        self.configure_peer_mux(completed.peer, &mut mux);
        let mut conn = connection::setup(
            path,
            completed.handshake,
            completed.peer,
            completed.features,
            (false, false),
            mux,
            |session| self.prepare_services(session, ready.clone(), sync.as_ref()),
        )
        .await?;
        conn.set_via(via);
        self.track_route(conn, ready, relayed.then(|| (via.to_owned(), true)), sync)
    }
    /// Pair on an established path, apply the credentials and retain the connection.
    pub async fn pair_path<P: Path + 'static, F: FnOnce(&str)>(
        &self,
        path: P,
        remote: Key,
        secret: Option<[u8; 32]>,
        request: PairRequest,
        signer_seed: Option<&[u8; 32]>,
        show_code: F,
    ) -> Result<Vec<prost::bytes::Bytes>, Error> {
        self.pair_path_inner(
            path,
            remote,
            secret,
            request,
            signer_seed,
            show_code,
            false,
            "",
            Duration::ZERO,
        )
        .await
        .map(|(credentials, _)| credentials)
    }
    #[allow(clippy::too_many_arguments)]
    async fn pair_path_inner<P: Path + 'static, F: FnOnce(&str)>(
        &self,
        path: P,
        remote: Key,
        secret: Option<[u8; 32]>,
        request: PairRequest,
        signer_seed: Option<&[u8; 32]>,
        show_code: F,
        relayed: bool,
        via: &str,
        elapsed: Duration,
    ) -> Result<(Vec<prost::bytes::Bytes>, Conn), Error> {
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        let mut options = self.pairing_options(&path);
        options.handshake.timeout = options.handshake.timeout.saturating_sub(elapsed);
        options.pair_timeout = options.pair_timeout.saturating_sub(elapsed);
        let completed = tokio::select! {
            result = pair_connection::dial(&path, &options, remote, secret, request, signer_seed, now_ms(), show_code) => result.map_err(|error| {
                if matches!(&error, pair_connection::Error::Path(source) if incompatible_path_error(source)) {
                    Error::Handshake(connection::Error::IncompatibleVersion)
                } else {
                    Error::Pairing(error)
                }
            })?,
            _ = self.wait_closed() => { let _ = path.close().await; return Err(Error::Closed); }
        };
        let records: Vec<Vec<u8>> = completed
            .credentials
            .iter()
            .map(|record| record.to_vec())
            .collect();
        if let Err(error) = self.0.cfg.roster.apply(&records, self.0.now_ms()) {
            let _ = path.close().await;
            return Err(error.into());
        }
        let (mut mux, ready, sync) = self.mux_config()?;
        self.configure_peer_mux(remote, &mut mux);
        let mut conn = connection::setup(
            path,
            completed.handshake,
            remote,
            completed.features,
            (false, true),
            mux,
            |session| self.prepare_services(session, ready.clone(), sync.as_ref()),
        )
        .await?;
        conn.set_via(via);
        let conn = self.track_route(conn, ready, relayed.then(|| (via.to_owned(), true)), sync)?;
        Ok((completed.credentials, conn))
    }
    /// Pair with a direct WebSocket endpoint.
    pub async fn pair<F: FnOnce(&str)>(
        &self,
        url: &str,
        remote: Key,
        secret: Option<[u8; 32]>,
        request: PairRequest,
        signer_seed: Option<&[u8; 32]>,
        show_code: F,
    ) -> Result<Vec<prost::bytes::Bytes>, Error> {
        if !crate::urls::endpoint(url) {
            return Err(Error::Configuration);
        }
        pair_connection::check_signer(&request, signer_seed)?;
        let started = tokio::time::Instant::now();
        let path = tokio::time::timeout(
            self.0.cfg.limits.handshake_timeout,
            WebSocketPath::dial(url, MAX_WIRE_MESSAGE),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        self.pair_path_inner(
            path,
            remote,
            secret,
            request,
            signer_seed,
            show_code,
            false,
            "",
            started.elapsed(),
        )
        .await
        .map(|(credentials, _)| credentials)
    }
}

impl AcceptPermit {
    /// Accept a dispatched pairing carried by a relay or another message path.
    ///
    /// `knocks` controls whether this specific endpoint accepts knocks,
    /// independently of the default direct endpoint setting.
    pub async fn accept_pair_first<P: Path + 'static>(
        self,
        path: P,
        first: &connection::FirstMessage,
        relayed: bool,
        knocks: bool,
    ) -> Result<Conn, Error> {
        let Self { network, permit } = self;
        let result = network
            .accept_pair_first(path, first, relayed, knocks, true, Duration::ZERO, "")
            .await;
        drop(permit);
        result
    }
}

/// Relay services carrying an invite pairing and a knock, respectively.
pub const RELAY_INVITE_SERVICE: u8 = 4;
/// Relay service carrying a knock.
pub const RELAY_KNOCK_SERVICE: u8 = 5;

/// Which pairing services an owner accepts from one relay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayPolicy {
    /// Accept invite pairings on service 4.
    pub invites: bool,
    /// Accept knocks on service 5.
    pub knocks: bool,
}
impl Default for RelayPolicy {
    fn default() -> Self {
        Self {
            invites: true,
            knocks: false,
        }
    }
}

async fn relay_closed(signal: &mut watch::Receiver<bool>) {
    if !*signal.borrow() {
        let _ = signal.changed().await;
    }
}

impl Network {
    /// Register the pairing services on an established relay mux session.
    ///
    /// The two services share the configured per-relay pairing limit. A stream
    /// is reset when the local device is not an owner, its service is disabled,
    /// either limit is exhausted, or its handshake uses the wrong pattern.
    /// Closing the carrier also closes all pairings made through it.
    pub fn register_relay_pairing(
        &self,
        carrier: &mux::Session,
        policy: RelayPolicy,
    ) -> Result<(), Error> {
        self.register_relay_pairing_at(carrier, policy, "")
    }
    /// Register pairing services and record the relay URL on accepted paths.
    ///
    /// An empty URL denotes a carrier whose address is unknown.
    pub fn register_relay_pairing_at(
        &self,
        carrier: &mux::Session,
        policy: RelayPolicy,
        via: &str,
    ) -> Result<(), Error> {
        if !via.is_empty() && !crate::urls::endpoint(via) {
            return Err(Error::Configuration);
        }
        let via: Arc<str> = Arc::from(via);
        let count = self.0.cfg.limits.relay_pairings;
        if count > Semaphore::MAX_PERMITS {
            return Err(Error::Configuration);
        }
        let slots = Arc::new(Semaphore::new(count));
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::Configuration)?;
        let (ended, signal) = watch::channel(false);
        let watched = carrier.clone();
        runtime.spawn(async move {
            watched.closed().await;
            ended.send_replace(true);
        });
        for (service, enabled, pattern) in [
            (RELAY_INVITE_SERVICE, policy.invites, noise::Pattern::Pair),
            (RELAY_KNOCK_SERVICE, policy.knocks, noise::Pattern::Knock),
        ] {
            let network = Arc::downgrade(&self.0);
            let signal = signal.clone();
            let slots = Arc::clone(&slots);
            let via = Arc::clone(&via);
            carrier.register_service(service, move |mut stream| {
                let Some(inner) = network.upgrade() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                let network = Network(inner);
                let owner = network.0.cfg.roster.snapshot().ok().and_then(|state| state.admit(&network.0.cfg.handshake.keypair.public, network.0.now_ms()).map(|(role, _)| role)) == Some(Role::Owner);
                if !enabled || !owner {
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
                let network = network.clone();
                let mut signal = signal.clone();
                let via = Arc::clone(&via);
                tokio::spawn(async move {
                    let _slot = slot;
                    let path = crate::path::FramedStream::from_mux(stream);
                    let first = tokio::select! {
                        result = connection::read_first(&path, network.0.cfg.limits.handshake_timeout) => match result { Ok(first) => first, Err(_) => return },
                        _ = relay_closed(&mut signal) => return,
                        _ = network.wait_closed() => return,
                    };
                    if first.pattern() != pattern { let _ = path.close().await; return; }
                    let result = tokio::select! {
                        result = network.accept_pair_first(path, &first, true, pattern == noise::Pattern::Knock, true, Duration::ZERO, &via) => result,
                        _ = relay_closed(&mut signal) => return,
                        _ = network.wait_closed() => return,
                    };
                    drop(permit);
                    if let Ok(conn) = result {
                        tokio::select! { _ = conn.closed() => {}, _ = relay_closed(&mut signal) => {}, _ = network.wait_closed() => {} }
                        conn.close();
                    }
                });
            })?;
        }
        Ok(())
    }
}

// A cancelled relay dial must close its carrier, whose workers otherwise keep
// the session alive independently of the future that started it.
struct CarrierGuard(Option<mux::Session>);
impl Drop for CarrierGuard {
    fn drop(&mut self) {
        if let Some(carrier) = &self.0 {
            carrier.close();
        }
    }
}

/// A relay session or forward refused a pairing request.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// The target node identifier is zero.
    #[error("zero target node identifier")]
    Node,
    /// The relay handshake failed.
    #[error("invalid relay handshake")]
    Handshake,
    /// The relay refused the forward with this protocol status.
    #[error("relay forward refused with status {0}")]
    Forward(u8),
    /// Secure randomness was unavailable.
    #[error("randomness unavailable")]
    Random,
}

impl Network {
    /// Pair with a node through a relay using a fresh anonymous relay key.
    ///
    /// The relay carrier is retained while the resulting connection is alive.
    #[allow(clippy::too_many_arguments)]
    pub async fn pair_relay<F: FnOnce(&str)>(
        &self,
        url: &str,
        node: crate::identity::NodeId,
        remote: Key,
        secret: Option<[u8; 32]>,
        request: PairRequest,
        signer_seed: Option<&[u8; 32]>,
        show_code: F,
    ) -> Result<Vec<prost::bytes::Bytes>, Error> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if !crate::urls::endpoint(url) {
            return Err(Error::Configuration);
        }
        if node == [0; 16] {
            return Err(RelayError::Node.into());
        }
        pair_connection::check_signer(&request, signer_seed)?;
        let started = tokio::time::Instant::now();
        let mut relay_url = url::Url::parse(url).map_err(|_| Error::Configuration)?;
        // JoinPath in the reference removes repeated separators in the base.
        let mut path = String::with_capacity(relay_url.path().len() + 65);
        for part in relay_url.path().split('/').filter(|part| !part.is_empty()) {
            path.push('/');
            path.push_str(part);
        }
        path.push('/');
        path.push_str(&crate::identity::key_to_hex(&self.0.cfg.handshake.network));
        relay_url.set_path(&path);
        let network = self.0.cfg.handshake.network;
        let setup = async {
            let path = WebSocketPath::dial(relay_url.as_str(), MAX_WIRE_MESSAGE).await?;
            let operation = async {
                let mut hs = noise::Handshake::new(noise::Config {
                    pattern: noise::NoisePattern::Xx,
                    initiator: true,
                    static_key: crate::identity::Keypair::generate()
                        .map_err(|_| RelayError::Random)?,
                    prologue: noise::relay_prologue(&network),
                    remote_static: None,
                    psk: None,
                    ephemeral: None,
                })
                .map_err(|_| RelayError::Handshake)?;
                let first = hs.write_message(&[]).map_err(|_| RelayError::Handshake)?;
                let first = noise::first_message(noise::Pattern::Relay, &network, &first)
                    .map_err(|_| RelayError::Handshake)?;
                path.send(&first).await.map_err(relay_path_error)?;
                let mut buf = vec![0; noise::MAX_MESSAGE];
                let len = path.receive(&mut buf).await.map_err(relay_path_error)?;
                let second = buf.get(..len).ok_or(RelayError::Handshake)?;
                let welcome = hs.read_message(second).map_err(|_| RelayError::Handshake)?;
                let _: crate::proto::v1::RelayWelcome =
                    crate::proto::decode(&welcome).map_err(|_| RelayError::Handshake)?;
                let hello = crate::proto::v1::RelayHello {
                    pair_node: node.to_vec().into(),
                    knock: secret.is_none(),
                    ..Default::default()
                };
                let hello = noise::encode_payload(&hello).map_err(|_| RelayError::Handshake)?;
                let last = hs
                    .write_message(&hello)
                    .map_err(|_| RelayError::Handshake)?;
                path.send(&last).await.map_err(relay_path_error)?;
                let (send, receive) = hs.ciphers().ok_or(RelayError::Handshake)?;
                let transport = Arc::new(crate::path::NoiseTransport::new(
                    path,
                    send.clone(),
                    receive.clone(),
                ));
                let mut config = self.0.cfg.limits.mux_config()?;
                config.dialer = true;
                let carrier = mux::Session::new(transport, config)?;
                let mut guard = CarrierGuard(Some(carrier.clone()));
                let forward = async {
                    let mut stream = carrier.open_service_stream(2).await?;
                    stream.write_all(&node).await?;
                    let mut status = [0];
                    stream.read_exact(&mut status).await?;
                    if status[0] != 1 {
                        return Err(RelayError::Forward(status[0]).into());
                    }
                    Ok::<_, Error>(stream)
                }
                .await;
                match forward {
                    Ok(stream) => {
                        guard.0.take();
                        Ok((carrier, stream))
                    }
                    Err(error) => {
                        carrier.close();
                        Err(error)
                    }
                }
            };
            operation.await
        };
        let (carrier, stream) = tokio::select! {
            result = tokio::time::timeout(self.0.cfg.limits.handshake_timeout, setup) => result.map_err(|_| Error::Timeout)??,
            _ = self.wait_closed() => return Err(Error::Closed),
        };
        let mut guard = CarrierGuard(Some(carrier));
        let result = self
            .pair_path_inner(
                crate::path::FramedStream::from_mux(stream),
                remote,
                secret,
                request,
                signer_seed,
                show_code,
                true,
                url,
                started.elapsed(),
            )
            .await;
        let (credentials, conn) = match result {
            Ok(value) => value,
            Err(error) => return Err(error),
        };
        let carrier = guard.0.take().ok_or(Error::Closed)?;
        tokio::spawn(async move {
            tokio::select! { _ = conn.closed() => {}, _ = carrier.closed() => { conn.close(); } }
            carrier.close();
        });
        Ok(credentials)
    }
}
