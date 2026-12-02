//! Relay-forwarded connections attached to a device Network.

use crate::{
    connection::Conn,
    forward,
    identity::{Key, NodeId},
    mux::{self, Session, Stream},
    network::{self, Network, PathKind},
    path::FramedStream,
    urls,
};
use std::time::Duration;

/// Failure to open and authenticate a relayed connection.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The relay URL is invalid.
    #[error("invalid relay URL")]
    InvalidUrl,
    /// The forward request was refused or failed.
    #[error(transparent)]
    Forward(#[from] forward::Error),
    /// The Network refused the target or the device handshake failed.
    #[error(transparent)]
    Network(#[from] network::Error),
    /// The registration watch could not be opened.
    #[error(transparent)]
    Registrations(#[from] crate::relay::watch::Error),
    /// The relay session could not be acquired.
    #[error(transparent)]
    Acquire(#[from] crate::relay::manager::AcquireError),
    /// No active registration is available at the requested URL.
    #[error("relay is not connected")]
    NotConnected,
    /// The combined forwarding and handshake deadline elapsed.
    #[error("relay dial timed out")]
    Timeout,
}
fn validate_target(network: &Network, node: NodeId, key: Key) -> Result<(), Error> {
    if network.node(node).key()? != key {
        return Err(network::Error::NotAdmitted.into());
    }
    Ok(())
}
struct Reset(Option<Stream>);
impl Drop for Reset {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}
/// Open a relay forward and authenticate its destination as a Network peer.
///
/// The whole operation uses one deadline. The resulting path is tracked as
/// relayed and is eligible for Network stream routing and admission updates.
pub async fn dial(
    network: &Network,
    relay: &Session,
    relay_url: &str,
    node: NodeId,
    key: Key,
    timeout: Duration,
) -> Result<Conn, Error> {
    if !urls::endpoint(relay_url) {
        return Err(Error::InvalidUrl);
    }
    validate_target(network, node, key)?;
    tokio::time::timeout(timeout, async {
        let stream = forward::request(relay, &node, timeout).await?;
        let mut reset = Reset(Some(stream.clone()));
        let path = FramedStream::from_mux(stream);
        let conn = network
            .dial_carried_path(path, key, PathKind::Relayed, relay_url)
            .await?;
        reset.0 = None;
        Ok(conn)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// An asynchronous approval decision for a pairing request.
pub type ApprovalFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = crate::relay::pair::responder::Approval> + Send>,
>;
/// Decide whether an authenticated pairing request may join.
pub type ApprovalHandler =
    std::sync::Arc<dyn Fn(crate::relay::pair::responder::Pairing) -> ApprovalFuture + Send + Sync>;
/// Pairing responder and its approval callback.
#[derive(Clone)]
pub struct PairingService {
    /// Responder identity, invites, roster, and limits.
    pub responder: crate::relay::pair::responder::Config,
    /// Invoked for each authenticated request.
    pub approve: ApprovalHandler,
}
impl std::fmt::Debug for PairingService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingService")
            .field("responder", &self.responder)
            .finish_non_exhaustive()
    }
}
/// A relay-delivered guest handshake awaiting application-provided admission.
///
/// The handler must authenticate the first message and install any guest
/// services before returning. Dropping the path resets the forwarded stream.
#[derive(Debug)]
pub struct GuestRequest {
    /// The bounded path carrying the guest handshake and subsequent traffic.
    pub path: crate::relay::incoming::DeliveredPath,
    /// The first message, including its version and guest pattern header.
    pub first: crate::connection::FirstMessage,
    /// The relay URL that delivered this path.
    pub relay_url: String,
}
/// An asynchronous guest admission and setup operation.
pub type GuestFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
/// An application-provided handler for a relay-delivered guest handshake.
pub type GuestHandler = std::sync::Arc<dyn Fn(GuestRequest) -> GuestFuture + Send + Sync>;
/// Guest handshake delivery configuration.
#[derive(Clone)]
pub struct GuestService {
    /// Authenticate and set up the delivered guest path.
    pub accept: GuestHandler,
}
impl std::fmt::Debug for GuestService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestService").finish_non_exhaustive()
    }
}
struct ReleaseHandshake(crate::relay::incoming::HandshakePermit);
impl Drop for ReleaseHandshake {
    fn drop(&mut self) {
        self.0.release();
    }
}
/// Configuration for automatic device and pairing delivery through registered relays.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Deadline for each relay connection and handshake.
    pub handshake_timeout: Duration,
    /// Multiplexer limits for each relay session.
    pub mux: mux::Config,
    /// Limits and enabled pairing types for delivered streams.
    pub incoming: crate::relay::incoming::Config,
    /// Optional invite and knock responder; absent pairings are refused.
    pub pairing: Option<std::sync::Arc<PairingService>>,
    /// Optional guest handler; absent guest handshakes are refused.
    pub guest: Option<std::sync::Arc<GuestService>>,
}
impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            mux: mux::Config::default(),
            incoming: crate::relay::incoming::Config::default(),
            pairing: None,
            guest: None,
        }
    }
}
/// Failure to start automatic device registration.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The supplied identity differs from the Network identity.
    #[error("relay identity does not match network")]
    Identity,
    /// The pairing responder does not match this Network.
    #[error("pairing configuration does not match network")]
    PairingConfig,
    /// The incoming delivery limits are invalid.
    #[error(transparent)]
    Incoming(#[from] crate::relay::incoming::Error),
    /// The registration manager could not be configured.
    #[error(transparent)]
    Manager(#[from] crate::relay::manager::Error),
}
/// Automatic registration with IK and optional pairing delivery to a Network.
///
/// Guest handshakes use the optional application-provided handler.
#[derive(Debug, Clone)]
pub struct Client {
    manager: crate::relay::manager::Manager,
    network: Network,
}
impl Client {
    /// Start registrations using the Network's live roster.
    pub fn new(
        network: Network,
        keypair: crate::identity::Keypair,
        urls: Vec<String>,
        mut config: ClientConfig,
    ) -> Result<Self, ClientError> {
        use crate::relay::{client, incoming, manager};
        use crate::roster::state::Role;
        use std::sync::Arc;
        if keypair.public != network.local_key() {
            return Err(ClientError::Identity);
        }
        if let Some(pairing) = &config.pairing {
            let response = &pairing.responder;
            if response.network != network.network_id()
                || response.keypair.public != network.local_key()
                || response.app != network.application()
                || response.features != network.local_features()
                || !response.keypair.valid()
                || response.roster.snapshot().map_or(true, |snapshot| {
                    snapshot.domain() != response.domain.as_str()
                })
                || [
                    response.handshake_timeout,
                    response.pair_timeout,
                    response.idle_timeout,
                ]
                .into_iter()
                .any(|timeout| {
                    timeout.is_zero() || tokio::time::Instant::now().checked_add(timeout).is_none()
                })
                || !Arc::ptr_eq(&response.roster, network.roster())
                || response
                    .invites
                    .read()
                    .map_or(true, |invites| invites.len() > crate::pairing::MAX_INVITES)
            {
                return Err(ClientError::PairingConfig);
            }
            config.incoming.knocks &= response.knocks;
        } else {
            config.incoming.invites = false;
            config.incoming.knocks = false;
        }
        incoming::queue_size(config.incoming)?;
        let roster = network.roster().clone();
        let local = keypair.public;
        let incoming_config = config.incoming;
        let pairing = config.pairing.clone();
        let guest = config.guest.clone();
        let delivery_network = network.clone();
        let setup: client::SessionSetup = Arc::new(move |url, session| {
            let roster = roster.clone();
            let owner = move || {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|time| i64::try_from(time.as_millis()).ok());
                now.and_then(|now| {
                    roster
                        .snapshot()
                        .ok()
                        .and_then(|snapshot| snapshot.admit(&local, now).map(|(role, _)| role))
                }) == Some(Role::Owner)
            };
            let mut received = incoming::install(session, incoming_config, owner)?;
            let session = session.clone();
            let pairing = pairing.clone();
            let guest = guest.clone();
            let network = delivery_network.clone();
            let url = url.to_owned();
            tokio::spawn(async move {
                let mut handshakes = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        _ = session.closed() => break,
                        item = received.recv() => match item {
                            Some(item) => {
                                while handshakes.try_join_next().is_some() {}
                                let network = network.clone();
                                let url = url.clone();
                                let pairing = pairing.clone();
                                let guest = guest.clone();
                                handshakes.spawn(async move {
                                    if item.kind == incoming::Kind::Device {
                                        let Ok(permit) = network.try_accept() else { return };
                                        let path = item.into_path();
                                        let _pending = ReleaseHandshake(path.handshake_permit());
                                        let timeout = network.handshake_timeout();
                                        let started = tokio::time::Instant::now();
                                        let Ok(first) = path.read_first(timeout).await else { return };
                                        match first.pattern() {
                                            crate::noise::Pattern::Ik => {
                                                let _ = permit.accept_first_carried(path, &first, PathKind::Relayed, &url).await;
                                            }
                                            crate::noise::Pattern::Guest => {
                                                if let Some(guest) = guest {
                                                    let remaining = timeout.saturating_sub(started.elapsed());
                                                    let request = GuestRequest { path, first, relay_url: url };
                                                    let _ = tokio::time::timeout(remaining, (guest.accept)(request)).await;
                                                } else {
                                                    let _ = permit.accept_first_carried(path, &first, PathKind::Relayed, &url).await;
                                                }
                                            }
                                            _ => {}
                                        }
                                    } else if let Some(pairing) = pairing {
                                        let Ok(permit) = network.try_accept() else { return };
                                        let path = item.into_path();
                                        let approved = crate::relay::pair::responder::accept(path, &pairing.responder, |request| (pairing.approve)(request)).await;
                                        if let Ok(accepted) = approved {
                                            let _ = permit.accept_paired(accepted.path, accepted.handshake, accepted.peer, accepted.features, &url).await;
                                        }
                                    }
                                });
                            }
                            None => break,
                        },
                        _ = handshakes.join_next(), if !handshakes.is_empty() => {},
                    }
                }
                handshakes.abort_all();
            });
            Ok(())
        });
        let dialer = client::member_dialer(
            client::MemberDialerConfig {
                network: network.network_id(),
                keypair,
                roster: network.roster().clone(),
                timeout: config.handshake_timeout,
                mux: config.mux,
            },
            setup,
        );
        let manager = manager::Manager::new(
            urls,
            manager::Config {
                handshake_timeout: config.handshake_timeout,
            },
            dialer,
        )?;
        network.attach_relay_manager(manager.downgrade());
        let weak = manager.downgrade();
        let mut network_changed = network.watch();
        let mut manager_changed = manager.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    result = network_changed.changed() => if result.is_err() { weak.close(); break; },
                    result = manager_changed.changed() => if result.is_err() { break; },
                }
            }
        });
        Ok(Self { manager, network })
    }
    /// Dial a Node through a shared session at the specified relay.
    pub async fn dial(
        &self,
        relay_url: &str,
        node: NodeId,
        key: Key,
        timeout: Duration,
    ) -> Result<Conn, Error> {
        if !urls::endpoint(relay_url) {
            return Err(Error::InvalidUrl);
        }
        validate_target(&self.network, node, key)?;
        dial_with_manager(&self.network, &self.manager, relay_url, node, key, timeout).await
    }
    /// Access registration status, watches, and URL configuration.
    pub fn manager(&self) -> &crate::relay::manager::Manager {
        &self.manager
    }
    /// Stop registrations and delivered-handshake processing.
    pub fn close(&self) {
        self.manager.close();
    }
}

pub(crate) async fn dial_with_manager(
    network: &Network,
    manager: &crate::relay::manager::Manager,
    relay_url: &str,
    node: NodeId,
    key: Key,
    timeout: Duration,
) -> Result<Conn, Error> {
    let deadline = tokio::time::Instant::now()
        .checked_add(timeout)
        .ok_or(Error::Timeout)?;
    let lease = manager.acquire(relay_url, timeout).await?;
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let conn = dial(network, lease.session(), relay_url, node, key, remaining).await?;
    let monitor = conn.clone();
    tokio::spawn(async move {
        tokio::select! { _ = monitor.closed() => {}, _ = lease.session().closed() => { monitor.close(); } }
        drop(lease);
    });
    Ok(conn)
}
