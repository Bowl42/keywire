//! Starting a multiplexed relay session on an established path.

use crate::{
    forward,
    identity::{Key, Keypair, NetworkId},
    mux::{self, PreparedSession, Session},
    path::{MAX_WIRE_MESSAGE, NoiseTransport, Path, WebSocketError, WebSocketPath},
    proto::v1::RelayHello,
    relay, urls,
};
use std::{sync::Arc, time::Duration};

/// A relay client handshake or mux setup error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Relay handshake or path failure.
    #[error(transparent)]
    Handshake(#[from] relay::Error),
    /// The relay base URL is invalid.
    #[error("invalid relay URL")]
    InvalidUrl,
    /// The roster belongs to a different network.
    #[error("relay roster network mismatch")]
    InvalidRoster,
    /// The system clock cannot be represented in Unix milliseconds.
    #[error("invalid system time")]
    Clock,
    /// WebSocket setup failed.
    #[error(transparent)]
    WebSocket(#[from] WebSocketError),
    /// The combined connection and handshake deadline expired.
    #[error("relay connection timed out")]
    Timeout,
    /// Multiplexer setup failure.
    #[error(transparent)]
    Mux(#[from] mux::SessionError),
}

/// A connected relay session whose incoming reader has not started.
///
/// Install service handlers on `session()` before calling `start`, so that a
/// relay cannot race its first delivered forward with handler registration.
#[derive(Debug)]
pub struct Prepared<P> {
    session: PreparedSession<NoiseTransport<P>>,
    relay_key: Key,
    hash: [u8; 32],
    cleanup: CloseOnDrop,
}
#[derive(Debug)]
struct CloseOnDrop {
    session: Session,
    armed: bool,
}
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.session.close();
        }
    }
}
impl<P: Path + 'static> Prepared<P> {
    /// Access the mux session to install handlers for delivered forwards.
    pub fn session(&self) -> &Session {
        self.session.session()
    }
    /// The relay's unauthenticated Noise static key.
    pub fn relay_key(&self) -> Key {
        self.relay_key
    }
    /// Completed handshake hash.
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.hash
    }
    /// Begin processing incoming records.
    pub fn start(mut self) -> Session {
        self.cleanup.armed = false;
        self.session.start()
    }
}

/// Run the relay XX handshake and prepare its mux session.
///
/// The caller supplies the hello after message two so that invite proofs can
/// bind to the handshake. The relay's key is learned but not authenticated.
/// Service 2 is refused, as a relay must not ask a device to forward.
pub async fn connect<P, F>(
    path: P,
    network: NetworkId,
    keypair: Keypair,
    timeout: Duration,
    hello: F,
    mut config: mux::Config,
) -> Result<Prepared<P>, Error>
where
    P: Path + 'static,
    F: FnOnce([u8; 32]) -> RelayHello,
{
    let mut handshake = relay::dial(&path, network, keypair, timeout, hello).await?;
    let relay_key = handshake.remote_static().ok_or(relay::Error::Invalid)?;
    let hash = handshake.hash();
    let (send, receive) = handshake.ciphers().ok_or(relay::Error::Invalid)?;
    let transport = Arc::new(NoiseTransport::new(path, send.clone(), receive.clone()));
    config.dialer = true;
    config.refuse_application = true;
    config.encodings = false;
    let prepared = Session::prepare(transport, config)?;
    prepared
        .session()
        .register_service(forward::SERVICE_REQUEST, |stream| {
            let _ = stream.reply_and_close(5);
        })?;
    let cleanup = CloseOnDrop {
        session: prepared.session().clone(),
        armed: true,
    };
    Ok(Prepared {
        session: prepared,
        relay_key,
        hash,
        cleanup,
    })
}

/// A WebSocket transport established by [`dial_url`].
pub type WebSocket = WebSocketPath<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Dial a relay URL and prepare a client session with one overall deadline.
///
/// The URL is a base endpoint; the network identifier is appended using the
/// relay URL rules. Register delivery handlers on the returned session before
/// starting it. The hello is constructed after Noise message two, so guest
/// invite proofs may bind to the handshake hash.
pub async fn dial_url<F>(
    base: &str,
    network: NetworkId,
    keypair: Keypair,
    timeout: Duration,
    hello: F,
    config: mux::Config,
) -> Result<Prepared<WebSocket>, Error>
where
    F: FnOnce([u8; 32]) -> RelayHello,
{
    let url = urls::relay_network_url(base, &network).ok_or(Error::InvalidUrl)?;
    tokio::time::timeout(timeout, async {
        let path = WebSocketPath::dial(&url, MAX_WIRE_MESSAGE).await?;
        connect(path, network, keypair, timeout, hello, config).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Settings for a roster-authenticated automatic registration dialer.
#[derive(Debug, Clone)]
pub struct MemberDialerConfig {
    /// Network identified in the relay URL and handshake.
    pub network: NetworkId,
    /// Local device Noise identity.
    pub keypair: Keypair,
    /// Current roster, read afresh before each connection attempt.
    pub roster: Arc<crate::roster::store::Roster>,
    /// Complete connection deadline.
    pub timeout: Duration,
    /// Multiplexer limits for the relay session.
    pub mux: mux::Config,
}
/// Install incoming service handlers before the relay session reader starts.
pub type SessionSetup =
    Arc<dyn Fn(&str, &Session) -> Result<(), crate::relay::manager::DialError> + Send + Sync>;

/// Create a registration-manager dialer that presents current roster credentials.
///
/// `setup` runs after the handshake but before the session reader starts. It
/// can install bounded delivery handlers; if it fails, the session is closed.
pub fn member_dialer(
    config: MemberDialerConfig,
    setup: SessionSetup,
) -> crate::relay::manager::Dialer {
    Arc::new(move |base| {
        let config = config.clone();
        let setup = setup.clone();
        Box::pin(async move {
            let snapshot = config.roster.snapshot()?;
            if snapshot.network_id() != config.network {
                return Err::<Session, crate::relay::manager::DialError>(Box::new(
                    Error::InvalidRoster,
                ));
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|time| i64::try_from(time.as_millis()).ok())
                .ok_or(Error::Clock)?;
            let records = snapshot.credentials(&config.keypair.public, now);
            let prepared = dial_url(
                &base,
                config.network,
                config.keypair,
                config.timeout,
                |_| RelayHello {
                    records: records.into_iter().map(Into::into).collect(),
                    ..Default::default()
                },
                config.mux,
            )
            .await?;
            setup(&base, prepared.session())?;
            Ok(prepared.start())
        })
    })
}
