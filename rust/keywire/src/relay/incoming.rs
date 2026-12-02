//! Bounded delivery of relay-forwarded device and pairing paths.

use crate::{
    connection::{self, FirstMessage},
    forward,
    mux::{self, Session, Stream},
    noise::{CredentialRoster, Pattern},
    path::{FramedStream, Path},
};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

/// The purpose of a path delivered by a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A device or guest connection, delivered on service 3.
    Device,
    /// An invite pairing, delivered on service 4.
    Pair,
    /// A knock, delivered on service 5.
    Knock,
}
impl Kind {
    fn allows(self, pattern: Pattern) -> bool {
        match self {
            Self::Device => matches!(pattern, Pattern::Ik | Pattern::Guest),
            Self::Pair => pattern == Pattern::Pair,
            Self::Knock => pattern == Pattern::Knock,
        }
    }
}

/// Incoming relay path limits and pairing policy.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Maximum concurrently delivered device paths. Default 32.
    pub forwarded: usize,
    /// Maximum concurrently delivered invite and knock paths together. Default 4.
    pub pairings: usize,
    /// Maximum handshakes in progress, shared by all kinds. Default 64.
    pub pending: usize,
    /// Whether invite pairing is accepted.
    pub invites: bool,
    /// Whether knocks are accepted.
    pub knocks: bool,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            forwarded: 32,
            pairings: 4,
            pending: 64,
            invites: true,
            knocks: false,
        }
    }
}

/// Failure to install or read relay-delivered paths.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A limit cannot be used.
    #[error("invalid relay incoming limits")]
    InvalidConfig,
    /// A relay delivered a handshake pattern not allowed on this service.
    #[error("relay delivered an unexpected handshake pattern")]
    Pattern,
    /// The delivered handshake failed or timed out.
    #[error(transparent)]
    Handshake(#[from] connection::Error),
    /// The Network refused or could not accept the delivered device.
    #[error(transparent)]
    Network(#[from] crate::network::Error),
    /// Multiplexer handler registration failed.
    #[error(transparent)]
    Mux(#[from] mux::SessionError),
}

/// A delivered stream awaiting a handshake.
#[derive(Debug)]
pub struct Incoming {
    /// Service purpose and its allowed handshake patterns.
    pub kind: Kind,
    stream: Option<Stream>,
    active: Option<OwnedSemaphorePermit>,
    pending: Option<OwnedSemaphorePermit>,
}
impl Incoming {
    /// Authenticate a forwarded IK device connection and release its handshake slot.
    ///
    /// The returned connection owns the active-forward slot until its path is
    /// dropped. Other service kinds are refused; callers handling guest, invite,
    /// or knock patterns should use [`Self::into_path`] and dispatch them.
    pub async fn accept_device<R: CredentialRoster>(
        self,
        config: &connection::HandshakeConfig,
        roster: &mut R,
        mux_config: mux::Config,
    ) -> Result<connection::Conn, Error> {
        if self.kind != Kind::Device {
            return Err(Error::Pattern);
        }
        let path = self.into_path();
        let guard = ReleaseOnDrop(path.handshake_permit());
        let result = connection::accept(path, config, roster, mux_config).await;
        drop(guard);
        Ok(result?)
    }
    /// Authenticate a delivered IK connection and track its relay path in a Network.
    ///
    /// Invite, knock, and guest handshakes require their own dispatchers.
    pub async fn accept_network(
        self,
        network: &crate::network::Network,
        relay_url: &str,
    ) -> Result<connection::Conn, Error> {
        if self.kind != Kind::Device {
            return Err(Error::Pattern);
        }
        let permit = network.try_accept()?;
        let path = self.into_path();
        let guard = ReleaseOnDrop(path.handshake_permit());
        let result = permit
            .accept_carried(path, crate::network::PathKind::Relayed, relay_url)
            .await;
        drop(guard);
        Ok(result?)
    }
    /// Turn the delivered stream into a framed path.
    pub fn into_path(mut self) -> DeliveredPath {
        // The stream and permits are present until this consuming method runs.
        let stream = self.stream.take();
        let active = self.active.take();
        let pending = self.pending.take();
        DeliveredPath {
            kind: self.kind,
            stream: stream.clone(),
            path: stream.map(FramedStream::from_mux),
            active,
            pending: Arc::new(Mutex::new(pending)),
        }
    }
}
impl Drop for Incoming {
    fn drop(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}

/// A bounded framed stream delivered by a relay.
///
/// The active-forward slot is held for this path's lifetime; release the
/// pending-handshake slot when admission finishes.
#[derive(Debug)]
pub struct DeliveredPath {
    kind: Kind,
    stream: Option<Stream>,
    path: Option<FramedStream<Stream>>,
    active: Option<OwnedSemaphorePermit>,
    pending: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
struct ReleaseOnDrop(HandshakePermit);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release();
    }
}
/// A shareable handle for releasing an incoming handshake slot.
#[derive(Debug, Clone)]
pub struct HandshakePermit(Arc<Mutex<Option<OwnedSemaphorePermit>>>);
impl HandshakePermit {
    /// Release the slot after the handshake finishes; repeated calls are harmless.
    pub fn release(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}
impl DeliveredPath {
    /// The service purpose of this path.
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// Release the pending-handshake slot after admission or refusal.
    pub fn release_handshake(&self) {
        self.handshake_permit().release();
    }
    /// A handle that can release the handshake slot after the path moves into a connection.
    pub fn handshake_permit(&self) -> HandshakePermit {
        HandshakePermit(self.pending.clone())
    }
    /// Read the first framed message and check its pattern against the service.
    pub async fn read_first(&self, timeout: Duration) -> Result<FirstMessage, Error> {
        let first = connection::read_first(self, timeout).await?;
        if !self.kind.allows(first.pattern()) {
            let _ = self.close().await;
            return Err(Error::Pattern);
        }
        Ok(first)
    }
}
impl Path for DeliveredPath {
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        match &self.path {
            Some(path) => path.send(message).await,
            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "path closed")),
        }
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        match &self.path {
            Some(path) => path.receive(buffer).await,
            None => Err(io::Error::new(io::ErrorKind::BrokenPipe, "path closed")),
        }
    }
    async fn close(&self) -> io::Result<()> {
        match &self.path {
            Some(path) => path.close().await,
            None => Ok(()),
        }
    }
}
impl Drop for DeliveredPath {
    fn drop(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
        self.active.take();
    }
}

pub(super) fn queue_size(config: Config) -> Result<usize, Error> {
    if config.forwarded == 0
        || config.pairings == 0
        || config.pending == 0
        || [config.forwarded, config.pairings, config.pending]
            .iter()
            .any(|n| *n > Semaphore::MAX_PERMITS)
    {
        return Err(Error::InvalidConfig);
    }
    config
        .forwarded
        .checked_add(config.pairings)
        .filter(|n| *n <= Semaphore::MAX_PERMITS)
        .ok_or(Error::InvalidConfig)
}

/// Install relay delivery handlers before starting the mux reader.
///
/// `is_owner` is evaluated for each incoming stream so revocation takes effect
/// immediately. The bounded receiver owns queued streams and resets them when
/// it is dropped.
pub fn install<F>(
    session: &Session,
    config: Config,
    is_owner: F,
) -> Result<mpsc::Receiver<Incoming>, Error>
where
    F: Fn() -> bool + Send + Sync + 'static,
{
    let size = queue_size(config)?;
    let (sender, receiver) = mpsc::channel(size);
    let owner = Arc::new(is_owner);
    let devices = Arc::new(Semaphore::new(config.forwarded));
    let pairs = Arc::new(Semaphore::new(config.pairings));
    let pending = Arc::new(Semaphore::new(config.pending));
    for (service, kind, enabled, active) in [
        (forward::SERVICE_DELIVER, Kind::Device, true, devices),
        (
            forward::SERVICE_PAIR,
            Kind::Pair,
            config.invites,
            pairs.clone(),
        ),
        (forward::SERVICE_KNOCK, Kind::Knock, config.knocks, pairs),
    ] {
        let sender = sender.clone();
        let owner = owner.clone();
        let pending = pending.clone();
        session.register_service(service, move |mut stream| {
            if !enabled || !owner() {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            }
            let Ok(active) = active.clone().try_acquire_owned() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let Ok(pending) = pending.clone().try_acquire_owned() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let incoming = Incoming {
                kind,
                stream: Some(stream),
                active: Some(active),
                pending: Some(pending),
            };
            let _ = sender.try_send(incoming);
        })?;
    }
    Ok(receiver)
}
