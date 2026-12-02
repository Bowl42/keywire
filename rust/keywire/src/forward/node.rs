//! Node-side forwarding service for authenticated device sessions.

use crate::{
    forward::{SERVICE_DELIVER, SERVICE_REQUEST},
    identity::Key,
    mux::{self, Session, Stream},
};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, watch},
};

/// A live connection that may carry a forward to a device.
#[derive(Debug, Clone)]
pub struct Carrier {
    /// The carrier's multiplexing session.
    pub session: Session,
    /// Whether a Node or relay forwards the carrier itself.
    pub forwarded: bool,
    /// Whether the carrier goes through a relay.
    pub relayed: bool,
}

/// Admission and carrier lookup supplied by the hosting Network.
///
/// The change feed must be notified when admission or the local owner's role
/// changes. Methods must not block and must reflect the current roster.
pub trait Policy: Send + Sync + 'static {
    /// The local device is currently an admitted owner.
    fn is_owner(&self) -> bool;
    /// The peer is currently admitted.
    fn admitted(&self, key: &Key) -> bool;
    /// The local device's Noise key.
    fn local_key(&self) -> Key;
    /// Find a currently usable connection to the target.
    fn carrier(&self, target: &Key) -> Option<Carrier>;
    /// Subscribe to admission and role changes.
    fn changes(&self) -> watch::Receiver<u64>;
}

/// Node-side forwarding limits.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Maximum forwards requested by one connection. Default 8.
    pub per_connection: usize,
    /// Maximum concurrent forwards through the Node. Default 64.
    pub per_node: usize,
    /// Time to read and establish a forward. Default 5 seconds.
    pub timeout: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            per_connection: 8,
            per_node: 64,
            timeout: Duration::from_secs(5),
        }
    }
}

/// Failure to configure the forwarding service.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Limits are invalid.
    #[error("invalid forwarding limits")]
    InvalidConfig,
    /// A mux handler could not be registered.
    #[error(transparent)]
    Mux(#[from] mux::SessionError),
}

/// Shared forwarding limits and admission policy for one Node.
#[derive(Clone)]
pub struct NodeForwarder {
    policy: Arc<dyn Policy>,
    config: Config,
    active: Arc<Semaphore>,
}
impl std::fmt::Debug for NodeForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeForwarder")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
impl NodeForwarder {
    /// Create a forwarding service with fixed limits.
    pub fn new(policy: Arc<dyn Policy>, config: Config) -> Result<Self, Error> {
        if config.per_connection == 0
            || config.per_node == 0
            || config.per_connection > Semaphore::MAX_PERMITS
            || config.per_node > Semaphore::MAX_PERMITS
            || config.timeout.is_zero()
            || tokio::time::Instant::now()
                .checked_add(config.timeout)
                .is_none()
        {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            policy,
            active: Arc::new(Semaphore::new(config.per_node)),
            config,
        })
    }
    /// Install service 2 for an authenticated device connection.
    ///
    /// A connection forwarded by another Node cannot request another hop;
    /// relay-carried connections may do so. Register before the reader starts.
    pub fn install(
        &self,
        session: &Session,
        requester: Key,
        forwarded: bool,
        relayed: bool,
    ) -> Result<(), Error> {
        let per_connection = Arc::new(Semaphore::new(self.config.per_connection));
        let service = self.clone();
        session.register_service(SERVICE_REQUEST, move |mut stream| {
            if forwarded && !relayed
                || !service.policy.is_owner()
                || !service.policy.admitted(&requester)
            {
                let _ = stream.reply_and_close(5);
                return;
            }
            let Ok(local) = per_connection.clone().try_acquire_owned() else {
                let _ = stream.reply_and_close(4);
                return;
            };
            let Ok(global) = service.active.clone().try_acquire_owned() else {
                let _ = stream.reply_and_close(4);
                return;
            };
            let service = service.clone();
            tokio::spawn(async move {
                service.serve(&mut stream, requester, local, global).await;
            });
        })?;
        Ok(())
    }
    async fn serve(
        &self,
        stream: &mut Stream,
        requester: Key,
        _local: OwnedSemaphorePermit,
        _global: OwnedSemaphorePermit,
    ) {
        let mut guard = Reset {
            stream: Some(stream.clone()),
            code: mux::CODE_CANCEL,
        };
        let mut changed = self.policy.changes();
        let started = tokio::time::Instant::now();
        let mut target = [0; 32];
        tokio::select! {
            biased;
            _ = revoked(self.policy.as_ref(), &mut changed, requester, None) => { guard.code = mux::CODE_REFUSED; return; },
            result = tokio::time::timeout(self.config.timeout, stream.read_exact(&mut target)) => if !matches!(result, Ok(Ok(_))) { return; },
        };
        if !self.policy.admitted(&target)
            || target == requester
            || target == self.policy.local_key()
        {
            let _ = stream.reply_and_close(2);
            guard.stream = None;
            return;
        }
        let Some(carrier) = self
            .policy
            .carrier(&target)
            .filter(|c| !c.forwarded || c.relayed)
        else {
            let _ = stream.reply_and_close(3);
            guard.stream = None;
            return;
        };
        let remaining = self.config.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return;
        }
        let second = tokio::select! {
            biased;
            _ = revoked(self.policy.as_ref(), &mut changed, requester, Some(target)) => { guard.code = mux::CODE_REFUSED; return; },
            result = tokio::time::timeout(remaining, carrier.session.open_service_stream(SERVICE_DELIVER)) => match result { Ok(Ok(st)) => st, Ok(Err(_)) => { let _ = stream.reply_and_close(3); guard.stream = None; return; }, Err(_) => return },
        };
        let mut other_guard = Reset {
            stream: Some(second.clone()),
            code: mux::CODE_CANCEL,
        };
        let remaining = self.config.timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return;
        }
        let written = tokio::select! {
            biased;
            _ = revoked(self.policy.as_ref(), &mut changed, requester, Some(target)) => { guard.code = mux::CODE_REFUSED; other_guard.code = mux::CODE_REFUSED; return; },
            result = tokio::time::timeout(remaining, stream.write_all(&[1])) => matches!(result,Ok(Ok(()))),
        };
        if !written {
            return;
        }
        tokio::select! {
            biased;
            _ = revoked(self.policy.as_ref(), &mut changed, requester, Some(target)) => { guard.code = mux::CODE_REFUSED; other_guard.code = mux::CODE_REFUSED; },
            _ = copy(stream.clone(), second.clone()) => {},
            _ = copy(second, stream.clone()) => {},
        }
    }
}
struct Reset {
    stream: Option<Stream>,
    code: u64,
}
impl Drop for Reset {
    fn drop(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.reset(self.code);
        }
    }
}
async fn revoked(
    policy: &dyn Policy,
    changed: &mut watch::Receiver<u64>,
    requester: Key,
    target: Option<Key>,
) {
    loop {
        if !policy.is_owner()
            || !policy.admitted(&requester)
            || target.is_some_and(|t| !policy.admitted(&t))
        {
            return;
        }
        if changed.changed().await.is_err() {
            return;
        }
    }
}
async fn copy(mut source: Stream, mut destination: Stream) -> io::Result<()> {
    let mut buffer = [0; 32 * 1024];
    loop {
        let n = source.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        destination.write_all(&buffer[..n]).await?;
    }
}
