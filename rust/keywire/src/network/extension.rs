//! Extension service registration and handlers.
use crate::{connection::Conn, connection_stream::Stream};
use std::{future::Future, pin::Pin, sync::Arc};

/// The first service number reserved for extensions.
pub const FIRST_EXTENSION_SERVICE: u8 = 16;
/// The last service number reserved for extensions.
pub const LAST_EXTENSION_SERVICE: u8 = 255;

pub(crate) type Handler =
    Arc<dyn Fn(Conn, Stream) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
type Attach = Arc<dyn Fn(Attachment) -> Result<(), AttachError> + Send + Sync>;
/// A service supplied by an application on admitted device connections.
#[derive(Clone)]
pub struct Extension {
    /// The service number, from 16 through 255.
    pub service: u8,
    pub(crate) serve: Handler,
    pub(crate) connected: Option<Arc<dyn Fn(Conn, bool) + Send + Sync>>,
    pub(crate) ended: Option<Arc<dyn Fn(Conn) + Send + Sync>>,
    pub(crate) attach: Option<Attach>,
    pub(crate) guests: bool,
}
impl std::fmt::Debug for Extension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extension")
            .field("service", &self.service)
            .finish_non_exhaustive()
    }
}
/// An extension claims a core service number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("extension service must be at least 16")]
pub struct InvalidService;
impl Extension {
    /// Create a service handler. The handler owns and must close its stream.
    pub fn new<F, Fut>(service: u8, handler: F) -> Result<Self, InvalidService>
    where
        F: Fn(Conn, Stream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        if service < FIRST_EXTENSION_SERVICE {
            return Err(InvalidService);
        }
        Ok(Self {
            service,
            serve: Arc::new(move |conn, stream| Box::pin(handler(conn, stream))),
            connected: None,
            ended: None,
            attach: None,
            guests: false,
        })
    }
    /// Also serve guests admitted with a share.
    pub fn serve_guests(mut self, enabled: bool) -> Self {
        self.guests = enabled;
        self
    }
    /// Set a callback run once when the extension attaches to a network.
    pub fn on_attach<F: Fn(Attachment) -> Result<(), AttachError> + Send + Sync + 'static>(
        mut self,
        callback: F,
    ) -> Self {
        self.attach = Some(Arc::new(callback));
        self
    }
    /// Set a nonblocking callback invoked before this extension serves a connection.
    pub fn on_connected<F: Fn(Conn, bool) + Send + Sync + 'static>(mut self, callback: F) -> Self {
        self.connected = Some(Arc::new(callback));
        self
    }
    /// Set a nonblocking callback invoked when a previously announced connection ends.
    pub fn on_ended<F: Fn(Conn) + Send + Sync + 'static>(mut self, callback: F) -> Self {
        self.ended = Some(Arc::new(callback));
        self
    }
}

/// Largest role generation or roster counter.
pub const MAX_GENERATION: u64 = (1u64 << 53) - 1;
/// The local role and admission generation observed by an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleState {
    /// Current role, or `None` when the local key is not admitted.
    pub role: Option<crate::roster::state::Role>,
    /// Generation of the most recent role change, starting at one.
    pub generation: u64,
    /// Generation when the device last became an owner, or zero.
    pub owner_since: u64,
    /// Generation when the device last became admitted, or zero.
    pub admitted_since: u64,
    /// Counter for changes to admitted peers and their standing.
    pub roster: u64,
    /// Whether this feed has ended.
    pub closed: bool,
}
/// A coalescing feed of local role and peer-admission changes.
#[derive(Debug, Clone)]
pub struct RoleFeed(Arc<std::sync::Mutex<FeedInner>>);
#[derive(Debug)]
struct FeedInner {
    state: RoleState,
    sender: Option<tokio::sync::watch::Sender<RoleState>>,
}
impl RoleFeed {
    pub(crate) fn new(role: Option<crate::roster::state::Role>) -> Self {
        let state = RoleState {
            role,
            generation: 1,
            owner_since: u64::from(role == Some(crate::roster::state::Role::Owner)),
            admitted_since: u64::from(role.is_some()),
            roster: 1,
            closed: false,
        };
        let (sender, _) = tokio::sync::watch::channel(state);
        Self(Arc::new(std::sync::Mutex::new(FeedInner {
            state,
            sender: Some(sender),
        })))
    }
    /// Return the current state.
    pub fn state(&self) -> RoleState {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).state
    }
    /// Subscribe to coalesced updates. The channel closes after the final state.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<RoleState> {
        let inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sender) = &inner.sender {
            sender.subscribe()
        } else {
            let (sender, receiver) = tokio::sync::watch::channel(inner.state);
            drop(sender);
            receiver
        }
    }
    pub(crate) fn set(&self, role: Option<crate::roster::state::Role>, admissions: bool) {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let state = &mut inner.state;
        if state.closed || (state.role == role && !admissions) {
            return;
        }
        if (state.role != role && state.generation >= MAX_GENERATION)
            || (admissions && state.roster >= MAX_GENERATION)
        {
            state.closed = true;
            let state = *state;
            if let Some(sender) = inner.sender.take() {
                sender.send_replace(state);
            }
            return;
        }
        if admissions {
            state.roster += 1;
        }
        if state.role != role {
            state.generation += 1;
            if role == Some(crate::roster::state::Role::Owner) {
                state.owner_since = state.generation;
            }
            if role.is_some() && state.role.is_none() {
                state.admitted_since = state.generation;
            }
            state.role = role;
        }
        let state = *state;
        if let Some(sender) = &inner.sender {
            sender.send_replace(state);
        }
    }
    pub(crate) fn end(&self) {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if inner.state.closed {
            return;
        }
        inner.state.closed = true;
        let state = inner.state;
        if let Some(sender) = inner.sender.take() {
            sender.send_replace(state);
        }
    }
}
/// Data supplied once when an extension attaches to a network.
#[derive(Debug, Clone)]
pub struct Attachment {
    /// Local Noise public key.
    pub local_key: crate::identity::Key,
    /// This extension's independent local-role feed.
    pub role: RoleFeed,
}
/// An extension declined attachment.
#[derive(Debug, Clone)]
pub struct AttachError {
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}
/// An attachment failure without a more specific cause.
#[allow(non_upper_case_globals)]
pub const AttachError: AttachError = AttachError { source: None };
impl AttachError {
    /// Preserve the local error that caused an extension to decline attachment.
    pub fn with_source(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            source: Some(Arc::new(error)),
        }
    }
}
impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("extension attachment failed")
    }
}
impl PartialEq for AttachError {
    fn eq(&self, other: &Self) -> bool {
        match (&self.source, &other.source) {
            (None, None) => true,
            (Some(left), Some(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }
}
impl Eq for AttachError {}
impl std::error::Error for AttachError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|error| error as _)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::state::Role;
    #[test]
    fn role_generations_and_overflow() {
        let feed = RoleFeed::new(None);
        feed.set(Some(Role::Member), true);
        let state = feed.state();
        assert_eq!(
            (
                state.generation,
                state.admitted_since,
                state.owner_since,
                state.roster
            ),
            (2, 2, 0, 2)
        );
        feed.set(Some(Role::Owner), false);
        let state = feed.state();
        assert_eq!(
            (state.generation, state.admitted_since, state.owner_since),
            (3, 2, 3)
        );
        feed.set(None, false);
        feed.set(Some(Role::Owner), false);
        let state = feed.state();
        assert_eq!(
            (state.generation, state.admitted_since, state.owner_since),
            (5, 5, 5)
        );
        feed.0.lock().unwrap().state.generation = MAX_GENERATION;
        feed.set(None, false);
        assert!(feed.state().closed);
        feed.set(Some(Role::Member), true);
        assert_eq!(feed.state().generation, MAX_GENERATION);
        let feed = RoleFeed::new(None);
        feed.0.lock().unwrap().state.roster = MAX_GENERATION;
        feed.set(None, true);
        assert!(feed.state().closed);
    }
}

#[cfg(test)]
#[path = "role_feed_tests.rs"]
mod role_feed_tests;
