//! A bounded extension serving State queries, commands, logs, rows, channels, and blobs.

mod blob_routes;
mod channel_routes;
mod commands;
mod log_routes;
mod row_routes;
mod sync_routes;
use super::{
    async_wire,
    authorization::{self, Authorizer, Kind},
    config::{self, Access, RequestLimits, RequestOptions, Timeouts},
    limits::{self, Limits},
    query_guard::{GuardSet, Lease},
    registration::{self, Table},
    wire,
};
use crate::{
    connection::Conn,
    connection_stream::Stream,
    network::{
        Peer,
        extension::{AttachError, Extension, InvalidService},
    },
    proto::state::{self, envelope::Body},
    roster::state::Role,
};
pub use blob_routes::{BlobError, BlobReader, BlobRoutes, BlobSink, BlobSource, BlobUpload};
pub use channel_routes::{ChannelError, ChannelHandlerError, ChannelRoutes, ServerChannel};
pub use commands::CommandRoutes;
pub use log_routes::{LogError, LogRoutes, LogSource};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
};
use tokio::{sync::Semaphore, time::Instant};

const BODY_INFO: u32 = 2;
const BODY_READ_OUTCOME: u32 = 12;

type RefusalObserver = Arc<dyn Fn(Peer, &str, &str, &RefusalReason) + Send + Sync>;

/// The local reason a State request was refused.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RefusalReason {
    /// The peer requested an unsupported State protocol version.
    #[error("unsupported state protocol version {version}")]
    Version {
        /// The protocol version the peer requested.
        version: u32,
    },
    /// The authorization check refused the peer.
    #[error(transparent)]
    Authorization(#[from] authorization::Error),
    /// An admission callback or command refused the request with a public rejection.
    #[error(transparent)]
    Application(#[from] Rejection),
    /// An admission callback supplied an internal refusal reason.
    #[error("state admission refused: {0}")]
    Admission(#[source] Arc<dyn std::error::Error + Send + Sync>),
    /// A query handler failed with a private error.
    #[error("state query handler failed: {0}")]
    Handler(#[source] Arc<dyn std::error::Error + Send + Sync>),
    /// A request or handler failed with this State code and message.
    #[error("state request refused: {code}: {message}")]
    Failure {
        /// Machine-readable State failure code.
        code: String,
        /// Human-readable failure message.
        message: String,
    },
}
struct RefusalScope {
    observer: Option<RefusalObserver>,
    peer: Option<Peer>,
    name: String,
    authorization: Option<authorization::Error>,
    version: Option<u32>,
    rejection: Option<Rejection>,
    admission: Option<Arc<dyn std::error::Error + Send + Sync>>,
    handler: Option<Arc<dyn std::error::Error + Send + Sync>>,
    command_cancel: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    command_indeterminate: Arc<std::sync::atomic::AtomicBool>,
    work: Option<crate::state::owned::WorkGuard>,
}
tokio::task_local! {
    static REFUSAL_SCOPE: std::cell::RefCell<RefusalScope>;
}
fn track_work() -> Option<crate::state::owned::WorkGuard> {
    REFUSAL_SCOPE
        .try_with(|scope| scope.borrow().work.as_ref().map(|work| work.child()))
        .ok()
        .flatten()
}
fn command_indeterminate() -> Option<Arc<std::sync::atomic::AtomicBool>> {
    REFUSAL_SCOPE
        .try_with(|scope| scope.borrow().command_indeterminate.clone())
        .ok()
}
async fn optional_change(receiver: &mut Option<tokio::sync::watch::Receiver<u64>>) {
    match receiver {
        Some(receiver) => {
            let _ = receiver.changed().await;
        }
        None => std::future::pending().await,
    }
}
pub(super) fn record_authorization_refusal(reason: Option<authorization::Error>) {
    let _ = REFUSAL_SCOPE.try_with(|scope| scope.borrow_mut().authorization = reason);
}
fn mark_application_refusal(code: &str, message: &str) {
    let _ = REFUSAL_SCOPE.try_with(|scope| {
        scope.borrow_mut().rejection = Some(Rejection {
            code: code.to_owned(),
            message: message.to_owned(),
        });
    });
}
fn mark_admission_failure(reason: Option<Arc<dyn std::error::Error + Send + Sync>>) {
    let _ = REFUSAL_SCOPE.try_with(|scope| scope.borrow_mut().admission = reason);
}
fn mark_handler_failure(reason: Arc<dyn std::error::Error + Send + Sync>) {
    let _ = REFUSAL_SCOPE.try_with(|scope| scope.borrow_mut().handler = Some(reason));
}
fn clear_application_refusal() {
    let _ = REFUSAL_SCOPE.try_with(|scope| {
        let mut scope = scope.borrow_mut();
        scope.rejection = None;
        scope.admission = None;
        scope.handler = None;
    });
}
fn observe_timeout(message: &str) {
    clear_application_refusal();
    observe_refusal("timeout", message);
}
fn set_refusal_name(name: &str) {
    let _ = REFUSAL_SCOPE.try_with(|scope| scope.borrow_mut().name = name.to_owned());
}
fn set_refusal_peer(peer: Peer) {
    let _ = REFUSAL_SCOPE.try_with(|scope| scope.borrow_mut().peer = Some(peer));
}
fn register_command_cancel(cancel: tokio::sync::watch::Sender<bool>) {
    let _ = REFUSAL_SCOPE.try_with(|scope| {
        *scope
            .borrow()
            .command_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(cancel);
    });
}
pub(super) fn observe_refusal(code: &str, message: &str) {
    let values = REFUSAL_SCOPE
        .try_with(|scope| {
            let scope = scope.borrow();
            let observer = scope.observer.clone()?;
            let peer = scope.peer.clone()?;
            let reason = match code {
                "forbidden" => scope
                    .authorization
                    .clone()
                    .map(RefusalReason::Authorization),
                "version" => scope
                    .version
                    .map(|version| RefusalReason::Version { version }),
                "internal" => scope
                    .admission
                    .clone()
                    .map(RefusalReason::Admission)
                    .or_else(|| scope.handler.clone().map(RefusalReason::Handler)),
                _ => None,
            }
            .or_else(|| {
                scope
                    .rejection
                    .as_ref()
                    .filter(|r| r.code == code && r.message == message)
                    .cloned()
                    .map(RefusalReason::Application)
            })
            .unwrap_or_else(|| RefusalReason::Failure {
                code: code.to_owned(),
                message: message.to_owned(),
            });
            Some((observer, peer, scope.name.clone(), reason))
        })
        .ok()
        .flatten();
    if let Some((observer, peer, name, reason)) = values {
        observer(peer, &name, code, &reason);
    }
}
type QueryFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, QueryHandlerError>> + Send>>;
type Handler = Arc<dyn Fn(QueryContext, Peer, Vec<u8>) -> QueryFuture + Send + Sync>;
type AdmissionFuture = Pin<Box<dyn Future<Output = Admission> + Send>>;
type Admitter = Arc<dyn Fn(QueryContext, Peer, String, usize) -> AdmissionFuture + Send + Sync>;
#[derive(Clone)]
struct Route {
    handler: Handler,
    admit: Option<Admitter>,
    limits: RequestLimits,
}
/// Cancellation and deadline delivered to a request handler or admission hook.
#[derive(Debug, Clone)]
pub struct QueryContext {
    pub(super) cancelled: tokio::sync::watch::Receiver<bool>,
    pub(super) deadline: Option<Instant>,
}
impl QueryContext {
    /// The monotonic deadline, if the operation has one.
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
    /// Whether the peer went away or the deadline has elapsed.
    pub fn is_cancelled(&self) -> bool {
        *self.cancelled.borrow()
            || self.cancelled.has_changed().is_err()
            || self.deadline.is_some_and(|d| Instant::now() >= d)
    }
    /// Wait until the request is cancelled or its deadline elapses.
    pub async fn cancelled(&mut self) {
        if self.is_cancelled() {
            return;
        }
        if let Some(deadline) = self.deadline {
            tokio::select! { _ = self.cancelled.changed() => {}, _ = tokio::time::sleep_until(deadline) => {} }
        } else {
            let _ = self.cancelled.changed().await;
        }
    }
}
/// An application query refusal.
#[derive(Debug, Clone, thiserror::Error)]
#[error("query rejected: {code}: {message}")]
pub struct Rejection {
    /// Refusal code.
    pub code: String,
    /// Explanation sent to the caller.
    pub message: String,
}
/// A query handler's public rejection or private failure.
#[derive(Debug, thiserror::Error)]
pub enum QueryHandlerError {
    /// Refuse the request with an application code and message.
    #[error(transparent)]
    Rejected(#[from] Rejection),
    /// Fail internally; the cause is available to the local refusal observer.
    #[error("query handler failed: {0}")]
    Internal(#[source] Arc<dyn std::error::Error + Send + Sync>),
}
impl QueryHandlerError {
    /// Wrap an internal cause without disclosing it to the peer.
    pub fn internal(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Internal(Arc::new(error))
    }
}
/// A decision made before a request payload is read.
///
/// The optional release callback is invoked exactly once when this decision
/// is dropped, including when the decision refuses the request.
pub struct Admission {
    release: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    refusal: Option<Rejection>,
    internal: bool,
    cause: Option<Arc<dyn std::error::Error + Send + Sync>>,
}
impl std::fmt::Debug for Admission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Admission")
            .field(
                "has_release",
                &self
                    .release
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some(),
            )
            .field("refusal", &self.refusal)
            .field("internal", &self.internal)
            .finish()
    }
}
impl Admission {
    /// Admit a request, optionally releasing resources when it ends.
    pub fn accepted(release: Option<Box<dyn FnOnce() + Send>>) -> Self {
        Self {
            release: Mutex::new(release),
            refusal: None,
            internal: false,
            cause: None,
        }
    }
    /// Refuse a request, releasing any resource returned with the refusal.
    pub fn rejected(refusal: Rejection, release: Option<Box<dyn FnOnce() + Send>>) -> Self {
        Self {
            release: Mutex::new(release),
            refusal: Some(refusal),
            internal: false,
            cause: None,
        }
    }
    /// Refuse a request as an internal error.
    pub fn internal(release: Option<Box<dyn FnOnce() + Send>>) -> Self {
        Self {
            release: Mutex::new(release),
            refusal: None,
            internal: true,
            cause: None,
        }
    }
    /// Refuse a request with an internal reason retained for refusal observers.
    ///
    /// The peer receives a generic internal failure, not the supplied reason.
    pub fn failed<E>(error: E, release: Option<Box<dyn FnOnce() + Send>>) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self {
            release: Mutex::new(release),
            refusal: None,
            internal: true,
            cause: Some(Arc::new(error)),
        }
    }
}
impl Drop for Admission {
    fn drop(&mut self) {
        if let Some(release) = self
            .release
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            release();
        }
    }
}
/// Query server configuration or registration failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid State limits.
    #[error(transparent)]
    Limits(#[from] limits::Error),
    /// Invalid State options.
    #[error(transparent)]
    Config(#[from] config::Error),
    /// A route could not be registered.
    #[error(transparent)]
    Registration(#[from] registration::Error),
    /// A registration lock was poisoned.
    #[error("state query registration lock poisoned")]
    Poisoned,
    /// The State has stopped or closed.
    #[error("state stopped")]
    Stopped,
    /// The authorization revision is exhausted.
    #[error("authorization revision exhausted")]
    Revision,
    /// Command routes and server limits differ.
    #[error("command routes use different State limits")]
    CommandLimits,
    /// Log routes and server limits differ.
    #[error("log routes use different State limits")]
    LogLimits,
    /// Owned state and server limits differ.
    #[error("owned collections use different State limits")]
    CollectionLimits,
    /// Channel routes and server limits differ.
    #[error("channel routes use different State limits")]
    ChannelLimits,
    /// Blob routes and server configuration differ.
    #[error("blob routes use different State limits or timeouts")]
    BlobLimits,
    /// The default in-memory outcome coordinator could not be initialized.
    #[error("failed to initialize state outcome coordinator: {0}")]
    Initialization(#[source] Box<dyn std::error::Error + Send + Sync>),
}
/// A bounded State extension serving queries, commands, logs, rows, and channels.
///
/// Active request authorization can be refreshed with [`Self::reauthorize`].
pub struct QueryServer {
    service: u8,
    limits: Limits,
    timeouts: Timeouts,
    frame: std::sync::atomic::AtomicUsize,
    routes: Mutex<Table<Route>>,
    querying: Arc<Semaphore>,
    admitting: Arc<Semaphore>,
    guards: GuardSet,
    commands: Mutex<Option<Arc<CommandRoutes>>>,
    default_commands: bool,
    logs: Option<Arc<LogRoutes>>,
    collections: Mutex<row_routes::Config>,
    channels: Mutex<channel_routes::Config>,
    blobs: Mutex<blob_routes::Config>,
    empty_channels: Arc<ChannelRoutes>,
    empty_blobs: Arc<BlobRoutes>,
    sync_routes: Mutex<Option<Arc<sync_routes::SyncRoutes>>>,
}
impl std::fmt::Debug for QueryServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryServer")
            .field("service", &self.service)
            .field("limits", &self.limits)
            .field("timeouts", &self.timeouts)
            .field("frame", &self.frame())
            .finish_non_exhaustive()
    }
}
impl QueryServer {
    fn frame(&self) -> usize {
        self.frame.load(std::sync::atomic::Ordering::Acquire)
    }
    /// Create an empty query server with a caller-supplied route bound.
    pub fn new(
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
        max_routes: usize,
    ) -> Result<Arc<Self>, Error> {
        Self::new_inner(service, limits, timeouts, max_routes, None, None, None)
    }
    /// Create a query server with a bounded authorization callback.
    pub fn new_with_authorizer(
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
        max_routes: usize,
        authorizer: Arc<Authorizer>,
    ) -> Result<Arc<Self>, Error> {
        Self::new_inner(
            service,
            limits,
            timeouts,
            max_routes,
            Some(authorizer),
            None,
            None,
        )
    }
    /// Create a server with command routes and optional authorization.
    pub fn new_with_commands(
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
        max_query_routes: usize,
        commands: Arc<CommandRoutes>,
        authorizer: Option<Arc<Authorizer>>,
    ) -> Result<Arc<Self>, Error> {
        Self::new_inner(
            service,
            limits,
            timeouts,
            max_query_routes,
            authorizer,
            Some(commands),
            None,
        )
    }
    /// Create a server with log routes and optional authorization.
    pub fn new_with_logs(
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
        max_query_routes: usize,
        logs: Arc<LogRoutes>,
        authorizer: Option<Arc<Authorizer>>,
    ) -> Result<Arc<Self>, Error> {
        Self::new_inner(
            service,
            limits,
            timeouts,
            max_query_routes,
            authorizer,
            None,
            Some(logs),
        )
    }
    /// Create a server with command and log routes and optional authorization.
    pub fn new_with_commands_and_logs(
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
        max_query_routes: usize,
        commands: Arc<CommandRoutes>,
        logs: Arc<LogRoutes>,
        authorizer: Option<Arc<Authorizer>>,
    ) -> Result<Arc<Self>, Error> {
        Self::new_inner(
            service,
            limits,
            timeouts,
            max_query_routes,
            authorizer,
            Some(commands),
            Some(logs),
        )
    }
    fn new_inner(
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
        max_routes: usize,
        authorizer: Option<Arc<Authorizer>>,
        commands: Option<Arc<CommandRoutes>>,
        logs: Option<Arc<LogRoutes>>,
    ) -> Result<Arc<Self>, Error> {
        let service = config::service(service)?;
        let limits = limits.with_defaults()?;
        let timeouts = timeouts.with_defaults()?;
        if commands
            .as_ref()
            .is_some_and(|c| c.limits != limits || c.request_timeout != timeouts.request)
        {
            return Err(Error::CommandLimits);
        }
        if logs.as_ref().is_some_and(|l| l.limits != limits) {
            return Err(Error::LogLimits);
        }
        let frame = limits::frame_bound(limits, &[])?;
        let routes = Table::new(limits.max_name as usize, max_routes, false)?;
        let logs = Some(match logs {
            Some(logs) => logs,
            None => LogRoutes::new(limits, 1)?,
        });
        let empty_channels = ChannelRoutes::new(limits, timeouts.request, 1)?;
        let empty_blobs = BlobRoutes::new(limits, timeouts, 1)?;
        let default_commands = commands.is_none();
        let commands = match commands {
            Some(commands) => Some(commands),
            None => {
                let declarations = super::collections::Declarations::new(Vec::new(), limits, 1)
                    .map_err(|error| Error::Initialization(Box::new(error)))?;
                let store = super::store::MemStore::new(super::store::MemLimits::default())
                    .map_err(|error| Error::Initialization(Box::new(error)))?;
                let state = super::owned::OwnedState::open(Arc::new(store), declarations, limits)
                    .map_err(|error| Error::Initialization(Box::new(error)))?;
                let coordinator = super::owned::commands::Commands::open(Arc::new(state))
                    .map_err(|error| Error::Initialization(Box::new(error)))?;
                Some(CommandRoutes::new(
                    Arc::new(coordinator),
                    timeouts.request,
                    max_routes,
                )?)
            }
        };
        Ok(Arc::new(Self {
            service,
            limits,
            timeouts,
            frame: std::sync::atomic::AtomicUsize::new(frame),
            routes: Mutex::new(routes),
            querying: Arc::new(Semaphore::new(limits.querying as usize)),
            admitting: Arc::new(Semaphore::new(limits.commanding as usize)),
            guards: GuardSet::new(
                (limits.commanding + limits.querying + limits.reading + limits.authorize_queue)
                    as usize,
                authorizer,
            ),
            commands: Mutex::new(commands),
            default_commands,
            logs,
            collections: Mutex::new(row_routes::Config::default()),
            channels: Mutex::new(channel_routes::Config::default()),
            blobs: Mutex::new(blob_routes::Config::default()),
            empty_channels,
            empty_blobs,
            sync_routes: Mutex::new(None),
        }))
    }
    /// Observe a request refusal and its local reason without disclosing it to the peer.
    ///
    /// The callback must not block and must be registered before the extension
    /// is created. Invalid wire messages that are reset are not refusals.
    pub fn on_refused<F>(&self, observer: F) -> Result<(), Error>
    where
        F: Fn(Peer, &str, &str, &RefusalReason) + Send + Sync + 'static,
    {
        let mut config = self.collections.lock().map_err(|_| Error::Poisoned)?;
        if config.frozen {
            return Err(registration::Error::Frozen.into());
        }
        config.on_refused = Some(Arc::new(observer));
        Ok(())
    }
    /// Observe each accepted row or log subscription when its first page is read.
    ///
    /// The callback must not block and must be registered before the extension
    /// is created. Local watches and one-shot log reads do not invoke it.
    pub fn on_subscribed<F>(&self, observer: F) -> Result<(), Error>
    where
        F: Fn(Peer, &str) + Send + Sync + 'static,
    {
        let mut config = self.collections.lock().map_err(|_| Error::Poisoned)?;
        if config.frozen {
            return Err(registration::Error::Frozen.into());
        }
        config.on_subscribed = Some(Arc::new(observer));
        Ok(())
    }
    fn notify_subscribed(&self, peer: Peer, name: &str) {
        let observer = self
            .collections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .on_subscribed
            .clone();
        if let Some(observer) = observer {
            observer(peer, name);
        }
    }
    /// Attach blob registrations before creating the extension.
    pub fn serve_blobs(&self, blobs: Arc<BlobRoutes>) -> Result<(), Error> {
        if blobs.limits != self.limits || blobs.timeouts != self.timeouts {
            return Err(Error::BlobLimits);
        }
        let mut config = self.blobs.lock().map_err(|_| Error::Poisoned)?;
        if config.frozen {
            return Err(registration::Error::Frozen.into());
        }
        if config.routes.is_some() {
            return Err(registration::Error::Duplicate.into());
        }
        config.routes = Some(blobs);
        Ok(())
    }
    /// Attach channel registrations before creating the extension.
    pub fn serve_channels(&self, channels: Arc<ChannelRoutes>) -> Result<(), Error> {
        if channels.limits != self.limits || channels.request_timeout != self.timeouts.request {
            return Err(Error::ChannelLimits);
        }
        let mut config = self.channels.lock().map_err(|_| Error::Poisoned)?;
        if config.frozen {
            return Err(registration::Error::Frozen.into());
        }
        if config.routes.is_some() {
            return Err(registration::Error::Duplicate.into());
        }
        config.routes = Some(channels);
        Ok(())
    }
    /// Attach local collections to this service; call before creating the extension.
    pub fn serve_collections(
        &self,
        state: Arc<crate::state::owned::OwnedState>,
    ) -> Result<(), Error> {
        if state.limits() != self.limits {
            return Err(Error::CollectionLimits);
        }
        let mut config = self.collections.lock().map_err(|_| Error::Poisoned)?;
        if config.frozen {
            return Err(registration::Error::Frozen.into());
        }
        if config.routes.is_some() {
            return Err(registration::Error::Duplicate.into());
        }
        let frame = limits::frame_bound(self.limits, &state.shared_limits())?;
        let sync =
            sync_routes::SyncRoutes::new(state.clone(), self.service, self.limits, self.timeouts)?;
        if self.default_commands {
            let coordinator = super::owned::commands::Commands::open(state.clone())
                .map_err(|error| Error::Initialization(Box::new(error)))?;
            let commands = CommandRoutes::new(Arc::new(coordinator), self.timeouts.request, 1)?;
            *self.commands.lock().map_err(|_| Error::Poisoned)? = Some(commands);
        }
        self.frame
            .store(frame, std::sync::atomic::Ordering::Release);
        *self.sync_routes.lock().map_err(|_| Error::Poisoned)? = Some(sync);
        config.routes = Some(Arc::new(row_routes::CollectionRoutes::new(
            state,
            self.limits,
        )));
        Ok(())
    }
    /// Register a query handler before creating the extension.
    pub fn handle<F, Fut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
    ) -> Result<(), Error>
    where
        F: Fn(Peer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, Rejection>> + Send + 'static,
    {
        let limits = options.validate(
            self.limits.max_query_args as usize,
            self.timeouts.request,
            true,
        )?;
        let route = Route {
            handler: Arc::new(move |_, peer, args| {
                let result = handler(peer, args);
                Box::pin(async move { result.await.map_err(QueryHandlerError::from) })
            }),
            admit: None,
            limits,
        };
        self.routes
            .lock()
            .map_err(|_| Error::Poisoned)?
            .insert(name, access, route)?;
        Ok(())
    }
    /// Register a query whose handler may return a private internal error.
    ///
    /// Internal causes are available to the local refusal observer; peers
    /// receive only the generic internal failure.
    pub fn handle_fallible<F, Fut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
    ) -> Result<(), Error>
    where
        F: Fn(Peer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, QueryHandlerError>> + Send + 'static,
    {
        let limits = options.validate(
            self.limits.max_query_args as usize,
            self.timeouts.request,
            true,
        )?;
        let route = Route {
            handler: Arc::new(move |_, peer, args| Box::pin(handler(peer, args))),
            admit: None,
            limits,
        };
        self.routes
            .lock()
            .map_err(|_| Error::Poisoned)?
            .insert(name, access, route)?;
        Ok(())
    }
    /// Register a query with an admission hook run before its payload is read.
    pub fn handle_with_admission<F, Fut, A, AdmitFut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
        admit: A,
    ) -> Result<(), Error>
    where
        F: Fn(Peer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, Rejection>> + Send + 'static,
        A: Fn(Peer, String, usize) -> AdmitFut + Send + Sync + 'static,
        AdmitFut: Future<Output = Admission> + Send + 'static,
    {
        let limits = options.validate(
            self.limits.max_query_args as usize,
            self.timeouts.request,
            true,
        )?;
        let route = Route {
            handler: Arc::new(move |_, peer, args| {
                let result = handler(peer, args);
                Box::pin(async move { result.await.map_err(QueryHandlerError::from) })
            }),
            admit: Some(Arc::new(move |_, peer, name, len| {
                Box::pin(admit(peer, name, len))
            })),
            limits,
        };
        self.routes
            .lock()
            .map_err(|_| Error::Poisoned)?
            .insert(name, access, route)?;
        Ok(())
    }
    /// Register a fallible query with admission before its payload is read.
    pub fn handle_fallible_with_admission<F, Fut, A, AdmitFut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
        admit: A,
    ) -> Result<(), Error>
    where
        F: Fn(Peer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, QueryHandlerError>> + Send + 'static,
        A: Fn(Peer, String, usize) -> AdmitFut + Send + Sync + 'static,
        AdmitFut: Future<Output = Admission> + Send + 'static,
    {
        let limits = options.validate(
            self.limits.max_query_args as usize,
            self.timeouts.request,
            true,
        )?;
        let route = Route {
            handler: Arc::new(move |_, peer, args| Box::pin(handler(peer, args))),
            admit: Some(Arc::new(move |_, peer, name, len| {
                Box::pin(admit(peer, name, len))
            })),
            limits,
        };
        self.routes
            .lock()
            .map_err(|_| Error::Poisoned)?
            .insert(name, access, route)?;
        Ok(())
    }
    /// Register a fallible query and admission hook with request contexts.
    pub fn handle_fallible_with_context<F, Fut, A, AdmitFut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
        admit: A,
    ) -> Result<(), Error>
    where
        F: Fn(QueryContext, Peer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, QueryHandlerError>> + Send + 'static,
        A: Fn(QueryContext, Peer, String, usize) -> AdmitFut + Send + Sync + 'static,
        AdmitFut: Future<Output = Admission> + Send + 'static,
    {
        let limits = options.validate(
            self.limits.max_query_args as usize,
            self.timeouts.request,
            true,
        )?;
        let route = Route {
            handler: Arc::new(move |ctx, peer, args| Box::pin(handler(ctx, peer, args))),
            admit: Some(Arc::new(move |ctx, peer, name, len| {
                Box::pin(admit(ctx, peer, name, len))
            })),
            limits,
        };
        self.routes
            .lock()
            .map_err(|_| Error::Poisoned)?
            .insert(name, access, route)?;
        Ok(())
    }
    /// Register a query and admission hook that observe cancellation and deadlines.
    pub fn handle_with_context<F, Fut, A, AdmitFut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
        admit: A,
    ) -> Result<(), Error>
    where
        F: Fn(QueryContext, Peer, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<u8>, Rejection>> + Send + 'static,
        A: Fn(QueryContext, Peer, String, usize) -> AdmitFut + Send + Sync + 'static,
        AdmitFut: Future<Output = Admission> + Send + 'static,
    {
        let limits = options.validate(
            self.limits.max_query_args as usize,
            self.timeouts.request,
            true,
        )?;
        let route = Route {
            handler: Arc::new(move |ctx, peer, args| {
                let result = handler(ctx, peer, args);
                Box::pin(async move { result.await.map_err(QueryHandlerError::from) })
            }),
            admit: Some(Arc::new(move |ctx, peer, name, len| {
                Box::pin(admit(ctx, peer, name, len))
            })),
            limits,
        };
        self.routes
            .lock()
            .map_err(|_| Error::Poisoned)?
            .insert(name, access, route)?;
        Ok(())
    }
    /// Freeze registrations and create the extension for a network.
    pub fn extension(self: &Arc<Self>) -> Result<Extension, InvalidService> {
        let mut guests = self
            .routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .freeze();
        if let Some(commands) = &*self.commands.lock().unwrap_or_else(|e| e.into_inner()) {
            guests |= commands.freeze();
        }
        if let Some(logs) = &self.logs {
            guests |= logs.freeze();
        }
        self.collections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .frozen = true;
        {
            let mut channels = self.channels.lock().unwrap_or_else(|e| e.into_inner());
            channels.frozen = true;
            if let Some(routes) = &channels.routes {
                guests |= routes.freeze();
            }
        }
        {
            let mut blobs = self.blobs.lock().unwrap_or_else(|e| e.into_inner());
            blobs.frozen = true;
            if let Some(routes) = &blobs.routes {
                guests |= routes.freeze();
            }
        }
        let server = self.clone();
        let guards = self.guards.clone();
        let collections = self
            .collections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .routes
            .clone();
        let sync = self
            .sync_routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let connected = sync.clone();
        let ended = sync.clone();
        if let Some(routes) = &collections {
            guests |= routes.serves_guests();
        }
        Extension::new(self.service, move |conn, stream| {
            let server = server.clone();
            async move {
                server.serve(conn, stream).await;
            }
        })
        .map(|extension| {
            extension
                .serve_guests(guests)
                .on_attach(move |attachment| {
                    if let Some(collections) = &collections {
                        collections
                            .attach(attachment.clone())
                            .map_err(AttachError::with_source)?;
                    }
                    if guards.attach(attachment.role) {
                        Ok(())
                    } else {
                        Err(AttachError)
                    }
                })
                .on_connected(move |conn, dialer| {
                    if let Some(sync) = &connected {
                        sync.connected(conn, dialer);
                    }
                })
                .on_ended(move |conn| {
                    if let Some(sync) = &ended {
                        sync.ended(conn);
                    }
                })
        })
    }
    /// Recheck authorization for active requests and wait for the decisions.
    /// Returns [`Error::Stopped`] if the attached State has stopped or closed.
    pub async fn reauthorize(&self) -> Result<(), Error> {
        let stop = {
            let collections = self.collections.lock().unwrap_or_else(|e| e.into_inner());
            collections
                .routes
                .as_ref()
                .map(|routes| routes.stop_signal())
        }
        .or_else(|| {
            self.commands
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .map(|routes| routes.stop_signal())
        });
        if stop.is_some_and(|stop| *stop.borrow()) {
            return Err(Error::Stopped);
        }
        self.guards.reauthorize().await.map_err(|_| Error::Revision)
    }
    fn view_signal(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        let collections = self.collections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(routes) = &collections.routes {
            return Some(routes.view_signal());
        }
        drop(collections);
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|commands| commands.view_signal())
    }
    async fn serve(&self, conn: Conn, stream: Stream) {
        let (observer, stop, closed, work, attached) = {
            let config = self.collections.lock().unwrap_or_else(|e| e.into_inner());
            (
                config.on_refused.clone(),
                config.routes.as_ref().map(|routes| routes.stop_signal()),
                config.routes.as_ref().map(|routes| routes.closed_signal()),
                config
                    .routes
                    .as_ref()
                    .and_then(|routes| routes.begin_work()),
                config.routes.is_some(),
            )
        };
        let (stop, closed, work, attached) = if attached {
            (stop, closed, work, true)
        } else {
            let commands = self.commands.lock().unwrap_or_else(|e| e.into_inner());
            (
                commands.as_ref().map(|commands| commands.stop_signal()),
                commands.as_ref().map(|commands| commands.closed_signal()),
                commands.as_ref().and_then(|commands| commands.begin_work()),
                commands.is_some(),
            )
        };
        if attached && work.is_none() {
            let _ = stream.reset(1).await;
            return;
        }
        let peer = conn.state_peer();
        let command_cancel = Arc::new(Mutex::new(None));
        let command_indeterminate = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stream = Arc::new(stream);
        let reset = {
            let request = REFUSAL_SCOPE.scope(
                std::cell::RefCell::new(RefusalScope {
                    observer,
                    peer,
                    name: String::new(),
                    authorization: None,
                    version: None,
                    rejection: None,
                    admission: None,
                    handler: None,
                    command_cancel: command_cancel.clone(),
                    command_indeterminate: command_indeterminate.clone(),
                    work: work.as_ref().map(|work| work.child()),
                }),
                self.serve_inner(conn, stream.clone()),
            );
            tokio::pin!(request);
            if let Some(mut stop) = stop {
                if *stop.borrow() {
                    true
                } else {
                    tokio::select! {
                        _ = &mut request => false,
                        _ = stop.changed() => {
                            // Let the command that stopped State report its uncertain
                            // outcome; an explicit close still interrupts its reply.
                            if command_indeterminate.load(std::sync::atomic::Ordering::Acquire) {
                                if let Some(mut closed) = closed {
                                    if *closed.borrow() {
                                        true
                                    } else {
                                        tokio::select! {
                                            _ = &mut request => false,
                                            _ = closed.changed() => true,
                                        }
                                    }
                                } else {
                                    request.await;
                                    false
                                }
                            } else {
                                if let Some(cancel) = command_cancel.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                                    cancel.send_replace(true);
                                }
                                true
                            }
                        }
                    }
                }
            } else {
                request.await;
                false
            }
        };
        if reset {
            let _ = stream.reset(1).await;
        }
    }
    async fn serve_inner(&self, conn: Conn, stream: Arc<Stream>) {
        stream.set_write_compression(false);
        let counts = wire::Counts {
            page_entries: self.limits.page_entries as usize,
            max_collections: self.limits.max_collections as usize,
        };
        let head = match tokio::time::timeout(
            self.timeouts.request,
            async_wire::read_head(
                stream.as_ref(),
                self.frame(),
                self.limits.max_name as usize,
                counts,
            ),
        )
        .await
        {
            Ok(Ok(head)) => head,
            _ => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        set_refusal_name(&head.name);
        if head.version != wire::VERSION {
            if head.version == 0 {
                let _ = stream.reset(0).await;
            } else {
                let _ =
                    REFUSAL_SCOPE.try_with(|scope| scope.borrow_mut().version = Some(head.version));
                self.fail(
                    stream.as_ref(),
                    "version",
                    "this State speaks version 1",
                    vec![1],
                )
                .await;
            }
            return;
        }
        let Some(mut peer) = conn.state_peer() else {
            let _ = stream.reset(1).await;
            return;
        };
        if head.body == 11 {
            if peer.role == Role::Guest {
                let _ = stream.reset(1).await;
                return;
            }
            let sync = self
                .sync_routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(sync) = sync {
                sync.serve(conn, stream.clone(), head).await;
            } else {
                let _ = stream.reset(0).await;
            }
            return;
        }
        let Some((Role::Owner, remote)) =
            conn.state_admitted().filter(|_| self.guards.serves_owned())
        else {
            self.fail(
                stream.as_ref(),
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        };
        peer.role = remote;
        set_refusal_peer(peer.clone());
        let access = match remote {
            Role::Owner => Access::NODES,
            Role::Member => Access::MEMBERS,
            Role::Guest => Access::GUESTS,
        };
        if head.body == 8 || head.body == 9 {
            let routes = self
                .blobs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .routes
                .clone();
            routes
                .unwrap_or_else(|| self.empty_blobs.clone())
                .serve(self, conn, stream.clone(), head, peer, access)
                .await;
            return;
        }
        if head.body == wire::BODY_OPEN_CHANNEL {
            let routes = self
                .channels
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .routes
                .clone();
            routes
                .unwrap_or_else(|| self.empty_channels.clone())
                .serve(self, conn, stream.clone(), head, peer, access)
                .await;
            return;
        }
        if head.body == 3 {
            let routes = self
                .collections
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .routes
                .clone();
            if let Some(routes) = routes {
                routes
                    .serve(self, conn, stream.clone(), head, peer, access)
                    .await;
            } else {
                match head.rest().await {
                    Ok(state::Envelope {
                        body: Some(Body::Subscribe(request)),
                        ..
                    }) => {
                        self.fail(
                            stream.as_ref(),
                            "not_found",
                            &format!("no collection {}", request.collection),
                            vec![],
                        )
                        .await;
                    }
                    _ => {
                        let _ = stream.reset(0).await;
                    }
                }
            }
            return;
        }
        if head.body == 4 || head.body == 5 {
            if let Some(logs) = &self.logs {
                logs.serve(self, conn, stream.clone(), head, peer, access)
                    .await;
            } else if access == Access::GUESTS {
                self.fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
            } else {
                let _ = stream.reset(0).await;
            }
            return;
        }
        let commands = self
            .commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if head.body == BODY_INFO {
            if let Some(commands) = &commands {
                commands.serve_info(self, stream.clone(), head).await;
            } else {
                let _ = stream.reset(0).await;
            }
            return;
        }
        if head.body == BODY_READ_OUTCOME {
            if let Some(commands) = &commands {
                commands
                    .serve_outcome(self, conn, stream.clone(), head, peer, access)
                    .await;
            } else if access == Access::GUESTS {
                self.fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
            } else {
                let _ = stream.reset(0).await;
            }
            return;
        }
        if head.body == wire::BODY_COMMAND {
            if let Some(commands) = &commands {
                commands
                    .serve(self, conn, stream.clone(), head, peer, access)
                    .await;
            } else if access == Access::GUESTS {
                self.fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
            } else {
                let _ = stream.reset(0).await;
            }
            return;
        }
        if head.body != wire::BODY_QUERY {
            let _ = stream.reset(0).await;
            return;
        }
        let route = {
            let routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            routes
                .get(&head.name)
                .map(|r| (r.access, r.handler.clone()))
        };
        let Some((allowed, route)) = route else {
            if access == Access::GUESTS {
                self.fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
                return;
            }
            self.fail(
                stream.as_ref(),
                "not_found",
                &format!("no query named {}", head.name),
                vec![],
            )
            .await;
            return;
        };
        if !allowed.contains(access) {
            self.fail(
                stream.as_ref(),
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        }
        let Some(guard) = self.guards.begin(
            conn.clone(),
            stream.clone(),
            peer.clone(),
            allowed,
            head.name.clone(),
            Kind::Query,
        ) else {
            self.fail(
                stream.as_ref(),
                "busy",
                "the Node is serving as many of these as it can; try again",
                vec![],
            )
            .await;
            return;
        };
        if !guard.check().await {
            self.fail(
                stream.as_ref(),
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        }
        if head.payload > route.limits.max_payload {
            self.guarded_fail(
                &guard,
                stream.as_ref(),
                "too_large",
                "the payload is too large for this request",
                vec![],
            )
            .await;
            return;
        }
        let (cancel, cancellation) = tokio::sync::watch::channel(false);
        let mut admission = if let Some(admit) = &route.admit {
            let Ok(permit) = self.admitting.clone().try_acquire_owned() else {
                self.guarded_fail(
                    &guard,
                    stream.as_ref(),
                    "busy",
                    "the Node is serving as many of these as it can; try again",
                    vec![],
                )
                .await;
                return;
            };
            let ctx = QueryContext {
                cancelled: cancellation.clone(),
                deadline: None,
            };
            let admit = admit.clone();
            let admit_peer = peer.clone();
            let name = head.name.clone();
            let payload = head.payload;
            let tracked_work = track_work();
            let mut task = tokio::spawn(async move {
                let _tracked_work = tracked_work;
                let _permit = permit;
                admit(ctx, admit_peer, name, payload).await
            });
            let mut decision = tokio::select! {
                result = &mut task => match result { Ok(decision) => decision, Err(_) => { self.guarded_fail(&guard, stream.as_ref(), "internal", "the request failed", vec![]).await; return; } },
                _ = stream.ended() => { cancel.send_replace(true); return; },
                _ = guard.denied() => { cancel.send_replace(true); self.fail(stream.as_ref(), "forbidden", "this peer may not make this request", vec![]).await; return; },
            };
            if decision.internal || decision.refusal.is_some() {
                let refusal = decision.refusal.take();
                let cause = decision.cause.take();
                drop(decision);
                match refusal {
                    Some(refusal)
                        if wire::valid_code(&refusal.code)
                            && wire::valid_message(&refusal.message) =>
                    {
                        mark_application_refusal(&refusal.code, &refusal.message);
                        self.guarded_fail(
                            &guard,
                            stream.as_ref(),
                            &refusal.code,
                            &refusal.message,
                            vec![],
                        )
                        .await
                    }
                    invalid => {
                        let cause = cause.or_else(|| {
                            invalid.map(|r| Arc::new(r) as Arc<dyn std::error::Error + Send + Sync>)
                        });
                        mark_admission_failure(cause);
                        self.guarded_fail(
                            &guard,
                            stream.as_ref(),
                            "internal",
                            "the request failed",
                            vec![],
                        )
                        .await
                    }
                }
                return;
            }
            if !still_allowed(&conn, allowed) {
                drop(decision);
                self.guarded_fail(
                    &guard,
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
                return;
            }
            Some(Arc::new(decision))
        } else {
            None
        };
        let due = route.limits.deadline.map(|d| Instant::now() + d);
        let read_for = due.map_or(route.limits.read_timeout, |d| {
            route
                .limits
                .read_timeout
                .min(d.saturating_duration_since(Instant::now()))
        });
        let read = tokio::select! {
            result = tokio::time::timeout(read_for, head.rest()) => result,
            _ = guard.denied() => { cancel.send_replace(true); drop(admission.take()); self.fail(stream.as_ref(), "forbidden", "this peer may not make this request", vec![]).await; return; },
        };
        let env = match read {
            Ok(Ok(env)) => env,
            Err(_) if due.is_some_and(|d| Instant::now() >= d) => {
                drop(admission.take());
                self.guarded_fail(
                    &guard,
                    stream.as_ref(),
                    "timeout",
                    "the request took too long",
                    vec![],
                )
                .await;
                return;
            }
            _ => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let Some(Body::Query(query)) = env.body else {
            let _ = stream.reset(0).await;
            return;
        };
        let Ok(_permit) = self.querying.clone().try_acquire_owned() else {
            self.guarded_query_failure(
                &guard,
                stream.as_ref(),
                due,
                &mut admission,
                "busy",
                "the Node is serving as many of these as it can; try again",
            )
            .await;
            return;
        };
        if !still_allowed(&conn, allowed) {
            self.guarded_query_failure(
                &guard,
                stream.as_ref(),
                due,
                &mut admission,
                "forbidden",
                "this peer may not make this request",
            )
            .await;
            return;
        }
        if due.is_some_and(|deadline| Instant::now() >= deadline) {
            self.guarded_query_failure(
                &guard,
                stream.as_ref(),
                due,
                &mut admission,
                "timeout",
                "the query took too long",
            )
            .await;
            return;
        }
        let query_deadline = Instant::now() + self.timeouts.query;
        let query_deadline = due.map_or(query_deadline, |deadline| deadline.min(query_deadline));
        let context = QueryContext {
            cancelled: cancellation,
            deadline: Some(query_deadline),
        };
        let permit = Arc::new(_permit);
        let handler_permit = permit.clone();
        let handler_admission = admission.clone();
        let handler = route.handler.clone();
        let handler_context = context.clone();
        let tracked_work = track_work();
        let mut task = tokio::spawn(async move {
            let _tracked_work = tracked_work;
            let _permit = handler_permit;
            let _admission = handler_admission;
            handler(handler_context, peer, query.args.to_vec()).await
        });
        let result = tokio::select! {
            result = &mut task => match result {
                Ok(result) => result,
                Err(_) => Err(QueryHandlerError::internal(std::io::Error::other("query handler task failed"))),
            },
            _ = stream.ended() => { cancel.send_replace(true); return; },
                _ = guard.denied() => { cancel.send_replace(true); self.fail(stream.as_ref(), "forbidden", "this peer may not make this request", vec![]).await; return; },
        };
        if !still_allowed(&conn, allowed) {
            self.guarded_fail(
                &guard,
                stream.as_ref(),
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        }
        // The deadline bounds the guard wait too. A timed-out response stays
        // withheld until the current authorization check has completed.
        let mut expired = due.is_some_and(|deadline| Instant::now() >= deadline);
        let write = if expired {
            drop(admission.take());
            guard.begin_write().await
        } else if let Some(deadline) = due {
            match tokio::time::timeout_at(deadline, guard.begin_write()).await {
                Ok(write) => write,
                Err(_) => {
                    expired = true;
                    drop(admission.take());
                    guard.begin_write().await
                }
            }
        } else {
            guard.begin_write().await
        };
        let Some(_write) = write else {
            self.fail(
                stream.as_ref(),
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        };
        if !expired && due.is_some_and(|deadline| Instant::now() >= deadline) {
            expired = true;
            drop(admission.take());
        }
        let body = if expired {
            Body::Failure(state::Failure {
                code: "timeout".into(),
                message: "the query took too long".into(),
                supported: vec![],
            })
        } else {
            match result {
                Err(QueryHandlerError::Rejected(err))
                    if wire::valid_code(&err.code) && wire::valid_message(&err.message) =>
                {
                    Body::Failure(state::Failure {
                        code: err.code,
                        message: err.message,
                        supported: vec![],
                    })
                }
                Err(_) if context.is_cancelled() => Body::Failure(state::Failure {
                    code: "timeout".into(),
                    message: "the query took too long".into(),
                    supported: vec![],
                }),
                Err(QueryHandlerError::Internal(reason)) => {
                    mark_handler_failure(reason);
                    Body::Failure(state::Failure {
                        code: "internal".into(),
                        message: "the request failed".into(),
                        supported: vec![],
                    })
                }
                Err(QueryHandlerError::Rejected(_)) => Body::Failure(state::Failure {
                    code: "internal".into(),
                    message: "the request failed".into(),
                    supported: vec![],
                }),
                Ok(data) if data.len() as u64 > self.limits.max_query_result => {
                    Body::Failure(state::Failure {
                        code: "internal".into(),
                        message: "the request failed".into(),
                        supported: vec![],
                    })
                }
                Ok(data) => {
                    stream.set_write_compression(route.limits.compressed);
                    Body::QueryResult(state::QueryResult { data: data.into() })
                }
            }
        };
        let failure = matches!(body, Body::Failure(_));
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(body),
        };
        let sent = if expired {
            matches!(
                tokio::time::timeout(
                    self.timeouts.request,
                    async_wire::write(stream.as_ref(), &env, self.frame()),
                )
                .await,
                Ok(Ok(()))
            )
        } else if let Some(deadline) = due {
            let result = tokio::time::timeout_at(deadline, async {
                async_wire::write(stream.as_ref(), &env, self.frame()).await?;
                stream.drain().await.map_err(std::io::Error::other)?;
                Ok::<(), wire::Error>(())
            })
            .await;
            if result.is_err() {
                observe_timeout("the query took too long");
            }
            matches!(result, Ok(Ok(())))
        } else if failure {
            matches!(
                tokio::time::timeout(
                    self.timeouts.request,
                    async_wire::write(stream.as_ref(), &env, self.frame()),
                )
                .await,
                Ok(Ok(()))
            )
        } else {
            async_wire::write(stream.as_ref(), &env, self.frame())
                .await
                .is_ok()
        };
        if !sent {
            let _ = stream.reset(1).await;
            return;
        }
        let _ = stream.close().await;
    }
    async fn guarded_query_failure(
        &self,
        guard: &Lease,
        stream: &Stream,
        due: Option<Instant>,
        admission: &mut Option<Arc<Admission>>,
        code: &str,
        message: &str,
    ) {
        let mut expired = due.is_some_and(|deadline| Instant::now() >= deadline);
        let write = if expired {
            drop(admission.take());
            guard.begin_write().await
        } else if let Some(deadline) = due {
            match tokio::time::timeout_at(deadline, guard.begin_write()).await {
                Ok(write) => write,
                Err(_) => {
                    expired = true;
                    drop(admission.take());
                    guard.begin_write().await
                }
            }
        } else {
            guard.begin_write().await
        };
        let Some(_write) = write else {
            self.fail(
                stream,
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        };
        if expired || due.is_some_and(|deadline| Instant::now() >= deadline) {
            drop(admission.take());
            clear_application_refusal();
            self.fail(stream, "timeout", "the query took too long", vec![])
                .await;
        } else if let Some(deadline) = due {
            let env = state::Envelope {
                version: wire::VERSION,
                body: Some(Body::Failure(state::Failure {
                    code: code.into(),
                    message: message.into(),
                    supported: vec![],
                })),
            };
            let result = tokio::time::timeout_at(deadline, async {
                async_wire::write(stream, &env, self.frame()).await?;
                stream.drain().await.map_err(std::io::Error::other)?;
                Ok::<(), wire::Error>(())
            })
            .await;
            if matches!(result, Ok(Ok(()))) {
                let _ = stream.close().await;
            } else {
                if result.is_err() {
                    observe_timeout("the request took too long");
                }
                let _ = stream.reset(1).await;
            }
        } else {
            self.fail(stream, code, message, vec![]).await;
        }
    }
    async fn guarded_fail(
        &self,
        guard: &Lease,
        stream: &Stream,
        code: &str,
        message: &str,
        supported: Vec<u32>,
    ) {
        let Some(_write) = guard.begin_write().await else {
            self.fail(
                stream,
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
            return;
        };
        self.fail(stream, code, message, supported).await;
    }
    async fn fail(&self, stream: &Stream, code: &str, message: &str, supported: Vec<u32>) {
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(Body::Failure(state::Failure {
                code: code.into(),
                message: message.into(),
                supported,
            })),
        };
        match tokio::time::timeout(
            self.timeouts.request,
            async_wire::write(stream, &env, self.frame()),
        )
        .await
        {
            Ok(Ok(())) => {
                let _ = stream.close().await;
            }
            _ => {
                let _ = stream.reset(1).await;
            }
        }
    }
}
fn still_allowed(conn: &Conn, access: Access) -> bool {
    match conn.state_admitted() {
        Some((Role::Owner, Role::Owner)) => access.contains(Access::NODES),
        Some((Role::Owner, Role::Member)) => access.contains(Access::MEMBERS),
        Some((Role::Owner, Role::Guest)) => access.contains(Access::GUESTS),
        _ => false,
    }
}

#[cfg(test)]
mod guest_tests;
