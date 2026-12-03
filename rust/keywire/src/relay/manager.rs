//! Automatic, bounded relay registration and retry management.
//!
//! The application supplies a dialer that completes the relay handshake and
//! installs incoming service handlers before returning a session. The manager
//! owns those sessions until they close or their URL is removed.

use crate::{
    mux::{self, Session},
    path::WebSocketError,
    relay::watch::{self, Registrations},
};
use std::{
    collections::HashMap,
    fmt::Write as _,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};
use tokio::{sync::watch as signal, task::AbortHandle, time::Instant};

/// Failure returned by a registration dial attempt.
pub type DialError = Box<dyn std::error::Error + Send + Sync>;
/// A registration dial attempt; implementations must be cancellation safe.
pub type DialFuture = Pin<Box<dyn Future<Output = Result<Session, DialError>> + Send>>;
/// Establish a relay session for a configured URL.
pub type Dialer = Arc<dyn Fn(String) -> DialFuture + Send + Sync>;

/// Registration attempt settings.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Maximum time for a single dial and handshake. Defaults to ten seconds.
    pub handshake_timeout: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
        }
    }
}
/// A manager configuration or lifecycle error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The timeout is zero or cannot be represented.
    #[error("invalid relay manager configuration")]
    InvalidConfig,
    /// The configured URLs or watch could not be created.
    #[error(transparent)]
    Watch(#[from] watch::Error),
    /// The manager has been closed.
    #[error("relay manager closed")]
    Closed,
    /// A Tokio runtime is required.
    #[error("relay manager requires a Tokio runtime")]
    Runtime,
    /// The relay session pool has reached its fixed capacity.
    #[error("too many relay sessions")]
    Capacity,
}
/// Current status for one configured URL.
#[derive(Debug, Clone)]
pub struct Status {
    /// Configured relay URL.
    pub url: String,
    /// A live registration is available.
    pub connected: bool,
    /// Last connection or disconnection time, if an attempt has completed.
    pub since: Option<Instant>,
    /// The most recent failure, empty while connected.
    pub last_error: String,
    /// Latest measured session round-trip time, or zero when disconnected.
    pub rtt: Duration,
    /// A replacement close is preventing immediate redial.
    pub displaced: bool,
    /// Earliest next automatic attempt, if a retry is scheduled.
    pub next_attempt: Option<Instant>,
}
struct Entry {
    status: Status,
    incompatible: bool,
    session: Option<Session>,
    task: AbortHandle,
    id: u64,
    wanted: bool,
    refs: usize,
    request: bool,
    attempt: u64,
    completed: u64,
    idle_since: Instant,
    wake: signal::Sender<u64>,
    cancel_generation: u64,
}
struct State {
    closed: bool,
    urls: Vec<String>,
    entries: HashMap<String, Entry>,
    next_id: u64,
}
struct Inner {
    state: Mutex<State>,
    registrations: Registrations,
    owns_registrations: bool,
    dial: Dialer,
    config: Config,
    changed: signal::Sender<u64>,
}
impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn notify(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }
}
/// A bounded set of automatically maintained relay registrations.
#[derive(Clone)]
pub struct Manager(Arc<Inner>);
impl std::fmt::Debug for Manager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Manager").finish_non_exhaustive()
    }
}
#[derive(Debug, Clone)]
pub(crate) struct WeakManager(Weak<Inner>);
impl WeakManager {
    pub(crate) fn upgrade(&self) -> Option<Manager> {
        self.0.upgrade().map(Manager)
    }
    pub(super) fn close(&self) {
        if let Some(inner) = self.0.upgrade() {
            Manager(inner).close();
        }
    }
}
impl Manager {
    pub(crate) fn downgrade(&self) -> WeakManager {
        WeakManager(Arc::downgrade(&self.0))
    }

    /// Snapshot live configured and on-demand sessions without consuming a watch slot.
    pub(crate) fn active_sessions(&self) -> Vec<(String, Session)> {
        let state = self.0.lock();
        state
            .entries
            .iter()
            .filter_map(|(url, entry)| {
                let session = entry.session.as_ref()?;
                session
                    .error()
                    .is_none()
                    .then(|| (url.clone(), session.clone()))
            })
            .collect()
    }
    /// Start one registration worker for each configured URL.
    pub fn new(urls: Vec<String>, config: Config, dial: Dialer) -> Result<Self, Error> {
        Self::new_with_registrations(urls, config, dial, Registrations::new(Vec::new())?, true)
    }
    pub(crate) fn validate_start(urls: &[String], config: Config) -> Result<(), Error> {
        if config.handshake_timeout.is_zero()
            || Instant::now()
                .checked_add(config.handshake_timeout)
                .is_none()
        {
            return Err(Error::InvalidConfig);
        }
        if urls.len() > watch::MAX_RELAYS
            || urls
                .iter()
                .enumerate()
                .any(|(i, url)| !crate::urls::endpoint(url) || urls[..i].contains(url))
        {
            return Err(watch::Error::InvalidUrls.into());
        }
        tokio::runtime::Handle::try_current().map_err(|_| Error::Runtime)?;
        Ok(())
    }
    pub(crate) fn new_with_registrations(
        urls: Vec<String>,
        config: Config,
        dial: Dialer,
        registrations: Registrations,
        owns_registrations: bool,
    ) -> Result<Self, Error> {
        Self::validate_start(&urls, config)?;
        let (changed, _) = signal::channel(0);
        let manager = Self(Arc::new(Inner {
            state: Mutex::new(State {
                closed: false,
                urls: Vec::new(),
                entries: HashMap::new(),
                next_id: 1,
            }),
            registrations,
            owns_registrations,
            dial,
            config,
            changed,
        }));
        manager.set_urls(urls)?;
        Ok(manager)
    }
    /// Replace the URL set. Removed sessions close and their dial attempts are cancelled.
    pub fn set_urls(&self, urls: Vec<String>) -> Result<(), Error> {
        if urls.len() > watch::MAX_RELAYS
            || urls
                .iter()
                .enumerate()
                .any(|(i, url)| !crate::urls::endpoint(url) || urls[..i].contains(url))
        {
            return Err(watch::Error::InvalidUrls.into());
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::Runtime)?;
        let mut state = self.0.lock();
        if state.closed {
            return Err(Error::Closed);
        }
        self.0.registrations.set_urls(urls.clone())?;
        for (url, entry) in &mut state.entries {
            let wanted = urls.contains(url);
            if wanted && !entry.wanted {
                if let Some(session) = &entry.session {
                    if session.error().is_none() {
                        self.0.registrations.register(url, session.clone())?;
                    }
                } else {
                    entry.request = true;
                }
            }
            if entry.wanted && !wanted {
                entry.cancel_generation = entry.cancel_generation.wrapping_add(1);
            }
            entry.wanted = wanted;
            entry.wake.send_modify(|n| *n = n.wrapping_add(1));
        }
        state.urls = urls;
        ensure_wanted(&self.0, &mut state, &runtime);
        self.0.notify();
        Ok(())
    }
    /// Acquire a shared relay session, dialing an unconfigured URL on demand.
    ///
    /// Dropping the lease releases its reference. Idle unconfigured sessions
    /// are closed after thirty seconds once their streams have drained.
    pub async fn acquire(&self, url: &str, timeout: Duration) -> Result<Lease, AcquireError> {
        if !crate::urls::endpoint(url) {
            return Err(AcquireError::InvalidUrl);
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| AcquireError::Runtime)?;
        let mut changed = self.0.changed.subscribe();
        let (reservation, baseline) = {
            let mut state = self.0.lock();
            if state.closed {
                return Err(AcquireError::Closed);
            }
            if !state.entries.contains_key(url) {
                if state.entries.len() >= MAX_SESSIONS {
                    return Err(AcquireError::Capacity);
                }
                insert_entry(&self.0, &mut state, url, false, &runtime);
            }
            let entry = state.entries.get_mut(url).ok_or(AcquireError::Closed)?;
            if entry
                .session
                .as_ref()
                .and_then(Session::error)
                .as_ref()
                .is_some_and(replaced)
            {
                return Err(AcquireError::Replaced);
            }
            if entry.session.as_ref().is_none_or(|s| s.error().is_some())
                && entry.status.displaced
                && entry
                    .status
                    .next_attempt
                    .is_some_and(|t| t > Instant::now())
            {
                return Err(AcquireError::Replaced);
            }
            entry.refs = entry.refs.checked_add(1).ok_or(AcquireError::Capacity)?;
            let reservation = Reservation {
                owner: Arc::downgrade(&self.0),
                url: url.to_owned(),
                id: entry.id,
            };
            let baseline = entry.completed;
            if entry
                .session
                .as_ref()
                .is_none_or(|session| session.error().is_some())
            {
                entry.request = true;
            }
            entry.wake.send_modify(|n| *n = n.wrapping_add(1));
            (reservation, baseline)
        };
        let wait = async {
            loop {
                {
                    let state = self.0.lock();
                    if state.closed {
                        return Err(AcquireError::Closed);
                    }
                    let entry = state
                        .entries
                        .get(url)
                        .filter(|e| e.id == reservation.id)
                        .ok_or(AcquireError::Closed)?;
                    if let Some(session) = &entry.session
                        && session.error().is_none()
                    {
                        return Ok(session.clone());
                    }
                    if entry.completed > baseline {
                        if entry.incompatible {
                            return Err(AcquireError::IncompatibleVersion(
                                WebSocketError::IncompatibleVersion,
                            ));
                        }
                        return Err(AcquireError::Dial(entry.status.last_error.clone()));
                    }
                }
                changed.changed().await.map_err(|_| AcquireError::Closed)?;
            }
        };
        let session = tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| AcquireError::Timeout)??;
        Ok(Lease {
            session,
            _reservation: reservation,
        })
    }
    /// Current status in the order of the configured URLs.
    pub fn status(&self) -> Vec<Status> {
        let state = self.0.lock();
        state
            .urls
            .iter()
            .map(|url| {
                if let Some(entry) = state.entries.get(url) {
                    let mut status = entry.status.clone();
                    if let Some(session) = &entry.session {
                        status.rtt = session.rtt();
                    }
                    status
                } else {
                    initial_status(url)
                }
            })
            .collect()
    }
    /// Subscribe to changes in status; notifications may coalesce.
    pub fn subscribe(&self) -> signal::Receiver<u64> {
        self.0.changed.subscribe()
    }
    /// Access the registration watch and owner-service API.
    pub fn registrations(&self) -> Registrations {
        self.0.registrations.clone()
    }
    /// Cancel attempts and close sessions. Owned registration watches close.
    pub fn close(&self) {
        let mut state = self.0.lock();
        if state.closed {
            return;
        }
        state.closed = true;
        for (_, entry) in state.entries.drain() {
            entry.task.abort();
            if let Some(session) = entry.session {
                session.close();
            }
        }
        state.urls.clear();
        if self.0.owns_registrations {
            self.0.registrations.close();
        } else {
            let _ = self.0.registrations.set_urls(Vec::new());
        }
        self.0.notify();
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        let state = self.state.get_mut().unwrap_or_else(|e| e.into_inner());
        for (_, entry) in state.entries.drain() {
            entry.task.abort();
            if let Some(session) = entry.session {
                session.close();
            }
        }
        if !state.closed {
            if self.owns_registrations {
                self.registrations.close();
            } else {
                let _ = self.registrations.set_urls(Vec::new());
            }
        }
    }
}
const MAX_ERROR_BYTES: usize = 512;
struct ErrorText(String);
impl std::fmt::Write for ErrorText {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let remaining = MAX_ERROR_BYTES.saturating_sub(self.0.len());
        let mut end = remaining.min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        self.0.push_str(&text[..end]);
        Ok(())
    }
}
fn error_text(error: &dyn std::fmt::Display) -> String {
    let mut output = ErrorText(String::with_capacity(MAX_ERROR_BYTES));
    let _ = write!(output, "{error}");
    output.0
}
fn replaced(error: &mux::SessionError) -> bool {
    match error {
        mux::SessionError::Transport(error) => error
            .get_ref()
            .and_then(|source| source.downcast_ref::<WebSocketError>())
            .is_some_and(|e| matches!(e, WebSocketError::Replaced)),
        _ => false,
    }
}
fn incompatible_version(mut error: &(dyn std::error::Error + 'static)) -> bool {
    for _ in 0..16 {
        if matches!(
            error.downcast_ref::<WebSocketError>(),
            Some(WebSocketError::IncompatibleVersion)
        ) {
            return true;
        }
        let next = error
            .downcast_ref::<std::io::Error>()
            .and_then(|io| {
                io.get_ref()
                    .map(|source| source as &(dyn std::error::Error + 'static))
            })
            .or_else(|| error.source());
        let Some(source) = next else { return false };
        error = source;
    }
    false
}
fn jitter(delay: Duration, least: Duration, most: Duration) -> Duration {
    let mut bytes = [0u8; 8];
    let factor = if getrandom::fill(&mut bytes).is_ok() {
        0.8 + 0.4 * (u64::from_le_bytes(bytes) as f64 / u64::MAX as f64)
    } else {
        1.0
    };
    delay.mul_f64(factor).clamp(least, most)
}
/// Maximum number of configured and on-demand relay URLs.
pub const MAX_SESSIONS: usize = 66;
const IDLE: Duration = Duration::from_secs(30);

/// Failure to acquire a relay session.
#[derive(Debug, thiserror::Error)]
pub enum AcquireError {
    /// The relay URL is invalid.
    #[error("invalid relay URL")]
    InvalidUrl,
    /// The session pool is full.
    #[error("relay session capacity reached")]
    Capacity,
    /// The manager has closed.
    #[error("relay manager closed")]
    Closed,
    /// The relay replaced this registration and its backoff has not expired.
    #[error("relay registration replaced")]
    Replaced,
    /// The caller's deadline expired.
    #[error("relay acquisition timed out")]
    Timeout,
    /// The dial or handshake failed.
    #[error("relay dial failed: {0}")]
    Dial(String),
    /// The relay reported an incompatible keywire version.
    #[error("{0}")]
    IncompatibleVersion(#[source] WebSocketError),
    /// A Tokio runtime is required.
    #[error("relay manager requires a Tokio runtime")]
    Runtime,
}
struct Reservation {
    owner: Weak<Inner>,
    url: String,
    id: u64,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut state = owner.lock();
            if let Some(entry) = state.entries.get_mut(&self.url).filter(|e| e.id == self.id) {
                entry.refs = entry.refs.saturating_sub(1);
                entry.idle_since = Instant::now();
                entry.wake.send_modify(|n| *n = n.wrapping_add(1));
            }
        }
    }
}
/// A reference to a shared relay session.
pub struct Lease {
    session: Session,
    _reservation: Reservation,
}
impl Lease {
    /// The acquired relay session.
    pub fn session(&self) -> &Session {
        &self.session
    }
}
impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease").finish_non_exhaustive()
    }
}
fn initial_status(url: &str) -> Status {
    Status {
        url: url.to_owned(),
        connected: false,
        since: None,
        last_error: String::new(),
        rtt: Duration::ZERO,
        displaced: false,
        next_attempt: None,
    }
}
fn ensure_wanted(inner: &Arc<Inner>, state: &mut State, runtime: &tokio::runtime::Handle) {
    for url in state.urls.clone() {
        if state.entries.len() >= MAX_SESSIONS {
            break;
        }
        if !state.entries.contains_key(&url) {
            insert_entry(inner, state, &url, true, runtime);
        }
    }
}
fn insert_entry(
    inner: &Arc<Inner>,
    state: &mut State,
    url: &str,
    wanted: bool,
    runtime: &tokio::runtime::Handle,
) {
    let id = state.next_id;
    state.next_id = state.next_id.wrapping_add(1);
    let (wake, receiver) = signal::channel(0);
    let weak = Arc::downgrade(inner);
    let task_url = url.to_owned();
    let handle = runtime.spawn(async move { worker(weak, task_url, id, receiver).await });
    state.entries.insert(
        url.to_owned(),
        Entry {
            status: initial_status(url),
            incompatible: false,
            session: None,
            task: handle.abort_handle(),
            id,
            wanted,
            refs: 0,
            request: wanted,
            attempt: 0,
            completed: 0,
            idle_since: Instant::now(),
            wake,
            cancel_generation: 0,
        },
    );
}
async fn worker(weak: Weak<Inner>, url: String, id: u64, mut wake: signal::Receiver<u64>) {
    let mut delay = Duration::ZERO;
    loop {
        wake.borrow_and_update();
        let Some(inner) = weak.upgrade() else { return };
        enum Action {
            Dial(u64, u64),
            Session(Session, Option<Instant>),
            Wait(Option<Instant>),
            Stop,
        }
        let action = {
            let mut state = inner.lock();
            let Some(entry) = state.entries.get_mut(&url).filter(|e| e.id == id) else {
                return;
            };
            if let Some(session) = &entry.session {
                let idle = (!entry.wanted && entry.refs == 0).then_some(entry.idle_since + IDLE);
                Action::Session(session.clone(), idle)
            } else if !entry.wanted && entry.refs == 0 {
                state.entries.remove(&url);
                ensure_wanted(&inner, &mut state, &tokio::runtime::Handle::current());
                inner.notify();
                Action::Stop
            } else {
                let next = entry.status.next_attempt.filter(|t| *t > Instant::now());
                let wait = next.filter(|_| entry.status.displaced || !entry.request);
                if wait.is_some() || (!entry.wanted && !entry.request) {
                    Action::Wait(wait)
                } else {
                    entry.request = false;
                    entry.attempt = entry.attempt.wrapping_add(1);
                    Action::Dial(entry.attempt, entry.cancel_generation)
                }
            }
        };
        match action {
            Action::Stop => return,
            Action::Wait(deadline) => {
                drop(inner);
                if let Some(deadline) = deadline {
                    tokio::select! { _ = wake.changed() => {}, _ = tokio::time::sleep_until(deadline) => {} }
                } else {
                    let _ = wake.changed().await;
                }
            }
            Action::Dial(attempt_id, cancel_generation) => {
                let dial = (inner.dial)(url.clone());
                let timeout = inner.config.handshake_timeout;
                drop(inner);
                let attempt = tokio::time::timeout(timeout, dial);
                tokio::pin!(attempt);
                let result = loop {
                    tokio::select! {
                        result = &mut attempt => break Some(result),
                        _ = wake.changed() => {
                            let Some(inner) = weak.upgrade() else { return };
                            let state = inner.lock();
                            let Some(entry) = state.entries.get(&url).filter(|e| e.id == id) else { return };
                            if entry.cancel_generation != cancel_generation {
                                break Some(Ok(Err(std::io::Error::other("relay dial cancelled").into())));
                            }
                            if !entry.wanted && entry.refs == 0 { break None; }
                        }
                    }
                };
                let Some(result) = result else { continue };
                let Some(inner) = weak.upgrade() else {
                    if let Ok(Ok(session)) = result {
                        session.close();
                    }
                    return;
                };
                let mut state = inner.lock();
                let Some(entry) = state.entries.get_mut(&url).filter(|e| e.id == id) else {
                    if let Ok(Ok(session)) = result {
                        session.close();
                    }
                    return;
                };
                let result = if entry.cancel_generation != cancel_generation {
                    if let Ok(Ok(session)) = result {
                        session.close();
                    }
                    Ok(Err(std::io::Error::other("relay dial cancelled").into()))
                } else {
                    result
                };
                entry.completed = attempt_id;
                entry.request = false;
                entry.status.since = Some(Instant::now());
                match result {
                    Ok(Ok(session)) => {
                        if entry.wanted
                            && inner.registrations.register(&url, session.clone()).is_err()
                        {
                            session.close();
                            return;
                        }
                        entry.idle_since = Instant::now();
                        entry.status.connected = true;
                        entry.status.last_error.clear();
                        entry.incompatible = false;
                        entry.status.next_attempt = None;
                        entry.session = Some(session);
                    }
                    result => {
                        entry.status.last_error = match result {
                            Ok(Err(error)) => {
                                entry.incompatible = incompatible_version(error.as_ref());
                                error_text(error.as_ref())
                            }
                            Err(_) => {
                                entry.incompatible = false;
                                "relay handshake timed out".to_owned()
                            }
                            Ok(Ok(session)) => {
                                session.close();
                                return;
                            }
                        };
                        delay = delay
                            .saturating_mul(2)
                            .clamp(Duration::from_secs(1), Duration::from_secs(60));
                        entry.status.next_attempt = Some(
                            Instant::now()
                                + jitter(delay, Duration::from_secs(1), Duration::from_secs(60)),
                        );
                    }
                }
                inner.notify();
            }
            Action::Session(session, idle) => {
                drop(inner);
                let closed = if let Some(deadline) = idle {
                    tokio::select! {
                        error = session.closed() => Some(error),
                        _ = wake.changed() => None,
                        _ = tokio::time::sleep_until(deadline) => {
                            if session.stream_count() == 0 {
                                if let Some(inner) = weak.upgrade() {
                                    let mut state = inner.lock();
                                    if state.entries.get(&url).is_some_and(|e| e.id == id && !e.wanted && e.refs == 0 && e.idle_since + IDLE <= Instant::now()) {
                                        state.entries.remove(&url);
                                        session.close();
                                        ensure_wanted(&inner, &mut state, &tokio::runtime::Handle::current());
                                        inner.notify();
                                        return;
                                    }
                                }
                            } else {
                                tokio::select! { _ = wake.changed() => {}, _ = tokio::time::sleep(Duration::from_secs(1)) => {} }
                            }
                            None
                        }
                    }
                } else {
                    tokio::select! { error = session.closed() => Some(error), _ = wake.changed() => None }
                };
                if let Some(error) = closed {
                    let Some(inner) = weak.upgrade() else { return };
                    let mut state = inner.lock();
                    let Some(entry) = state.entries.get_mut(&url).filter(|e| e.id == id) else {
                        return;
                    };
                    let displaced = replaced(&error);
                    let (least, most) = if displaced {
                        (Duration::from_secs(30), Duration::from_secs(300))
                    } else {
                        (Duration::from_secs(1), Duration::from_secs(60))
                    };
                    if !displaced && entry.idle_since.elapsed() >= IDLE {
                        delay = Duration::ZERO;
                    }
                    delay = delay.saturating_mul(2).clamp(least, most);
                    entry.session = None;
                    entry.incompatible = false;
                    entry.status.last_error = error_text(&error);
                    entry.status.since = Some(Instant::now());
                    entry.status.connected = false;
                    entry.status.displaced = displaced;
                    entry.status.rtt = Duration::ZERO;
                    entry.status.next_attempt = Some(Instant::now() + jitter(delay, least, most));
                    inner.notify();
                }
            }
        }
    }
}
