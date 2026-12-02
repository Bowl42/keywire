//! Asynchronous session and stream runtime.

use super::{
    CONN_WINDOW, Frame, MAX_CONN_WINDOW, MAX_RECORD, MAX_STREAM_WINDOW, MAX_VARINT,
    RecordTransport, STREAM_WINDOW, ServicePrefix, StreamIdError, StreamIds, decode_frame,
    encode_frame,
};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    future::Future,
    io,
    ops::Bound::{Excluded, Unbounded},
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, futures::OwnedNotified},
    time::{Instant, Sleep},
};

/// Runtime limits and timeouts for one connection.
#[derive(Debug, Clone)]
pub struct Config {
    /// Whether this side sent the first handshake message.
    pub dialer: bool,
    /// Maximum number of simultaneously live streams.
    pub max_streams: usize,
    /// Maximum peer-opened streams waiting for acceptance.
    pub accept_backlog: usize,
    /// Refuse incoming application streams (service zero).
    pub refuse_application: bool,
    /// Optional extension handlers shared with other sessions.
    pub extensions: Option<Arc<ExtensionTable>>,
    /// Optional admission check for incoming extension services.
    pub extension_admission: Option<ExtensionAdmission>,
    /// Maximum concurrent incoming extension streams, across all services.
    pub max_extension_streams: usize,
    /// Interval between keepalive checks.
    pub keep_alive: Duration,
    /// Maximum time without receiving a record.
    pub timeout: Duration,
    /// Maximum time spent waiting for connection credit.
    pub stall_timeout: Duration,
    /// Time allowed for a peer to provide its service prefix.
    pub service_timeout: Duration,
    /// Whether the stream encodings feature was negotiated.
    pub encodings: bool,
    /// Desired receive window per stream.
    pub stream_window: u64,
    /// Desired connection receive window.
    pub conn_window: u64,
    /// Maximum bytes buffered or reserved for one stream's outbound data.
    pub max_stream_buffer: u64,
    /// Maximum bytes buffered or reserved for outbound data on the connection.
    pub max_conn_buffer: u64,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            dialer: false,
            max_streams: 256,
            accept_backlog: 32,
            refuse_application: false,
            extensions: None,
            extension_admission: None,
            max_extension_streams: 64,
            keep_alive: Duration::from_secs(15),
            timeout: Duration::from_secs(45),
            stall_timeout: Duration::from_secs(30),
            service_timeout: Duration::from_secs(5),
            encodings: false,
            stream_window: STREAM_WINDOW,
            conn_window: CONN_WINDOW,
            max_stream_buffer: MAX_STREAM_WINDOW,
            max_conn_buffer: MAX_CONN_WINDOW,
        }
    }
}

/// Errors returned by session operations.
#[derive(Debug, Clone, thiserror::Error)]
pub enum SessionError {
    /// The session has been closed.
    #[error("mux: session closed")]
    Closed,
    /// A peer sent invalid protocol data.
    #[error("mux: protocol violation")]
    Protocol,
    /// The stream limit was reached.
    #[error("mux: too many streams")]
    TooManyStreams,
    /// The session has stopped accepting new streams.
    #[error("mux: session going away")]
    GoingAway,
    /// The stream identifier space is exhausted.
    #[error("mux: stream identifiers exhausted")]
    StreamIdsExhausted,
    /// Invalid session configuration.
    #[error("mux: invalid configuration")]
    InvalidConfig,
    /// The transport failed.
    #[error("mux: transport failed: {0}")]
    Transport(#[source] Arc<io::Error>),
    /// The operating system could not provide random bytes.
    #[error("mux: randomness unavailable")]
    Randomness,
    /// The peer sent no record before the idle timeout.
    #[error("mux: peer timed out")]
    Timeout,
    /// A writer waited too long for connection credit.
    #[error("mux: peer stopped reading")]
    Stalled,
    /// Both sides drained the session normally.
    #[error("mux: session drained")]
    Drained,
}
impl PartialEq for SessionError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Transport(a), Self::Transport(b)) => Arc::ptr_eq(a, b),
            _ => std::mem::discriminant(self) == std::mem::discriminant(other),
        }
    }
}
impl Eq for SessionError {}

/// The code and origin of a stream reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("mux: stream reset (code {code}, remote: {remote})")]
pub struct ResetError {
    /// Reset code sent by the resetting side.
    pub code: u64,
    /// Whether the peer initiated the reset.
    pub remote: bool,
}

/// Failure to reserve or commit stream and connection credit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReservationError {
    /// The requested amount or outstanding reservation is invalid.
    #[error("mux: invalid reservation")]
    Invalid,
    /// The stream's write direction has closed.
    #[error("mux: write side closed")]
    WriteClosed,
    /// The write deadline expired before credit was reserved.
    #[error("mux: deadline exceeded")]
    Timeout,
    /// The stream was reset.
    #[error(transparent)]
    Reset(#[from] ResetError),
    /// The underlying session ended.
    #[error(transparent)]
    Session(#[from] SessionError),
}

#[derive(Debug)]
struct StreamState {
    input: VecDeque<u8>,
    output: VecDeque<u8>,
    send: u64,
    recv: u64,
    recv_limit: u64,
    consumed: u64,
    recv_fin: bool,
    send_fin: bool,
    fin_sent: bool,
    reset: Option<ResetError>,
    read_closed: bool,
    read_notify: Arc<Notify>,
    write_notify: Arc<Notify>,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
    service_prefix: Option<ServicePrefix>,
    encoding: u8,
    initial_prefix: usize,
    extension: bool,
    reserved: Option<u64>,
}
impl StreamState {
    fn new() -> Self {
        Self {
            input: VecDeque::new(),
            output: VecDeque::new(),
            send: STREAM_WINDOW,
            recv: STREAM_WINDOW,
            recv_limit: STREAM_WINDOW,
            consumed: 0,
            recv_fin: false,
            send_fin: false,
            fin_sent: false,
            reset: None,
            read_closed: false,
            read_notify: Arc::new(Notify::new()),
            write_notify: Arc::new(Notify::new()),
            read_deadline: None,
            write_deadline: None,
            service_prefix: None,
            encoding: 0,
            initial_prefix: 0,
            extension: false,
            reserved: None,
        }
    }
    fn wake(&mut self) {
        self.read_notify.notify_waiters();
        self.write_notify.notify_waiters();
    }
}
#[derive(Debug)]
struct Core {
    ids: StreamIds,
    streams: BTreeMap<u64, Arc<Mutex<StreamState>>>,
    accept: VecDeque<(u64, Arc<Mutex<StreamState>>)>,
    control: VecDeque<Vec<u8>>,
    resets: VecDeque<Vec<u8>>,
    windows: BTreeMap<u64, u64>,
    send: u64,
    send_buffered: u64,
    buffer_waiters: bool,
    recv: u64,
    recv_limit: u64,
    consumed: u64,
    error: Option<SessionError>,
    last_recv: Instant,
    ping: Option<Ping>,
    rtt: Duration,
    pong: Option<[u8; 8]>,
    stall_deadline: Option<Instant>,
    last_scheduled: u64,
    pending_services: BTreeMap<u64, Instant>,
    handlers: BTreeMap<u8, Handler>,
    extension_streams: usize,
    roster_only: bool,
    goaway: bool,
    goaway_queued: bool,
    goaway_written: bool,
    peer_goaway: bool,
    drain_ping: [u8; 8],
    drain_sent: bool,
}
#[derive(Clone)]
struct Handler(Arc<dyn Fn(Stream) + Send + Sync>);
impl fmt::Debug for Handler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Handler(..)")
    }
}
/// A connection-specific, atomically updated extension admission policy.
/// The surrounding connection updates it when admission or guest policy changes.
#[derive(Debug, Clone)]
pub struct ExtensionAdmission(Arc<[AtomicU64; 4]>);
impl ExtensionAdmission {
    /// Create a policy by evaluating each extension service once.
    pub fn new<F>(check: F) -> Self
    where
        F: Fn(u8) -> bool,
    {
        let policy = Self(Arc::new(std::array::from_fn(|_| AtomicU64::new(0))));
        for service in 16..=u8::MAX {
            if check(service) {
                let _ = policy.set_allowed(service, true);
            }
        }
        policy
    }
    /// Change whether a particular extension service is admitted.
    pub fn set_allowed(&self, service: u8, allowed: bool) -> Result<(), SessionError> {
        if service < 16 {
            return Err(SessionError::InvalidConfig);
        }
        let index = usize::from(service) / 64;
        let mask = 1u64 << (service % 64);
        if allowed {
            self.0[index].fetch_or(mask, Ordering::Release);
        } else {
            self.0[index].fetch_and(!mask, Ordering::Release);
        }
        Ok(())
    }
    fn allows(&self, service: u8) -> bool {
        self.0[usize::from(service) / 64].load(Ordering::Acquire) & (1u64 << (service % 64)) != 0
    }
}
/// A bounded set of extension service handlers shared by sessions.
#[derive(Debug, Default)]
pub struct ExtensionTable {
    handlers: RwLock<BTreeMap<u8, Handler>>,
}
impl ExtensionTable {
    /// Create an empty extension table.
    pub fn new() -> Self {
        Self::default()
    }
    /// Claim an extension service, refusing core or duplicate service numbers.
    pub fn register<F>(&self, service: u8, handler: F) -> Result<(), SessionError>
    where
        F: Fn(Stream) + Send + Sync + 'static,
    {
        if service < 16 {
            return Err(SessionError::InvalidConfig);
        }
        let mut handlers = self.handlers.write().unwrap_or_else(|e| e.into_inner());
        if handlers.contains_key(&service) {
            return Err(SessionError::InvalidConfig);
        }
        handlers.insert(service, Handler(Arc::new(handler)));
        Ok(())
    }
    fn get(&self, service: u8) -> Option<Handler> {
        self.handlers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&service)
            .cloned()
    }
}
#[derive(Debug)]
struct PingCompletion {
    done: AtomicBool,
    notify: Notify,
}
#[derive(Debug)]
struct Ping {
    payload: [u8; 8],
    queued: bool,
    sent: Option<Instant>,
    waiters: usize,
    completion: Arc<PingCompletion>,
}

fn queue_ping(core: &mut Core) -> Result<(), SessionError> {
    let mut payload = [0; 8];
    getrandom::fill(&mut payload).map_err(|_| SessionError::Randomness)?;
    if let Some(ping) = core.ping.as_mut().filter(|ping| ping.waiters > 0) {
        ping.payload = payload;
        ping.queued = true;
        ping.sent = None;
    } else {
        core.ping = Some(Ping {
            payload,
            queued: true,
            sent: None,
            waiters: 0,
            completion: Arc::new(PingCompletion {
                done: AtomicBool::new(false),
                notify: Notify::new(),
            }),
        });
    }
    Ok(())
}

struct ProbeWaiter {
    shared: Arc<Shared>,
    completion: Arc<PingCompletion>,
}
impl Drop for ProbeWaiter {
    fn drop(&mut self) {
        let mut core = self.shared.lock();
        if let Some(ping) = core
            .ping
            .as_mut()
            .filter(|ping| Arc::ptr_eq(&ping.completion, &self.completion))
        {
            ping.waiters = ping.waiters.saturating_sub(1);
        }
    }
}
#[derive(Debug)]
struct Shared {
    core: Mutex<Core>,
    writer: Notify,
    accept: Notify,
    open_waiters: Notify,
    done: Notify,
    stall_changed: Notify,
    service_changed: Notify,
    close_transport: Notify,
    config: Config,
}
impl Shared {
    fn lock(&self) -> MutexGuard<'_, Core> {
        self.core
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    fn fail(&self, mut error: SessionError) {
        let mut core = self.lock();
        if core.error.is_some() {
            return;
        }
        if core.goaway_written && core.streams.is_empty() && error != SessionError::Protocol {
            error = SessionError::Drained;
        }
        core.error = Some(error);
        for state in core.streams.values() {
            lock_stream(state).wake();
        }
        drop(core);
        self.accept.notify_waiters();
        self.open_waiters.notify_waiters();
        self.writer.notify_waiters();
        self.done.notify_waiters();
        self.stall_changed.notify_one();
        self.service_changed.notify_one();
        self.close_transport.notify_one();
    }
    fn queue(core: &mut Core, frame: &Frame<'_>, limit: usize) -> Result<(), SessionError> {
        let queue = if matches!(frame, Frame::Reset { .. }) {
            &mut core.resets
        } else {
            &mut core.control
        };
        if queue.len() >= limit {
            return Err(SessionError::Protocol);
        }
        queue.push_back(encode_frame(frame).map_err(|_| SessionError::Protocol)?);
        Ok(())
    }
    fn control_limit(&self) -> usize {
        self.config.max_streams.saturating_mul(4).saturating_add(8)
    }
    fn credit_connection(&self, core: &mut Core, amount: u64) {
        core.consumed += amount;
        if core.consumed >= core.recv_limit / 8 {
            let grant = core.consumed + (self.config.conn_window - core.recv_limit);
            core.consumed = 0;
            core.recv_limit = self.config.conn_window;
            core.recv += grant;
            *core.windows.entry(0).or_default() += grant;
        }
    }
    fn return_send_credit(&self, core: &mut Core, amount: u64) {
        if amount == 0 {
            return;
        }
        core.send += amount;
        core.buffer_waiters = false;
        core.stall_deadline = None;
        self.stall_changed.notify_one();
        self.open_waiters.notify_waiters();
        for state in core.streams.values() {
            lock_stream(state).wake();
        }
    }
    fn discard(&self, core: &mut Core, id: u64, code: u64, remote: bool) -> bool {
        let Some(state) = core.streams.remove(&id) else {
            return false;
        };
        let mut st = lock_stream(&state);
        if st.reset.is_some() {
            return false;
        }
        let incoming = st.input.len() as u64;
        let outgoing = st.output.len() as u64;
        st.input.clear();
        st.output.clear();
        st.reset = Some(ResetError { code, remote });
        if st.extension {
            core.extension_streams -= 1;
            st.extension = false;
        }
        st.wake();
        core.send += outgoing;
        core.send_buffered -= outgoing;
        if outgoing != 0 {
            core.buffer_waiters = false;
        }
        if outgoing != 0 {
            core.stall_deadline = None;
            self.stall_changed.notify_one();
            self.open_waiters.notify_waiters();
        }
        core.windows.remove(&id);
        core.pending_services.remove(&id);
        self.service_changed.notify_one();
        self.credit_connection(core, incoming);
        for st in core.streams.values() {
            lock_stream(st).wake();
        }
        true
    }
    fn reset_local(&self, core: &mut Core, id: u64, code: u64) -> Result<(), SessionError> {
        if !self.discard(core, id, code, false) {
            return Ok(());
        }
        let pending_open = core.control.iter().position(
            |bytes| matches!(decode_frame(bytes), Ok((Frame::Open { stream }, _)) if stream == id),
        );
        if let Some(index) = pending_open {
            core.control.remove(index);
        } else {
            Self::queue(
                core,
                &Frame::Reset { stream: id, code },
                self.control_limit(),
            )?;
        }
        Ok(())
    }
}

/// A multiplexed session using a reliable ordered record transport.
#[derive(Debug, Clone)]
pub struct Session {
    shared: Arc<Shared>,
}
/// A session whose transport reader has not started yet.
#[derive(Debug)]
pub struct PreparedSession<T> {
    session: Session,
    transport: Arc<T>,
}
impl<T: RecordTransport + 'static> PreparedSession<T> {
    /// Access the session to install handlers before starting the reader.
    pub fn session(&self) -> &Session {
        &self.session
    }
    /// Start the session on the current Tokio runtime.
    pub fn start(self) -> Session {
        let shared = self.session.shared.clone();
        tokio::spawn(read_loop(shared, self.transport));
        self.session
    }
}
impl Session {
    /// Whether two handles refer to the same session.
    pub(crate) fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.shared, &other.shared)
    }

    /// Start a session on the current Tokio runtime.
    pub fn new<T: RecordTransport + 'static>(
        transport: Arc<T>,
        config: Config,
    ) -> Result<Self, SessionError> {
        Ok(Self::prepare(transport, config)?.start())
    }
    /// Prepare a session on the current Tokio runtime without reading its
    /// transport until `start` is called. The writer and timers start at once.
    pub fn prepare<T: RecordTransport + 'static>(
        transport: Arc<T>,
        mut config: Config,
    ) -> Result<PreparedSession<T>, SessionError> {
        config.stream_window = config.stream_window.max(STREAM_WINDOW);
        config.conn_window = config.conn_window.max(CONN_WINDOW);
        let now = Instant::now();
        if config.stream_window > MAX_STREAM_WINDOW
            || config.conn_window > MAX_CONN_WINDOW
            || !(2..=MAX_STREAM_WINDOW).contains(&config.max_stream_buffer)
            || !(2..=MAX_CONN_WINDOW).contains(&config.max_conn_buffer)
            || [
                config.keep_alive,
                config.timeout,
                config.stall_timeout,
                config.service_timeout,
            ]
            .into_iter()
            .any(|duration| now.checked_add(duration).is_none())
        {
            return Err(SessionError::InvalidConfig);
        }
        let mut drain_ping = [0; 8];
        getrandom::fill(&mut drain_ping).map_err(|_| SessionError::Randomness)?;
        let shared = Arc::new(Shared {
            core: Mutex::new(Core {
                ids: StreamIds::new(config.dialer),
                streams: BTreeMap::new(),
                accept: VecDeque::new(),
                control: VecDeque::new(),
                resets: VecDeque::new(),
                windows: BTreeMap::new(),
                send: CONN_WINDOW,
                send_buffered: 0,
                buffer_waiters: false,
                recv: CONN_WINDOW,
                recv_limit: CONN_WINDOW,
                consumed: 0,
                error: None,
                last_recv: Instant::now(),
                ping: None,
                rtt: Duration::ZERO,
                pong: None,
                stall_deadline: None,
                last_scheduled: 0,
                pending_services: BTreeMap::new(),
                handlers: BTreeMap::new(),
                extension_streams: 0,
                roster_only: false,
                goaway: false,
                goaway_queued: false,
                goaway_written: false,
                peer_goaway: false,
                drain_ping,
                drain_sent: false,
            }),
            writer: Notify::new(),
            accept: Notify::new(),
            open_waiters: Notify::new(),
            done: Notify::new(),
            stall_changed: Notify::new(),
            service_changed: Notify::new(),
            close_transport: Notify::new(),
            config,
        });
        queue_ping(&mut shared.lock())?;
        tokio::spawn(write_loop(shared.clone(), transport.clone()));
        tokio::spawn(close_loop(shared.clone(), transport.clone()));
        tokio::spawn(keepalive_loop(shared.clone()));
        tokio::spawn(stall_loop(shared.clone()));
        tokio::spawn(service_timeout_loop(shared.clone()));
        Ok(PreparedSession {
            session: Self { shared },
            transport,
        })
    }
    /// Open a local stream.
    pub fn open_stream(&self) -> Result<Stream, SessionError> {
        let mut core = self.shared.lock();
        if let Some(err) = &core.error {
            return Err(err.clone());
        }
        if core.ids.going_away() {
            return Err(SessionError::GoingAway);
        }
        if core.streams.len() >= self.shared.config.max_streams {
            return Err(SessionError::TooManyStreams);
        }
        let id = core.ids.open().map_err(open_id_error)?;
        Shared::queue(
            &mut core,
            &Frame::Open { stream: id },
            self.shared.control_limit(),
        )?;
        let state = Arc::new(Mutex::new(StreamState::new()));
        core.streams.insert(id, state.clone());
        drop(core);
        self.shared.writer.notify_one();
        Ok(Stream::new(self.shared.clone(), id, state))
    }
    /// Register a handler for a service before accepting peer streams.
    /// The handler runs on the record reader and must hand the stream off promptly.
    pub fn register_service<F>(&self, service: u8, handler: F) -> Result<(), SessionError>
    where
        F: Fn(Stream) + Send + Sync + 'static,
    {
        if !(1..16).contains(&service) {
            return Err(SessionError::InvalidConfig);
        }
        let mut core = self.shared.lock();
        core.handlers.insert(service, Handler(Arc::new(handler)));
        Ok(())
    }
    /// Install a handler for incoming application streams in place of `accept_stream`.
    pub fn register_application<F>(&self, handler: F)
    where
        F: Fn(Stream) + Send + Sync + 'static,
    {
        self.shared
            .lock()
            .handlers
            .insert(0, Handler(Arc::new(handler)));
    }
    /// Claim an extension service, whose number must be at least 16.
    pub fn register_extension<F>(&self, service: u8, handler: F) -> Result<(), SessionError>
    where
        F: Fn(Stream) + Send + Sync + 'static,
    {
        if service < 16 {
            return Err(SessionError::InvalidConfig);
        }
        if let Some(table) = &self.shared.config.extensions {
            return table.register(service, handler);
        }
        let mut core = self.shared.lock();
        if core.handlers.contains_key(&service) {
            return Err(SessionError::InvalidConfig);
        }
        core.handlers.insert(service, Handler(Arc::new(handler)));
        Ok(())
    }
    /// Reset open streams and refuse new incoming streams except roster sync.
    pub fn restrict_to_roster(&self) -> Result<(), SessionError> {
        let mut core = self.shared.lock();
        core.roster_only = true;
        let ids: Vec<_> = core.streams.keys().copied().collect();
        for id in ids {
            self.shared.reset_local(&mut core, id, 1)?;
        }
        core.accept.clear();
        drop(core);
        self.shared.writer.notify_one();
        Ok(())
    }
    /// Open a stream with a service prefix and no compression encoding.
    pub async fn open_service_stream(&self, service: u8) -> Result<Stream, SessionError> {
        self.open_encoded_stream(service, 0).await
    }
    /// Open a service stream, choosing its encoding when the feature applies.
    pub async fn open_encoded_stream(
        &self,
        service: u8,
        encoding: u8,
    ) -> Result<Stream, SessionError> {
        let carries = self.shared.config.encodings && (service == 0 || service >= 16);
        let prefix = [service, if carries { encoding } else { 0 }];
        let count = if carries { 2 } else { 1 };
        loop {
            let notified = self.shared.open_waiters.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut core = self.shared.lock();
                if let Some(err) = &core.error {
                    return Err(err.clone());
                }
                if core.ids.going_away() {
                    return Err(SessionError::GoingAway);
                }
                if core.streams.len() >= self.shared.config.max_streams {
                    return Err(SessionError::TooManyStreams);
                }
                if core.send >= count as u64
                    && shared_buffer_room(&core, &self.shared.config) >= count as u64
                {
                    let id = core.ids.open().map_err(open_id_error)?;
                    Shared::queue(
                        &mut core,
                        &Frame::Open { stream: id },
                        self.shared.control_limit(),
                    )?;
                    let mut state = StreamState::new();
                    state.encoding = prefix[1];
                    state.initial_prefix = count;
                    state.output.extend(&prefix[..count]);
                    state.send -= count as u64;
                    core.send -= count as u64;
                    core.send_buffered += count as u64;
                    let state = Arc::new(Mutex::new(state));
                    core.streams.insert(id, state.clone());
                    drop(core);
                    self.shared.writer.notify_one();
                    return Ok(Stream::new(self.shared.clone(), id, state));
                }
                if shared_buffer_room(&core, &self.shared.config) < count as u64 {
                    core.buffer_waiters = true;
                }
                if core.send < count as u64 && core.stall_deadline.is_none() {
                    core.stall_deadline = Some(
                        Instant::now()
                            .checked_add(self.shared.config.stall_timeout)
                            .ok_or(SessionError::InvalidConfig)?,
                    );
                    self.shared.stall_changed.notify_one();
                }
            }
            notified.await;
        }
    }
    /// Wait for a peer-opened stream.
    pub async fn accept_stream(&self) -> Result<Stream, SessionError> {
        loop {
            let notified = self.shared.accept.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut core = self.shared.lock();
                if let Some((id, state)) = core.accept.pop_front() {
                    return Ok(Stream::new(self.shared.clone(), id, state));
                }
                if let Some(err) = &core.error {
                    return Err(err.clone());
                }
            }
            notified.await;
        }
    }
    /// Close the session and wake its pending operations.
    pub fn close(&self) {
        self.shared.fail(SessionError::Closed);
    }
    /// Stop opening streams and begin graceful session draining.
    pub fn go_away(&self) {
        let mut core = self.shared.lock();
        if core.error.is_none() {
            core.ids.go_away();
            core.goaway = true;
        }
        drop(core);
        self.shared.writer.notify_one();
        self.shared.open_waiters.notify_waiters();
    }
    /// Whether the session has stopped opening streams.
    pub fn going_away(&self) -> bool {
        self.shared.lock().ids.going_away()
    }
    /// Wait for the peer's GOAWAY, or return the session's closing error.
    pub async fn peer_goaway(&self) -> Result<(), SessionError> {
        loop {
            let notified = self.shared.open_waiters.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let core = self.shared.lock();
                if core.peer_goaway {
                    return Ok(());
                }
                if let Some(error) = &core.error {
                    return Err(error.clone());
                }
            }
            notified.await;
        }
    }
    /// The reason the session ended, if it has ended.
    pub fn error(&self) -> Option<SessionError> {
        self.shared.lock().error.clone()
    }
    /// Wait until the session closes and return its final reason.
    pub async fn closed(&self) -> SessionError {
        loop {
            let notified = self.shared.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(error) = self.error() {
                return error;
            }
            notified.await;
        }
    }
    /// Smoothed round-trip time, or zero before the first matching PONG.
    pub fn rtt(&self) -> Duration {
        self.shared.lock().rtt
    }
    /// Time elapsed since the last record from the peer.
    pub fn silence(&self) -> Duration {
        self.shared.lock().last_recv.elapsed()
    }
    /// Check liveness with a PING. Concurrent probes share one outstanding PING.
    /// A timeout fails the session; dropping this future cancels only this waiter.
    pub async fn probe(&self, timeout: Duration) -> Result<(), SessionError> {
        let completion = {
            let mut core = self.shared.lock();
            if let Some(error) = &core.error {
                return Err(error.clone());
            }
            if core.ping.as_ref().is_none_or(|ping| ping.waiters == 0) {
                queue_ping(&mut core)?;
            }
            let Some(ping) = core.ping.as_mut() else {
                return Err(SessionError::Randomness);
            };
            ping.waiters += 1;
            ping.completion.clone()
        };
        let _waiter = ProbeWaiter {
            shared: self.shared.clone(),
            completion: completion.clone(),
        };
        self.shared.writer.notify_one();
        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);
        loop {
            let pong = completion.notify.notified();
            let done = self.shared.done.notified();
            tokio::pin!(pong, done);
            pong.as_mut().enable();
            done.as_mut().enable();
            if completion.done.load(Ordering::Acquire) {
                return Ok(());
            }
            if let Some(error) = self.error() {
                return Err(error);
            }
            tokio::select! {
                _ = &mut pong => {},
                _ = &mut done => {},
                _ = &mut deadline => {
                    if completion.done.load(Ordering::Acquire) { return Ok(()); }
                    self.shared.fail(SessionError::Timeout);
                    return Err(SessionError::Timeout);
                }
            }
        }
    }
    /// Number of streams retained by this session.
    pub fn stream_count(&self) -> usize {
        self.shared.lock().streams.len()
    }
}

/// One bidirectional stream on a session.
#[derive(Debug)]
pub struct Stream {
    shared: Arc<Shared>,
    id: u64,
    state: Arc<Mutex<StreamState>>,
    read_notify: Arc<Notify>,
    write_notify: Arc<Notify>,
    read_wait: Option<Pin<Box<OwnedNotified>>>,
    write_wait: Option<Pin<Box<OwnedNotified>>>,
    read_timer: Option<(Instant, Pin<Box<Sleep>>)>,
    write_timer: Option<(Instant, Pin<Box<Sleep>>)>,
}
impl Clone for Stream {
    fn clone(&self) -> Self {
        Self::new(self.shared.clone(), self.id, self.state.clone())
    }
}
fn lock_stream(state: &Mutex<StreamState>) -> MutexGuard<'_, StreamState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
fn open_id_error(error: StreamIdError) -> SessionError {
    match error {
        StreamIdError::Exhausted => SessionError::StreamIdsExhausted,
        _ => SessionError::GoingAway,
    }
}
fn shared_buffer_room(core: &Core, config: &Config) -> u64 {
    config.max_conn_buffer.saturating_sub(core.send_buffered)
}

// The service and optional encoding bytes must occupy the same DATA frame.
fn data_chunk_len(output: usize, room: usize, initial_prefix: usize) -> usize {
    let count = output.min(16 * 1024).min(room.saturating_sub(17));
    if count < initial_prefix { 0 } else { count }
}

fn stream_buffer_room(st: &StreamState, config: &Config) -> u64 {
    config
        .max_stream_buffer
        .saturating_sub(st.output.len() as u64 + st.reserved.unwrap_or(0))
}
impl Stream {
    fn new(shared: Arc<Shared>, id: u64, state: Arc<Mutex<StreamState>>) -> Self {
        let (read_notify, write_notify) = {
            let st = lock_stream(&state);
            (st.read_notify.clone(), st.write_notify.clone())
        };
        Self {
            shared,
            id,
            state,
            read_notify,
            write_notify,
            read_wait: None,
            write_wait: None,
            read_timer: None,
            write_timer: None,
        }
    }
    /// The wire stream identifier.
    pub fn id(&self) -> u64 {
        self.id
    }
    /// The negotiated stream encoding, or zero when no encoding byte applies.
    pub fn encoding(&self) -> u8 {
        lock_stream(&self.state).encoding
    }
    // Go's application stream waits on an empty read until input, EOF, or
    // an error. Keep this separate from AsyncRead's empty-buffer contract.
    pub(crate) async fn read_empty(&self) -> io::Result<usize> {
        let mut stream = self.clone();
        std::future::poll_fn(|cx| {
            prepare_wait(&mut stream.read_wait, &stream.read_notify);
            let core = stream.shared.lock();
            if let Some(error) = &core.error
                && core.streams.contains_key(&stream.id)
            {
                return Poll::Ready(Err(io_error(error)));
            }
            let st = lock_stream(&stream.state);
            if let Some(reset) = st.reset {
                return Poll::Ready(Err(io::Error::other(reset)));
            }
            if st.read_closed {
                return Poll::Ready(Err(io::Error::other("mux: stream closed")));
            }
            if st.input.is_empty() && st.recv_fin {
                return Poll::Ready(Ok(0));
            }
            if deadline_expired(&mut stream.read_timer, st.read_deadline, cx) {
                return Poll::Ready(Err(timeout_error()));
            }
            if st.input.is_empty() {
                poll_wait(&mut stream.read_wait, cx);
                return Poll::Pending;
            }
            Poll::Ready(Ok(0))
        })
        .await
    }
    /// Whether the stream was reset or its session failed while it was open.
    pub fn failed(&self) -> bool {
        let core = self.shared.lock();
        lock_stream(&self.state).reset.is_some()
            || (core.error.is_some() && core.streams.contains_key(&self.id))
    }
    /// Whether the peer closed and all received data was read or discarded.
    pub fn drained(&self) -> bool {
        let st = lock_stream(&self.state);
        st.recv_fin && st.input.is_empty()
    }
    /// Return the error a write would currently encounter, if any.
    pub fn write_error(&self) -> Option<ReservationError> {
        let core = self.shared.lock();
        let st = lock_stream(&self.state);
        if let Some(reset) = st.reset {
            return Some(ReservationError::Reset(reset));
        }
        if let Some(error) = &core.error
            && core.streams.contains_key(&self.id)
        {
            return Some(ReservationError::Session(error.clone()));
        }
        if st.send_fin {
            return Some(ReservationError::WriteClosed);
        }
        None
    }
    /// Wait until both directions close, the stream resets, or its session fails.
    pub async fn ended(&self) {
        loop {
            let notified = self.read_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let core = self.shared.lock();
                let st = lock_stream(&self.state);
                if st.reset.is_some()
                    || (st.recv_fin && st.fin_sent)
                    || (core.error.is_some() && core.streams.contains_key(&self.id))
                {
                    return;
                }
            }
            notified.await;
        }
    }
    /// Close the sending direction after all queued data.
    pub fn close_write(&self) -> Result<(), ReservationError> {
        let core = self.shared.lock();
        if let Some(error) = &core.error
            && core.streams.contains_key(&self.id)
        {
            return Err(ReservationError::Session(error.clone()));
        }
        let mut st = lock_stream(&self.state);
        if let Some(reset) = st.reset {
            return Err(ReservationError::Reset(reset));
        }
        st.send_fin = true;
        st.wake();
        drop(st);
        drop(core);
        self.shared.writer.notify_one();
        Ok(())
    }
    /// Queue a one-byte service reply and close the sending direction.
    /// If credit is unavailable, reset the stream instead of waiting.
    pub fn reply_and_close(&self, status: u8) -> Result<(), SessionError> {
        let mut core = self.shared.lock();
        if core.error.is_some() || !core.streams.contains_key(&self.id) {
            return Ok(());
        }
        let mut st = lock_stream(&self.state);
        if st.reset.is_some() || st.send_fin {
            return Ok(());
        }
        if core.send == 0
            || st.send == 0
            || shared_buffer_room(&core, &self.shared.config) == 0
            || stream_buffer_room(&st, &self.shared.config) == 0
        {
            drop(st);
            self.shared.reset_local(&mut core, self.id, 1)?;
        } else {
            core.send -= 1;
            core.send_buffered += 1;
            st.send -= 1;
            st.output.push_back(status);
            st.send_fin = true;
            st.wake();
        }
        drop(core);
        self.shared.writer.notify_one();
        Ok(())
    }
    /// Reserve stream and connection credit for one atomic write.
    ///
    /// Returns whether credit had to be awaited. When `patient` is true the
    /// write deadline does not interrupt the wait. A reservation must be
    /// returned with `write_reserved`, including on cancellation by the caller.
    pub async fn reserve(
        &mut self,
        amount: usize,
        patient: bool,
    ) -> Result<bool, ReservationError> {
        let amount = u64::try_from(amount).map_err(|_| ReservationError::Invalid)?;
        if amount > self.shared.config.max_stream_buffer
            || amount > self.shared.config.max_conn_buffer
        {
            return Err(ReservationError::Invalid);
        }
        let mut waited = false;
        let shared = self.shared.clone();
        let state = self.state.clone();
        let id = self.id;
        std::future::poll_fn(|cx| {
            prepare_wait(&mut self.write_wait, &self.write_notify);
            let mut core = shared.lock();
            if let Some(error) = &core.error
                && core.streams.contains_key(&id)
            {
                return Poll::Ready(Err(ReservationError::Session(error.clone())));
            }
            let mut st = lock_stream(&state);
            if let Some(reset) = st.reset {
                return Poll::Ready(Err(ReservationError::Reset(reset)));
            }
            if st.send_fin {
                return Poll::Ready(Err(ReservationError::WriteClosed));
            }
            if st.reserved.is_some() {
                return Poll::Ready(Err(ReservationError::Invalid));
            }
            if !patient && deadline_expired(&mut self.write_timer, st.write_deadline, cx) {
                return Poll::Ready(Err(ReservationError::Timeout));
            }
            if st.send < amount
                || core.send < amount
                || stream_buffer_room(&st, &shared.config) < amount
                || shared_buffer_room(&core, &shared.config) < amount
            {
                if shared_buffer_room(&core, &shared.config) < amount {
                    core.buffer_waiters = true;
                }
                if core.send < amount && core.stall_deadline.is_none() {
                    let Some(deadline) = Instant::now().checked_add(shared.config.stall_timeout)
                    else {
                        return Poll::Ready(Err(ReservationError::Session(
                            SessionError::InvalidConfig,
                        )));
                    };
                    core.stall_deadline = Some(deadline);
                    shared.stall_changed.notify_one();
                }
                waited = true;
                poll_wait(&mut self.write_wait, cx);
                return Poll::Pending;
            }
            st.send -= amount;
            st.reserved = Some(amount);
            core.send -= amount;
            core.send_buffered += amount;
            self.write_wait = None;
            Poll::Ready(Ok(waited))
        })
        .await
    }
    /// Write up to the reserved amount, returning unused credit. Passing an
    /// empty slice releases the complete reservation.
    pub fn write_reserved(&mut self, data: &[u8], amount: usize) -> Result<(), ReservationError> {
        let amount = u64::try_from(amount).map_err(|_| ReservationError::Invalid)?;
        if data.len() as u64 > amount {
            return Err(ReservationError::Invalid);
        }
        let mut core = self.shared.lock();
        let session_error = core
            .error
            .clone()
            .filter(|_| core.streams.contains_key(&self.id));
        let mut st = lock_stream(&self.state);
        if st.reserved != Some(amount) {
            return Err(ReservationError::Invalid);
        }
        st.reserved = None;
        let error = if let Some(reset) = st.reset {
            Some(ReservationError::Reset(reset))
        } else if let Some(error) = session_error {
            Some(ReservationError::Session(error))
        } else if st.send_fin {
            Some(ReservationError::WriteClosed)
        } else {
            None
        };
        let used = if error.is_some() {
            0
        } else {
            data.len() as u64
        };
        let returned = amount - used;
        core.send_buffered -= returned;
        if error.is_none() {
            st.output.extend(data);
            st.send += returned;
        } else if core.streams.contains_key(&self.id) {
            st.send += returned;
        }
        drop(st);
        self.shared.return_send_credit(&mut core, returned);
        drop(core);
        self.shared.writer.notify_one();
        if let Some(error) = error {
            Err(error)
        } else {
            Ok(())
        }
    }
    /// Set the read deadline, or clear it with `None`.
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        let mut st = lock_stream(&self.state);
        st.read_deadline = deadline;
        st.read_notify.notify_waiters();
    }
    /// Set the write deadline, or clear it with `None`.
    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        let mut st = lock_stream(&self.state);
        st.write_deadline = deadline;
        st.write_notify.notify_waiters();
    }
    /// Set both read and write deadlines, or clear them with `None`.
    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.set_read_deadline(deadline);
        self.set_write_deadline(deadline);
    }
    /// Give up reading while leaving the write direction open.
    pub fn close_read(&self) {
        let mut core = self.shared.lock();
        let mut st = lock_stream(&self.state);
        if st.reset.is_some() || st.read_closed {
            return;
        }
        st.read_closed = true;
        let count = st.input.len() as u64;
        st.input.clear();
        let grant = consume_stream_credit(&mut st, count, self.shared.config.stream_window);
        st.wake();
        drop(st);
        self.shared.credit_connection(&mut core, count);
        if grant > 0 && core.streams.contains_key(&self.id) {
            *core.windows.entry(self.id).or_default() += grant;
        }
        drop(core);
        self.shared.writer.notify_one();
    }
    /// Gracefully close the write direction and discard further incoming data.
    pub fn close(&self) -> Result<(), ReservationError> {
        self.close_write()?;
        self.close_read();
        Ok(())
    }
    /// Abort both directions with a reset code.
    pub fn reset(&mut self, code: u64) -> Result<(), SessionError> {
        if code > MAX_VARINT {
            return Err(SessionError::Protocol);
        }
        let mut core = self.shared.lock();
        self.shared.reset_local(&mut core, self.id, code)?;
        drop(core);
        self.shared.writer.notify_one();
        Ok(())
    }
}
fn io_error(error: &SessionError) -> io::Error {
    io::Error::other(error.clone())
}
fn deadline_expired(
    timer: &mut Option<(Instant, Pin<Box<Sleep>>)>,
    deadline: Option<Instant>,
    cx: &mut Context<'_>,
) -> bool {
    let Some(deadline) = deadline else {
        *timer = None;
        return false;
    };
    if deadline <= Instant::now() {
        return true;
    }
    if timer.as_ref().is_none_or(|(at, _)| *at != deadline) {
        *timer = Some((deadline, Box::pin(tokio::time::sleep_until(deadline))));
    }
    timer
        .as_mut()
        .is_some_and(|(_, sleep)| sleep.as_mut().poll(cx).is_ready())
}
fn prepare_wait(wait: &mut Option<Pin<Box<OwnedNotified>>>, notify: &Arc<Notify>) {
    let future = wait.get_or_insert_with(|| Box::pin(notify.clone().notified_owned()));
    future.as_mut().enable();
}
fn poll_wait(wait: &mut Option<Pin<Box<OwnedNotified>>>, cx: &mut Context<'_>) {
    if wait
        .as_mut()
        .is_some_and(|future| future.as_mut().poll(cx).is_ready())
    {
        *wait = None;
        cx.waker().wake_by_ref();
    }
}
fn timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "mux: deadline exceeded")
}
fn consume_stream_credit(st: &mut StreamState, amount: u64, target: u64) -> u64 {
    st.consumed += amount;
    if st.recv_fin || st.consumed < st.recv_limit / 8 {
        return 0;
    }
    let grant = st.consumed + (target - st.recv_limit);
    st.consumed = 0;
    st.recv_limit = target;
    st.recv += grant;
    grant
}
impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        prepare_wait(&mut this.read_wait, &this.read_notify);
        let shared = this.shared.clone();
        let state = this.state.clone();
        let mut core = shared.lock();
        if let Some(err) = &core.error
            && core.streams.contains_key(&this.id)
        {
            return Poll::Ready(Err(io_error(err)));
        }
        let mut st = lock_stream(&state);
        if let Some(reset) = st.reset {
            return Poll::Ready(Err(io::Error::other(reset)));
        }
        if st.read_closed {
            return Poll::Ready(Err(io::Error::other("mux: stream closed")));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if st.input.is_empty() && st.recv_fin {
            return Poll::Ready(Ok(()));
        }
        if deadline_expired(&mut this.read_timer, st.read_deadline, cx) {
            return Poll::Ready(Err(timeout_error()));
        }
        if st.input.is_empty() {
            poll_wait(&mut this.read_wait, cx);
            return Poll::Pending;
        }
        let n = buf.remaining().min(st.input.len());
        for _ in 0..n {
            if let Some(byte) = st.input.pop_front() {
                buf.put_slice(&[byte]);
            }
        }
        let grant = consume_stream_credit(&mut st, n as u64, shared.config.stream_window);
        shared.credit_connection(&mut core, n as u64);
        if grant != 0 {
            *core.windows.entry(this.id).or_default() += grant;
        }
        this.read_wait = None;
        drop(core);
        shared.writer.notify_one();
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        prepare_wait(&mut this.write_wait, &this.write_notify);
        let shared = this.shared.clone();
        let state = this.state.clone();
        let mut core = shared.lock();
        if let Some(err) = &core.error
            && core.streams.contains_key(&this.id)
        {
            return Poll::Ready(Err(io_error(err)));
        }
        let conn = core.send;
        let mut st = lock_stream(&state);
        if let Some(reset) = st.reset {
            return Poll::Ready(Err(io::Error::other(reset)));
        }
        if st.send_fin {
            return Poll::Ready(Err(io::Error::other("mux: write closed")));
        }
        if deadline_expired(&mut this.write_timer, st.write_deadline, cx) {
            return Poll::Ready(Err(timeout_error()));
        }
        let n = buf
            .len()
            .min(st.send as usize)
            .min(conn as usize)
            .min(stream_buffer_room(&st, &shared.config) as usize)
            .min(shared_buffer_room(&core, &shared.config) as usize);
        if n == 0 {
            if shared_buffer_room(&core, &shared.config) == 0 {
                core.buffer_waiters = true;
            }
            if conn == 0 && core.stall_deadline.is_none() {
                let Some(deadline) = Instant::now().checked_add(shared.config.stall_timeout) else {
                    return Poll::Ready(Err(io_error(&SessionError::InvalidConfig)));
                };
                core.stall_deadline = Some(deadline);
                shared.stall_changed.notify_one();
            }
            poll_wait(&mut this.write_wait, cx);
            return Poll::Pending;
        }
        st.send -= n as u64;
        st.output.extend(&buf[..n]);
        core.send -= n as u64;
        core.send_buffered += n as u64;
        this.write_wait = None;
        drop(core);
        shared.writer.notify_one();
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        prepare_wait(&mut this.write_wait, &this.write_notify);
        let shared = this.shared.clone();
        let state = this.state.clone();
        let core = shared.lock();
        if let Some(err) = &core.error
            && core.streams.contains_key(&this.id)
        {
            return Poll::Ready(Err(io_error(err)));
        }
        let st = lock_stream(&state);
        if let Some(reset) = st.reset {
            return Poll::Ready(Err(io::Error::other(reset)));
        }
        if deadline_expired(&mut this.write_timer, st.write_deadline, cx) {
            return Poll::Ready(Err(timeout_error()));
        }
        if st.output.is_empty() {
            this.write_wait = None;
            Poll::Ready(Ok(()))
        } else {
            poll_wait(&mut this.write_wait, cx);
            Poll::Pending
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let core = self.shared.lock();
        if let Some(err) = &core.error
            && core.streams.contains_key(&self.id)
        {
            return Poll::Ready(Err(io_error(err)));
        }
        let mut st = lock_stream(&self.state);
        if let Some(reset) = st.reset {
            return Poll::Ready(Err(io::Error::other(reset)));
        }
        st.send_fin = true;
        drop(core);
        self.shared.writer.notify_one();
        Poll::Ready(Ok(()))
    }
}

async fn read_loop<T: RecordTransport>(shared: Arc<Shared>, transport: Arc<T>) {
    let mut record = vec![0; MAX_RECORD];
    loop {
        let n = match transport.receive_record(&mut record).await {
            Ok(n) if n > 0 && n <= MAX_RECORD => n,
            Ok(_) => {
                shared.fail(SessionError::Protocol);
                break;
            }
            Err(error) => {
                shared.fail(SessionError::Transport(Arc::new(error)));
                break;
            }
        };
        let mut rest = &record[..n];
        let mut dispatch: Option<Vec<(Handler, Stream)>> = None;
        let mut malformed = false;
        let mut drained = false;
        {
            let mut core = shared.lock();
            core.last_recv = Instant::now();
            if core.error.is_some() {
                return;
            }
            while !rest.is_empty() {
                let (frame, tail) = match decode_frame(rest) {
                    Ok(v) => v,
                    Err(_) => {
                        malformed = true;
                        break;
                    }
                };
                match handle_frame(&shared, &mut core, frame) {
                    Ok((item, end)) => {
                        drained |= end;
                        if let Some(item) = item {
                            let pending =
                                dispatch.get_or_insert_with(|| Vec::with_capacity(MAX_RECORD / 4));
                            if pending.len() == MAX_RECORD / 4 {
                                malformed = true;
                                break;
                            }
                            pending.push(item);
                        }
                    }
                    Err(_) => {
                        malformed = true;
                        break;
                    }
                }
                rest = tail;
            }
        }
        shared.writer.notify_one();
        if let Some(dispatch) = dispatch {
            for (handler, stream) in dispatch {
                (handler.0)(stream);
            }
        }
        if malformed {
            shared.fail(SessionError::Protocol);
            return;
        }
        if drained {
            shared.fail(SessionError::Drained);
            return;
        }
    }
}

async fn close_loop<T: RecordTransport>(shared: Arc<Shared>, transport: Arc<T>) {
    shared.close_transport.notified().await;
    let _ = transport.close().await;
}

async fn keepalive_loop(shared: Arc<Shared>) {
    loop {
        let stopped = shared.done.notified();
        tokio::pin!(stopped);
        stopped.as_mut().enable();
        if shared.lock().error.is_some() {
            return;
        }
        tokio::select! {
            _ = &mut stopped => return,
            _ = tokio::time::sleep(shared.config.keep_alive) => {}
        }
        {
            let mut core = shared.lock();
            if core.error.is_some() {
                return;
            }
            if core.last_recv.elapsed() > shared.config.timeout {
                drop(core);
                shared.fail(SessionError::Timeout);
                return;
            }
            if queue_ping(&mut core).is_err() {
                drop(core);
                shared.fail(SessionError::Randomness);
                return;
            }
        }
        shared.writer.notify_one();
    }
}

async fn stall_loop(shared: Arc<Shared>) {
    loop {
        let changed = shared.stall_changed.notified();
        let deadline = {
            let core = shared.lock();
            if core.error.is_some() {
                return;
            }
            core.stall_deadline
        };
        if let Some(deadline) = deadline {
            tokio::select! {
                _ = changed => {},
                _ = tokio::time::sleep_until(deadline) => {
                    let core = shared.lock();
                    let expired = core.error.is_none() && core.stall_deadline == Some(deadline);
                    drop(core);
                    if expired { shared.fail(SessionError::Stalled); return; }
                }
            }
        } else {
            changed.await;
        }
    }
}

async fn service_timeout_loop(shared: Arc<Shared>) {
    loop {
        let changed = shared.service_changed.notified();
        let deadline = {
            let core = shared.lock();
            if core.error.is_some() {
                return;
            }
            core.pending_services.values().copied().min()
        };
        if let Some(deadline) = deadline {
            tokio::select! {
                _ = changed => {},
                _ = tokio::time::sleep_until(deadline) => {
                    let failed = {
                        let mut core = shared.lock();
                        let now = Instant::now();
                        let expired: Vec<_> = core.pending_services.iter()
                            .filter_map(|(&id, &at)| (at <= now).then_some(id)).collect();
                        let mut failed = false;
                        for id in expired {
                            if shared.discard(&mut core, id, 1, false)
                                && Shared::queue(&mut core, &Frame::Reset { stream: id, code: 1 }, shared.control_limit()).is_err() {
                                    failed = true;
                                    break;
                                }
                        }
                        failed
                    };
                    if failed { shared.fail(SessionError::Protocol); return; }
                    shared.writer.notify_one();
                }
            }
        } else {
            changed.await;
        }
    }
}
fn handle_frame(
    shared: &Arc<Shared>,
    core: &mut Core,
    frame: Frame<'_>,
) -> Result<(Option<(Handler, Stream)>, bool), SessionError> {
    let mut dispatch = None;
    let mut drained = false;
    if core.error.is_some() {
        return Err(SessionError::Closed);
    }
    match frame {
        Frame::Open { stream } => {
            core.ids
                .receive_open(stream)
                .map_err(|_| SessionError::Protocol)?;
            let pending_resets = core.resets.len();
            if pending_resets >= shared.config.max_streams {
                return Err(SessionError::Protocol);
            }
            if core.streams.len() >= shared.config.max_streams
                || core
                    .accept
                    .len()
                    .saturating_add(core.pending_services.len())
                    >= shared.config.accept_backlog
            {
                Shared::queue(
                    core,
                    &Frame::Reset { stream, code: 1 },
                    shared.control_limit(),
                )?;
            } else {
                let state = Arc::new(Mutex::new(StreamState::new()));
                core.streams.insert(stream, state.clone());
                if shared.config.service_timeout.is_zero() {
                    core.accept.push_back((stream, state));
                    shared.accept.notify_one();
                } else {
                    lock_stream(&state).service_prefix =
                        Some(ServicePrefix::new(shared.config.encodings));
                    let deadline = Instant::now()
                        .checked_add(shared.config.service_timeout)
                        .ok_or(SessionError::InvalidConfig)?;
                    core.pending_services.insert(stream, deadline);
                    shared.service_changed.notify_one();
                }
            }
        }
        Frame::Ping(data) => core.pong = Some(data),
        Frame::Pong(data) => {
            if core.drain_sent && data == core.drain_ping {
                drained = true;
            } else if core
                .ping
                .as_ref()
                .is_some_and(|ping| !ping.queued && ping.payload == data && ping.sent.is_some())
                && let Some(ping) = core.ping.take()
            {
                if let Some(sent) = ping.sent {
                    let sample = sent.elapsed().max(Duration::from_nanos(1));
                    let previous = core.rtt;
                    if previous.is_zero() {
                        core.rtt = sample;
                    } else if sample >= previous {
                        core.rtt = previous + (sample - previous) / 8;
                    } else {
                        core.rtt = previous - (previous - sample) / 8;
                    }
                }
                ping.completion.done.store(true, Ordering::Release);
                ping.completion.notify.notify_waiters();
            }
        }
        Frame::GoAway => {
            core.ids
                .receive_go_away()
                .map_err(|_| SessionError::Protocol)?;
            core.peer_goaway = true;
            core.goaway = true;
            shared.open_waiters.notify_waiters();
        }
        Frame::Window {
            stream: 0,
            increment,
        } => {
            if core.send > MAX_CONN_WINDOW || increment > MAX_CONN_WINDOW - core.send {
                return Err(SessionError::Protocol);
            }
            core.send += increment;
            core.stall_deadline = None;
            shared.stall_changed.notify_one();
            shared.open_waiters.notify_waiters();
            for st in core.streams.values() {
                lock_stream(st).wake();
            }
        }
        Frame::Data { stream, data } => {
            if data.len() as u64 > core.recv {
                return Err(SessionError::Protocol);
            }
            core.recv -= data.len() as u64;
            if let Some(state) = core.streams.get(&stream).cloned() {
                let mut st = lock_stream(&state);
                if st.recv_fin || data.len() as u64 > st.recv {
                    return Err(SessionError::Protocol);
                }
                st.recv -= data.len() as u64;
                let mut consumed = 0;
                let mut service = None;
                if let Some(prefix) = st.service_prefix.as_mut() {
                    let result = prefix.push(data).map_err(|_| SessionError::Protocol)?;
                    consumed = result.0;
                    service = result.1;
                    st.consumed += consumed as u64;
                    if let Some((_, encoding)) = service {
                        st.encoding = encoding;
                        st.service_prefix = None;
                    }
                }
                let discarded = if st.read_closed {
                    data.len() - consumed
                } else {
                    0
                };
                let grant = if discarded != 0 {
                    consume_stream_credit(&mut st, discarded as u64, shared.config.stream_window)
                } else {
                    st.input.extend(&data[consumed..]);
                    0
                };
                st.wake();
                drop(st);
                shared.credit_connection(core, (consumed + discarded) as u64);
                if grant != 0 {
                    *core.windows.entry(stream).or_default() += grant;
                }
                if let Some((number, _)) = service {
                    core.pending_services.remove(&stream);
                    shared.service_changed.notify_one();
                    let refused = (core.roster_only && number != 1)
                        || (number == 0 && shared.config.refuse_application)
                        || (number >= 16
                            && (core.extension_streams >= shared.config.max_extension_streams
                                || shared
                                    .config
                                    .extension_admission
                                    .as_ref()
                                    .is_some_and(|admission| !admission.allows(number))));
                    if refused {
                        shared.reset_local(core, stream, 1)?;
                    } else if let Some(handler) =
                        core.handlers.get(&number).cloned().or_else(|| {
                            (number >= 16)
                                .then(|| {
                                    shared
                                        .config
                                        .extensions
                                        .as_ref()
                                        .and_then(|table| table.get(number))
                                })
                                .flatten()
                        })
                    {
                        if number >= 16 {
                            core.extension_streams += 1;
                            lock_stream(&state).extension = true;
                        }
                        dispatch = Some((handler, Stream::new(shared.clone(), stream, state)));
                    } else if number == 0 && core.accept.len() < shared.config.accept_backlog {
                        core.accept.push_back((stream, state));
                        shared.accept.notify_one();
                    } else {
                        shared.discard(core, stream, 1, false);
                        Shared::queue(
                            core,
                            &Frame::Reset { stream, code: 1 },
                            shared.control_limit(),
                        )?;
                    }
                }
            } else if !core.ids.was_used(stream) {
                return Err(SessionError::Protocol);
            } else {
                shared.credit_connection(core, data.len() as u64);
            }
        }
        Frame::Window { stream, increment } => {
            if let Some(state) = core.streams.get(&stream) {
                let mut st = lock_stream(state);
                if st.send > MAX_STREAM_WINDOW || increment > MAX_STREAM_WINDOW - st.send {
                    return Err(SessionError::Protocol);
                }
                st.send += increment;
                st.wake();
            } else if !core.ids.was_used(stream) {
                return Err(SessionError::Protocol);
            }
        }
        Frame::Close { stream } => {
            if let Some(state) = core.streams.get(&stream).cloned() {
                let mut st = lock_stream(&state);
                if st.service_prefix.is_some() {
                    drop(st);
                    shared.discard(core, stream, 1, false);
                    Shared::queue(
                        core,
                        &Frame::Reset { stream, code: 1 },
                        shared.control_limit(),
                    )?;
                    return Ok((None, false));
                }
                if st.recv_fin {
                    return Err(SessionError::Protocol);
                }
                st.recv_fin = true;
                let ended = st.fin_sent;
                if ended && st.extension {
                    core.extension_streams -= 1;
                    st.extension = false;
                }
                st.wake();
                drop(st);
                if ended {
                    core.streams.remove(&stream);
                    core.windows.remove(&stream);
                }
            } else if !core.ids.was_used(stream) {
                return Err(SessionError::Protocol);
            }
        }
        Frame::Reset { stream, code } => {
            if !shared.discard(core, stream, code, true) && !core.ids.was_used(stream) {
                return Err(SessionError::Protocol);
            }
        }
    }
    Ok((dispatch, drained))
}
async fn write_loop<T: RecordTransport>(shared: Arc<Shared>, transport: Arc<T>) {
    loop {
        let notified = shared.writer.notified();
        let (record, goaway) = {
            let mut core = shared.lock();
            if core.error.is_some() {
                break;
            }
            let mut record = Vec::with_capacity(MAX_RECORD);
            let mut goaway = false;
            while MAX_RECORD - record.len() >= 17 {
                let mut freed = false;
                let next = if let Some(ping) = core.ping.as_mut().filter(|ping| ping.queued) {
                    ping.queued = false;
                    ping.sent = Some(Instant::now());
                    encode_frame(&Frame::Ping(ping.payload)).ok()
                } else if let Some(pong) = core.pong.take() {
                    encode_frame(&Frame::Pong(pong)).ok()
                } else if let Some(reset) = core.resets.pop_front() {
                    Some(reset)
                } else if let Some(control) = core.control.pop_front() {
                    Some(control)
                } else if let Some((stream, increment)) = core.windows.pop_first() {
                    encode_frame(&Frame::Window { stream, increment }).ok()
                } else if core.goaway && !core.goaway_queued {
                    core.goaway_queued = true;
                    goaway = true;
                    encode_frame(&Frame::GoAway).ok()
                } else {
                    let ready =
                        |st: &StreamState| !st.output.is_empty() || (st.send_fin && !st.fin_sent);
                    let next_id = core
                        .streams
                        .range((Excluded(core.last_scheduled), Unbounded))
                        .chain(core.streams.range(..=core.last_scheduled))
                        .find_map(|(&id, st)| ready(&lock_stream(st)).then_some(id));
                    if let Some(id) = next_id {
                        core.last_scheduled = id;
                        let Some(state) = core.streams.get(&id).cloned() else {
                            break;
                        };
                        let mut st = lock_stream(&state);
                        if !st.output.is_empty() {
                            let n = data_chunk_len(
                                st.output.len(),
                                MAX_RECORD - record.len(),
                                st.initial_prefix,
                            );
                            if n == 0 {
                                break;
                            }
                            let data: Vec<_> = st.output.drain(..n).collect();
                            st.initial_prefix = 0;
                            core.send_buffered -= n as u64;
                            freed = true;
                            let frame = encode_frame(&Frame::Data {
                                stream: id,
                                data: &data,
                            })
                            .ok();
                            st.wake();
                            frame
                        } else {
                            st.fin_sent = true;
                            st.wake();
                            let frame = encode_frame(&Frame::Close { stream: id }).ok();
                            if st.recv_fin {
                                if st.extension {
                                    core.extension_streams -= 1;
                                    st.extension = false;
                                }
                                core.streams.remove(&id);
                                core.windows.remove(&id);
                            }
                            frame
                        }
                    } else if record.is_empty()
                        && core.goaway_written
                        && core.peer_goaway
                        && core.streams.is_empty()
                        && !core.drain_sent
                    {
                        core.drain_sent = true;
                        encode_frame(&Frame::Ping(core.drain_ping)).ok()
                    } else {
                        None
                    }
                };
                let Some(next) = next else {
                    break;
                };
                // The largest control frame is 17 bytes and DATA was sized above.
                if next.len() > MAX_RECORD - record.len() {
                    drop(core);
                    shared.fail(SessionError::Protocol);
                    return;
                }
                record.extend_from_slice(&next);
                if freed && core.buffer_waiters {
                    core.buffer_waiters = false;
                    for state in core.streams.values() {
                        lock_stream(state).wake();
                    }
                    shared.open_waiters.notify_waiters();
                }
            }
            (record, goaway)
        };
        if record.is_empty() {
            notified.await;
            continue;
        }
        if let Err(error) = transport.send_record(&record).await {
            shared.fail(SessionError::Transport(Arc::new(error)));
            break;
        }
        if goaway {
            shared.lock().goaway_written = true;
        }
    }
}

#[cfg(test)]
mod chunk_tests {
    use super::{Config, Frame, RecordTransport, Session, Shared, data_chunk_len, decode_frame};
    use std::{collections::VecDeque, io, sync::Arc};

    struct BlockedTransport(tokio::sync::mpsc::Sender<Vec<u8>>);
    impl RecordTransport for BlockedTransport {
        async fn send_record(&self, record: &[u8]) -> io::Result<()> {
            self.0
                .send(record.to_vec())
                .await
                .map_err(|_| io::Error::other("closed"))
        }
        async fn receive_record(&self, _: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }
        async fn close(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn reset_is_queued_when_control_is_full() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let prepared = Session::prepare(Arc::new(BlockedTransport(tx)), Config::default()).unwrap();
        let mut stream = prepared.session.open_stream().unwrap();
        let stream_id = stream.id();
        let opened = rx.recv().await.unwrap();
        let mut remaining = opened.as_slice();
        let mut found_open = false;
        while !remaining.is_empty() {
            let (frame, rest) = decode_frame(remaining).unwrap();
            found_open |= matches!(frame, Frame::Open { stream } if stream == stream_id);
            remaining = rest;
        }
        assert!(found_open);
        let shared = &prepared.session.shared;
        {
            let mut core = shared.lock();
            let limit = shared.control_limit();
            for id in 1..=limit {
                Shared::queue(
                    &mut core,
                    &Frame::Open {
                        stream: id as u64 + 1000,
                    },
                    limit,
                )
                .unwrap();
            }
        }
        stream.reset(42).unwrap();
        let record = rx.recv().await.unwrap();
        let mut remaining = record.as_slice();
        let mut found = false;
        while !remaining.is_empty() {
            let (frame, used) = decode_frame(remaining).unwrap();
            found |= matches!(
                frame,
                Frame::Reset { stream, code: 42 } if stream == stream_id
            );
            remaining = used;
        }
        assert!(found);
    }

    #[test]
    fn service_and_encoding_are_not_split() {
        assert_eq!(data_chunk_len(2, 18, 2), 0);
        assert_eq!(data_chunk_len(2, 19, 2), 2);
        assert_eq!(data_chunk_len(1, 18, 1), 1);
    }

    #[test]
    fn queue_keeps_order_and_reuses_capacity() {
        let mut queue = VecDeque::new();
        let (mut next, mut expected) = (0, 0);
        for round in 0..50 {
            for _ in 0..round % 7 {
                queue.push_back(next);
                next += 1;
            }
            for _ in 0..round % 5 {
                if let Some(value) = queue.pop_front() {
                    assert_eq!(value, expected);
                    expected += 1;
                } else {
                    break;
                }
            }
            assert_eq!(queue.len(), next - expected);
        }
        queue.clear();
        queue.reserve(8);
        let capacity = queue.capacity();
        for _ in 0..100 {
            queue.extend(0..8);
            for expected in 0..8 {
                assert_eq!(queue.pop_front(), Some(expected));
            }
            assert_eq!(queue.capacity(), capacity);
        }
    }
}
