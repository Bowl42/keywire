//! One-shot State client requests.
use super::{
    async_wire, config,
    limits::{self, Limits},
    wire,
};
use crate::{
    connection::Conn,
    connection_stream::Stream,
    identity::Key,
    mux,
    network::{self, Network},
    proto::state::{self, envelope::Body},
};
use std::{future::Future, sync::Arc, time::Duration};

/// Opens a State extension stream to one device.
pub trait Opener: Send + Sync {
    /// Open a stream for a service, optionally negotiating compression.
    fn open(
        &self,
        service: u8,
        compressed: bool,
    ) -> impl Future<Output = Result<Stream, network::Error>> + Send;
}
impl Opener for Conn {
    async fn open(&self, service: u8, compressed: bool) -> Result<Stream, network::Error> {
        self.open_extension_stream(service, compressed).await
    }
}
impl Opener for crate::guest_connection::GuestConn {
    async fn open(&self, service: u8, compressed: bool) -> Result<Stream, network::Error> {
        self.open_extension(service, compressed)
            .await
            .map_err(network::Error::GuestDial)
    }
}
/// An opener that follows a device across connections in a network.
#[derive(Debug, Clone)]
pub struct PeerOpener {
    network: Network,
    key: Key,
}
impl PeerOpener {
    /// Open each request to `key` through the network's current connection.
    pub fn new(network: Network, key: Key) -> Self {
        Self { network, key }
    }
}
impl Opener for PeerOpener {
    async fn open(&self, service: u8, compressed: bool) -> Result<Stream, network::Error> {
        self.network
            .open_extension_stream(self.key, service, compressed)
            .await
    }
}
/// Options for a client. Zero fields take their Go defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Extension service, default 16.
    pub service: u8,
    /// Bounds on received messages.
    pub limits: Limits,
    /// Time allowed to open a request stream, default 10 seconds.
    pub request_timeout: Duration,
}
/// A remote refusal or command rejection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("state {code}: {message}")]
pub struct Refusal {
    /// Machine-readable refusal code.
    pub code: String,
    /// Human-readable explanation.
    pub message: String,
    /// Versions offered in a version refusal.
    pub supported: Vec<u32>,
}
/// Why a caller cancelled a command request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellationReason {
    /// The caller requested cancellation.
    Cancelled,
    /// The caller's deadline elapsed.
    DeadlineExceeded,
}

/// A client request failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid client configuration.
    #[error(transparent)]
    Config(#[from] config::Error),
    /// Invalid protocol limits.
    #[error(transparent)]
    Limits(#[from] limits::Error),
    /// Opening the request stream timed out.
    #[error("state stream open timed out")]
    OpenTimeout,
    /// The caller cancelled the request.
    #[error("state request cancelled")]
    Cancelled,
    /// The caller's request deadline elapsed.
    #[error("state request deadline exceeded")]
    DeadlineExceeded,
    /// Opening the stream failed before any request was sent.
    #[error("state stream open: {0}")]
    Open(#[from] network::Error),
    /// The peer refused the request.
    #[error("state request refused: {0}")]
    Failure(Refusal),
    /// The command handler rejected the request.
    #[error("state command rejected: {0}")]
    Rejected(Refusal),
    /// The exchange was malformed or failed in transit.
    #[error("state exchange: {0}")]
    Exchange(#[from] wire::Error),
    /// The peer's answer broke the protocol.
    #[error("invalid state exchange")]
    InvalidExchange,
    /// The channel's sending side has ended.
    #[error("state channel ended")]
    ChannelEnded,
    /// The caller's bound on collected historical log data was exceeded.
    #[error("state log result exceeds its configured bound")]
    TooLarge,
    /// The command may have committed; read back or resend its identifier.
    #[error("state command outcome unknown: {0}")]
    OutcomeUnknown(Box<Error>),
}
/// Information reported by the remote State.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// First advertised protocol version.
    pub version: u32,
    /// Largest frame accepted by the remote State.
    pub frame_bound: u64,
    /// Epoch of the command outcome history.
    pub outcome_epoch: [u8; 16],
    /// Protocol limits advertised by the remote State.
    pub limits: Limits,
}
/// Known status of a command identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// No outcome is known.
    Unknown,
    /// A command under this identifier is running.
    Pending,
    /// The command committed with this digest.
    Accepted([u8; 32]),
    /// The command was rejected, with this digest and refusal.
    Rejected([u8; 32], Refusal),
}
/// An outcome answer and the epoch of its history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeStatus {
    /// Outcome history epoch.
    pub epoch: [u8; 16],
    /// Current outcome.
    pub outcome: Outcome,
}
/// A State client that opens one stream per request.
#[derive(Debug)]
pub struct Client<O> {
    opener: O,
    service: u8,
    pub(super) limits: Limits,
    pub(super) frame: usize,
    timeout: Duration,
}
#[derive(Debug)]
pub(super) struct Reset(pub(super) Arc<Stream>);
impl Drop for Reset {
    fn drop(&mut self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let stream = self.0.clone();
            handle.spawn(async move {
                let _ = stream.reset(mux::CODE_CANCEL).await;
            });
        }
    }
}
fn cancellation_error(reason: CancellationReason) -> Error {
    match reason {
        CancellationReason::Cancelled => Error::Cancelled,
        CancellationReason::DeadlineExceeded => Error::DeadlineExceeded,
    }
}

fn command_result(body: Body) -> Result<(), Error> {
    match body {
        Body::CommandResult(r) => match r.outcome {
            Some(state::command_result::Outcome::Accepted(_)) => Ok(()),
            Some(state::command_result::Outcome::Rejected(r)) => {
                match refusal(r.code, r.message, vec![]) {
                    Ok(r) => Err(Error::Rejected(r)),
                    Err(e) => Err(Error::OutcomeUnknown(Box::new(e))),
                }
            }
            None => Err(Error::OutcomeUnknown(Box::new(Error::InvalidExchange))),
        },
        _ => Err(Error::OutcomeUnknown(Box::new(Error::InvalidExchange))),
    }
}

impl<O: Opener> Client<O> {
    /// Create a client and validate its frame and timeout limits.
    pub fn new(opener: O, options: Options) -> Result<Self, Error> {
        let service = config::service(options.service)?;
        let timeout = if options.request_timeout.is_zero() {
            Duration::from_secs(10)
        } else {
            options.request_timeout
        };
        if !(Duration::from_secs(1)..=Duration::from_secs(300)).contains(&timeout) {
            return Err(config::Error::Timeout("request").into());
        }
        let limits = options.limits.with_defaults()?;
        let frame = limits::frame_bound(limits, &[])?;
        Ok(Self {
            opener,
            service,
            limits,
            frame,
            timeout,
        })
    }
    pub(super) async fn open(
        &self,
        body: Body,
        compressed: bool,
        command: bool,
    ) -> Result<Reset, Error> {
        let stream = tokio::time::timeout(self.timeout, self.opener.open(self.service, compressed))
            .await
            .map_err(|_| Error::OpenTimeout)??;
        stream.set_write_compression(false);
        let guard = Reset(Arc::new(stream));
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(body),
        };
        if let Err(e) = async_wire::write(guard.0.as_ref(), &env, self.frame).await {
            let err = Error::Exchange(e);
            return Err(if command {
                Error::OutcomeUnknown(Box::new(err))
            } else {
                err
            });
        }
        Ok(guard)
    }
    async fn ask(&self, body: Body, compressed: bool, command: bool) -> Result<Body, Error> {
        let guard = self.open(body, compressed, command).await?;
        let result = async_wire::read(
            guard.0.as_ref(),
            self.frame,
            wire::Counts {
                page_entries: self.limits.page_entries as usize,
                max_collections: self.limits.max_collections as usize,
            },
        )
        .await;
        let result = match result {
            Ok((env, _)) => first(env),
            Err(err) => Err(Error::Exchange(err)),
        };
        if command {
            match result {
                Err(Error::Failure(ref f)) if f.code != "indeterminate" => result,
                Err(err) => Err(Error::OutcomeUnknown(Box::new(err))),
                ok => ok,
            }
        } else {
            result
        }
    }
    /// Subscribe to an owned collection, optionally resuming at a cursor.
    pub async fn subscribe(
        &self,
        collection: &str,
        from: Option<super::follower::Cursor>,
    ) -> Result<Subscription, Error> {
        self.check_input(collection, &[])?;
        let cursor = from.map(|c| state::Cursor {
            epoch: c.epoch.to_vec().into(),
            seq: c.seq,
        });
        let body = Body::Subscribe(state::Subscribe {
            collection: collection.to_owned(),
            cursor,
        });
        let stream = self.open(body, true, false).await?;
        Ok(Subscription {
            stream,
            frame: self.frame,
            limits: self.limits,
            first: true,
        })
    }
    /// Subscribe to a log, optionally resuming or requesting a tail.
    pub async fn subscribe_log(&self, log: &str, from: LogFrom) -> Result<LogSubscription, Error> {
        self.check_input(log, &[])?;
        let request = state::SubscribeLog {
            log: log.to_owned(),
            epoch: from.epoch.map(|e| e.to_vec()).unwrap_or_default().into(),
            offset: from.offset,
            tail: from.tail,
        };
        let stream = self.open(Body::SubscribeLog(request), true, false).await?;
        Ok(LogSubscription {
            stream,
            frame: self.frame,
            limits: self.limits,
            first: true,
        })
    }
    /// Read historical entries before `before`, collecting at most `max_bytes`.
    ///
    /// `limit` is bounded by this client's page-entry limit; the extra byte
    /// bound caps the total retained across all returned pages.
    pub async fn read_log(
        &self,
        log: &str,
        epoch: [u8; 16],
        before: u64,
        limit: u64,
        max_bytes: usize,
    ) -> Result<LogBatch, Error> {
        self.check_input(log, &[])?;
        if limit > self.limits.page_entries {
            return Err(Error::TooLarge);
        }
        let request = state::ReadLog {
            log: log.to_owned(),
            epoch: epoch.to_vec().into(),
            before,
            limit,
        };
        let stream = self.open(Body::ReadLog(request), true, false).await?;
        let mut pages: Vec<Vec<Vec<u8>>> = Vec::new();
        let (mut end, mut total, mut size, mut is_first) = (before, 0u64, 0usize, true);
        while total < limit && (is_first || end > 0) {
            let read = async_wire::read(
                stream.0.as_ref(),
                self.frame,
                wire::Counts {
                    page_entries: self.limits.page_entries as usize,
                    max_collections: self.limits.max_collections as usize,
                },
            )
            .await;
            let env = match read {
                Err(wire::Error::Eof) if !is_first => break,
                Err(err) => return Err(err.into()),
                Ok((env, _)) => env,
            };
            let body = response_body(env, is_first)?;
            let batch = log_batch(body, self.limits)?;
            let n = batch.entries.len() as u64;
            if batch.reset
                || batch.synced
                || batch.epoch != epoch
                || batch.offset > end
                || end - batch.offset != n
                || (n == 0 && !is_first)
                || n > limit - total
            {
                return Err(Error::InvalidExchange);
            }
            if n == 0 {
                break;
            }
            for entry in &batch.entries {
                size = size.checked_add(entry.len()).ok_or(Error::TooLarge)?;
                if size > max_bytes {
                    return Err(Error::TooLarge);
                }
            }
            end = batch.offset;
            total += n;
            pages.push(batch.entries);
            is_first = false;
        }
        let mut entries = Vec::with_capacity(total as usize);
        for page in pages.into_iter().rev() {
            entries.extend(page);
        }
        Ok(LogBatch {
            reset: false,
            synced: false,
            epoch,
            offset: end,
            entries,
        })
    }
    /// Open a bidirectional channel and wait for its acknowledgement.
    pub async fn open_channel(&self, name: &str, payload: &[u8]) -> Result<Channel, Error> {
        self.check_input(name, payload)?;
        let request = state::OpenChannel {
            name: name.to_owned(),
            payload: payload.to_vec().into(),
        };
        let stream = self.open(Body::OpenChannel(request), true, false).await?;
        let (answer, _) = async_wire::read(
            stream.0.as_ref(),
            self.frame,
            wire::Counts {
                page_entries: self.limits.page_entries as usize,
                max_collections: self.limits.max_collections as usize,
            },
        )
        .await?;
        if !matches!(first(answer)?, Body::ChannelOpened(_)) {
            return Err(Error::InvalidExchange);
        }
        let (messages, incoming) = tokio::sync::mpsc::channel(1);
        let (ended, status) = tokio::sync::watch::channel(None);
        tokio::spawn(read_channel(
            stream.0.clone(),
            self.frame,
            self.limits,
            messages,
            ended,
        ));
        Ok(Channel {
            stream,
            frame: self.frame,
            limits: self.limits,
            incoming: tokio::sync::Mutex::new(incoming),
            write: tokio::sync::Mutex::new(false),
            status,
        })
    }
    /// Query a named source.
    pub async fn query(&self, name: &str, args: &[u8]) -> Result<Vec<u8>, Error> {
        self.check_input(name, args)?;
        let body = Body::Query(state::Query {
            name: name.to_owned(),
            args: args.to_vec().into(),
        });
        match self.ask(body, true, false).await? {
            Body::QueryResult(r) if r.data.len() <= self.limits.max_query_result as usize => {
                Ok(r.data.to_vec())
            }
            _ => Err(Error::InvalidExchange),
        }
    }
    /// Submit an idempotent command. An unknown outcome must be read back or resent.
    pub async fn command(&self, id: [u8; 16], name: &str, payload: &[u8]) -> Result<(), Error> {
        self.check_input(name, payload)?;
        let body = Body::Command(state::Command {
            id: id.to_vec().into(),
            name: name.to_owned(),
            payload: payload.to_vec().into(),
        });
        let body = self.ask(body, false, true).await?;
        command_result(body)
    }

    /// Submit a command while observing explicit caller cancellation.
    ///
    /// Cancellation before a stream opens is returned directly. Once sending
    /// begins, cancellation returns [`Error::OutcomeUnknown`], because the
    /// peer may have received and committed the command. The caller can read
    /// back or resend the same identifier.
    pub async fn command_with_cancellation<F>(
        &self,
        id: [u8; 16],
        name: &str,
        payload: &[u8],
        cancellation: F,
    ) -> Result<(), Error>
    where
        F: Future<Output = CancellationReason>,
    {
        self.check_input(name, payload)?;
        tokio::pin!(cancellation);
        let stream = tokio::select! {
            biased;
            reason = &mut cancellation => return Err(cancellation_error(reason)),
            result = tokio::time::timeout(self.timeout, self.opener.open(self.service, false)) => {
                result.map_err(|_| Error::OpenTimeout)??
            }
        };
        stream.set_write_compression(false);
        let guard = Reset(Arc::new(stream));
        let body = Body::Command(state::Command {
            id: id.to_vec().into(),
            name: name.to_owned(),
            payload: payload.to_vec().into(),
        });
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(body),
        };
        tokio::select! {
            biased;
            reason = &mut cancellation => return Err(cancellation_error(reason)),
            () = std::future::ready(()) => {}
        }
        tokio::select! {
            biased;
            reason = &mut cancellation => return Err(Error::OutcomeUnknown(Box::new(cancellation_error(reason)))),
            result = async_wire::write(guard.0.as_ref(), &env, self.frame) => {
                result.map_err(|error| Error::OutcomeUnknown(Box::new(Error::Exchange(error))))?;
            }
        }
        let result = tokio::select! {
            biased;
            reason = &mut cancellation => return Err(Error::OutcomeUnknown(Box::new(cancellation_error(reason)))),
            result = async_wire::read(guard.0.as_ref(), self.frame, wire::Counts {
                page_entries: self.limits.page_entries as usize,
                max_collections: self.limits.max_collections as usize,
            }) => result.map_err(Error::Exchange).and_then(|(env, _)| first(env)),
        };
        let body = match result {
            Err(Error::Failure(ref failure)) if failure.code != "indeterminate" => {
                return result.map(|_| ());
            }
            Err(error) => return Err(Error::OutcomeUnknown(Box::new(error))),
            Ok(body) => body,
        };
        command_result(body)
    }

    pub(super) fn check_input(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        if name.len() > self.frame || bytes.len() > self.frame - name.len() {
            return Err(wire::Error::Frame.into());
        }
        Ok(())
    }
    /// Read the recorded outcome of a command identifier.
    pub async fn outcome(&self, id: [u8; 16]) -> Result<OutcomeStatus, Error> {
        let body = Body::ReadOutcome(state::ReadOutcome {
            id: id.to_vec().into(),
        });
        let Body::OutcomeResult(r) = self.ask(body, false, false).await? else {
            return Err(Error::InvalidExchange);
        };
        parse_outcome(r)
    }
    /// Ask the remote State for its version and limits.
    pub async fn info(&self) -> Result<Info, Error> {
        let Body::InfoResult(r) = self
            .ask(Body::Info(state::InfoRequest {}), false, false)
            .await?
        else {
            return Err(Error::InvalidExchange);
        };
        let epoch = r
            .outcome_epoch
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidExchange)?;
        let version = *r.versions.first().ok_or(Error::InvalidExchange)?;
        if r.frame_bound > self.frame as u64 {
            return Err(Error::InvalidExchange);
        }
        let limits = Limits {
            outcome_age: Duration::from_millis(r.outcome_age_ms),
            max_outcomes: r.max_outcomes,
            max_name: r.max_name,
            max_value: r.max_value,
            max_payload: r.max_payload,
            page_entries: r.page_entries,
            page_bytes: r.page_bytes,
            max_query_args: r.max_query_args,
            max_query_result: r.max_query_result,
            max_channel_message: r.max_channel_message,
            max_blob: r.max_blob,
            chunk_size: r.chunk_size,
            ..Limits::default()
        };
        Ok(Info {
            version,
            frame_bound: r.frame_bound,
            outcome_epoch: epoch,
            limits,
        })
    }
}
/// A bidirectional State channel. Dropping it resets the stream.
#[derive(Debug)]
pub struct Channel {
    stream: Reset,
    frame: usize,
    limits: Limits,
    incoming: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    write: tokio::sync::Mutex<bool>,
    status: tokio::sync::watch::Receiver<Option<ChannelEnd>>,
}
#[derive(Debug, Clone)]
enum ChannelEnd {
    Eof,
    Failure(Refusal),
    Invalid,
    Io(std::io::ErrorKind, String),
}
impl ChannelEnd {
    fn error(&self) -> Option<Error> {
        match self {
            Self::Eof => None,
            Self::Failure(f) => Some(Error::Failure(f.clone())),
            Self::Invalid => Some(Error::InvalidExchange),
            Self::Io(kind, message) => Some(Error::Exchange(wire::Error::Io(std::io::Error::new(
                *kind,
                message.clone(),
            )))),
        }
    }
}
async fn read_channel(
    stream: Arc<Stream>,
    frame: usize,
    limits: Limits,
    messages: tokio::sync::mpsc::Sender<Vec<u8>>,
    ended: tokio::sync::watch::Sender<Option<ChannelEnd>>,
) {
    let counts = wire::Counts {
        page_entries: limits.page_entries as usize,
        max_collections: limits.max_collections as usize,
    };
    let end = loop {
        let permit = match messages.reserve().await {
            Ok(permit) => permit,
            Err(_) => return,
        };
        let response = async_wire::read(stream.as_ref(), frame, counts).await;
        let env = match response {
            Ok((env, _)) => env,
            Err(wire::Error::Eof) => break ChannelEnd::Eof,
            Err(wire::Error::Io(err)) => break ChannelEnd::Io(err.kind(), err.to_string()),
            Err(_) => {
                let _ = stream.reset(mux::CODE_CANCEL).await;
                break ChannelEnd::Invalid;
            }
        };
        match response_body(env, false) {
            Ok(Body::ChannelMessage(m)) if m.data.len() as u64 <= limits.max_channel_message => {
                permit.send(m.data.to_vec())
            }
            Err(Error::Failure(f)) => break ChannelEnd::Failure(f),
            _ => {
                let _ = stream.reset(mux::CODE_CANCEL).await;
                break ChannelEnd::Invalid;
            }
        }
    };
    ended.send_replace(Some(end));
}
impl Channel {
    /// Send one message. Cancelling a pending send resets the stream with code 1.
    pub async fn send(&self, data: &[u8]) -> Result<(), Error> {
        if data.len() as u64 > self.limits.max_channel_message {
            return Err(Error::TooLarge);
        }
        let mut cancel = CancelChannelSend(Some(self.stream.0.clone()));
        let closed = self.write.lock().await;
        if *closed {
            cancel.0 = None;
            return Err(Error::ChannelEnded);
        }
        if let Some(end) = self.status.borrow().as_ref() {
            cancel.0 = None;
            return Err(end.error().unwrap_or(Error::ChannelEnded));
        }
        let env = state::Envelope {
            version: 0,
            body: Some(Body::ChannelMessage(state::ChannelMessage {
                data: data.to_vec().into(),
            })),
        };
        let result = async_wire::write(self.stream.0.as_ref(), &env, self.frame).await;
        cancel.0 = None;
        result.map_err(Error::Exchange)
    }
    /// Receive a message, or `None` after a clean end of the peer's side.
    /// Cancelling a receive leaves the channel open.
    pub async fn recv(&self) -> Result<Option<Vec<u8>>, Error> {
        let mut incoming = self.incoming.lock().await;
        let mut status = self.status.clone();
        loop {
            if let Ok(message) = incoming.try_recv() {
                return Ok(Some(message));
            }
            if let Some(end) = status.borrow_and_update().as_ref() {
                return match end.error() {
                    Some(error) => Err(error),
                    None => Ok(None),
                };
            }
            tokio::select! {
                message = incoming.recv() => {
                    if let Some(message) = message { return Ok(Some(message)); }
                    if let Some(end) = status.borrow().as_ref() { return match end.error() { Some(error) => Err(error), None => Ok(None) }; }
                    return Err(Error::ChannelEnded);
                }
                result = status.changed() => {
                    if result.is_err() { return Err(Error::ChannelEnded); }
                }
            }
        }
    }
    /// Close the sending side. Receiving may continue.
    pub async fn close(&self) -> Result<(), Error> {
        let mut closed = self.write.lock().await;
        if *closed {
            return Ok(());
        }
        *closed = true;
        self.stream
            .0
            .close_write()
            .await
            .map_err(|e| Error::Exchange(wire::Error::Io(std::io::Error::other(e))))
    }
}
struct CancelChannelSend(Option<Arc<Stream>>);
impl Drop for CancelChannelSend {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = stream.reset(mux::CODE_REFUSED).await;
            });
        }
    }
}
/// Starting position for a log subscription.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogFrom {
    /// History epoch, if resuming.
    pub epoch: Option<[u8; 16]>,
    /// Offset in that epoch.
    pub offset: u64,
    /// Maximum number of recent entries when starting or resetting.
    pub tail: u64,
}
/// Consecutive log entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogBatch {
    /// Prior entries no longer continue this history.
    pub reset: bool,
    /// This subscription batch reaches the head.
    pub synced: bool,
    /// Log history epoch.
    pub epoch: [u8; 16],
    /// Offset of the first entry.
    pub offset: u64,
    /// Entries in log order.
    pub entries: Vec<Vec<u8>>,
}
/// An open log subscription. Dropping it resets the stream.
#[derive(Debug)]
pub struct LogSubscription {
    stream: Reset,
    frame: usize,
    limits: Limits,
    first: bool,
}
impl LogSubscription {
    /// Receive and validate the next batch.
    pub async fn next(&mut self) -> Result<LogBatch, Error> {
        let mut cancel = CancelRead(Some(self.stream.0.clone()));
        let result = async_wire::read(
            self.stream.0.as_ref(),
            self.frame,
            wire::Counts {
                page_entries: self.limits.page_entries as usize,
                max_collections: self.limits.max_collections as usize,
            },
        )
        .await;
        cancel.0 = None;
        let (env, _) = result?;
        let body = response_body(env, self.first)?;
        self.first = false;
        log_batch(body, self.limits)
    }
    /// Close the subscription.
    pub async fn close(self) -> Result<(), Error> {
        self.stream
            .0
            .close()
            .await
            .map_err(|e| Error::Exchange(wire::Error::Io(std::io::Error::other(e))))
    }
}
pub(super) fn response_body(env: state::Envelope, first_message: bool) -> Result<Body, Error> {
    if first_message {
        return first(env);
    }
    if env.version != 0 {
        return Err(Error::InvalidExchange);
    }
    match env.body.ok_or(Error::InvalidExchange)? {
        Body::Failure(f) => Err(Error::Failure(Refusal {
            code: f.code,
            message: f.message,
            supported: vec![],
        })),
        body => Ok(body),
    }
}
fn log_batch(body: Body, limits: Limits) -> Result<LogBatch, Error> {
    let Body::Log(log) = body else {
        return Err(Error::InvalidExchange);
    };
    let epoch = log
        .epoch
        .as_ref()
        .try_into()
        .map_err(|_| Error::InvalidExchange)?;
    if log
        .entries
        .iter()
        .any(|entry| entry.len() as u64 > limits.max_value)
    {
        return Err(Error::InvalidExchange);
    }
    Ok(LogBatch {
        reset: log.reset,
        synced: log.synced,
        epoch,
        offset: log.offset,
        entries: log.entries.into_iter().map(|e| e.to_vec()).collect(),
    })
}
/// A live collection subscription. Dropping it resets the stream.
#[derive(Debug)]
pub struct Subscription {
    stream: Reset,
    frame: usize,
    limits: Limits,
    first: bool,
}
impl Subscription {
    /// Read and validate the next row batch.
    pub async fn next(&mut self) -> Result<super::follower::Batch, Error> {
        let mut cancel = CancelRead(Some(self.stream.0.clone()));
        let result = async_wire::read(
            self.stream.0.as_ref(),
            self.frame,
            wire::Counts {
                page_entries: self.limits.page_entries as usize,
                max_collections: self.limits.max_collections as usize,
            },
        )
        .await;
        cancel.0 = None;
        let (env, _) = result?;
        let body = if self.first {
            self.first = false;
            first(env)?
        } else {
            if env.version != 0 {
                return Err(Error::InvalidExchange);
            }
            match env.body.ok_or(Error::InvalidExchange)? {
                Body::Failure(f) => {
                    return Err(Error::Failure(Refusal {
                        code: f.code,
                        message: f.message,
                        supported: vec![],
                    }));
                }
                other => other,
            }
        };
        let Body::Rows(rows) = body else {
            return Err(Error::InvalidExchange);
        };
        let cursor = rows.cursor.ok_or(Error::InvalidExchange)?;
        let epoch = cursor
            .epoch
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidExchange)?;
        let mut result = Vec::with_capacity(rows.rows.len());
        for row in rows.rows {
            if !super::shared::valid_name(&row.id, self.limits.max_name as usize)
                || row.data.len() as u64 > self.limits.max_value
                || (row.deleted && !row.data.is_empty())
            {
                return Err(Error::InvalidExchange);
            }
            result.push(super::store::Row {
                id: row.id,
                version: row.version,
                data: row.data.to_vec(),
                deleted: row.deleted,
                ..Default::default()
            });
        }
        Ok(super::follower::Batch {
            reset: rows.reset,
            synced: rows.synced,
            more: rows.more,
            cursor: super::follower::Cursor {
                epoch,
                seq: cursor.seq,
            },
            rows: result,
        })
    }
    /// Close the subscription stream.
    pub async fn close(self) -> Result<(), Error> {
        self.stream
            .0
            .close()
            .await
            .map_err(|e| Error::Exchange(wire::Error::Io(std::io::Error::other(e))))
    }
}
struct CancelRead(Option<Arc<Stream>>);
impl Drop for CancelRead {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = stream.reset(mux::CODE_CANCEL).await;
            });
        }
    }
}
fn refusal(code: String, message: String, supported: Vec<u32>) -> Result<Refusal, Error> {
    if !wire::valid_code(&code) || !wire::valid_message(&message) {
        return Err(Error::InvalidExchange);
    }
    Ok(Refusal {
        code,
        message,
        supported,
    })
}
pub(super) fn first(env: state::Envelope) -> Result<Body, Error> {
    let body = env.body.ok_or(Error::InvalidExchange)?;
    if let Body::Failure(f) = body {
        if env.version != wire::VERSION && !(env.version != 0 && f.code == "version") {
            return Err(Error::InvalidExchange);
        }
        let supported = if env.version == wire::VERSION {
            vec![]
        } else {
            f.supported
        };
        return Err(Error::Failure(refusal(f.code, f.message, supported)?));
    }
    if env.version != wire::VERSION {
        return Err(Error::InvalidExchange);
    }
    Ok(body)
}
fn parse_outcome(r: state::OutcomeResult) -> Result<OutcomeStatus, Error> {
    let epoch = r
        .outcome_epoch
        .as_ref()
        .try_into()
        .map_err(|_| Error::InvalidExchange)?;
    let digest = || {
        r.digest
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidExchange)
    };
    let outcome = match r.outcome {
        Some(state::outcome_result::Outcome::Accepted(_)) => Outcome::Accepted(digest()?),
        Some(state::outcome_result::Outcome::Rejected(rej)) => {
            Outcome::Rejected(digest()?, refusal(rej.code, rej.message, vec![])?)
        }
        Some(state::outcome_result::Outcome::Pending(_)) if r.digest.is_empty() => Outcome::Pending,
        Some(state::outcome_result::Outcome::Unknown(_)) if r.digest.is_empty() => Outcome::Unknown,
        _ => return Err(Error::InvalidExchange),
    };
    Ok(OutcomeStatus { epoch, outcome })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checks_failure_version_and_syntax() {
        let f = |version, code: &str| state::Envelope {
            version,
            body: Some(Body::Failure(state::Failure {
                code: code.into(),
                message: "no".into(),
                supported: vec![1],
            })),
        };
        assert!(matches!(first(f(2, "version")), Err(Error::Failure(r)) if r.supported == [1]));
        assert!(matches!(
            first(f(2, "forbidden")),
            Err(Error::InvalidExchange)
        ));
        assert!(matches!(first(f(1, "BAD")), Err(Error::InvalidExchange)));
        assert!(
            matches!(first(f(1, "forbidden")), Err(Error::Failure(r)) if r.supported.is_empty())
        );
    }
    #[test]
    fn validates_outcome_epoch_digest_and_rejection() {
        let mut r = state::OutcomeResult {
            outcome_epoch: vec![1; 16].into(),
            digest: vec![2; 32].into(),
            outcome: Some(state::outcome_result::Outcome::Accepted(state::Accepted {})),
        };
        assert_eq!(
            parse_outcome(r.clone()).unwrap().outcome,
            Outcome::Accepted([2; 32])
        );
        r.outcome = Some(state::outcome_result::Outcome::Pending(
            state::OutcomePending {},
        ));
        assert!(matches!(
            parse_outcome(r.clone()),
            Err(Error::InvalidExchange)
        ));
        r.digest = Default::default();
        assert_eq!(parse_outcome(r.clone()).unwrap().outcome, Outcome::Pending);
        r.outcome_epoch = vec![0; 15].into();
        assert!(matches!(parse_outcome(r), Err(Error::InvalidExchange)));
    }
}
