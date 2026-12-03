//! Bounded bidirectional channel routes.
use super::*;
use crate::state::async_wire::Head;
use std::{collections::BTreeMap, time::Duration};
use tokio::sync::{mpsc, watch};

type HandlerFuture = Pin<Box<dyn Future<Output = Result<(), ChannelHandlerError>> + Send>>;
type Handler =
    Arc<dyn Fn(QueryContext, Peer, Vec<u8>, ServerChannel) -> HandlerFuture + Send + Sync>;
#[derive(Clone)]
struct Route {
    handler: Handler,
    admit: Option<Admitter>,
    limits: RequestLimits,
}
#[derive(Default)]
pub(super) struct Config {
    pub(super) frozen: bool,
    pub(super) routes: Option<Arc<ChannelRoutes>>,
}
/// A channel handler's application refusal or internal error.
#[derive(Debug, thiserror::Error)]
pub enum ChannelHandlerError {
    /// Refuse with a protocol code and message.
    #[error("channel rejected: {code}: {message}")]
    Rejected {
        /// Machine-readable refusal code.
        code: String,
        /// Human-readable explanation.
        message: String,
    },
    /// An application operation failed.
    #[error("channel handler failed")]
    Internal,
}
/// A channel operation failure.
#[derive(Debug, thiserror::Error)]
pub enum ChannelError {
    /// A message exceeds the configured limit.
    #[error("channel message too large")]
    TooLarge,
    /// The peer or handler closed the channel.
    #[error("channel ended")]
    Closed,
    /// The request context was cancelled or its deadline expired.
    #[error("channel cancelled")]
    Cancelled,
    /// Authorization was withdrawn.
    #[error("channel forbidden")]
    Forbidden,
    /// The peer broke the channel protocol.
    #[error("invalid channel message")]
    Invalid,
    /// The underlying stream failed.
    #[error("channel transport failed")]
    Transport,
}
/// Registered channel handlers, with per-connection admission limits.
pub struct ChannelRoutes {
    pub(super) limits: Limits,
    pub(super) request_timeout: Duration,
    routes: Mutex<Table<Route>>,
    counts: Arc<Counts>,
}
struct Counts {
    max_names: usize,
    per_conn: usize,
    entries: Mutex<BTreeMap<[u8; 32], usize>>,
}
struct Slot {
    owner: Arc<Counts>,
    key: [u8; 32],
}
impl Drop for Slot {
    fn drop(&mut self) {
        let mut entries = self.owner.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = entries.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                entries.remove(&self.key);
            }
        }
    }
}
impl Counts {
    fn acquire(self: &Arc<Self>, key: [u8; 32]) -> Option<Slot> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = entries.get_mut(&key) {
            if *count >= self.per_conn {
                return None;
            }
            *count += 1;
        } else {
            if entries.len() >= self.max_names {
                return None;
            }
            entries.insert(key, 1);
        }
        Some(Slot {
            owner: self.clone(),
            key,
        })
    }
}
impl std::fmt::Debug for ChannelRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelRoutes")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
impl ChannelRoutes {
    /// Create bounded channel registrations.
    pub fn new(
        limits: Limits,
        request_timeout: Duration,
        max_routes: usize,
    ) -> Result<Arc<Self>, Error> {
        let limits = limits.with_defaults()?;
        let timeouts = Timeouts {
            request: request_timeout,
            ..Default::default()
        }
        .with_defaults()?;
        Ok(Arc::new(Self {
            limits,
            request_timeout: timeouts.request,
            routes: Mutex::new(Table::new(limits.max_name as usize, max_routes, false)?),
            counts: Arc::new(Counts {
                max_names: (limits.commanding
                    + limits.querying
                    + limits.reading
                    + limits.authorize_queue) as usize,
                per_conn: limits.channels_per_conn as usize,
                entries: Mutex::new(BTreeMap::new()),
            }),
        }))
    }
    /// Register a channel handler.
    pub fn handle<F, Fut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
    ) -> Result<(), Error>
    where
        F: Fn(QueryContext, Peer, Vec<u8>, ServerChannel) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ChannelHandlerError>> + Send + 'static,
    {
        self.insert(
            name,
            access,
            options,
            Arc::new(move |ctx, peer, payload, channel| {
                Box::pin(handler(ctx, peer, payload, channel))
            }),
            None,
        )
    }
    /// Register a channel handler with admission before reading the payload.
    pub fn handle_with_admission<F, Fut, A, AdmitFut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
        admit: A,
    ) -> Result<(), Error>
    where
        F: Fn(QueryContext, Peer, Vec<u8>, ServerChannel) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), ChannelHandlerError>> + Send + 'static,
        A: Fn(QueryContext, Peer, String, usize) -> AdmitFut + Send + Sync + 'static,
        AdmitFut: Future<Output = Admission> + Send + 'static,
    {
        self.insert(
            name,
            access,
            options,
            Arc::new(move |ctx, peer, payload, channel| {
                Box::pin(handler(ctx, peer, payload, channel))
            }),
            Some(Arc::new(move |ctx, peer, name, size| {
                Box::pin(admit(ctx, peer, name, size))
            })),
        )
    }
    fn insert(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: Handler,
        admit: Option<Admitter>,
    ) -> Result<(), Error> {
        let limits =
            options.validate(self.limits.max_payload as usize, self.request_timeout, true)?;
        self.routes.lock().map_err(|_| Error::Poisoned)?.insert(
            name,
            access,
            Route {
                handler,
                admit,
                limits,
            },
        )?;
        Ok(())
    }
    pub(super) fn freeze(&self) -> bool {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .freeze()
    }
    pub(super) async fn serve(
        &self,
        server: &QueryServer,
        conn: Conn,
        stream: Arc<Stream>,
        head: Head<'_, Stream>,
        peer: Peer,
        access: Access,
    ) {
        let route = {
            self.routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&head.name)
                .map(|r| (r.access, r.handler.clone()))
        };
        let Some((allowed, route)) = route else {
            if access == Access::GUESTS {
                server
                    .fail(
                        stream.as_ref(),
                        "forbidden",
                        "this peer may not make this request",
                        vec![],
                    )
                    .await;
                return;
            }
            server
                .fail(
                    stream.as_ref(),
                    "not_found",
                    &format!("no channel named {}", head.name),
                    vec![],
                )
                .await;
            return;
        };
        if !allowed.contains(access) {
            server
                .fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
            return;
        }
        let Some(slot) = self.counts.acquire(conn.handshake_hash()) else {
            server
                .fail(
                    stream.as_ref(),
                    "busy",
                    "the Node is serving as many of these as it can; try again",
                    vec![],
                )
                .await;
            return;
        };
        let Some(guard) = server.guards.begin(
            conn,
            stream.clone(),
            peer.clone(),
            allowed,
            head.name.clone(),
            Kind::OpenChannel,
        ) else {
            server
                .fail(
                    stream.as_ref(),
                    "busy",
                    "the Node is serving as many of these as it can; try again",
                    vec![],
                )
                .await;
            return;
        };
        let guard = Arc::new(guard);
        if !guard.check().await {
            server
                .fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
            return;
        }
        if head.payload > route.limits.max_payload {
            server
                .guarded_fail(
                    &guard,
                    stream.as_ref(),
                    "too_large",
                    "the payload is too large for this request",
                    vec![],
                )
                .await;
            return;
        }
        let (cancel, cancellation) = watch::channel(false);
        let mut admission = if let Some(admit) = &route.admit {
            let Ok(permit) = server.admitting.clone().try_acquire_owned() else {
                server
                    .guarded_fail(
                        &guard,
                        stream.as_ref(),
                        "busy",
                        "the Node is serving as many of these as it can; try again",
                        vec![],
                    )
                    .await;
                return;
            };
            let context = QueryContext {
                cancelled: cancellation.clone(),
                deadline: None,
            };
            let admit = admit.clone();
            let admit_peer = peer.clone();
            let name = head.name.clone();
            let size = head.payload;
            let tracked_work = track_work();
            let mut task = tokio::spawn(async move {
                let _tracked_work = tracked_work;
                let _permit = permit;
                admit(context, admit_peer, name, size).await
            });
            let mut decision = tokio::select! {
                result = &mut task => match result { Ok(value) => value, Err(_) => { server.guarded_fail(&guard, stream.as_ref(), "internal", "the request failed", vec![]).await; return; } },
                _ = stream.ended() => { cancel.send_replace(true); return; },
                _ = guard.denied() => { cancel.send_replace(true); server.fail(stream.as_ref(), "forbidden", "this peer may not make this request", vec![]).await; return; },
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
                        server
                            .guarded_fail(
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
                        server
                            .guarded_fail(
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
            _ = stream.ended() => { cancel.send_replace(true); return; },
            _ = guard.denied() => { cancel.send_replace(true); drop(admission.take()); server.fail(stream.as_ref(), "forbidden", "this peer may not make this request", vec![]).await; return; },
        };
        let env = match read {
            Ok(Ok(env)) => env,
            Err(_) if due.is_some_and(|d| Instant::now() >= d) => {
                drop(admission.take());
                server
                    .guarded_fail(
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
        let Some(Body::OpenChannel(request)) = env.body else {
            let _ = stream.reset(0).await;
            return;
        };
        let opened = if let Some(due) = due {
            match tokio::time::timeout_at(due, guard.begin_write()).await {
                Ok(opened) => opened,
                Err(_) => {
                    drop(admission.take());
                    server
                        .guarded_fail(
                            &guard,
                            stream.as_ref(),
                            "timeout",
                            "the request took too long",
                            vec![],
                        )
                        .await;
                    return;
                }
            }
        } else {
            guard.begin_write().await
        };
        let Some(write) = opened else {
            server
                .fail(
                    stream.as_ref(),
                    "forbidden",
                    "this peer may not make this request",
                    vec![],
                )
                .await;
            return;
        };
        let response = state::Envelope {
            version: wire::VERSION,
            body: Some(Body::ChannelOpened(state::ChannelOpened {})),
        };
        let sent = if let Some(due) = due {
            matches!(
                tokio::time::timeout_at(
                    due,
                    async_wire::write(stream.as_ref(), &response, server.frame())
                )
                .await,
                Ok(Ok(()))
            )
        } else {
            async_wire::write(stream.as_ref(), &response, server.frame())
                .await
                .is_ok()
        };
        drop(write);
        if !sent {
            let _ = stream.reset(1).await;
            return;
        }
        if due.is_some_and(|d| Instant::now() >= d) {
            channel_failure(
                server,
                &guard,
                stream.as_ref(),
                "timeout",
                "the request took too long",
            )
            .await;
            return;
        }
        stream.set_write_compression(route.limits.compressed);
        let (tx, rx) = mpsc::channel(1);
        let (end_tx, end_rx) = watch::channel(End::Open);
        let context = QueryContext {
            cancelled: cancellation,
            deadline: due,
        };
        let channel = ServerChannel {
            inner: Arc::new(Shared {
                stream: stream.clone(),
                frame: server.frame(),
                limits: self.limits,
                guard: guard.clone(),
                context: context.clone(),
                send: tokio::sync::Mutex::new(false),
                input: tokio::sync::Mutex::new(Input {
                    receiver: rx,
                    end: end_rx,
                    held: None,
                }),
            }),
        };
        let input_stream = stream.clone();
        let input_cancel = cancel.clone();
        let limits = self.limits;
        let frame = server.frame();
        let reader = Monitor(tokio::spawn(async move {
            read_channel(input_stream, frame, limits, tx, end_tx).await;
            input_cancel.send_replace(true);
        }));
        let handler = route.handler.clone();
        let handler_channel = channel.clone();
        let handler_context = context.clone();
        let handler_admission = admission.clone();
        let handler_slot = Arc::new(slot);
        let serving_slot = handler_slot.clone();
        let tracked_work = track_work();
        let mut task = tokio::spawn(async move {
            let _tracked_work = tracked_work;
            let _slot = handler_slot;
            let _admission = handler_admission;
            handler(
                handler_context,
                peer,
                request.payload.to_vec(),
                handler_channel,
            )
            .await
        });
        let result = tokio::select! {
            result = &mut task => result,
            _ = stream.ended() => {
                cancel.send_replace(true);
                if guard.refused() {
                    observe_refusal("forbidden", "this peer may not make this request");
                } else if due.is_some_and(|deadline| Instant::now() >= deadline) {
                    observe_timeout("the request took too long");
                }
                return;
            },
            _ = guard.denied() => {
                cancel.send_replace(true);
                match task.await { Ok(_) | Err(_) => {} }
                if due.is_some() {
                    let drained = tokio::select! {
                        biased;
                        result = stream.drain() => result.is_ok(),
                        _ = guard.denied() => false,
                    };
                    if !drained {
                        observe_refusal("forbidden", "this peer may not make this request");
                        let _ = stream.reset(1).await;
                        return;
                    }
                }
                raw_failure(server, stream.as_ref(), "forbidden", "this peer may not make this request").await;
                return;
            },
        };
        let peer_cancelled = *cancel.borrow();
        cancel.send_replace(true);
        reader.0.abort();
        if let Some(due) = due {
            let drained = tokio::select! {
                result = tokio::time::timeout_at(due, stream.drain()) => {
                    if result.is_err() || (matches!(result, Ok(Err(_))) && Instant::now() >= due) {
                        observe_timeout("the request took too long");
                    }
                    matches!(result, Ok(Ok(())))
                },
                _ = guard.denied() => { observe_refusal("forbidden", "this peer may not make this request"); false },
                _ = stream.ended() => false,
            };
            if !drained {
                let _ = stream.reset(1).await;
                return;
            }
        }
        drop(serving_slot);
        // The handler and any deadline-bound drain have ended. The Go
        // serving call releases admission before its final guarded reply.
        drop(admission.take());
        let closed = *channel.inner.send.lock().await;
        let checked = if let Some(deadline) = due {
            match tokio::time::timeout_at(deadline, guard.check()).await {
                Ok(checked) => checked,
                Err(_) => {
                    drop(admission.take());
                    guard.check().await
                }
            }
        } else {
            guard.check().await
        };
        if !checked {
            raw_failure(
                server,
                stream.as_ref(),
                "forbidden",
                "this peer may not make this request",
            )
            .await;
            return;
        }
        if due.is_some_and(|d| Instant::now() >= d) {
            if !closed {
                channel_failure(
                    server,
                    &guard,
                    stream.as_ref(),
                    "timeout",
                    "the request took too long",
                )
                .await;
            } else {
                let _ = stream.close().await;
            }
            return;
        }
        match result {
            Ok(Ok(())) => {
                let _ = stream.close().await;
            }
            Ok(Err(ChannelHandlerError::Rejected { code, message }))
                if !closed && wire::valid_code(&code) && wire::valid_message(&message) =>
            {
                channel_failure(server, &guard, stream.as_ref(), &code, &message).await
            }
            Ok(Err(ChannelHandlerError::Rejected { .. })) if closed => {
                let _ = stream.close().await;
            }
            _ if closed || peer_cancelled => {
                let _ = stream.close().await;
            }
            _ => {
                channel_failure(
                    server,
                    &guard,
                    stream.as_ref(),
                    "internal",
                    "the request failed",
                )
                .await
            }
        }
    }
}
/// The server side of an authorized bidirectional channel.
#[derive(Clone)]
pub struct ServerChannel {
    inner: Arc<Shared>,
}
impl std::fmt::Debug for ServerChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerChannel").finish_non_exhaustive()
    }
}
struct Shared {
    stream: Arc<Stream>,
    frame: usize,
    limits: Limits,
    guard: Arc<Lease>,
    context: QueryContext,
    send: tokio::sync::Mutex<bool>,
    input: tokio::sync::Mutex<Input>,
}
struct Input {
    receiver: mpsc::Receiver<Vec<u8>>,
    end: watch::Receiver<End>,
    held: Option<Vec<u8>>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Open,
    Eof,
    Invalid,
    Transport,
}
impl ServerChannel {
    /// Send one bounded message. Cancelling a blocked send resets the stream.
    pub async fn send(&self, data: &[u8]) -> Result<(), ChannelError> {
        if data.len() as u64 > self.inner.limits.max_channel_message {
            return Err(ChannelError::TooLarge);
        }
        if self.inner.context.is_cancelled() {
            return Err(if self.inner.guard.refused() {
                ChannelError::Forbidden
            } else {
                ChannelError::Cancelled
            });
        }
        let mut reset = ResetOnDrop(Some(self.inner.stream.clone()));
        let result = self.send_inner(data).await;
        reset.0 = None;
        result
    }
    async fn send_inner(&self, data: &[u8]) -> Result<(), ChannelError> {
        let mut context = self.inner.context.clone();
        let closed = tokio::select! {
            lock = self.inner.send.lock() => lock,
            _ = context.cancelled() => return Err(self.cancelled_before_write().await),
        };
        if *closed {
            return Err(ChannelError::Closed);
        }
        let write = tokio::select! {
            write = self.inner.guard.begin_write() => write,
            _ = context.cancelled() => return Err(self.cancelled_before_write().await),
        };
        let Some(_write) = write else {
            return Err(ChannelError::Forbidden);
        };
        let env = state::Envelope {
            version: 0,
            body: Some(Body::ChannelMessage(state::ChannelMessage {
                data: data.to_vec().into(),
            })),
        };
        tokio::select! {
            result = async_wire::write(self.inner.stream.as_ref(), &env, self.inner.frame) => result.map_err(|_| ChannelError::Transport),
            _ = context.cancelled() => { let _ = self.inner.stream.reset(1).await; Err(if self.inner.guard.refused() { ChannelError::Forbidden } else { ChannelError::Cancelled }) },
        }
    }
    async fn cancelled_before_write(&self) -> ChannelError {
        if self.inner.guard.refused() {
            ChannelError::Forbidden
        } else {
            let _ = self.inner.stream.reset(1).await;
            ChannelError::Cancelled
        }
    }
    /// Receive a message, or `None` after the peer closes its sending side.
    /// Cancelling a receive preserves a message already read.
    pub async fn recv(&self) -> Result<Option<Vec<u8>>, ChannelError> {
        let mut input = self.inner.input.lock().await;
        loop {
            if input.held.is_none() {
                match input.receiver.try_recv() {
                    Ok(data) => input.held = Some(data),
                    Err(_) => {
                        let end = *input.end.borrow_and_update();
                        match end {
                            End::Eof => return Ok(None),
                            End::Invalid => return Err(ChannelError::Invalid),
                            End::Transport => return Err(ChannelError::Transport),
                            End::Open => {}
                        }
                        let mut context = self.inner.context.clone();
                        let value = {
                            let Input { receiver, end, .. } = &mut *input;
                            tokio::select! {
                                value = receiver.recv() => value,
                                result = end.changed() => { if result.is_err() { return Err(ChannelError::Transport); } None },
                                _ = context.cancelled() => {
                                    if self.inner.guard.refused() { return Err(ChannelError::Forbidden); }
                                    if *end.borrow() == End::Open { return Err(ChannelError::Cancelled); }
                                    None
                                },
                            }
                        };
                        if let Some(data) = value {
                            input.held = Some(data);
                        }
                        continue;
                    }
                }
            }
            let mut context = self.inner.context.clone();
            let ticket = tokio::select! { ticket = self.inner.guard.ticket() => ticket, _ = context.cancelled() => return Err(if self.inner.guard.refused() { ChannelError::Forbidden } else { ChannelError::Cancelled }) };
            let Some(ticket) = ticket else {
                return Err(ChannelError::Forbidden);
            };
            let mut data = None;
            if self.inner.guard.apply(ticket, || {
                data = input.held.take();
            }) {
                return Ok(data);
            }
        }
    }
    /// Close the sending side while allowing the peer's remaining messages.
    pub async fn close(&self) -> Result<(), ChannelError> {
        let mut closed = self.inner.send.lock().await;
        if *closed {
            return Ok(());
        }
        *closed = true;
        self.inner
            .stream
            .close_write()
            .await
            .map_err(|_| ChannelError::Transport)
    }
}
async fn read_channel(
    stream: Arc<Stream>,
    frame: usize,
    limits: Limits,
    sender: mpsc::Sender<Vec<u8>>,
    end: watch::Sender<End>,
) {
    let counts = wire::Counts {
        page_entries: limits.page_entries as usize,
        max_collections: limits.max_collections as usize,
    };
    loop {
        let permit = match sender.reserve().await {
            Ok(permit) => permit,
            Err(_) => return,
        };
        let env = match async_wire::read(stream.as_ref(), frame, counts).await {
            Ok((env, _)) => env,
            Err(wire::Error::Eof) => {
                end.send_replace(End::Eof);
                return;
            }
            Err(wire::Error::Malformed | wire::Error::Frame) => {
                let _ = stream.reset(0).await;
                end.send_replace(End::Invalid);
                return;
            }
            Err(_) => {
                end.send_replace(End::Transport);
                return;
            }
        };
        let Some(Body::ChannelMessage(message)) = env.body else {
            let _ = stream.reset(0).await;
            end.send_replace(End::Invalid);
            return;
        };
        if env.version != 0 || message.data.len() as u64 > limits.max_channel_message {
            let _ = stream.reset(0).await;
            end.send_replace(End::Invalid);
            return;
        }
        permit.send(message.data.to_vec());
    }
}
async fn channel_failure(
    server: &QueryServer,
    guard: &Lease,
    stream: &Stream,
    code: &str,
    message: &str,
) {
    let Some(_write) = guard.begin_write().await else {
        raw_failure(
            server,
            stream,
            "forbidden",
            "this peer may not make this request",
        )
        .await;
        return;
    };
    raw_failure(server, stream, code, message).await;
}
async fn raw_failure(server: &QueryServer, stream: &Stream, code: &str, message: &str) {
    let env = state::Envelope {
        version: 0,
        body: Some(Body::Failure(state::Failure {
            code: code.into(),
            message: message.into(),
            supported: vec![],
        })),
    };
    if matches!(
        tokio::time::timeout(
            server.timeouts.request,
            async_wire::write(stream, &env, server.frame())
        )
        .await,
        Ok(Ok(()))
    ) {
        let _ = stream.close().await;
    } else {
        let _ = stream.reset(1).await;
    }
}

struct Monitor(tokio::task::JoinHandle<()>);
impl Drop for Monitor {
    fn drop(&mut self) {
        self.0.abort();
    }
}
struct ResetOnDrop(Option<Arc<Stream>>);
impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let (Some(stream), Ok(handle)) = (self.0.take(), tokio::runtime::Handle::try_current()) {
            handle.spawn(async move {
                let _ = stream.reset(1).await;
            });
        }
    }
}
