//! Command routes for the State extension server.
use super::*;
use crate::state::{
    async_wire::Head,
    owned::{
        Tx,
        commands::{Command, Commands, Error as CommandError, HandlerError},
    },
    store::CommandKey,
};
use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::Duration,
};

type CommandHandler = Arc<
    dyn for<'a, 'b> Fn(
            QueryContext,
            Peer,
            [u8; 16],
            &'a [u8],
            &mut Tx<'b>,
        ) -> Result<(), HandlerError>
        + Send
        + Sync,
>;
#[derive(Clone)]
struct Route {
    handler: CommandHandler,
    admit: Option<Admitter>,
    limits: RequestLimits,
}
/// Bounded command registrations and their durable coordinator.
pub struct CommandRoutes {
    commands: Arc<Commands>,
    routes: Mutex<Table<Route>>,
    pub(super) limits: Limits,
    pub(super) request_timeout: Duration,
    workers: Arc<Semaphore>,
    readers: Arc<Semaphore>,
    all_access: AtomicU8,
}
impl std::fmt::Debug for CommandRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandRoutes")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
impl CommandRoutes {
    pub(super) fn stop_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.commands.stop_signal()
    }
    pub(super) fn closed_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.commands.closed_signal()
    }
    pub(super) fn begin_work(&self) -> Option<crate::state::owned::WorkGuard> {
        self.commands.begin_work()
    }
    pub(super) fn view_signal(&self) -> tokio::sync::watch::Receiver<u64> {
        self.commands.view_signal()
    }
    /// Create a bounded command registration table.
    pub fn new(
        commands: Arc<Commands>,
        request_timeout: Duration,
        max_routes: usize,
    ) -> Result<Arc<Self>, Error> {
        let timeouts = Timeouts {
            request: request_timeout,
            ..Default::default()
        }
        .with_defaults()?;
        let limits = commands.limits();
        Ok(Arc::new(Self {
            commands,
            routes: Mutex::new(Table::new(limits.max_name as usize, max_routes, false)?),
            limits,
            request_timeout: timeouts.request,
            workers: Arc::new(Semaphore::new(
                (limits.commanding + limits.authorize_queue) as usize,
            )),
            readers: Arc::new(Semaphore::new(limits.reading as usize)),
            all_access: AtomicU8::new(0),
        }))
    }
    /// Register a command and its access and request limits.
    pub fn handle<F>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
    ) -> Result<(), Error>
    where
        F: for<'a, 'b> Fn(
                QueryContext,
                Peer,
                [u8; 16],
                &'a [u8],
                &mut Tx<'b>,
            ) -> Result<(), HandlerError>
            + Send
            + Sync
            + 'static,
    {
        self.insert(name, access, options, Arc::new(handler), None)
    }
    /// Register a command with a hook called before its payload is read.
    pub fn handle_with_admission<F, A, Fut>(
        &self,
        name: &str,
        access: Access,
        options: RequestOptions,
        handler: F,
        admit: A,
    ) -> Result<(), Error>
    where
        F: for<'a, 'b> Fn(
                QueryContext,
                Peer,
                [u8; 16],
                &'a [u8],
                &mut Tx<'b>,
            ) -> Result<(), HandlerError>
            + Send
            + Sync
            + 'static,
        A: Fn(QueryContext, Peer, String, usize) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Admission> + Send + 'static,
    {
        self.insert(
            name,
            access,
            options,
            Arc::new(handler),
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
        handler: CommandHandler,
        admit: Option<Admitter>,
    ) -> Result<(), Error> {
        let limits = options.validate(
            self.limits.max_payload as usize,
            self.request_timeout,
            false,
        )?;
        let mut routes = self.routes.lock().map_err(|_| Error::Poisoned)?;
        routes.insert(
            name,
            access,
            Route {
                handler,
                admit,
                limits,
            },
        )?;
        self.all_access.fetch_or(access.bits(), Ordering::AcqRel);
        Ok(())
    }
    pub(super) fn freeze(&self) -> bool {
        self.routes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .freeze()
    }
    pub(super) async fn serve_info(
        &self,
        server: &QueryServer,
        stream: Arc<Stream>,
        head: Head<'_, Stream>,
    ) {
        let env = match head.rest().await {
            Ok(env) => env,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        if !matches!(env.body, Some(Body::Info(_))) {
            let _ = stream.reset(0).await;
            return;
        }
        let limits = self.limits;
        let info = state::Info {
            versions: vec![wire::VERSION],
            frame_bound: server.frame() as u64,
            outcome_epoch: self.commands.epoch().to_vec().into(),
            outcome_age_ms: limits.outcome_age.as_millis() as u64,
            max_outcomes: limits.max_outcomes,
            max_name: limits.max_name,
            max_value: limits.max_value,
            max_payload: limits.max_payload,
            page_entries: limits.page_entries,
            page_bytes: limits.page_bytes,
            max_query_args: limits.max_query_args,
            max_query_result: limits.max_query_result,
            max_channel_message: limits.max_channel_message,
            max_blob: limits.max_blob,
            chunk_size: limits.chunk_size,
        };
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(Body::InfoResult(info)),
        };
        if matches!(
            tokio::time::timeout(
                server.timeouts.request,
                async_wire::write(stream.as_ref(), &env, server.frame())
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = stream.close().await;
        } else {
            let _ = stream.reset(1).await;
        }
    }
    pub(super) async fn serve_outcome(
        &self,
        server: &QueryServer,
        conn: Conn,
        stream: Arc<Stream>,
        head: Head<'_, Stream>,
        peer: Peer,
        access: Access,
    ) {
        use crate::state::owned::commands::Status;
        let env = match head.rest().await {
            Ok(env) => env,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let Some(Body::ReadOutcome(request)) = env.body else {
            let _ = stream.reset(0).await;
            return;
        };
        let Ok(id) = <[u8; 16]>::try_from(request.id.as_ref()) else {
            let _ = stream.reset(0).await;
            return;
        };
        let Ok(permit) = self.readers.clone().try_acquire_owned() else {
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
        let coordinator = self.commands.clone();
        let key = CommandKey { peer: peer.key, id };
        let tracked_work = track_work();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let _permit = permit;
            coordinator.status(key)
        });
        let found = tokio::select! { value = &mut task => value, _ = stream.ended() => return };
        let status = match found {
            Ok(Ok(status)) => status,
            _ => {
                server
                    .fail(stream.as_ref(), "internal", "the request failed", vec![])
                    .await;
                return;
            }
        };
        let name = match &status {
            Status::Unknown => "",
            Status::Pending { name } => name.as_str(),
            Status::Recorded(outcome) => outcome.name.as_str(),
        };
        set_refusal_name(name);
        let allowed = if name.is_empty() {
            Access::from_bits(self.all_access.load(Ordering::Acquire))
        } else {
            let routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            match routes.get(name) {
                Some(route) => route.access,
                None => Access::from_bits(0),
            }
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
        let Some(guard) = server.guards.begin(
            conn,
            stream.clone(),
            peer,
            allowed,
            name.to_owned(),
            Kind::ReadOutcome,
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
        let Some(_write) = guard.begin_write().await else {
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
        let (digest, outcome) = match status {
            Status::Unknown => (
                Vec::new(),
                state::outcome_result::Outcome::Unknown(state::OutcomeUnknown {}),
            ),
            Status::Pending { .. } => (
                Vec::new(),
                state::outcome_result::Outcome::Pending(state::OutcomePending {}),
            ),
            Status::Recorded(outcome) if outcome.rejected => (
                outcome.digest.to_vec(),
                state::outcome_result::Outcome::Rejected(state::Rejected {
                    code: outcome.code,
                    message: outcome.message,
                }),
            ),
            Status::Recorded(outcome) => (
                outcome.digest.to_vec(),
                state::outcome_result::Outcome::Accepted(state::Accepted {}),
            ),
        };
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(Body::OutcomeResult(state::OutcomeResult {
                outcome_epoch: self.commands.epoch().to_vec().into(),
                digest: digest.into(),
                outcome: Some(outcome),
            })),
        };
        if matches!(
            tokio::time::timeout(
                server.timeouts.request,
                async_wire::write(stream.as_ref(), &env, server.frame())
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = stream.close().await;
        } else {
            let _ = stream.reset(1).await;
        }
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
        let Ok(id) = <[u8; 16]>::try_from(head.id.as_slice()) else {
            let _ = stream.reset(0).await;
            return;
        };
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
            let result = state::CommandResult {
                outcome: Some(state::command_result::Outcome::Rejected(state::Rejected {
                    code: "unknown_command".into(),
                    message: format!("no command named {}", head.name),
                })),
            };
            if let Some(state::command_result::Outcome::Rejected(rejection)) = &result.outcome {
                mark_application_refusal(&rejection.code, &rejection.message);
                observe_refusal(&rejection.code, &rejection.message);
            }
            let env = state::Envelope {
                version: wire::VERSION,
                body: Some(Body::CommandResult(result)),
            };
            if matches!(
                tokio::time::timeout(
                    server.timeouts.request,
                    async_wire::write(stream.as_ref(), &env, server.frame())
                )
                .await,
                Ok(Ok(()))
            ) {
                let _ = stream.close().await;
            } else {
                let _ = stream.reset(1).await;
            }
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
        let Some(guard) = server.guards.begin(
            conn.clone(),
            stream.clone(),
            peer.clone(),
            allowed,
            head.name.clone(),
            Kind::Command,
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
        let (cancel, cancellation) = tokio::sync::watch::channel(false);
        register_command_cancel(cancel.clone());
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
            let ctx = QueryContext {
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
                admit(ctx, admit_peer, name, size).await
            });
            let mut decision = tokio::select! {
                result = &mut task => match result { Ok(decision) => decision, Err(_) => { server.guarded_fail(&guard, stream.as_ref(), "internal", "the request failed", vec![]).await; return; } },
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
        let name = head.name.clone();
        let read = tokio::select! {
            result = tokio::time::timeout(read_for, head.rest()) => result,
            _ = stream.ended() => { cancel.send_replace(true); return; },
            _ = guard.denied() => { cancel.send_replace(true); drop(admission.take()); server.fail(stream.as_ref(), "forbidden", "this peer may not make this request", vec![]).await; return; },
        };
        let env = match read {
            Ok(Ok(env)) => env,
            Err(_) if due.is_some_and(|d| Instant::now() >= d) => {
                drop(admission.take());
                observe_timeout("the request took too long");
                let _ = stream.reset(1).await;
                return;
            }
            _ => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let Some(Body::Command(request)) = env.body else {
            let _ = stream.reset(0).await;
            return;
        };
        // Once the payload is admitted, a pending recheck withholds the
        // answer, not the command's transaction. A completed refusal still
        // prevents a command that has not started.
        if guard.refused() {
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
        let Ok(permit) = self.workers.clone().try_acquire_owned() else {
            fail_by(
                server,
                &guard,
                stream.as_ref(),
                due,
                &mut admission,
                (
                    "busy",
                    "the Node is serving as many of these as it can; try again",
                    false,
                ),
            )
            .await;
            return;
        };
        let commands = self.commands.clone();
        let handler = route.handler.clone();
        let context = QueryContext {
            cancelled: cancellation,
            deadline: due,
        };
        let payload = request.payload.to_vec();
        let key = CommandKey { peer: peer.key, id };
        let handler_admission = admission.clone();
        let tracked_work = track_work();
        let indeterminate = command_indeterminate();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let _permit = permit;
            let _admission = handler_admission;
            commands.execute_marked(
                Command {
                    key,
                    name: &name,
                    payload: &payload,
                    deadline: due.map(Instant::into_std),
                },
                |tx| {
                    if context.is_cancelled() {
                        return Err(HandlerError::Failed(crate::state::owned::Error::Store(
                            crate::state::store::StoreError::Cancelled,
                        )));
                    }
                    handler(context, peer, id, &payload, tx)
                },
                indeterminate.as_deref(),
            )
        });
        let result = tokio::select! {
            result = &mut task => result,
            _ = stream.ended() => { cancel.send_replace(true); return; },
        };
        let result = match result {
            Ok(result) => result,
            Err(_) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    ("internal", "the request failed", false),
                )
                .await;
                return;
            }
        };
        let outcome = match result {
            Ok(outcome) => outcome,
            Err(CommandError::TimeoutUnknown) => {
                observe_timeout("the request took too long");
                let _ = stream.reset(1).await;
                return;
            }
            Err(CommandError::Timeout) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    ("timeout", "the request took too long", true),
                )
                .await;
                return;
            }
            Err(CommandError::Handler(_) | CommandError::InvalidRejection) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    ("internal", "the request failed", true),
                )
                .await;
                return;
            }
            Err(CommandError::State(crate::state::owned::Error::Store(
                crate::state::store::StoreError::Indeterminate(_),
            ))) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    (
                        "indeterminate",
                        "the Node cannot tell whether the command committed",
                        false,
                    ),
                )
                .await;
                return;
            }
            Err(CommandError::Busy) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    (
                        "busy",
                        "the Node is serving as many of these as it can; try again",
                        false,
                    ),
                )
                .await;
                return;
            }
            Err(CommandError::Conflict) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    (
                        "conflict",
                        "the command id was used for another command",
                        false,
                    ),
                )
                .await;
                return;
            }
            Err(_) => {
                fail_by(
                    server,
                    &guard,
                    stream.as_ref(),
                    due,
                    &mut admission,
                    ("internal", "the request failed", false),
                )
                .await;
                return;
            }
        };
        if outcome.rejected {
            mark_application_refusal(&outcome.code, &outcome.message);
            observe_refusal(&outcome.code, &outcome.message);
        }
        let write = if let Some(due) = due {
            match tokio::time::timeout_at(due, guard.begin_write()).await {
                Ok(write) => write,
                Err(_) => {
                    observe_timeout("the request took too long");
                    let _ = stream.reset(1).await;
                    return;
                }
            }
        } else {
            guard.begin_write().await
        };
        let Some(_write) = write else {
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
        if due.is_some_and(|d| Instant::now() >= d) {
            observe_timeout("the request took too long");
            let _ = stream.reset(1).await;
            return;
        }
        let outcome = if outcome.rejected {
            state::command_result::Outcome::Rejected(state::Rejected {
                code: outcome.code,
                message: outcome.message,
            })
        } else {
            state::command_result::Outcome::Accepted(state::Accepted {})
        };
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(Body::CommandResult(state::CommandResult {
                outcome: Some(outcome),
            })),
        };
        let sent = if let Some(due) = due {
            let result = tokio::time::timeout_at(due, async {
                async_wire::write(stream.as_ref(), &env, server.frame()).await?;
                stream.drain().await.map_err(std::io::Error::other)?;
                Ok::<(), wire::Error>(())
            })
            .await;
            if result.is_err() {
                observe_timeout("the request took too long");
            }
            matches!(result, Ok(Ok(())))
        } else {
            async_wire::write(stream.as_ref(), &env, server.frame())
                .await
                .is_ok()
        };
        if sent {
            let _ = stream.close().await;
        } else {
            let _ = stream.reset(1).await;
        }
    }
}

// An unsafe-to-claim failure is reset if its guard cannot send by the due time.
async fn fail_by(
    server: &QueryServer,
    guard: &Lease,
    stream: &Stream,
    due: Option<Instant>,
    admission: &mut Option<Arc<Admission>>,
    failure: (&str, &str, bool),
) {
    let (mut code, mut message, uncommitted) = failure;
    let write = if let Some(due) = due {
        match tokio::time::timeout_at(due, guard.begin_write()).await {
            Ok(write) => write,
            Err(_) if uncommitted => {
                drop(admission.take());
                guard.begin_write().await
            }
            Err(_) => {
                observe_timeout("the request took too long");
                let _ = stream.reset(1).await;
                return;
            }
        }
    } else {
        guard.begin_write().await
    };
    let Some(_write) = write else {
        server
            .fail(
                stream,
                "forbidden",
                "this peer may not make this request",
                vec![],
            )
            .await;
        return;
    };
    if due.is_some_and(|d| Instant::now() >= d) {
        if !uncommitted {
            observe_timeout("the request took too long");
            let _ = stream.reset(1).await;
            return;
        }
        clear_application_refusal();
        code = "timeout";
        message = "the request took too long";
    }
    if let Some(deadline) = due.filter(|d| Instant::now() < *d) {
        let env = state::Envelope {
            version: wire::VERSION,
            body: Some(Body::Failure(state::Failure {
                code: code.into(),
                message: message.into(),
                supported: vec![],
            })),
        };
        let result = tokio::time::timeout_at(deadline, async {
            async_wire::write(stream, &env, server.frame()).await?;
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
        server.fail(stream, code, message, vec![]).await;
    }
}
