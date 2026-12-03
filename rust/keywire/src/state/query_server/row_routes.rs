//! Owned collection subscription streams.
use super::*;
use crate::state::{
    async_wire::Head,
    collections::{Collection, Mode, ViewError},
    follower::{Cursor, Follower, Step},
    owned::OwnedState,
    store::Page,
};

type SubscriptionObserver = Arc<dyn Fn(Peer, &str) + Send + Sync>;

#[derive(Default)]
pub(super) struct Config {
    pub(super) frozen: bool,
    pub(super) routes: Option<Arc<CollectionRoutes>>,
    pub(super) on_subscribed: Option<SubscriptionObserver>,
    pub(super) on_refused: Option<super::RefusalObserver>,
}
pub(super) struct CollectionRoutes {
    state: Arc<OwnedState>,
    workers: Arc<Semaphore>,
    limits: Limits,
}
impl CollectionRoutes {
    pub(super) fn stop_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.state.stop_signal()
    }
    pub(super) fn closed_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.state.closed_signal()
    }
    pub(super) fn begin_work(&self) -> Option<crate::state::owned::WorkGuard> {
        self.state.begin_work()
    }
    pub(super) fn view_signal(&self) -> tokio::sync::watch::Receiver<u64> {
        self.state.view_signal()
    }
    pub(super) fn serves_guests(&self) -> bool {
        self.state.serves_guests()
    }
    pub(super) fn attach(
        &self,
        attachment: crate::network::extension::Attachment,
    ) -> Result<(), crate::state::owned::Error> {
        self.state.attach(attachment)
    }
    pub(super) fn new(state: Arc<OwnedState>, limits: Limits) -> Self {
        Self {
            state,
            workers: Arc::new(Semaphore::new(limits.reading as usize)),
            limits,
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
        let env = match head.rest().await {
            Ok(env) => env,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let Some(Body::Subscribe(request)) = env.body else {
            let _ = stream.reset(0).await;
            return;
        };
        let name = request.collection;
        let Some(declaration) = self
            .state
            .declaration(&name)
            .filter(|d| d.mode == Mode::Owned)
        else {
            server
                .fail(
                    stream.as_ref(),
                    "not_found",
                    &format!("no collection {name}"),
                    vec![],
                )
                .await;
            return;
        };
        if !declaration.access.contains(access) {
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
        let cursor = match request.cursor {
            None => None,
            Some(cursor) => {
                let Ok(epoch) = <[u8; 16]>::try_from(cursor.epoch.as_ref()) else {
                    let _ = stream.reset(0).await;
                    return;
                };
                Some(Cursor {
                    epoch,
                    seq: cursor.seq,
                })
            }
        };
        let Some(guard) = server.guards.begin(
            conn.clone(),
            stream.clone(),
            peer.clone(),
            declaration.access,
            name.clone(),
            Kind::Subscribe,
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
        stream.set_write_compression(declaration.compress);
        let Some(wake) = self.state.wake(&name, declaration.view.is_some()) else {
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
        let mut changed = wake.sender.subscribe();
        let mut logs_changed = declaration
            .view
            .as_ref()
            .and_then(|_| server.logs.as_ref().map(|logs| logs.change_signal()));
        let input = stream.clone();
        let counts = wire::Counts {
            page_entries: self.limits.page_entries as usize,
            max_collections: self.limits.max_collections as usize,
        };
        let frame = server.frame();
        let mut monitor = Monitor(tokio::spawn(async move {
            if async_wire::read(input.as_ref(), frame, counts)
                .await
                .is_ok()
            {
                let _ = input.reset(0).await;
            }
        }));
        let mut follower = Follower::new(cursor);
        let mut baseline = follower.clone();
        let mut first = true;
        let mut subscribed = false;
        loop {
            let ticket = tokio::select! { ticket = guard.ticket() => ticket, _ = &mut monitor.0 => break, _ = stream.ended() => break };
            let Some(ticket) = ticket else {
                forbidden(server, stream.as_ref(), first).await;
                break;
            };
            let Some((Role::Owner, remote)) = conn.state_admitted() else {
                forbidden(server, stream.as_ref(), first).await;
                break;
            };
            if remote != ticket.2 {
                guard.refresh();
                follower = baseline.clone();
                continue;
            }
            let mut current_peer = peer.clone();
            current_peer.role = remote;
            let page = tokio::select! {
                result = self.read(declaration.clone(), current_peer.clone(), name.clone(), follower.after()) => result,
                _ = guard.denied() => { forbidden(server, stream.as_ref(), first).await; break; },
                _ = &mut monitor.0 => break,
                _ = stream.ended() => break,
            };
            if self.state.is_stopped() {
                let _ = stream.reset(1).await;
                break;
            }
            let page = match page {
                Ok(page) => page,
                Err(ReadError::Stopped) => {
                    let _ = stream.reset(1).await;
                    break;
                }
                Err(error) => {
                    failure(server, &guard, stream.as_ref(), first, error).await;
                    break;
                }
            };
            let mut candidate = follower.clone();
            let step = match candidate.step(page, true, self.limits) {
                Ok(step) => step,
                Err(_) => {
                    failure(server, &guard, stream.as_ref(), first, ReadError::Internal).await;
                    break;
                }
            };
            if !subscribed && matches!(step, Step::Batch(_)) {
                server.notify_subscribed(current_peer, &name);
                subscribed = true;
            }
            if conn.state_admitted() != Some((Role::Owner, remote)) {
                guard.refresh();
                follower = baseline.clone();
                continue;
            }
            if !guard.valid(ticket) {
                follower = baseline.clone();
                continue;
            }
            match step {
                Step::Retry => {
                    follower = candidate;
                }
                Step::Wait => {
                    follower = candidate;
                    baseline = follower.clone();
                    tokio::select! {
                        _ = changed.changed() => {},
                        _ = optional_change(&mut logs_changed) => {},
                        _ = guard.denied() => { forbidden(server, stream.as_ref(), first).await; break; },
                        _ = &mut monitor.0 => break,
                        _ = stream.ended() => break,
                    }
                }
                Step::Batch(batch) => {
                    let Some(_write) = guard.take(ticket) else {
                        follower = baseline.clone();
                        continue;
                    };
                    let rows = batch
                        .rows
                        .into_iter()
                        .map(|row| state::Row {
                            id: row.id,
                            version: row.version,
                            data: row.data.into(),
                            deleted: row.deleted,
                        })
                        .collect();
                    let env = state::Envelope {
                        version: if first { wire::VERSION } else { 0 },
                        body: Some(Body::Rows(state::RowBatch {
                            reset: batch.reset,
                            rows,
                            cursor: Some(state::Cursor {
                                epoch: batch.cursor.epoch.to_vec().into(),
                                seq: batch.cursor.seq,
                            }),
                            synced: batch.synced,
                            more: batch.more,
                        })),
                    };
                    let sent = tokio::select! { result = async_wire::write(stream.as_ref(), &env, frame) => result.is_ok(), _ = &mut monitor.0 => false };
                    if !sent {
                        let _ = stream.reset(1).await;
                        break;
                    }
                    first = false;
                    follower = candidate;
                    baseline = follower.clone();
                }
            }
        }
        let _ = stream.close().await;
    }
    async fn read(
        &self,
        declaration: Collection,
        peer: Peer,
        name: String,
        after: u64,
    ) -> Result<Page, ReadError> {
        let permit = self
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| ReadError::Internal)?;
        let state = self.state.clone();
        let limits = self.limits;
        let tracked_work = track_work();
        tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let _permit = permit;
            if state.is_stopped() {
                return Err(ReadError::Stopped);
            }
            if let Some(view) = declaration.view {
                view.view_rows(
                    &peer,
                    &name,
                    after,
                    limits.page_entries as usize,
                    limits.page_bytes as usize,
                )
                .map_err(|err| match err {
                    ViewError::Rejected { code, message } => ReadError::Rejected(code, message),
                    ViewError::Store(_) => ReadError::Internal,
                })
            } else {
                state
                    .read(
                        &name,
                        after,
                        limits.page_entries as usize,
                        limits.page_bytes as usize,
                    )
                    .map_err(|err| {
                        if matches!(err, crate::state::owned::Error::Stopped) {
                            ReadError::Stopped
                        } else {
                            ReadError::Internal
                        }
                    })
            }
        })
        .await
        .map_err(|_| ReadError::Internal)?
    }
}
enum ReadError {
    Internal,
    Stopped,
    Rejected(String, String),
}
async fn failure(
    server: &QueryServer,
    guard: &Lease,
    stream: &Stream,
    first: bool,
    error: ReadError,
) {
    let (code, message) = match error {
        ReadError::Rejected(code, message)
            if wire::valid_code(&code) && wire::valid_message(&message) =>
        {
            (code, message)
        }
        _ => ("internal".into(), "the request failed".into()),
    };
    let Some(_write) = guard.begin_write().await else {
        forbidden(server, stream, first).await;
        return;
    };
    send_failure(server, stream, first, &code, &message).await;
}
async fn forbidden(server: &QueryServer, stream: &Stream, first: bool) {
    send_failure(
        server,
        stream,
        first,
        "forbidden",
        "this peer may not make this request",
    )
    .await;
}
async fn send_failure(
    server: &QueryServer,
    stream: &Stream,
    first: bool,
    code: &str,
    message: &str,
) {
    let env = state::Envelope {
        version: if first { wire::VERSION } else { 0 },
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
