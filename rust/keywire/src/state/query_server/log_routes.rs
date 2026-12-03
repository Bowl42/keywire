//! Bounded log routes and network paging.
use super::*;
use crate::state::notify::Wakes;
use crate::state::{
    async_wire::Head,
    logs::{LogPage, MemLogs},
    shared::valid_name,
};
use std::collections::VecDeque;
use tokio::sync::watch;

/// A log source's refusal or internal error.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// An application refusal safe to disclose to the peer.
    #[error("log refused: {code}: {message}")]
    Rejected {
        /// Machine-readable code.
        code: String,
        /// Human-readable message.
        message: String,
    },
    /// A source or storage error.
    #[error("log source failed")]
    Internal,
}
/// A synchronous, bounded page source for one or more logs.
///
/// Calls run on bounded blocking workers. A page must follow the same bounds
/// and ordering as the State store, and may return one entry past `max_bytes`.
pub trait LogSource: Send + Sync + 'static {
    /// Read a snapshot page at `from` for this peer.
    fn read_log(
        &self,
        context: QueryContext,
        peer: Peer,
        name: &str,
        from: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<LogPage, LogError>;
}
impl LogSource for MemLogs {
    fn read_log(
        &self,
        _: QueryContext,
        _: Peer,
        name: &str,
        from: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<LogPage, LogError> {
        self.read(name, from, limit, max_bytes)
            .map_err(|_| LogError::Internal)
    }
}
#[derive(Clone)]
struct Route {
    source: Arc<dyn LogSource>,
    compressed: bool,
}
/// Bounded prefix registrations and change notifications for log sources.
pub struct LogRoutes {
    pub(super) limits: Limits,
    routes: Mutex<Table<Route>>,
    wakes: Arc<Wakes>,
    changes: tokio::sync::watch::Sender<u64>,
    workers: Arc<Semaphore>,
}
impl std::fmt::Debug for LogRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogRoutes")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
impl LogRoutes {
    /// Create a prefix table with caller-supplied State and registration bounds.
    pub fn new(limits: Limits, max_routes: usize) -> Result<Arc<Self>, Error> {
        let limits = limits.with_defaults()?;
        let (changes, _) = tokio::sync::watch::channel(0);
        Ok(Arc::new(Self {
            limits,
            routes: Mutex::new(Table::new(limits.max_name as usize, max_routes, true)?),
            wakes: Wakes::new(
                (limits.commanding + limits.querying + limits.reading + limits.authorize_queue)
                    as usize,
            ),
            changes,
            workers: Arc::new(Semaphore::new(limits.reading as usize)),
        }))
    }
    /// Register a prefix; the longest matching prefix supplies a log.
    pub fn register(
        &self,
        prefix: &str,
        access: Access,
        compressed: bool,
        source: Arc<dyn LogSource>,
    ) -> Result<(), Error> {
        self.routes.lock().map_err(|_| Error::Poisoned)?.insert(
            prefix,
            access,
            Route { source, compressed },
        )?;
        Ok(())
    }
    /// Wake subscribers to the named log after its source changes.
    ///
    /// Notifications coalesce; subscribers reread their source, so no entries
    /// are queued by this method.
    pub fn notify(&self, name: &str) {
        self.wakes.notify(name);
        self.changes.send_modify(|n| *n = n.wrapping_add(1));
    }
    pub(super) fn change_signal(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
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
        let env = match head.rest().await {
            Ok(env) => env,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let (name, is_follow) = match &env.body {
            Some(Body::SubscribeLog(req)) => (req.log.as_str(), true),
            Some(Body::ReadLog(req)) => (req.log.as_str(), false),
            _ => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        if let Some(Body::ReadLog(req)) = &env.body
            && (req.epoch.len() != 16 || req.limit == 0 || req.limit > self.limits.page_entries)
        {
            let _ = stream.reset(0).await;
            return;
        }
        if !valid_name(name, self.limits.max_name as usize) {
            server
                .fail(stream.as_ref(), "bad_request", "not a log name", vec![])
                .await;
            return;
        }
        let route = {
            self.routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(name)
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
                    &format!("no log {name}"),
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
        match &env.body {
            Some(Body::SubscribeLog(req)) if !req.epoch.is_empty() && req.epoch.len() != 16 => {
                let _ = stream.reset(0).await;
                return;
            }
            _ => {}
        }
        let kind = if is_follow {
            Kind::SubscribeLog
        } else {
            Kind::ReadLog
        };
        let Some(guard) = server.guards.begin(
            conn.clone(),
            stream.clone(),
            peer.clone(),
            allowed,
            name.to_owned(),
            kind,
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
        stream.set_write_compression(route.compressed);
        let (cancel, cancellation) = watch::channel(false);
        let mut exchange = Exchange {
            server,
            logs: self,
            route,
            conn,
            stream,
            peer,
            name: name.to_owned(),
            guard,
            cancel,
            cancellation,
            first: true,
        };
        match env.body {
            Some(Body::SubscribeLog(req)) => exchange.follow(req).await,
            Some(Body::ReadLog(req)) => exchange.history(req).await,
            _ => {}
        }
    }
}
struct Exchange<'a> {
    server: &'a QueryServer,
    logs: &'a LogRoutes,
    route: Route,
    conn: Conn,
    stream: Arc<Stream>,
    peer: Peer,
    name: String,
    guard: Lease,
    cancel: watch::Sender<bool>,
    cancellation: watch::Receiver<bool>,
    first: bool,
}
impl Drop for Exchange<'_> {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}
impl Exchange<'_> {
    async fn read_page(&self, peer: Peer, from: u64, limit: usize) -> Result<LogPage, LogError> {
        let permit = self
            .logs
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| LogError::Internal)?;
        let source = self.route.source.clone();
        let name = self.name.clone();
        let context = QueryContext {
            cancelled: self.cancellation.clone(),
            deadline: None,
        };
        let max_bytes = self.logs.limits.page_bytes as usize;
        let tracked_work = track_work();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let _permit = permit;
            source.read_log(context, peer, &name, from, limit, max_bytes)
        });
        let result = tokio::select! {
            result = &mut task => result.map_err(|_| LogError::Internal)?,
            _ = self.stream.ended() => return Err(LogError::Internal),
            _ = self.guard.denied() => return Err(LogError::Internal),
        }?;
        let count = result.entries.len() as u64;
        if result.start > result.head
            || count > limit as u64
            || (count > 0
                && (from < result.start
                    || from.checked_add(count).is_none_or(|end| end > result.head)))
        {
            return Err(LogError::Internal);
        }
        let mut size = 0u64;
        for (i, entry) in result.entries.iter().enumerate() {
            size = size
                .checked_add(entry.len() as u64)
                .ok_or(LogError::Internal)?;
            if entry.len() as u64 > self.logs.limits.max_value
                || (i > 0 && size > self.logs.limits.page_bytes)
            {
                return Err(LogError::Internal);
            }
        }
        Ok(result)
    }
    async fn forbidden(&self) {
        self.failure_raw("forbidden", "this peer may not make this request")
            .await;
    }
    async fn failure(&self, error: LogError) {
        let (code, message) = match error {
            LogError::Rejected { code, message }
                if wire::valid_code(&code) && wire::valid_message(&message) =>
            {
                (code, message)
            }
            _ => ("internal".into(), "the request failed".into()),
        };
        self.fail_code(&code, &message).await;
    }
    async fn fail_code(&self, code: &str, message: &str) {
        let Some(_write) = self.guard.begin_write().await else {
            self.forbidden().await;
            return;
        };
        self.failure_raw(code, message).await;
    }
    async fn failure_raw(&self, code: &str, message: &str) {
        let env = state::Envelope {
            version: if self.first { wire::VERSION } else { 0 },
            body: Some(Body::Failure(state::Failure {
                code: code.into(),
                message: message.into(),
                supported: vec![],
            })),
        };
        if matches!(
            tokio::time::timeout(
                self.server.timeouts.request,
                async_wire::write(self.stream.as_ref(), &env, self.server.frame())
            )
            .await,
            Ok(Ok(()))
        ) {
            let _ = self.stream.close().await;
        } else {
            let _ = self.stream.reset(1).await;
        }
    }
    async fn send(&mut self, batch: state::LogBatch) -> bool {
        let env = state::Envelope {
            version: if self.first { wire::VERSION } else { 0 },
            body: Some(Body::Log(batch)),
        };
        if async_wire::write(self.stream.as_ref(), &env, self.server.frame())
            .await
            .is_err()
        {
            let _ = self.stream.reset(1).await;
            return false;
        }
        self.first = false;
        true
    }
    async fn follow(&mut self, req: state::SubscribeLog) {
        let mut from = req.offset;
        let mut epoch = <[u8; 16]>::try_from(req.epoch.as_ref()).unwrap_or([0; 16]);
        let mut first = true;
        let mut reset = false;
        let mut subscribed = false;
        let Some(wake) = self.logs.wakes.acquire(&self.name) else {
            self.fail_code(
                "busy",
                "the Node is serving as many of these as it can; try again",
            )
            .await;
            return;
        };
        let mut changed = wake.sender.subscribe();
        let mut views_changed = self
            .server
            .collections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .routes
            .as_ref()
            .map(|routes| routes.view_signal());
        let input = self.stream.clone();
        let frame = self.server.frame();
        let counts = wire::Counts {
            page_entries: self.logs.limits.page_entries as usize,
            max_collections: self.logs.limits.max_collections as usize,
        };
        let mut monitor = Monitor(tokio::spawn(async move {
            if async_wire::read(input.as_ref(), frame, counts)
                .await
                .is_ok()
            {
                let _ = input.reset(0).await;
            }
        }));
        loop {
            let ticket = tokio::select! { ticket = self.guard.ticket() => ticket, _ = &mut monitor.0 => break, _ = self.stream.ended() => break };
            let Some(ticket) = ticket else {
                self.forbidden().await;
                break;
            };
            let Some((Role::Owner, remote)) = self.conn.state_admitted() else {
                self.forbidden().await;
                break;
            };
            if remote != ticket.2 {
                self.guard.refresh();
                continue;
            }
            let mut peer = self.peer.clone();
            peer.role = remote;
            let read = tokio::select! { result = self.read_page(peer.clone(), from, self.logs.limits.page_entries as usize) => result, _ = &mut monitor.0 => break };
            let page = match read {
                Ok(page) => page,
                Err(error) => {
                    self.failure(error).await;
                    break;
                }
            };
            if !subscribed {
                self.server.notify_subscribed(peer, &self.name);
                subscribed = true;
            }
            let resumes = !req.epoch.is_empty()
                && epoch == page.epoch
                && from >= page.start
                && from <= page.head;
            if first && (!resumes || (req.tail > 0 && page.head - from > req.tail)) {
                first = false;
                reset = true;
                epoch = page.epoch;
                from = page.start;
                if req.tail > 0 && page.head - page.start > req.tail {
                    from = page.head - req.tail;
                }
                continue;
            }
            if epoch != page.epoch || from < page.start || from > page.head {
                first = false;
                reset = true;
                epoch = page.epoch;
                from = page.start;
                continue;
            }
            let count = page.entries.len() as u64;
            if reset || first || count > 0 {
                if self.conn.state_admitted() != Some((Role::Owner, remote)) {
                    self.guard.refresh();
                    continue;
                }
                let Some(_write) = self.guard.take(ticket) else {
                    continue;
                };
                let batch = state::LogBatch {
                    reset,
                    epoch: page.epoch.to_vec().into(),
                    offset: from,
                    entries: page.entries.into_iter().map(Into::into).collect(),
                    synced: from + count >= page.head,
                };
                let sent =
                    tokio::select! { sent = self.send(batch) => sent, _ = &mut monitor.0 => false };
                if !sent {
                    break;
                }
            }
            first = false;
            reset = false;
            from += count;
            if from < page.head {
                continue;
            }
            tokio::select! { _ = changed.changed() => {}, _ = optional_change(&mut views_changed) => {}, _ = self.guard.denied() => { self.forbidden().await; break; }, _ = &mut monitor.0 => break, _ = self.stream.ended() => break }
        }
        let _ = self.stream.close().await;
    }
    async fn history(&mut self, req: state::ReadLog) {
        let Ok(epoch) = <[u8; 16]>::try_from(req.epoch.as_ref()) else {
            let _ = self.stream.reset(0).await;
            return;
        };
        let mut end = req.before;
        let mut floor = end - end.min(req.limit);
        let mut sent = false;
        let mut window = 64;
        while end > floor || !sent {
            let result = self.last_page(epoch, floor, end, window, sent).await;
            let (entries, next_floor) = match result {
                Ok(result) => result,
                Err(BackError::Stale) => {
                    self.fail_code("stale", "the log is no longer where the client read it")
                        .await;
                    return;
                }
                Err(BackError::Source(error)) => {
                    self.failure(error).await;
                    return;
                }
            };
            floor = next_floor;
            if entries.is_empty() && sent {
                break;
            }
            let count = entries.len() as u64;
            let start = end - count;
            let Some(_write) = self.guard.begin_write().await else {
                self.forbidden().await;
                return;
            };
            let batch = state::LogBatch {
                reset: false,
                epoch: epoch.to_vec().into(),
                offset: start,
                entries: entries.into_iter().map(Into::into).collect(),
                synced: false,
            };
            if !self.send(batch).await {
                return;
            }
            if count == 0 {
                break;
            }
            sent = true;
            end = start;
            window = count * 2;
        }
        let _ = self.stream.close().await;
    }
    async fn last_page(
        &self,
        epoch: [u8; 16],
        mut floor: u64,
        end: u64,
        mut window: u64,
        later: bool,
    ) -> Result<(Vec<Vec<u8>>, u64), BackError> {
        loop {
            let mut from = end - window.min(end - floor);
            let mut kept = VecDeque::new();
            let mut size = 0usize;
            let mut whole = true;
            let mut at = from;
            while at < end {
                let page = self
                    .read_page(self.peer.clone(), at, (end - at) as usize)
                    .await
                    .map_err(BackError::Source)?;
                if page.epoch != epoch || end > page.head {
                    return Err(BackError::Stale);
                }
                if end < page.start {
                    return if later {
                        Ok((Vec::new(), page.start))
                    } else {
                        Err(BackError::Stale)
                    };
                }
                if at < page.start {
                    at = page.start;
                    from = page.start;
                    floor = page.start;
                    continue;
                }
                if page.entries.is_empty() {
                    return Err(BackError::Stale);
                }
                at += page.entries.len() as u64;
                for entry in page.entries {
                    size += entry.len();
                    kept.push_back(entry);
                    while kept.len() > 1 && size > self.logs.limits.page_bytes as usize {
                        if let Some(old) = kept.pop_front() {
                            size -= old.len();
                            whole = false;
                        }
                    }
                }
            }
            if !whole || from == floor {
                return Ok((kept.into(), floor));
            }
            window = window.saturating_mul(2);
        }
    }
}
enum BackError {
    Stale,
    Source(LogError),
}

struct Monitor(tokio::task::JoinHandle<()>);
impl Drop for Monitor {
    fn drop(&mut self) {
        self.0.abort();
    }
}
