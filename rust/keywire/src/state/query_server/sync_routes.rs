//! Shared anti-entropy exchanges on State extension streams.
use super::*;
use crate::state::{
    owned::OwnedState,
    sync::{self, BatchReader, BatchWriter},
};
use std::collections::BTreeMap;
use tokio::sync::OwnedSemaphorePermit;

pub(super) struct SyncRoutes {
    state: Arc<OwnedState>,
    service: u8,
    limits: Limits,
    timeouts: Timeouts,
    frame: usize,
    connections: Mutex<BTreeMap<[u8; 32], Arc<Semaphore>>>,
}
impl SyncRoutes {
    pub(super) fn new(
        state: Arc<OwnedState>,
        service: u8,
        limits: Limits,
        timeouts: Timeouts,
    ) -> Result<Arc<Self>, limits::Error> {
        let frame = limits::frame_bound(limits, &state.shared_limits())?;
        Ok(Arc::new(Self {
            state,
            service,
            limits,
            timeouts,
            frame,
            connections: Mutex::new(BTreeMap::new()),
        }))
    }
    pub(super) fn connected(self: &Arc<Self>, conn: Conn, dialer: bool) {
        if conn.guest_peer().is_some() {
            return;
        }
        let slots = Arc::new(Semaphore::new(self.limits.syncs_per_conn as usize));
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(conn.handshake_hash(), slots.clone());
        if self.state.shared_limits().is_empty() {
            return;
        }
        let routes = self.clone();
        tokio::spawn(async move {
            routes.run(conn, slots, dialer).await;
        });
    }
    pub(super) fn ended(&self, conn: Conn) {
        self.connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn.handshake_hash());
    }
    fn slot(&self, conn: &Conn) -> Option<OwnedSemaphorePermit> {
        self.connections
            .lock()
            .ok()?
            .get(&conn.handshake_hash())?
            .clone()
            .try_acquire_owned()
            .ok()
    }
    async fn run(self: Arc<Self>, conn: Conn, slots: Arc<Semaphore>, dialer: bool) {
        let due_conn = conn.clone();
        let run_conn = conn.clone();
        let routes = self.clone();
        run_schedule(
            self.state.shared_changes(),
            self.state.stop_signal(),
            conn.closed(),
            Schedule {
                interval: self.timeouts.interval,
                debounce: self.timeouts.debounce,
                now: dialer,
            },
            move || {
                let conn = run_conn.clone();
                let slots = slots.clone();
                let routes = routes.clone();
                async move {
                    if let Ok(_permit) = slots.try_acquire_owned() {
                        routes.initiate(&conn).await;
                    }
                }
            },
            move || matches!(due_conn.admitted(), Some((Role::Owner, Role::Owner))),
        )
        .await;
    }
    async fn initiate(&self, conn: &Conn) {
        let deadline = tokio::time::Instant::now() + self.timeouts.sync;
        let mut stopped = self.state.stop_signal();
        if *stopped.borrow() {
            return;
        }
        let stream = tokio::select! {
            result = tokio::time::timeout_at(deadline, conn.open_extension_stream(self.service, self.state.shared_compressed())) => {
                let Ok(Ok(stream)) = result else { return; };
                stream
            }
            _ = stopped.changed() => return,
        };
        stream.set_write_compression(false);
        let reset = tokio::select! {
            result = tokio::time::timeout_at(deadline, self.exchange(conn, &stream, None)) => match result {
                Ok(Ok(())) => None,
                Ok(Err(())) => Some(0),
                Err(_) => Some(1),
            },
            _ = stopped.changed() => Some(1),
        };
        if let Some(code) = reset {
            let _ = stream.reset(code).await;
        } else {
            let _ = stream.close().await;
        }
    }
    pub(super) async fn serve(
        &self,
        conn: Conn,
        stream: Arc<Stream>,
        head: async_wire::Head<'_, Stream>,
    ) {
        let Some(_permit) = self.slot(&conn) else {
            let _ = stream.reset(1).await;
            return;
        };
        let mut stopped = self.state.stop_signal();
        if *stopped.borrow() {
            let _ = stream.reset(1).await;
            return;
        }
        let result = tokio::time::timeout(self.timeouts.sync, async {
            let env = head.rest().await.map_err(|_| ())?;
            let Some(Body::SyncOpen(open)) = env.body else {
                return Err(());
            };
            self.exchange(&conn, stream.as_ref(), Some(open)).await
        });
        let reset = tokio::select! {
            result = result => match result {
                Ok(Ok(())) => None,
                Ok(Err(())) => Some(0),
                Err(_) => Some(1),
            },
            _ = stopped.changed() => Some(1),
        };
        if let Some(code) = reset {
            let _ = stream.reset(code).await;
        } else {
            let _ = stream.close().await;
        }
    }
    fn counts(&self) -> wire::Counts {
        wire::Counts {
            page_entries: self.limits.page_entries as usize,
            max_collections: self.limits.max_collections as usize,
        }
    }
    async fn send(&self, stream: &Stream, version: u32, body: Body) -> Result<(), ()> {
        async_wire::write(
            stream,
            &state::Envelope {
                version,
                body: Some(body),
            },
            self.frame,
        )
        .await
        .map_err(|_| ())
    }
    async fn exchange(
        &self,
        conn: &Conn,
        stream: &Stream,
        open: Option<state::SyncSummary>,
    ) -> Result<(), ()> {
        let mine = self.state.shared_names(conn);
        let (names, remote) = if let Some(open) = open {
            let remote = sync::read_summary(&open, self.limits).map_err(|_| ())?;
            let selected: Vec<_> = sync::intersection(&mine, &remote).cloned().collect();
            let names: Vec<_> = selected.iter().map(|c| c.collection.clone()).collect();
            self.state.shared_purge(conn, &names).map_err(|_| ())?;
            let summary = self.state.shared_summary(conn, &names).map_err(|_| ())?;
            self.send(stream, wire::VERSION, Body::SyncSummary(summary))
                .await?;
            (names, selected)
        } else {
            self.state.shared_purge(conn, &mine).map_err(|_| ())?;
            let summary = self.state.shared_summary(conn, &mine).map_err(|_| ())?;
            self.send(stream, wire::VERSION, Body::SyncOpen(summary))
                .await?;
            let (answer, _) = async_wire::read(stream, self.frame, self.counts())
                .await
                .map_err(|_| ())?;
            if answer.version != wire::VERSION {
                return Err(());
            }
            let Some(Body::SyncSummary(answer)) = answer.body else {
                return Err(());
            };
            let remote = sync::read_summary(&answer, self.limits).map_err(|_| ())?;
            sync::check_answer(&mine, &remote).map_err(|_| ())?;
            let names = remote.iter().map(|c| c.collection.clone()).collect();
            (names, remote)
        };
        let writing = async {
            for entry in &remote {
                let index = self
                    .state
                    .shared_index(conn, &entry.collection)
                    .map_err(|_| ())?;
                let compress = self
                    .state
                    .declaration(&entry.collection)
                    .ok_or(())?
                    .compress;
                let mut writer = BatchWriter::new(&index, &entry.buckets);
                while let Some(batch) = writer.next_batch() {
                    if !self.state.still_shares(conn, &entry.collection) {
                        return Err(());
                    }
                    stream.set_write_compression(compress);
                    let result = self.send(stream, 0, Body::SyncBatch(batch)).await;
                    stream.set_write_compression(false);
                    result?;
                }
            }
            stream.close_write().await.map_err(|_| ())
        };
        let reading = async {
            let declarations = names
                .iter()
                .map(|name| {
                    self.state
                        .declaration(name)
                        .map(|d| (name.clone(), d.shared))
                        .ok_or(())
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut reader = BatchReader::new(declarations, self.limits).map_err(|_| ())?;
            loop {
                match async_wire::read(stream, self.frame, self.counts()).await {
                    Err(wire::Error::Eof) => return Ok(()),
                    Err(_) => return Err(()),
                    Ok((env, _)) => {
                        if env.version != 0 {
                            return Err(());
                        }
                        let Some(Body::SyncBatch(batch)) = env.body else {
                            return Err(());
                        };
                        let entries = reader.read(&batch).map_err(|_| ())?;
                        self.state
                            .shared_merge(conn, &batch.collection, &entries)
                            .map_err(|_| ())?;
                    }
                }
            }
        };
        tokio::try_join!(writing, reading)?;
        self.state
            .shared_mark_synced(conn, &names)
            .map_err(|_| ())?;
        Ok(())
    }
}

struct Schedule {
    interval: std::time::Duration,
    debounce: std::time::Duration,
    now: bool,
}

// Timers remain active during an exchange; all asks in flight coalesce into
// one subsequent exchange, as in the Go runner.
async fn run_schedule<F, Fut, D, Closed>(
    mut changes: tokio::sync::watch::Receiver<u64>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
    closed: Closed,
    schedule: Schedule,
    mut run: F,
    due: D,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
    D: Fn() -> bool,
    Closed: std::future::Future,
{
    use std::future::pending;
    use tokio::time::{Instant, MissedTickBehavior};

    let mut interval =
        tokio::time::interval_at(Instant::now() + schedule.interval, schedule.interval);
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut pending_run = schedule.now;
    let mut debounce_at = None;
    let mut running: Option<tokio::task::JoinHandle<()>> = None;
    tokio::pin!(closed);
    loop {
        if *stopped.borrow() {
            break;
        }
        if pending_run && running.is_none() {
            pending_run = false;
            running = Some(tokio::spawn(run()));
        }
        tokio::select! {
            _ = &mut closed => break,
            changed = stopped.changed() => {
                if changed.is_err() || *stopped.borrow() { break; }
            },
            changed = changes.changed() => {
                if changed.is_err() { break; }
                debounce_at = Some(Instant::now() + schedule.debounce);
            },
            _ = interval.tick() => {
                if due() { pending_run = true; }
            },
            _ = async {
                match debounce_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => pending::<()>().await,
                }
            } => {
                debounce_at = None;
                pending_run = true;
            },
            _ = async {
                match running.as_mut() {
                    Some(task) => { let _ = task.await; },
                    None => pending::<()>().await,
                }
            } => running = None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, time::Duration};
    use tokio::sync::{mpsc, watch};

    #[tokio::test(start_paused = true)]
    async fn schedule_coalesces_changes_and_ticks_during_an_exchange() {
        let (changes, changed) = watch::channel(0);
        let (stopped, stop) = watch::channel(false);
        let (starts, mut started) = mpsc::channel(4);
        let releases = Arc::new(Semaphore::new(0));
        let task = tokio::spawn(run_schedule(
            changed,
            stop,
            pending::<()>(),
            Schedule {
                interval: Duration::from_secs(5),
                debounce: Duration::from_secs(2),
                now: true,
            },
            {
                let releases = releases.clone();
                move || {
                    let starts = starts.clone();
                    let releases = releases.clone();
                    async move {
                        starts.send(()).await.unwrap();
                        releases.acquire().await.unwrap().forget();
                    }
                }
            },
            || true,
        ));
        started.recv().await.unwrap();
        changes.send_replace(1);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        changes.send_replace(2);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        releases.add_permits(1);
        tokio::time::timeout(Duration::from_millis(1), started.recv())
            .await
            .unwrap()
            .unwrap();
        // Several timer ticks during the second exchange ask for only one more.
        tokio::time::advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        releases.add_permits(1);
        tokio::time::timeout(Duration::from_millis(1), started.recv())
            .await
            .unwrap()
            .unwrap();
        releases.add_permits(1);
        tokio::task::yield_now().await;
        assert!(started.try_recv().is_err());
        stopped.send_replace(true);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn schedule_debounces_changes_without_periodic_member_sync_and_stops() {
        let (changes, changed) = watch::channel(0);
        let (stopped, stop) = watch::channel(false);
        let (starts, mut started) = mpsc::channel(4);
        let task = tokio::spawn(run_schedule(
            changed,
            stop,
            pending::<()>(),
            Schedule {
                interval: Duration::from_secs(5),
                debounce: Duration::from_secs(2),
                now: false,
            },
            move || {
                let starts = starts.clone();
                async move {
                    starts.send(()).await.unwrap();
                }
            },
            || false,
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;
        assert!(started.try_recv().is_err());
        changes.send_replace(1);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        changes.send_replace(2);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(started.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_millis(1), started.recv())
            .await
            .unwrap()
            .unwrap();
        stopped.send_replace(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn stopping_the_runner_allows_an_active_exchange_to_finish() {
        let (_changes, changed) = watch::channel(0);
        let (stopped, stop) = watch::channel(false);
        let (starts, mut started) = mpsc::channel(1);
        let (ends, mut ended) = mpsc::channel(1);
        let releases = Arc::new(Semaphore::new(0));
        let task = tokio::spawn(run_schedule(
            changed,
            stop,
            pending::<()>(),
            Schedule {
                interval: Duration::from_secs(60),
                debounce: Duration::from_secs(1),
                now: true,
            },
            {
                let releases = releases.clone();
                move || {
                    let (starts, ends, releases) = (starts.clone(), ends.clone(), releases.clone());
                    async move {
                        starts.send(()).await.unwrap();
                        releases.acquire().await.unwrap().forget();
                        ends.send(()).await.unwrap();
                    }
                }
            },
            || true,
        ));
        started.recv().await.unwrap();
        stopped.send_replace(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert!(ended.try_recv().is_err());
        releases.add_permits(1);
        tokio::time::timeout(Duration::from_secs(1), ended.recv())
            .await
            .unwrap()
            .unwrap();
    }
}
