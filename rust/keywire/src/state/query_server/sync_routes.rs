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
        let mut changes = self.state.shared_changes();
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + self.timeouts.interval,
            self.timeouts.interval,
        );
        let mut pending = dialer;
        loop {
            if pending && let Ok(_permit) = slots.clone().try_acquire_owned() {
                self.initiate(&conn).await;
            }
            tokio::select! {
                _ = conn.closed() => break,
                changed = changes.changed() => {
                    if changed.is_err() || self.state.is_stopped() { break; }
                    let delay = tokio::time::sleep(self.timeouts.debounce);
                    tokio::pin!(delay);
                    loop {
                        tokio::select! {
                            _ = conn.closed() => return,
                            result = changes.changed() => {
                                if result.is_err() { return; }
                                delay.as_mut().reset(tokio::time::Instant::now() + self.timeouts.debounce);
                            },
                            _ = &mut delay => break,
                        }
                    }
                    pending = true;
                }
                _ = interval.tick() => {
                    pending = matches!(conn.admitted(), Some((Role::Owner, Role::Owner)));
                }
            }
        }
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
