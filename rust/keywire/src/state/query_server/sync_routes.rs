//! Shared anti-entropy exchanges on State extension streams.
use super::*;
use crate::state::{
    owned::OwnedState,
    sync::{self, BatchReader, BatchWriter},
};
use std::collections::BTreeMap;
use tokio::sync::OwnedSemaphorePermit;

tokio::task_local! {
    static RUNNER_WORK: crate::state::owned::WorkGuard;
}

pub(super) struct SyncRoutes {
    state: Arc<OwnedState>,
    service: u8,
    limits: Limits,
    timeouts: Timeouts,
    frame: usize,
    connections: Mutex<BTreeMap<[u8; 32], Arc<Semaphore>>>,
    workers: Arc<Semaphore>,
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
            // A timed-out store may ignore cancellation; keep its worker slot
            // until it returns so repeated timeouts cannot grow the queue.
            workers: Arc::new(Semaphore::new((limits.syncs_per_conn * 16) as usize)),
        }))
    }
    async fn store_work<T: Send + 'static>(
        &self,
        work: impl FnOnce(crate::state::store::Cancellation) -> Result<T, ()> + Send + 'static,
    ) -> Result<T, ()> {
        let permit = self.workers.clone().try_acquire_owned().map_err(|_| ())?;
        let cancellation = crate::state::store::Cancellation::new();
        let task_cancellation = cancellation.clone();
        let _cancel = CancelStoreWork(cancellation);
        let tracked_work = track_work().or_else(|| RUNNER_WORK.try_with(|work| work.child()).ok());
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _tracked_work = tracked_work;
            work(task_cancellation)
        })
        .await
        .map_err(|_| ())?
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
        let Some(work) = self.state.begin_work() else {
            return;
        };
        let routes = self.clone();
        tokio::spawn(async move {
            routes.run(conn, slots, dialer, work).await;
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
    async fn run(
        self: Arc<Self>,
        conn: Conn,
        slots: Arc<Semaphore>,
        dialer: bool,
        work: crate::state::owned::WorkGuard,
    ) {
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
                let work = work.child();
                async move {
                    RUNNER_WORK
                        .scope(work, async move {
                            if let Ok(_permit) = slots.try_acquire_owned() {
                                routes.initiate(&conn).await;
                            }
                        })
                        .await;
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
            _ = conn.closed() => Some(1),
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
            self.purge(conn, &names).await?;
            let summary = self.state.shared_summary(conn, &names).map_err(|_| ())?;
            self.send(stream, wire::VERSION, Body::SyncSummary(summary))
                .await?;
            (names, selected)
        } else {
            self.purge(conn, &mine).await?;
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
                        let state = self.state.clone();
                        let conn = conn.clone();
                        let collection = batch.collection;
                        self.store_work(move |cancellation| {
                            state
                                .shared_merge(&conn, &collection, &entries, &cancellation)
                                .map_err(|_| ())
                        })
                        .await?;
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

    async fn purge(&self, _conn: &Conn, names: &[String]) -> Result<(), ()> {
        let state = self.state.clone();
        let names = names.to_vec();
        self.store_work(move |cancellation| {
            state.shared_purge(&names, &cancellation).map_err(|_| ())
        })
        .await
    }
}

struct CancelStoreWork(crate::state::store::Cancellation);
impl Drop for CancelStoreWork {
    fn drop(&mut self) {
        self.0.cancel();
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
    if let Some(task) = running {
        let _ = task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, time::Duration};
    use tokio::sync::{mpsc, watch};

    #[tokio::test]
    async fn role_loss_mid_exchange_resets_stream_and_discards_first_batch() {
        use crate::{
            compress::negotiation::Mode,
            connection::HandshakeConfig,
            identity::{Keypair, Signer},
            network::{
                Config, Network,
                extension::{Attachment, Extension, RoleFeed},
            },
            path::FramedStream,
            proto::v1::RecordPayload,
            roster::{
                network_id, record,
                store::{MemoryStore, Roster},
            },
            state::{
                collections::{Collection, Declarations},
                store::{MemLimits, MemStore, Store},
            },
        };
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        };
        let signer = Signer::from_seed(&[9; 32]);
        let second_signer = Signer::from_seed(&[8; 32]);
        let id = network_id(&signer.public(), "keywire").unwrap();
        let local_key = Keypair::from_private([1; 32]);
        let remote_key = Keypair::from_private([2; 32]);
        let records = [
            (local_key.public, signer.public()),
            (remote_key.public, second_signer.public()),
        ]
        .into_iter()
        .enumerate()
        .map(|(n, (key, signing))| {
            record::sign(
                &signer,
                &id,
                &RecordPayload {
                    kind: 3,
                    seq: 1,
                    subject_noise_key: key.to_vec().into(),
                    subject_signing_key: signing.to_vec().into(),
                    name: format!("owner{n}"),
                    node_id: vec![n as u8 + 1; 16].into(),
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
        let roster = || {
            let (roster, _) =
                Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
            roster.apply(&records, now()).unwrap();
            Arc::new(roster)
        };
        let host = Arc::new(
            crate::hostsecret::HostSecret::new(
                std::env::temp_dir()
                    .join(format!("keywire-sync-role-{}/loopback", std::process::id())),
                "test-host",
            )
            .unwrap(),
        );
        let config = |keypair, extension| Config {
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: id,
                keypair,
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: roster(),
            domain: Default::default(),
            host_secret: Some(host.clone()),
            limits: crate::limits::Limits::default(),
            compression: Mode::Auto,
            passive: true,
            stun: Vec::new(),
            extensions: vec![extension],
        };
        let limits = Limits::default();
        let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
        let state = Arc::new(
            OwnedState::open(
                store.clone(),
                Declarations::new(vec![Collection::shared("secret")], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
        server.serve_collections(state.clone()).unwrap();
        let mut extension = server.extension().unwrap();
        let original_attach = extension.attach.clone().unwrap();
        let feed = RoleFeed::new(Some(Role::Owner));
        let attach_feed = feed.clone();
        extension.attach = Some(Arc::new(move |attachment| {
            original_attach(Attachment {
                local_key: attachment.local_key,
                role: attach_feed.clone(),
            })
        }));
        let local = Network::new(config(local_key, extension)).unwrap();
        let remote = Network::new(config(
            remote_key.clone(),
            Extension::new(16, |_, _| async {}).unwrap(),
        ))
        .unwrap();
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            remote.dial_path(FramedStream::new(left), local.local_key()),
            local.accept_path(FramedStream::new(right))
        );
        let conn = dial.unwrap();
        accept.unwrap();
        let frame = limits::frame_bound(limits, &[]).unwrap();
        let counts = wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        };
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let summary = state::SyncSummary {
            collections: vec![state::CollectionDigests {
                collection: "secret".into(),
                buckets: vec![vec![0; 32].into(); 16],
            }],
        };
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::SyncOpen(summary)),
            },
            frame,
        )
        .await
        .unwrap();
        let (answer, _) = async_wire::read(&stream, frame, counts).await.unwrap();
        assert!(matches!(answer.body, Some(Body::SyncSummary(_))));
        let batch = |name: &str| state::Envelope {
            version: 0,
            body: Some(Body::SyncBatch(state::SyncBatch {
                collection: "secret".into(),
                entries: vec![state::SharedEntry {
                    id: name.into(),
                    value: b"value".to_vec().into(),
                    time_ms: now() as u64,
                    writer: remote_key.public.to_vec().into(),
                    ..Default::default()
                }],
            })),
        };
        async_wire::write(&stream, &batch("first"), frame)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(state.get("secret", "first"), Ok(Some(_))) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        feed.set(Some(Role::Member), false);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(
                state.get("secret", "first"),
                Err(crate::state::owned::Error::Forbidden)
            ) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let _ = async_wire::write(&stream, &batch("second"), frame).await;
        tokio::time::timeout(Duration::from_secs(5), stream.ended())
            .await
            .unwrap();
        let error = stream.read(&mut [0; 1]).await.unwrap_err();
        let crate::connection_stream::StreamError::Io(error) = error else {
            panic!("unexpected stream error")
        };
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<crate::mux::ResetError>()),
            Some(&crate::mux::ResetError {
                code: 0,
                remote: true
            })
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while !store
                .read_rows("secret", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        remote.close();
        local.close();
        state.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn owners_replicate_on_interval_without_a_push() {
        use crate::{
            compress::negotiation::Mode,
            connection::HandshakeConfig,
            identity::{Keypair, Signer},
            network::{Config, Network},
            path::FramedStream,
            proto::v1::RecordPayload,
            roster::{
                network_id, record,
                store::{MemoryStore, Roster},
            },
            state::{
                collections::{Collection, Declarations},
                store::{MemLimits, MemStore},
            },
        };
        let signer = Signer::from_seed(&[9; 32]);
        let other_signer = Signer::from_seed(&[8; 32]);
        let id = network_id(&signer.public(), "keywire").unwrap();
        let first_key = Keypair::from_private([1; 32]);
        let second_key = Keypair::from_private([2; 32]);
        let records = [
            (first_key.public, signer.public()),
            (second_key.public, other_signer.public()),
        ]
        .into_iter()
        .enumerate()
        .map(|(n, (key, signing))| {
            record::sign(
                &signer,
                &id,
                &RecordPayload {
                    kind: 3,
                    seq: 1,
                    subject_noise_key: key.to_vec().into(),
                    subject_signing_key: signing.to_vec().into(),
                    name: format!("owner{n}"),
                    node_id: vec![n as u8 + 1; 16].into(),
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64
        };
        let roster = || {
            let (roster, _) =
                Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
            roster.apply(&records, now()).unwrap();
            Arc::new(roster)
        };
        let host = Arc::new(
            crate::hostsecret::HostSecret::new(
                std::env::temp_dir().join(format!(
                    "keywire-sync-interval-{}/loopback",
                    std::process::id()
                )),
                "test-host",
            )
            .unwrap(),
        );
        let config = |keypair, extension| Config {
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: id,
                keypair,
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: roster(),
            domain: Default::default(),
            host_secret: Some(host.clone()),
            limits: crate::limits::Limits::default(),
            compression: Mode::Auto,
            passive: true,
            stun: Vec::new(),
            extensions: vec![extension],
        };
        let limits = Limits::default();
        let state = || {
            Arc::new(
                OwnedState::open(
                    Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                    Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap(),
                    limits,
                )
                .unwrap(),
            )
        };
        let first = state();
        let second = state();
        let timeouts = Timeouts {
            interval: Duration::from_secs(1),
            debounce: Duration::from_secs(3_600),
            ..Default::default()
        };
        let first_server = QueryServer::new(16, limits, timeouts, 1).unwrap();
        let second_server = QueryServer::new(16, limits, timeouts, 1).unwrap();
        first_server.serve_collections(first.clone()).unwrap();
        second_server.serve_collections(second.clone()).unwrap();
        let first_net = Network::new(config(first_key, first_server.extension().unwrap())).unwrap();
        let second_net =
            Network::new(config(second_key, second_server.extension().unwrap())).unwrap();
        first
            .update(|tx| tx.put("shared", "initial", b"one"))
            .unwrap();
        let started = tokio::time::Instant::now();
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            second_net.dial_path(FramedStream::new(left), first_net.local_key()),
            first_net.accept_path(FramedStream::new(right))
        );
        dial.unwrap();
        accept.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(second.get("shared", "initial"), Ok(Some(_))) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        first
            .update(|tx| tx.put("shared", "later", b"two"))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(second.get("shared", "later"), Ok(Some(_))) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(started.elapsed() >= Duration::from_secs(1));
        first_net.close();
        second_net.close();
        first.close_async().await.unwrap();
        second.close_async().await.unwrap();
    }

    #[tokio::test]
    async fn close_waits_for_cancelled_runner_store_work() {
        use crate::state::{
            collections::Declarations,
            store::{MemLimits, MemStore},
        };
        let limits = Limits {
            syncs_per_conn: 1,
            ..Limits::default()
        };
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let routes = SyncRoutes::new(
            state.clone(),
            16,
            limits,
            Timeouts::default().with_defaults().unwrap(),
        )
        .unwrap();
        let (entered, waiting) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let work = state.begin_work().unwrap();
        let runner = tokio::spawn(RUNNER_WORK.scope(work, async move {
            routes
                .store_work(move |_| {
                    let _ = entered.send(());
                    let _ = blocked.recv();
                    Ok(())
                })
                .await
        }));
        waiting.await.unwrap();
        runner.abort();
        let _ = runner.await;
        let closing = state.close_async();
        tokio::pin!(closing);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut closing)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), closing)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn cancelled_store_work_retains_its_slot_until_the_worker_returns() {
        use crate::state::{
            collections::Declarations,
            store::{MemLimits, MemStore},
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        let limits = Limits {
            syncs_per_conn: 1,
            ..Default::default()
        };
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let routes = SyncRoutes::new(
            state.clone(),
            16,
            limits,
            Timeouts::default().with_defaults().unwrap(),
        )
        .unwrap();
        let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        struct Release(Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>);
        impl Drop for Release {
            fn drop(&mut self) {
                let (lock, wake) = &*self.0;
                *lock.lock().unwrap_or_else(|error| error.into_inner()) = true;
                wake.notify_all();
            }
        }
        let _release = Release(gate.clone());
        let started = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let routes = routes.clone();
            let gate = gate.clone();
            let started = started.clone();
            tasks.push(tokio::spawn(async move {
                routes
                    .store_work(move |_| {
                        started.fetch_add(1, Ordering::SeqCst);
                        let (lock, wake) = &*gate;
                        let mut open = lock.lock().unwrap();
                        while !*open {
                            open = wake.wait(open).unwrap();
                        }
                        Ok(())
                    })
                    .await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while started.load(Ordering::SeqCst) != 16 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        assert!(routes.store_work(|_| Ok(())).await.is_err());
        let (lock, wake) = &*gate;
        *lock.lock().unwrap() = true;
        wake.notify_all();
        tokio::time::timeout(Duration::from_secs(5), async {
            while routes.workers.available_permits() != 16 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        routes.store_work(|_| Ok(())).await.unwrap();
        state.close_async().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn owner_schedule_runs_at_connect_and_each_interval_without_changes() {
        let (_changes, changed) = watch::channel(0);
        let (stopped, stop) = watch::channel(false);
        let (starts, mut started) = mpsc::channel(4);
        let task = tokio::spawn(run_schedule(
            changed,
            stop,
            pending::<()>(),
            Schedule {
                interval: Duration::from_secs(5),
                debounce: Duration::from_secs(3_600),
                now: true,
            },
            move || {
                let starts = starts.clone();
                async move {
                    starts.send(()).await.unwrap();
                }
            },
            || true,
        ));
        started.recv().await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(started.try_recv().is_err());
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_millis(1), started.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::time::timeout(Duration::from_millis(1), started.recv())
            .await
            .unwrap()
            .unwrap();
        stopped.send_replace(true);
        task.await.unwrap();
    }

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
    async fn stopping_the_runner_waits_for_an_active_exchange_to_finish() {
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
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert!(ended.try_recv().is_err());
        releases.add_permits(1);
        tokio::time::timeout(Duration::from_secs(1), ended.recv())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
}
