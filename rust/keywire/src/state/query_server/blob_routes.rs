//! Bounded blob source and sink routes.
use super::*;
use crate::state::{async_wire::Head, blobtree, shared::valid_name};
use sha2::{Digest, Sha256};
use std::io;
use tokio::sync::{OwnedSemaphorePermit, watch};

/// A blob source or sink failure.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    /// An application refusal safe to send to the peer.
    #[error("blob rejected: {code}: {message}")]
    Rejected {
        /// Machine-readable refusal code.
        code: String,
        /// Human-readable explanation.
        message: String,
    },
    /// A source or sink operation failed.
    #[error("blob operation failed")]
    Internal,
}
/// A random-access blob returned by a source.
pub trait BlobReader: Send + 'static {
    /// Total blob size in bytes.
    fn size(&self) -> u64;
    /// Digest of the concatenated chunk hashes.
    fn digest(&self) -> [u8; 32];
    /// Chunk hashes in order, using the configured chunk size.
    fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError>;
    /// Read bytes at a blob offset; a short read is refused.
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize>;
    /// Release the source; the server calls this once.
    fn close(&mut self) {}
}
/// Opens blobs for reading.
pub trait BlobSource: Send + Sync + 'static {
    /// Open one named variant, or return `None` when absent.
    fn open_blob(
        &self,
        context: QueryContext,
        peer: Peer,
        name: &str,
        variant: &[u8],
    ) -> Result<Option<Box<dyn BlobReader>>, BlobError>;
}
/// One resumable upload attempt.
pub trait BlobUpload: Send + 'static {
    /// Number of verified bytes already held, on a chunk boundary or at size.
    fn held(&self) -> u64;
    /// Store one verified chunk.
    fn write_chunk(
        &mut self,
        context: QueryContext,
        index: u64,
        data: &[u8],
    ) -> Result<(), BlobError>;
    /// Commit all chunks and return the blob name.
    fn commit(&mut self, context: QueryContext, hashes: &[[u8; 32]]) -> Result<String, BlobError>;
    /// Abort an attempt that has not entered commit.
    fn abort(&mut self, context: QueryContext);
}
/// Starts or resumes uploads.
pub trait BlobSink: Send + Sync + 'static {
    /// Begin an upload with a fixed size and digest.
    fn begin_blob(
        &self,
        context: QueryContext,
        peer: Peer,
        prefix: &str,
        size: u64,
        digest: [u8; 32],
    ) -> Result<Box<dyn BlobUpload>, BlobError>;
}
#[derive(Clone)]
struct SourceRoute {
    source: Arc<dyn BlobSource>,
    compressed: bool,
}
#[derive(Clone)]
struct SinkRoute {
    prefix: String,
    sink: Arc<dyn BlobSink>,
}
#[derive(Default)]
pub(super) struct Config {
    pub(super) frozen: bool,
    pub(super) routes: Option<Arc<BlobRoutes>>,
}
/// Bounded source-prefix and exact sink-prefix registrations.
pub struct BlobRoutes {
    pub(super) limits: Limits,
    pub(super) timeouts: Timeouts,
    sources: Mutex<Table<SourceRoute>>,
    sinks: Mutex<Table<SinkRoute>>,
    reading: Arc<Semaphore>,
    writing: Arc<Semaphore>,
}
impl std::fmt::Debug for BlobRoutes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobRoutes")
            .field("limits", &self.limits)
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}
impl BlobRoutes {
    /// Create bounded source and sink registration tables.
    pub fn new(limits: Limits, timeouts: Timeouts, max_routes: usize) -> Result<Arc<Self>, Error> {
        let limits = limits.with_defaults()?;
        let timeouts = timeouts.with_defaults()?;
        Ok(Arc::new(Self {
            limits,
            timeouts,
            sources: Mutex::new(Table::new(limits.max_name as usize, max_routes, true)?),
            sinks: Mutex::new(Table::new(limits.max_name as usize, max_routes, true)?),
            reading: Arc::new(Semaphore::new(limits.reading as usize)),
            writing: Arc::new(Semaphore::new(limits.writing as usize)),
        }))
    }
    /// Register a source for a name prefix; the longest prefix wins.
    pub fn source(
        &self,
        prefix: &str,
        access: Access,
        compressed: bool,
        source: Arc<dyn BlobSource>,
    ) -> Result<(), Error> {
        self.sources.lock().map_err(|_| Error::Poisoned)?.insert(
            prefix,
            access,
            SourceRoute { source, compressed },
        )?;
        Ok(())
    }
    /// Register a sink for one exact upload prefix, including the empty prefix.
    pub fn sink(&self, prefix: &str, access: Access, sink: Arc<dyn BlobSink>) -> Result<(), Error> {
        if !prefix.is_empty() && !valid_name(prefix, self.limits.max_name as usize) {
            return Err(registration::Error::Name.into());
        }
        self.sinks.lock().map_err(|_| Error::Poisoned)?.insert(
            prefix,
            access,
            SinkRoute {
                prefix: prefix.to_owned(),
                sink,
            },
        )?;
        Ok(())
    }
    pub(super) fn freeze(&self) -> bool {
        let sources = self
            .sources
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .freeze();
        let sinks = self
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .freeze();
        sources || sinks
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
        match env.body {
            Some(Body::ReadBlob(request)) => {
                self.read(server, conn, stream, peer, access, request).await
            }
            Some(Body::WriteBlob(request)) => {
                self.write(server, conn, stream, peer, access, request)
                    .await
            }
            _ => {
                let _ = stream.reset(0).await;
            }
        }
    }
    async fn read(
        &self,
        server: &QueryServer,
        conn: Conn,
        stream: Arc<Stream>,
        peer: Peer,
        access: Access,
        request: state::ReadBlob,
    ) {
        let chunk = request.chunk_size;
        if !valid_name(&request.name, self.limits.max_name as usize)
            || request.variant.len() > blobtree::MAX_VARIANT
            || !blobtree::valid_chunk_size(chunk)
            || (!request.digest.is_empty() && request.digest.len() != 32)
            || (request.from > 0 && request.digest.is_empty())
        {
            let _ = stream.reset(0).await;
            return;
        }
        let route = {
            self.sources
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&request.name)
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
                    &format!("no blob {}", request.name),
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
        let Some(guard) = server.guards.begin(
            conn,
            stream.clone(),
            peer.clone(),
            allowed,
            request.name.clone(),
            Kind::ReadBlob,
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
        let (cancel, cancellation) = watch::channel(false);
        let mut conv = Conversation::new(
            server,
            stream.clone(),
            guard,
            cancel,
            cancellation,
            self.timeouts,
        );
        if !conv.guard.check().await {
            conv.forbidden().await;
            return;
        }
        stream.set_write_compression(route.compressed);
        if chunk != self.limits.chunk_size {
            conv.failure(
                "chunk_size",
                &format!(
                    "this Node's blob chunks are {} bytes",
                    self.limits.chunk_size
                ),
            )
            .await;
            return;
        }
        let Ok(permit) = self.reading.clone().try_acquire_owned() else {
            conv.failure(
                "busy",
                "the Node is serving as many of these as it can; try again",
            )
            .await;
            return;
        };
        conv.timer = BlobTimer::new(self.timeouts);
        let ctx = conv.context();
        let source = route.source;
        let name = request.name.clone();
        let variant = request.variant.to_vec();
        let tracked_work = track_work();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let result = source.open_blob(ctx, peer, &name, &variant);
            match result {
                Ok(Some(reader)) => Ok(Some(SourceLease {
                    reader: Some(reader),
                    permit: Some(permit),
                    work: _tracked_work.as_ref().map(|work| work.child()),
                })),
                Ok(None) => Ok(None),
                Err(error) => Err(error),
            }
        });
        let opened = tokio::select! {
            value = &mut task => value,
            _ = conv.guard.denied() => { conv.forbidden().await; return; },
            _ = stream.ended() => return,
        };
        if matches!(&opened, Ok(Err(_))) && conv.timer.expired() {
            conv.timeout().await;
            return;
        }
        let mut source = match opened {
            Ok(Ok(Some(source))) => source,
            Ok(Ok(None)) => {
                conv.failure("not_found", &format!("no blob {}", request.name))
                    .await;
                return;
            }
            Ok(Err(error)) => {
                conv.application(error).await;
                return;
            }
            Err(_) => {
                conv.failure("internal", "the request failed").await;
                return;
            }
        };
        let max_blob = self.limits.max_blob;
        let tracked_work = track_work();
        let metadata = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let Some(reader) = source.reader.as_mut() else {
                return (source, Err(BlobError::Internal));
            };
            let size = reader.size();
            if size > max_blob {
                return (source, Ok((size, [0; 32], None)));
            }
            let hashes = reader.hashes();
            let digest = reader.digest();
            (source, hashes.map(|hashes| (size, digest, Some(hashes))))
        })
        .await;
        let (returned, metadata) = match metadata {
            Ok(value) => value,
            Err(_) => {
                conv.failure("internal", "the request failed").await;
                return;
            }
        };
        source = returned;
        let (size, digest, hashes) = match metadata {
            Ok(value) => value,
            Err(_) => {
                conv.failure("internal", "the request failed").await;
                return;
            }
        };
        if size > self.limits.max_blob {
            conv.failure("too_large", "the blob is larger than the Node sends")
                .await;
            return;
        }
        let Some(hashes) = hashes else {
            conv.failure("internal", "the request failed").await;
            return;
        };
        let Ok(count) = blobtree::chunks(size, chunk) else {
            conv.failure("internal", "the request failed").await;
            return;
        };
        if count > blobtree::MAX_BLOB_CHUNKS
            || hashes.len() as u64 != count
            || blobtree::digest(&hashes) != digest
        {
            conv.failure("internal", "the request failed").await;
            return;
        }
        if !request.digest.is_empty() && request.digest.as_ref() != digest {
            conv.failure("changed", "the blob is no longer the one resumed")
                .await;
            return;
        }
        if request.from > size || (!request.from.is_multiple_of(chunk) && request.from != size) {
            let _ = stream.reset(0).await;
            return;
        }
        if !conv
            .send(Body::BlobHead(state::BlobHead {
                size,
                digest: digest.to_vec().into(),
            }))
            .await
        {
            return;
        }
        for page in hashes.chunks(blobtree::HASH_PAGE) {
            let mut bytes = Vec::with_capacity(page.len() * 32);
            for hash in page {
                bytes.extend_from_slice(hash);
            }
            if !conv
                .send(Body::BlobHashes(state::BlobHashes {
                    hashes: bytes.into(),
                }))
                .await
            {
                return;
            }
        }
        if !conv.timer.done() {
            conv.timeout().await;
            return;
        }
        let first = match blobtree::chunks(request.from, chunk) {
            Ok(value) => value,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let buffer_size = self
            .limits
            .page_bytes
            .min(chunk)
            .min(size.saturating_sub(request.from).max(1)) as usize;
        let mut buffer = vec![0u8; buffer_size];
        for index in first..count {
            let start = index * chunk;
            let end = start + (size - start).min(chunk);
            let mut offset = start;
            let mut hasher = Sha256::new();
            while offset < end {
                let len = (end - offset).min(buffer.len() as u64) as usize;
                let tracked_work = track_work();
                let mut task = tokio::task::spawn_blocking(move || {
                    let _tracked_work = tracked_work;
                    let result = match source.reader.as_mut() {
                        Some(reader) => reader.read_at(offset, &mut buffer[..len]),
                        None => Err(io::Error::other("source ended")),
                    };
                    (source, buffer, result)
                });
                let result = tokio::select! { value = &mut task => value, _ = conv.guard.denied() => { conv.forbidden().await; return; }, _ = stream.ended() => return };
                let (returned, returned_buffer, read) = match result {
                    Ok(value) => value,
                    Err(_) => {
                        conv.failure("internal", "the request failed").await;
                        return;
                    }
                };
                source = returned;
                buffer = returned_buffer;
                if !matches!(read, Ok(n) if n == len) {
                    conv.failure("internal", "the request failed").await;
                    return;
                }
                hasher.update(&buffer[..len]);
                if !conv
                    .send(Body::Blob(state::Blob {
                        data: buffer[..len].to_vec().into(),
                    }))
                    .await
                {
                    return;
                }
                offset += len as u64;
            }
            if <[u8; 32]>::from(hasher.finalize()) != hashes[index as usize] {
                conv.failure("internal", "the request failed").await;
                return;
            }
            if !conv.timer.done() {
                conv.timeout().await;
                return;
            }
        }
        let _ = stream.close().await;
    }
    async fn write(
        &self,
        server: &QueryServer,
        conn: Conn,
        stream: Arc<Stream>,
        peer: Peer,
        access: Access,
        request: state::WriteBlob,
    ) {
        let chunk = request.chunk_size;
        if (!request.prefix.is_empty()
            && !valid_name(&request.prefix, self.limits.max_name as usize))
            || !blobtree::valid_chunk_size(chunk)
            || request.digest.len() != 32
        {
            let _ = stream.reset(0).await;
            return;
        }
        let route = {
            self.sinks
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&request.prefix)
                .filter(|r| r.handler.prefix == request.prefix)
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
                    &format!("no blobs are written under {}", request.prefix),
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
        let Some(guard) = server.guards.begin(
            conn,
            stream.clone(),
            peer.clone(),
            allowed,
            request.prefix.clone(),
            Kind::WriteBlob,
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
        let (cancel, cancellation) = watch::channel(false);
        let mut conv = Conversation::new(
            server,
            stream.clone(),
            guard,
            cancel,
            cancellation,
            self.timeouts,
        );
        if !conv.guard.check().await {
            conv.forbidden().await;
            return;
        }
        if request.size > self.limits.max_blob {
            conv.failure("too_large", "the blob is larger than the Node takes")
                .await;
            return;
        }
        if chunk != self.limits.chunk_size {
            conv.failure(
                "chunk_size",
                &format!(
                    "this Node's blob chunks are {} bytes",
                    self.limits.chunk_size
                ),
            )
            .await;
            return;
        }
        let Ok(permit) = self.writing.clone().try_acquire_owned() else {
            conv.failure(
                "busy",
                "the Node is serving as many of these as it can; try again",
            )
            .await;
            return;
        };
        conv.timer = BlobTimer::new(self.timeouts);
        let digest = match <[u8; 32]>::try_from(request.digest.as_ref()) {
            Ok(value) => value,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let ctx = conv.context();
        let sink = route.sink;
        let prefix = request.prefix.clone();
        let size = request.size;
        let request_timeout = self.timeouts.request;
        let tracked_work = track_work();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            sink.begin_blob(ctx, peer, &prefix, size, digest)
                .map(|upload| UploadLease {
                    upload: Some(upload),
                    permit: Some(permit),
                    work: _tracked_work.as_ref().map(|work| work.child()),
                    committed: false,
                    request_timeout,
                })
        });
        let result = tokio::select! { value = &mut task => value, _ = conv.guard.denied() => { conv.forbidden().await; return; }, _ = stream.ended() => return };
        if matches!(&result, Ok(Err(_))) && conv.timer.expired() {
            conv.timeout().await;
            return;
        }
        let mut upload = match result {
            Ok(Ok(upload)) => upload,
            Ok(Err(error)) => {
                conv.application(error).await;
                return;
            }
            Err(_) => {
                conv.failure("internal", "the request failed").await;
                return;
            }
        };
        let tracked_work = track_work();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let held = upload.upload.as_ref().map_or(u64::MAX, |up| up.held());
            (upload, held)
        });
        let held_result = tokio::select! { value = &mut task => value, _ = conv.guard.denied() => { conv.forbidden().await; return; }, _ = stream.ended() => return };
        let (returned, held) = match held_result {
            Ok(value) => value,
            Err(_) => {
                conv.failure("internal", "the request failed").await;
                return;
            }
        };
        upload = returned;
        if held > size || (!held.is_multiple_of(chunk) && held != size) {
            conv.failure("internal", "the request failed").await;
            return;
        }
        let Ok(count) = blobtree::chunks(size, chunk) else {
            let _ = stream.reset(0).await;
            return;
        };
        if count > blobtree::MAX_BLOB_CHUNKS {
            conv.failure("too_large", "the blob is larger than the Node takes")
                .await;
            return;
        }
        let Ok(mut hashes) = blobtree::hash_list(count) else {
            conv.failure("too_large", "the blob is larger than the Node takes")
                .await;
            return;
        };
        if !conv.send_ready(held).await {
            return;
        }
        let mut got = 0;
        while got < hashes.len() {
            let env = match conv.recv().await {
                Ok(Some(env)) => env,
                Ok(None) => {
                    conv.failure("short", "the blob ended before its last chunk")
                        .await;
                    return;
                }
                Err(_) => return,
            };
            let Some(Body::BlobHashes(page)) = env.body else {
                let _ = stream.reset(0).await;
                return;
            };
            got = match blobtree::take_hashes(&mut hashes, got, &page.hashes) {
                Ok(value) => value,
                Err(_) => {
                    let _ = stream.reset(0).await;
                    return;
                }
            };
        }
        if blobtree::digest(&hashes) != digest {
            conv.failure("digest", "the hash list is not the blob's digest")
                .await;
            return;
        }
        if !conv.timer.done() {
            conv.timeout().await;
            return;
        }
        let first = match blobtree::chunks(held, chunk) {
            Ok(value) => value,
            Err(_) => {
                let _ = stream.reset(0).await;
                return;
            }
        };
        let mut buffer = Vec::with_capacity(if first < count {
            chunk.min(size) as usize
        } else {
            0
        });
        for index in first..count {
            let want = (size - index * chunk).min(chunk) as usize;
            buffer.clear();
            while buffer.len() < want {
                let env = match conv.recv().await {
                    Ok(Some(env)) => env,
                    Ok(None) => {
                        conv.failure("short", "the blob ended before its last chunk")
                            .await;
                        return;
                    }
                    Err(_) => return,
                };
                let Some(Body::Blob(page)) = env.body else {
                    let _ = stream.reset(0).await;
                    return;
                };
                if page.data.is_empty()
                    || page.data.len() as u64 > self.limits.page_bytes
                    || page.data.len() > want - buffer.len()
                {
                    let _ = stream.reset(0).await;
                    return;
                }
                buffer.extend_from_slice(&page.data);
            }
            if <[u8; 32]>::from(Sha256::digest(&buffer)) != hashes[index as usize] {
                conv.failure("corrupt", &format!("chunk {index} is not its hash"))
                    .await;
                return;
            }
            let ctx = conv.context();
            let tracked_work = track_work();
            let mut task = tokio::task::spawn_blocking(move || {
                let _tracked_work = tracked_work;
                let result = match upload.upload.as_mut() {
                    Some(up) => up.write_chunk(ctx, index, &buffer),
                    None => Err(BlobError::Internal),
                };
                (upload, buffer, result)
            });
            let result = tokio::select! { value = &mut task => value, _ = conv.guard.denied() => { conv.forbidden().await; return; }, _ = stream.ended() => return };
            let (returned, returned_buffer, result) = match result {
                Ok(value) => value,
                Err(_) => {
                    conv.failure("internal", "the request failed").await;
                    return;
                }
            };
            upload = returned;
            buffer = returned_buffer;
            if conv.timer.expired() {
                conv.timeout().await;
                return;
            }
            if let Err(error) = result {
                conv.application(error).await;
                return;
            }
            if !conv.timer.done() {
                conv.timeout().await;
                return;
            }
        }
        match conv.recv().await {
            Ok(None) => {}
            Ok(Some(_)) => {
                let _ = stream.reset(0).await;
                return;
            }
            Err(_) => return,
        }
        if !conv.guard.check().await {
            conv.forbidden().await;
            return;
        }
        upload.committed = true;
        let ctx = conv.context();
        let tracked_work = track_work();
        let mut task = tokio::task::spawn_blocking(move || {
            let _tracked_work = tracked_work;
            let result = match upload.upload.as_mut() {
                Some(up) => up.commit(ctx, &hashes),
                None => Err(BlobError::Internal),
            };
            (upload, result)
        });
        let result = tokio::select! { value = &mut task => value, _ = conv.guard.denied() => { conv.forbidden().await; return; }, _ = stream.ended() => return };
        let (_upload, result) = match result {
            Ok(value) => value,
            Err(_) => {
                conv.failure("internal", "the request failed").await;
                return;
            }
        };
        if conv.timer.expired() {
            conv.timeout().await;
            return;
        }
        let name = match result {
            Ok(value) => value,
            Err(error) => {
                conv.application(error).await;
                return;
            }
        };
        if !conv.timer.done() {
            conv.timeout().await;
            return;
        }
        if conv
            .send(Body::BlobWritten(state::BlobWritten { name }))
            .await
        {
            let _ = stream.close().await;
        }
    }
}
struct BlobTimer {
    end: Instant,
    idle: Instant,
    every: std::time::Duration,
}
impl BlobTimer {
    fn new(timeouts: Timeouts) -> Self {
        let now = Instant::now();
        Self {
            end: now + timeouts.blob,
            idle: now + timeouts.blob_idle,
            every: timeouts.blob_idle,
        }
    }
    fn next(&self) -> Instant {
        self.end.min(self.idle)
    }
    fn expired(&self) -> bool {
        Instant::now() > self.next()
    }
    fn done(&mut self) -> bool {
        if self.expired() {
            false
        } else {
            self.idle = Instant::now() + self.every;
            true
        }
    }
}
struct Conversation<'a> {
    server: &'a QueryServer,
    stream: Arc<Stream>,
    guard: Lease,
    cancel: watch::Sender<bool>,
    cancellation: watch::Receiver<bool>,
    timer: BlobTimer,
    first: bool,
}
impl Drop for Conversation<'_> {
    fn drop(&mut self) {
        self.cancel.send_replace(true);
    }
}
impl<'a> Conversation<'a> {
    fn new(
        server: &'a QueryServer,
        stream: Arc<Stream>,
        guard: Lease,
        cancel: watch::Sender<bool>,
        cancellation: watch::Receiver<bool>,
        timeouts: Timeouts,
    ) -> Self {
        Self {
            server,
            stream,
            guard,
            cancel,
            cancellation,
            timer: BlobTimer::new(timeouts),
            first: true,
        }
    }
    fn context(&self) -> QueryContext {
        QueryContext {
            cancelled: self.cancellation.clone(),
            deadline: Some(self.timer.next()),
        }
    }
    async fn send(&mut self, body: Body) -> bool {
        let write = tokio::select! { result = tokio::time::timeout_at(self.timer.next(), self.guard.begin_write()) => result, _ = self.stream.ended() => return false };
        let write = match write {
            Ok(Some(write)) => write,
            Ok(None) => {
                self.forbidden().await;
                return false;
            }
            Err(_) => {
                observe_timeout("the blob took too long");
                let _ = self.stream.reset(1).await;
                return false;
            }
        };
        let env = state::Envelope {
            version: if self.first { wire::VERSION } else { 0 },
            body: Some(body),
        };
        let result = tokio::time::timeout_at(
            self.timer.next(),
            async_wire::write(self.stream.as_ref(), &env, self.server.frame()),
        )
        .await;
        if result.is_err() {
            observe_timeout("the blob took too long");
        }
        let sent = matches!(result, Ok(Ok(())));
        drop(write);
        if !sent {
            let _ = self.stream.reset(1).await;
            return false;
        }
        self.first = false;
        true
    }
    // The ready response precedes the idle-timed upload frames.
    async fn send_ready(&mut self, held: u64) -> bool {
        let write = tokio::select! {
            result = self.guard.begin_write() => result,
            _ = self.stream.ended() => return false,
        };
        let Some(write) = write else {
            self.forbidden().await;
            return false;
        };
        let env = state::Envelope {
            version: if self.first { wire::VERSION } else { 0 },
            body: Some(Body::BlobReady(state::BlobReady { held })),
        };
        let sent = async_wire::write(self.stream.as_ref(), &env, self.server.frame())
            .await
            .is_ok();
        drop(write);
        if !sent {
            let _ = self.stream.reset(1).await;
            return false;
        }
        self.first = false;
        true
    }
    async fn recv(&mut self) -> Result<Option<state::Envelope>, ()> {
        let counts = wire::Counts {
            page_entries: self.server.limits.page_entries as usize,
            max_collections: self.server.limits.max_collections as usize,
        };
        let result = tokio::select! {
            value = tokio::time::timeout_at(self.timer.next(), async_wire::read(self.stream.as_ref(), self.server.frame(), counts)) => value,
            _ = self.guard.denied() => { self.forbidden().await; return Err(()); },
        };
        match result {
            Err(_) => {
                self.timeout().await;
                Err(())
            }
            Ok(Err(wire::Error::Eof)) => Ok(None),
            Ok(Ok((env, _))) if env.version == 0 => Ok(Some(env)),
            Ok(_) => {
                let _ = self.stream.reset(0).await;
                Err(())
            }
        }
    }
    async fn timeout(&self) {
        self.failure("timeout", "the blob took too long").await;
    }
    async fn application(&self, error: BlobError) {
        match error {
            BlobError::Rejected { code, message }
                if wire::valid_code(&code) && wire::valid_message(&message) =>
            {
                self.failure(&code, &message).await
            }
            _ => self.failure("internal", "the request failed").await,
        }
    }
    async fn forbidden(&self) {
        self.raw_failure("forbidden", "this peer may not make this request")
            .await;
    }
    async fn failure(&self, code: &str, message: &str) {
        let Some(_write) = self.guard.begin_write().await else {
            self.forbidden().await;
            return;
        };
        self.raw_failure(code, message).await;
    }
    async fn raw_failure(&self, code: &str, message: &str) {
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
}
struct SourceLease {
    reader: Option<Box<dyn BlobReader>>,
    permit: Option<OwnedSemaphorePermit>,
    work: Option<crate::state::owned::WorkGuard>,
}
impl Drop for SourceLease {
    fn drop(&mut self) {
        let Some(mut reader) = self.reader.take() else {
            return;
        };
        let permit = self.permit.take();
        let work = self.work.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                let _permit = permit;
                let _work = work;
                reader.close();
            });
        } else {
            let _work = work;
            reader.close();
        }
    }
}
struct UploadLease {
    upload: Option<Box<dyn BlobUpload>>,
    permit: Option<OwnedSemaphorePermit>,
    work: Option<crate::state::owned::WorkGuard>,
    committed: bool,
    request_timeout: std::time::Duration,
}
impl Drop for UploadLease {
    fn drop(&mut self) {
        let Some(mut upload) = self.upload.take() else {
            return;
        };
        let permit = self.permit.take();
        let work = self.work.take();
        if self.committed {
            drop(upload);
            drop(permit);
            return;
        }
        let (cancel, cancellation) = watch::channel(false);
        let context = QueryContext {
            cancelled: cancellation,
            deadline: Some(Instant::now() + self.request_timeout),
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                let _permit = permit;
                let _work = work;
                let _cancel = cancel;
                upload.abort(context);
            });
        } else {
            let _work = work;
            upload.abort(context);
        }
    }
}

#[cfg(test)]
mod timer_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn completed_chunks_renew_idle_but_never_extend_the_attempt() {
        let mut timer = BlobTimer::new(Timeouts {
            blob: Duration::from_secs(5),
            blob_idle: Duration::from_secs(2),
            ..Default::default()
        });
        let start = Instant::now();
        assert_eq!(timer.next(), start + Duration::from_secs(2));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(timer.done());
        assert_eq!(timer.next(), start + Duration::from_secs(4));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(timer.done());
        assert_eq!(timer.next(), start + Duration::from_secs(5));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(timer.done());
        tokio::time::advance(Duration::from_nanos(1)).await;
        assert!(timer.expired());
        assert!(!timer.done());
    }

    #[tokio::test(start_paused = true)]
    async fn expired_idle_cannot_be_renewed() {
        let mut timer = BlobTimer::new(Timeouts {
            blob: Duration::from_secs(5),
            blob_idle: Duration::from_secs(2),
            ..Default::default()
        });
        tokio::time::advance(Duration::from_secs(2) + Duration::from_nanos(1)).await;
        assert!(timer.expired());
        assert!(!timer.done());
    }
}
