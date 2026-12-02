use super::{MAX_BLOCK, Writer};
use std::{
    io,
    sync::{Arc, Mutex, MutexGuard},
};
use tokio::{
    io::AsyncWrite,
    sync::Notify,
    time::{Instant, timeout_at},
};

/// A queued write, drain, or shutdown failure.
#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// The write deadline expired; queued blocks are still sent.
    #[error("compression write deadline exceeded after {written} bytes")]
    Deadline {
        /// Bytes accepted from the current write.
        written: usize,
    },
    /// The write side has closed.
    #[error("compression write side closed")]
    Closed,
    /// The underlying writer failed.
    #[error("compression writer failed: {0}")]
    Writer(String),
    /// The credit-aware writer failed after accepting a prefix.
    #[error("compression writer failed after {written} bytes: {source}")]
    Write {
        /// Bytes accepted before the failure.
        written: usize,
        /// The original writer error.
        #[source]
        source: std::sync::Arc<super::WriteError>,
    },
}

#[derive(Debug)]
struct State {
    queue: Vec<u8>,
    plain: bool,
    running: bool,
    closing: bool,
    closed: bool,
    error: Option<String>,
}
#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    changed: Notify,
    work: Notify,
}
impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A bounded asynchronous queue in front of a compression writer.
///
/// Up to one block is gathered while another is being sent. Writes of
/// different compression modes are never gathered into the same block.
/// Deadlines limit waits for space and draining, without cancelling data
/// that has already been queued.
pub struct Queue {
    shared: Arc<Shared>,
    deadline: Option<Instant>,
    compress: bool,
    worker: tokio::task::JoinHandle<()>,
    abort_sink: Option<Box<dyn FnOnce() + Send>>,
}
impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("shared", &self.shared)
            .field("deadline", &self.deadline)
            .field("compress", &self.compress)
            .finish_non_exhaustive()
    }
}
impl Queue {
    /// Starts a queue for a writer on the current Tokio runtime.
    ///
    /// `abort` must invalidate the underlying stream and all shared handles
    /// immediately, so an interrupted block cannot be continued. For a sink
    /// whose drop alone closes the stream, an empty callback is sufficient.
    pub fn new<W: AsyncWrite + Unpin + Send + 'static>(
        writer: Writer<W>,
        abort: impl FnOnce() + Send + 'static,
    ) -> Self {
        Self::start(writer, Some(Box::new(abort)))
    }
    /// Starts a queue on a multiplexed stream, resetting it on close or drop.
    ///
    /// The optional budget is shared with other compression streams on the connection.
    pub fn new_mux(stream: crate::mux::Stream, budget: Option<super::Budget>) -> Self {
        let mut reset = stream.clone();
        let writer = match budget {
            Some(budget) => Writer::new_bounded(stream, budget),
            None => Writer::new(stream),
        };
        Self::new(writer, move || {
            let _ = reset.reset(0);
        })
    }
    fn start<W: AsyncWrite + Unpin + Send + 'static>(
        mut writer: Writer<W>,
        abort_sink: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                queue: Vec::new(),
                plain: false,
                running: false,
                closing: false,
                closed: false,
                error: None,
            }),
            changed: Notify::new(),
            work: Notify::new(),
        });
        let worker = Arc::clone(&shared);
        let worker_task = tokio::spawn(async move {
            let mut buffer = Vec::new();
            loop {
                let notified = worker.work.notified();
                let action = {
                    let mut state = worker.lock();
                    if state.closed || state.error.is_some() {
                        state.running = false;
                        0
                    } else if !state.queue.is_empty() {
                        std::mem::swap(&mut buffer, &mut state.queue);
                        let plain = state.plain;
                        state.running = true;
                        if plain { 1 } else { 2 }
                    } else if state.closing {
                        state.running = true;
                        3
                    } else {
                        state.running = false;
                        4
                    }
                };
                worker.changed.notify_waiters();
                match action {
                    0 => break,
                    1 | 2 => {
                        writer.set_compression(action == 2);
                        let result = writer.write_block(&buffer).await;
                        buffer.clear();
                        let mut state = worker.lock();
                        if let Err(e) = result {
                            state.error = Some(e.to_string());
                            state.queue.clear();
                            state.running = false;
                        }
                        // Keep at most two fixed-capacity buffers, and release them when idle.
                        if state.queue.is_empty() {
                            buffer = Vec::new();
                            state.queue = Vec::new();
                        }
                        drop(state);
                        worker.changed.notify_waiters();
                    }
                    3 => {
                        let result = writer.shutdown().await;
                        let mut state = worker.lock();
                        state.closed = true;
                        state.running = false;
                        if let Err(e) = result {
                            state.error = Some(e.to_string());
                        }
                        drop(state);
                        worker.changed.notify_waiters();
                        break;
                    }
                    _ => notified.await,
                }
            }
            worker.changed.notify_waiters();
        });
        Self {
            shared,
            deadline: None,
            compress: true,
            worker: worker_task,
            abort_sink,
        }
    }
    /// Enables or disables compression for later writes.
    pub fn set_compression(&mut self, enabled: bool) {
        self.compress = enabled;
    }
    /// Reports whether later writes request compression.
    pub fn compressing(&self) -> bool {
        let state = self.shared.lock();
        self.compress && !state.closed
    }
    /// Sets the deadline for waiting for queue space and draining.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
        self.shared.changed.notify_waiters();
    }
    /// Queues bytes in blocks, returning once they are accepted.
    pub async fn write(&mut self, mut data: &[u8]) -> Result<usize, QueueError> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = self.shared.lock();
                if let Some(error) = &state.error {
                    return Err(QueueError::Writer(error.clone()));
                }
                if state.closing || state.closed {
                    return Err(QueueError::Closed);
                }
                if self.deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(QueueError::Deadline { written });
                }
                if state.queue.len() < MAX_BLOCK
                    && (state.queue.is_empty() || state.plain != self.compress)
                {
                    if state.queue.capacity() == 0 {
                        state.queue = Vec::with_capacity(MAX_BLOCK);
                    }
                    let n = data.len().min(MAX_BLOCK - state.queue.len());
                    state.queue.extend_from_slice(&data[..n]);
                    state.plain = !self.compress;
                    state.running = true;
                    data = &data[n..];
                    written += n;
                }
            }
            self.shared.work.notify_one();
            if data.is_empty() {
                return Ok(written);
            }
            if let Some(deadline) = self.deadline {
                if timeout_at(deadline, &mut notified).await.is_err() {
                    return Err(QueueError::Deadline { written });
                }
            } else {
                notified.await;
            }
        }
    }
    /// Waits for all previously queued blocks to be handed to the sink.
    pub async fn drain(&mut self) -> Result<(), QueueError> {
        self.wait(false).await
    }
    /// Waits for all queued blocks without applying the write deadline.
    pub async fn flush(&mut self) -> Result<(), QueueError> {
        self.wait(true).await
    }
    async fn wait(&self, unlimited: bool) -> Result<(), QueueError> {
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.shared.lock();
                if !state.running && state.queue.is_empty() {
                    return match &state.error {
                        Some(e) => Err(QueueError::Writer(e.clone())),
                        None => Ok(()),
                    };
                }
                if !unlimited && self.deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(QueueError::Deadline { written: 0 });
                }
            }
            if let Some(deadline) = self.deadline.filter(|_| !unlimited) {
                if timeout_at(deadline, &mut notified).await.is_err() {
                    return Err(QueueError::Deadline { written: 0 });
                }
            } else {
                notified.await;
            }
        }
    }
    /// Ends the write direction after all queued blocks are sent.
    pub async fn close_write(&mut self) -> Result<(), QueueError> {
        let mut state = self.shared.lock();
        if let Some(e) = &state.error {
            return Err(QueueError::Writer(e.clone()));
        }
        if !state.closing && !state.closed {
            state.closing = true;
            state.running = true;
        }
        drop(state);
        self.shared.work.notify_one();
        Ok(())
    }
    /// Discards queued data, aborts the worker, and drops its sink.
    /// The optional abort callback runs first to reset shared stream handles.
    pub fn close(&mut self) {
        let mut state = self.shared.lock();
        let abort = !state.closed;
        state.closed = true;
        state.running = false;
        state.queue = Vec::new();
        drop(state);
        if abort {
            if let Some(reset) = self.abort_sink.take() {
                reset();
            }
            self.worker.abort();
        }
        self.shared.changed.notify_waiters();
    }
}
impl Drop for Queue {
    fn drop(&mut self) {
        self.close();
    }
}
impl From<QueueError> for io::Error {
    fn from(value: QueueError) -> Self {
        let kind = match value {
            QueueError::Deadline { .. } => io::ErrorKind::TimedOut,
            QueueError::Closed => io::ErrorKind::BrokenPipe,
            QueueError::Writer(_) => io::ErrorKind::Other,
            QueueError::Write { ref source, .. } => match source.as_ref() {
                super::WriteError::Io(e) => e.kind(),
                _ => io::ErrorKind::Other,
            },
        };
        io::Error::new(kind, value)
    }
}
