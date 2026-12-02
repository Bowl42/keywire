use super::{Budget, MAX_BLOCK, QueueError, ReservedWriter, Sink, WriteError, budget::Lease};
use std::{
    io,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Notify, watch},
    time::{Instant, timeout_at},
};

const QUIET_GAP: Duration = Duration::from_micros(20);
#[derive(Debug)]
struct State {
    queued: Vec<u8>,
    plain: bool,
    running: bool,
    closing: bool,
    closed: bool,
    error: Option<Arc<WriteError>>,
    budget: Option<Budget>,
    lease: Option<Lease>,
    helper_lease: Option<Lease>,
    helper: bool,
    reserved: bool,
    last: Option<Instant>,
    compress: bool,
    deadline: Option<Instant>,
}
impl State {
    fn reserve(&mut self) -> bool {
        if self.reserved {
            return true;
        }
        if let Some(budget) = &self.budget {
            let Some(lease) = budget.reserve_queue() else {
                return false;
            };
            self.lease = Some(lease);
            self.helper_lease = budget.reserve_helper();
            self.helper = self.helper_lease.is_some();
        } else {
            self.helper = true;
        }
        self.reserved = true;
        true
    }
    fn size(&self) -> usize {
        if self.helper {
            2 * MAX_BLOCK
        } else {
            MAX_BLOCK
        }
    }
    fn release(&mut self) {
        self.queued = Vec::new();
        self.lease = None;
        self.helper_lease = None;
        self.helper = false;
        self.reserved = false;
    }
}
#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    changed: Notify,
    handles: AtomicUsize,
    deadline_tx: watch::Sender<Option<Instant>>,
}
impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct DirectGuard<S: Sink + 'static> {
    shared: Arc<Shared>,
    writer: Arc<AsyncMutex<ReservedWriter<S>>>,
    complete: bool,
}
impl<S: Sink + 'static> Drop for DirectGuard<S> {
    fn drop(&mut self) {
        if !self.complete {
            let mut state = self.shared.lock();
            state.running = false;
            state.error = Some(Arc::new(WriteError::Interrupted));
            state.release();
            let closed = state.closed;
            drop(state);
            if closed && let Ok(mut writer) = self.writer.try_lock() {
                writer.close_encoder();
            }
            self.shared.changed.notify_waiters();
        }
    }
}

/// A bounded burst-gathering queue for a credit-aware compression writer.
///
/// A quiet write runs in its caller. Bursts are gathered in a block-sized
/// buffer, then sent in a Tokio task. Queued data ignores the write deadline;
/// `drain` applies it while waiting for the queue to be handed to the sink.
#[derive(Debug)]
pub struct ReservedQueue<S: Sink + 'static> {
    writer: Arc<AsyncMutex<ReservedWriter<S>>>,
    shared: Arc<Shared>,
}
impl<S: Sink + 'static> ReservedQueue<S> {
    /// Wraps a credit-aware writer. A queue takes budget only while active.
    pub fn new(writer: ReservedWriter<S>) -> Self {
        let budget = writer.budget();
        let (deadline_tx, _) = watch::channel(None);
        Self {
            writer: Arc::new(AsyncMutex::new(writer)),
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    queued: Vec::new(),
                    plain: false,
                    running: false,
                    closing: false,
                    closed: false,
                    error: None,
                    budget,
                    lease: None,
                    helper_lease: None,
                    helper: false,
                    reserved: false,
                    last: None,
                    compress: true,
                    deadline: None,
                }),
                changed: Notify::new(),
                handles: AtomicUsize::new(1),
                deadline_tx,
            }),
        }
    }
    /// Enables or disables compression for later writes.
    pub fn set_compression(&self, enabled: bool) {
        self.shared.lock().compress = enabled;
    }
    /// Reports whether later writes request compression.
    pub fn compressing(&self) -> bool {
        let state = self.shared.lock();
        state.compress && !state.closed
    }
    /// Sets the deadline for waiting for queue space and draining.
    pub fn set_deadline(&self, deadline: Option<Instant>) {
        let mut state = self.shared.lock();
        state.deadline = deadline;
        self.shared.deadline_tx.send_replace(deadline);
        drop(state);
        self.shared.changed.notify_waiters();
    }
    fn spawn(&self) {
        let writer = Arc::clone(&self.writer);
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            let mut spare = Vec::new();
            let mut helper = if shared.lock().helper {
                Some(super::Encoder::new())
            } else {
                None
            };
            loop {
                let action = {
                    let mut state = shared.lock();
                    if state.closed {
                        drop(std::mem::take(&mut spare));
                        drop(helper.take());
                        state.release();
                        4
                    } else if state.error.is_some() {
                        drop(std::mem::take(&mut spare));
                        drop(helper.take());
                        state.release();
                        if state.closing {
                            3
                        } else {
                            state.running = false;
                            0
                        }
                    } else if !state.queued.is_empty() {
                        std::mem::swap(&mut spare, &mut state.queued);
                        if state.plain { 1 } else { 2 }
                    } else if state.closing {
                        3
                    } else {
                        state.running = false;
                        drop(std::mem::take(&mut spare));
                        drop(helper.take());
                        state.release();
                        0
                    }
                };
                shared.changed.notify_waiters();
                match action {
                    0 => break,
                    4 => {
                        writer.lock().await.close_encoder();
                        shared.lock().running = false;
                        shared.changed.notify_waiters();
                        break;
                    }
                    1 | 2 => {
                        let mut writer = writer.lock().await;
                        writer.set_compression(action == 2);
                        let result = if action == 2 && spare.len() > MAX_BLOCK && helper.is_some() {
                            let data = Arc::new(std::mem::take(&mut spare));
                            let Some(encoder) = helper.take() else {
                                break;
                            };
                            let result = writer.write_pair(Arc::clone(&data), encoder).await;
                            spare = Arc::try_unwrap(data).unwrap_or_default();
                            result
                                .map(|encoder| {
                                    helper = Some(encoder);
                                })
                                .map_err(Arc::new)
                        } else {
                            writer
                                .write(&spare, true)
                                .await
                                .map(|_| ())
                                .map_err(|e| Arc::new(e.source))
                        };
                        drop(writer);
                        spare.clear();
                        if let Err(e) = result {
                            let mut state = shared.lock();
                            state.error = Some(e);
                            drop(std::mem::take(&mut spare));
                            drop(helper.take());
                            state.release();
                            drop(state);
                            shared.changed.notify_waiters();
                            continue;
                        }
                    }
                    _ => {
                        let result = writer.lock().await.shutdown().await;
                        let mut state = shared.lock();
                        state.running = false;
                        state.closed = true;
                        drop(std::mem::take(&mut spare));
                        drop(helper.take());
                        state.release();
                        if let Err(e) = result
                            && state.error.is_none()
                        {
                            state.error = Some(Arc::new(e));
                        }
                        drop(state);
                        shared.changed.notify_waiters();
                        break;
                    }
                }
            }
        });
    }
    async fn wait_change(
        &self,
        notified: impl std::future::Future<Output = ()>,
        written: usize,
    ) -> Result<(), QueueError> {
        let deadline = self.shared.lock().deadline;
        if let Some(deadline) = deadline {
            timeout_at(deadline, notified)
                .await
                .map_err(|_| QueueError::Deadline { written })?;
        } else {
            notified.await;
        }
        Ok(())
    }
    /// Writes input or queues it, returning its accepted length.
    pub async fn write(&self, mut data: &[u8]) -> Result<usize, QueueError> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        let compress = self.shared.lock().compress;
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let direct = {
                let mut state = self.shared.lock();
                if let Some(e) = &state.error {
                    return Err(QueueError::Write {
                        written,
                        source: Arc::clone(e),
                    });
                }
                if state.closed || state.closing {
                    return Err(QueueError::Closed);
                }
                if state.deadline.is_some_and(|d| Instant::now() >= d) {
                    return Err(QueueError::Deadline { written });
                }
                let quiet = state.last.is_none_or(|last| last.elapsed() >= QUIET_GAP);
                if !state.running && state.queued.is_empty() && (quiet || !state.reserve()) {
                    state.running = true;
                    true
                } else {
                    if state.queued.len() < state.size()
                        && (state.queued.is_empty() || state.plain != compress)
                    {
                        if !state.reserved && !state.reserve() {
                            false
                        } else {
                            if state.queued.capacity() == 0 {
                                state.queued = Vec::with_capacity(state.size());
                            }
                            let n = data.len().min(state.size() - state.queued.len());
                            state.queued.extend_from_slice(&data[..n]);
                            state.plain = !compress;
                            data = &data[n..];
                            written += n;
                            if !state.running {
                                state.running = true;
                                self.spawn();
                            }
                            state.last = Some(Instant::now());
                            if data.is_empty() {
                                return Ok(written);
                            }
                            false
                        }
                    } else {
                        false
                    }
                }
            };
            if direct {
                let mut guard = DirectGuard {
                    shared: Arc::clone(&self.shared),
                    writer: Arc::clone(&self.writer),
                    complete: false,
                };
                let mut writer = self.writer.lock().await;
                writer.set_compression(compress);
                let mut deadline = self.shared.deadline_tx.subscribe();
                let result = writer.write_with_deadline(data, &mut deadline).await;
                drop(writer);
                guard.complete = true;
                let mut state = self.shared.lock();
                state.last = Some(Instant::now());
                match result {
                    Ok(n) => {
                        written += n;
                    }
                    Err(failure) => {
                        written += failure.written;
                        match failure.source {
                            WriteError::Io(ref e) if e.kind() == io::ErrorKind::TimedOut => {
                                if !state.queued.is_empty() || state.closing {
                                    self.spawn();
                                } else {
                                    state.running = false;
                                    state.release();
                                }
                                let closed = state.closed;
                                drop(state);
                                if closed && let Ok(mut writer) = self.writer.try_lock() {
                                    writer.close_encoder();
                                }
                                self.shared.changed.notify_waiters();
                                return Err(QueueError::Deadline { written });
                            }
                            e => {
                                let source = Arc::new(e);
                                state.error = Some(Arc::clone(&source));
                                state.release();
                                if state.closing && !state.closed {
                                    self.spawn();
                                } else {
                                    state.running = false;
                                }
                                let closed = state.closed;
                                drop(state);
                                if closed && let Ok(mut writer) = self.writer.try_lock() {
                                    writer.close_encoder();
                                }
                                self.shared.changed.notify_waiters();
                                return Err(QueueError::Write { written, source });
                            }
                        }
                    }
                }
                if !state.queued.is_empty() || state.closing {
                    self.spawn();
                } else {
                    state.running = false;
                    state.release();
                }
                let closed = state.closed;
                drop(state);
                if closed && let Ok(mut writer) = self.writer.try_lock() {
                    writer.close_encoder();
                }
                self.shared.changed.notify_waiters();
                return Ok(written);
            }
            self.wait_change(&mut notified, written).await?;
        }
    }
    /// Waits until all queued blocks have been handed to the sink, up to the deadline.
    pub async fn drain(&self) -> Result<(), QueueError> {
        self.wait(false).await
    }
    /// Waits until all queued blocks have been handed to the sink, without a deadline.
    pub async fn flush(&self) -> Result<(), QueueError> {
        self.wait(true).await
    }
    async fn wait(&self, unlimited: bool) -> Result<(), QueueError> {
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let state = self.shared.lock();
                if !state.running {
                    return match &state.error {
                        Some(e) => Err(QueueError::Write {
                            written: 0,
                            source: Arc::clone(e),
                        }),
                        None => Ok(()),
                    };
                }
            }
            if unlimited {
                notified.await;
            } else {
                self.wait_change(&mut notified, 0).await?;
            }
        }
    }
    /// Ends the direction once queued data has been sent. If the queue was
    /// idle, waits for shutdown and returns its error.
    pub async fn close_write(&self) -> Result<(), QueueError> {
        let (wait, error) = {
            let mut state = self.shared.lock();
            let error = state.error.as_ref().map(Arc::clone);
            if !state.closing && !state.closed {
                state.closing = true;
                if !state.running {
                    state.running = true;
                    self.spawn();
                    (true, error)
                } else {
                    (false, error)
                }
            } else {
                (false, error)
            }
        };
        if wait {
            self.wait(true).await
        } else if let Some(source) = error {
            Err(QueueError::Write { written: 0, source })
        } else {
            Ok(())
        }
    }
    /// Drops queued data and waits for a block already being sent to finish.
    pub async fn close(&self) {
        let idle = {
            let mut state = self.shared.lock();
            state.closed = true;
            state.queued = Vec::new();
            let idle = !state.running;
            if idle {
                state.release();
            }
            idle
        };
        if idle {
            if let Ok(mut writer) = self.writer.try_lock() {
                writer.close_encoder();
            }
        } else {
            let _ = self.wait(true).await;
        }
        self.shared.changed.notify_waiters();
    }
}
impl<S: Sink + 'static> Clone for ReservedQueue<S> {
    fn clone(&self) -> Self {
        self.shared.handles.fetch_add(1, Ordering::Relaxed);
        Self {
            writer: Arc::clone(&self.writer),
            shared: Arc::clone(&self.shared),
        }
    }
}
impl<S: Sink + 'static> Drop for ReservedQueue<S> {
    fn drop(&mut self) {
        if self.shared.handles.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        let mut state = self.shared.lock();
        if !state.closing {
            state.closed = true;
            state.queued = Vec::new();
            if !state.running {
                state.release();
            }
        }
        drop(state);
        self.shared.changed.notify_waiters();
    }
}
