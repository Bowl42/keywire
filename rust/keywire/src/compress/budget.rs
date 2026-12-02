use super::writer::EncoderState;
use std::{
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

/// Default compression memory allowance for a connection, in bytes.
pub const DEFAULT_COMPRESSION_MEMORY: usize = 4 * 1024 * 1024;
/// Default idle time before an encoder is given up.
pub const DEFAULT_COMPRESSION_IDLE: Duration = Duration::from_secs(1);
/// A conservative allowance for an encoder and its temporary tables.
pub const ENCODER_BYTES: usize = 200 * 1024;
/// Allowance for a decoding context.
pub const CONTEXT_BYTES: usize = super::WINDOW;
/// Allowance for the queue's two buffers and one encoded block.
pub const QUEUE_BYTES: usize = 3 * super::MAX_BLOCK + super::SLACK + 6;
/// Additional allowance for a queue's helper encoder and larger buffers.
pub const HELPER_BYTES: usize = ENCODER_BYTES + 3 * super::MAX_BLOCK + super::SLACK + 6;
/// Allowance for a compressed body and its sync marker.
pub const BODY_BYTES: usize = super::MAX_BLOCK + super::SLACK + 4;
/// Allowance for one decoded block.
pub const OUT_BYTES: usize = super::MAX_BLOCK;
/// Allowance for a compressed body and decoded output.
pub const DECODE_BLOCK_BYTES: usize = BODY_BYTES + OUT_BYTES;

#[derive(Debug)]
struct Inner {
    limit: usize,
    used: AtomicUsize,
    idle: Duration,
    holders: Mutex<Vec<Weak<Mutex<EncoderState>>>>,
    timer_started: AtomicBool,
    helping: AtomicBool,
}
struct TimerFlag(Weak<Inner>);
impl Drop for TimerFlag {
    fn drop(&mut self) {
        if let Some(inner) = self.0.upgrade() {
            inner.timer_started.store(false, Ordering::Release);
        }
    }
}
/// A shared, fixed-size compression memory allowance.
#[derive(Clone, Debug)]
pub struct Budget {
    inner: Arc<Inner>,
}
impl Default for Budget {
    fn default() -> Self {
        Self::with_idle(DEFAULT_COMPRESSION_MEMORY, DEFAULT_COMPRESSION_IDLE)
    }
}
impl Budget {
    /// Creates an allowance with the default encoder idle time.
    pub fn new(limit: usize) -> Self {
        Self::with_idle(limit, DEFAULT_COMPRESSION_IDLE)
    }
    /// Creates an allowance with a caller-selected idle time; zero disables idle eviction.
    pub fn with_idle(limit: usize, idle: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                limit,
                used: AtomicUsize::new(0),
                idle,
                holders: Mutex::new(Vec::new()),
                timer_started: AtomicBool::new(false),
                helping: AtomicBool::new(false),
            }),
        }
    }
    /// Returns the configured limit in bytes.
    pub fn limit(&self) -> usize {
        self.inner.limit
    }
    /// Returns the currently reserved bytes, releasing idle encoders first.
    pub fn used(&self) -> usize {
        self.sweep_idle();
        self.inner.used.load(Ordering::Acquire)
    }
    fn reserve_raw(&self, n: usize) -> Option<Lease> {
        let mut used = self.inner.used.load(Ordering::Acquire);
        loop {
            let next = used.checked_add(n).filter(|&v| v <= self.inner.limit)?;
            match self.inner.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => used = actual,
            }
        }
        Some(Lease {
            inner: Arc::clone(&self.inner),
            n,
            helper: false,
        })
    }
    pub(crate) fn reserve(&self, n: usize) -> Option<Lease> {
        self.sweep_idle();
        if let Some(lease) = self.reserve_raw(n) {
            return Some(lease);
        }
        let mut holders = self.holders();
        holders.sort_by_key(|s| {
            s.try_lock()
                .map(|v| v.used)
                .unwrap_or_else(|_| Instant::now())
        });
        for encoders in [true, false] {
            for state in &holders {
                if let Ok(mut slot) = state.try_lock() {
                    if encoders {
                        slot.give_up_encoder(self);
                    } else {
                        slot.give_up_context();
                    }
                }
                if let Some(lease) = self.reserve_raw(n) {
                    return Some(lease);
                }
            }
        }
        None
    }
    pub(crate) fn reserve_queue(&self) -> Option<Lease> {
        let mut used = self.inner.used.load(Ordering::Acquire);
        loop {
            let next = used.checked_add(QUEUE_BYTES)?;
            if next.checked_add(ENCODER_BYTES)? > self.inner.limit {
                return None;
            }
            match self.inner.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Lease {
                        inner: Arc::clone(&self.inner),
                        n: QUEUE_BYTES,
                        helper: false,
                    });
                }
                Err(actual) => used = actual,
            }
        }
    }
    pub(crate) fn reserve_helper(&self) -> Option<Lease> {
        if self
            .inner
            .helping
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        let mut used = self.inner.used.load(Ordering::Acquire);
        while let Some(next) = used.checked_add(HELPER_BYTES) {
            if next
                .checked_add(ENCODER_BYTES)
                .is_none_or(|n| n > self.inner.limit)
            {
                break;
            }
            match self.inner.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Lease {
                        inner: Arc::clone(&self.inner),
                        n: HELPER_BYTES,
                        helper: true,
                    });
                }
                Err(actual) => used = actual,
            }
        }
        self.inner.helping.store(false, Ordering::Release);
        None
    }
    pub(crate) fn reserve_context(&self) -> Option<Lease> {
        self.reserve_raw(CONTEXT_BYTES)
    }
    pub(crate) fn register(&self, slot: &Arc<Mutex<EncoderState>>) -> bool {
        let mut holders = self.inner.holders.lock().unwrap_or_else(|e| e.into_inner());
        holders.retain(|w| {
            w.upgrade().is_some_and(|s| match s.try_lock() {
                Ok(slot) => slot.is_holding_memory(),
                Err(_) => true,
            })
        });
        if !holders.iter().any(|w| w.ptr_eq(&Arc::downgrade(slot))) {
            // Every retained writer is charged at least one context when idle.
            // Refuse a new entry if concurrent busy holders fill this bound.
            if holders.len() >= self.inner.limit / CONTEXT_BYTES {
                return false;
            }
            holders.push(Arc::downgrade(slot));
        }
        drop(holders);
        if !self.inner.idle.is_zero()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
            && !self.inner.timer_started.swap(true, Ordering::AcqRel)
        {
            let weak = Arc::downgrade(&self.inner);
            let idle = self.inner.idle;
            let timer_flag = TimerFlag(Weak::clone(&weak));
            handle.spawn(async move {
                let _timer_flag = timer_flag;
                loop {
                    tokio::time::sleep(idle).await;
                    let Some(inner) = weak.upgrade() else {
                        break;
                    };
                    let budget = Budget { inner };
                    budget.sweep_idle();
                }
            });
        }
        true
    }
    fn holders(&self) -> Vec<Arc<Mutex<EncoderState>>> {
        let mut list = self.inner.holders.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.strong_count() > 0);
        list.iter().filter_map(Weak::upgrade).collect()
    }
    fn sweep_idle(&self) {
        if self.inner.idle.is_zero() {
            return;
        }
        let now = Instant::now();
        for state in self.holders() {
            if let Ok(mut slot) = state.try_lock()
                && now.saturating_duration_since(slot.used) >= self.inner.idle
            {
                slot.give_up_encoder(self);
            }
        }
    }
}
#[derive(Debug)]
pub(crate) struct Lease {
    inner: Arc<Inner>,
    n: usize,
    helper: bool,
}
impl Lease {
    pub(crate) fn split(&mut self, n: usize) -> Self {
        debug_assert!(n <= self.n && !self.helper);
        self.n -= n;
        Self {
            inner: Arc::clone(&self.inner),
            n,
            helper: false,
        }
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.inner.used.fetch_sub(self.n, Ordering::AcqRel);
        if self.helper {
            self.inner.helping.store(false, Ordering::Release);
        }
    }
}
