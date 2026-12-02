//! Coalescing scheduler for serial roster exchanges.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::Notify;

type Run = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;
type Due = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Default)]
struct State {
    run: Option<Run>,
    runtime: Option<tokio::runtime::Handle>,
    running: bool,
    again: bool,
    stopped: bool,
}

#[derive(Default)]
struct Inner {
    state: Mutex<State>,
    stopped: Notify,
}

/// A sync runner could not be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No Tokio runtime is active on the calling thread.
    #[error("sync runner requires a Tokio runtime")]
    NoRuntime,
    /// The periodic interval cannot be represented as a deadline.
    #[error("sync runner interval is invalid")]
    InvalidInterval,
}

/// Runs requested exchanges serially, folding overlapping requests into one.
#[derive(Clone, Default)]
pub struct SyncRunner(Arc<Inner>);

impl std::fmt::Debug for SyncRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncRunner").finish_non_exhaustive()
    }
}

impl SyncRunner {
    /// Creates a runner which may receive requests before it is started.
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts the runner once. A due check is made on each periodic tick.
    ///
    /// A zero interval disables periodic checks. A running exchange is not
    /// interrupted by stopping the runner. The call must start on a Tokio
    /// runtime; subsequent requests may come from any thread.
    pub fn start<F, Fut, D>(
        &self,
        run: F,
        due: D,
        interval: Duration,
        now: bool,
    ) -> Result<(), Error>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
        D: Fn() -> bool + Send + Sync + 'static,
    {
        {
            let state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.stopped || state.run.is_some() {
                return Ok(());
            }
        }
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::NoRuntime)?;
        if std::time::Instant::now().checked_add(interval).is_none() {
            return Err(Error::InvalidInterval);
        }
        let first_tick = tokio::time::Instant::now()
            .checked_add(interval)
            .ok_or(Error::InvalidInterval)?;
        let run: Run = Arc::new(move || Box::pin(run()));
        let due: Due = Arc::new(due);
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped || state.run.is_some() {
            return Ok(());
        }
        state.run = Some(run);
        state.runtime = Some(runtime.clone());
        if now || state.again {
            state.again = false;
            state.running = true;
            self.spawn_loop(&runtime);
        }
        drop(state);
        if !interval.is_zero() {
            let runner = self.clone();
            runtime.spawn(async move {
                let mut next_tick = first_tick;
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep_until(next_tick) => {
                            let Some(next) = tokio::time::Instant::now().checked_add(interval) else { break };
                            next_tick = next;
                            if !runner.is_stopped() && due() { runner.ask(); }
                        }
                        _ = runner.0.stopped.notified() => break,
                    }
                    if runner.is_stopped() {
                        break;
                    }
                }
            });
        }
        Ok(())
    }

    /// Requests an exchange, coalescing requests while one is running.
    pub fn ask(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.stopped {
            return;
        }
        if state.run.is_none() || state.running {
            state.again = true;
        } else if let Some(runtime) = state.runtime.clone() {
            state.running = true;
            self.spawn_loop(&runtime);
        }
    }

    /// Prevents future exchanges; a running exchange is allowed to finish.
    pub fn stop(&self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.stopped = true;
        drop(state);
        self.0.stopped.notify_one();
    }

    fn is_stopped(&self) -> bool {
        self.0
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stopped
    }

    fn spawn_loop(&self, runtime: &tokio::runtime::Handle) {
        let runner = self.clone();
        runtime.spawn(async move {
            loop {
                let run = {
                    runner
                        .0
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .run
                        .clone()
                };
                if let Some(run) = run {
                    run().await;
                }
                let mut state = runner.0.state.lock().unwrap_or_else(|e| e.into_inner());
                if !state.again || state.stopped {
                    state.running = false;
                    return;
                }
                state.again = false;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::{Semaphore, mpsc};

    #[tokio::test]
    async fn folds_requests_before_start_and_during_run() {
        let runner = SyncRunner::new();
        runner.ask();
        let (tx, mut rx) = mpsc::channel(4);
        let permit = Arc::new(Semaphore::new(0));
        let runs = Arc::new(AtomicUsize::new(0));
        let p = permit.clone();
        let n = runs.clone();
        runner
            .start(
                move || {
                    let p = p.clone();
                    let n = n.clone();
                    let tx = tx.clone();
                    async move {
                        n.fetch_add(1, Ordering::SeqCst);
                        tx.send(()).await.unwrap();
                        p.acquire().await.unwrap().forget();
                    }
                },
                || false,
                Duration::from_secs(3600),
                false,
            )
            .unwrap();
        rx.recv().await.unwrap();
        for _ in 0..5 {
            runner.ask();
        }
        permit.add_permits(1);
        rx.recv().await.unwrap();
        runner.stop();
        runner.ask();
        permit.add_permits(1);
        tokio::task::yield_now().await;
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn ticks_only_when_due_and_stops() {
        let runner = SyncRunner::new();
        let count = Arc::new(AtomicUsize::new(0));
        let due = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let n = count.clone();
        let d = due.clone();
        runner
            .start(
                move || {
                    let n = n.clone();
                    async move {
                        n.fetch_add(1, Ordering::SeqCst);
                    }
                },
                move || d.load(Ordering::SeqCst),
                Duration::from_secs(5),
                false,
            )
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(count.load(Ordering::SeqCst), 0);
        due.store(true, Ordering::SeqCst);
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
        runner.stop();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
        assert_eq!(count.load(Ordering::SeqCst), 1);
    }
    #[tokio::test(start_paused = true)]
    async fn periodic_deadline_starts_when_runner_is_started() {
        let runner = SyncRunner::new();
        let count = Arc::new(AtomicUsize::new(0));
        let observed = count.clone();
        runner
            .start(
                move || {
                    let observed = observed.clone();
                    async move {
                        observed.fetch_add(1, Ordering::SeqCst);
                    }
                },
                || true,
                Duration::from_secs(5),
                false,
            )
            .unwrap();
        tokio::time::advance(Duration::from_secs(5)).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(count.load(Ordering::SeqCst), 1);
        runner.stop();
    }
    #[test]
    fn start_requires_a_runtime() {
        let runner = SyncRunner::new();
        assert_eq!(
            runner.start(|| async {}, || false, Duration::ZERO, false),
            Err(Error::NoRuntime)
        );
    }

    #[test]
    fn starting_a_stopped_runner_is_a_noop() {
        let runner = SyncRunner::new();
        runner.stop();
        assert_eq!(
            runner.start(|| async {}, || false, Duration::MAX, true),
            Ok(())
        );
    }

    #[tokio::test]
    async fn starting_an_active_runner_again_is_a_noop() {
        let runner = SyncRunner::new();
        runner
            .start(|| async {}, || false, Duration::ZERO, false)
            .unwrap();
        assert_eq!(
            runner.start(|| async {}, || false, Duration::MAX, true),
            Ok(())
        );
        runner.stop();
    }

    #[tokio::test]
    async fn requests_may_arrive_from_a_non_runtime_thread() {
        let runner = SyncRunner::new();
        let (tx, mut rx) = mpsc::channel(1);
        runner
            .start(
                move || {
                    let tx = tx.clone();
                    async move {
                        tx.send(()).await.unwrap();
                    }
                },
                || false,
                Duration::ZERO,
                false,
            )
            .unwrap();
        let other = runner.clone();
        std::thread::spawn(move || other.ask()).join().unwrap();
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        runner.stop();
    }

    #[tokio::test]
    async fn start_refuses_unrepresentable_interval() {
        let runner = SyncRunner::new();
        assert_eq!(
            runner.start(|| async {}, || false, Duration::MAX, false),
            Err(Error::InvalidInterval)
        );
    }
}
