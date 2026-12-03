//! Coalesced operating-system network change notifications.
use std::{io, time::Duration};
use tokio::{sync::mpsc, task::JoinHandle, time::Instant};

/// Default quiet interval after a change.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_secs(1);
/// Default interval for periodic polling alongside notifications.
pub const DEFAULT_POLL: Duration = Duration::from_secs(5 * 60);
/// Default polling interval without notifications.
pub const DEFAULT_FALLBACK: Duration = Duration::from_secs(30);
/// Failure to start network notifications.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Native notifications are unavailable on this platform.
    #[error("network notifications are unsupported")]
    Unsupported,
    /// Opening a notification source failed.
    #[error("network notifications: {0}")]
    Io(#[from] io::Error),
    /// Starting notifications requires a Tokio runtime.
    #[error("network watcher requires a Tokio runtime")]
    Runtime,
    /// A timing setting is too large.
    #[error("invalid network watcher timing")]
    Timing,
    /// A supplied notification channel does not have exactly one slot.
    #[error("network notification channel must have one slot")]
    Capacity,
}
/// A one-slot coalescing network notification stream.
#[derive(Debug)]
pub struct Changes {
    receiver: mpsc::Receiver<()>,
    task: Option<JoinHandle<()>>,
}
impl Changes {
    /// Wraps a caller-supplied one-slot notification channel.
    ///
    /// Senders can use `try_send(())` to coalesce changes without blocking.
    /// Closing all senders reports a stopped source to [`Watcher::run_with`].
    pub fn from_receiver(receiver: mpsc::Receiver<()>) -> Result<Self, Error> {
        if receiver.max_capacity() != 1 {
            return Err(Error::Capacity);
        }
        Ok(Self {
            receiver,
            task: None,
        })
    }
    /// Waits for a notification, or returns `None` if the source stopped.
    pub async fn recv(&mut self) -> Option<()> {
        self.receiver.recv().await
    }
}
impl Drop for Changes {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
/// Opens the native route notification source and returns a coalescing stream.
pub fn changes() -> Result<Changes, Error> {
    use rustix::net::{self, AddressFamily, SocketType};
    tokio::runtime::Handle::try_current().map_err(|_| Error::Runtime)?;
    #[cfg(target_os = "linux")]
    let fd = {
        let fd =
            net::socket(AddressFamily::NETLINK, SocketType::RAW, None).map_err(io::Error::from)?;
        net::bind(&fd, &net::netlink::SocketAddrNetlink::new(0, 0x551)).map_err(io::Error::from)?;
        fd
    };
    #[cfg(not(target_os = "linux"))]
    let fd = net::socket(AddressFamily::ROUTE, SocketType::RAW, None).map_err(io::Error::from)?;
    #[cfg(target_os = "linux")]
    let changed = |_: &[u8]| true;
    #[cfg(not(target_os = "linux"))]
    let changed = route_changed;
    watch_socket(fd, changed)
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn watch_socket(
    fd: std::os::fd::OwnedFd,
    changed: impl Fn(&[u8]) -> bool + Send + 'static,
) -> Result<Changes, Error> {
    let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::Runtime)?;
    let flags = rustix::fs::fcntl_getfl(&fd).map_err(io::Error::from)?;
    rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK).map_err(io::Error::from)?;
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC).map_err(io::Error::from)?;
    let (sender, receiver) = mpsc::channel(1);
    let task = runtime.spawn_blocking(move || {
        let mut buffer = vec![0u8; 64 << 10];
        let timeout = rustix::event::Timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        while !sender.is_closed() {
            let mut fds = [rustix::event::PollFd::new(
                &fd,
                rustix::event::PollFlags::IN,
            )];
            match rustix::event::poll(&mut fds, Some(&timeout)) {
                Ok(0) => continue,
                Ok(_) => (),
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => break,
            }
            match rustix::io::read(&fd, &mut buffer[..]) {
                Ok(0) => break,
                Ok(n) => {
                    if changed(&buffer[..n]) {
                        let _ = sender.try_send(());
                    }
                }
                Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => (),
                Err(rustix::io::Errno::NOBUFS) => {
                    let _ = sender.try_send(());
                }
                Err(_) => break,
            }
        }
    });
    Ok(Changes {
        receiver,
        task: Some(task),
    })
}
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
/// Reports that native notifications are unavailable.
pub fn changes() -> Result<Changes, Error> {
    Err(Error::Unsupported)
}

#[cfg(any(
    test,
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn route_changed(bytes: &[u8]) -> bool {
    route_changed_for(bytes, cfg!(target_os = "netbsd"))
}
#[cfg(any(
    test,
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn route_changed_for(mut bytes: &[u8], netbsd: bool) -> bool {
    while bytes.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
        if len < 4 || len > bytes.len() {
            return false;
        }
        let kind = bytes[3];
        if matches!(kind, 1..=3)
            || matches!(kind, 12 | 13)
            || if netbsd { kind == 20 } else { kind == 14 }
        {
            return true;
        }
        bytes = &bytes[len..];
    }
    false
}
/// Debounces bursts of network changes and periodically invokes a callback.
#[derive(Debug, Clone)]
pub struct Watcher {
    /// Quiet period after the last notification.
    pub debounce: Duration,
    /// Periodic interval with a functioning source.
    pub poll: Duration,
    /// Polling interval if the source fails.
    pub fallback: Duration,
}
impl Default for Watcher {
    fn default() -> Self {
        Self {
            debounce: DEFAULT_DEBOUNCE,
            poll: DEFAULT_POLL,
            fallback: DEFAULT_FALLBACK,
        }
    }
}
impl Watcher {
    /// Watches native changes until the future is dropped.
    pub async fn run(&self, changed: impl FnMut(), failed: impl FnMut(Error)) -> Result<(), Error> {
        self.run_with(changes(), changed, failed).await
    }
    /// Watches a caller-supplied source; useful for hosts that provide their own notifications.
    pub async fn run_with(
        &self,
        source: Result<Changes, Error>,
        mut changed: impl FnMut(),
        mut failed: impl FnMut(Error),
    ) -> Result<(), Error> {
        let debounce = if self.debounce.is_zero() {
            DEFAULT_DEBOUNCE
        } else {
            self.debounce
        };
        let poll = if self.poll.is_zero() {
            DEFAULT_POLL
        } else {
            self.poll
        };
        let fallback = if self.fallback.is_zero() {
            DEFAULT_FALLBACK
        } else {
            self.fallback
        };
        let now = Instant::now();
        if now.checked_add(debounce.saturating_mul(5)).is_none()
            || now.checked_add(poll).is_none()
            || now.checked_add(fallback).is_none()
        {
            return Err(Error::Timing);
        }
        let mut source = match source {
            Ok(source) => Some(source),
            Err(error) => {
                failed(error);
                None
            }
        };
        let period = if source.is_some() { poll } else { fallback };
        let start = Instant::now().checked_add(period).ok_or(Error::Timing)?;
        let mut ticker = tokio::time::interval_at(start, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut due: Option<Instant> = None;
        let mut deadline: Option<Instant> = None;
        loop {
            tokio::select! {
                event = async { match &mut source { Some(source) => source.recv().await, None => std::future::pending().await } } => {
                    if event.is_none() {
                        failed(Error::Io(io::Error::other("network notifications stopped")));
                        source = None;
                        let start = Instant::now().checked_add(fallback).ok_or(Error::Timing)?;
                        ticker = tokio::time::interval_at(start, fallback);
                        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                        continue;
                    }
                    let now = Instant::now();
                    let until = match deadline {
                        Some(until) => until,
                        None => {
                            let until = now.checked_add(debounce.saturating_mul(5)).ok_or(Error::Timing)?;
                            deadline = Some(until);
                            until
                        }
                    };
                    due = Some(now.checked_add(debounce).ok_or(Error::Timing)?.min(until));
                },
                _ = async { match due { Some(due) => tokio::time::sleep_until(due).await, None => std::future::pending().await } } => { due = None; deadline = None; changed(); },
                _ = ticker.tick() => changed(),
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_messages_refuse_short_and_unrelated_types() {
        fn message(kind: u8) -> Vec<u8> {
            let mut bytes = 4u16.to_ne_bytes().to_vec();
            bytes.extend_from_slice(&[5, kind]);
            bytes
        }
        for (netbsd, accepted, foreign) in [
            (false, [1, 2, 3, 12, 13, 14], [20, 22, 23]),
            (true, [1, 2, 3, 12, 13, 20], [14, 22, 23]),
        ] {
            for kind in accepted {
                assert!(route_changed_for(&message(kind), netbsd));
            }
            for kind in foreign {
                assert!(!route_changed_for(&message(kind), netbsd));
            }
            let mut combined = message(4);
            combined.extend_from_slice(&message(accepted[3]));
            assert!(route_changed_for(&combined, netbsd));
            for input in [vec![], vec![4, 0, 5], vec![0, 0, 0, 1], message(4)] {
                assert!(!route_changed_for(&input, netbsd));
            }
            for len in [3u16, 8] {
                let mut short = message(accepted[3]);
                short[..2].copy_from_slice(&len.to_ne_bytes());
                assert!(!route_changed_for(&short, netbsd));
            }
        }
        assert!(route_changed(&message(if cfg!(target_os = "netbsd") {
            20
        } else {
            14
        })));
    }
}

#[cfg(test)]
mod watcher_tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    fn source() -> (mpsc::Sender<()>, Changes) {
        let (sender, receiver) = mpsc::channel(1);
        let task = tokio::spawn(std::future::pending());
        (
            sender,
            Changes {
                receiver,
                task: Some(task),
            },
        )
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    #[tokio::test]
    async fn socket_reader_coalesces_without_blocking_and_stops_on_drop() {
        use std::os::unix::net::UnixDatagram;

        let (reader, writer) = UnixDatagram::pair().unwrap();
        let seen = Arc::new(AtomicUsize::new(0));
        let captured = seen.clone();
        let weak = Arc::downgrade(&captured);
        let mut changes = watch_socket(reader.into(), move |_| {
            captured.fetch_add(1, Ordering::SeqCst);
            true
        })
        .unwrap();
        for _ in 0..10 {
            writer.send(&[1]).unwrap();
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while seen.load(Ordering::SeqCst) != 10 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(changes.receiver.try_recv(), Ok(()));
        assert!(matches!(
            changes.receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        drop(changes);
        drop(seen);
        tokio::time::timeout(Duration::from_secs(5), async {
            while weak.upgrade().is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    #[tokio::test]
    async fn socket_reader_closes_on_eof_without_signalling_a_change() {
        use std::os::unix::net::UnixStream;

        let (reader, writer) = UnixStream::pair().unwrap();
        let mut changes = watch_socket(reader.into(), |_| true).unwrap();
        drop(writer);
        let result = tokio::time::timeout(Duration::from_secs(5), changes.receiver.recv())
            .await
            .unwrap();
        assert_eq!(result, None);
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    #[tokio::test]
    async fn empty_socket_datagram_stops_the_reader_without_signalling_a_change() {
        use std::os::unix::net::UnixDatagram;

        let (reader, writer) = UnixDatagram::pair().unwrap();
        let mut changes = watch_socket(reader.into(), |_| true).unwrap();
        writer.send(&[]).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), changes.receiver.recv())
            .await
            .unwrap();
        assert_eq!(result, None);
    }
    #[tokio::test(start_paused = true)]
    async fn debounces_bursts_and_caps_delay() {
        let (sender, source) = source();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let watcher = Watcher::default();
        let task = tokio::spawn(async move {
            watcher
                .run_with(
                    Ok(source),
                    move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                )
                .await
        });
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(500)).await;
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(999)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        for _ in 0..10 {
            sender.send(()).await.unwrap();
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_millis(500)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        tokio::time::advance(DEFAULT_POLL).await;
        tokio::task::yield_now().await;
        assert!(calls.load(Ordering::SeqCst) >= 3);
        task.abort();
    }
    #[tokio::test(start_paused = true)]
    async fn failed_and_stopped_sources_fall_back() {
        for stopped in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let fails = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let failed = fails.clone();
            let watcher = Watcher::default();
            let source = if stopped {
                let (sender, source) = source();
                drop(sender);
                Ok(source)
            } else {
                Err(Error::Unsupported)
            };
            let task = tokio::spawn(async move {
                watcher
                    .run_with(
                        source,
                        move || {
                            observed.fetch_add(1, Ordering::SeqCst);
                        },
                        move |_| {
                            failed.fetch_add(1, Ordering::SeqCst);
                        },
                    )
                    .await
            });
            tokio::task::yield_now().await;
            tokio::time::advance(DEFAULT_FALLBACK).await;
            tokio::task::yield_now().await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(fails.load(Ordering::SeqCst), 1);
            task.abort();
        }
    }
    #[tokio::test(start_paused = true)]
    async fn stopped_source_preserves_pending_debounce_and_resets_poll() {
        let (sender, source) = source();
        let calls = Arc::new(AtomicUsize::new(0));
        let fails = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let failed = fails.clone();
        let watcher = Watcher {
            debounce: Duration::from_secs(2),
            poll: Duration::from_secs(3),
            fallback: Duration::from_secs(5),
        };
        let task = tokio::spawn(async move {
            watcher
                .run_with(
                    Ok(source),
                    move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    },
                    move |_| {
                        failed.fetch_add(1, Ordering::SeqCst);
                    },
                )
                .await
        });
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        drop(sender);
        tokio::task::yield_now().await;
        assert_eq!(fails.load(Ordering::SeqCst), 1);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The original three-second poll was replaced at source shutdown.
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(fails.load(Ordering::SeqCst), 1);
        task.abort();
    }
    #[tokio::test(start_paused = true)]
    async fn polling_stays_on_the_original_schedule_after_a_delay() {
        let (_sender, source) = source();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let watcher = Watcher {
            poll: Duration::from_secs(10),
            ..Watcher::default()
        };
        let task = tokio::spawn(async move {
            watcher
                .run_with(
                    Ok(source),
                    move || {
                        observed.fetch_add(1, Ordering::SeqCst);
                    },
                    |_| {},
                )
                .await
        });
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(25)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        task.abort();
    }
}
