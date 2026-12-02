//! Maintenance of bounded, configured guest relay registrations.
use super::{Error, Inner, Network};
use crate::{connection::Conn, mux, path::WebSocketError};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Retry intervals for maintained relay registrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestRelayRetry {
    /// Initial retry delay after an ordinary failure.
    pub initial: Duration,
    /// Maximum retry delay after an ordinary failure.
    pub maximum: Duration,
    /// Initial delay after another process replaces this registration.
    pub replaced_initial: Duration,
    /// Maximum delay after replacement.
    pub replaced_maximum: Duration,
    /// A connection lasting at least this long resets ordinary backoff.
    pub stable_after: Duration,
}
impl Default for GuestRelayRetry {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            maximum: Duration::from_secs(60),
            replaced_initial: Duration::from_secs(30),
            replaced_maximum: Duration::from_secs(300),
            stable_after: Duration::from_secs(30),
        }
    }
}
impl GuestRelayRetry {
    fn valid(self) -> bool {
        !self.initial.is_zero()
            && self.initial <= self.maximum
            && !self.replaced_initial.is_zero()
            && self.replaced_initial <= self.replaced_maximum
    }
}
/// Current state of a configured guest relay registration.
#[derive(Debug, Clone)]
pub struct GuestRelayStatus {
    /// The configured relay endpoint.
    pub url: String,
    /// Whether an authenticated relay connection is active.
    pub connected: bool,
    /// The most recent failure, cleared when a connection succeeds.
    pub last_error: Option<String>,
}
struct Entry {
    status: Arc<Mutex<GuestRelayStatus>>,
    task: JoinHandle<()>,
    retry: GuestRelayRetry,
}
impl Drop for Entry {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[derive(Default)]
pub(super) struct ManagedRelays {
    entries: BTreeMap<String, Entry>,
    order: Vec<String>,
    source: Option<JoinHandle<()>>,
    wake: Arc<Notify>,
    generation: u64,
}
impl std::fmt::Debug for ManagedRelays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedRelays")
            .field("count", &self.entries.len())
            .finish()
    }
}
impl ManagedRelays {
    pub(super) fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        if let Some(source) = self.source.take() {
            source.abort();
        }
        self.entries.clear();
        self.order.clear();
    }
    pub(super) fn wake(&self) {
        self.wake.notify_one();
    }
}
impl Drop for ManagedRelays {
    fn drop(&mut self) {
        self.clear();
    }
}
struct Carrier(Conn);
impl Drop for Carrier {
    fn drop(&mut self) {
        self.0.close();
    }
}
fn replaced(error: &mux::SessionError) -> bool {
    match error {
        mux::SessionError::Transport(error) => error
            .get_ref()
            .and_then(|source| source.downcast_ref::<WebSocketError>())
            .is_some_and(|source| matches!(source, WebSocketError::Replaced)),
        _ => false,
    }
}
fn retry_delay(previous: Duration, minimum: Duration, maximum: Duration) -> (Duration, Duration) {
    let base = previous.saturating_mul(2).clamp(minimum, maximum);
    let mut bytes = [0; 8];
    let jitter = if getrandom::fill(&mut bytes).is_ok() {
        u64::from_le_bytes(bytes) % 400_001
    } else {
        200_000
    };
    let nanos = base.as_nanos().saturating_mul(u128::from(800_000 + jitter)) / 1_000_000;
    let nanos = nanos.clamp(minimum.as_nanos(), maximum.as_nanos());
    let actual = Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    );
    (base, actual)
}
async fn run(
    network: Weak<Inner>,
    url: String,
    status: Arc<Mutex<GuestRelayStatus>>,
    retry: GuestRelayRetry,
) {
    let mut delay = Duration::ZERO;
    loop {
        let Some(inner) = network.upgrade() else {
            return;
        };
        let network_handle = Network(inner);
        if network_handle.is_closed() {
            return;
        }
        let result = network_handle.register_guest_relay_endpoint(&url).await;
        drop(network_handle);
        let (minimum, maximum) = match result {
            Ok(conn) => {
                let carrier = Carrier(conn);
                {
                    let mut state = status.lock().unwrap_or_else(|e| e.into_inner());
                    state.connected = true;
                    state.last_error = None;
                }
                let started = Instant::now();
                let failure = carrier.0.closed().await;
                {
                    let mut state = status.lock().unwrap_or_else(|e| e.into_inner());
                    state.connected = false;
                    state.last_error = Some(failure.to_string());
                }
                if replaced(&failure) {
                    (retry.replaced_initial, retry.replaced_maximum)
                } else {
                    if started.elapsed() >= retry.stable_after {
                        delay = Duration::ZERO;
                    }
                    (retry.initial, retry.maximum)
                }
            }
            Err(Error::Closed) => return,
            Err(error) => {
                let mut state = status.lock().unwrap_or_else(|e| e.into_inner());
                state.connected = false;
                state.last_error = Some(error.to_string());
                (retry.initial, retry.maximum)
            }
        };
        let (next, wait) = retry_delay(delay, minimum, maximum);
        delay = next;
        tokio::time::sleep(wait).await;
    }
}
impl Network {
    /// Maintain registrations at up to two distinct relay endpoints, using Go's retry defaults.
    /// Replacing the list stops removed registrations. Invalid lists are rejected as a whole.
    pub fn set_guest_relays(&self, urls: &[String]) -> Result<(), Error> {
        self.set_guest_relays_with_retry(urls, GuestRelayRetry::default())
    }
    /// Maintain relay registrations with caller-selected retry intervals.
    pub fn set_guest_relays_with_retry(
        &self,
        urls: &[String],
        retry: GuestRelayRetry,
    ) -> Result<(), Error> {
        if !valid_urls(urls) || !retry.valid() || tokio::runtime::Handle::try_current().is_err() {
            return Err(Error::Configuration);
        }
        let mut managed = self
            .0
            .managed_guest_relays
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return Err(Error::Closed);
        }
        managed.generation = managed.generation.wrapping_add(1);
        if let Some(source) = managed.source.take() {
            source.abort();
        }
        update(&self.0, &mut managed, urls, retry);
        Ok(())
    }
    /// Poll a callback for relay endpoints once per second and after network changes.
    /// An invalid list disables every configured relay until the callback returns a valid list.
    pub fn set_guest_relay_source<F>(&self, source: F) -> Result<(), Error>
    where
        F: Fn() -> Vec<String> + Send + Sync + 'static,
    {
        self.set_guest_relay_source_with_retry(
            source,
            GuestRelayRetry::default(),
            Duration::from_secs(1),
        )
    }
    /// Poll relay endpoints with caller-selected retry intervals and polling period.
    pub fn set_guest_relay_source_with_retry<F>(
        &self,
        source: F,
        retry: GuestRelayRetry,
        period: Duration,
    ) -> Result<(), Error>
    where
        F: Fn() -> Vec<String> + Send + Sync + 'static,
    {
        if !retry.valid() || period.is_zero() || tokio::runtime::Handle::try_current().is_err() {
            return Err(Error::Configuration);
        }
        let mut managed = self
            .0
            .managed_guest_relays
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return Err(Error::Closed);
        }
        managed.generation = managed.generation.wrapping_add(1);
        let generation = managed.generation;
        if let Some(old) = managed.source.take() {
            old.abort();
        }
        let weak = Arc::downgrade(&self.0);
        let wake = managed.wake.clone();
        managed.source = Some(tokio::spawn(async move {
            loop {
                let urls = source();
                let Some(inner) = weak.upgrade() else { return };
                {
                    let mut managed = inner
                        .managed_guest_relays
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if managed.generation != generation {
                        return;
                    }
                    if inner.lock().closed {
                        return;
                    }
                    let urls = if valid_urls(&urls) {
                        urls.as_slice()
                    } else {
                        &[]
                    };
                    update(&inner, &mut managed, urls, retry);
                }
                drop(inner);
                tokio::select! { _ = tokio::time::sleep(period) => {}, _ = wake.notified() => {} }
            }
        }));
        Ok(())
    }
    /// Return the current state of each maintained guest relay.
    pub fn guest_relay_status(&self) -> Vec<GuestRelayStatus> {
        let managed = self
            .0
            .managed_guest_relays
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        managed
            .order
            .iter()
            .filter_map(|url| managed.entries.get(url))
            .map(|entry| {
                entry
                    .status
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            })
            .collect()
    }
}
fn valid_urls(urls: &[String]) -> bool {
    urls.len() <= 2
        && urls.iter().all(|url| crate::urls::endpoint(url))
        && (urls.len() != 2 || urls[0] != urls[1])
}
fn update(
    inner: &Arc<Inner>,
    managed: &mut ManagedRelays,
    urls: &[String],
    retry: GuestRelayRetry,
) {
    managed
        .entries
        .retain(|url, entry| urls.contains(url) && entry.retry == retry);
    managed.order = urls.to_vec();
    for url in urls {
        if managed.entries.contains_key(url) {
            continue;
        }
        let status = Arc::new(Mutex::new(GuestRelayStatus {
            url: url.clone(),
            connected: false,
            last_error: None,
        }));
        let task = tokio::spawn(run(
            Arc::downgrade(inner),
            url.clone(),
            status.clone(),
            retry,
        ));
        managed.entries.insert(
            url.clone(),
            Entry {
                status,
                task,
                retry,
            },
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_is_bounded_and_doubles() {
        let min = Duration::from_secs(1);
        let max = Duration::from_secs(60);
        let (base, jitter) = retry_delay(Duration::ZERO, min, max);
        assert_eq!(base, min);
        assert!((min..=Duration::from_millis(1200)).contains(&jitter));
        let (base, jitter) = retry_delay(max, min, max);
        assert_eq!(base, max);
        assert!((Duration::from_secs(48)..=max).contains(&jitter));
    }

    #[test]
    fn detects_replaced_websocket_registration() {
        let source = std::io::Error::other(WebSocketError::Replaced);
        assert!(replaced(&mux::SessionError::Transport(Arc::new(source))));
        assert!(!replaced(&mux::SessionError::Closed));
    }
}
