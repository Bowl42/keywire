//! Publish node discovery listings to live relay registrations.

use crate::{
    discovery::{self, Status},
    mux::ResetError,
    relay::{
        server::DISCOVERY_SERVICE,
        watch::{MAX_RELAYS, Registration, Registrations},
    },
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::watch,
    task::{AbortHandle, JoinSet},
    time::Instant,
};

/// Default time allowed for one listing exchange.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default first retry delay after a busy relay.
pub const DEFAULT_BACKOFF: Duration = Duration::from_secs(10);
/// Default maximum retry delay.
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Maximum collisions redrawn for one listing.
pub const MAX_REDRAWS: usize = 3;

/// A node's application-supplied listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// Whether the relay may list the node to nearby clients.
    pub nearby: bool,
    /// Lifetime of a newly drawn reach code, or zero for none.
    pub reach_ttl: Duration,
    /// Application information, at most 64 bytes.
    pub info: Vec<u8>,
    /// Name proof records, at most four.
    pub name_records: Vec<Vec<u8>>,
}
impl Listing {
    fn validate(&self) -> Result<(), Error> {
        if self.reach_ttl > Duration::from_millis(u64::from(discovery::MAX_REACH_TTL_MS))
            || !self.reach_ttl.subsec_nanos().is_multiple_of(1_000_000)
            || self.info.len() > discovery::MAX_INFO
            || self.name_records.len() > discovery::MAX_NAME_RECORDS
            || self.name_records.iter().any(|r| {
                !(discovery::MIN_NAME_RECORD_SIZE..=discovery::MAX_NAME_RECORD_SIZE)
                    .contains(&r.len())
            })
        {
            return Err(Error::InvalidListing);
        }
        Ok(())
    }
}
/// A terminal relay refusal reported to the application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The reach code collided after three redraws.
    #[error("reach code collided after three redraws")]
    Collision,
    /// A relay refused this listing as invalid.
    #[error("relay refused the listing")]
    Invalid,
}
/// Function called when a collision changes the reach code.
pub type CodeCallback = Arc<dyn Fn(&str) + Send + Sync>;
/// Function called when a relay refuses a listing.
pub type ErrorCallback = Arc<dyn Fn(&str, Refusal) + Send + Sync>;
/// Publisher timing and event callbacks.
#[derive(Clone, Default)]
pub struct Options {
    /// Whole-exchange timeout, 10 ms to 1 minute; zero selects five seconds.
    pub timeout: Duration,
    /// First retry delay, 10 ms to 1 hour; zero selects ten seconds.
    pub backoff: Duration,
    /// Maximum retry delay, backoff to 1 hour; zero selects at least five minutes.
    pub max_backoff: Duration,
    /// Called after a collision draws a new code. Must not block.
    pub on_code: Option<CodeCallback>,
    /// Called when a relay refuses a listing. Must not block.
    pub on_error: Option<ErrorCallback>,
}
impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("timeout", &self.timeout)
            .field("backoff", &self.backoff)
            .field("max_backoff", &self.max_backoff)
            .finish_non_exhaustive()
    }
}
impl Options {
    fn checked(mut self) -> Result<Self, Error> {
        if self.timeout.is_zero() {
            self.timeout = DEFAULT_TIMEOUT;
        }
        if self.backoff.is_zero() {
            self.backoff = DEFAULT_BACKOFF;
        }
        if self.max_backoff.is_zero() {
            self.max_backoff = DEFAULT_MAX_BACKOFF.max(self.backoff);
        }
        if !(Duration::from_millis(10)..=Duration::from_secs(60)).contains(&self.timeout)
            || !(Duration::from_millis(10)..=Duration::from_secs(3600)).contains(&self.backoff)
            || self.max_backoff < self.backoff
            || self.max_backoff > Duration::from_secs(3600)
        {
            return Err(Error::InvalidOptions);
        }
        Ok(self)
    }
}
/// Publisher setup or update failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A listing violates its bounds.
    #[error("invalid discovery listing")]
    InvalidListing,
    /// A timing option is out of range.
    #[error("invalid discovery publisher options")]
    InvalidOptions,
    /// The publisher's state lock failed.
    #[error("publisher state unavailable")]
    Closed,
    /// A registration watch could not be opened.
    #[error(transparent)]
    Watch(#[from] crate::relay::watch::Error),
    /// Operating-system randomness was unavailable.
    #[error("randomness unavailable")]
    Random,
    /// A Tokio runtime is required.
    #[error("publisher requires a Tokio runtime")]
    Runtime,
    /// The network is closed.
    #[error(transparent)]
    Network(#[from] crate::network::Error),
}
/// A pairing page learned from a current relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPage {
    /// Relay registration URL.
    pub relay: String,
    /// Pairing page URL reported by the relay.
    pub page: String,
}
#[derive(Debug)]
struct Shared {
    listing: Option<Listing>,
    generation: u64,
    code: String,
    reach_until: Option<Instant>,
    pages: Vec<RelayPage>,
    page_regs: Vec<Registration>,
    page_changes: Option<watch::Sender<u64>>,
    input: Option<watch::Sender<u64>>,
}
impl Shared {
    fn collision_code(
        &mut self,
        generation: u64,
        draw: impl FnOnce() -> Result<String, Error>,
    ) -> Result<Option<String>, Error> {
        if self.generation == generation && !self.code.is_empty() {
            self.code = draw()?;
        }
        Ok((!self.code.is_empty()).then(|| self.code.clone()))
    }
}
/// A background publisher attached to a bounded relay registration set.
#[derive(Debug)]
pub struct Publisher {
    shared: Arc<Mutex<Shared>>,
    task: AbortHandle,
}
impl Publisher {
    /// Starts a publisher following the network's relay registrations.
    ///
    /// The publisher may start before a relay client is attached, and stops
    /// when the network closes.
    pub fn for_network(network: &crate::network::Network, options: Options) -> Result<Self, Error> {
        let options = options.checked()?;
        let registrations = network.relay_registrations()?;
        Self::new(registrations, options)
    }
    /// Starts publishing to registrations, with no listing until `publish` or `refresh`.
    pub fn new(registrations: Registrations, options: Options) -> Result<Self, Error> {
        let options = options.checked()?;
        let relay_watch = registrations.watch()?;
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::Runtime)?;
        let (input, receiver) = watch::channel(0);
        let (page_changes, _) = watch::channel(0);
        let shared = Arc::new(Mutex::new(Shared {
            listing: None,
            generation: 0,
            code: String::new(),
            reach_until: None,
            pages: Vec::new(),
            page_regs: Vec::new(),
            page_changes: Some(page_changes),
            input: Some(input),
        }));
        let task = runtime.spawn(run(
            shared.clone(),
            registrations,
            relay_watch,
            receiver,
            options,
        ));
        Ok(Self {
            shared,
            task: task.abort_handle(),
        })
    }
    /// Replaces the listing and draws a new code when a reach lifetime is set.
    /// After the publisher stops, updates remain local and are not sent.
    pub fn publish(&self, listing: &Listing) -> Result<String, Error> {
        self.publish_with_clock(listing, Instant::now)
    }
    fn publish_with_clock(
        &self,
        listing: &Listing,
        clock: impl FnOnce() -> Instant,
    ) -> Result<String, Error> {
        listing.validate()?;
        let code = if !listing.reach_ttl.is_zero() {
            discovery::generate_reach().map_err(|_| Error::Random)?
        } else {
            String::new()
        };
        let mut state = self.shared.lock().map_err(|_| Error::Closed)?;
        let until = if listing.reach_ttl.is_zero() {
            None
        } else {
            Some(
                clock()
                    .checked_add(listing.reach_ttl)
                    .ok_or(Error::InvalidListing)?,
            )
        };
        state.listing = Some(listing.clone());
        state.generation = state.generation.wrapping_add(1);
        state.code.clone_from(&code);
        state.reach_until = until;
        if let Some(input) = &state.input {
            input.send_modify(|n| *n = n.wrapping_add(1));
        }
        Ok(code)
    }
    /// Replaces the listing while preserving any live code; its reach lifetime must be zero.
    /// After the publisher stops, updates remain local and are not sent.
    pub fn refresh(&self, listing: &Listing) -> Result<(), Error> {
        listing.validate()?;
        if !listing.reach_ttl.is_zero() {
            return Err(Error::InvalidListing);
        }
        let mut state = self.shared.lock().map_err(|_| Error::Closed)?;
        state.listing = Some(listing.clone());
        state.generation = state.generation.wrapping_add(1);
        if state
            .reach_until
            .is_none_or(|until| Instant::now() >= until)
        {
            state.code.clear();
            state.reach_until = None;
        }
        if let Some(input) = &state.input {
            input.send_modify(|n| *n = n.wrapping_add(1));
        }
        Ok(())
    }
    /// Returns the live reach code, if any.
    pub fn code(&self) -> String {
        self.shared
            .lock()
            .ok()
            .filter(|s| s.reach_until.is_some_and(|until| Instant::now() < until))
            .map_or_else(String::new, |s| s.code.clone())
    }
    /// Returns known pairing pages, sorted by relay URL.
    pub fn pages(&self) -> Vec<RelayPage> {
        self.shared.lock().map_or_else(
            |_| Vec::new(),
            |s| {
                s.pages
                    .iter()
                    .zip(&s.page_regs)
                    .filter(|(_, reg)| reg.session().error().is_none())
                    .map(|(page, _)| page.clone())
                    .collect()
            },
        )
    }
    /// Subscribes to coalesced page-change notifications; closes when the publisher stops.
    pub fn watch_pages(&self) -> Result<watch::Receiver<u64>, Error> {
        let state = self.shared.lock().map_err(|_| Error::Closed)?;
        Ok(match &state.page_changes {
            Some(changed) => changed.subscribe(),
            None => {
                let (sender, receiver) = watch::channel(0);
                drop(sender);
                receiver
            }
        })
    }
    /// Stops background work without waiting; existing listings remain at their relays.
    pub fn close(&self) {
        if let Ok(mut state) = self.shared.lock() {
            state.input.take();
            state.page_changes.take();
            state.pages.clear();
            state.page_regs.clear();
        }
        self.task.abort();
    }
}
impl Drop for Publisher {
    fn drop(&mut self) {
        self.close();
    }
}
#[derive(Debug)]
struct Session {
    reg: Registration,
    serial: u64,
    page: String,
    acked: u64,
    invalid: Option<u64>,
    gone: bool,
    retry: Option<Instant>,
    delay: Duration,
    sending: Option<AbortHandle>,
}
#[derive(Debug)]
struct SendResult {
    serial: u64,
    version: u64,
    generation: u64,
    outcome: Outcome,
}
#[derive(Debug)]
enum Outcome {
    Response(Status, String),
    Refused,
    Busy,
}
struct StreamGuard {
    stream: crate::mux::Stream,
    done: bool,
}
impl Drop for StreamGuard {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.stream.reset(0);
        }
    }
}
fn refused(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|e| e.downcast_ref::<ResetError>())
        .is_some_and(|e| e.remote && e.code == 1)
}
async fn exchange(
    registrations: Registrations,
    reg: Registration,
    listing: discovery::Listing,
    timeout: Duration,
) -> Outcome {
    let work = async {
        let stream = registrations
            .open_service(&reg, DISCOVERY_SERVICE, timeout)
            .await
            .map_err(|_| Outcome::Busy)?;
        let mut guard = StreamGuard {
            stream,
            done: false,
        };
        let bytes = listing.encode().map_err(|_| Outcome::Busy)?;
        let framed = discovery::frame(&bytes, discovery::MAX_LISTING).map_err(|_| Outcome::Busy)?;
        if let Err(e) = guard.stream.write_all(&framed).await {
            return Err(if refused(&e) {
                Outcome::Refused
            } else {
                Outcome::Busy
            });
        }
        if let Err(e) = guard.stream.shutdown().await {
            return Err(if refused(&e) {
                Outcome::Refused
            } else {
                Outcome::Busy
            });
        }
        let mut header = [0; 4];
        if let Err(e) = guard.stream.read_exact(&mut header).await {
            return Err(if refused(&e) {
                Outcome::Refused
            } else {
                Outcome::Busy
            });
        }
        let len = u32::from_be_bytes(header) as usize;
        if len > discovery::MAX_RESULT {
            return Err(Outcome::Busy);
        }
        let mut response = vec![0; len];
        if let Err(e) = guard.stream.read_exact(&mut response).await {
            return Err(if refused(&e) {
                Outcome::Refused
            } else {
                Outcome::Busy
            });
        }
        let mut extra = [0];
        match guard.stream.read(&mut extra).await {
            Ok(0) => (),
            Ok(_) => return Err(Outcome::Busy),
            Err(e) => {
                return Err(if refused(&e) {
                    Outcome::Refused
                } else {
                    Outcome::Busy
                });
            }
        }
        let (status, page) = discovery::decode_result(&response).map_err(|_| Outcome::Busy)?;
        guard.done = true;
        let _ = guard.stream.close();
        Ok(Outcome::Response(status, page))
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(Ok(result)) => result,
        Ok(Err(result)) => result,
        Err(_) => Outcome::Busy,
    }
}
fn wire(listing: &Listing, code: &str, until: Option<Instant>, now: Instant) -> discovery::Listing {
    let left = until.map_or(Duration::ZERO, |until| until.saturating_duration_since(now));
    let millis = left
        .as_millis()
        .min(u128::from(discovery::MAX_REACH_TTL_MS)) as u32;
    discovery::Listing {
        nearby: listing.nearby,
        reach: if millis > 0 {
            code.to_owned()
        } else {
            String::new()
        },
        reach_ttl_ms: if code.is_empty() { 0 } else { millis },
        info: listing.info.clone(),
        name_records: listing.name_records.clone(),
    }
}
fn jitter(delay: Duration) -> Duration {
    let mut bytes = [0; 8];
    let _ = getrandom::fill(&mut bytes);
    jitter_sample(delay, u64::from_be_bytes(bytes) >> 11)
}
fn jitter_sample(delay: Duration, sample: u64) -> Duration {
    let fraction = sample as f64 / (1_u64 << 53) as f64;
    let nanos = delay.as_nanos() as f64 * (0.8 + 0.4 * fraction);
    Duration::from_nanos(nanos.min(u64::MAX as f64) as u64)
}

async fn run(
    shared: Arc<Mutex<Shared>>,
    registrations: Registrations,
    mut watch: crate::relay::watch::Watch,
    mut input: watch::Receiver<u64>,
    options: Options,
) {
    let mut sessions: Vec<Session> = Vec::new();
    let mut sends = JoinSet::new();
    let mut serial = 0u64;
    let mut generation = 0u64;
    let mut version = 0u64;
    let mut redraws = 0usize;
    let mut stopped = false;
    loop {
        let regs = watch.registrations();
        sessions.retain_mut(|session| {
            let current = regs.iter().any(|reg| reg.url == session.reg.url)
                && session.reg.session().error().is_none();
            if !current && let Some(handle) = session.sending.take() {
                handle.abort();
            }
            current
        });
        for reg in regs {
            if !sessions.iter().any(|s| s.reg.url == reg.url) {
                serial = serial.wrapping_add(1);
                sessions.push(Session {
                    reg,
                    serial,
                    page: String::new(),
                    acked: 0,
                    invalid: None,
                    gone: false,
                    retry: None,
                    delay: Duration::ZERO,
                    sending: None,
                });
            }
        }
        sessions.sort_by(|a, b| a.reg.url.cmp(&b.reg.url));
        let snapshot = {
            let Ok(mut state) = shared.lock() else {
                return;
            };
            if state.input.is_none() {
                return;
            }
            let pages = sessions
                .iter()
                .filter(|s| !s.page.is_empty())
                .map(|s| RelayPage {
                    relay: s.reg.url.clone(),
                    page: s.page.clone(),
                })
                .collect::<Vec<_>>();
            state.page_regs = sessions
                .iter()
                .filter(|session| !session.page.is_empty())
                .map(|session| session.reg.clone())
                .collect();
            if state.pages != pages {
                state.pages = pages;
                if let Some(changed) = &state.page_changes {
                    changed.send_modify(|n| *n = n.wrapping_add(1));
                }
            }
            (
                state.listing.clone(),
                state.generation,
                state.code.clone(),
                state.reach_until,
            )
        };
        if snapshot.1 != generation {
            generation = snapshot.1;
            version = version.wrapping_add(1);
            redraws = 0;
            stopped = false;
        }
        let now = Instant::now();
        let mut next = None;
        if let Some(listing) = &snapshot.0
            && !stopped
        {
            for session in &mut sessions {
                // Aborted exchanges remain in JoinSet until reaped. Bound the
                // set even when registrations are replaced faster than tasks
                // can finish, and start waiting exchanges after a task exits.
                if sends.len() >= MAX_RELAYS {
                    break;
                }
                if session.sending.is_some()
                    || session.gone
                    || session.acked == version
                    || session.invalid == Some(generation)
                {
                    continue;
                }
                if let Some(retry) = session.retry
                    && retry > now
                {
                    next = Some(next.map_or(retry, |old: Instant| old.min(retry)));
                    continue;
                }
                let manager = registrations.clone();
                let reg = session.reg.clone();
                let listing = wire(listing, &snapshot.2, snapshot.3, now);
                let timeout = options.timeout;
                let session_id = session.serial;
                session.sending = Some(sends.spawn(async move {
                    SendResult {
                        serial: session_id,
                        version,
                        generation,
                        outcome: exchange(manager, reg, listing, timeout).await,
                    }
                }));
            }
        }
        tokio::select! {
            result = watch.changed() => if result.is_err() { break; },
            result = input.changed() => if result.is_err() { break; },
            _ = async { match next { Some(next) => tokio::time::sleep_until(next).await, None => std::future::pending().await } } => {},
            result = sends.join_next(), if !sends.is_empty() => {
                let Some(Ok(result)) = result else { continue; };
                let Some(session) = sessions.iter_mut().find(|s| s.serial == result.serial) else { continue; };
                session.sending = None;
                match result.outcome {
                    Outcome::Refused => session.gone = true,
                    Outcome::Response(Status::Busy, page) => {
                        session.page = page;
                        session.delay = session.delay.saturating_mul(2).max(options.backoff).min(options.max_backoff);
                        session.retry = Some(Instant::now() + jitter(session.delay));
                    }
                    Outcome::Busy => {
                        session.delay = session.delay.saturating_mul(2).max(options.backoff).min(options.max_backoff);
                        session.retry = Some(Instant::now() + jitter(session.delay));
                    }
                    Outcome::Response(Status::Ok, page) => { session.page = page; session.delay = Duration::ZERO; session.retry = None; if result.version == version { session.acked = version; } }
                    Outcome::Response(Status::Invalid, page) => { session.page = page; if result.generation == generation { session.invalid = Some(generation); if let Some(callback) = &options.on_error { callback(&session.reg.url, Refusal::Invalid); } } }
                    Outcome::Response(Status::Collision, page) => {
                        session.page = page;
                        if result.version != version || result.generation != generation { continue; }
                        if redraws == MAX_REDRAWS { stopped = true; if let Some(callback) = &options.on_error { callback(&session.reg.url, Refusal::Collision); } continue; }
                        redraws += 1; version = version.wrapping_add(1);
                        let code = if let Ok(mut state) = shared.lock() {
                            match state.collision_code(generation, || discovery::generate_reach().map_err(|_| Error::Random)) {
                                Ok(code) => code,
                                Err(_) => { stopped = true; None }
                            }
                        } else { None };
                        if let (Some(code), Some(callback)) = (code, &options.on_code) { callback(&code); }
                    }
                }
            }
        }
    }
    if let Ok(mut state) = shared.lock() {
        state.input.take();
        state.page_changes.take();
        state.pages.clear();
        state.page_regs.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn collision_reports_current_code_if_publication_changed() {
        let registrations = Registrations::new(Vec::new()).unwrap();
        let publisher = Publisher::new(registrations, Options::default()).unwrap();
        let mut state = publisher.shared.lock().unwrap();
        state.generation = 2;
        state.code = "CURRENT".into();
        let code = state.collision_code(1, || panic!("stale collision must not redraw"));
        assert_eq!(code.unwrap().as_deref(), Some("CURRENT"));
        assert_eq!(state.code, "CURRENT");
        let code = state.collision_code(2, || Ok("REDRAWN".into()));
        assert_eq!(code.unwrap().as_deref(), Some("REDRAWN"));
        state.code.clear();
        assert!(
            state
                .collision_code(2, || panic!("empty code must not redraw"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn wire_listing_truncates_reach_lifetime_and_withdraws_expired_codes() {
        let now = Instant::now();
        let listing = Listing {
            nearby: true,
            info: vec![1, 2, 3],
            ..Default::default()
        };
        for (remaining, expected) in [
            (Duration::ZERO, 0),
            (Duration::from_nanos(999_999), 0),
            (Duration::from_millis(1), 1),
            (Duration::from_nanos(1_999_999), 1),
            (Duration::from_millis(2), 2),
        ] {
            let sent = wire(&listing, "ABCD2345", Some(now + remaining), now);
            assert_eq!(sent.reach_ttl_ms, expected);
            assert_eq!(sent.reach, if expected == 0 { "" } else { "ABCD2345" });
            assert!(sent.nearby);
            assert_eq!(sent.info, [1, 2, 3]);
        }
        let expired = wire(
            &listing,
            "ABCD2345",
            Some(now - Duration::from_secs(1)),
            now,
        );
        assert!(expired.reach.is_empty());
        assert_eq!(expired.reach_ttl_ms, 0);
        let no_code = wire(&listing, "", Some(now + Duration::from_secs(1)), now);
        assert!(no_code.reach.is_empty());
        assert_eq!(no_code.reach_ttl_ms, 0);
    }

    #[tokio::test]
    async fn reach_lifetime_starts_after_the_publisher_lock_is_acquired() {
        let registrations = Registrations::new(Vec::new()).unwrap();
        let publisher = Publisher::new(registrations, Options::default()).unwrap();
        let start = Instant::now();
        let listing = Listing {
            reach_ttl: Duration::from_secs(30),
            ..Default::default()
        };
        let code = publisher
            .publish_with_clock(&listing, || {
                assert!(publisher.shared.try_lock().is_err());
                start
            })
            .unwrap();
        let state = publisher.shared.lock().unwrap();
        assert_eq!(state.code, code);
        assert_eq!(state.reach_until, Some(start + listing.reach_ttl));
    }

    #[test]
    fn publisher_options_match_go_timing_limits_and_defaults() {
        for options in [
            Options {
                timeout: Duration::from_millis(1),
                ..Default::default()
            },
            Options {
                timeout: Duration::from_secs(120),
                ..Default::default()
            },
            Options {
                backoff: Duration::from_millis(1),
                ..Default::default()
            },
            Options {
                backoff: Duration::from_secs(7200),
                ..Default::default()
            },
            Options {
                backoff: Duration::from_secs(60),
                max_backoff: Duration::from_secs(1),
                ..Default::default()
            },
            Options {
                max_backoff: Duration::from_secs(7200),
                ..Default::default()
            },
        ] {
            assert!(matches!(options.checked(), Err(Error::InvalidOptions)));
        }
        let options = Options {
            backoff: Duration::from_secs(600),
            ..Default::default()
        }
        .checked()
        .unwrap();
        assert_eq!(options.backoff, Duration::from_secs(600));
        assert_eq!(options.max_backoff, Duration::from_secs(600));
    }

    #[test]
    fn retry_jitter_keeps_submillisecond_precision() {
        let delay = Duration::from_nanos(10_000_123);
        assert_eq!(jitter_sample(delay, 0), Duration::from_nanos(8_000_098));
        assert_eq!(jitter_sample(delay, 1_u64 << 52), delay);
        assert_eq!(
            jitter_sample(delay, (1_u64 << 53) - 1),
            Duration::from_nanos(12_000_147)
        );
    }
}
