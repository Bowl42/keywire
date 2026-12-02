//! Bounded relay registration watches and owner-service access.

use crate::{
    mux::{self, Session, Stream},
    relay::server::DISCOVERY_SERVICE,
    urls,
};
use std::{
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::Duration,
};
use tokio::sync::watch;

/// Maximum registrations configured for a device.
pub const MAX_RELAYS: usize = 2;
/// Maximum concurrent registration watches.
pub const MAX_WATCHES: usize = 16;

/// A registration watch or relay service failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The manager has closed, or a registration is no longer current.
    #[error("relay registrations closed")]
    Closed,
    /// Too many watches are open.
    #[error("too many relay watches")]
    Busy,
    /// URLs must be valid, distinct, and fit the configured bound.
    #[error("invalid relay URLs")]
    InvalidUrls,
    /// The URL is not one currently configured for registration.
    #[error("relay URL is not configured")]
    NotConfigured,
    /// A Tokio runtime is required to monitor session closure.
    #[error("relay registration requires a Tokio runtime")]
    Runtime,
    /// The service is not an owner-to-relay service.
    #[error("not a relay service")]
    InvalidService,
    /// The relay session could not open the stream.
    #[error(transparent)]
    Mux(#[from] mux::SessionError),
    /// The service open exceeded its deadline.
    #[error("relay service open timed out")]
    Timeout,
}

/// An individual owner registration at one relay URL.
#[derive(Debug, Clone)]
pub struct Registration {
    /// Configured base URL of the relay.
    pub url: String,
    id: u64,
    session: Session,
    owner: Weak<Inner>,
}
impl Registration {
    /// The current mux session, for probing and closure observation.
    pub fn session(&self) -> &Session {
        &self.session
    }
}
#[derive(Debug)]
struct State {
    urls: Vec<String>,
    registrations: Vec<Registration>,
    sender: Option<watch::Sender<u64>>,
    generation: u64,
    next_id: u64,
    watches: usize,
    monitors: Vec<(u64, tokio::task::AbortHandle)>,
}
#[derive(Debug)]
struct Inner(Mutex<State>);
impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}
fn signal(state: &mut State) {
    state.generation = state.generation.wrapping_add(1);
    if let Some(sender) = &state.sender {
        sender.send_replace(state.generation);
    }
}
fn remove(inner: &Inner, id: u64) {
    let mut state = inner.lock();
    if let Some(pos) = state.registrations.iter().position(|r| r.id == id) {
        state.registrations.remove(pos);
        state.monitors.retain(|(monitor_id, _)| *monitor_id != id);
        signal(&mut state);
    }
}

/// A bounded set of live relay registrations and their watches.
#[derive(Debug, Clone)]
pub struct Registrations(Arc<Inner>);
impl Registrations {
    /// Create an initially empty registration set with up to two relay URLs.
    pub fn new(urls: Vec<String>) -> Result<Self, Error> {
        validate(&urls)?;
        let (sender, _) = watch::channel(0);
        Ok(Self(Arc::new(Inner(Mutex::new(State {
            urls,
            registrations: Vec::new(),
            sender: Some(sender),
            generation: 0,
            next_id: 1,
            watches: 0,
            monitors: Vec::new(),
        })))))
    }
    /// Replace the configured URLs and close sessions no longer wanted.
    pub fn set_urls(&self, urls: Vec<String>) -> Result<(), Error> {
        validate(&urls)?;
        let mut state = self.0.lock();
        if state.sender.is_none() {
            return Err(Error::Closed);
        }
        let mut changed = false;
        state.registrations.retain(|registration| {
            if urls.contains(&registration.url) {
                true
            } else {
                registration.session.close();
                changed = true;
                false
            }
        });
        if changed {
            let live_ids: Vec<_> = state.registrations.iter().map(|r| r.id).collect();
            state.monitors.retain(|(id, handle)| {
                if live_ids.contains(id) {
                    true
                } else {
                    handle.abort();
                    false
                }
            });
        }
        state.urls = urls;
        if changed {
            signal(&mut state);
        }
        Ok(())
    }
    /// Start a watch. Changes coalesce until the watch observes them.
    pub fn watch(&self) -> Result<Watch, Error> {
        let mut state = self.0.lock();
        let receiver = state.sender.as_ref().ok_or(Error::Closed)?.subscribe();
        if state.watches >= MAX_WATCHES {
            return Err(Error::Busy);
        }
        state.watches += 1;
        Ok(Watch {
            inner: Arc::downgrade(&self.0),
            receiver,
        })
    }
    /// Record a connected session for a configured URL.
    ///
    /// Replacing a session closes the previous one. An end monitor removes a
    /// session only if it is still the current registration.
    pub fn register(&self, url: &str, session: Session) -> Result<Registration, Error> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::Runtime)?;
        let mut state = self.0.lock();
        if state.sender.is_none() {
            return Err(Error::Closed);
        }
        if !state.urls.iter().any(|u| u == url) {
            return Err(Error::NotConfigured);
        }
        let next = state.next_id.checked_add(1).ok_or(Error::Closed)?;
        let id = state.next_id;
        state.next_id = next;
        if let Some(pos) = state.registrations.iter().position(|r| r.url == url) {
            let old = state.registrations.remove(pos);
            old.session.close();
            state.monitors.retain(|(id, handle)| {
                if *id == old.id {
                    handle.abort();
                    false
                } else {
                    true
                }
            });
        }
        let registration = Registration {
            url: url.to_owned(),
            id,
            session: session.clone(),
            owner: Arc::downgrade(&self.0),
        };
        state.registrations.push(registration.clone());
        state.registrations.sort_by(|a, b| a.url.cmp(&b.url));
        signal(&mut state);
        let inner = Arc::downgrade(&self.0);
        let task = runtime.spawn(async move {
            session.closed().await;
            if let Some(inner) = inner.upgrade() {
                remove(&inner, id);
            }
        });
        state.monitors.push((id, task.abort_handle()));
        Ok(registration)
    }
    /// Open an owner-to-relay service on a registration still in this set.
    pub async fn open_service(
        &self,
        registration: &Registration,
        service: u8,
        timeout: Duration,
    ) -> Result<Stream, Error> {
        if service != DISCOVERY_SERVICE {
            return Err(Error::InvalidService);
        }
        {
            let state = self.0.lock();
            if state.sender.is_none()
                || !registration.owner.ptr_eq(&Arc::downgrade(&self.0))
                || !state.registrations.iter().any(|r| r.id == registration.id)
                || registration.session.error().is_some()
            {
                return Err(Error::Closed);
            }
        }
        Ok(
            tokio::time::timeout(timeout, registration.session.open_service_stream(service))
                .await
                .map_err(|_| Error::Timeout)??,
        )
    }
    /// Close the set, end all watches, and close all registered sessions.
    pub fn close(&self) {
        let mut state = self.0.lock();
        state.sender.take();
        for (_, handle) in state.monitors.drain(..) {
            handle.abort();
        }
        for registration in state.registrations.drain(..) {
            registration.session.close();
        }
    }
}
fn validate(urls: &[String]) -> Result<(), Error> {
    if urls.len() > MAX_RELAYS
        || urls
            .iter()
            .enumerate()
            .any(|(i, url)| !urls::endpoint(url) || urls[..i].contains(url))
    {
        Err(Error::InvalidUrls)
    } else {
        Ok(())
    }
}

/// A coalescing watch of a registration set.
#[derive(Debug)]
pub struct Watch {
    inner: Weak<Inner>,
    receiver: watch::Receiver<u64>,
}
impl Watch {
    /// Wait for a change, or return `Closed` when the set ends.
    pub async fn changed(&mut self) -> Result<(), Error> {
        self.receiver.changed().await.map_err(|_| Error::Closed)
    }
    /// Return the current registrations sorted by URL.
    pub fn registrations(&self) -> Vec<Registration> {
        self.inner
            .upgrade()
            .map_or_else(Vec::new, |inner| inner.lock().registrations.clone())
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            let mut state = inner.lock();
            state.watches = state.watches.saturating_sub(1);
        }
    }
}
