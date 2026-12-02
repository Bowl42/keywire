//! Bounded roster sync scheduling across a set of connections.

use crate::{
    connection::Conn,
    identity::Key,
    network::{Network, SyncStreamHandler},
    roster::{state::Role, store::Roster},
    roster_sync::{Backend, ExchangeError, Session, SessionConfig},
    sync_runner::SyncRunner,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

/// Bounds and timing for automatic roster synchronization.
#[derive(Debug, Clone, Copy)]
pub struct TriggerConfig {
    /// Delay after the most recent roster change.
    pub debounce: Duration,
    /// Interval for exchanges between two owners.
    pub interval: Duration,
    /// Time allowed for the final exchange after revocation.
    pub revoke_timeout: Duration,
    /// Maximum connections tracked by this coordinator.
    pub connections: usize,
}
impl Default for TriggerConfig {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(500),
            interval: Duration::from_secs(600),
            revoke_timeout: Duration::from_secs(2),
            connections: (crate::roster::state::MAX_OWNERS + crate::roster::state::MAX_MEMBERS) * 8,
        }
    }
}

struct TrackedSync<B> {
    runner: SyncRunner,
    session: Arc<Session<B>>,
}

struct Inner<B> {
    roster: Arc<Roster>,
    backend: Arc<B>,
    local: Key,
    session_config: SessionConfig,
    config: TriggerConfig,
    runners: Mutex<BTreeMap<[u8; 32], TrackedSync<B>>>,
    changed: watch::Sender<u64>,
    shutdown: watch::Sender<bool>,
    watcher: Mutex<Option<u64>>,
}
impl<B> Drop for Inner<B> {
    fn drop(&mut self) {
        let runners = self.runners.get_mut().unwrap_or_else(|e| e.into_inner());
        for runner in runners.values() {
            runner.runner.stop();
        }
        if let Some(token) = self
            .watcher
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = self.roster.unwatch(token);
        }
    }
}

/// Coordinates roster sync on bounded connections using one roster watcher.
///
/// The backend must operate on the same roster as the watched roster. Dropping
/// the last coordinator stops its runners and removes the roster watcher.
pub struct Coordinator<B>(Arc<Inner<B>>);
impl<B> Clone for Coordinator<B> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<B> std::fmt::Debug for Coordinator<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Coordinator")
            .field("config", &self.0.config)
            .finish_non_exhaustive()
    }
}
impl<B: Backend + 'static> Coordinator<B> {
    /// Watches the roster and prepares a coordinator with fixed limits.
    ///
    /// This must be called from a Tokio runtime.
    pub fn new(
        roster: Arc<Roster>,
        backend: Arc<B>,
        local: Key,
        session_config: SessionConfig,
        config: TriggerConfig,
    ) -> Result<Self, ExchangeError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| ExchangeError::Invalid)?;
        if config.debounce.is_zero()
            || config.interval.is_zero()
            || config.revoke_timeout.is_zero()
            || config.connections == 0
            || std::time::Instant::now()
                .checked_add(config.debounce)
                .is_none()
            || std::time::Instant::now()
                .checked_add(config.interval)
                .is_none()
            || std::time::Instant::now()
                .checked_add(config.revoke_timeout)
                .is_none()
        {
            return Err(ExchangeError::Invalid);
        }
        // Validate the session limits and backend identity before registering a watcher.
        let _ = Session::new(backend.clone(), session_config)?;
        let watched = roster.snapshot()?;
        let source = backend.snapshot()?;
        if watched.network_id() != source.network_id() || watched.domain() != source.domain() {
            return Err(ExchangeError::Invalid);
        }
        let (changed, mut changes) = watch::channel(0u64);
        let (shutdown, _) = watch::channel(false);
        let inner = Arc::new(Inner {
            roster: roster.clone(),
            backend,
            local,
            session_config,
            config,
            runners: Mutex::new(BTreeMap::new()),
            changed,
            shutdown,
            watcher: Mutex::new(None),
        });
        let weak = Arc::downgrade(&inner);
        let token = roster.watch(Arc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner
                    .changed
                    .send_modify(|generation| *generation = generation.wrapping_add(1));
            }
        }))?;
        *inner.watcher.lock().unwrap_or_else(|e| e.into_inner()) = Some(token);
        let weak = Arc::downgrade(&inner);
        runtime.spawn(async move {
            'outer: loop {
                if changes.changed().await.is_err() {
                    break;
                }
                loop {
                    tokio::select! {
                        result = changes.changed() => if result.is_err() { break 'outer },
                        _ = tokio::time::sleep(config.debounce) => break,
                    }
                }
                let Some(inner) = weak.upgrade() else { break };
                let runners = inner.runners.lock().unwrap_or_else(|e| e.into_inner());
                for runner in runners.values() {
                    runner.runner.ask();
                }
            }
        });
        Ok(Self(inner))
    }

    /// Synchronizes with a peer, connecting first when necessary.
    ///
    /// The network must use this coordinator's roster and local key. Cancelling
    /// this future resets an exchange that has already opened its stream.
    pub async fn sync_roster(
        &self,
        network: &crate::network::Network,
        key: Key,
    ) -> Result<(), ExchangeError> {
        if !Arc::ptr_eq(network.roster(), &self.0.roster) || network.local_key() != self.0.local {
            return Err(ExchangeError::Invalid);
        }
        if key == self.0.local {
            return Err(crate::network::Error::SelfPeer.into());
        }
        let conn = match network.primary(key)? {
            Some(conn) => conn,
            None => network.connect(key).await?,
        };
        let id = conn.handshake_hash();
        let session = {
            let runners = self.0.runners.lock().unwrap_or_else(|e| e.into_inner());
            runners.get(&id).map(|tracked| tracked.session.clone())
        };
        let session = match session {
            Some(session) => session,
            None => match self.attach(conn.clone()) {
                Ok(attached) => attached.session,
                Err(ExchangeError::Invalid) => self
                    .0
                    .runners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&id)
                    .map(|tracked| tracked.session.clone())
                    .ok_or(ExchangeError::Invalid)?,
                Err(error) => return Err(error),
            },
        };
        session.sync_connection(&conn).await
    }

    /// Installs automatic synchronization for subsequently opened connections.
    ///
    /// Bind before starting network operations. Both must use the same roster
    /// and local identity.
    pub fn bind(&self, network: &Network) -> Result<(), ExchangeError> {
        if !Arc::ptr_eq(network.roster(), &self.0.roster) || network.local_key() != self.0.local {
            return Err(ExchangeError::Invalid);
        }
        let coordinator = self.clone();
        let requester = self.clone();
        network
            .install_sync(
                Arc::new(move |conn| {
                    let attached = coordinator.attach(conn).map_err(|_| ())?;
                    Ok(stream_handler(attached.session))
                }),
                self.0.session_config.concurrent,
                Arc::new(move |network, key| {
                    let requester = requester.clone();
                    Box::pin(async move { requester.sync_roster(&network, key).await })
                }),
            )
            .map_err(|_| ExchangeError::Invalid)
    }

    /// Registers service 1 on a connection and starts its sync runner.
    ///
    /// The connection must be tracked by a network using this coordinator's
    /// roster and identity. Install this before accepting service streams. The
    /// dialer starts an exchange immediately; periodic exchanges run only
    /// between two owners.
    pub fn attach(&self, conn: Conn) -> Result<ConnectionSync<B>, ExchangeError> {
        if conn.error().is_some() || !conn.matches_sync_context(&self.0.roster, self.0.local) {
            return Err(ExchangeError::Invalid);
        }
        let session = Arc::new(Session::new(self.0.backend.clone(), self.0.session_config)?);
        let id = conn.handshake_hash();
        let mut runners = self.0.runners.lock().unwrap_or_else(|e| e.into_inner());
        if runners.contains_key(&id) {
            return Err(ExchangeError::Invalid);
        }
        if runners.len() >= self.0.config.connections {
            return Err(ExchangeError::Busy);
        }
        let handle = tokio::runtime::Handle::try_current().map_err(|_| ExchangeError::Invalid)?;
        let revoke_conn = conn.clone();
        let revoke_session = session.clone();
        let revoke_timeout = self.0.config.revoke_timeout;
        conn.install_revoke_handler(Arc::new(move |done| {
            let conn = revoke_conn.clone();
            let session = revoke_session.clone();
            handle.spawn(async move {
                let _ = tokio::time::timeout(revoke_timeout, session.sync_connection(&conn)).await;
                conn.close();
                done();
            });
        }))
        .map_err(|_| ExchangeError::Invalid)?;
        let handler = stream_handler(session.clone());
        conn.session()
            .register_service(1, move |stream| handler(stream))?;
        let runner = SyncRunner::new();
        runners.insert(
            id,
            TrackedSync {
                runner: runner.clone(),
                session: session.clone(),
            },
        );
        drop(runners);
        let run_conn = conn.clone();
        let run_session = session.clone();
        let remote = conn.peer_key();
        let local = self.0.local;
        let backend = self.0.backend.clone();
        runner
            .start(
                move || {
                    let conn = run_conn.clone();
                    let session = run_session.clone();
                    async move {
                        let _ = session.initiate_connection(&conn).await;
                    }
                },
                move || {
                    let Ok(state) = backend.snapshot() else {
                        return false;
                    };
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .ok()
                        .and_then(|v| i64::try_from(v.as_millis()).ok())
                        .unwrap_or(0);
                    state
                        .admit(&local, now)
                        .is_some_and(|(role, _)| role == Role::Owner)
                        && state
                            .admit(&remote, now)
                            .is_some_and(|(role, _)| role == Role::Owner)
                },
                self.0.config.interval,
                conn.is_dialer(),
            )
            .map_err(|_| ExchangeError::Invalid)?;
        let closing = conn.clone();
        let weak = Arc::downgrade(&self.0);
        let mut shutdown = self.0.shutdown.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                _ = closing.closed() => {},
                _ = shutdown.changed() => {},
            }
            runner.stop();
            if let Some(inner) = weak.upgrade() {
                inner
                    .runners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&id);
            }
        });
        Ok(ConnectionSync { conn, session })
    }
}

/// Roster synchronization installed on an authenticated connection.
pub struct ConnectionSync<B> {
    conn: Conn,
    session: Arc<Session<B>>,
}
impl<B> std::fmt::Debug for ConnectionSync<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionSync")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}
impl<B: Backend + 'static> ConnectionSync<B> {
    /// Waits for one complete exchange on this connection.
    pub async fn sync(&self) -> Result<(), ExchangeError> {
        self.session.sync_connection(&self.conn).await
    }
}

fn stream_handler<B: Backend + 'static>(service: Arc<Session<B>>) -> SyncStreamHandler {
    Arc::new(move |mut stream| {
        let Ok(permit) = service.try_reserve() else {
            let _ = stream.reset(crate::mux::CODE_CANCEL);
            return;
        };
        let service = service.clone();
        tokio::spawn(async move {
            service.serve_reserved(stream, permit).await;
        });
    })
}
