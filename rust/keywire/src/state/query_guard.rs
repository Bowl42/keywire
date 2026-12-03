//! Authorization revisions for active query streams.
use super::{
    authorization::{self, AuthRequest, Authorizer, Kind},
    config::Access,
};
use crate::{
    connection::Conn,
    connection_stream::Stream,
    network::{Peer, extension::RoleFeed},
    roster::state::Role,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

#[derive(Clone, Copy, Debug)]
enum Status {
    Checking,
    Allowed {
        revision: u64,
        roster: u64,
        remote: Role,
    },
    Denied,
    Ended,
}
struct Shared {
    target: watch::Sender<u64>,
    status: watch::Sender<Status>,
    refusal: Mutex<Option<authorization::Error>>,
    stop: watch::Sender<bool>,
    writing: AtomicBool,
    stream: Arc<Stream>,
    _permit: OwnedSemaphorePermit,
}
struct Registry {
    revision: u64,
    next: u64,
    active: BTreeMap<u64, Arc<Shared>>,
    feed: Option<RoleFeed>,
}
struct Inner {
    registry: Mutex<Registry>,
    slots: Arc<Semaphore>,
    authorizer: Option<Arc<Authorizer>>,
}
/// A bounded set of query authorization guards.
#[derive(Clone)]
pub(super) struct GuardSet(Arc<Inner>);
pub(super) struct Lease {
    owner: Weak<Inner>,
    id: u64,
    shared: Arc<Shared>,
}
pub(super) struct WriteLease(Arc<Shared>);
impl Drop for WriteLease {
    fn drop(&mut self) {
        self.0.writing.store(false, Ordering::Release);
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut registry = owner.registry.lock().unwrap_or_else(|e| e.into_inner());
            registry.active.remove(&self.id);
            self.shared.status.send_replace(Status::Ended);
            self.shared.stop.send_replace(true);
        }
    }
}
impl GuardSet {
    pub(super) fn new(max: usize, authorizer: Option<Arc<Authorizer>>) -> Self {
        Self(Arc::new(Inner {
            registry: Mutex::new(Registry {
                revision: 1,
                next: 1,
                active: BTreeMap::new(),
                feed: None,
            }),
            slots: Arc::new(Semaphore::new(max)),
            authorizer,
        }))
    }
    pub(super) fn attach(&self, feed: RoleFeed) -> bool {
        let mut registry = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        if registry.feed.is_some() {
            return false;
        }
        registry.feed = Some(feed);
        true
    }
    pub(super) fn serves_owned(&self) -> bool {
        let registry = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        registry.feed.as_ref().is_some_and(|feed| {
            let state = feed.state();
            !state.closed && state.role == Some(Role::Owner)
        })
    }
    pub(super) fn begin(
        &self,
        conn: Conn,
        stream: Arc<Stream>,
        peer: Peer,
        access: Access,
        name: String,
        kind: Kind,
    ) -> Option<Lease> {
        let permit = self.0.slots.clone().try_acquire_owned().ok()?;
        let mut registry = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
        let feed = registry.feed.clone()?;
        let id = registry.next;
        registry.next = registry.next.checked_add(1)?;
        let (target, _) = watch::channel(registry.revision);
        let (status, _) = watch::channel(Status::Checking);
        let (stop, _) = watch::channel(false);
        let shared = Arc::new(Shared {
            target,
            status,
            refusal: Mutex::new(None),
            stop,
            writing: AtomicBool::new(false),
            stream,
            _permit: permit,
        });
        registry.active.insert(id, shared.clone());
        let lease = Lease {
            owner: Arc::downgrade(&self.0),
            id,
            shared: shared.clone(),
        };
        let owner = Arc::downgrade(&self.0);
        drop(registry);
        tokio::spawn(run(
            owner,
            id,
            shared,
            conn,
            Check {
                peer,
                access,
                name,
                kind,
                feed,
            },
        ));
        Some(lease)
    }
    /// Raise a policy revision and wait for the streams present at the call.
    pub(super) async fn reauthorize(&self) -> Result<(), ()> {
        let (revision, mut statuses) = {
            let mut registry = self.0.registry.lock().unwrap_or_else(|e| e.into_inner());
            registry.revision = registry.revision.checked_add(1).ok_or(())?;
            let revision = registry.revision;
            let mut statuses = Vec::with_capacity(registry.active.len());
            for guard in registry.active.values() {
                if !matches!(*guard.status.borrow(), Status::Denied | Status::Ended) {
                    guard.status.send_replace(Status::Checking);
                    guard.target.send_replace(revision);
                }
                statuses.push(guard.status.subscribe());
            }
            (revision, statuses)
        };
        for status in &mut statuses {
            loop {
                let done = matches!(*status.borrow_and_update(), Status::Allowed { revision: r, .. } if r >= revision)
                    || matches!(*status.borrow(), Status::Denied | Status::Ended);
                if done {
                    break;
                }
                if status.changed().await.is_err() {
                    break;
                }
            }
        }
        Ok(())
    }
}
impl Lease {
    pub(super) async fn allowed(&self) -> bool {
        let mut status = self.shared.status.subscribe();
        loop {
            match *status.borrow_and_update() {
                Status::Allowed { .. } => return true,
                Status::Denied => {
                    self.record_refusal();
                    return false;
                }
                Status::Ended => return false,
                Status::Checking => {}
            }
            if status.changed().await.is_err() {
                return false;
            }
        }
    }
    pub(super) async fn denied(&self) {
        let mut status = self.shared.status.subscribe();
        loop {
            match *status.borrow_and_update() {
                Status::Denied => {
                    self.record_refusal();
                    return;
                }
                Status::Ended => return,
                _ => {}
            }
            if status.changed().await.is_err() {
                return;
            }
        }
    }
    fn record_refusal(&self) {
        let reason = self
            .shared
            .refusal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        super::query_server::record_authorization_refusal(reason);
    }
    /// Wait until the latest policy and roster have passed their checks.
    pub(super) async fn check(&self) -> bool {
        self.ready(false).await
    }
    pub(super) fn refused(&self) -> bool {
        let refused = matches!(*self.shared.status.borrow(), Status::Denied);
        if refused {
            self.record_refusal();
        }
        refused
    }
    /// Schedule a new check when connection admission changes independently.
    pub(super) fn refresh(&self) {
        if let Some(owner) = self.owner.upgrade() {
            let registry = owner.registry.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(*self.shared.status.borrow(), Status::Denied | Status::Ended) {
                self.shared.status.send_replace(Status::Checking);
                self.shared.target.send_replace(registry.revision);
            }
        }
    }
    /// Snapshot the policy and roster revisions used by a read.
    pub(super) async fn ticket(&self) -> Option<(u64, u64, Role)> {
        loop {
            if !self.check().await {
                return None;
            }
            let owner = self.owner.upgrade()?;
            let registry = owner.registry.lock().unwrap_or_else(|e| e.into_inner());
            let feed = registry.feed.as_ref()?;
            let current = feed.state();
            if let Status::Allowed {
                revision,
                roster,
                remote,
            } = *self.shared.status.borrow()
                && revision == registry.revision
                && roster == current.roster
                && !current.closed
                && current.role == Some(Role::Owner)
            {
                return Some((revision, roster, remote));
            }
        }
    }
    /// Check whether a read still matches the current revisions.
    pub(super) fn valid(&self, ticket: (u64, u64, Role)) -> bool {
        self.examine(ticket, false)
    }
    /// Take a frame only if its read used the current revisions.
    pub(super) fn take(&self, ticket: (u64, u64, Role)) -> Option<WriteLease> {
        self.examine(ticket, true)
            .then(|| WriteLease(self.shared.clone()))
    }
    fn examine(&self, ticket: (u64, u64, Role), writing: bool) -> bool {
        let Some(owner) = self.owner.upgrade() else {
            return false;
        };
        let registry = owner.registry.lock().unwrap_or_else(|e| e.into_inner());
        let Some(feed) = registry.feed.as_ref() else {
            return false;
        };
        let current = feed.state();
        if !current.closed
            && current.role == Some(Role::Owner)
            && registry.revision == ticket.0
            && current.roster == ticket.1
            && matches!(*self.shared.status.borrow(), Status::Allowed { revision, roster, remote } if (revision, roster, remote) == ticket)
        {
            if writing {
                self.shared.writing.store(true, Ordering::Release);
            }
            true
        } else {
            false
        }
    }
    /// Apply a small state change only while its revisions remain current.
    pub(super) fn apply(&self, ticket: (u64, u64, Role), f: impl FnOnce()) -> bool {
        let Some(owner) = self.owner.upgrade() else {
            return false;
        };
        let registry = owner.registry.lock().unwrap_or_else(|e| e.into_inner());
        let Some(feed) = registry.feed.as_ref() else {
            return false;
        };
        let current = feed.state();
        if !current.closed
            && current.role == Some(Role::Owner)
            && registry.revision == ticket.0
            && current.roster == ticket.1
            && matches!(*self.shared.status.borrow(), Status::Allowed { revision, roster, remote } if (revision, roster, remote) == ticket)
        {
            f();
            true
        } else {
            false
        }
    }
    /// Enter a write only if the latest policy and roster were checked.
    pub(super) async fn begin_write(&self) -> Option<WriteLease> {
        self.ready(true)
            .await
            .then(|| WriteLease(self.shared.clone()))
    }
    async fn ready(&self, writing: bool) -> bool {
        loop {
            if !self.allowed().await {
                return false;
            }
            let Some(owner) = self.owner.upgrade() else {
                return false;
            };
            let registry = owner.registry.lock().unwrap_or_else(|e| e.into_inner());
            let Some(feed) = &registry.feed else {
                return false;
            };
            let state = feed.state();
            let status = *self.shared.status.borrow();
            match status {
                Status::Allowed {
                    revision, roster, ..
                } if revision == registry.revision
                    && roster == state.roster
                    && !state.closed
                    && state.role == Some(Role::Owner) =>
                {
                    if writing {
                        self.shared.writing.store(true, Ordering::Release);
                    }
                    return true;
                }
                Status::Denied => {
                    self.record_refusal();
                    return false;
                }
                Status::Ended => return false,
                _ => {
                    self.shared.status.send_replace(Status::Checking);
                    self.shared.target.send_replace(registry.revision);
                }
            }
        }
    }
}
struct Check {
    peer: Peer,
    access: Access,
    name: String,
    kind: Kind,
    feed: RoleFeed,
}
async fn run(owner: Weak<Inner>, id: u64, shared: Arc<Shared>, conn: Conn, check: Check) {
    let Check {
        peer,
        access,
        name,
        kind,
        feed,
    } = check;
    let mut target = shared.target.subscribe();
    let mut stop = shared.stop.subscribe();
    let mut roles = feed.subscribe();
    loop {
        if *stop.borrow() {
            return;
        }
        let revision = *target.borrow_and_update();
        let roster = feed.state();
        let mut peer = peer.clone();
        let admitted = conn.state_admitted();
        let allowed = match admitted {
            Some((Role::Owner, remote)) if !roster.closed && roster.role == Some(Role::Owner) => {
                peer.role = remote;
                access.contains(match remote {
                    Role::Owner => Access::NODES,
                    Role::Member => Access::MEMBERS,
                    Role::Guest => Access::GUESTS,
                })
            }
            _ => false,
        };
        let Some(inner) = owner.upgrade() else {
            return;
        };
        let authorization = if allowed {
            if let Some(auth) = &inner.authorizer {
                let request = AuthRequest {
                    peer,
                    kind,
                    name: name.clone(),
                };
                tokio::select! {
                    result = auth.ask(request) => result,
                    _ = stop.changed() => return,
                    _ = shared.stream.ended() => { shared.status.send_replace(Status::Ended); return; },
                }
            } else {
                Ok(())
            }
        } else {
            Err(authorization::Error::Refused)
        };
        let accepted = authorization.is_ok();
        let current = feed.state();
        let mut retry = false;
        {
            let registry = inner.registry.lock().unwrap_or_else(|e| e.into_inner());
            if !registry.active.contains_key(&id) {
                return;
            }
            if registry.revision != revision
                || current.roster != roster.roster
                || current.role != roster.role
                || current.closed != roster.closed
                || conn.state_admitted() != admitted
            {
                shared.status.send_replace(Status::Checking);
                retry = true;
            } else if let (true, Some((Role::Owner, remote))) = (
                accepted && !current.closed && still_allowed(&conn, access),
                admitted,
            ) {
                shared.status.send_replace(Status::Allowed {
                    revision,
                    roster: current.roster,
                    remote,
                });
            } else {
                *shared.refusal.lock().unwrap_or_else(|e| e.into_inner()) = authorization.err();
                shared.status.send_replace(Status::Denied);
            }
        }
        if retry {
            continue;
        }
        if !accepted || current.closed || !still_allowed(&conn, access) {
            if shared.writing.load(Ordering::Acquire) {
                let _ = shared.stream.reset(1).await;
            }
            return;
        }
        tokio::select! {
            _ = target.changed() => {},
            _ = roles.changed() => {
                shared.status.send_replace(Status::Checking);
            },
            _ = stop.changed() => return,
            _ = shared.stream.ended() => { shared.status.send_replace(Status::Ended); return; },
        }
    }
}

fn still_allowed(conn: &Conn, access: Access) -> bool {
    match conn.state_admitted() {
        Some((Role::Owner, Role::Owner)) => access.contains(Access::NODES),
        Some((Role::Owner, Role::Member)) => access.contains(Access::MEMBERS),
        Some((Role::Owner, Role::Guest)) => access.contains(Access::GUESTS),
        _ => false,
    }
}
