//! Bounded forwarding between two authenticated device connections.
use super::{Inner, Network, Role, now_ms};
use crate::{connection::Conn, identity::Key, mux};
use std::sync::{Arc, Weak};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, watch},
};

// A forward stays registered until its pipe ends. Roster changes reset both
// legs synchronously, including a leg opened concurrently with revocation.
#[derive(Debug)]
pub(super) struct Legs {
    pub requester: Key,
    pub target: Key,
    streams: Vec<mux::Stream>,
    revoked: bool,
}
impl Legs {
    pub fn revoke(&mut self) {
        self.revoked = true;
        for stream in &mut self.streams {
            let _ = stream.reset(mux::CODE_REFUSED);
        }
    }
}
struct ForwardGuard {
    network: Weak<Inner>,
    id: u64,
    path: Option<mux::Stream>,
}
impl Drop for ForwardGuard {
    fn drop(&mut self) {
        if let Some(path) = &mut self.path {
            let _ = path.reset(mux::CODE_CANCEL);
        }
        if let Some(inner) = self.network.upgrade() {
            inner.lock().forwards.remove(&self.id);
        }
    }
}

impl Network {
    pub(super) fn install_forward_service(
        &self,
        session: &mux::Session,
        ready: watch::Sender<Option<u64>>,
    ) -> Result<(), mux::SessionError> {
        let weak = Arc::downgrade(&self.0);
        let slots = Arc::new(Semaphore::new(self.0.cfg.limits.forwards_per_conn));
        let pending = Arc::new(Semaphore::new(self.0.cfg.limits.max_streams));
        session.register_service(2, move |mut stream| {
            let Some(inner) = weak.upgrade() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
            let Ok(pending_slot) = pending.clone().try_acquire_owned() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
            let slots = slots.clone();
            let mut ready = ready.subscribe();
            tokio::spawn(async move {
                let _pending_slot = pending_slot;
                let id = loop {
                    if let Some(id) = *ready.borrow_and_update() { break id; }
                    tokio::select! {
                        _ = stream.ended() => return,
                        result = ready.changed() => if result.is_err() { let _ = stream.reset(mux::CODE_CANCEL); return; },
                    }
                };
                let Some(requester) = inner.tracked_connection(id) else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                let authorized = inner.cfg.roster.snapshot().ok().is_some_and(|roster| {
                    roster.admit(&requester.peer_key(), now_ms()).is_some()
                        && roster.admit(&inner.cfg.handshake.keypair.public, now_ms()).is_some_and(|(role, _)| role == Role::Owner)
                });
                if !authorized || (requester.forwarded() && !requester.relayed()) {
                    let _ = stream.reply_and_close(5);
                    return;
                }
                let Ok(slot) = slots.try_acquire_owned() else { let _ = stream.reply_and_close(4); return; };
                let Ok(total) = inner.forwards.clone().try_acquire_owned() else { let _ = stream.reply_and_close(4); return; };
                let network = Network(inner);
                let result = tokio::time::timeout(network.0.cfg.limits.forward_setup_timeout, network.prepare_forward(&requester, &mut stream)).await;
                match result {
                    Ok(Ok(Some((carrier, guard)))) => {
                        let Some(path) = guard.path.as_ref() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                        let mut left_read = stream.clone();
                        let mut left_write = stream.clone();
                        let mut right_read = path.clone();
                        let mut right_write = path.clone();
                        tokio::select! {
                            _ = tokio::io::copy(&mut left_read, &mut right_write) => {},
                            _ = tokio::io::copy(&mut right_read, &mut left_write) => {},
                            _ = requester.closed() => {},
                            _ = carrier.closed() => {},
                            _ = network.wait_closed() => {},
                        }
                        let _ = stream.reset(mux::CODE_CANCEL);
                        drop(guard);
                    }
                    Ok(Ok(None)) => {},
                    _ => { let _ = stream.reset(mux::CODE_CANCEL); },
                }
                drop((slot, total));
            });
        })
    }

    async fn prepare_forward(
        &self,
        requester: &Conn,
        stream: &mut mux::Stream,
    ) -> Result<Option<(Conn, ForwardGuard)>, ()> {
        let mut target = [0; 32];
        stream.read_exact(&mut target).await.map_err(|_| ())?;
        let (carrier, id) = {
            let gate = self
                .0
                .extension_gate
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let roster = self.0.cfg.roster.snapshot().map_err(|_| ())?;
            if roster.admit(&target, now_ms()).is_none()
                || target == self.0.cfg.handshake.keypair.public
                || target == requester.peer_key()
            {
                let _ = stream.reply_and_close(2);
                return Ok(None);
            }
            let mut state = self.0.lock();
            let requester_live = state.conns.get(&requester.peer_key()).is_some_and(|conns| {
                conns.iter().any(|entry| {
                    entry.conn.network_context().is_some_and(|(_, id)| {
                        requester
                            .network_context()
                            .is_some_and(|(_, request_id)| id == request_id)
                    }) && entry.conn.error().is_none()
                })
            });
            if !requester_live || roster.admit(&requester.peer_key(), now_ms()).is_none() {
                let _ = stream.reset(mux::CODE_REFUSED);
                return Ok(None);
            }
            let carrier = state
                .conns
                .get(&target)
                .and_then(|conns| {
                    conns
                        .iter()
                        .filter(|entry| {
                            entry.conn.error().is_none()
                                && !entry.conn.session().going_away()
                                && !entry.silent(self.0.cfg.limits.suspect_after)
                                && (!entry.conn.forwarded() || entry.conn.relayed())
                        })
                        .max_by_key(|entry| (entry.class(), entry.id))
                })
                .map(|entry| entry.conn.clone());
            let Some(carrier) = carrier else {
                let _ = stream.reply_and_close(3);
                return Ok(None);
            };
            let mut id = state.next_forward;
            while state.forwards.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            state.next_forward = id.wrapping_add(1);
            let mut streams = Vec::with_capacity(2);
            streams.push(stream.clone());
            state.forwards.insert(
                id,
                Legs {
                    requester: requester.peer_key(),
                    target,
                    streams,
                    revoked: false,
                },
            );
            drop(state);
            drop(gate);
            (carrier, id)
        };
        let mut guard = ForwardGuard {
            network: Arc::downgrade(&self.0),
            id,
            path: None,
        };
        let mut path = match carrier.session().open_service_stream(3).await {
            Ok(path) => path,
            Err(_) => {
                let _ = stream.reply_and_close(3);
                return Ok(None);
            }
        };
        {
            let mut state = self.0.lock();
            let Some(legs) = state.forwards.get_mut(&id) else {
                let _ = path.reset(mux::CODE_REFUSED);
                return Err(());
            };
            if legs.revoked {
                let _ = path.reset(mux::CODE_REFUSED);
                return Err(());
            }
            legs.streams.push(path.clone());
        }
        guard.path = Some(path);
        stream.write_all(&[1]).await.map_err(|_| ())?;
        Ok(Some((carrier, guard)))
    }
}
