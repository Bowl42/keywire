//! Forwarding services attached to Network device connections.

use crate::{
    connection::Conn,
    forward::{
        self,
        node::{self, Carrier, NodeForwarder, Policy},
    },
    identity::{Key, key_to_hex},
    mux::{self, Session, Stream},
    network::{self, Network, PathKind},
    path::{FramedStream, Path},
    roster::state::Role,
};
use std::{
    io,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

struct Access {
    network: Weak<network::Inner>,
    changes: watch::Receiver<u64>,
}
impl Policy for Access {
    fn is_owner(&self) -> bool {
        Network::upgrade(&self.network).is_some_and(|n| n.local_role() == Some(Role::Owner))
    }
    fn admitted(&self, key: &Key) -> bool {
        Network::upgrade(&self.network).is_some_and(|n| n.admitted(*key).is_ok())
    }
    fn local_key(&self) -> Key {
        Network::upgrade(&self.network).map_or([0; 32], |n| n.local_key())
    }
    fn carrier(&self, target: &Key) -> Option<Carrier> {
        Network::upgrade(&self.network)?.forward_carrier(*target)
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.clone()
    }
}
/// Shared service limits and policy for a Network.
#[derive(Debug)]
pub(crate) struct Services {
    forwarder: NodeForwarder,
    network: Weak<network::Inner>,
}
impl Services {
    pub(crate) fn new(network: &Network) -> Result<Self, node::Error> {
        let weak = network.downgrade();
        let access = Access {
            network: weak.clone(),
            changes: network.watch(),
        };
        Ok(Self {
            forwarder: NodeForwarder::new(Arc::new(access), node::Config::default())?,
            network: weak,
        })
    }
    pub(crate) fn install(
        &self,
        session: &Session,
        requester: Key,
        kind: PathKind,
    ) -> Result<(), mux::SessionError> {
        self.forwarder
            .install(
                session,
                requester,
                kind != PathKind::Direct,
                kind == PathKind::Relayed,
            )
            .map_err(|error| match error {
                node::Error::Mux(error) => error,
                node::Error::InvalidConfig => mux::SessionError::InvalidConfig,
            })?;
        let slots = Arc::new(Semaphore::new(forward::FORWARDED_PER_CONNECTION));
        let weak = self.network.clone();
        session.register_service(forward::SERVICE_DELIVER, move |mut stream| {
            let Some(network) = Network::upgrade(&weak) else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            if kind == PathKind::Forwarded
                || !matches!(network.admitted(requester), Ok((_, Role::Owner)))
            {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            }
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let Ok(permit) = network.try_accept() else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            let via = key_to_hex(&requester);
            let path = Delivered {
                path: FramedStream::from_mux(stream.clone()),
                stream: Some(stream),
                _slot: slot,
            };
            tokio::spawn(async move {
                let _ = permit.accept_carried(path, PathKind::Forwarded, &via).await;
            });
        })?;
        Ok(())
    }
}
struct Delivered {
    path: FramedStream<Stream>,
    stream: Option<Stream>,
    _slot: OwnedSemaphorePermit,
}
impl Path for Delivered {
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        self.path.send(message).await
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.path.receive(buffer).await
    }
    async fn close(&self) -> io::Result<()> {
        self.path.close().await
    }
}
impl Drop for Delivered {
    fn drop(&mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}
struct Reset(Option<Stream>);
impl Drop for Reset {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}
/// Failure to open a Network connection through another Node.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The forwarder is not a currently admitted owner.
    #[error("forwarder is not an admitted owner")]
    NotOwner,
    /// No eligible carrier reaches the forwarder.
    #[error("forwarder is unreachable")]
    Unreachable,
    /// The forward or its status failed.
    #[error(transparent)]
    Forward(#[from] forward::Error),
    /// Device admission or authentication failed.
    #[error(transparent)]
    Network(#[from] network::Error),
    /// The combined forward and handshake deadline elapsed.
    #[error("forwarded dial timed out")]
    Timeout,
}
/// Open an end-to-end device connection through an admitted owner Node.
///
/// A Node-forwarded connection cannot serve as a carrier; a direct or relayed
/// connection to the forwarder may carry this request.
pub async fn dial(
    network: &Network,
    via: Key,
    target: Key,
    timeout: Duration,
) -> Result<Conn, Error> {
    if !matches!(network.admitted(via), Ok((_, Role::Owner))) {
        return Err(Error::NotOwner);
    }
    network.admitted(target)?;
    if target == network.local_key() || target == via {
        return Err(network::Error::NotAdmitted.into());
    }
    let carrier = network.forward_carrier(via).ok_or(Error::Unreachable)?;
    tokio::time::timeout(timeout, async {
        let stream = forward::request(&carrier.session, &target, timeout).await?;
        let mut reset = Reset(Some(stream.clone()));
        let conn = network
            .dial_carried_path(
                FramedStream::from_mux(stream),
                target,
                PathKind::Forwarded,
                &key_to_hex(&via),
            )
            .await?;
        reset.0 = None;
        Ok(conn)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Race eligible owner Nodes to open a forward to an admitted device.
///
/// Only the first successful forward is used for the end-to-end handshake;
/// pending and late requests are reset when the race ends.
pub(crate) async fn dial_via_owners(
    network: &Network,
    target: Key,
    timeout: Duration,
) -> Result<Conn, Error> {
    use futures_util::{StreamExt, stream::FuturesUnordered};
    let carriers = network.forwarders(target)?;
    if carriers.is_empty() {
        return Err(Error::Unreachable);
    }
    tokio::time::timeout(timeout, async {
        let mut attempts = FuturesUnordered::new();
        for (via, carrier) in carriers {
            attempts.push(async move {
                let stream = forward::request(&carrier.session, &target, timeout).await?;
                Ok::<_, forward::Error>((via, Reset(Some(stream))))
            });
        }
        let mut last = None;
        while let Some(result) = attempts.next().await {
            match result {
                Ok((via, mut guard)) => {
                    drop(attempts);
                    let Some(stream) = guard.0.as_ref().cloned() else {
                        return Err(Error::Unreachable);
                    };
                    let conn = network
                        .dial_carried_path(
                            FramedStream::from_mux(stream),
                            target,
                            PathKind::Forwarded,
                            &key_to_hex(&via),
                        )
                        .await?;
                    guard.0 = None;
                    return Ok(conn);
                }
                Err(error) => last = Some(error),
            }
        }
        match last {
            Some(error) => Err(error.into()),
            None => Err(Error::Unreachable),
        }
    })
    .await
    .map_err(|_| Error::Timeout)?
}
