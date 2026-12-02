//! Convenience access to the network's owner-forwarding implementation.
use crate::{
    connection::Conn,
    forward,
    identity::Key,
    network::{self, Network},
    roster::state::Role,
};
use std::time::Duration;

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
    let carrier = network.carrier(via).ok_or(Error::Unreachable)?;
    tokio::time::timeout(timeout, network.dial_via_node(&carrier, target))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(Error::Network)
}
