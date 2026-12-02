//! Relay session handshake primitives.
//!
//! A successful responder handshake does not imply admission: the caller must
//! authenticate the returned hello before starting a multiplexed session.

mod websocket;

/// Relay credential and pairing admission.
pub mod admission;
/// Relay client session setup.
pub mod client;
/// Optional relay listing and lookup directory.
pub mod discovery;
/// HTTP and WebSocket hosting for relay sessions.
pub mod http;
/// Bounded delivery of relay-forwarded paths.
pub mod incoming;
/// Automatic relay registration management.
pub mod manager;
/// Network integration for relayed device connections.
pub mod network;
/// Relay pairing and knock initiator.
pub mod pair;
/// Relay session server and forwarding.
pub mod server;
/// Live session limits and registration replacement.
pub mod sessions;
/// Bounded watches of relay registrations.
pub mod watch;

use std::{io, time::Duration};

use crate::{
    identity::{Keypair, NetworkId},
    noise::{self, Handshake, NoisePattern},
    path::Path,
    proto::v1::{RelayHello, RelayWelcome},
};

/// The default time allowed for a relay handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest relay handshake message, including its network header.
pub const MAX_RELAY_MESSAGE: usize = noise::MAX_MESSAGE + 34;

/// Failure to establish a relay handshake.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The path failed.
    #[error("relay path: {0}")]
    Io(#[from] io::Error),
    /// The handshake timed out.
    #[error("relay handshake timed out")]
    Timeout,
    /// The Noise handshake failed.
    #[error("relay noise: {0}")]
    Noise(#[from] noise::NoiseError),
    /// The relay header, network, or payload was invalid.
    #[error("invalid relay handshake")]
    Invalid,
}

fn handshake(network: &NetworkId, keypair: Keypair, initiator: bool) -> Result<Handshake, Error> {
    Ok(Handshake::new(noise::Config {
        pattern: NoisePattern::Xx,
        initiator,
        static_key: keypair,
        prologue: noise::relay_prologue(network),
        remote_static: None,
        psk: None,
        ephemeral: None,
    })?)
}

/// The result of a responder handshake, before authorization of the hello.
#[derive(Debug)]
pub struct Incoming {
    /// Completed Noise handshake; the caller can extract transport ciphers.
    pub handshake: Handshake,
    /// Hash after message two, used to verify invite signatures.
    pub binding: [u8; 32],
    /// Strictly decoded credentials or pairing request.
    pub hello: RelayHello,
}

/// Dial a relay over an established path.
///
/// `hello` is called with the hash after the second message, allowing invite
/// signatures to bind to this session. The relay's static key is not pinned.
pub async fn dial<P, F>(
    path: &P,
    network: NetworkId,
    keypair: Keypair,
    timeout: Duration,
    hello: F,
) -> Result<Handshake, Error>
where
    P: Path,
    F: FnOnce([u8; 32]) -> RelayHello,
{
    let result = tokio::time::timeout(timeout, async {
        let mut hs = handshake(&network, keypair, true)?;
        let first = hs.write_message(&[])?;
        let first = noise::first_message(noise::Pattern::Relay, &network, &first)
            .map_err(|_| Error::Invalid)?;
        path.send(&first).await?;
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let length = path.receive(&mut buffer).await?;
        let welcome = hs.read_message(buffer.get(..length).ok_or(Error::Invalid)?)?;
        noise::decode_payload::<RelayWelcome>(&welcome).map_err(|_| Error::Invalid)?;
        let payload = noise::encode_payload(&hello(hs.hash())).map_err(|_| Error::Invalid)?;
        let third = hs.write_message(&payload)?;
        path.send(&third).await?;
        Ok(hs)
    })
    .await
    .unwrap_or(Err(Error::Timeout));
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}

/// Read a relay handshake for the network named in the request URL.
///
/// The returned hello is untrusted and must be admitted before use.
pub async fn accept<P: Path>(
    path: &P,
    network: NetworkId,
    keypair: Keypair,
    timeout: Duration,
) -> Result<Incoming, Error> {
    let result = tokio::time::timeout(timeout, async {
        let mut buffer = vec![0; MAX_RELAY_MESSAGE];
        let length = path.receive(&mut buffer).await?;
        accept_first(
            path,
            buffer.get(..length).ok_or(Error::Invalid)?,
            network,
            keypair,
            timeout,
        )
        .await
    })
    .await
    .unwrap_or(Err(Error::Timeout));
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}

/// Continue a relay handshake after its bounded first message has been read.
/// The caller owns the path and closes it if this operation fails.
pub async fn accept_first<P: Path>(
    path: &P,
    first: &[u8],
    network: NetworkId,
    keypair: Keypair,
    timeout: Duration,
) -> Result<Incoming, Error> {
    tokio::time::timeout(timeout, async {
        let (header_network, first) =
            noise::parse_relay_header(first).map_err(|_| Error::Invalid)?;
        if header_network != network {
            return Err(Error::Invalid);
        }
        let mut hs = handshake(&network, keypair, false)?;
        if !hs.read_message(first)?.is_empty() {
            return Err(Error::Invalid);
        }
        let second = hs.write_message(&[])?;
        path.send(&second).await?;
        let binding = hs.hash();
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let length = path.receive(&mut buffer).await?;
        let payload = hs.read_message(buffer.get(..length).ok_or(Error::Invalid)?)?;
        let hello = noise::decode_relay_hello(&payload).map_err(|_| Error::Invalid)?;
        Ok(Incoming {
            handshake: hs,
            binding,
            hello,
        })
    })
    .await
    .unwrap_or(Err(Error::Timeout))
}
