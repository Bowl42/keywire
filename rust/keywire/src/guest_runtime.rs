//! Guest IK handshake over an established message path.
//!
//! Admission and connection tracking are supplied by the serving network.

use crate::{
    connection::HandshakeConfig,
    guest,
    identity::Key,
    noise::{self, Handshake, NoisePattern, Pattern},
    path::Path,
    proto::v1::GuestHello,
};

/// Failure of a guest handshake.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The path failed.
    #[error("path: {0}")]
    Path(#[from] std::io::Error),
    /// The handshake header or prologue is invalid.
    #[error(transparent)]
    Framing(#[from] noise::Error),
    /// Noise authentication failed.
    #[error(transparent)]
    Noise(#[from] noise::NoiseError),
    /// A handshake message is invalid.
    #[error("invalid guest handshake payload")]
    Payload,
    /// The serving node refused admission.
    #[error("guest refused")]
    Refused,
    /// The serving node no longer honours the share.
    #[error("share ended")]
    ShareEnded,
    /// The handshake timed out.
    #[error("guest handshake timed out")]
    Timeout,
}

/// The admission decision made after authenticating the guest's static key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Admit this guest.
    Accept,
    /// Close without a reply.
    Refuse,
    /// Tell the authenticated guest its share has ended, then close.
    ShareEnded,
}

/// An authenticated Noise handshake ready to create a transport session.
pub struct Established {
    /// Completed Noise state and transport ciphers.
    pub handshake: Handshake,
    /// Authenticated remote Noise static key.
    pub peer: Key,
    /// The features supported by both peers.
    pub features: u64,
}

impl std::fmt::Debug for Established {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Established")
            .field("peer", &self.peer)
            .field("features", &self.features)
            .finish_non_exhaustive()
    }
}

fn handshake(
    cfg: &HandshakeConfig,
    initiator: bool,
    remote: Option<Key>,
) -> Result<Handshake, Error> {
    Ok(Handshake::new(noise::Config {
        pattern: NoisePattern::Ik,
        initiator,
        static_key: cfg.keypair.clone(),
        prologue: noise::prologue(Pattern::Guest, &cfg.network, &cfg.app)?,
        remote_static: remote,
        psk: None,
        ephemeral: None,
    })?)
}

/// Dial a guest handshake on a path. `cfg.network` is the serving network.
/// On failure, the path is closed.
pub async fn dial<P: Path>(
    path: &P,
    cfg: &HandshakeConfig,
    node: Key,
    hello: &GuestHello,
) -> Result<Established, Error> {
    let operation = async {
        if hello.features != cfg.features {
            return Err(Error::Payload);
        }
        let payload = noise::encode_payload(hello).map_err(|_| Error::Payload)?;
        // Check all nested bounds before sending, just as a recipient does.
        guest::decode_hello(&payload).map_err(|_| Error::Payload)?;
        let mut hs = handshake(cfg, true, Some(node))?;
        let first = hs.write_message(&payload)?;
        path.send(&noise::first_message(Pattern::Guest, &cfg.network, &first)?)
            .await?;
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let n = path.receive(&mut buffer).await?;
        let reply = buffer.get(..n).ok_or(Error::Payload)?;
        let payload = hs.read_message(reply)?;
        let reply = noise::decode_guest_reply(&payload, cfg.features).map_err(|e| match e {
            noise::GuestReplyError::ShareEnded => Error::ShareEnded,
            _ => Error::Payload,
        })?;
        Ok(Established {
            handshake: hs,
            peer: node,
            features: cfg.features & reply.features,
        })
    };
    let result = tokio::time::timeout(cfg.timeout, operation)
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|r| r);
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}

/// Accept a dispatcher-read guest first message. The callback must apply all
/// admission and persistence checks before returning its decision. On failure,
/// including a share-ended reply, the path is closed.
pub async fn accept_first<P, F>(
    path: &P,
    cfg: &HandshakeConfig,
    first: &[u8],
    admit: F,
) -> Result<Established, Error>
where
    P: Path,
    F: FnOnce(&GuestHello, Key) -> Admission,
{
    let operation = async {
        let (pattern, message) = noise::parse_header(first)?;
        if pattern != Pattern::Guest {
            return Err(Error::Refused);
        }
        let mut hs = handshake(cfg, false, None)?;
        let payload = hs.read_message(message)?;
        let peer = hs.remote_static().ok_or(Error::Payload)?;
        let hello = guest::decode_hello(&payload).map_err(|_| Error::Payload)?;
        let decision = admit(&hello, peer);
        if decision == Admission::Refuse {
            return Err(Error::Refused);
        }
        let reply = guest::guest_reply(
            cfg.features,
            hello.features,
            decision == Admission::ShareEnded,
        );
        let payload = noise::encode_payload(&reply).map_err(|_| Error::Payload)?;
        path.send(&hs.write_message(&payload)?).await?;
        if decision == Admission::ShareEnded {
            return Err(Error::ShareEnded);
        }
        Ok(Established {
            handshake: hs,
            peer,
            features: cfg.features & hello.features,
        })
    };
    let result = tokio::time::timeout(cfg.timeout, operation)
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|r| r);
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}
