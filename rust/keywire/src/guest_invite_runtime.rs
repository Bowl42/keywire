//! Serving bounded guest invite redemption requests.

use crate::{
    guest::{self, Grantee, Token},
    identity::{Domain, Key, NetworkId, NodeId},
    proto::{self, v1},
};
use std::{
    collections::BTreeSet,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Application input for an authenticated invite redemption.
#[derive(Debug, Clone)]
pub struct AcceptRequest {
    /// Invite's share identifier.
    pub share: [u8; 16],
    /// Public key whose private half the guest proved.
    pub invite_key: [u8; 32],
    /// Application-defined invite grant.
    pub grant: Vec<u8>,
    /// Identity to which the share must be issued.
    pub grantee: Grantee,
    /// Guest-supplied application data.
    pub data: Vec<u8>,
    /// Guest Noise public key.
    pub device: Key,
    /// Proven network name, if provided.
    pub network_name: Option<String>,
}

/// Application refusal of invite redemption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptError {
    /// Redemption is temporarily busy.
    Busy,
    /// The application refused the invite.
    Refused,
}

/// Error serving an invite stream.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid gate capacity.
    #[error("invalid invite capacity")]
    Capacity,
    /// The peer sent an invalid frame.
    #[error("invalid invite frame")]
    Decode,
    /// The stream failed.
    #[error("invite stream: {0}")]
    Io(#[from] std::io::Error),
    /// Redemption did not finish before the deadline.
    #[error("invite redemption timed out")]
    Timeout,
}

/// Per-node gate for concurrent redemptions and duplicate share IDs.
#[derive(Debug, Clone)]
pub struct InviteGate {
    busy: Arc<Mutex<BTreeSet<[u8; 16]>>>,
    capacity: usize,
}
impl InviteGate {
    /// Creates a gate with the configured guest connection capacity.
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if capacity == 0 {
            return Err(Error::Capacity);
        }
        Ok(Self {
            busy: Arc::new(Mutex::new(BTreeSet::new())),
            capacity,
        })
    }
    fn acquire(&self, id: [u8; 16]) -> Option<Permit> {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        if busy.len() >= self.capacity || !busy.insert(id) {
            return None;
        }
        Some(Permit {
            gate: self.clone(),
            id,
        })
    }
}
struct Permit {
    gate: InviteGate,
    id: [u8; 16],
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.gate
            .busy
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.id);
    }
}

/// Authentication state associated with the guest connection.
#[derive(Debug)]
pub struct Context<'a> {
    /// Serving network identifier.
    pub serving: NetworkId,
    /// Serving node identifier.
    pub node: NodeId,
    /// Authenticated guest grantee.
    pub grantee: Grantee,
    /// Authenticated guest Noise key.
    pub device: Key,
    /// Guest member credentials, or none for an anonymous guest.
    pub credentials: &'a [Vec<u8>],
    /// Noise transcript hash.
    pub binding: &'a [u8; 32],
    /// Current time in Unix milliseconds.
    pub now_ms: i64,
    /// Serving network's signature domain.
    pub domain: &'a Domain,
}

fn request(
    token: &Token,
    wire: &v1::InviteAccept,
    context: &Context<'_>,
    network_name: Option<String>,
) -> Option<AcceptRequest> {
    Some(AcceptRequest {
        share: token.payload.share_id.as_ref().try_into().ok()?,
        invite_key: token.payload.invite_key.as_ref().try_into().ok()?,
        grant: token.payload.grant.to_vec(),
        grantee: context.grantee,
        data: wire.data.to_vec(),
        device: context.device,
        network_name,
    })
}

/// Processes one invite stream. Invalid requests and invalid returned shares
/// receive a refused status; a saturated gate receives a busy status.
pub async fn serve<S, F, Fut>(
    mut stream: S,
    gate: &InviteGate,
    context: &Context<'_>,
    timeout: Duration,
    accept: F,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(AcceptRequest) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, AcceptError>>,
{
    let started = std::time::Instant::now();
    tokio::time::timeout(timeout, async {
        let mut header = [0_u8; 4];
        stream.read_exact(&mut header).await?;
        let size = u32::from_be_bytes(header) as usize;
        if size > guest::MAX_FRAME {
            return Err(Error::Decode);
        }
        let mut frame = Vec::with_capacity(size + 4);
        frame.extend_from_slice(&header);
        frame.resize(size + 4, 0);
        stream.read_exact(&mut frame[4..]).await?;
        let (wire, _): (v1::InviteAccept, _) =
            guest::decode_invite_frame(&frame).map_err(|_| Error::Decode)?;
        let ctx = guest::InviteContext {
            serving: context.serving,
            node: context.node,
            grantee: context.grantee,
            credentials: context.credentials,
            binding: context.binding,
            now: context
                .now_ms
                .saturating_add(started.elapsed().as_millis().min(i64::MAX as u128) as i64),
            domain: context.domain,
        };
        let mut reply = v1::InviteAccepted {
            status: 2,
            share: None,
        };
        if let Ok((token, name)) = guest::validate_invite(&wire, &ctx)
            && let Some(request) = request(&token, &wire, context, name)
        {
            if let Some(_permit) = gate.acquire(request.share) {
                match accept(request).await {
                    Ok(share)
                        if guest::validate_redeemed_share(
                            &share,
                            &token,
                            context.node,
                            context.grantee,
                            context.now_ms.saturating_add(
                                started.elapsed().as_millis().min(i64::MAX as u128) as i64,
                            ),
                            context.domain,
                        )
                        .is_ok() =>
                    {
                        if let Ok(wire) = proto::decode(&share) {
                            reply.status = 1;
                            reply.share = Some(wire);
                        }
                    }
                    Err(AcceptError::Busy) => reply.status = 3,
                    _ => {}
                }
            } else {
                reply.status = 3;
            }
        }
        let frame = guest::encode_frame(&reply).map_err(|_| Error::Decode)?;
        stream.write_all(&frame).await?;
        stream.shutdown().await?;
        Ok(())
    })
    .await
    .map_err(|_| Error::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::InviteGate;

    #[test]
    fn one_redemption_per_share_and_bounded_total() {
        let gate = InviteGate::new(2).unwrap();
        let first = gate.acquire([1; 16]).unwrap();
        assert!(gate.acquire([1; 16]).is_none());
        let second = gate.acquire([2; 16]).unwrap();
        assert!(gate.acquire([3; 16]).is_none());
        drop(first);
        let third = gate.acquire([3; 16]).unwrap();
        drop(second);
        drop(third);
        assert!(gate.acquire([1; 16]).is_some());
    }
}
