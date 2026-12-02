//! Invite and knock pairing responder for relay-delivered paths.

use crate::{
    identity::{Domain, Key, Keypair, NetworkId, Signer},
    noise::{self, Handshake, NoisePattern, Pattern},
    pairing::{self, Invite, InviteTrial},
    path::Path,
    proto::v1::{PairAccepted, PairRequest},
    relay::incoming::{DeliveredPath, HandshakePermit, Kind},
    roster::store::{self, Grant, GrantKind, Roster},
};
use std::{
    future::Future,
    io,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Default lifetime for a paired member when approval does not set an expiry.
pub const DEFAULT_MEMBER_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Responder identity, approval policy inputs, and fixed handshake limits.
#[derive(Debug, Clone)]
pub struct Config {
    /// Application identifier bound to Noise.
    pub app: String,
    /// Network the owner serves.
    pub network: NetworkId,
    /// Owner's Noise identity.
    pub keypair: Keypair,
    /// Owner signing identity used to grant membership.
    pub signer: Signer,
    /// Signature domain used for the signing-key proof.
    pub domain: Domain,
    /// Current roster receiving the signed grant.
    pub roster: Arc<Roster>,
    /// Open invites, snapshotted at the start of each invite handshake.
    /// At most eight distinct invites are accepted.
    pub invites: Arc<RwLock<Vec<Invite>>>,
    /// Accept knocks without an invite secret.
    pub knocks: bool,
    /// Responder feature bits.
    pub features: u64,
    /// Deadline for reading and completing the Noise handshake.
    pub handshake_timeout: Duration,
    /// Deadline for the approval decision and confirmation write.
    pub pair_timeout: Duration,
    /// Maximum time between pairing keepalives or the final acknowledgement.
    pub idle_timeout: Duration,
}
/// The authenticated pairing request presented for approval.
#[derive(Debug, Clone)]
pub struct Pairing {
    /// Dialer's authenticated Noise static key.
    pub key: Key,
    /// Strictly decoded request and signing-key proof.
    pub request: PairRequest,
    /// Six-digit code derived from the complete handshake.
    pub code: String,
    /// Identifier of the proved invite, or zero for a knock.
    pub invite: [u8; 16],
    /// Whether the request is a knock.
    pub knock: bool,
}
/// Conditions returned by the approval callback.
#[derive(Debug, Clone, Default)]
pub struct Approval {
    /// Whether the device is allowed to join.
    pub allow: bool,
    /// Member expiry in Unix milliseconds; zero selects the default lifetime.
    pub expires_ms: u64,
    /// Whether the member is temporary.
    pub temporary: bool,
    /// Member metadata, limited to 256 bytes; owners cannot set metadata here.
    pub meta: Vec<u8>,
}
/// A confirmed pairing and the live encrypted path to its new peer.
#[derive(Debug)]
pub struct Accepted {
    /// Completed Noise handshake with confirmation already encrypted.
    pub handshake: Handshake,
    /// Delivered path; its active-forward permit stays held for its lifetime.
    pub path: DeliveredPath,
    /// Authenticated peer key.
    pub peer: Key,
    /// Admitted credentials sent in the confirmation.
    pub credentials: Vec<Vec<u8>>,
    /// Feature bits negotiated by both devices.
    pub features: u64,
}
/// A responder configuration, admission, or pairing failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Configuration, timeout, or pairing service was invalid.
    #[error("invalid pairing responder configuration")]
    Config,
    /// The first path message failed validation.
    #[error(transparent)]
    Incoming(#[from] crate::relay::incoming::Error),
    /// Invite validation or matching failed.
    #[error(transparent)]
    Invite(#[from] pairing::TrialError),
    /// The Noise state rejected a message.
    #[error(transparent)]
    Noise(#[from] noise::NoiseError),
    /// The pairing request or proof was refused.
    #[error(transparent)]
    Pair(#[from] pairing::PairMessageError),
    /// The pairing request could not be decoded.
    #[error(transparent)]
    Request(#[from] pairing::RequestError),
    /// The roster could not issue or retrieve the granted credentials.
    #[error(transparent)]
    Roster(#[from] store::Error),
    /// The peer path failed.
    #[error("pairing path: {0}")]
    Io(#[from] io::Error),
    /// The approval was refused or its terms were invalid.
    #[error("pairing refused")]
    Refused,
    /// The peer sent an unexpected message or did not complete the handshake.
    #[error("invalid pairing message")]
    Invalid,
    /// A handshake, approval, or keepalive deadline elapsed.
    #[error("pairing timed out")]
    Timeout,
    /// The system clock cannot be represented.
    #[error("invalid system time")]
    Clock,
}
struct Permit(HandshakePermit);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.release();
    }
}
struct Abort(tokio::task::AbortHandle);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}
fn now() -> Result<i64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_millis()).ok())
        .ok_or(Error::Clock)
}
fn grant(request: &PairRequest, key: Key, approval: Approval, now: i64) -> Result<Grant, Error> {
    if !approval.allow || approval.meta.len() > 256 {
        return Err(Error::Refused);
    }
    let mut grant = Grant::new(match request.kind {
        1 => GrantKind::Member,
        2 => GrantKind::OwnerAdd,
        _ => return Err(Error::Invalid),
    });
    grant.noise = Some(x25519_dalek::PublicKey::from(key));
    if !request.signing_key.is_empty() {
        grant.raw_signing = Some(
            request
                .signing_key
                .as_ref()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        );
    }
    grant.name = request.name.clone();
    if request.kind == 2 {
        if approval.expires_ms != 0 || approval.temporary || !approval.meta.is_empty() {
            return Err(Error::Refused);
        }
    } else {
        let expiry = if approval.expires_ms == 0 {
            u64::try_from(now)
                .ok()
                .and_then(|n| n.checked_add(DEFAULT_MEMBER_LIFETIME.as_millis() as u64))
                .ok_or(Error::Clock)?
        } else {
            approval.expires_ms
        };
        if expiry <= u64::try_from(now).map_err(|_| Error::Clock)? {
            return Err(Error::Refused);
        }
        grant.expires_ms = expiry;
        grant.temporary = approval.temporary;
        grant.meta = approval.meta;
    }
    Ok(grant)
}
async fn watch(
    path: Arc<DeliveredPath>,
    idle: Duration,
    acked: Arc<AtomicBool>,
) -> Result<(), Error> {
    let mut buffer = vec![0; noise::MAX_MESSAGE];
    loop {
        let length = tokio::time::timeout(idle, path.receive(&mut buffer))
            .await
            .map_err(|_| Error::Timeout)??;
        if length == 0 {
            continue;
        }
        if buffer.get(..length) == Some(&[1][..]) && acked.load(Ordering::Acquire) {
            return Ok(());
        }
        return Err(Error::Invalid);
    }
}

/// Authenticate and approve an invite pairing or knock delivered by a relay.
///
/// The approval future is cancelled if the dialer disappears or violates its
/// keepalive deadline. The roster grant is applied before confirmation, as in
/// the reference. Dropping or cancelling this operation resets the path and
/// releases its handshake slot.
pub async fn accept<F, Fut>(
    path: DeliveredPath,
    config: &Config,
    approve: F,
) -> Result<Accepted, Error>
where
    F: FnOnce(Pairing) -> Fut,
    Fut: Future<Output = Approval>,
{
    let guard = Permit(path.handshake_permit());
    let path = Arc::new(path);
    let result = accept_inner(path.clone(), config, approve).await;
    drop(guard);
    match result {
        Ok((handshake, peer, credentials, features)) => {
            let path = Arc::try_unwrap(path).map_err(|_| Error::Invalid)?;
            Ok(Accepted {
                handshake,
                path,
                peer,
                credentials,
                features,
            })
        }
        Err(error) => {
            let _ = path.close().await;
            Err(error)
        }
    }
}
async fn accept_inner<F, Fut>(
    path: Arc<DeliveredPath>,
    config: &Config,
    approve: F,
) -> Result<(Handshake, Key, Vec<Vec<u8>>, u64), Error>
where
    F: FnOnce(Pairing) -> Fut,
    Fut: Future<Output = Approval>,
{
    let snapshot = config.roster.snapshot()?;
    if [
        config.handshake_timeout,
        config.pair_timeout,
        config.idle_timeout,
    ]
    .into_iter()
    .any(|duration| {
        duration.is_zero() || tokio::time::Instant::now().checked_add(duration).is_none()
    }) || snapshot.network_id() != config.network
        || snapshot.domain() != config.domain.as_str()
        || !matches!(path.kind(), Kind::Pair | Kind::Knock)
        || (path.kind() == Kind::Knock && !config.knocks)
    {
        return Err(Error::Config);
    }
    let invites = if path.kind() == Kind::Pair {
        let current = config.invites.read().map_err(|_| Error::Config)?;
        pairing::validate_invites(&current).map_err(pairing::TrialError::from)?;
        current.clone()
    } else {
        Vec::new()
    };
    let (mut handshake, request, invite) = tokio::time::timeout(config.handshake_timeout, async {
        let first = path.read_first(config.handshake_timeout).await?;
        let first_noise = first.bytes().get(2..).ok_or(Error::Invalid)?;
        let pattern = match path.kind() {
            Kind::Pair => Pattern::Pair,
            Kind::Knock => Pattern::Knock,
            _ => return Err(Error::Config),
        };
        let prologue =
            noise::prologue(pattern, &config.network, &config.app).map_err(|_| Error::Config)?;
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        if pattern == Pattern::Pair {
            let trial = InviteTrial::new(&invites, &prologue, config.keypair.clone(), first_noise)?;
            path.send(trial.message2()).await?;
            let length = path.receive(&mut buffer).await?;
            let matched = trial.match_message(buffer.get(..length).ok_or(Error::Invalid)?)?;
            let request = matched.request(&trial.binding(), config.domain.as_str())?;
            Ok::<_, Error>((matched.handshake, request, matched.id))
        } else {
            let mut handshake = Handshake::new(noise::Config {
                pattern: NoisePattern::Xx,
                initiator: false,
                static_key: config.keypair.clone(),
                prologue,
                remote_static: None,
                psk: None,
                ephemeral: None,
            })?;
            pairing::read_first_message(&mut handshake, first_noise)?;
            path.send(&handshake.write_message(&[])?).await?;
            let length = path.receive(&mut buffer).await?;
            let request = pairing::read_request(
                &mut handshake,
                buffer.get(..length).ok_or(Error::Invalid)?,
                config.domain.as_str(),
            )?;
            Ok((handshake, request, [0; 16]))
        }
    })
    .await
    .map_err(|_| Error::Timeout)??;
    let peer = handshake.remote_static().ok_or(Error::Invalid)?;
    let pairing = Pairing {
        key: peer,
        request: request.clone(),
        code: pairing::code(&handshake.hash()),
        invite,
        knock: path.kind() == Kind::Knock,
    };
    let acked = Arc::new(AtomicBool::new(false));
    let mut watcher = tokio::spawn(watch(path.clone(), config.idle_timeout, acked.clone()));
    let _abort = Abort(watcher.abort_handle());
    let deadline = tokio::time::Instant::now()
        .checked_add(config.pair_timeout)
        .ok_or(Error::Config)?;
    let approval = tokio::select! {
        result = tokio::time::timeout_at(deadline, approve(pairing)) => result.map_err(|_| Error::Timeout)?,
        result = &mut watcher => { result.map_err(|_| Error::Invalid)??; return Err(Error::Invalid); },
    };
    if watcher.is_finished() {
        watcher.await.map_err(|_| Error::Invalid)??;
        return Err(Error::Invalid);
    }
    let now = now()?;
    let grant = grant(&request, peer, approval, now)?;
    config.roster.grant(&config.signer, &grant, now)?;
    let snapshot = config.roster.snapshot()?;
    if snapshot.admit(&peer, now).is_none() {
        return Err(Error::Invalid);
    }
    let credentials = snapshot.credentials(&peer, now);
    if credentials.is_empty() {
        return Err(Error::Invalid);
    }
    let reply_features = if request.features == 0 {
        0
    } else {
        config.features
    };
    let payload = noise::encode_payload(&PairAccepted {
        credentials: credentials.iter().cloned().map(Into::into).collect(),
        features: reply_features,
    })
    .map_err(|_| Error::Invalid)?;
    let (send, _) = handshake.ciphers().ok_or(Error::Invalid)?;
    let ack = send.encrypt(&payload)?;
    acked.store(true, Ordering::Release);
    let sending = path.send(&ack);
    tokio::pin!(sending);
    let watched = tokio::select! {
        result = tokio::time::timeout_at(deadline, &mut sending) => { result.map_err(|_| Error::Timeout)??; false },
        result = &mut watcher => { result.map_err(|_| Error::Invalid)??; true },
    };
    if watched {
        tokio::time::timeout_at(deadline, &mut sending)
            .await
            .map_err(|_| Error::Timeout)??;
    } else {
        watcher.await.map_err(|_| Error::Invalid)??;
    }
    Ok((
        handshake,
        peer,
        credentials,
        config.features & request.features,
    ))
}
