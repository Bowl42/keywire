//! Invite and knock handshakes, approval waits, and credential verification.

use std::{future::Future, io, time::Duration};

use crate::{
    pairing::{ExpectedGrant, PairKind, PairingCredentialVerifier, RequestError},
    path::Path,
    roster::state::{MAX_CREDENTIALS, Role, State},
};

/// An interrupted or invalid pairing wait.
#[derive(Debug, thiserror::Error)]
pub enum WaitError {
    /// A path operation failed.
    #[error("pairing path: {0}")]
    Path(#[from] io::Error),
    /// The peer did not send a message before its idle deadline.
    #[error("pairing idle timeout")]
    Idle,
    /// A nonempty message arrived before confirmation, or an invalid one after it.
    #[error("unexpected pairing message")]
    UnexpectedMessage,
    /// A zero or unrepresentable keepalive interval was supplied.
    #[error("invalid pairing interval")]
    InvalidInterval,
}

/// Read the dialer's keepalives until it sends the done marker after `acked`.
///
/// The path is closed if reading fails, the peer is idle, or its message is
/// unexpected. The `acked` future must resolve as soon as the responder begins
/// sending the encrypted confirmation.
pub async fn watch<P, F>(path: &P, idle: Duration, acked: F) -> Result<(), WaitError>
where
    P: Path,
    F: Future<Output = ()>,
{
    let result = async {
        let mut confirmed = false;
        tokio::pin!(acked);
        let mut buffer = vec![0; crate::noise::MAX_MESSAGE];
        loop {
            let n = {
                let read = tokio::time::timeout(idle, path.receive(&mut buffer));
                tokio::pin!(read);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut acked, if !confirmed => confirmed = true,
                        result = &mut read => break result.map_err(|_| WaitError::Idle)??,
                    }
                }
            };
            let message = buffer.get(..n).ok_or(WaitError::UnexpectedMessage)?;
            if message == [1] && confirmed {
                return Ok(());
            }
            if !message.is_empty() {
                return Err(WaitError::UnexpectedMessage);
            }
        }
    }
    .await;
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}

/// Wait for a response while sending empty keepalive messages at `interval`.
///
/// This returns only after the send has stopped, so the caller can safely send
/// the done marker. The response future defines the wait deadline.
pub async fn keep_alive<P, F, T>(path: &P, interval: Duration, response: F) -> Result<T, WaitError>
where
    P: Path,
    F: Future<Output = Result<T, WaitError>>,
{
    if interval.is_zero() || interval.as_nanos() > i64::MAX as u128 {
        return Err(WaitError::InvalidInterval);
    }
    let start = tokio::time::Instant::now()
        .checked_add(interval)
        .ok_or(WaitError::InvalidInterval)?;
    tokio::pin!(response);
    let mut tick = tokio::time::interval_at(start, interval);
    loop {
        tokio::select! {
            result = &mut response => return result,
            _ = tick.tick() => path.send(&[]).await?,
        }
    }
}

/// Verifies pairing credentials by applying every record to a fresh roster.
#[derive(Debug)]
pub struct RosterVerifier<'a> {
    /// Network whose genesis owner must authorize the credentials.
    pub network: [u8; 32],
    /// Domain used to verify record signatures.
    pub domain: &'a str,
    /// Current Unix time in milliseconds.
    pub now_ms: i64,
}
impl PairingCredentialVerifier for RosterVerifier<'_> {
    fn verify(
        &self,
        records: &[prost::bytes::Bytes],
        expected: &ExpectedGrant,
    ) -> Result<(), RequestError> {
        if records.is_empty()
            || records.len() > MAX_CREDENTIALS
            || records
                .iter()
                .any(|record| record.len() > crate::roster::record::MAX_ENVELOPE_SIZE)
            || records
                .iter()
                .try_fold(0usize, |sum, record| sum.checked_add(record.len()))
                .is_none_or(|sum| sum > crate::noise::MAX_MESSAGE)
        {
            return Err(RequestError);
        }
        let mut state = State::new(self.network, self.domain).map_err(|_| RequestError)?;
        let records: Vec<Vec<u8>> = records.iter().map(|record| record.to_vec()).collect();
        let result = state
            .apply(&records, self.now_ms)
            .map_err(|_| RequestError)?;
        if result.results.iter().any(|result| !result.accepted) {
            return Err(RequestError);
        }
        let role = match expected.kind {
            PairKind::Device => Role::Member,
            PairKind::Node => Role::Owner,
        };
        if state
            .admit(&expected.noise_key, self.now_ms)
            .map(|(role, _)| role)
            != Some(role)
        {
            return Err(RequestError);
        }
        let signing = match expected.kind {
            PairKind::Node => state.owner_rank(&expected.noise_key).map(|(key, _)| key),
            PairKind::Device => state
                .members(self.now_ms)
                .iter()
                .find(|member| member.noise_key == expected.noise_key)
                .map(|member| member.signing_key),
        }
        .ok_or(RequestError)?;
        if expected.signing_key == Some([0; 32])
            || signing != expected.signing_key.unwrap_or([0; 32])
        {
            return Err(RequestError);
        }
        Ok(())
    }
}

use crate::{
    connection::{FirstMessage, HandshakeConfig},
    identity::{Key, Signer},
    noise::{self, Handshake, NoisePattern, Pattern},
    pairing::{self, Invite, InviteTrial},
    proto::v1::{PairAccepted, PairRequest},
    roster::store::{Grant, GrantKind, Roster},
};
use prost::bytes::Bytes;

/// Failure of an invite or knock pairing exchange.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The path failed.
    #[error("pairing path: {0}")]
    Path(#[from] io::Error),
    /// The handshake header or prologue was invalid.
    #[error(transparent)]
    Framing(#[from] noise::Error),
    /// Noise authentication failed.
    #[error(transparent)]
    Noise(#[from] noise::NoiseError),
    /// An invite trial failed.
    #[error(transparent)]
    Invite(#[from] pairing::TrialError),
    /// A pairing message was refused.
    #[error(transparent)]
    Message(#[from] pairing::PairMessageError),
    /// The request or proof was invalid.
    #[error(transparent)]
    Request(#[from] RequestError),
    /// A wait or keepalive failed.
    #[error(transparent)]
    Wait(#[from] WaitError),
    /// The roster could not apply a grant.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
    /// The pairing was refused.
    #[error("pairing refused")]
    Refused,
    /// The handshake or pairing deadline elapsed.
    #[error("pairing timed out")]
    Timeout,
}

/// A completed pairing exchange, ready to become a multiplexed connection.
#[derive(Debug)]
pub struct Completed {
    /// Completed Noise state, with confirmation nonces consumed.
    pub handshake: Handshake,
    /// Remote device's authenticated static key.
    pub peer: Key,
    /// Features negotiated by both peers.
    pub features: u64,
    /// Credentials returned in the confirmation.
    pub credentials: Vec<Bytes>,
}

/// A request presented to the application for approval.
#[derive(Debug, Clone)]
pub struct Pairing {
    /// Invite or knock pattern.
    pub pattern: Pattern,
    /// Dialer's static key.
    pub key: Key,
    /// The authenticated pairing request.
    pub request: PairRequest,
    /// Six-digit code displayed by both sides.
    pub code: String,
    /// Local invite identifier, or zero for a knock.
    pub invite: [u8; 16],
    /// Whether the path came through a relay.
    pub relayed: bool,
}

/// Application's decision and membership terms.
#[derive(Debug, Clone, Default)]
pub struct Approval {
    /// Whether to admit the device.
    pub allow: bool,
    /// Member expiration in Unix milliseconds; zero selects the 30-day default.
    pub expires_ms: i64,
    /// Whether a member is temporary.
    pub temporary: bool,
    /// Member metadata.
    pub meta: Vec<u8>,
}

/// Settings for a pairing exchange.
#[derive(Debug, Clone)]
pub struct Options {
    /// Handshake parameters and handshake timeout.
    pub handshake: HandshakeConfig,
    /// Signature domain.
    pub domain: crate::identity::Domain,
    /// Maximum time waiting for approval.
    pub pair_timeout: Duration,
    /// Maximum silence between keepalives.
    pub pair_idle: Duration,
}

async fn receive<P: Path>(path: &P) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; noise::MAX_MESSAGE];
    let len = path.receive(&mut bytes).await?;
    if len > bytes.len() {
        return Err(Error::Refused);
    }
    bytes.truncate(len);
    Ok(bytes)
}

pub(crate) fn check_signer(request: &PairRequest, seed: Option<&[u8; 32]>) -> Result<(), Error> {
    if !request.signing_key.is_empty() {
        let seed = seed.ok_or(Error::Refused)?;
        if request.signing_key.as_ref() != crate::identity::signing_public_key(seed) {
            return Err(Error::Refused);
        }
    }
    Ok(())
}

/// Dial a pairing over an existing message path. An absent secret knocks.
///
/// The seed must match any signing key stated by the request. The returned
/// credentials have been verified against a fresh roster for the network.
#[allow(clippy::too_many_arguments)]
pub async fn dial<P, F>(
    path: &P,
    options: &Options,
    remote: Key,
    secret: Option<[u8; 32]>,
    mut request: PairRequest,
    signer_seed: Option<&[u8; 32]>,
    now_ms: i64,
    show_code: F,
) -> Result<Completed, Error>
where
    P: Path,
    F: FnOnce(&str),
{
    let started = std::time::Instant::now();
    let result = async {
        let cfg = &options.handshake;
        if options.pair_idle / 3 == Duration::ZERO {
            return Err(Error::Timeout);
        }
        request.features = cfg.features;
        check_signer(&request, signer_seed)?;
        if !request.signing_key.is_empty() {
            request.signing_proof = vec![0; 64].into();
        }
        pairing::encode_request(&request)?;
        let pattern = if secret.is_some() {
            Pattern::Pair
        } else {
            Pattern::Knock
        };
        let mut hs = Handshake::new(noise::Config {
            pattern: if secret.is_some() {
                NoisePattern::XxPsk3
            } else {
                NoisePattern::Xx
            },
            initiator: true,
            static_key: cfg.keypair.clone(),
            prologue: noise::prologue(pattern, &cfg.network, &cfg.app)?,
            remote_static: None,
            psk: secret,
            ephemeral: None,
        })?;
        let setup = async {
            let first = hs.write_message(&[])?;
            path.send(&noise::first_message(pattern, &cfg.network, &first)?)
                .await?;
            let second = receive(path).await?;
            pairing::read_second_message(&mut hs, &second, &remote)?;
            if let Some(seed) = signer_seed.filter(|_| !request.signing_key.is_empty()) {
                pairing::sign_request_proof(
                    &mut request,
                    seed,
                    options.domain.as_str(),
                    &hs.hash(),
                    &cfg.keypair.public,
                )?;
            }
            path.send(&hs.write_message(&pairing::encode_request(&request)?)?)
                .await?;
            Ok::<(), Error>(())
        };
        tokio::time::timeout(cfg.timeout, setup)
            .await
            .map_err(|_| Error::Timeout)??;
        show_code(&pairing::code(&hs.hash()));
        let response = async {
            receive(path).await.map_err(|e| match e {
                Error::Path(e) => WaitError::Path(e),
                _ => WaitError::UnexpectedMessage,
            })
        };
        let ack = tokio::time::timeout(
            options.pair_timeout.saturating_sub(started.elapsed()),
            keep_alive(path, options.pair_idle / 3, response),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        let (_, recv) = hs.ciphers().ok_or(Error::Refused)?;
        let plaintext = recv.decrypt(&ack)?;
        let signing_key = if request.signing_key.is_empty() {
            None
        } else {
            Some(
                request
                    .signing_key
                    .as_ref()
                    .try_into()
                    .map_err(|_| Error::Refused)?,
            )
        };
        let expected = ExpectedGrant {
            noise_key: cfg.keypair.public,
            kind: if request.kind == 2 {
                PairKind::Node
            } else {
                PairKind::Device
            },
            signing_key,
        };
        let verifier = RosterVerifier {
            network: cfg.network,
            domain: options.domain.as_str(),
            now_ms: now_ms
                .saturating_add(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)),
        };
        let accepted =
            pairing::verify_confirmation(&plaintext, request.features, &expected, &verifier)?;
        tokio::time::timeout(
            options.pair_timeout.saturating_sub(started.elapsed()),
            path.send(&[1]),
        )
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(Completed {
            handshake: hs,
            peer: remote,
            features: request.features & accepted.features,
            credentials: accepted.credentials,
        })
    }
    .await;
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}

fn grant(
    roster: &Roster,
    signer: &Signer,
    pairing: &Pairing,
    approval: Approval,
    now: i64,
) -> Result<Vec<Bytes>, Error> {
    if !approval.allow {
        return Err(Error::Refused);
    }
    let mut grant = Grant::new(if pairing.request.kind == 2 {
        GrantKind::OwnerAdd
    } else {
        GrantKind::Member
    });
    grant.noise = Some(pairing.key.into());
    grant.name = pairing.request.name.clone();
    if !pairing.request.signing_key.is_empty() {
        grant.raw_signing = Some(
            pairing
                .request
                .signing_key
                .as_ref()
                .try_into()
                .map_err(|_| Error::Refused)?,
        );
    }
    if pairing.request.kind == 2 {
        if approval.expires_ms != 0 || approval.temporary || !approval.meta.is_empty() {
            return Err(Error::Refused);
        }
    } else {
        if approval.meta.len() > 256 {
            return Err(Error::Refused);
        }
        let expires = if approval.expires_ms == 0 {
            now.checked_add(30 * 24 * 60 * 60 * 1000)
                .ok_or(Error::Refused)?
        } else {
            approval.expires_ms
        };
        if expires <= now {
            return Err(Error::Refused);
        }
        grant.expires_ms = u64::try_from(expires).map_err(|_| Error::Refused)?;
        grant.temporary = approval.temporary;
        grant.meta = approval.meta;
    }
    roster.grant(signer, &grant, now)?;
    let snapshot = roster.snapshot()?;
    if snapshot.admit(&pairing.key, now).is_none() {
        return Err(Error::Refused);
    }
    let credentials = snapshot.credentials(&pairing.key, now);
    if credentials.is_empty() || credentials.len() > MAX_CREDENTIALS {
        return Err(Error::Refused);
    }
    Ok(credentials.into_iter().map(Bytes::from).collect())
}

/// Accept a dispatched pairing first message and ask the application to approve.
///
/// Invite snapshots are validated before sending a reply. A knock is refused
/// unless `knocks` is enabled. The approval future is dropped when the dialer
/// leaves, goes idle, or the pairing deadline expires.
#[allow(clippy::too_many_arguments)]
pub async fn accept<P, F, Fut>(
    path: &P,
    options: &Options,
    first: &FirstMessage,
    invites: &[Invite],
    knocks: bool,
    relayed: bool,
    roster: &Roster,
    signer: &Signer,
    now_ms: i64,
    approve: F,
) -> Result<Completed, Error>
where
    P: Path,
    F: FnOnce(&Pairing) -> Fut,
    Fut: Future<Output = Approval>,
{
    let started = std::time::Instant::now();
    accept_with_clock(
        path,
        options,
        first,
        invites,
        knocks,
        relayed,
        roster,
        signer,
        || now_ms.saturating_add(i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)),
        approve,
    )
    .await
}

/// Accept a pairing using a caller-supplied roster clock at grant time.
#[allow(clippy::too_many_arguments)]
pub async fn accept_with_clock<P, F, Fut>(
    path: &P,
    options: &Options,
    first: &FirstMessage,
    invites: &[Invite],
    knocks: bool,
    relayed: bool,
    roster: &Roster,
    signer: &Signer,
    clock: impl Fn() -> i64,
    approve: F,
) -> Result<Completed, Error>
where
    P: Path,
    F: FnOnce(&Pairing) -> Fut,
    Fut: Future<Output = Approval>,
{
    let result = async {
        if options.pair_idle.is_zero() || options.pair_timeout.is_zero() { return Err(Error::Timeout); }
        let cfg = &options.handshake;
        let (pattern, message) = noise::parse_header(first.bytes())?;
        let setup = async {
            match pattern {
                Pattern::Pair => {
                    let trial = InviteTrial::new(invites, &noise::prologue(pattern, &cfg.network, &cfg.app)?, cfg.keypair.clone(), message)?;
                    path.send(trial.message2()).await?;
                    let last = receive(path).await?;
                    let matched = trial.match_message(&last)?;
                    let request = matched.request(&trial.binding(), options.domain.as_str())?;
                    Ok((matched.handshake, request, matched.id))
                }
                Pattern::Knock if knocks => {
                    let mut hs = Handshake::new(noise::Config { pattern: NoisePattern::Xx, initiator: false, static_key: cfg.keypair.clone(), prologue: noise::prologue(pattern, &cfg.network, &cfg.app)?, remote_static: None, psk: None, ephemeral: None })?;
                    pairing::read_first_message(&mut hs, message)?;
                    path.send(&hs.write_message(&[])?).await?;
                    let request = pairing::read_request(&mut hs, &receive(path).await?, options.domain.as_str())?;
                    Ok((hs, request, [0; 16]))
                }
                _ => Err(Error::Refused),
            }
        };
        let remaining = cfg.timeout.saturating_sub(first.elapsed());
        let (mut hs, request, invite) = tokio::time::timeout(remaining, setup).await.map_err(|_| Error::Timeout)??;
        let key = hs.remote_static().ok_or(Error::Refused)?;
        let features = request.features;
        let pairing = Pairing { pattern, key, code: pairing::code(&hs.hash()), request, invite, relayed };
        let (send_ack, acked) = tokio::sync::oneshot::channel();
        let watcher = watch(path, options.pair_idle, async { let _ = acked.await; });
        tokio::pin!(watcher);
        let decision_started = tokio::time::Instant::now();
        let decision = tokio::time::timeout(options.pair_timeout, approve(&pairing));
        tokio::pin!(decision);
        let approval = tokio::select! {
            biased;
            result = &mut watcher => { result?; return Err(Error::Refused); },
            result = &mut decision => result.map_err(|_| Error::Timeout)?,
        };
        if decision_started.elapsed() >= options.pair_timeout { return Err(Error::Timeout); }
        let grant_time = clock();
        let credentials = grant(roster, signer, &pairing, approval, grant_time)?;
        let accepted = PairAccepted { credentials: credentials.clone(), features: if features == 0 { 0 } else { cfg.features } };
        let payload = noise::encode_payload(&accepted).map_err(|_| Error::Refused)?;
        let (send, _) = hs.ciphers().ok_or(Error::Refused)?;
        let ack = send.encrypt(&payload)?;
        let _ = send_ack.send(());
        tokio::select! {
            result = tokio::time::timeout(options.pair_timeout.saturating_sub(decision_started.elapsed()), path.send(&ack)) => result.map_err(|_| Error::Timeout)??,
            result = &mut watcher => { result?; return Err(Error::Refused); }
        }
        watcher.await?;
        Ok(Completed { handshake: hs, peer: key, features: features & cfg.features, credentials })
    }.await;
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}
