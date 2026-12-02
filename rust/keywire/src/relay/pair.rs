//! Invite pairing and knocking over a relay-forwarded stream.

/// Invite and knock pairing responder.
pub mod responder;

use crate::{
    forward,
    identity::{Domain, Key, Keypair, NetworkId},
    mux::Session,
    noise::{self, Handshake, NoisePattern, Pattern},
    pairing::{self, ExpectedGrant, PairKind, PairingCredentialVerifier},
    path::{FramedStream, Path},
    proto::v1::{PairAccepted, PairRequest},
};
use std::{io, time::Duration};

/// Parameters for the end-to-end pairing handshake.
#[derive(Clone)]
pub struct Config {
    /// Application identifier bound to the handshake.
    pub app: String,
    /// Network being joined.
    pub network: NetworkId,
    /// Device's long-term Noise identity (not the relay session key).
    pub keypair: Keypair,
    /// Expected Node Noise key.
    pub remote: Key,
    /// Signature domain for a signing-key proof.
    pub domain: Domain,
    /// Invite secret, or `None` for a knock.
    pub secret: Option<[u8; 32]>,
    /// Deadline for forwarding and the first three handshake messages.
    pub handshake_timeout: Duration,
    /// Maximum time to wait for approval and its confirmation.
    pub pair_timeout: Duration,
    /// Interval for sending empty keepalive messages while awaiting approval.
    pub keepalive: Duration,
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("app", &self.app)
            .field("network", &self.network)
            .field("remote", &self.remote)
            .field("domain", &self.domain)
            .field("has_secret", &self.secret.is_some())
            .finish_non_exhaustive()
    }
}
impl Drop for Config {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.secret {
            zeroize::Zeroize::zeroize(secret);
        }
    }
}
struct Reset(Option<crate::mux::Stream>);
impl Drop for Reset {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(crate::mux::CODE_CANCEL);
        }
    }
}

/// A relay pairing failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A timeout or keepalive setting cannot be used.
    #[error("invalid pairing configuration")]
    Config,
    /// Relay connection or registration failed.
    #[error(transparent)]
    Client(#[from] crate::relay::client::Error),
    /// A fresh relay session key could not be generated.
    #[error("pairing relay randomness unavailable")]
    Random,
    /// The relay base URL is invalid.
    #[error("invalid relay URL")]
    InvalidUrl,
    /// The Network refused the paired connection.
    #[error(transparent)]
    Network(#[from] crate::network::Error),
    /// Applying paired credentials failed.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
    /// The system clock cannot be represented.
    #[error("invalid system time")]
    Clock,
    /// The relay refused the forward.
    #[error(transparent)]
    Forward(#[from] forward::Error),
    /// Noise processing failed.
    #[error(transparent)]
    Noise(#[from] noise::NoiseError),
    /// Pairing message or confirmation verification failed.
    #[error(transparent)]
    Pair(#[from] pairing::PairMessageError),
    /// The pairing request or its signing proof was invalid.
    #[error(transparent)]
    Request(#[from] pairing::RequestError),
    /// The path failed.
    #[error("pairing path: {0}")]
    Io(#[from] io::Error),
    /// A handshake header or configuration was invalid.
    #[error("invalid pairing handshake")]
    Invalid,
    /// The relevant deadline elapsed.
    #[error("pairing timed out")]
    Timeout,
}

/// Verifies pairing credentials against a fresh roster at a supplied time.
#[derive(Debug, Clone)]
pub struct FreshRosterVerifier {
    /// Network the credentials must prove.
    pub network: NetworkId,
    /// Signature domain for the roster.
    pub domain: Domain,
    /// Unix milliseconds at which to check admission.
    pub now_ms: i64,
}
impl PairingCredentialVerifier for FreshRosterVerifier {
    fn verify(
        &self,
        credentials: &[prost::bytes::Bytes],
        expected: &ExpectedGrant,
    ) -> Result<(), pairing::RequestError> {
        use crate::roster::state::{MAX_CREDENTIALS, Role, State};
        if credentials.len() > MAX_CREDENTIALS
            || credentials
                .iter()
                .any(|r| r.len() > crate::roster::record::MAX_ENVELOPE_SIZE)
        {
            return Err(pairing::RequestError);
        }
        let mut roster =
            State::new(self.network, self.domain.as_str()).map_err(|_| pairing::RequestError)?;
        let records: Vec<Vec<u8>> = credentials.iter().map(|r| r.to_vec()).collect();
        let result = roster
            .apply(&records, self.now_ms)
            .map_err(|_| pairing::RequestError)?;
        if result.results.iter().any(|r| !r.accepted) {
            return Err(pairing::RequestError);
        }
        let role = match expected.kind {
            PairKind::Device => Role::Member,
            PairKind::Node => Role::Owner,
        };
        if roster
            .admit(&expected.noise_key, self.now_ms)
            .map(|(r, _)| r)
            != Some(role)
        {
            return Err(pairing::RequestError);
        }
        let signing = match expected.kind {
            PairKind::Device => roster
                .members(self.now_ms)
                .into_iter()
                .find(|m| m.noise_key == expected.noise_key)
                .map(|m| m.signing_key),
            PairKind::Node => roster.owner_rank(&expected.noise_key).map(|(key, _)| key),
        }
        .ok_or(pairing::RequestError)?;
        if signing != expected.signing_key.unwrap_or([0; 32]) {
            return Err(pairing::RequestError);
        }
        Ok(())
    }
}

/// A confirmed pairing, whose path can now carry encrypted mux records.
#[derive(Debug)]
pub struct Accepted {
    /// Completed Noise handshake, including transport cipher state after confirmation.
    pub handshake: Handshake,
    /// Relay-carried path to the Node.
    pub path: FramedStream<crate::mux::Stream>,
    /// Confirmed credentials and responder feature bits.
    pub confirmation: PairAccepted,
}

/// Pair or knock through an already admitted pairing relay session.
///
/// The caller must use a fresh Noise identity for the relay session itself.
/// `verifier` must verify the confirmation's credentials against a fresh roster.
/// `code` receives the pairing code after the third handshake message.
pub async fn initiate<V, F>(
    carrier: &Session,
    node: &[u8; 16],
    config: Config,
    mut request: PairRequest,
    signing_seed: Option<&[u8; 32]>,
    verifier: &V,
    code: F,
) -> Result<Accepted, Error>
where
    V: PairingCredentialVerifier,
    F: FnOnce(&str),
{
    if *node == [0; 16]
        || config.handshake_timeout.is_zero()
        || config.pair_timeout.is_zero()
        || config.keepalive.is_zero()
        || config.keepalive >= config.pair_timeout
    {
        return Err(Error::Config);
    }
    let signing_key = if request.signing_key.is_empty() {
        None
    } else {
        let seed = signing_seed.ok_or(pairing::RequestError)?;
        if crate::identity::Signer::from_seed(seed).public().as_slice()
            != request.signing_key.as_ref()
        {
            return Err(Error::Request(pairing::RequestError));
        }
        request.signing_proof = vec![0; 64].into();
        Some(crate::identity::Signer::from_seed(seed).public())
    };
    let kind = match request.kind {
        1 => PairKind::Device,
        2 => PairKind::Node,
        _ => return Err(Error::Request(pairing::RequestError)),
    };
    pairing::encode_request(&request)?;
    let expected = ExpectedGrant {
        noise_key: config.keypair.public(),
        kind,
        signing_key,
    };
    let operation = async {
        let stream = forward::request(carrier, node, config.handshake_timeout).await?;
        let guard = Reset(Some(stream.clone()));
        let path = FramedStream::from_mux(stream);
        let pattern = if config.secret.is_some() {
            Pattern::Pair
        } else {
            Pattern::Knock
        };
        let noise_pattern = if config.secret.is_some() {
            NoisePattern::XxPsk3
        } else {
            NoisePattern::Xx
        };
        let prologue =
            noise::prologue(pattern, &config.network, &config.app).map_err(|_| Error::Invalid)?;
        let mut handshake = Handshake::new(noise::Config {
            pattern: noise_pattern,
            initiator: true,
            static_key: config.keypair.clone(),
            prologue,
            remote_static: None,
            psk: config.secret,
            ephemeral: None,
        })?;
        let first = handshake.write_message(&[])?;
        let first =
            noise::first_message(pattern, &config.network, &first).map_err(|_| Error::Invalid)?;
        path.send(&first).await?;
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let size = path.receive(&mut buffer).await?;
        pairing::read_second_message(&mut handshake, &buffer[..size], &config.remote)?;
        if let (Some(seed), Some(_)) = (signing_seed, signing_key) {
            pairing::sign_request_proof(
                &mut request,
                seed,
                config.domain.as_str(),
                &handshake.hash(),
                &config.keypair.public(),
            )?;
        }
        let payload = pairing::encode_request(&request)?;
        let third = handshake.write_message(&payload)?;
        path.send(&third).await?;
        Ok::<_, Error>((path, handshake, request.features, guard))
    };
    let (path, mut handshake, stated_features, mut guard) =
        tokio::time::timeout(config.handshake_timeout, operation)
            .await
            .map_err(|_| Error::Timeout)??;
    code(&pairing::code(&handshake.hash()));
    let operation = async {
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let size = {
            let receive = path.receive(&mut buffer);
            tokio::pin!(receive);
            loop {
                tokio::select! {
                    result = &mut receive => break result?,
                    _ = tokio::time::sleep(config.keepalive) => path.send(&[]).await?,
                }
            }
        };
        let (_, recv) = handshake.ciphers().ok_or(Error::Invalid)?;
        let payload = recv.decrypt(&buffer[..size])?;
        let confirmation =
            pairing::verify_confirmation(&payload, stated_features, &expected, verifier)?;
        path.send(&[1]).await?;
        Ok::<_, Error>(confirmation)
    };
    let confirmation = match tokio::time::timeout(config.pair_timeout, operation).await {
        Ok(Ok(value)) => value,
        Ok(Err(error)) => {
            let _ = path.close().await;
            return Err(error);
        }
        Err(_) => {
            let _ = path.close().await;
            return Err(Error::Timeout);
        }
    };
    guard.0 = None;
    Ok(Accepted {
        handshake,
        path,
        confirmation,
    })
}

/// A paired path and the fresh relay session carrying it.
///
/// Dropping this value closes the relay session. Use [`Self::into_parts`] to
/// transfer both objects to the caller, which must close the relay session
/// after the paired connection ends.
#[must_use]
#[derive(Debug)]
pub struct RelayAccepted {
    inner: Option<(Accepted, Session)>,
}
impl RelayAccepted {
    /// Transfer the paired path and its relay-session owner.
    pub fn into_parts(mut self) -> Result<(Accepted, Session), Error> {
        self.inner.take().ok_or(Error::Invalid)
    }
}
impl Drop for RelayAccepted {
    fn drop(&mut self) {
        if let Some((_, session)) = self.inner.take() {
            session.close();
        }
    }
}
struct CloseSession(Option<Session>);
impl Drop for CloseSession {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            session.close();
        }
    }
}

fn validate_request_before_dial(
    request: &PairRequest,
    signing_seed: Option<&[u8; 32]>,
) -> Result<(), Error> {
    if request.name.len() > 64
        || request.data.len() > 1024
        || request.signing_key.len() > 32
        || request.signing_proof.len() > 64
    {
        return Err(pairing::RequestError.into());
    }
    let mut request = request.clone();
    if !request.signing_key.is_empty() {
        let seed = signing_seed.ok_or(pairing::RequestError)?;
        if crate::identity::Signer::from_seed(seed).public().as_slice()
            != request.signing_key.as_ref()
        {
            return Err(pairing::RequestError.into());
        }
        request.signing_proof = vec![0; 64].into();
    }
    pairing::encode_request(&request)?;
    Ok(())
}

/// Pairing request and optional seed proving its stated signing key.
pub struct Request<'a> {
    /// Request to send to the owner.
    pub message: PairRequest,
    /// Signing seed matching the request key, when one is stated.
    pub signing_seed: Option<&'a [u8; 32]>,
}
impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("message", &self.message)
            .field("has_signing_seed", &self.signing_seed.is_some())
            .finish()
    }
}

/// Pair or knock using a new anonymous relay session with a fresh Noise key.
///
/// The handshake deadline covers the WebSocket upgrade, relay handshake,
/// forward setup, and pairing Noise handshake. The pairing deadline covers
/// the complete operation including approval. Credentials must be checked by
/// `verifier` before the paired path is returned.
pub async fn dial_url<V, F>(
    base: &str,
    node: &[u8; 16],
    mut config: Config,
    request: Request<'_>,
    verifier: &V,
    code: F,
    mux_config: crate::mux::Config,
) -> Result<RelayAccepted, Error>
where
    V: PairingCredentialVerifier,
    F: FnOnce(&str),
{
    if !crate::urls::endpoint(base) {
        return Err(Error::InvalidUrl);
    }
    if *node == [0; 16]
        || config.handshake_timeout.is_zero()
        || config.pair_timeout.is_zero()
        || config.keepalive.is_zero()
        || config.keepalive >= config.pair_timeout
    {
        return Err(Error::Config);
    }
    let Request {
        message: request,
        signing_seed,
    } = request;
    validate_request_before_dial(&request, signing_seed)?;
    let started = tokio::time::Instant::now();
    let handshake_deadline = started
        .checked_add(config.handshake_timeout)
        .ok_or(Error::Config)?;
    let pair_deadline = started
        .checked_add(config.pair_timeout)
        .ok_or(Error::Config)?;
    let relay_key = Keypair::generate().map_err(|_| Error::Random)?;
    let knock = config.secret.is_none();
    let prepared = tokio::time::timeout_at(
        handshake_deadline.min(pair_deadline),
        crate::relay::client::dial_url(
            base,
            config.network,
            relay_key,
            config.handshake_timeout,
            |_| crate::proto::v1::RelayHello {
                pair_node: node.to_vec().into(),
                knock,
                ..Default::default()
            },
            mux_config,
        ),
    )
    .await
    .map_err(|_| Error::Timeout)??;
    let carrier = prepared.start();
    let mut guard = CloseSession(Some(carrier.clone()));
    config.handshake_timeout =
        handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
    if config.handshake_timeout.is_zero() {
        return Err(Error::Timeout);
    }
    let accepted = tokio::time::timeout_at(
        pair_deadline,
        initiate(
            &carrier,
            node,
            config,
            request,
            signing_seed,
            verifier,
            code,
        ),
    )
    .await
    .map_err(|_| Error::Timeout)??;
    guard.0 = None;
    Ok(RelayAccepted {
        inner: Some((accepted, carrier)),
    })
}

struct CurrentRosterVerifier {
    network: NetworkId,
    domain: Domain,
}
impl PairingCredentialVerifier for CurrentRosterVerifier {
    fn verify(
        &self,
        credentials: &[prost::bytes::Bytes],
        expected: &ExpectedGrant,
    ) -> Result<(), pairing::RequestError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|time| i64::try_from(time.as_millis()).ok())
            .ok_or(pairing::RequestError)?;
        FreshRosterVerifier {
            network: self.network,
            domain: self.domain.clone(),
            now_ms,
        }
        .verify(credentials, expected)
    }
}

/// An authenticated and Network-tracked connection established by pairing.
#[derive(Debug)]
pub struct NetworkAccepted {
    /// The new relayed connection to the owner.
    pub connection: crate::connection::Conn,
    /// The credentials applied to the local roster.
    pub credentials: Vec<Vec<u8>>,
}

/// Pair through a fresh relay session, apply credentials, and track the owner.
///
/// The relay session is closed when the resulting connection ends; loss of the
/// relay also closes the connection. The Network's configured feature bits
/// replace those in the supplied request.
pub async fn dial_network<F>(
    network: &crate::network::Network,
    base: &str,
    node: &[u8; 16],
    config: Config,
    mut request: Request<'_>,
    code: F,
    mux_config: crate::mux::Config,
) -> Result<NetworkAccepted, Error>
where
    F: FnOnce(&str),
{
    if config.network != network.network_id()
        || config.keypair.public != network.local_key()
        || config.app != network.application()
        || network.roster().snapshot()?.domain() != config.domain.as_str()
    {
        return Err(Error::Config);
    }
    request.message.features = network.local_features();
    let verifier = CurrentRosterVerifier {
        network: config.network,
        domain: config.domain.clone(),
    };
    let remote = config.remote;
    let paired = dial_url(base, node, config, request, &verifier, code, mux_config).await?;
    let (accepted, carrier) = paired.into_parts()?;
    let mut guard = CloseSession(Some(carrier.clone()));
    let credentials: Vec<Vec<u8>> = accepted
        .confirmation
        .credentials
        .iter()
        .map(|record| record.to_vec())
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_millis()).ok())
        .ok_or(Error::Clock)?;
    network.roster().apply(&credentials, now)?;
    let features = network.local_features() & accepted.confirmation.features;
    let connection = network
        .dial_paired(accepted.path, accepted.handshake, remote, features, base)
        .await?;
    let watched = connection.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = watched.closed() => {},
            _ = carrier.closed() => watched.close(),
        }
        carrier.close();
    });
    guard.0 = None;
    Ok(NetworkAccepted {
        connection,
        credentials,
    })
}
