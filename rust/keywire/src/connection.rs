//! Authenticated IK connections over message paths.
use crate::{
    compress::{
        Budget,
        loopback::{self, Role, View},
        negotiation::Mode,
    },
    connection_stream::Stream,
    identity::{Key, Keypair, NetworkId},
    mux::{self, Session},
    noise::{self, CredentialRoster, Handshake, NoisePattern, Pattern},
    path::{MAX_WIRE_MESSAGE, NoiseTransport, Path},
};
use std::{
    io,
    sync::{Arc, Weak},
    time::Duration,
};

/// The stream encodings feature bit.
pub const FEATURE_ENCODINGS: u64 = 1;

/// An error during authentication or connection setup.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The path failed.
    #[error("path: {0}")]
    Path(#[source] io::Error),
    /// The remote device reports that it speaks a different keywire version.
    #[error("incompatible keywire version")]
    IncompatibleVersion,
    /// The remote endpoint reports that a newer registration replaced this one.
    #[error("connection replaced")]
    Replaced,
    /// Invalid handshake header or prologue.
    #[error("handshake framing: {0}")]
    Framing(#[from] noise::Error),
    /// The cryptographic handshake failed.
    #[error("handshake: {0}")]
    Noise(#[from] noise::NoiseError),
    /// The handshake payload or credentials were refused.
    #[error("invalid or unadmitted credentials")]
    Credentials(#[from] noise::PayloadError),
    /// Loopback proof generation failed.
    #[error("loopback: {0}")]
    Loopback(#[from] loopback::LoopbackError),
    /// Secure randomness was unavailable.
    #[error("randomness unavailable")]
    Random,
    /// This dispatcher does not handle the requested pattern.
    #[error("unsupported handshake pattern")]
    UnsupportedPattern,
    /// The handshake did not finish within the configured time.
    #[error("handshake timed out")]
    Timeout,
    /// The multiplexing session could not be started.
    #[error("session: {0}")]
    Session(#[from] mux::SessionError),
}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        match error
            .get_ref()
            .and_then(|source| source.downcast_ref::<crate::path::WebSocketError>())
        {
            Some(crate::path::WebSocketError::IncompatibleVersion) => Self::IncompatibleVersion,
            Some(crate::path::WebSocketError::Replaced) => Self::Replaced,
            _ => Self::Path(error),
        }
    }
}

/// Configuration shared by IK initiators and responders.
#[derive(Debug, Clone)]
pub struct HandshakeConfig {
    /// Application identifier, bound into the handshake.
    pub app: String,
    /// Network identifier, bound into the handshake.
    pub network: NetworkId,
    /// Local Noise static key pair.
    pub keypair: Keypair,
    /// Locally supported feature bits.
    pub features: u64,
    /// Handshake timeout.
    pub timeout: Duration,
    /// Optional host secret and name for authenticating direct loopback paths.
    pub loopback: Option<LoopbackSecret>,
}

/// Host-local key material used to authenticate a loopback path.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct LoopbackSecret {
    secret: [u8; 32],
    #[zeroize(skip)]
    host: String,
}
impl std::fmt::Debug for LoopbackSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackSecret").finish_non_exhaustive()
    }
}
impl LoopbackSecret {
    /// Construct a proof key and local host name.
    pub fn new(secret: [u8; 32], host: &str) -> Result<Self, Error> {
        if host.len() > 255 {
            return Err(Error::Loopback(loopback::LoopbackError::Key));
        }
        Ok(Self {
            secret,
            host: host.to_owned(),
        })
    }
}

/// Adapts a roster state to IK credential admission at a supplied time.
#[derive(Debug)]
pub struct RosterAdmission<'a> {
    /// Mutable roster receiving any previously unknown credentials.
    pub roster: &'a mut crate::roster::state::State,
    /// Current Unix time in milliseconds.
    pub now_ms: i64,
}
impl CredentialRoster for RosterAdmission<'_> {
    fn admits(&self, peer: &Key) -> bool {
        self.roster.admit(peer, self.now_ms).is_some()
    }
    fn merge_credentials(
        &mut self,
        records: &[prost::bytes::Bytes],
    ) -> Result<(), noise::PayloadError> {
        if records.len() > crate::roster::state::MAX_CREDENTIALS
            || records
                .iter()
                .try_fold(0usize, |n, r| n.checked_add(r.len()))
                .is_none_or(|n| n > noise::MAX_MESSAGE)
        {
            return Err(noise::PayloadError);
        }
        let records: Vec<Vec<u8>> = records.iter().map(|r| r.to_vec()).collect();
        self.roster
            .apply(&records, self.now_ms)
            .map_err(|_| noise::PayloadError)?;
        Ok(())
    }
}

/// An authenticated connection with multiplexed streams.
#[derive(Debug, Clone)]
pub struct Conn {
    session: Session,
    peer: Key,
    features: u64,
    budget: Budget,
    mode: Mode,
    loopback: bool,
    webrtc: bool,
    forward_links: Arc<crate::roster_revoke::ForwardLinks>,
    network: Option<(Weak<crate::network::Inner>, u64)>,
    peer_details: Option<crate::network::Peer>,
    forwarded: bool,
    relayed: bool,
    via: String,
    guest: Option<crate::guest_server::GuestPeer>,
    guest_server: Option<(Weak<crate::guest_server::Inner>, u64)>,
    hash: [u8; 32],
    dialer: bool,
}
impl Conn {
    /// Whether the connection uses a WebRTC data channel.
    pub fn is_webrtc(&self) -> bool {
        self.webrtc
    }
    /// The authenticated peer's Noise key.
    pub fn peer_key(&self) -> Key {
        self.peer
    }
    /// Peer details at connection time, or `None` if the peer was not admitted
    /// by the local roster or this connection is not tracked by a network.
    pub fn peer(&self) -> Option<&crate::network::Peer> {
        self.peer_details.as_ref()
    }
    /// Forwarding node key in hexadecimal or relay URL; empty for a direct path.
    pub fn via(&self) -> &str {
        &self.via
    }
    /// Guest identity and grant for an accepted guest connection.
    pub fn guest_peer(&self) -> Option<&crate::guest_server::GuestPeer> {
        self.guest.as_ref()
    }
    pub(crate) fn state_peer(&self) -> Option<crate::network::Peer> {
        if let Some(peer) = self.peer() {
            return Some(peer.clone());
        }
        let guest = self.guest_peer()?.clone();
        Some(crate::network::Peer {
            key: guest.key,
            role: crate::roster::state::Role::Guest,
            name: guest.name.clone(),
            node: [0; 16],
            forwarded: guest.forwarded,
            relayed: guest.relayed,
            guest: Some(guest),
        })
    }
    pub(crate) fn state_admitted(
        &self,
    ) -> Option<(crate::roster::state::Role, crate::roster::state::Role)> {
        if let Some(admitted) = self.admitted() {
            return Some(admitted);
        }
        let (server, id) = self.guest_server.as_ref()?;
        if self.guest.is_some() && server.upgrade()?.guest_current(*id) {
            Some((
                crate::roster::state::Role::Owner,
                crate::roster::state::Role::Guest,
            ))
        } else {
            None
        }
    }
    pub(crate) fn attach_guest(
        &mut self,
        server: Weak<crate::guest_server::Inner>,
        id: u64,
        peer: crate::guest_server::GuestPeer,
    ) {
        self.guest_server = Some((server, id));
        self.guest = Some(peer);
    }
    /// The transcript hash shared by both sides of this handshake.
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.hash
    }
    /// Whether this side initiated the connection.
    pub fn is_dialer(&self) -> bool {
        self.dialer
    }
    /// Feature bits agreed by both devices.
    pub fn features(&self) -> u64 {
        self.features
    }
    /// Whether both peers negotiated compressed stream encoding.
    pub fn compression(&self) -> bool {
        self.features & FEATURE_ENCODINGS != 0
    }
    /// Whether both peers proved they share the same direct loopback socket.
    pub fn loopback(&self) -> bool {
        self.loopback
    }
    pub(crate) fn set_via(&mut self, via: &str) {
        self.via = via.to_owned();
    }
    pub(crate) fn set_forward_limit(&mut self, limit: usize) {
        self.forward_links = Arc::new(crate::roster_revoke::ForwardLinks::new(limit));
    }
    pub(crate) fn attach_network(
        &mut self,
        network: Weak<crate::network::Inner>,
        id: u64,
        peer: Option<crate::network::Peer>,
        route: Option<(String, bool)>,
    ) {
        self.network = Some((network, id));
        self.peer_details = peer;
        if let Some((via, relayed)) = route {
            self.forwarded = true;
            self.relayed = relayed;
            self.via = via;
        }
    }
    pub(crate) fn forwarded(&self) -> bool {
        self.forwarded
    }
    pub(crate) fn relayed(&self) -> bool {
        self.relayed
    }
    pub(crate) fn network_context(&self) -> Option<(&Weak<crate::network::Inner>, u64)> {
        self.network.as_ref().map(|(network, id)| (network, *id))
    }
    pub(crate) fn matches_sync_context(
        &self,
        roster: &Arc<crate::roster::store::Roster>,
        local: Key,
    ) -> bool {
        self.network
            .as_ref()
            .and_then(|(network, _)| network.upgrade())
            .is_some_and(|network| network.matches_sync_context(roster, local))
    }
    pub(crate) fn install_revoke_handler(
        &self,
        handler: crate::network::RevokeHandler,
    ) -> Result<(), crate::network::Error> {
        if let Some((network, id)) = &self.network {
            network
                .upgrade()
                .ok_or(crate::network::Error::Closed)?
                .install_revoke_handler(*id, handler)?;
        }
        Ok(())
    }
    /// Current local and remote roster roles, if both devices remain admitted.
    pub fn admitted(&self) -> Option<(crate::roster::state::Role, crate::roster::state::Role)> {
        let (network, id) = self.network.as_ref()?;
        network.upgrade()?.extension_roles(*id).ok()
    }
    /// Open an extension registered by the network, while both peers are admitted.
    pub async fn open_extension_stream(
        &self,
        service: u8,
        compressed: bool,
    ) -> Result<Stream, crate::network::Error> {
        if let Some((server, id)) = &self.guest_server {
            let server = server
                .upgrade()
                .ok_or(crate::network::Error::NotExtension)?;
            server.authorize_extension(*id, service)?;
            return Ok(self.open_service(service, compressed).await?);
        }
        let (network, id) = self
            .network
            .as_ref()
            .ok_or(crate::network::Error::NotExtension)?;
        let network = network
            .upgrade()
            .ok_or(crate::network::Error::NotExtension)?;
        match network.authorize_extension(*id, service) {
            Err(crate::network::Error::NotAdmitted) => {
                return Err(crate::network::Error::NotExtension);
            }
            result => result?,
        }
        Ok(self.open_service(service, compressed).await?)
    }
    /// Link both legs of an active forward to this connection's revocation.
    ///
    /// Keep the returned registration until the forward finishes. Dropping it
    /// unlinks the streams; revoking or closing this connection resets both.
    /// On refusal, both supplied streams are reset with the refusal code.
    pub fn link_forward(
        &self,
        left: mux::Stream,
        right: mux::Stream,
    ) -> Result<crate::roster_revoke::ForwardLink, crate::roster_revoke::LinkError> {
        if self.error().is_some() {
            self.forward_links.revoke();
        }
        self.forward_links.link(left, Some(right))
    }
    /// Link the first leg while the other leg is being established.
    ///
    /// Complete the registration with [`crate::roster_revoke::ForwardLink::attach_right`].
    /// On refusal, the supplied stream is reset with the refusal code.
    pub fn link_forward_pending(
        &self,
        left: mux::Stream,
    ) -> Result<crate::roster_revoke::ForwardLink, crate::roster_revoke::LinkError> {
        if self.error().is_some() {
            self.forward_links.revoke();
        }
        self.forward_links.link(left, None)
    }
    /// Link both legs to two connections whose revocation must stop a forward.
    ///
    /// Keep the returned registration until the forward finishes. If either
    /// registration fails, both supplied streams are reset.
    pub fn link_forward_between(
        &self,
        other: &Self,
        left: mux::Stream,
        right: mux::Stream,
    ) -> Result<crate::roster_revoke::ForwardPair, crate::roster_revoke::LinkError> {
        let first = self.link_forward(left.clone(), right.clone())?;
        let second = other.link_forward(left, right)?;
        Ok(crate::roster_revoke::ForwardPair::new(first, second))
    }
    /// Link a forward under construction to both dependent connections.
    ///
    /// Complete the registration with [`crate::roster_revoke::ForwardPair::attach_right`].
    /// If either registration fails, the supplied stream is reset.
    pub fn link_forward_between_pending(
        &self,
        other: &Self,
        left: mux::Stream,
    ) -> Result<crate::roster_revoke::ForwardPair, crate::roster_revoke::LinkError> {
        let first = self.link_forward_pending(left.clone())?;
        let second = other.link_forward_pending(left)?;
        Ok(crate::roster_revoke::ForwardPair::new(first, second))
    }
    pub(crate) fn revoke_forwards(&self) {
        self.forward_links.revoke();
    }
    #[cfg(test)]
    pub(crate) fn revoke_forwards_with(&self, after_begin: impl FnOnce()) {
        self.forward_links.revoke_with(after_begin);
    }
    /// The underlying multiplexing session.
    pub fn session(&self) -> &Session {
        &self.session
    }
    /// Set the compression policy and per-connection memory allowance.
    /// Call before opening or accepting streams.
    pub fn configure_compression(&mut self, mode: Mode, memory: usize, idle: Duration) {
        self.mode = mode;
        self.budget = Budget::with_idle(memory, idle);
    }
    pub(crate) fn wrap_stream(&self, stream: mux::Stream) -> Stream {
        Stream::new(
            stream,
            self.peer,
            self.peer_details.clone(),
            (self.forwarded, self.relayed),
            self.guest.clone(),
            self.budget.clone(),
            self.mode.compresses(self.loopback),
        )
    }
    pub(crate) async fn open_service(
        &self,
        service: u8,
        requested: bool,
    ) -> Result<Stream, mux::SessionError> {
        let compress = self.mode.compresses(self.loopback);
        let encoding = if requested && compress && self.features & FEATURE_ENCODINGS != 0 {
            mux::ENCODING_DEFLATE
        } else {
            mux::ENCODING_NONE
        };
        let stream = self.session.open_encoded_stream(service, encoding).await?;
        Ok(self.wrap_stream(stream))
    }
    /// Open an uncompressed application stream.
    pub async fn open_stream(&self) -> Result<Stream, mux::SessionError> {
        self.open_stream_with_compression(false).await
    }
    /// Open an application stream, requesting deflate when available.
    pub async fn open_stream_with_compression(
        &self,
        requested: bool,
    ) -> Result<Stream, mux::SessionError> {
        self.open_service(0, requested).await
    }
    /// Accept an incoming application stream.
    pub async fn accept_stream(&self) -> Result<Stream, mux::SessionError> {
        let stream = self.session.accept_stream().await?;
        Ok(self.wrap_stream(stream))
    }
    /// The smoothed round-trip time, or zero until a measurement is available.
    pub fn rtt(&self) -> Duration {
        self.session.rtt()
    }
    /// Time since the last received record.
    pub fn silence(&self) -> Duration {
        self.session.silence()
    }
    /// Probe the peer with a ping, bounded by the supplied timeout.
    pub async fn probe(&self, timeout: Duration) -> Result<(), mux::SessionError> {
        self.session.probe(timeout).await
    }
    /// Wait for the connection to end and return its reason.
    pub async fn closed(&self) -> mux::SessionError {
        self.session.closed().await
    }
    /// Return the connection's closing reason, if it has ended.
    pub fn error(&self) -> Option<mux::SessionError> {
        self.session.error()
    }
    /// Stop the connection.
    pub fn close(&self) {
        self.revoke_forwards();
        self.session.close();
    }
}
pub(crate) type SessionSetup = Arc<dyn Fn(&Session) + Send + Sync>;

pub(crate) async fn setup<
    P: Path + 'static,
    F: FnOnce(&Session) -> Result<(), mux::SessionError>,
>(
    path: P,
    mut hs: Handshake,
    peer: Key,
    features: u64,
    mode: (bool, bool),
    mut config: mux::Config,
    prepare: F,
) -> Result<Conn, Error> {
    let (loopback, dialer) = mode;
    let hash = hs.hash();
    let Some((send, recv)) = hs.ciphers() else {
        let _ = path.close().await;
        return Err(noise::NoiseError::State.into());
    };
    let webrtc = path.is_webrtc();
    let transport = Arc::new(NoiseTransport::new(path, send.clone(), recv.clone()));
    config.dialer = dialer;
    config.encodings = features & FEATURE_ENCODINGS != 0;
    let prepared = match Session::prepare(Arc::clone(&transport), config) {
        Ok(session) => session,
        Err(error) => {
            let _ = mux::RecordTransport::close(transport.as_ref()).await;
            return Err(error.into());
        }
    };
    if let Err(error) = prepare(prepared.session()) {
        prepared.session().close();
        let _ = mux::RecordTransport::close(transport.as_ref()).await;
        return Err(error.into());
    }
    let session = prepared.start();
    Ok(Conn {
        session,
        peer,
        features,
        budget: Budget::default(),
        mode: Mode::default(),
        loopback,
        webrtc,
        forward_links: Arc::new(crate::roster_revoke::ForwardLinks::default()),
        network: None,
        peer_details: None,
        forwarded: false,
        relayed: false,
        via: String::new(),
        guest: None,
        guest_server: None,
        hash,
        dialer,
    })
}
fn handshake(
    cfg: &HandshakeConfig,
    initiator: bool,
    remote: Option<Key>,
    ephemeral: Option<Keypair>,
) -> Result<Handshake, Error> {
    Ok(Handshake::new(noise::Config {
        pattern: NoisePattern::Ik,
        initiator,
        static_key: cfg.keypair.clone(),
        prologue: noise::prologue(Pattern::Ik, &cfg.network, &cfg.app)?,
        remote_static: remote,
        psk: None,
        ephemeral,
    })?)
}

/// Dial an admitted device over an established path using IK.
pub async fn dial<P: Path + 'static>(
    path: P,
    cfg: &HandshakeConfig,
    remote: Key,
    credentials: &[&[u8]],
    mux_config: mux::Config,
) -> Result<Conn, Error> {
    dial_with(path, cfg, remote, credentials, mux_config, |_| Ok(())).await
}

pub(crate) async fn dial_with<
    P: Path + 'static,
    F: FnOnce(&Session) -> Result<(), mux::SessionError>,
>(
    path: P,
    cfg: &HandshakeConfig,
    remote: Key,
    credentials: &[&[u8]],
    mux_config: mux::Config,
    prepare: F,
) -> Result<Conn, Error> {
    let operation = async {
        let claim = if cfg.features != 0 {
            path.loopback_view().zip(cfg.loopback.as_ref())
        } else {
            None
        };
        let ephemeral = if claim.is_some() {
            Some(Keypair::generate().map_err(|_| Error::Random)?)
        } else {
            None
        };
        let ephemeral_public = ephemeral.as_ref().map(|key| key.public);
        let mut hs = handshake(cfg, true, Some(remote), ephemeral)?;
        let view = claim.map(|(view, _)| view.encode());
        let proof = match (claim, ephemeral_public) {
            (Some((_, secret)), Some(key)) => Some(loopback::proof(
                &secret.secret,
                &secret.host,
                &key,
                Role::Dialer,
            )?),
            _ => None,
        };
        let payload = noise::encode_credentials(
            credentials,
            cfg.features,
            view.as_ref().map_or(&[], |v| &v[..]),
            proof.as_ref().map_or(&[], |p| &p[..]),
        )?;
        let message = hs.write_message(&payload)?;
        path.send(&noise::first_message(Pattern::Ik, &cfg.network, &message)?)
            .await?;
        let mut reply = vec![0; noise::MAX_MESSAGE];
        let n = path.receive(&mut reply).await?;
        let reply = reply.get(..n).ok_or(noise::Error::TooLarge)?;
        let payload = hs.read_message(reply)?;
        let reply = noise::decode_ik_reply(&payload, cfg.features, claim.is_some())?;
        let remote_view = if reply.loopback.is_empty() {
            None
        } else {
            Some(View::try_from(reply.loopback.as_ref())?)
        };
        let loopback = match (claim, ephemeral_public) {
            (Some((mine, secret)), Some(key)) => loopback::end_to_end(
                Some(&mine),
                remote_view.as_ref(),
                &secret.secret,
                &secret.host,
                &key,
                Role::Responder,
                &reply.loopback_proof,
            ),
            _ => false,
        };
        Ok::<_, Error>((hs, cfg.features & reply.features, loopback))
    };
    let result = tokio::time::timeout(cfg.timeout, operation)
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|r| r);
    match result {
        Ok((hs, features, loopback)) => {
            setup(
                path,
                hs,
                remote,
                features,
                (loopback, true),
                mux_config,
                prepare,
            )
            .await
        }
        Err(e) => {
            let _ = path.close().await;
            Err(e)
        }
    }
}

/// A bounded first device-handshake message and its validated wire pattern.
///
/// The bytes include the version and pattern header. A dispatcher can hand
/// them to the appropriate pattern handler without reading the path again.
#[derive(Debug, Clone)]
pub struct FirstMessage {
    pattern: Pattern,
    bytes: Vec<u8>,
    started: tokio::time::Instant,
}
impl FirstMessage {
    /// The handshake pattern stated in the first message.
    pub fn pattern(&self) -> Pattern {
        self.pattern
    }
    /// The complete first message, including its two-byte header.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

async fn receive_first<P: Path>(path: &P) -> Result<FirstMessage, Error> {
    let started = tokio::time::Instant::now();
    let mut bytes = vec![0; MAX_WIRE_MESSAGE];
    let length = path.receive(&mut bytes).await?;
    if length > bytes.len() {
        return Err(noise::Error::TooLarge.into());
    }
    bytes.truncate(length);
    let (pattern, _) = noise::parse_header(&bytes)?;
    Ok(FirstMessage {
        pattern,
        bytes,
        started,
    })
}

/// Read and validate a device handshake's first message for dispatch.
///
/// The caller chooses a handler from the returned pattern and retains the
/// path. Invalid framing, path errors, and timeouts close the path. Relay
/// first messages have a different header and are not device handshakes.
pub async fn read_first<P: Path>(path: &P, timeout: Duration) -> Result<FirstMessage, Error> {
    let result = tokio::time::timeout(timeout, receive_first(path))
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|result| result);
    if result.is_err() {
        let _ = path.close().await;
    }
    result
}

/// Accept an IK connection, checking credentials before sending a response.
/// Other handshake patterns return [`Error::UnsupportedPattern`].
pub async fn accept<P: Path + 'static, R: CredentialRoster>(
    path: P,
    cfg: &HandshakeConfig,
    roster: &mut R,
    mux_config: mux::Config,
) -> Result<Conn, Error> {
    accept_with(path, cfg, roster, mux_config, |_, _| {}, |_| Ok(())).await
}

pub(crate) async fn accept_with<P, R, F, G>(
    path: P,
    cfg: &HandshakeConfig,
    roster: &mut R,
    mut mux_config: mux::Config,
    configure: F,
    prepare: G,
) -> Result<Conn, Error>
where
    P: Path + 'static,
    R: CredentialRoster,
    F: FnOnce(Key, &mut mux::Config),
    G: FnOnce(&Session) -> Result<(), mux::SessionError>,
{
    let operation = async {
        let first = receive_first(&path).await?;
        match first.pattern() {
            Pattern::Ik => accept_ik_message(&path, cfg, roster, first.bytes()).await,
            _ => Err(Error::UnsupportedPattern),
        }
    };
    let result = tokio::time::timeout(cfg.timeout, operation)
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|r| r);
    match result {
        Ok((hs, peer, features, loopback)) => {
            configure(peer, &mut mux_config);
            setup(
                path,
                hs,
                peer,
                features,
                (loopback, false),
                mux_config,
                prepare,
            )
            .await
        }
        Err(e) => {
            let _ = path.close().await;
            Err(e)
        }
    }
}

/// Accept IK after a dispatcher has read the first bounded path message.
/// Other patterns remain available to the dispatcher and must not be sent here.
pub async fn accept_first<P: Path + 'static, R: CredentialRoster>(
    path: P,
    cfg: &HandshakeConfig,
    roster: &mut R,
    first: &[u8],
    mux_config: mux::Config,
) -> Result<Conn, Error> {
    accept_first_with(path, cfg, roster, first, mux_config, |_, _| {}, |_| Ok(())).await
}

pub(crate) async fn accept_first_with<P, R, F, G>(
    path: P,
    cfg: &HandshakeConfig,
    roster: &mut R,
    first: &[u8],
    mut mux_config: mux::Config,
    configure: F,
    prepare: G,
) -> Result<Conn, Error>
where
    P: Path + 'static,
    R: CredentialRoster,
    F: FnOnce(Key, &mut mux::Config),
    G: FnOnce(&Session) -> Result<(), mux::SessionError>,
{
    let result = tokio::time::timeout(cfg.timeout, accept_ik_message(&path, cfg, roster, first))
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|r| r);
    match result {
        Ok((hs, peer, features, loopback)) => {
            configure(peer, &mut mux_config);
            setup(
                path,
                hs,
                peer,
                features,
                (loopback, false),
                mux_config,
                prepare,
            )
            .await
        }
        Err(e) => {
            let _ = path.close().await;
            Err(e)
        }
    }
}

async fn accept_ik_message<P: Path, R: CredentialRoster>(
    path: &P,
    cfg: &HandshakeConfig,
    roster: &mut R,
    first: &[u8],
) -> Result<(Handshake, Key, u64, bool), Error> {
    let (pattern, message) = noise::parse_header(first)?;
    if pattern != Pattern::Ik {
        return Err(Error::UnsupportedPattern);
    }
    let mut hs = handshake(cfg, false, None, None)?;
    let payload = hs.read_message(message)?;
    let peer = hs.remote_static().ok_or(noise::NoiseError::State)?;
    let credentials = noise::accept_ik_credentials(&payload, &peer, roster)?;
    let reply_features = if credentials.features == 0 {
        0
    } else {
        cfg.features
    };
    let local = path.loopback_view();
    let remote = if credentials.loopback.is_empty() {
        None
    } else {
        Some(View::try_from(credentials.loopback.as_ref())?)
    };
    let ephemeral = hs.remote_ephemeral();
    let loopback = match (local, remote, cfg.loopback.as_ref(), ephemeral) {
        (Some(mine), Some(theirs), Some(secret), Some(key)) if cfg.features != 0 => {
            loopback::end_to_end(
                Some(&mine),
                Some(&theirs),
                &secret.secret,
                &secret.host,
                &key,
                Role::Dialer,
                &credentials.loopback_proof,
            )
        }
        _ => false,
    };
    let view = if loopback {
        local.map(|v| v.encode())
    } else {
        None
    };
    let proof = if loopback {
        match (cfg.loopback.as_ref(), ephemeral) {
            (Some(secret), Some(key)) => Some(loopback::proof(
                &secret.secret,
                &secret.host,
                &key,
                Role::Responder,
            )?),
            _ => None,
        }
    } else {
        None
    };
    let payload = noise::encode_ik_reply(
        reply_features,
        view.as_ref().map_or(&[], |v| &v[..]),
        proof.as_ref().map_or(&[], |p| &p[..]),
    )?;
    path.send(&hs.write_message(&payload)?).await?;
    Ok((hs, peer, cfg.features & credentials.features, loopback))
}
