//! Guest dialing through a relay over an established relay path.

/// Bounded relay sessions and forwarding for guests, members, and owners.
pub mod server;

use crate::{
    connection::{self, HandshakeConfig},
    guest::{self, Grantee},
    guest_connection::{self, GuestConn},
    identity::{Domain, Key, Signer},
    mux,
    noise::{self, Handshake, NoisePattern, Pattern},
    path::{FramedStream, Path},
    proto::{self, v1},
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Failure while establishing a guest connection through a relay.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The token or invite key is invalid for the guest or node.
    #[error("relay guest credentials refused")]
    Refused,
    /// A guest relay session limit has been reached.
    #[error("relay guest session limit reached")]
    Busy,
    /// Relay forwarding was refused or the node could not be reached.
    #[error("relay forwarding status {0}")]
    Forward(u8),
    /// The path failed.
    #[error("relay path: {0}")]
    Io(#[from] std::io::Error),
    /// The relay handshake was malformed.
    #[error("invalid relay handshake")]
    Handshake,
    /// The connection or guest handshake failed.
    #[error(transparent)]
    Connection(#[from] connection::Error),
    /// The end-to-end guest connection failed.
    #[error(transparent)]
    Guest(#[from] guest_connection::Error),
    /// The relay WebSocket could not be opened.
    #[error(transparent)]
    WebSocket(#[from] crate::path::WebSocketError),
    /// The relay session failed.
    #[error(transparent)]
    Session(#[from] mux::SessionError),
    /// The overall operation timed out.
    #[error("relay dial timed out")]
    Timeout,
}

/// Guest relay dial parameters.
#[derive(Debug)]
pub struct Dial<'a> {
    /// Handshake configuration with the serving network ID.
    pub handshake: &'a HandshakeConfig,
    /// Serving node's Noise key.
    pub node: Key,
    /// Guest identity and credentials; its share field must be empty.
    pub hello: &'a v1::GuestHello,
    /// Encoded invite or share token.
    pub token: &'a [u8],
    /// Invite signing key, required only for an invite.
    pub invite_key: Option<&'a Signer>,
    /// Signature domain.
    pub domain: &'a Domain,
    /// Current Unix time in milliseconds.
    pub now_ms: i64,
    /// Multiplexer configuration for the carrier and guest connection.
    pub mux: mux::Config,
}

fn validate(options: &Dial<'_>) -> Result<(guest::Token, Grantee, v1::Token, [u8; 16]), Error> {
    let cfg = options.handshake;
    noise::prologue(Pattern::Guest, &cfg.network, &cfg.app).map_err(|_| Error::Refused)?;
    let token = guest::verify_token(options.token, cfg.network, options.now_ms, options.domain)
        .map_err(|_| Error::Refused)?;
    if token.node_key != options.node || options.hello.share.is_some() {
        return Err(Error::Refused);
    }
    let grantee = if options.hello.network.is_empty() {
        if !options.hello.records.is_empty() {
            return Err(Error::Refused);
        }
        Grantee {
            id: cfg.keypair.public,
            anonymous: true,
        }
    } else {
        Grantee {
            id: options
                .hello
                .network
                .as_ref()
                .try_into()
                .map_err(|_| Error::Refused)?,
            anonymous: false,
        }
    };
    match token.payload.kind {
        1 if options
            .invite_key
            .is_some_and(|key| token.payload.invite_key.as_ref() == key.public()) => {}
        2 if options.invite_key.is_none()
            && token.payload.grantee.as_ref() == grantee.id
            && token.payload.anonymous == grantee.anonymous => {}
        _ => return Err(Error::Refused),
    }
    let wire: v1::Token = proto::decode(options.token).map_err(|_| Error::Refused)?;
    let node_id: [u8; 16] = token
        .payload
        .node_id
        .as_ref()
        .try_into()
        .map_err(|_| Error::Refused)?;
    Ok((token, grantee, wire, node_id))
}

/// Dials a relay and then the serving node over its forwarding stream.
/// The carrier closes when the guest connection ends, and the guest
/// connection closes if its carrier ends.
pub async fn dial_path<P: Path + 'static>(path: P, options: Dial<'_>) -> Result<GuestConn, Error> {
    let cfg = options.handshake;
    let (token, grantee, wire, node_id) = match validate(&options) {
        Ok(value) => value,
        Err(error) => {
            let _ = path.close().await;
            return Err(error);
        }
    };
    let operation = async {
        let mut hs = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: true,
            static_key: cfg.keypair.clone(),
            prologue: noise::relay_prologue(&cfg.network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .map_err(|_| Error::Handshake)?;
        let first = hs.write_message(&[]).map_err(|_| Error::Handshake)?;
        path.send(
            &noise::first_message(Pattern::Relay, &cfg.network, &first)
                .map_err(|_| Error::Handshake)?,
        )
        .await?;
        let mut buf = vec![0; noise::MAX_MESSAGE];
        let len = path.receive(&mut buf).await?;
        let reply = buf.get(..len).ok_or(Error::Handshake)?;
        let payload = hs.read_message(reply).map_err(|_| Error::Handshake)?;
        let _: v1::RelayWelcome = noise::decode_payload(&payload).map_err(|_| Error::Handshake)?;
        let mut hello = options.hello.clone();
        let mut relay_hello = v1::RelayHello::default();
        if token.payload.kind == 2 {
            hello.share = Some(wire.clone());
        } else {
            let signer = options.invite_key.ok_or(Error::Refused)?;
            relay_hello.invite = Some(wire.clone());
            relay_hello.invite_signature =
                guest::sign_invite_proof(signer, options.domain, &hs.hash(), grantee, true)
                    .to_vec()
                    .into();
        }
        relay_hello.guest = Some(hello.clone());
        let payload = noise::encode_payload(&relay_hello).map_err(|_| Error::Handshake)?;
        let third = hs.write_message(&payload).map_err(|_| Error::Handshake)?;
        path.send(&third).await?;
        let relay_key = hs.remote_static().ok_or(Error::Handshake)?;
        let carrier =
            connection::setup(path, hs, relay_key, 0, false, options.mux.clone(), true).await?;
        struct Guard(crate::Conn);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.close();
            }
        }
        let guard = Guard(carrier.clone());
        let mut stream = carrier.session().open_service_stream(2).await?;
        stream.write_all(&node_id).await?;
        let mut status = [0];
        stream.read_exact(&mut status).await?;
        if status[0] != 1 {
            return Err(Error::Forward(status[0]));
        }
        let mut guest = guest_connection::dial_path(
            FramedStream::from_mux(stream),
            cfg,
            options.node,
            &hello,
            options.domain,
            options.now_ms,
            options.mux,
        )
        .await?;
        guest.set_relayed();
        let inner = guest.connection().clone();
        tokio::spawn(async move {
            tokio::select! { _ = inner.closed() => {}, _ = carrier.closed() => inner.close() }
            drop(guard);
        });
        Ok(guest)
    };
    tokio::time::timeout(cfg.timeout, operation)
        .await
        .map_err(|_| Error::Timeout)?
}

/// Dials a guest through a relay's WebSocket endpoint.
pub async fn dial_endpoint(url: &str, options: Dial<'_>) -> Result<GuestConn, Error> {
    if !crate::urls::endpoint(url) {
        return Err(Error::Refused);
    }
    validate(&options)?;
    let url =
        crate::urls::relay_network_url(url, &options.handshake.network).ok_or(Error::Refused)?;
    let timeout = options.handshake.timeout;
    tokio::time::timeout(timeout, async {
        let path = crate::path::WebSocketPath::dial(&url, crate::path::MAX_WIRE_MESSAGE).await?;
        dial_path(path, options).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Guest identity admitted by a relay for one destination node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayGuest {
    /// Authenticated guest Noise key.
    pub key: Key,
    /// Network or anonymous guest identity.
    pub grantee: Grantee,
    /// Node identified by the token.
    pub node: [u8; 16],
    /// Share identifier for a shared connection, absent for an invite.
    pub share: Option<[u8; 16]>,
    /// Earliest member or token expiry in Unix milliseconds, or zero.
    pub expires_ms: i64,
}
impl RelayGuest {
    /// Returns whether a forwarding request targets the node authorized by the token.
    pub fn permits_target(&self, node: [u8; 16]) -> bool {
        self.node == node
    }
}

/// Bounds on concurrent guest sessions at a relay.
/// Zero values select the corresponding Go defaults.
#[derive(Debug, Clone, Copy)]
pub struct GuestSessionLimits {
    /// Maximum guest sessions across all destination networks; default 256.
    pub total: usize,
    /// Maximum guest sessions to a destination network; default 16.
    pub per_network: usize,
    /// Maximum sessions from a guest network, or all anonymous guests together,
    /// to one destination network; default 8.
    pub per_grantee: usize,
}
impl Default for GuestSessionLimits {
    fn default() -> Self {
        Self {
            total: 256,
            per_network: 16,
            per_grantee: 8,
        }
    }
}
#[derive(Debug, Default)]
struct GuestSessionCounts {
    total: usize,
    networks: BTreeMap<[u8; 32], usize>,
    grantees: BTreeMap<([u8; 32], Option<[u8; 32]>), usize>,
}
#[derive(Debug)]
struct GuestSessionInner {
    limits: GuestSessionLimits,
    counts: Mutex<GuestSessionCounts>,
}
/// Shared accounting for relay guest sessions, separate from member sessions.
#[derive(Debug, Clone)]
pub struct GuestSessionSlots(Arc<GuestSessionInner>);
impl GuestSessionSlots {
    /// Creates a bounded guest session pool; zero limits take Go defaults.
    pub fn new(mut limits: GuestSessionLimits) -> Self {
        let defaults = GuestSessionLimits::default();
        if limits.total == 0 {
            limits.total = defaults.total;
        }
        if limits.per_network == 0 {
            limits.per_network = defaults.per_network;
        }
        if limits.per_grantee == 0 {
            limits.per_grantee = defaults.per_grantee;
        }
        Self(Arc::new(GuestSessionInner {
            limits,
            counts: Mutex::new(GuestSessionCounts::default()),
        }))
    }
    /// Reserves one session for the destination and admitted guest.
    /// The permit releases its slot when dropped.
    pub fn try_acquire(
        &self,
        destination: [u8; 32],
        guest: &RelayGuest,
    ) -> Result<GuestSessionPermit, Error> {
        let grantee = if guest.grantee.anonymous {
            None
        } else {
            Some(guest.grantee.id)
        };
        let key = (destination, grantee);
        let mut counts = self.0.counts.lock().unwrap_or_else(|e| e.into_inner());
        if counts.total >= self.0.limits.total
            || counts.networks.get(&destination).copied().unwrap_or(0) >= self.0.limits.per_network
            || counts.grantees.get(&key).copied().unwrap_or(0) >= self.0.limits.per_grantee
        {
            return Err(Error::Busy);
        }
        counts.total += 1;
        *counts.networks.entry(destination).or_default() += 1;
        *counts.grantees.entry(key).or_default() += 1;
        Ok(GuestSessionPermit {
            inner: self.0.clone(),
            destination,
            key,
        })
    }
}
impl Default for GuestSessionSlots {
    fn default() -> Self {
        Self::new(GuestSessionLimits::default())
    }
}
/// A reserved relay guest session; dropping it releases all associated limits.
#[derive(Debug)]
pub struct GuestSessionPermit {
    inner: Arc<GuestSessionInner>,
    destination: [u8; 32],
    key: ([u8; 32], Option<[u8; 32]>),
}

/// Parameters for admitting a guest on a relay path.
#[derive(Debug)]
pub struct AcceptGuest<'a> {
    /// Network named by the relay endpoint.
    pub network: [u8; 32],
    /// Relay's static Noise keypair.
    pub relay_key: &'a crate::identity::Keypair,
    /// Signature domain for guest credentials and tokens.
    pub domain: &'a Domain,
    /// Time at which the operation starts, in Unix milliseconds.
    pub now_ms: i64,
    /// Maximum time for this handshake.
    pub timeout: std::time::Duration,
    /// Relay guest session limits, shared by all accepted paths.
    pub slots: &'a GuestSessionSlots,
}

/// An authenticated guest relay handshake and its reserved session slot.
pub struct AcceptedGuest {
    /// Completed Noise handshake, used to establish the relay transport.
    pub handshake: Handshake,
    /// Guest identity, authorized target, and expiry.
    pub guest: RelayGuest,
    /// Session reservation, which must live as long as the relay session.
    pub permit: GuestSessionPermit,
}
impl std::fmt::Debug for AcceptedGuest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedGuest")
            .field("guest", &self.guest)
            .finish_non_exhaustive()
    }
}

/// Accepts the guest branch of a relay XX handshake after its first frame.
///
/// The caller owns the path and closes it on failure. A wrong network or
/// malformed first frame is rejected before a reply is sent.
pub async fn accept_guest_first<P: Path>(
    path: &P,
    first: &[u8],
    options: AcceptGuest<'_>,
) -> Result<AcceptedGuest, Error> {
    let started = std::time::Instant::now();
    tokio::time::timeout(options.timeout, async {
        let (network, message) = noise::parse_relay_header(first).map_err(|_| Error::Handshake)?;
        if network != options.network {
            return Err(Error::Refused);
        }
        let mut handshake = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: false,
            static_key: options.relay_key.clone(),
            prologue: noise::relay_prologue(&network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .map_err(|_| Error::Handshake)?;
        if !handshake
            .read_message(message)
            .map_err(|_| Error::Handshake)?
            .is_empty()
        {
            return Err(Error::Handshake);
        }
        let welcome =
            noise::encode_payload(&v1::RelayWelcome::default()).map_err(|_| Error::Handshake)?;
        let second = handshake
            .write_message(&welcome)
            .map_err(|_| Error::Handshake)?;
        path.send(&second).await?;
        let binding = handshake.hash();
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let length = path.receive(&mut buffer).await?;
        let payload = handshake
            .read_message(buffer.get(..length).ok_or(Error::Handshake)?)
            .map_err(|_| Error::Handshake)?;
        let hello = noise::decode_relay_hello(&payload).map_err(|_| Error::Handshake)?;
        let key = handshake.remote_static().ok_or(Error::Handshake)?;
        let elapsed = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let guest = admit_guest(
            &hello,
            network,
            key,
            &binding,
            options.now_ms.saturating_add(elapsed),
            options.domain,
        )?;
        let permit = options.slots.try_acquire(network, &guest)?;
        Ok(AcceptedGuest {
            handshake,
            guest,
            permit,
        })
    })
    .await
    .map_err(|_| Error::Timeout)?
}
impl Drop for GuestSessionPermit {
    fn drop(&mut self) {
        let mut counts = self.inner.counts.lock().unwrap_or_else(|e| e.into_inner());
        counts.total -= 1;
        if let Some(count) = counts.networks.get_mut(&self.destination) {
            *count -= 1;
            if *count == 0 {
                counts.networks.remove(&self.destination);
            }
        }
        if let Some(count) = counts.grantees.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.grantees.remove(&self.key);
            }
        }
    }
}

/// Verifies a strictly decoded relay hello for a guest, including the
/// invite proof bound to the relay handshake's second message.
pub fn admit_guest(
    hello: &v1::RelayHello,
    serving: [u8; 32],
    key: Key,
    binding: &[u8; 32],
    now_ms: i64,
    domain: &Domain,
) -> Result<RelayGuest, Error> {
    if !hello.records.is_empty() || hello.knock || !hello.pair_node.is_empty() {
        return Err(Error::Refused);
    }
    let guest_hello = hello.guest.as_ref().ok_or(Error::Refused)?;
    let (grantee, member_expiry) = guest::guest_identity(guest_hello, serving, key, now_ms, domain)
        .map_err(|_| Error::Refused)?;
    let (wire, shared) = if let Some(share) = &guest_hello.share {
        if hello.invite.is_some() || !hello.invite_signature.is_empty() {
            return Err(Error::Refused);
        }
        (share, true)
    } else {
        (hello.invite.as_ref().ok_or(Error::Refused)?, false)
    };
    let token =
        guest::verify_wire_token(wire, serving, now_ms, domain).map_err(|_| Error::Refused)?;
    let share = if shared {
        if token.payload.kind != 2
            || token.payload.grantee.as_ref() != grantee.id
            || token.payload.anonymous != grantee.anonymous
        {
            return Err(Error::Refused);
        }
        Some(
            token
                .payload
                .share_id
                .as_ref()
                .try_into()
                .map_err(|_| Error::Refused)?,
        )
    } else {
        let invite_key: [u8; 32] = token
            .payload
            .invite_key
            .as_ref()
            .try_into()
            .map_err(|_| Error::Refused)?;
        let signature: [u8; 64] = hello
            .invite_signature
            .as_ref()
            .try_into()
            .map_err(|_| Error::Refused)?;
        if token.payload.kind != 1
            || !guest::verify_invite_proof(&invite_key, &signature, domain, binding, grantee, true)
        {
            return Err(Error::Refused);
        }
        None
    };
    let member_expiry = member_expiry
        .and_then(|value| i64::try_from(value).ok())
        .unwrap_or(0);
    let expires_ms = match (member_expiry, token.payload.expires_ms) {
        (0, value) | (value, 0) => value,
        (a, b) => a.min(b),
    };
    Ok(RelayGuest {
        key,
        grantee,
        node: token
            .payload
            .node_id
            .as_ref()
            .try_into()
            .map_err(|_| Error::Refused)?,
        share,
        expires_ms,
    })
}

/// Registers an owner at a relay over an established path. Service 3 is
/// passed to `incoming` for each forwarded connection; service 2 is refused.
pub async fn register_owner_path<P, F>(
    path: P,
    cfg: &HandshakeConfig,
    credentials: &[Vec<u8>],
    mut mux_config: mux::Config,
    incoming: F,
) -> Result<crate::Conn, Error>
where
    P: Path + 'static,
    F: Fn(mux::Stream) + Send + Sync + 'static,
{
    if credentials.is_empty()
        || credentials.len() > crate::roster::state::MAX_CREDENTIALS
        || credentials
            .iter()
            .any(|record| record.len() > crate::roster::record::MAX_ENVELOPE_SIZE)
    {
        let _ = path.close().await;
        return Err(Error::Refused);
    }
    let operation = async {
        let mut hs = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: true,
            static_key: cfg.keypair.clone(),
            prologue: noise::relay_prologue(&cfg.network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .map_err(|_| Error::Handshake)?;
        let first = hs.write_message(&[]).map_err(|_| Error::Handshake)?;
        path.send(
            &noise::first_message(Pattern::Relay, &cfg.network, &first)
                .map_err(|_| Error::Handshake)?,
        )
        .await?;
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let length = path.receive(&mut buffer).await?;
        let second = buffer.get(..length).ok_or(Error::Handshake)?;
        let welcome = hs.read_message(second).map_err(|_| Error::Handshake)?;
        let _: v1::RelayWelcome = noise::decode_payload(&welcome).map_err(|_| Error::Handshake)?;
        let hello = v1::RelayHello {
            records: credentials
                .iter()
                .map(|record| record.clone().into())
                .collect(),
            ..Default::default()
        };
        let hello = noise::encode_payload(&hello).map_err(|_| Error::Handshake)?;
        let third = hs.write_message(&hello).map_err(|_| Error::Handshake)?;
        path.send(&third).await?;
        let peer = hs.remote_static().ok_or(Error::Handshake)?;
        Ok::<_, Error>((hs, peer))
    };
    let result = tokio::time::timeout(cfg.timeout, operation)
        .await
        .map_err(|_| Error::Timeout)
        .and_then(|result| result);
    let (hs, peer) = match result {
        Ok(value) => value,
        Err(error) => {
            let _ = path.close().await;
            return Err(error);
        }
    };
    mux_config.refuse_application = true;
    connection::setup_with(path, hs, peer, 0, (false, true), mux_config, |session| {
        session.register_service(2, |stream| {
            let _ = stream.reply_and_close(5);
        })?;
        session.register_service(3, incoming)
    })
    .await
    .map_err(Error::from)
}
