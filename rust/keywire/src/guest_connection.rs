//! Guest-side connection setup and invite redemption.

use crate::{
    connection::{self, Conn, HandshakeConfig},
    guest::{self, Grantee},
    guest_runtime,
    identity::{Domain, Key, Signer},
    mux, noise,
    path::Path,
    proto::v1,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Guest connection or invite redemption failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The supplied share or invite is invalid for this guest or node.
    #[error("guest credentials refused")]
    Refused,
    /// An invite redemption is already attempted on this connection.
    #[error("invite already attempted")]
    AlreadyAttempted,
    /// The node is busy redeeming an invite.
    #[error("invite redemption busy")]
    Busy,
    /// The handshake failed.
    #[error(transparent)]
    Handshake(#[from] guest_runtime::Error),
    /// The connection could not start.
    #[error(transparent)]
    Connection(#[from] connection::Error),
    /// The WebSocket path could not be opened.
    #[error(transparent)]
    WebSocket(#[from] crate::path::WebSocketError),
    /// The multiplexer failed.
    #[error(transparent)]
    Session(#[from] mux::SessionError),
    /// A stream read or write failed.
    #[error("stream: {0}")]
    Io(#[from] std::io::Error),
    /// The operation exceeded its timeout.
    #[error("invite redemption timed out")]
    Timeout,
}

type ExtensionInbox = Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<(u8, mux::Stream)>>>;

/// A guest connection and the authenticated identity used for its handshake.
#[derive(Debug, Clone)]
pub struct GuestConn {
    conn: Conn,
    grantee: Grantee,
    serving: [u8; 32],
    domain: Domain,
    shared: bool,
    relayed: bool,
    attempted: Arc<AtomicBool>,
    pushing: Arc<AtomicBool>,
    extensions: Option<ExtensionInbox>,
}

impl GuestConn {
    /// The authenticated multiplexed connection.
    pub fn connection(&self) -> &Conn {
        &self.conn
    }
    /// Sets the compression policy and per-connection memory allowance.
    pub fn configure_compression(
        &mut self,
        mode: crate::compress::negotiation::Mode,
        memory: usize,
        idle: Duration,
    ) {
        self.conn.configure_compression(mode, memory, idle);
    }
    /// The grantee that authenticated this connection.
    pub fn grantee(&self) -> Grantee {
        self.grantee
    }
    /// Whether a relay carries this guest connection.
    pub fn relayed(&self) -> bool {
        self.relayed
    }
    pub(crate) fn set_relayed(&mut self) {
        self.relayed = true;
    }
    /// Whether this connection was admitted with a share.
    pub fn shared(&self) -> bool {
        self.shared
    }

    /// Opens an extension stream to the serving node.
    pub async fn open_extension(
        &self,
        service: u8,
        compressed: bool,
    ) -> Result<crate::connection_stream::Stream, Error> {
        if !self.shared || service < 16 {
            return Err(Error::Refused);
        }
        Ok(self.conn.open_service(service, compressed).await?)
    }

    /// Accepts an extension stream opened by the serving node.
    pub async fn accept_extension(&self) -> Result<(u8, crate::connection_stream::Stream), Error> {
        let receiver = self.extensions.as_ref().ok_or(Error::Refused)?;
        let mut receiver = receiver.lock().await;
        tokio::select! {
            item = receiver.recv() => {
                let (service, stream) = item.ok_or(Error::Session(mux::SessionError::Closed))?;
                Ok((service, self.conn.wrap_stream(stream)))
            },
            error = self.conn.closed() => Err(Error::Session(error)),
        }
    }

    /// Starts revocation delivery for a network guest admitted with a share.
    /// Only one worker may be started for the connection.
    pub fn start_revocations(
        &self,
        roster: Arc<crate::roster::store::Roster>,
        timeout: Duration,
        debounce: Duration,
    ) -> Result<tokio::task::JoinHandle<()>, Error> {
        if !self.shared || self.grantee.anonymous || self.pushing.swap(true, Ordering::AcqRel) {
            return Err(Error::Refused);
        }
        if !roster
            .snapshot()
            .is_ok_and(|state| state.network_id() == self.grantee.id)
        {
            self.pushing.store(false, Ordering::Release);
            return Err(Error::Refused);
        }
        match crate::guest_revocation_runtime::start_pusher(
            self.conn.session().clone(),
            roster,
            timeout,
            debounce,
        ) {
            Ok(handle) => Ok(handle),
            Err(_) => {
                self.pushing.store(false, Ordering::Release);
                Err(Error::Refused)
            }
        }
    }

    /// Redeems an invite at most once on this connection.
    pub async fn accept_invite(
        &self,
        invite: &[u8],
        signer: &Signer,
        data: &[u8],
        name_records: &[Vec<u8>],
        now_ms: i64,
        timeout: Duration,
    ) -> Result<Vec<u8>, Error> {
        if data.len() > guest::MAX_INVITE_DATA
            || !guest::valid_name_records(self.grantee, name_records)
        {
            return Err(Error::Refused);
        }
        if self.attempted.swap(true, Ordering::AcqRel) {
            return Err(Error::AlreadyAttempted);
        }
        let started = std::time::Instant::now();
        let binding = self.conn.handshake_hash();
        let (request, verified) = guest::prepare_invite(&guest::PrepareInvite {
            invite,
            signer,
            serving: self.serving,
            node_key: self.conn.peer_key(),
            grantee: self.grantee,
            binding: &binding,
            name_records,
            data,
            now: now_ms,
            domain: &self.domain,
        })
        .map_err(|_| Error::Refused)?;
        let frame = guest::encode_frame(&request).map_err(|_| Error::Refused)?;
        tokio::time::timeout(timeout, async {
            let mut stream = self.conn.session().open_service_stream(4).await?;
            struct Cancel(mux::Stream);
            impl Drop for Cancel {
                fn drop(&mut self) {
                    let _ = self.0.reset(mux::CODE_CANCEL);
                }
            }
            let _cancel = Cancel(stream.clone());
            stream.write_all(&frame).await?;
            let mut header = [0_u8; 4];
            stream.read_exact(&mut header).await?;
            let len = u32::from_be_bytes(header) as usize;
            if len > guest::MAX_FRAME {
                return Err(Error::Refused);
            }
            let mut body = Vec::with_capacity(4 + len);
            body.extend_from_slice(&header);
            body.resize(4 + len, 0);
            stream.read_exact(&mut body[4..]).await?;
            let (reply, _): (v1::InviteAccepted, _) =
                guest::decode_invite_frame(&body).map_err(|_| Error::Refused)?;
            let elapsed = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
            guest::accept_invite_reply(
                &reply,
                &verified,
                self.grantee,
                now_ms.saturating_add(elapsed),
                &self.domain,
            )
            .map_err(|e| match e {
                guest::InviteResultError::Busy => Error::Busy,
                guest::InviteResultError::Refused => Error::Refused,
            })
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
}

/// Dials a guest over an already established path, validating any share
/// before the handshake. `cfg.network` identifies the serving network.
pub async fn dial_path<P: Path + 'static>(
    path: P,
    cfg: &HandshakeConfig,
    node: Key,
    hello: &v1::GuestHello,
    domain: &Domain,
    now_ms: i64,
    mut mux_config: mux::Config,
) -> Result<GuestConn, Error> {
    let validation = (|| -> Result<Grantee, Error> {
        let grantee = if hello.network.is_empty() {
            if !hello.records.is_empty() {
                return Err(Error::Refused);
            }
            Grantee {
                id: cfg.keypair.public,
                anonymous: true,
            }
        } else {
            let id = hello
                .network
                .as_ref()
                .try_into()
                .map_err(|_| Error::Refused)?;
            if id == cfg.network {
                return Err(Error::Refused);
            }
            Grantee {
                id,
                anonymous: false,
            }
        };
        if let Some(share) = &hello.share {
            let token = guest::verify_wire_token(share, cfg.network, now_ms, domain)
                .map_err(|_| Error::Refused)?;
            if token.payload.kind != 2
                || token.node_key != node
                || token.payload.grantee.as_ref() != grantee.id
                || token.payload.anonymous != grantee.anonymous
            {
                return Err(Error::Refused);
            }
        }
        if hello.share.is_some()
            && (mux_config.max_extension_streams == 0
                || mux_config.max_extension_streams > tokio::sync::Semaphore::MAX_PERMITS)
        {
            return Err(Error::Refused);
        }
        Ok(grantee)
    })();
    let grantee = match validation {
        Ok(grantee) => grantee,
        Err(error) => {
            let _ = path.close().await;
            return Err(error);
        }
    };
    let established = guest_runtime::dial(&path, cfg, node, hello).await?;
    let shared = hello.share.is_some();
    mux_config.refuse_application = !shared;
    let extensions = if shared {
        let limit = mux_config.max_extension_streams;
        let (sender, receiver) = tokio::sync::mpsc::channel(limit);
        let table = Arc::new(mux::ExtensionTable::new());
        for service in 16..=u8::MAX {
            let sender = sender.clone();
            table.register(service, move |mut stream| {
                if let Err(error) = sender.try_send((service, stream.clone())) {
                    drop(error);
                    let _ = stream.reset(mux::CODE_REFUSED);
                }
            })?;
        }
        mux_config.extensions = Some(table);
        Some(Arc::new(tokio::sync::Mutex::new(receiver)))
    } else {
        None
    };
    let conn = connection::setup(
        path,
        established.handshake,
        established.peer,
        established.features,
        (false, true),
        mux_config,
        |_| Ok(()),
    )
    .await?;
    Ok(GuestConn {
        conn,
        grantee,
        serving: cfg.network,
        domain: domain.clone(),
        shared,
        relayed: false,
        attempted: Arc::new(AtomicBool::new(false)),
        pushing: Arc::new(AtomicBool::new(false)),
        extensions,
    })
}

/// Accepts a dispatcher-read guest handshake and starts its mux session.
/// `admit` must perform the guest identity, share and revocation checks.
/// The returned boolean says whether the guest supplied a share.
pub async fn accept_first<P, F>(
    path: P,
    cfg: &HandshakeConfig,
    first: &[u8],
    mut mux_config: mux::Config,
    admit: F,
) -> Result<(Conn, bool), Error>
where
    P: Path + 'static,
    F: FnOnce(&v1::GuestHello, Key) -> guest_runtime::Admission,
{
    let mut shared = false;
    let established = guest_runtime::accept_first(&path, cfg, first, |hello, key| {
        shared = hello.share.is_some();
        admit(hello, key)
    })
    .await?;
    mux_config.refuse_application = !shared;
    let conn = connection::setup(
        path,
        established.handshake,
        established.peer,
        established.features,
        (false, false),
        mux_config,
        |_| Ok(()),
    )
    .await?;
    Ok((conn, shared))
}

/// Parameters for dialing as a network member.
#[derive(Debug)]
pub struct NetworkDial<'a> {
    /// The serving network handshake configuration.
    pub handshake: &'a HandshakeConfig,
    /// The serving node's Noise key.
    pub node: Key,
    /// The guest's membership roster.
    pub roster: Arc<crate::roster::store::Roster>,
    /// Optional share issued to the guest network.
    pub share: Option<&'a v1::Token>,
    /// Signature domain used by both networks.
    pub domain: &'a Domain,
    /// Current time in Unix milliseconds.
    pub now_ms: i64,
    /// Revocation push deadline; zero selects the default.
    pub revocation_timeout: Duration,
    /// Delay after roster changes; zero selects the default.
    pub revocation_debounce: Duration,
    /// Mux limits for the connection.
    pub mux: mux::Config,
}

/// Dials as a member of another network and automatically pushes that
/// network's revocations when a share is supplied. The worker ends when the
/// connection closes. `cfg.network` is the serving network.
pub async fn dial_network_path<P: Path + 'static>(
    path: P,
    options: NetworkDial<'_>,
) -> Result<GuestConn, Error> {
    let NetworkDial {
        handshake: cfg,
        node,
        roster,
        share,
        domain,
        now_ms,
        mux: mux_config,
        revocation_timeout,
        revocation_debounce,
    } = options;
    let snapshot = roster.snapshot().map_err(|_| Error::Refused)?;
    let hello = guest::make_hello(
        cfg.keypair.public,
        Some(&snapshot),
        share,
        cfg.features,
        now_ms,
    )
    .map_err(|_| Error::Refused)?;
    let conn = dial_path(path, cfg, node, &hello, domain, now_ms, mux_config).await?;
    if share.is_some() {
        match conn.start_revocations(
            roster,
            if revocation_timeout.is_zero() {
                guest::REVOCATION_TIMEOUT
            } else {
                revocation_timeout
            },
            if revocation_debounce.is_zero() {
                guest::REVOCATION_DEBOUNCE
            } else {
                revocation_debounce
            },
        ) {
            Ok(worker) => drop(worker),
            Err(error) => {
                conn.connection().close();
                return Err(error);
            }
        }
    }
    Ok(conn)
}

/// Parameters for dialing anonymously over a direct endpoint.
#[derive(Debug)]
pub struct AnonymousDial<'a> {
    /// Serving network handshake configuration and anonymous static key.
    pub handshake: &'a HandshakeConfig,
    /// Serving node's Noise key.
    pub node: Key,
    /// Optional encoded share; absent means invite-only.
    pub share: Option<&'a [u8]>,
    /// Signature domain.
    pub domain: &'a Domain,
    /// Current Unix time in milliseconds.
    pub now_ms: i64,
    /// Multiplexer configuration.
    pub mux: mux::Config,
}

/// Dials an anonymous guest over an established path.
pub async fn dial_anonymous_path<P: Path + 'static>(
    path: P,
    options: AnonymousDial<'_>,
) -> Result<GuestConn, Error> {
    let validation = (|| -> Result<Option<v1::Token>, Error> {
        match options.share.filter(|share| !share.is_empty()) {
            Some(encoded) => {
                guest::verify_token(
                    encoded,
                    options.handshake.network,
                    options.now_ms,
                    options.domain,
                )
                .map_err(|_| Error::Refused)?;
                Ok(Some(
                    crate::proto::decode(encoded).map_err(|_| Error::Refused)?,
                ))
            }
            None => Ok(None),
        }
    })();
    let share = match validation {
        Ok(share) => share,
        Err(error) => {
            let _ = path.close().await;
            return Err(error);
        }
    };
    let hello = v1::GuestHello {
        share,
        features: options.handshake.features,
        ..Default::default()
    };
    dial_path(
        path,
        options.handshake,
        options.node,
        &hello,
        options.domain,
        options.now_ms,
        options.mux,
    )
    .await
}

/// Dials an anonymous guest over a direct WebSocket endpoint.
pub async fn dial_anonymous_endpoint(
    url: &str,
    options: AnonymousDial<'_>,
) -> Result<GuestConn, Error> {
    if !crate::urls::endpoint(url) {
        return Err(Error::Refused);
    }
    noise::prologue(
        noise::Pattern::Guest,
        &options.handshake.network,
        &options.handshake.app,
    )
    .map_err(|_| Error::Refused)?;
    if let Some(encoded) = options.share.filter(|share| !share.is_empty()) {
        let token = guest::verify_token(
            encoded,
            options.handshake.network,
            options.now_ms,
            options.domain,
        )
        .map_err(|_| Error::Refused)?;
        if token.payload.kind != 2
            || token.node_key != options.node
            || !token.payload.anonymous
            || token.payload.grantee.as_ref() != options.handshake.keypair.public
        {
            return Err(Error::Refused);
        }
    }
    let timeout = options.handshake.timeout;
    tokio::time::timeout(timeout, async {
        let path = crate::path::WebSocketPath::dial(url, crate::path::MAX_WIRE_MESSAGE).await?;
        dial_anonymous_path(path, options).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}
