//! Loopback views and proofs carried with handshake features.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Size of a pair of encoded socket addresses.
pub const VIEW_SIZE: usize = 36;
/// Size of a loopback proof and of its host secret.
pub const PROOF_SIZE: usize = 32;

/// An invalid loopback claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LoopbackError {
    /// A view must contain exactly two encoded addresses.
    #[error("loopback view has an invalid length")]
    ViewLength,
    /// Both addresses must be loopback addresses.
    #[error("loopback view contains a non-loopback address")]
    Address,
    /// A view is only allowed when features are stated.
    #[error("loopback view without features")]
    Features,
    /// A proof must be 32 bytes and accompany a view.
    #[error("malformed loopback proof")]
    Proof,
    /// A responder sent a view that the dialer did not request.
    #[error("unsolicited loopback view")]
    Unsolicited,
    /// The HMAC implementation refused the key.
    #[error("invalid loopback proof key")]
    Key,
}

/// The addresses of one direct loopback socket as seen from one end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct View {
    local: SocketAddr,
    remote: SocketAddr,
}
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    }
}
fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize(a.ip()), a.port())
}
impl View {
    /// Makes a view if both socket addresses are loopback addresses.
    pub fn new(local: SocketAddr, remote: SocketAddr) -> Result<Self, LoopbackError> {
        let local = canonical(local);
        let remote = canonical(remote);
        if !local.ip().is_loopback() || !remote.ip().is_loopback() {
            return Err(LoopbackError::Address);
        }
        Ok(Self { local, remote })
    }
    /// Returns the local socket address.
    pub fn local(&self) -> SocketAddr {
        self.local
    }
    /// Returns the remote socket address.
    pub fn remote(&self) -> SocketAddr {
        self.remote
    }
    /// Encodes local then remote as 16-byte IPv6 addresses and big-endian ports.
    pub fn encode(&self) -> [u8; VIEW_SIZE] {
        let mut out = [0; VIEW_SIZE];
        for (i, a) in [self.local, self.remote].iter().enumerate() {
            let ip = match a.ip() {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            let start = i * 18;
            out[start..start + 16].copy_from_slice(&ip.octets());
            out[start + 16..start + 18].copy_from_slice(&a.port().to_be_bytes());
        }
        out
    }
    /// Reports whether the two views are opposite ends of one socket.
    pub fn mirrored(&self, other: &Self) -> bool {
        self.local == other.remote && self.remote == other.local
    }
}
impl TryFrom<&[u8]> for View {
    type Error = LoopbackError;
    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        if bytes.len() != VIEW_SIZE {
            return Err(LoopbackError::ViewLength);
        }
        let address = |part: &[u8]| {
            let mut octets = [0; 16];
            octets.copy_from_slice(&part[..16]);
            let port = u16::from_be_bytes([part[16], part[17]]);
            SocketAddr::new(normalize(IpAddr::V6(Ipv6Addr::from(octets))), port)
        };
        Self::new(address(&bytes[..18]), address(&bytes[18..]))
    }
}

/// The role whose possession of the host secret is proved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// The side that initiated the handshake.
    Dialer,
    /// The side that responded to the handshake.
    Responder,
}
fn mac(
    secret: &[u8; PROOF_SIZE],
    host: &str,
    ephemeral: &[u8; 32],
    role: Role,
) -> Result<Hmac<Sha256>, LoopbackError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).map_err(|_| LoopbackError::Key)?;
    mac.update(match role {
        Role::Dialer => b"keywire loopback dialer\0",
        Role::Responder => b"keywire loopback responder\0",
    });
    mac.update(host.as_bytes());
    mac.update(&[0]);
    mac.update(ephemeral);
    Ok(mac)
}
/// Computes a handshake-bound host-secret proof.
pub fn proof(
    secret: &[u8; PROOF_SIZE],
    host: &str,
    ephemeral: &[u8; 32],
    role: Role,
) -> Result<[u8; PROOF_SIZE], LoopbackError> {
    Ok(mac(secret, host, ephemeral, role)?
        .finalize()
        .into_bytes()
        .into())
}
/// Verifies a handshake-bound proof in constant time.
pub fn verify(
    secret: &[u8; PROOF_SIZE],
    host: &str,
    ephemeral: &[u8; 32],
    role: Role,
    candidate: &[u8],
) -> bool {
    mac(secret, host, ephemeral, role).is_ok_and(|m| m.verify_slice(candidate).is_ok())
}
/// Validates optional claim fields and returns the stated view, if any.
pub fn validate_claim(
    features: u64,
    view: &[u8],
    candidate: &[u8],
) -> Result<Option<View>, LoopbackError> {
    let parsed = if view.is_empty() {
        None
    } else {
        Some(View::try_from(view)?)
    };
    if parsed.is_some() && features == 0 {
        return Err(LoopbackError::Features);
    }
    if !candidate.is_empty() && (candidate.len() != PROOF_SIZE || parsed.is_none()) {
        return Err(LoopbackError::Proof);
    }
    Ok(parsed)
}
/// Validates a responder's optional claim against the dialer's stated view.
pub fn validate_reply(
    features: u64,
    dialer_stated_view: bool,
    view: &[u8],
    candidate: &[u8],
) -> Result<Option<View>, LoopbackError> {
    if !view.is_empty() && (!dialer_stated_view || features == 0) {
        return Err(LoopbackError::Unsolicited);
    }
    validate_claim(features, view, candidate)
}

/// Checks mirrored views and the peer's handshake-bound proof together.
pub fn end_to_end(
    mine: Option<&View>,
    peer: Option<&View>,
    secret: &[u8; PROOF_SIZE],
    host: &str,
    ephemeral: &[u8; 32],
    peer_role: Role,
    candidate: &[u8],
) -> bool {
    mine.zip(peer).is_some_and(|(a, b)| a.mirrored(b))
        && !candidate.is_empty()
        && verify(secret, host, ephemeral, peer_role, candidate)
}
