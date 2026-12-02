//! Keys, identifiers and signature domains.

use sha2::{Digest, Sha256};
use unicode_general_category::{GeneralCategory, get_general_category};

/// An X25519 public key.
pub type Key = [u8; 32];

/// A network identifier.
pub type NetworkId = [u8; 32];

/// A node identifier.
pub type NodeId = [u8; 16];

/// Maximum length of a name, domain or application identifier.
pub const MAX_LENGTH: usize = 64;

/// Signature-domain suffix for network IDs.
pub const NETWORK_DOMAIN: &str = " network v1";

/// Signature-domain suffix for roster records.
pub const ROSTER_DOMAIN: &str = " roster v1";

/// Signature-domain suffix for tokens.
pub const TOKEN_DOMAIN: &str = " token v1";

/// Signature-domain suffix for statements.
pub const STATEMENT_DOMAIN: &str = " statement v1";

/// Signature-domain suffix for signing key proofs.
pub const SIGNING_KEY_DOMAIN: &str = " signing key v1";

/// Signature-domain suffix for invite proofs.
pub const INVITE_DOMAIN: &str = " invite v1";

/// Signature-domain suffix for relay invite proofs.
pub const INVITE_RELAY_DOMAIN: &str = " invite relay v1";

/// Pairing code hash domain.
pub const PAIRING_CODE_DOMAIN: &str = "keywire pairing code v1";

/// State command hash domain.
pub const STATE_COMMAND_DOMAIN: &str = "keywire state command";

/// State entry hash domain.
pub const STATE_ENTRY_DOMAIN: &str = "keywire state entry";

/// State ID hash domain.
pub const STATE_ID_DOMAIN: &str = "keywire state id";

/// Noise prologue prefix.
pub const NOISE_PREFIX: &str = "keywire";

/// WebSocket subprotocol.
pub const WEBSOCKET_SUBPROTOCOL: &str = "keywire.v1";

/// WebRTC channel label.
pub const WEBRTC_LABEL: &str = "keywire";

/// Port-mapped ICE candidate foundation.
pub const ICE_FOUNDATION: &str = "keywiremap";

/// Invalid signature domain.
#[derive(Debug, thiserror::Error)]
#[error("invalid signature domain")]
pub struct InvalidDomain;

/// A validated signature namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain(String);
impl Default for Domain {
    fn default() -> Self {
        Self("keywire".into())
    }
}

impl Domain {
    /// Validates an explicitly supplied domain.
    pub fn new(s: &str) -> Result<Self, InvalidDomain> {
        if !valid_domain(s) {
            return Err(InvalidDomain);
        }
        Ok(Self(s.into()))
    }

    /// Returns the domain text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Derives the network identifier from its genesis signing key.
    pub fn network_id(&self, key: &[u8; 32]) -> NetworkId {
        let mut h = Sha256::new();
        h.update(self.0.as_bytes());
        h.update(NETWORK_DOMAIN.as_bytes());
        h.update([0]);
        h.update(key);
        h.finalize().into()
    }
}

pub(crate) fn valid_domain(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_LENGTH && s.bytes().all(|c| (0x21..=0x7e).contains(&c))
}

// Callers validate the domain and bound all parts before constructing the message.
pub(crate) fn domain_message(domain: &str, suffix: &str, parts: &[&[u8]]) -> Vec<u8> {
    let mut result = Vec::with_capacity(
        domain.len() + suffix.len() + 1 + parts.iter().map(|p| p.len()).sum::<usize>(),
    );
    result.extend_from_slice(domain.as_bytes());
    result.extend_from_slice(suffix.as_bytes());
    result.push(0);
    for part in parts {
        result.extend_from_slice(part);
    }
    result
}

/// Reports whether an application identifier is valid.
pub fn valid_app(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LENGTH
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-_".contains(&c))
}

/// Reports whether bytes encode a valid display name.
pub fn valid_name(b: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(b) else {
        return false;
    };
    if s.is_empty() || s.len() > MAX_LENGTH || s.trim() != s {
        return false;
    }
    !s.chars().any(|c| {
        matches!(
            get_general_category(c),
            GeneralCategory::Control
                | GeneralCategory::Format
                | GeneralCategory::LineSeparator
                | GeneralCategory::ParagraphSeparator
        )
    })
}

/// An X25519 static key pair.
#[derive(Clone, zeroize::ZeroizeOnDrop)]
pub struct Keypair {
    private: [u8; 32],

    /// The corresponding public key.
    #[zeroize(skip)]
    pub public: Key,
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Keypair {
    /// Returns the public key.
    pub fn public(&self) -> Key {
        self.public
    }

    pub(crate) fn clear_private(&mut self) {
        use zeroize::Zeroize;
        self.private.zeroize();
    }

    /// Borrows the private key bytes. Keep this value secret.
    pub fn private(&self) -> &[u8; 32] {
        &self.private
    }

    /// Derives a key pair from private bytes.
    pub fn from_private(private: [u8; 32]) -> Self {
        let secret = x25519_dalek::StaticSecret::from(private);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        Self { private, public }
    }

    /// Checks that the public key corresponds to the private key.
    pub fn valid(&self) -> bool {
        Self::from_private(self.private).public == self.public
    }
}

/// Derives an Ed25519 public key from a seed.
pub fn signing_public_key(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Failure to obtain operating-system randomness.
#[derive(Debug, thiserror::Error)]
#[error("operating-system randomness unavailable")]
pub struct RandomError;

/// Fills a buffer using operating-system randomness.
pub fn random_fill(bytes: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(bytes).map_err(|_| RandomError)
}

impl Keypair {
    /// Draws a new X25519 static key pair from the operating system.
    pub fn generate() -> Result<Self, RandomError> {
        let mut private = zeroize::Zeroizing::new([0; 32]);
        random_fill(&mut *private)?;
        Ok(Self::from_private(*private))
    }
}

/// Draws a nonzero node identifier from the operating system.
pub fn generate_node_id() -> Result<NodeId, RandomError> {
    loop {
        let mut id = [0; 16];
        random_fill(&mut id)?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

/// Checks the canonical encoding and small-order blacklist used by Go.
/// This check alone does not require the encoding to represent a curve point.
pub fn valid_signing_key(key: &[u8; 32]) -> bool {
    let mut y = *key;
    y[31] &= 0x7f;
    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    if y.iter().rev().cmp(prime.iter().rev()) != std::cmp::Ordering::Less {
        return false;
    }
    const EIGHT_A: [u8; 32] = [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ];
    const EIGHT_B: [u8; 32] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    let mut order_two = prime;
    order_two[0] -= 1;
    let mut one = [0; 32];
    one[0] = 1;
    ![[0; 32], one, order_two, EIGHT_A, EIGHT_B].contains(&y)
}

/// Verifies an Ed25519 signature using the protocol's key checks and equation.
pub fn verify_signature(key: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    use ed25519_dalek::Verifier;
    let Ok(signature) = <&[u8; 64]>::try_from(signature) else {
        return false;
    };
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    valid_signing_key(key)
        && signature[32..].iter().rev().cmp(ORDER.iter().rev()) == std::cmp::Ordering::Less
        && ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|k| {
            k.verify(message, &ed25519_dalek::Signature::from_bytes(signature))
                .is_ok()
        })
}

/// An Ed25519 signing identity derived from a 32-byte seed.
#[derive(Clone)]
pub struct Signer(ed25519_dalek::SigningKey);
impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Derives a signer from a seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(seed))
    }

    /// Draws a signing seed from the operating system.
    pub fn generate() -> Result<Self, RandomError> {
        let mut seed = zeroize::Zeroizing::new([0; 32]);
        random_fill(&mut *seed)?;
        Ok(Self::from_seed(&seed))
    }

    /// Returns the public signing key.
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs a message with Ed25519.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer as _;
        self.0.sign(message).to_bytes()
    }
}

/// An X25519 peer key whose shared secret is all zero.
#[derive(Debug, thiserror::Error)]
#[error("X25519 peer produced an all-zero shared secret")]
pub struct InvalidPeerKey;
impl Keypair {
    /// Computes a shared secret, refusing low-order peer keys.
    pub fn shared_secret(&self, peer: &Key) -> Result<[u8; 32], InvalidPeerKey> {
        let secret = x25519_dalek::StaticSecret::from(self.private);
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(InvalidPeerKey);
        }
        Ok(shared.to_bytes())
    }
}

/// Reports whether a node identifier is nonzero.
pub fn valid_node_id(id: &NodeId) -> bool {
    *id != [0; 16]
}

/// Reports whether a subject's Noise public key is nonzero.
pub fn valid_subject_key(key: &Key) -> bool {
    *key != [0; 32]
}

/// An identifier that is not lowercase hexadecimal of the required length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid lowercase hexadecimal identifier")]
pub struct InvalidHex;

fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

pub(crate) fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], InvalidHex> {
    if s.len() != N * 2 {
        return Err(InvalidHex);
    }
    let mut result = [0; N];
    let digit = |c| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(InvalidHex),
    };
    for (dst, pair) in result.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = digit(pair[0])? * 16 + digit(pair[1])?;
    }
    Ok(result)
}

/// Formats an X25519 public key in lowercase hexadecimal.
pub fn key_to_hex(key: &Key) -> String {
    to_hex(key)
}

/// Parses an X25519 public key from exactly 64 lowercase hexadecimal characters.
pub fn parse_key_hex(s: &str) -> Result<Key, InvalidHex> {
    parse_hex(s)
}

/// Formats a node identifier in lowercase hexadecimal.
pub fn node_id_to_hex(id: &NodeId) -> String {
    to_hex(id)
}

/// Parses a node identifier from exactly 32 lowercase hexadecimal characters.
pub fn parse_node_id_hex(s: &str) -> Result<NodeId, InvalidHex> {
    parse_hex(s)
}

#[cfg(test)]
mod tests {
    use super::{Signer, verify_signature};

    #[test]
    fn signature_verification_rejects_wrong_length_and_noncanonical_scalar() {
        let signer = Signer::from_seed(&[9; 32]);
        let public = signer.public();
        let signature = signer.sign(b"message");
        assert!(verify_signature(&public, b"message", &signature));
        assert!(!verify_signature(&public, b"message", &signature[..63]));
        let mut long = signature.to_vec();
        long.push(0);
        assert!(!verify_signature(&public, b"message", &long));
        let mut noncanonical = signature;
        noncanonical[32..].copy_from_slice(&[
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ]);
        assert!(!verify_signature(&public, b"message", &noncanonical));
        assert!(!verify_signature(&[0; 32], b"message", &signature));
    }
}
