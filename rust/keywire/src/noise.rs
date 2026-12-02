//! Handshake framing and prologue construction.

/// The maximum size of a Noise handshake or transport message.
pub const MAX_MESSAGE: usize = 65_535;
/// The current wire version.
pub const VERSION: u8 = 1;

/// Wire-level handshake pattern and purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Pattern {
    /// Member IK handshake.
    Ik = 1,
    /// Invite pairing using XXpsk3.
    Pair = 2,
    /// Knock using XX.
    Knock = 3,
    /// Relay session using XX.
    Relay = 4,
    /// Guest IK handshake.
    Guest = 5,
}

/// Invalid handshake framing or prologue input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The first-message header is invalid.
    #[error("invalid handshake header")]
    Header,
    /// The application identifier has an invalid length.
    #[error("invalid application identifier length")]
    AppLength,
    /// The Noise message exceeds its size limit.
    #[error("noise message exceeds limit")]
    TooLarge,
}

/// Parse a first-message header and return its pattern and Noise message.
/// Relay headers contain a network ID and are handled separately.
pub fn parse_header(message: &[u8]) -> Result<(Pattern, &[u8]), Error> {
    if message.len() < 2 || message[0] != VERSION {
        return Err(Error::Header);
    }
    let pattern = match message[1] {
        1 => Pattern::Ik,
        2 => Pattern::Pair,
        3 => Pattern::Knock,
        5 => Pattern::Guest,
        _ => return Err(Error::Header),
    };
    if message.len() - 2 > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    Ok((pattern, &message[2..]))
}

/// Construct a device prologue, binding the pattern, network and application.
pub fn prologue(pattern: Pattern, network: &[u8; 32], app: &str) -> Result<Vec<u8>, Error> {
    if pattern == Pattern::Relay
        || app.is_empty()
        || app.len() > 64
        || !app.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(Error::AppLength);
    }
    let mut result = relay_prologue_for(pattern, network);
    result.push(app.len() as u8);
    result.extend_from_slice(app.as_bytes());
    Ok(result)
}

/// Construct the relay prologue for a network.
pub fn relay_prologue(network: &[u8; 32]) -> Vec<u8> {
    relay_prologue_for(Pattern::Relay, network)
}

fn relay_prologue_for(pattern: Pattern, network: &[u8; 32]) -> Vec<u8> {
    let mut result = Vec::with_capacity(107);
    result.extend_from_slice(b"keywire\0");
    result.extend_from_slice(&[VERSION, pattern as u8]);
    result.extend_from_slice(network);
    result
}

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, AeadInPlace, Payload},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Noise handshake pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoisePattern {
    /// IK with a pre-known responder static key.
    Ik,
    /// XX without a pre-shared key.
    Xx,
    /// XX with a PSK mixed in message three.
    XxPsk3,
}

use crate::identity::Keypair;

/// Configuration for a Noise handshake.
pub struct Config {
    /// Handshake pattern.
    pub pattern: NoisePattern,
    /// Whether this side initiated the handshake.
    pub initiator: bool,
    /// Local static key.
    pub static_key: Keypair,
    /// Prologue, mixed before the handshake messages.
    pub prologue: Vec<u8>,
    /// Responder static key, required by an IK initiator.
    pub remote_static: Option<[u8; 32]>,
    /// Pre-shared key, required for XXpsk3.
    pub psk: Option<[u8; 32]>,
    /// Optional fixed ephemeral key, useful for replay and test vectors.
    pub ephemeral: Option<Keypair>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("pattern", &self.pattern)
            .field("initiator", &self.initiator)
            .finish_non_exhaustive()
    }
}
impl Drop for Config {
    fn drop(&mut self) {
        if let Some(psk) = &mut self.psk {
            psk.zeroize();
        }
    }
}

/// Noise handshake or cipher failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoiseError {
    /// Configuration is invalid.
    #[error("invalid Noise configuration")]
    Configuration,
    /// A message is larger than the Noise maximum.
    #[error("noise message exceeds limit")]
    TooLarge,
    /// A handshake operation is out of order or requires a missing key.
    #[error("invalid Noise state")]
    State,
    /// A message is truncated or failed authentication.
    #[error("invalid Noise message")]
    InvalidMessage,
    /// The supplied buffer has insufficient capacity for the authentication tag.
    #[error("insufficient cipher buffer capacity")]
    BufferCapacity,
    /// The nonce is exhausted.
    #[error("noise nonce exhausted")]
    Nonce,
    /// The random source failed.
    #[error("random source failed")]
    Random,
}

/// A one-direction Noise cipher state.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Cipher {
    key: [u8; 32],
    nonce: u64,
}
impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cipher").finish_non_exhaustive()
    }
}
impl Cipher {
    fn new(key: [u8; 32]) -> Self {
        Self { key, nonce: 0 }
    }
    fn crypt(&mut self, ad: &[u8], input: &[u8], encrypt: bool) -> Result<Vec<u8>, NoiseError> {
        if input.len() > MAX_MESSAGE || (encrypt && input.len() > MAX_MESSAGE - 16) {
            return Err(NoiseError::TooLarge);
        }
        if self.nonce == u64::MAX {
            return Err(NoiseError::Nonce);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| NoiseError::State)?;
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_be_bytes());
        let payload = Payload {
            msg: input,
            aad: ad,
        };
        let output = if encrypt {
            cipher.encrypt(Nonce::from_slice(&nonce), payload)
        } else {
            cipher.decrypt(Nonce::from_slice(&nonce), payload)
        }
        .map_err(|_| NoiseError::InvalidMessage)?;
        self.nonce += 1;
        Ok(output)
    }
    /// Encrypt in place with associated data without allocating. The buffer must have
    /// at least 16 bytes of spare capacity for the authentication tag.
    pub fn encrypt_in_place(&mut self, ad: &[u8], buffer: &mut Vec<u8>) -> Result<(), NoiseError> {
        if buffer.len() > MAX_MESSAGE - 16 {
            return Err(NoiseError::TooLarge);
        }
        if buffer.capacity() - buffer.len() < 16 {
            return Err(NoiseError::BufferCapacity);
        }
        if self.nonce == u64::MAX {
            return Err(NoiseError::Nonce);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| NoiseError::State)?;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_be_bytes());
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), ad, buffer.as_mut_slice())
            .map_err(|_| NoiseError::InvalidMessage)?;
        buffer.extend_from_slice(&tag);
        self.nonce += 1;
        Ok(())
    }
    /// Decrypt in place with associated data without allocating.
    pub fn decrypt_in_place(&mut self, ad: &[u8], buffer: &mut Vec<u8>) -> Result<(), NoiseError> {
        if buffer.len() > MAX_MESSAGE {
            return Err(NoiseError::TooLarge);
        }
        if buffer.len() < 16 {
            return Err(NoiseError::InvalidMessage);
        }
        if self.nonce == u64::MAX {
            return Err(NoiseError::Nonce);
        }
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|_| NoiseError::State)?;
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.nonce.to_be_bytes());
        let len = buffer.len() - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&buffer[len..]);
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                ad,
                &mut buffer[..len],
                aes_gcm::Tag::from_slice(&tag),
            )
            .map_err(|_| NoiseError::InvalidMessage)?;
        buffer.truncate(len);
        self.nonce += 1;
        Ok(())
    }
    /// Encrypt a transport message with empty associated data.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.crypt(&[], plaintext, true)
    }
    /// Encrypt using explicit associated data.
    pub fn encrypt_with_ad(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.crypt(ad, plaintext, true)
    }
    /// Decrypt using explicit associated data.
    pub fn decrypt_with_ad(&mut self, ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.crypt(ad, ciphertext, false)
    }
    /// Decrypt a transport message with empty associated data.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.crypt(&[], ciphertext, false)
    }
}

#[derive(Clone)]
struct Symmetric {
    ck: [u8; 32],
    h: [u8; 32],
    cipher: Option<Cipher>,
}
impl std::fmt::Debug for Symmetric {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Symmetric").finish_non_exhaustive()
    }
}
impl Drop for Symmetric {
    fn drop(&mut self) {
        self.ck.zeroize();
        self.h.zeroize();
    }
}
impl Symmetric {
    fn new(name: &[u8]) -> Self {
        let mut h = [0; 32];
        if name.len() <= 32 {
            h[..name.len()].copy_from_slice(name);
        } else {
            h.copy_from_slice(&Sha256::digest(name));
        }
        Self {
            ck: h,
            h,
            cipher: None,
        }
    }
    fn hash(&mut self, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(self.h);
        h.update(data);
        self.h = h.finalize().into();
    }
    fn derive(
        &self,
        input: &[u8],
        count: usize,
    ) -> Result<zeroize::Zeroizing<[u8; 96]>, NoiseError> {
        let hk = Hkdf::<Sha256>::new(Some(&self.ck), input);
        let mut out = zeroize::Zeroizing::new([0; 96]);
        hk.expand(&[], &mut out[..count * 32])
            .map_err(|_| NoiseError::State)?;
        Ok(out)
    }
    fn mix_key(&mut self, input: &[u8]) -> Result<(), NoiseError> {
        let out = self.derive(input, 2)?;
        self.ck.copy_from_slice(&out[..32]);
        let mut key = [0; 32];
        key.copy_from_slice(&out[32..64]);
        self.cipher = Some(Cipher::new(key));
        key.zeroize();
        Ok(())
    }
    fn mix_psk(&mut self, input: &[u8]) -> Result<(), NoiseError> {
        let out = self.derive(input, 3)?;
        self.ck.copy_from_slice(&out[..32]);
        self.hash(&out[32..64]);
        let mut key = [0; 32];
        key.copy_from_slice(&out[64..96]);
        self.cipher = Some(Cipher::new(key));
        key.zeroize();
        Ok(())
    }
    fn crypt(&mut self, input: &[u8], encrypt: bool) -> Result<Vec<u8>, NoiseError> {
        let out = match &mut self.cipher {
            Some(c) => c.crypt(&self.h, input, encrypt)?,
            None => input.to_vec(),
        };
        self.hash(if encrypt { &out } else { input });
        Ok(out)
    }
    fn split(&mut self) -> Result<(Cipher, Cipher), NoiseError> {
        let out = self.derive(&[], 2)?;
        let mut a = [0; 32];
        let mut b = [0; 32];
        a.copy_from_slice(&out[..32]);
        b.copy_from_slice(&out[32..64]);
        let result = (Cipher::new(a), Cipher::new(b));
        a.zeroize();
        b.zeroize();
        self.ck.zeroize();
        self.h.zeroize();
        self.cipher = None;
        Ok(result)
    }
}

#[derive(Clone, Copy)]
enum Token {
    E,
    S,
    Ee,
    Es,
    Se,
    Ss,
    Psk,
}
use Token::*;
const IK: &[&[Token]] = &[&[E, Es, S, Ss], &[E, Ee, Se]];
const XX: &[&[Token]] = &[&[E], &[E, Ee, S, Es], &[S, Se]];
const XXPSK: &[&[Token]] = &[&[E], &[E, Ee, S, Es], &[S, Se, Psk]];

/// Stateful Noise handshake.
pub struct Handshake {
    config: Config,
    symmetric: Symmetric,
    index: usize,
    remote_static: Option<[u8; 32]>,
    remote_ephemeral: Option<[u8; 32]>,
    ciphers: Option<(Cipher, Cipher)>,
    completed_hash: Option<zeroize::Zeroizing<[u8; 32]>>,
}
impl std::fmt::Debug for Handshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handshake")
            .field("index", &self.index)
            .field("done", &self.done())
            .finish_non_exhaustive()
    }
}
impl Handshake {
    /// Start a handshake with a bounded prologue.
    pub fn new(mut config: Config) -> Result<Self, NoiseError> {
        if config.prologue.len() > MAX_MESSAGE
            || (config.pattern == NoisePattern::Ik
                && config.initiator
                && config.remote_static.is_none())
            || (config.pattern == NoisePattern::XxPsk3 && config.psk.is_none())
        {
            return Err(NoiseError::Configuration);
        }
        if config.pattern != NoisePattern::XxPsk3
            && let Some(mut psk) = config.psk.take()
        {
            psk.zeroize();
        }
        if config.pattern != NoisePattern::Ik || !config.initiator {
            config.remote_static = None;
        }
        let name = match config.pattern {
            NoisePattern::Ik => b"Noise_IK_25519_AESGCM_SHA256".as_slice(),
            NoisePattern::Xx => b"Noise_XX_25519_AESGCM_SHA256",
            NoisePattern::XxPsk3 => b"Noise_XXpsk3_25519_AESGCM_SHA256",
        };
        let mut symmetric = Symmetric::new(name);
        symmetric.hash(&config.prologue);
        if config.pattern == NoisePattern::Ik {
            symmetric.hash(&if config.initiator {
                config.remote_static.ok_or(NoiseError::Configuration)?
            } else {
                config.static_key.public
            });
        }
        let remote_static = config.remote_static;
        Ok(Self {
            config,
            symmetric,
            index: 0,
            remote_static,
            remote_ephemeral: None,
            ciphers: None,
            completed_hash: None,
        })
    }
    fn messages(&self) -> &'static [&'static [Token]] {
        match self.config.pattern {
            NoisePattern::Ik => IK,
            NoisePattern::Xx => XX,
            NoisePattern::XxPsk3 => XXPSK,
        }
    }
    /// Whether the handshake has completed and transport ciphers are available.
    pub fn done(&self) -> bool {
        self.ciphers.is_some()
    }
    /// Handshake hash, including after an intermediate message.
    pub fn hash(&self) -> [u8; 32] {
        self.completed_hash
            .as_ref()
            .map_or(self.symmetric.h, |h| **h)
    }
    /// Peer static key, once learned.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.remote_static
    }
    /// Peer ephemeral key, once learned.
    pub fn remote_ephemeral(&self) -> Option<[u8; 32]> {
        self.remote_ephemeral
    }
    /// Borrow the sending and receiving transport ciphers after completion.
    pub fn ciphers(&mut self) -> Option<(&mut Cipher, &mut Cipher)> {
        self.ciphers.as_mut().map(|(a, b)| (a, b))
    }
    fn dh(&mut self, token: Token) -> Result<(), NoiseError> {
        let local_e = || {
            self.config
                .ephemeral
                .as_ref()
                .map(|k| *k.private())
                .ok_or(NoiseError::State)
        };
        let rs = || self.remote_static.ok_or(NoiseError::State);
        let re = || self.remote_ephemeral.ok_or(NoiseError::State);
        let (mut private, public) = match token {
            Ee => (local_e()?, re()?),
            Es if self.config.initiator => (local_e()?, rs()?),
            Es => (*self.config.static_key.private(), re()?),
            Se if self.config.initiator => (*self.config.static_key.private(), re()?),
            Se => (local_e()?, rs()?),
            Ss => (*self.config.static_key.private(), rs()?),
            Psk => {
                return self
                    .symmetric
                    .mix_psk(self.config.psk.as_ref().ok_or(NoiseError::State)?);
            }
            _ => return Err(NoiseError::State),
        };
        let secret = StaticSecret::from(private);
        private.zeroize();
        let shared = secret.diffie_hellman(&PublicKey::from(public));
        if shared.as_bytes().iter().all(|b| *b == 0) {
            return Err(NoiseError::InvalidMessage);
        }
        self.symmetric.mix_key(shared.as_bytes())
    }
    fn next(&self, writing: bool) -> Result<&'static [Token], NoiseError> {
        if (self.index.is_multiple_of(2)) != (writing == self.config.initiator) {
            return Err(NoiseError::State);
        }
        self.messages()
            .get(self.index)
            .copied()
            .ok_or(NoiseError::State)
    }
    fn advance(&mut self) -> Result<(), NoiseError> {
        self.index += 1;
        if self.index == self.messages().len() {
            let hash = zeroize::Zeroizing::new(self.symmetric.h);
            let (a, b) = self.symmetric.split()?;
            self.completed_hash = Some(hash);
            self.ciphers = Some(if self.config.initiator {
                (a, b)
            } else {
                (b, a)
            });
            self.config.static_key.clear_private();
            self.config.ephemeral = None;
            if let Some(mut psk) = self.config.psk.take() {
                psk.zeroize();
            }
        }
        Ok(())
    }
    /// Write the next handshake message, rejecting oversized payloads before allocation.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let tokens = self.next(true)?;
        let mut overhead = if self.symmetric.cipher.is_some() {
            16
        } else {
            0
        };
        let mut keyed = self.symmetric.cipher.is_some();
        for token in tokens {
            match token {
                E => {
                    overhead += 32;
                    if self.config.pattern == NoisePattern::XxPsk3 {
                        keyed = true;
                    }
                }
                S => overhead += 32 + if keyed { 16 } else { 0 },
                Ee | Es | Se | Ss | Psk => keyed = true,
            }
        }
        if keyed && self.symmetric.cipher.is_none() {
            overhead += 16;
        }
        if payload.len() > MAX_MESSAGE.saturating_sub(overhead) {
            return Err(NoiseError::TooLarge);
        }
        (|| {
            let mut out = Vec::with_capacity(payload.len() + overhead);
            for token in tokens {
                match token {
                    E => {
                        if self.config.ephemeral.is_none() {
                            self.config.ephemeral =
                                Some(Keypair::generate().map_err(|_| NoiseError::Random)?);
                        }
                        let e = self
                            .config
                            .ephemeral
                            .as_ref()
                            .ok_or(NoiseError::State)?
                            .public;
                        out.extend_from_slice(&e);
                        self.symmetric.hash(&e);
                        if self.config.pattern == NoisePattern::XxPsk3 {
                            self.symmetric.mix_key(&e)?;
                        }
                    }
                    S => out.extend_from_slice(
                        &self.symmetric.crypt(&self.config.static_key.public, true)?,
                    ),
                    _ => self.dh(*token)?,
                }
            }
            out.extend_from_slice(&self.symmetric.crypt(payload, true)?);
            self.advance()?;
            Ok(out)
        })()
    }
    /// Read and authenticate the next handshake message.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if message.len() > MAX_MESSAGE {
            return Err(NoiseError::TooLarge);
        }
        let tokens = self.next(false)?;
        let checkpoint = self.symmetric.clone();
        let original_static = self.remote_static;
        let mut authentication_failed = false;
        let result = (|| {
            let mut offset = 0usize;
            for token in tokens {
                match token {
                    E => {
                        let end = offset + 32;
                        let bytes = message.get(offset..end).ok_or(NoiseError::InvalidMessage)?;
                        let mut e = [0; 32];
                        e.copy_from_slice(bytes);
                        self.remote_ephemeral = Some(e);
                        self.symmetric.hash(&e);
                        if self.config.pattern == NoisePattern::XxPsk3 {
                            self.symmetric.mix_key(&e)?;
                        }
                        offset = end;
                    }
                    S => {
                        let end = offset
                            + 32
                            + if self.symmetric.cipher.is_some() {
                                16
                            } else {
                                0
                            };
                        let bytes = message.get(offset..end).ok_or(NoiseError::InvalidMessage)?;
                        let plain = self.symmetric.crypt(bytes, false).inspect_err(|_| {
                            authentication_failed = true;
                        })?;
                        let key: [u8; 32] = plain
                            .as_slice()
                            .try_into()
                            .map_err(|_| NoiseError::InvalidMessage)?;
                        self.remote_static = Some(key);
                        offset = end;
                    }
                    _ => self.dh(*token)?,
                }
            }
            let payload = self
                .symmetric
                .crypt(&message[offset..], false)
                .inspect_err(|_| {
                    authentication_failed = true;
                })?;
            self.advance()?;
            Ok(payload)
        })();
        if authentication_failed {
            self.symmetric = checkpoint;
            self.remote_static = original_static;
        }
        result
    }
}

/// Encode a first path message, including the network ID for a relay.
pub fn first_message(
    pattern: Pattern,
    network: &[u8; 32],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    if message.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let mut out =
        Vec::with_capacity(message.len() + if pattern == Pattern::Relay { 34 } else { 2 });
    out.extend_from_slice(&[VERSION, pattern as u8]);
    if pattern == Pattern::Relay {
        out.extend_from_slice(network);
    }
    out.extend_from_slice(message);
    Ok(out)
}

/// Parse a relay first message and return its network and Noise message.
pub fn parse_relay_header(message: &[u8]) -> Result<([u8; 32], &[u8]), Error> {
    if message.len() < 34 || message[0] != VERSION || message[1] != Pattern::Relay as u8 {
        return Err(Error::Header);
    }
    if message.len() - 34 > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let mut network = [0; 32];
    network.copy_from_slice(&message[2..34]);
    Ok((network, &message[34..]))
}

/// Malformed, oversized, or semantically invalid handshake payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid handshake payload")]
pub struct PayloadError;

/// Encode a protobuf handshake payload after checking its size.
pub fn encode_payload<M: prost::Message>(message: &M) -> Result<Vec<u8>, PayloadError> {
    if message.encoded_len() > MAX_MESSAGE {
        return Err(PayloadError);
    }
    Ok(message.encode_to_vec())
}

/// Strictly decode a bounded protobuf handshake payload.
pub fn decode_payload<M: prost::Message + prost::Name + Default>(
    bytes: &[u8],
) -> Result<M, PayloadError> {
    if bytes.len() > MAX_MESSAGE {
        return Err(PayloadError);
    }
    crate::proto::decode(bytes).map_err(|_| PayloadError)
}

// Count the selected top-level field before protobuf allocates repeated values.
pub(crate) fn check_field<M: prost::Message + prost::Name + Default>(
    bytes: &[u8],
    field: u64,
    max: usize,
    max_size: usize,
) -> Result<(), PayloadError> {
    if bytes.len() > MAX_MESSAGE {
        return Err(PayloadError);
    }
    let descriptor = crate::proto::descriptor(&M::full_name()).ok_or(PayloadError)?;
    crate::proto::check(bytes, &descriptor).map_err(|_| PayloadError)?;
    let mut pos = 0;
    let mut count = 0;
    while pos < bytes.len() {
        let tag = varint(bytes, &mut pos)?;
        if tag >> 3 == field {
            count += 1;
            if count > max {
                return Err(PayloadError);
            }
        }
        let skip = match tag & 7 {
            0 => {
                varint(bytes, &mut pos)?;
                0
            }
            1 => 8,
            2 => usize::try_from(varint(bytes, &mut pos)?).map_err(|_| PayloadError)?,
            5 => 4,
            _ => return Err(PayloadError),
        };
        if tag >> 3 == field && tag & 7 == 2 && skip > max_size {
            return Err(PayloadError);
        }
        pos = pos
            .checked_add(skip)
            .filter(|&n| n <= bytes.len())
            .ok_or(PayloadError)?;
    }
    Ok(())
}
fn check_loopback(view: &[u8], proof: &[u8]) -> Result<(), PayloadError> {
    if !view.is_empty() {
        if view.len() != 36 {
            return Err(PayloadError);
        }
        for offset in [0, 18] {
            let mut octets = [0; 16];
            octets.copy_from_slice(&view[offset..offset + 16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let loopback = ip
                .to_ipv4_mapped()
                .map_or_else(|| ip.is_loopback(), |v| v.is_loopback());
            if !loopback {
                return Err(PayloadError);
            }
        }
    }
    if !proof.is_empty() && (proof.len() != 32 || view.is_empty()) {
        return Err(PayloadError);
    }
    Ok(())
}
/// Decode IK credentials, enforcing the record and loopback limits.
pub fn decode_credentials(bytes: &[u8]) -> Result<crate::proto::v1::Credentials, PayloadError> {
    check_field::<crate::proto::v1::Credentials>(bytes, 1, 16, MAX_MESSAGE)?;
    check_field::<crate::proto::v1::Credentials>(bytes, 3, 1, 36)?;
    check_field::<crate::proto::v1::Credentials>(bytes, 4, 1, 32)?;
    let c: crate::proto::v1::Credentials = decode_payload(bytes)?;
    check_loopback(&c.loopback, &c.loopback_proof)?;
    if !c.loopback.is_empty() && c.features == 0 {
        return Err(PayloadError);
    }
    Ok(c)
}
/// Decode an IK response, enforcing feature and loopback negotiation.
pub fn decode_ik_reply(
    bytes: &[u8],
    stated_features: u64,
    stated_loopback: bool,
) -> Result<crate::proto::v1::HandshakeReply, PayloadError> {
    if !bytes.is_empty() && stated_features == 0 {
        return Err(PayloadError);
    }
    check_field::<crate::proto::v1::HandshakeReply>(bytes, 2, 1, 36)?;
    check_field::<crate::proto::v1::HandshakeReply>(bytes, 3, 1, 32)?;
    let r: crate::proto::v1::HandshakeReply = decode_payload(bytes)?;
    if !r.loopback.is_empty() && (!stated_loopback || r.features == 0) {
        return Err(PayloadError);
    }
    check_loopback(&r.loopback, &r.loopback_proof)?;
    Ok(r)
}
/// Decode an acceptance with at most sixteen credentials before allocation.
pub fn decode_pair_accepted(
    bytes: &[u8],
    stated_features: u64,
) -> Result<crate::proto::v1::PairAccepted, PayloadError> {
    check_field::<crate::proto::v1::PairAccepted>(bytes, 1, 16, 1536)?;
    let accepted: crate::proto::v1::PairAccepted = decode_payload(bytes)?;
    if accepted.credentials.is_empty() || (stated_features == 0 && accepted.features != 0) {
        return Err(PayloadError);
    }
    Ok(accepted)
}
/// Decode a guest hello with at most sixteen records before allocation.
pub fn decode_guest_hello(bytes: &[u8]) -> Result<crate::proto::v1::GuestHello, PayloadError> {
    check_field::<crate::proto::v1::GuestHello>(bytes, 2, 16, 1536)?;
    decode_payload(bytes)
}

/// Encode the first IK payload, omitting it when no credentials or features are stated.
/// Loopback data is omitted when features are not stated.
pub fn encode_credentials(
    records: &[&[u8]],
    features: u64,
    view: &[u8],
    proof: &[u8],
) -> Result<Vec<u8>, PayloadError> {
    use crate::proto::v1::Credentials;
    if records.len() > 16 {
        return Err(PayloadError);
    }
    let (view, proof) = if features == 0 {
        (&[][..], &[][..])
    } else {
        (view, proof)
    };
    check_loopback(view, proof)?;
    if records.is_empty() && features == 0 {
        return Ok(Vec::new());
    }
    fn varint_size(mut n: usize) -> usize {
        let mut size = 1;
        while n >= 128 {
            n >>= 7;
            size += 1;
        }
        size
    }
    let field_size = |value: &[u8]| -> Option<usize> {
        value
            .len()
            .checked_add(varint_size(value.len()))?
            .checked_add(1)
    };
    let mut total = if features == 0 {
        0
    } else {
        1 + (64 - features.leading_zeros() as usize).div_ceil(7)
    };
    for record in records {
        total = total
            .checked_add(field_size(record).ok_or(PayloadError)?)
            .ok_or(PayloadError)?;
    }
    for field in [view, proof] {
        if !field.is_empty() {
            total = total
                .checked_add(field_size(field).ok_or(PayloadError)?)
                .ok_or(PayloadError)?;
        }
    }
    if total > MAX_MESSAGE {
        return Err(PayloadError);
    }
    let c = Credentials {
        records: records
            .iter()
            .map(|r| prost::bytes::Bytes::copy_from_slice(r))
            .collect(),
        features,
        loopback: prost::bytes::Bytes::copy_from_slice(view),
        loopback_proof: prost::bytes::Bytes::copy_from_slice(proof),
    };
    encode_payload(&c)
}

/// Encode an IK reply, omitting it when the responder states no features.
pub fn encode_ik_reply(features: u64, view: &[u8], proof: &[u8]) -> Result<Vec<u8>, PayloadError> {
    if features == 0 {
        return Ok(Vec::new());
    }
    check_loopback(view, proof)?;
    let reply = crate::proto::v1::HandshakeReply {
        features,
        loopback: prost::bytes::Bytes::copy_from_slice(view),
        loopback_proof: prost::bytes::Bytes::copy_from_slice(proof),
    };
    encode_payload(&reply)
}

/// A guest response was malformed, declared an ended share, or stated unexpected features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GuestReplyError {
    /// The protobuf was malformed or exceeded the Noise limit.
    #[error("invalid guest reply")]
    Malformed,
    /// The serving node reported that the share has ended.
    #[error("share ended")]
    ShareEnded,
    /// The responder stated features when the dialer stated none.
    #[error("unexpected guest features")]
    UnexpectedFeatures,
}

/// Decode a guest IK reply, applying the Go feature and ended-share rules.
pub fn decode_guest_reply(
    bytes: &[u8],
    stated_features: u64,
) -> Result<crate::proto::v1::GuestReply, GuestReplyError> {
    let reply: crate::proto::v1::GuestReply =
        decode_payload(bytes).map_err(|_| GuestReplyError::Malformed)?;
    if reply.share_ended {
        return Err(GuestReplyError::ShareEnded);
    }
    if stated_features == 0 && reply.features != 0 {
        return Err(GuestReplyError::UnexpectedFeatures);
    }
    Ok(reply)
}

fn varint(bytes: &[u8], pos: &mut usize) -> Result<u64, PayloadError> {
    let (value, len) =
        crate::proto::varint(bytes.get(*pos..).ok_or(PayloadError)?).ok_or(PayloadError)?;
    *pos += len;
    Ok(value)
}

// Called only after the descriptor-based check has validated the wire form.
fn nested_message(bytes: &[u8], field: u64) -> Result<Option<&[u8]>, PayloadError> {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let tag = varint(bytes, &mut pos)?;
        let length = match tag & 7 {
            0 => {
                varint(bytes, &mut pos)?;
                0
            }
            1 => 8,
            2 => usize::try_from(varint(bytes, &mut pos)?).map_err(|_| PayloadError)?,
            5 => 4,
            _ => return Err(PayloadError),
        };
        let end = pos
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or(PayloadError)?;
        if tag >> 3 == field && tag & 7 == 2 {
            return Ok(Some(&bytes[pos..end]));
        }
        pos = end;
    }
    Ok(None)
}

/// Strictly decode a relay hello, checking direct and nested guest credentials before allocation.
pub fn decode_relay_hello(bytes: &[u8]) -> Result<crate::proto::v1::RelayHello, PayloadError> {
    check_field::<crate::proto::v1::RelayHello>(bytes, 1, 16, 1536)?;
    if let Some(guest) = nested_message(bytes, 2)? {
        check_field::<crate::proto::v1::GuestHello>(guest, 2, 16, 1536)?;
    }
    decode_payload(bytes)
}

/// Roster operations needed to admit an IK peer.
///
/// Implementations apply credentials as an ordinary roster merge and report
/// membership against their current state. They must enforce roster limits.
pub trait CredentialRoster {
    /// Whether this authenticated Noise key is currently admitted.
    fn admits(&self, peer: &[u8; 32]) -> bool;
    /// Merge the supplied credentials, including ordinary per-record refusals.
    fn merge_credentials(&mut self, records: &[prost::bytes::Bytes]) -> Result<(), PayloadError>;
}

/// Decode an IK payload and admit its authenticated peer using a roster.
///
/// The payload is checked even when the peer is already admitted. Credentials
/// are merged only for an unknown peer and only when records are supplied.
pub fn accept_ik_credentials<R: CredentialRoster>(
    payload: &[u8],
    peer: &[u8; 32],
    roster: &mut R,
) -> Result<crate::proto::v1::Credentials, PayloadError> {
    let credentials = decode_credentials(payload)?;
    if !roster.admits(peer) && !credentials.records.is_empty() {
        roster.merge_credentials(&credentials.records)?;
    }
    if !roster.admits(peer) {
        return Err(PayloadError);
    }
    Ok(credentials)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_handshake_erases_local_secret_material() {
        let make = |initiator, key| {
            Handshake::new(Config {
                pattern: NoisePattern::XxPsk3,
                initiator,
                static_key: Keypair::from_private([key; 32]),
                prologue: Vec::new(),
                remote_static: None,
                psk: Some([3; 32]),
                ephemeral: Some(Keypair::from_private([key + 4; 32])),
            })
            .unwrap()
        };
        let (mut a, mut b) = (make(true, 1), make(false, 2));
        let m = a.write_message(&[]).unwrap();
        b.read_message(&m).unwrap();
        let m = b.write_message(&[]).unwrap();
        a.read_message(&m).unwrap();
        let m = a.write_message(&[]).unwrap();
        b.read_message(&m).unwrap();
        for hs in [&a, &b] {
            assert_eq!(hs.symmetric.ck, [0; 32]);
            assert_eq!(hs.symmetric.h, [0; 32]);
            assert!(hs.symmetric.cipher.is_none());
            for key in [
                &hs.ciphers.as_ref().unwrap().0.key,
                &hs.ciphers.as_ref().unwrap().1.key,
            ] {
                assert!(!format!("{hs:?}").contains(&format!("{key:?}")));
            }
            assert_eq!(*hs.config.static_key.private(), [0; 32]);
            assert!(hs.config.ephemeral.is_none());
            assert!(hs.config.psk.is_none());
        }
        let key = a.ciphers.as_ref().unwrap().0.key;
        let wrapped = crate::pairing::InviteMatch {
            id: [1; 16],
            index: 0,
            payload: Vec::new(),
            handshake: a,
        };
        assert!(!format!("{wrapped:?}").contains(&format!("{key:?}")));
    }

    #[test]
    fn symmetric_debug_redacts_material() {
        let mut state = Symmetric::new(b"test");
        state.ck = [42; 32];
        state.h = [43; 32];
        let debug = format!("{state:?}");
        assert!(!debug.contains(&format!("{:?}", state.ck)));
        assert!(!debug.contains(&format!("{:?}", state.h)));
    }

    #[test]
    fn nonce_exhaustion() {
        let mut cipher = Cipher::new([0; 32]);
        cipher.nonce = u64::MAX - 1;
        assert!(cipher.encrypt(b"").is_ok());
        assert_eq!(cipher.encrypt(b""), Err(NoiseError::Nonce));
    }
}
