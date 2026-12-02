//! Pairing codes and open invite validation.

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum number of simultaneously open invites.
pub const MAX_INVITES: usize = 8;

/// One open invite, identified locally by `id` and proved by `secret`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Invite {
    /// Nonzero local identifier.
    pub id: [u8; 16],
    /// The 32-byte pre-shared secret.
    pub secret: [u8; 32],
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// An invalid list of open invites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InviteError {
    /// No invites are open.
    #[error("no open invite")]
    Empty,
    /// More than eight invites were supplied.
    #[error("too many invites")]
    TooMany,
    /// An identifier is zero.
    #[error("zero invite ID")]
    ZeroId,
    /// An identifier or secret occurs more than once.
    #[error("repeated invite")]
    Duplicate,
}

/// Validate a snapshot of open invites before using it for a handshake.
pub fn validate_invites(invites: &[Invite]) -> Result<(), InviteError> {
    if invites.is_empty() {
        return Err(InviteError::Empty);
    }
    if invites.len() > MAX_INVITES {
        return Err(InviteError::TooMany);
    }
    for (i, invite) in invites.iter().enumerate() {
        if invite.id == [0; 16] {
            return Err(InviteError::ZeroId);
        }
        for previous in &invites[..i] {
            if invite.id == previous.id || invite.secret == previous.secret {
                return Err(InviteError::Duplicate);
            }
        }
    }
    Ok(())
}

/// Derive the six-digit, zero-padded code displayed for a handshake hash.
pub fn code(hash: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"keywire pairing code v1\0");
    digest.update(hash);
    let digest = digest.finalize();
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{value:06}")
}

use crate::noise::{Config, Handshake, Keypair, MAX_MESSAGE, NoiseError, NoisePattern};

/// Failure to initialize or match an invite handshake.
#[derive(Debug, thiserror::Error)]
pub enum TrialError {
    /// Invalid open invite snapshot.
    #[error(transparent)]
    Invites(#[from] InviteError),
    /// Noise operation failed.
    #[error(transparent)]
    Noise(#[from] NoiseError),
    /// The first pairing message carried a payload.
    #[error("pairing message one must be empty")]
    FirstPayload,
    /// Replaying a candidate did not reproduce the sent second message.
    #[error("invite replay produced a different second message")]
    Replay,
    /// No open invite authenticated the third message.
    #[error("pairing secret not proved")]
    NoMatch,
}

/// Responder's snapshot and replay state for an invite handshake.
#[derive(Debug)]
pub struct InviteTrial {
    invites: Vec<Invite>,
    prologue: Vec<u8>,
    static_key: Keypair,
    ephemeral: Keypair,
    message1: Vec<u8>,
    message2: Vec<u8>,
    binding: [u8; 32],
}
/// A successful invite trial, including its completed handshake.
#[derive(Debug)]
pub struct InviteMatch {
    /// Matched invite identifier.
    pub id: [u8; 16],
    /// Matched invite position in the original snapshot.
    pub index: usize,
    /// Authenticated payload of the third message.
    pub payload: Vec<u8>,
    /// Completed handshake, holding the transport ciphers.
    pub handshake: Handshake,
}
impl InviteTrial {
    /// Capture a validated list and answer message one using a fresh ephemeral key.
    pub fn new(
        invites: &[Invite],
        prologue: &[u8],
        static_key: Keypair,
        message1: &[u8],
    ) -> Result<Self, TrialError> {
        validate_invites(invites)?;
        if message1.len() > MAX_MESSAGE || prologue.len() > MAX_MESSAGE {
            return Err(NoiseError::TooLarge.into());
        }
        Self::with_ephemeral(
            invites,
            prologue,
            static_key,
            message1,
            Keypair::generate()?,
        )
    }
    /// Capture a validated list using an explicit ephemeral key for reproducible replay.
    pub fn with_ephemeral(
        invites: &[Invite],
        prologue: &[u8],
        static_key: Keypair,
        message1: &[u8],
        ephemeral: Keypair,
    ) -> Result<Self, TrialError> {
        validate_invites(invites)?;
        if message1.len() > MAX_MESSAGE || prologue.len() > MAX_MESSAGE {
            return Err(NoiseError::TooLarge.into());
        }
        let mut trial = Self {
            invites: invites.to_vec(),
            prologue: prologue.to_vec(),
            static_key,
            ephemeral,
            message1: message1.to_vec(),
            message2: Vec::new(),
            binding: [0; 32],
        };
        let (handshake, message2) = trial.start(trial.invites[0].secret)?;
        trial.binding = handshake.hash();
        trial.message2 = message2;
        Ok(trial)
    }
    fn start(&self, mut psk: [u8; 32]) -> Result<(Handshake, Vec<u8>), TrialError> {
        let config = Config {
            pattern: NoisePattern::XxPsk3,
            initiator: false,
            static_key: self.static_key.clone(),
            prologue: self.prologue.clone(),
            remote_static: None,
            psk: Some(psk),
            ephemeral: Some(self.ephemeral.clone()),
        };
        psk.zeroize();
        let mut hs = Handshake::new(config)?;
        if !hs.read_message(&self.message1)?.is_empty() {
            return Err(TrialError::FirstPayload);
        }
        let message = hs.write_message(&[])?;
        Ok((hs, message))
    }
    /// The responder's second handshake message.
    pub fn message2(&self) -> &[u8] {
        &self.message2
    }
    /// Channel binding after the second message.
    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }
    /// Try exactly eight candidates, using random padding, and retain the match.
    pub fn match_message(&self, message3: &[u8]) -> Result<InviteMatch, TrialError> {
        self.match_with_random(message3, |bytes| {
            getrandom::fill(bytes).map_err(|_| NoiseError::Random)
        })
    }
    /// Try exactly eight candidates, obtaining padding from a supplied random source.
    pub fn match_with_random(
        &self,
        message3: &[u8],
        mut random: impl FnMut(&mut [u8]) -> Result<(), NoiseError>,
    ) -> Result<InviteMatch, TrialError> {
        if message3.len() > MAX_MESSAGE {
            return Err(NoiseError::TooLarge.into());
        }
        let mut candidates = zeroize::Zeroizing::new([[0u8; 32]; MAX_INVITES]);
        for candidate in candidates.iter_mut() {
            random(candidate)?;
        }
        for (candidate, invite) in candidates.iter_mut().zip(&self.invites) {
            *candidate = invite.secret;
        }
        let mut winner = None;
        for (i, candidate) in candidates.iter().enumerate() {
            let (mut hs, replay) = self.start(*candidate)?;
            if !bool::from(subtle::ConstantTimeEq::ct_eq(
                replay.as_slice(),
                self.message2.as_slice(),
            )) {
                return Err(TrialError::Replay);
            }
            if let Ok(payload) = hs.read_message(message3)
                && i < self.invites.len()
                && winner.is_none()
            {
                winner = Some(InviteMatch {
                    id: self.invites[i].id,
                    index: i,
                    payload,
                    handshake: hs,
                });
            }
        }
        winner.ok_or(TrialError::NoMatch)
    }
}

/// Invalid pairing request or signing proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid pairing request")]
pub struct RequestError;

fn valid_signing_key(key: &[u8; 32]) -> bool {
    let mut y = *key;
    y[31] &= 0x7f;
    let mut prime = [0xff; 32];
    prime[0] = 0xed;
    prime[31] = 0x7f;
    if y.iter().rev().cmp(prime.iter().rev()) != std::cmp::Ordering::Less {
        return false;
    }
    const EIGHT: [u8; 32] = [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ];
    const OTHER: [u8; 32] = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    let mut one = [0; 32];
    one[0] = 1;
    let mut minus_one = prime;
    minus_one[0] = 0xec;
    y != [0; 32] && y != one && y != minus_one && y != EIGHT && y != OTHER
}
fn validate_request(request: &crate::proto::v1::PairRequest) -> Result<(), RequestError> {
    use unicode_general_category::{GeneralCategory, get_general_category};
    let name = &request.name;
    if name.is_empty()
        || name.len() > 64
        || name.trim() != name
        || name.chars().any(|ch| {
            matches!(
                get_general_category(ch),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            )
        })
        || request.data.len() > 1024
    {
        return Err(RequestError);
    }
    if request.signing_key.is_empty() {
        if !request.signing_proof.is_empty() || request.kind != 1 {
            return Err(RequestError);
        }
    } else {
        let key: &[u8; 32] = request
            .signing_key
            .as_ref()
            .try_into()
            .map_err(|_| RequestError)?;
        if !valid_signing_key(key)
            || request.signing_proof.len() != 64
            || !matches!(request.kind, 1 | 2)
        {
            return Err(RequestError);
        }
    }
    Ok(())
}
/// Strictly decode a pairing request and validate its name, kind and field limits.
pub fn decode_request(bytes: &[u8]) -> Result<crate::proto::v1::PairRequest, RequestError> {
    for (field, limit) in [(2, 64), (3, 32), (4, 1024), (5, 64)] {
        crate::noise::check_field::<crate::proto::v1::PairRequest>(bytes, field, 1, limit)
            .map_err(|_| RequestError)?;
    }
    let request = crate::noise::decode_payload(bytes).map_err(|_| RequestError)?;
    validate_request(&request)?;
    Ok(request)
}
/// Encode a validated pairing request.
pub fn encode_request(request: &crate::proto::v1::PairRequest) -> Result<Vec<u8>, RequestError> {
    validate_request(request)?;
    crate::noise::encode_payload(request).map_err(|_| RequestError)
}
fn proof_message(
    domain: &str,
    binding: &[u8; 32],
    noise_key: &[u8; 32],
) -> Result<Vec<u8>, RequestError> {
    if domain.is_empty() || domain.len() > 64 || !domain.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(RequestError);
    }
    let mut message = Vec::with_capacity(domain.len() + 16 + 64);
    message.extend_from_slice(domain.as_bytes());
    message.extend_from_slice(b" signing key v1\0");
    message.extend_from_slice(binding);
    message.extend_from_slice(noise_key);
    Ok(message)
}
/// Verify a request's proof against the second-message binding and peer key.
pub fn verify_request_proof(
    request: &crate::proto::v1::PairRequest,
    domain: &str,
    binding: &[u8; 32],
    noise_key: &[u8; 32],
) -> Result<(), RequestError> {
    validate_request(request)?;
    if request.signing_key.is_empty() {
        return Ok(());
    }
    let key: &[u8; 32] = request
        .signing_key
        .as_ref()
        .try_into()
        .map_err(|_| RequestError)?;
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| RequestError)?;
    let signature =
        ed25519_dalek::Signature::from_slice(&request.signing_proof).map_err(|_| RequestError)?;
    use ed25519_dalek::Verifier;
    verifying
        .verify(&proof_message(domain, binding, noise_key)?, &signature)
        .map_err(|_| RequestError)
}
/// Sign a request's proof with an Ed25519 seed matching its stated key.
pub fn sign_request_proof(
    request: &mut crate::proto::v1::PairRequest,
    seed: &[u8; 32],
    domain: &str,
    binding: &[u8; 32],
    noise_key: &[u8; 32],
) -> Result<(), RequestError> {
    use ed25519_dalek::Signer;
    let signing = ed25519_dalek::SigningKey::from_bytes(seed);
    if request.signing_key.as_ref() != signing.verifying_key().as_bytes() {
        return Err(RequestError);
    }
    let proof = signing.sign(&proof_message(domain, binding, noise_key)?);
    request.signing_proof = proof.to_bytes().to_vec().into();
    validate_request(request)
}

/// A pairing message or payload was invalid.
#[derive(Debug, thiserror::Error)]
pub enum PairMessageError {
    /// The Noise state rejected the message.
    #[error(transparent)]
    Noise(#[from] NoiseError),
    /// The pairing request or proof was invalid.
    #[error(transparent)]
    Request(#[from] RequestError),
    /// The pairing confirmation or its credentials were invalid.
    #[error(transparent)]
    Payload(#[from] crate::noise::PayloadError),
    /// The first or second pairing message carried a payload.
    #[error("unexpected pairing handshake payload")]
    UnexpectedPayload,
    /// The responder did not authenticate the expected static key.
    #[error("unexpected responder static key")]
    RemoteStatic,
}

/// Read a pairing or knock first message, which must have an empty payload.
pub fn read_first_message(
    handshake: &mut Handshake,
    message: &[u8],
) -> Result<(), PairMessageError> {
    if !handshake.read_message(message)?.is_empty() {
        return Err(PairMessageError::UnexpectedPayload);
    }
    Ok(())
}

/// Read a pairing or knock second message, requiring an empty payload and the expected responder key.
pub fn read_second_message(
    handshake: &mut Handshake,
    message: &[u8],
    expected_static: &[u8; 32],
) -> Result<(), PairMessageError> {
    if !handshake.read_message(message)?.is_empty() {
        return Err(PairMessageError::UnexpectedPayload);
    }
    if handshake.remote_static().as_ref() != Some(expected_static) {
        return Err(PairMessageError::RemoteStatic);
    }
    Ok(())
}

/// Read and validate the third message and its proof against the second-message binding.
pub fn read_request(
    handshake: &mut Handshake,
    message: &[u8],
    domain: &str,
) -> Result<crate::proto::v1::PairRequest, PairMessageError> {
    let binding = handshake.hash();
    let payload = handshake.read_message(message)?;
    let request = decode_request(&payload)?;
    let remote = handshake
        .remote_static()
        .ok_or(PairMessageError::RemoteStatic)?;
    verify_request_proof(&request, domain, &binding, &remote)?;
    Ok(request)
}

impl InviteMatch {
    /// Decode the authenticated request and verify its proof against the saved second-message binding.
    pub fn request(
        &self,
        binding: &[u8; 32],
        domain: &str,
    ) -> Result<crate::proto::v1::PairRequest, PairMessageError> {
        let request = decode_request(&self.payload)?;
        let remote = self
            .handshake
            .remote_static()
            .ok_or(PairMessageError::RemoteStatic)?;
        verify_request_proof(&request, domain, binding, &remote)?;
        Ok(request)
    }
}

/// The role requested by a pairing dialer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairKind {
    /// A member device.
    Device,
    /// An owner node.
    Node,
}

/// The dialer's identity and requested role, checked against a pairing grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedGrant {
    /// The dialer's authenticated Noise static key.
    pub noise_key: [u8; 32],
    /// Its requested role.
    pub kind: PairKind,
    /// The signing key it stated, or none when it stated no signing key.
    pub signing_key: Option<[u8; 32]>,
}

/// Verify a pairing grant against a fresh roster for the target network.
///
/// Implementations must accept every record into a fresh roster, then check
/// that the roster admits the expected Noise key in the stated role with
/// exactly the stated signing key. They must enforce roster limits and time.
pub trait PairingCredentialVerifier {
    /// Verify the credentials and expected grant, refusing on any mismatch.
    fn verify(
        &self,
        credentials: &[prost::bytes::Bytes],
        expected: &ExpectedGrant,
    ) -> Result<(), RequestError>;
}

/// Decode a pairing confirmation and verify its credentials and feature negotiation.
///
/// This runs after decrypting the confirmation with the responder's transport
/// cipher. The supplied verifier must check a fresh roster for the target network.
pub fn verify_confirmation<V: PairingCredentialVerifier>(
    payload: &[u8],
    stated_features: u64,
    expected: &ExpectedGrant,
    verifier: &V,
) -> Result<crate::proto::v1::PairAccepted, PairMessageError> {
    let accepted = crate::noise::decode_pair_accepted(payload, stated_features)?;
    verifier.verify(&accepted.credentials, expected)?;
    Ok(accepted)
}
