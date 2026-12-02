//! Domain-separated signed statements.
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Wire version of a statement.
pub const VERSION: u8 = 1;
/// Fixed header size, excluding the purpose length.
pub const HEADER_SIZE: usize = 97;
/// Smallest encoded statement.
pub const MIN_SIZE: usize = 99;
/// Maximum number of records in a signer proof.
pub const MAX_SIGNER_PROOF: usize = 16;
/// Maximum purpose length in bytes.
pub const MAX_PURPOSE: usize = 64;
/// Maximum data length in bytes.
pub const MAX_DATA: usize = 1024;
/// Maximum encoded statement length.
pub const MAX_SIZE: usize = 97 + 1 + MAX_PURPOSE + MAX_DATA;

/// A statement refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Invalid encoded size.
    #[error("statement: size")]
    Size,
    /// Unsupported version.
    #[error("statement: version")]
    Version,
    /// Invalid or unexpected purpose.
    #[error("statement: purpose")]
    Purpose,
    /// Data exceeds the limit.
    #[error("statement: data")]
    Data,
    /// Invalid signing key.
    #[error("statement: signer_key")]
    SignerKey,
    /// Invalid signature.
    #[error("statement: signature")]
    Signature,
    /// Invalid signer proof.
    #[error("statement: proof")]
    Proof,
    /// Signing key belongs to more than one device.
    #[error("statement: conflict")]
    Conflict,
    /// Signing key does not stand for an admitted device.
    #[error("statement: not_signer")]
    NotSigner,
    /// Invalid domain.
    #[error("statement: domain")]
    Domain,
}

/// A signed purpose and data in a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// Signer's Ed25519 public key.
    pub signer: [u8; 32],
    /// Application-selected purpose.
    pub purpose: String,
    /// Statement contents.
    pub data: Vec<u8>,
    /// Ed25519 signature.
    pub signature: [u8; 64],
}

/// Reports whether a purpose has the required form.
pub fn valid_purpose(purpose: &str) -> bool {
    !purpose.is_empty()
        && purpose.len() <= MAX_PURPOSE
        && purpose
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-_".contains(&c))
}

fn message(domain: &str, network: &[u8; 32], purpose: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
    if domain.is_empty() || domain.len() > 64 || !domain.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(Error::Domain);
    }
    let mut b = Vec::with_capacity(domain.len() + 15 + 32 + purpose.len() + data.len());
    b.extend_from_slice(domain.as_bytes());
    b.extend_from_slice(b" statement v1\0");
    b.push(1);
    b.extend_from_slice(network);
    b.push(purpose.len() as u8);
    b.extend_from_slice(purpose.as_bytes());
    b.extend_from_slice(data);
    Ok(b)
}

impl Statement {
    /// Signs a statement with an application domain (use `keywire` for the default).
    pub fn sign(
        key: &SigningKey,
        network: &[u8; 32],
        purpose: &str,
        data: &[u8],
        domain: &str,
    ) -> Result<Self, Error> {
        if !valid_purpose(purpose) {
            return Err(Error::Purpose);
        }
        if data.len() > MAX_DATA {
            return Err(Error::Data);
        }
        let signature = key
            .sign(&message(domain, network, purpose, data)?)
            .to_bytes();
        Ok(Self {
            signer: key.verifying_key().to_bytes(),
            purpose: purpose.to_owned(),
            data: data.to_vec(),
            signature,
        })
    }
    /// Parses the bounded wire representation without verifying its signature.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if !(MIN_SIZE..=MAX_SIZE).contains(&b.len()) {
            return Err(Error::Size);
        }
        if b[0] != 1 {
            return Err(Error::Version);
        }
        let n = usize::from(b[97]);
        if n == 0 || n > MAX_PURPOSE || n > b.len() - 98 {
            return Err(Error::Purpose);
        }
        let purpose = std::str::from_utf8(&b[98..98 + n]).map_err(|_| Error::Purpose)?;
        if !valid_purpose(purpose) {
            return Err(Error::Purpose);
        }
        if b.len() - 98 - n > MAX_DATA {
            return Err(Error::Data);
        }
        let mut signer = [0; 32];
        signer.copy_from_slice(&b[1..33]);
        let mut signature = [0; 64];
        signature.copy_from_slice(&b[33..97]);
        Ok(Self {
            signer,
            purpose: purpose.to_owned(),
            data: b[98 + n..].to_vec(),
            signature,
        })
    }
    /// Encodes the statement after checking its bounds.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if !valid_purpose(&self.purpose) {
            return Err(Error::Purpose);
        }
        if self.data.len() > MAX_DATA {
            return Err(Error::Data);
        }
        let mut b = Vec::with_capacity(98 + self.purpose.len() + self.data.len());
        b.push(1);
        b.extend_from_slice(&self.signer);
        b.extend_from_slice(&self.signature);
        b.push(self.purpose.len() as u8);
        b.extend_from_slice(self.purpose.as_bytes());
        b.extend_from_slice(&self.data);
        Ok(b)
    }
    /// Returns the SHA-256 identifier of the encoded statement.
    pub fn id(&self) -> Result<[u8; 32], Error> {
        Ok(Sha256::digest(self.to_bytes()?).into())
    }
    /// Checks the purpose and signature. This does not establish roster admission.
    pub fn check(&self, network: &[u8; 32], purpose: &str, domain: &str) -> Result<(), Error> {
        if !valid_purpose(&self.purpose) || self.purpose != purpose {
            return Err(Error::Purpose);
        }
        if self.data.len() > MAX_DATA {
            return Err(Error::Data);
        }
        if !crate::roster::record::valid_signing_key(&self.signer) {
            return Err(Error::SignerKey);
        }
        let key = VerifyingKey::from_bytes(&self.signer).map_err(|_| Error::Signature)?;
        key.verify(
            &message(domain, network, &self.purpose, &self.data)?,
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| Error::Signature)
    }
}
