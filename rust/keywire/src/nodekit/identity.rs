//! Identity creation and owner-only identity storage.

use super::store;
use crate::identity::{self, Domain, Keypair, NetworkId, Signer};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Mutex};
use zeroize::Zeroizing;

/// A device's static and signing keys and network identifier.
#[derive(Clone)]
pub struct Identity {
    /// The X25519 static key pair.
    pub keypair: Keypair,
    /// Network the device belongs to.
    pub network: NetworkId,
    seed: Zeroizing<[u8; 32]>,
}
impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("keypair", &self.keypair)
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}
impl Identity {
    /// Draws keys for a new genesis owner in the given domain.
    pub fn generate(domain: &Domain) -> Result<Self, identity::RandomError> {
        let keypair = Keypair::generate()?;
        let mut seed = Zeroizing::new([0; 32]);
        identity::random_fill(&mut *seed)?;
        let network = domain.network_id(&identity::signing_public_key(&seed));
        Ok(Self {
            keypair,
            network,
            seed,
        })
    }
    /// Builds an identity from its persisted private keys and network.
    pub fn from_private(noise: [u8; 32], seed: [u8; 32], network: NetworkId) -> Self {
        Self {
            keypair: Keypair::from_private(noise),
            network,
            seed: Zeroizing::new(seed),
        }
    }
    pub(super) fn seed(&self) -> &[u8; 32] {
        &self.seed
    }
    /// Returns a signer for this identity.
    pub fn signer(&self) -> Signer {
        Signer::from_seed(&self.seed)
    }
    /// Reports whether this identity began its network.
    pub fn genesis(&self, domain: &Domain) -> bool {
        self.network == domain.network_id(&self.signer().public())
    }
}
/// Identity storage failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Reading or replacing the file failed.
    #[error("identity storage: {0}")]
    Io(#[from] std::io::Error),
    /// The identity file is not in its canonical form.
    #[error("invalid identity file")]
    Invalid,
    /// An in-memory store's lock was poisoned.
    #[error("identity store lock poisoned")]
    Poisoned,
}
/// Identity persistence contract.
pub trait IdentityStore: Send + Sync + std::fmt::Debug {
    /// Reads the identity, if present.
    fn load(&self) -> Result<Option<Identity>, Error>;
    /// Atomically saves the identity.
    fn save(&self, identity: &Identity) -> Result<(), Error>;
}
#[derive(Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct JsonIdentity {
    version: u8,
    noise: String,
    signing: String,
    network: String,
}
/// Owner-readable atomic identity file.
#[derive(Debug, Clone)]
pub struct IdentityFile {
    path: PathBuf,
}
impl IdentityFile {
    /// Creates a store at a path without opening the file.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}
impl IdentityStore for IdentityFile {
    fn load(&self) -> Result<Option<Identity>, Error> {
        let Some(bytes) = store::read_limited(&self.path, 512)? else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(bytes);
        let json: JsonIdentity = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if json.version != 1
            || *Zeroizing::new(serde_json::to_vec(&json).map_err(|_| Error::Invalid)?) != *bytes
        {
            return Err(Error::Invalid);
        }
        let noise = identity::parse_hex(&json.noise).map_err(|_| Error::Invalid)?;
        let seed = identity::parse_hex(&json.signing).map_err(|_| Error::Invalid)?;
        let network = identity::parse_hex(&json.network).map_err(|_| Error::Invalid)?;
        Ok(Some(Identity::from_private(noise, seed, network)))
    }
    fn save(&self, id: &Identity) -> Result<(), Error> {
        let json = JsonIdentity {
            version: 1,
            noise: identity::key_to_hex(id.keypair.private()),
            signing: identity::key_to_hex(&id.seed),
            network: identity::key_to_hex(&id.network),
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&json).map_err(|_| Error::Invalid)?);
        store::write(&self.path, &bytes)?;
        Ok(())
    }
}
/// An in-memory identity store.
#[derive(Debug, Default)]
pub struct MemoryIdentity {
    identity: Mutex<Option<Identity>>,
}
impl IdentityStore for MemoryIdentity {
    fn load(&self) -> Result<Option<Identity>, Error> {
        Ok(self.identity.lock().map_err(|_| Error::Poisoned)?.clone())
    }
    fn save(&self, id: &Identity) -> Result<(), Error> {
        *self.identity.lock().map_err(|_| Error::Poisoned)? = Some(id.clone());
        Ok(())
    }
}
