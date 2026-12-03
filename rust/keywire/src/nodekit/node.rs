//! Open or create an owner node and its roster.

use super::identity::{self, Identity, IdentityStore};
use crate::{
    identity::Domain,
    roster::{
        state::Role,
        store::{Grant, GrantKind, Roster, RosterStore},
    },
};
use std::sync::Arc;

/// Display information for a node or member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfInfo {
    /// Name in the roster.
    pub name: String,
    /// Application metadata, at most 256 bytes.
    pub meta: Vec<u8>,
}
impl SelfInfo {
    /// Validates the name and metadata limits.
    pub fn validate(&self) -> Result<(), Error> {
        if !crate::identity::valid_name(self.name.as_bytes()) || self.meta.len() > 256 {
            return Err(Error::SelfInfo);
        }
        Ok(())
    }
}
/// Node initialization failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Name or metadata is invalid.
    #[error("invalid node name or metadata")]
    SelfInfo,
    /// Identity storage failed.
    #[error(transparent)]
    Identity(#[from] identity::Error),
    /// Random key generation failed.
    #[error(transparent)]
    Random(#[from] crate::identity::RandomError),
    /// Opening or updating the roster failed.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
    /// Network application or domain is invalid.
    #[error("invalid network application or domain")]
    NetworkConfig,
    /// The roster does not admit the stored signing and Noise keys as an owner.
    #[error("identity is not an owner of its network")]
    NotOwner,
}
/// An owner identity and its synchronized roster.
#[derive(Debug)]
pub struct Node {
    /// Owner identity.
    pub identity: Identity,
    /// Roster shared with the network.
    pub roster: Arc<Roster>,
}
impl Node {
    /// Opens an owner, creating and saving a genesis owner if no identity exists.
    pub fn open(
        ids: &dyn IdentityStore,
        store: Arc<dyn RosterStore>,
        info: &SelfInfo,
        domain: &Domain,
        now_ms: i64,
    ) -> Result<Self, Error> {
        let kept = ids.load()?;
        let is_new = kept.is_none();
        let id = match kept {
            Some(id) => id,
            None => {
                info.validate()?;
                Identity::generate(domain)?
            }
        };
        let (roster, _) = Roster::open(id.network, domain.as_str(), store, now_ms)?;
        let node = Self {
            identity: id,
            roster: Arc::new(roster),
        };
        if node.is_owner(now_ms)? {
            return Ok(node);
        }
        if !node.identity.genesis(domain) || !node.roster.snapshot()?.records().is_empty() {
            return Err(Error::NotOwner);
        }
        let signer = node.identity.signer();
        let mut owner = Grant::new(GrantKind::OwnerAdd);
        owner.raw_signing = Some(signer.public());
        owner.noise = Some(node.identity.keypair.public().into());
        owner.name.clone_from(&info.name);
        node.roster.grant(&signer, &owner, now_ms)?;
        let mut own = Grant::new(GrantKind::Node);
        own.name.clone_from(&info.name);
        own.meta.clone_from(&info.meta);
        node.roster.grant(&signer, &own, now_ms)?;
        if !node.is_owner(now_ms)? {
            return Err(Error::NotOwner);
        }
        if is_new {
            ids.save(&node.identity)?;
        }
        Ok(node)
    }
    /// Builds a network configuration for this identity and roster.
    pub fn network_config(
        &self,
        app: &str,
        domain: &Domain,
        limits: crate::Limits,
    ) -> Result<crate::network::Config, Error> {
        network_config(&self.identity, self.roster.clone(), app, domain, limits)
    }
    /// Checks that the roster admits this identity as an owner with its signing key.
    pub fn is_owner(&self, now_ms: i64) -> Result<bool, Error> {
        let state = self.roster.snapshot()?;
        let noise = self.identity.keypair.public();
        Ok(state
            .admit(&noise, now_ms)
            .is_some_and(|(role, _)| role == Role::Owner)
            && state.owners().iter().any(|owner| {
                owner.noise_key == noise && owner.signing_key == self.identity.signer().public()
            }))
    }
}

pub(super) fn network_config(
    identity: &Identity,
    roster: Arc<Roster>,
    app: &str,
    domain: &Domain,
    limits: crate::Limits,
) -> Result<crate::network::Config, Error> {
    if !crate::identity::valid_app(app) || roster.snapshot()?.domain() != domain.as_str() {
        return Err(Error::NetworkConfig);
    }
    Ok(crate::network::Config {
        stun: Vec::new(),
        handshake: crate::connection::HandshakeConfig {
            app: app.to_owned(),
            network: identity.network,
            keypair: identity.keypair.clone(),
            features: crate::compress::negotiation::FEATURE_STREAM_ENCODING,
            timeout: limits.handshake_timeout,
            loopback: None,
        },
        host_secret: None,
        domain: domain.clone(),
        roster,
        limits,
        compression: crate::compress::negotiation::Mode::Auto,
        passive: false,
        extensions: Vec::new(),
    })
}
