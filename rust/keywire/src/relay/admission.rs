//! Stateless verification of credentials presented to a relay.

use crate::{
    guest::{self, Grantee},
    identity::{Domain, Key, NetworkId, NodeId},
    proto::v1::RelayHello,
    roster::{
        record,
        state::{MAX_CREDENTIALS, Rank, Role, State},
    },
};

/// An invalid or unauthorized relay hello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("relay credentials refused")]
pub struct Refused;

/// Owner information used to decide whether a registration may replace another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    /// Stable Node identifier.
    pub node: NodeId,
    /// Owner signing key.
    pub signing_key: Key,
    /// Ordering of the owner-add record.
    pub rank: Rank,
}

/// A verified relay session identity, before session and rate limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// A member or owner authenticated by its roster credentials.
    Device {
        /// Current roster role.
        role: Role,
        /// Admitted device name.
        name: String,
        /// Registration claim, if this owner has a nonconflicting Node ID.
        claim: Option<Claim>,
    },
    /// A guest authorized to reach exactly one Node.
    Guest {
        /// The guest Network or anonymous Noise key.
        grantee: Grantee,
        /// The Node named by the token.
        node: NodeId,
        /// The earlier expiry in Unix milliseconds, if any.
        expires_ms: Option<u64>,
    },
    /// A device authorized only to pair with the named Node.
    Pairing {
        /// The Node to which this session may forward.
        node: NodeId,
        /// Whether the Node should receive this as a knock.
        knock: bool,
    },
}

/// Verify the hello against the session's authenticated Noise key.
///
/// This checks credentials and token signatures but does not enforce live
/// registration, session counts, pairing rate limits, or expiry timers.
/// `now` is Unix milliseconds; `binding` is the Noise hash after message two.
pub fn verify(
    hello: &RelayHello,
    network: NetworkId,
    key: Key,
    binding: &[u8; 32],
    now: i64,
    domain: &Domain,
) -> Result<Admission, Refused> {
    if hello.records.len() > MAX_CREDENTIALS
        || hello
            .records
            .iter()
            .any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return Err(Refused);
    }
    if !hello.pair_node.is_empty() {
        if !hello.records.is_empty()
            || hello.guest.is_some()
            || hello.invite.is_some()
            || !hello.invite_signature.is_empty()
        {
            return Err(Refused);
        }
        let node = hello.pair_node.as_ref().try_into().map_err(|_| Refused)?;
        return Ok(Admission::Pairing {
            node,
            knock: hello.knock,
        });
    }
    if let Some(guest_hello) = &hello.guest {
        if !hello.records.is_empty() || hello.knock {
            return Err(Refused);
        }
        let (grantee, member_expiry) =
            guest::guest_identity(guest_hello, network, key, now, domain).map_err(|_| Refused)?;
        let wire = if let Some(share) = &guest_hello.share {
            if hello.invite.is_some() || !hello.invite_signature.is_empty() {
                return Err(Refused);
            }
            share
        } else {
            hello.invite.as_ref().ok_or(Refused)?
        };
        let token = guest::verify_wire_token(wire, network, now, domain).map_err(|_| Refused)?;
        if guest_hello.share.is_some() {
            if token.payload.kind != 2
                || token.payload.grantee.as_ref() != grantee.id
                || token.payload.anonymous != grantee.anonymous
            {
                return Err(Refused);
            }
        } else {
            let invite_key: [u8; 32] = token
                .payload
                .invite_key
                .as_ref()
                .try_into()
                .map_err(|_| Refused)?;
            let signature: [u8; 64] = hello
                .invite_signature
                .as_ref()
                .try_into()
                .map_err(|_| Refused)?;
            if token.payload.kind != 1
                || !guest::verify_invite_proof(
                    &invite_key,
                    &signature,
                    domain,
                    binding,
                    grantee,
                    true,
                )
            {
                return Err(Refused);
            }
        }
        let node = token
            .payload
            .node_id
            .as_ref()
            .try_into()
            .map_err(|_| Refused)?;
        let token_expiry = u64::try_from(token.payload.expires_ms)
            .ok()
            .filter(|v| *v != 0);
        let expires_ms = match (member_expiry, token_expiry) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        return Ok(Admission::Guest {
            grantee,
            node,
            expires_ms,
        });
    }
    if hello.invite.is_some() || !hello.invite_signature.is_empty() || hello.knock {
        return Err(Refused);
    }
    let mut roster = State::new(network, domain.as_str()).map_err(|_| Refused)?;
    let records: Vec<Vec<u8>> = hello.records.iter().map(|r| r.to_vec()).collect();
    let result = roster.apply(&records, now).map_err(|_| Refused)?;
    if result.results.iter().any(|r| !r.accepted) {
        return Err(Refused);
    }
    let (role, name) = roster.admit(&key, now).ok_or(Refused)?;
    if role == Role::Member
        && roster
            .members(now)
            .iter()
            .any(|m| m.noise_key == key && m.expires_ms <= now.max(0) as u64)
    {
        return Err(Refused);
    }
    let claim = if role == Role::Owner {
        roster
            .owners()
            .iter()
            .find(|o| o.noise_key == key && !o.conflict && o.node_id != [0; 16])
            .and_then(|o| {
                roster.owner_rank(&key).map(|(signing_key, rank)| Claim {
                    node: o.node_id,
                    signing_key,
                    rank,
                })
            })
    } else {
        None
    };
    Ok(Admission::Device {
        role,
        name: name.to_owned(),
        claim,
    })
}
