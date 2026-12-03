//! Pure guest tokens, identity and revocation primitives.

use crate::identity::{self, Domain, Key, NetworkId, NodeId, Signer};
use crate::proto::{self, v1};
use crate::roster::{
    record,
    state::{MAX_CREDENTIALS, Role, State},
};
use prost::Message;

/// Guest roster tracking and admission decisions.
pub mod rosters;

/// Maximum token envelope size.
pub const MAX_ENVELOPE: usize = 8192;
/// Maximum encoded token size.
pub const MAX_TOKEN: usize = MAX_ENVELOPE + 16 * (1536 + 8) + 8;
/// Maximum grant size.
pub const MAX_GRANT: usize = 4096;
/// Maximum invite lifetime in milliseconds.
pub const MAX_INVITE_LIFETIME_MS: i64 = 86_400_000;
/// Maximum number of guest name proof records.
pub const MAX_NAME_RECORDS: usize = 4;
/// Maximum guest revocation or invite frame body size.
pub const MAX_FRAME: usize = 65536;

/// An invalid guest message, token, proof, or record set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A guest message, proof, identity, or token was refused.
    #[error("invalid guest data")]
    Invalid,
    /// A credential chain was missing, invalid, or refused by its roster.
    #[error("guest credentials refused")]
    Credentials,
}

/// A network or anonymous guest identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grantee {
    /// Network ID, or the anonymous guest's Noise key.
    pub id: [u8; 32],
    /// Whether the ID is a Noise key.
    pub anonymous: bool,
}

/// A verified token and the serving owner's Noise key.
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    /// Verified token payload.
    pub payload: v1::TokenPayload,
    /// Serving network.
    pub network: NetworkId,
    /// Serving owner's Noise key.
    pub node_key: Key,
}

fn message(domain: &Domain, network: &NetworkId, payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(domain.as_str().len() + 11 + 1 + 1 + 32 + payload.len());
    b.extend_from_slice(domain.as_str().as_bytes());
    b.extend_from_slice(identity::TOKEN_DOMAIN.as_bytes());
    b.extend_from_slice(&[0, 1]);
    b.extend_from_slice(network);
    b.extend_from_slice(payload);
    b
}

/// Parses and validates a canonical signed token payload.
pub fn decode_payload(bytes: &[u8]) -> Result<v1::TokenPayload, Error> {
    if bytes.len() > MAX_ENVELOPE - 97 {
        return Err(Error::Invalid);
    }
    let mut rest = bytes;
    let mut last = 0;
    while !rest.is_empty() {
        let (tag, n) = proto::varint(rest).ok_or(Error::Invalid)?;
        let field = tag >> 3;
        if !(1..=8).contains(&field) || field <= last {
            return Err(Error::Invalid);
        }
        last = field;
        rest = &rest[n..];
        if matches!(field, 1 | 3 | 8) {
            let (v, n) = proto::varint(rest).ok_or(Error::Invalid)?;
            if tag & 7 != 0
                || v == 0
                || v > i64::MAX as u64
                || field == 1 && v > 2
                || field == 8 && v != 1
            {
                return Err(Error::Invalid);
            }
            rest = &rest[n..];
        } else {
            if tag & 7 != 2 {
                return Err(Error::Invalid);
            }
            let (len, n) = proto::varint(rest).ok_or(Error::Invalid)?;
            let len = usize::try_from(len).map_err(|_| Error::Invalid)?;
            if len == 0 {
                return Err(Error::Invalid);
            }
            rest = rest
                .get(n.checked_add(len).ok_or(Error::Invalid)?..)
                .ok_or(Error::Invalid)?;
        }
    }
    let p: v1::TokenPayload = proto::decode(bytes).map_err(|_| Error::Invalid)?;
    if p.node_id.len() != 16
        || p.share_id.len() != 16
        || p.grant.is_empty()
        || p.grant.len() > MAX_GRANT
    {
        return Err(Error::Invalid);
    }
    match p.kind {
        1 if p.expires_ms > 0 && p.grantee.is_empty() && !p.anonymous => {
            let key: [u8; 32] = p
                .invite_key
                .as_ref()
                .try_into()
                .map_err(|_| Error::Invalid)?;
            if !identity::valid_signing_key(&key) {
                return Err(Error::Invalid);
            }
        }
        2 if p.invite_key.is_empty() && p.grantee.len() == 32 => (),
        _ => return Err(Error::Invalid),
    }
    Ok(p)
}

fn merge_credentials(
    network: NetworkId,
    domain: &Domain,
    records: &[Vec<u8>],
    now: i64,
) -> Result<State, Error> {
    if records.is_empty()
        || records.len() > MAX_CREDENTIALS
        || records.iter().any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return Err(Error::Credentials);
    }
    let mut state = State::new(network, domain.as_str()).map_err(|_| Error::Credentials)?;
    let result = state.apply(records, now).map_err(|_| Error::Credentials)?;
    if result.results.iter().any(|r| !r.accepted) {
        return Err(Error::Credentials);
    }
    Ok(state)
}

/// Verifies a bounded encoded token, its signature, expiration and owner chain.
pub fn verify_token(
    bytes: &[u8],
    network: NetworkId,
    now: i64,
    domain: &Domain,
) -> Result<Token, Error> {
    if bytes.len() > MAX_TOKEN {
        return Err(Error::Invalid);
    }
    // Count chains before the protobuf decoder allocates repeated values.
    check_fields(bytes, 2, MAX_CREDENTIALS)?;
    check_token_sizes(bytes)?;
    let wire: v1::Token = proto::decode(bytes).map_err(|_| Error::Invalid)?;
    verify_wire_token(&wire, network, now, domain)
}

/// Verifies an already decoded token and its owner chain.
pub fn verify_wire_token(
    wire: &v1::Token,
    network: NetworkId,
    now: i64,
    domain: &Domain,
) -> Result<Token, Error> {
    let env = &wire.envelope;
    if !(98..=MAX_ENVELOPE).contains(&env.len())
        || env[0] != 1
        || wire.chain.len() > MAX_CREDENTIALS
        || wire
            .chain
            .iter()
            .any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return Err(Error::Invalid);
    }
    let signer: [u8; 32] = env[1..33].try_into().map_err(|_| Error::Invalid)?;
    let signature: [u8; 64] = env[33..97].try_into().map_err(|_| Error::Invalid)?;
    if !identity::verify_signature(&signer, &message(domain, &network, &env[97..]), &signature) {
        return Err(Error::Invalid);
    }
    let payload = decode_payload(&env[97..])?;
    if payload.expires_ms != 0 && payload.expires_ms <= now
        || payload.kind == 1
            && payload.expires_ms > now.saturating_add(MAX_INVITE_LIFETIME_MS + 300_000)
    {
        return Err(Error::Invalid);
    }
    let chain: Vec<Vec<u8>> = wire.chain.iter().map(|r| r.to_vec()).collect();
    let state = merge_credentials(network, domain, &chain, now)?;
    let owner = state
        .owners()
        .iter()
        .find(|o| o.signing_key == signer && !o.conflict && o.node_id.as_slice() == payload.node_id)
        .ok_or(Error::Invalid)?;
    Ok(Token {
        payload,
        network,
        node_key: owner.noise_key,
    })
}

/// Signs a payload with an owner's credentials, verifying the serving Noise key and result.
pub fn sign_token(
    payload: &v1::TokenPayload,
    network: NetworkId,
    now: i64,
    domain: &Domain,
    signer: &Signer,
    chain: &[Vec<u8>],
    node_key: Key,
) -> Result<Vec<u8>, Error> {
    if payload.kind == 1
        && (payload.expires_ms <= now
            || payload.expires_ms > now.saturating_add(MAX_INVITE_LIFETIME_MS))
        || payload.kind == 2 && payload.expires_ms != 0 && payload.expires_ms <= now
    {
        return Err(Error::Invalid);
    }
    if payload.encoded_len() > MAX_ENVELOPE - 97
        || chain.len() > MAX_CREDENTIALS
        || chain.iter().any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return Err(Error::Invalid);
    }
    let p = payload.encode_to_vec();
    decode_payload(&p)?;
    let mut envelope = Vec::with_capacity(97 + p.len());
    envelope.push(1);
    envelope.extend_from_slice(&signer.public());
    envelope.extend_from_slice(&signer.sign(&message(domain, &network, &p)));
    envelope.extend_from_slice(&p);
    let wire = v1::Token {
        envelope: envelope.into(),
        chain: chain.iter().map(|r| r.clone().into()).collect(),
    };
    if verify_wire_token(&wire, network, now, domain)?.node_key != node_key {
        return Err(Error::Invalid);
    }
    Ok(wire.encode_to_vec())
}

// Checks repeated field count before decoding; malformed encodings are rejected by proto::decode.
fn check_fields(mut b: &[u8], repeated: u64, max: usize) -> Result<(), Error> {
    let mut count = 0;
    while !b.is_empty() {
        let (tag, n) = proto::varint(b).ok_or(Error::Invalid)?;
        b = &b[n..];
        if tag >> 3 == repeated {
            count += 1;
            if count > max {
                return Err(Error::Invalid);
            }
        }
        let n = match tag & 7 {
            0 => proto::varint(b).ok_or(Error::Invalid)?.1,
            1 => 8,
            2 => {
                let (len, n) = proto::varint(b).ok_or(Error::Invalid)?;
                n.checked_add(usize::try_from(len).map_err(|_| Error::Invalid)?)
                    .ok_or(Error::Invalid)?
            }
            5 => 4,
            _ => return Err(Error::Invalid),
        };
        b = b.get(n..).ok_or(Error::Invalid)?;
    }
    Ok(())
}

fn check_token_sizes(bytes: &[u8]) -> Result<(), Error> {
    visit_bytes(bytes, &mut |field, value| {
        if field == 1 && value.len() > MAX_ENVELOPE
            || field == 2 && value.len() > record::MAX_ENVELOPE_SIZE
        {
            return Err(Error::Invalid);
        }
        Ok(())
    })
}

fn visit_bytes<F>(mut bytes: &[u8], visit: &mut F) -> Result<(), Error>
where
    F: FnMut(u64, &[u8]) -> Result<(), Error>,
{
    while !bytes.is_empty() {
        let (tag, n) = proto::varint(bytes).ok_or(Error::Invalid)?;
        bytes = &bytes[n..];
        let n = match tag & 7 {
            0 => proto::varint(bytes).ok_or(Error::Invalid)?.1,
            1 => 8,
            2 => {
                let (len, n) = proto::varint(bytes).ok_or(Error::Invalid)?;
                let end = n
                    .checked_add(usize::try_from(len).map_err(|_| Error::Invalid)?)
                    .ok_or(Error::Invalid)?;
                visit(tag >> 3, bytes.get(n..end).ok_or(Error::Invalid)?)?;
                end
            }
            5 => 4,
            _ => return Err(Error::Invalid),
        };
        bytes = bytes.get(n..).ok_or(Error::Invalid)?;
    }
    Ok(())
}

/// Validates a guest identity and returns its grantee and optional membership expiry.
pub fn guest_identity(
    hello: &v1::GuestHello,
    serving: NetworkId,
    key: Key,
    now: i64,
    domain: &Domain,
) -> Result<(Grantee, Option<u64>), Error> {
    if hello.network.is_empty() {
        if !hello.records.is_empty() {
            return Err(Error::Invalid);
        }
        return Ok((
            Grantee {
                id: key,
                anonymous: true,
            },
            None,
        ));
    }
    let network: NetworkId = hello
        .network
        .as_ref()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    if network == serving
        || hello.records.len() > MAX_CREDENTIALS
        || hello
            .records
            .iter()
            .any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return Err(Error::Invalid);
    }
    let records: Vec<Vec<u8>> = hello.records.iter().map(|r| r.to_vec()).collect();
    let state = merge_credentials(network, domain, &records, now)?;
    if !matches!(state.admit(&key, now), Some((Role::Member, _))) {
        return Err(Error::Invalid);
    }
    let expires = state
        .members(now)
        .iter()
        .find(|m| m.noise_key == key && m.expires_ms > now.max(0) as u64)
        .ok_or(Error::Invalid)?
        .expires_ms;
    Ok((
        Grantee {
            id: network,
            anonymous: false,
        },
        Some(expires),
    ))
}

pub(crate) fn guest_device_name(
    grantee: Grantee,
    credentials: &[Vec<u8>],
    key: Key,
    now: i64,
    domain: &Domain,
) -> Result<String, Error> {
    if grantee.anonymous {
        return Ok(String::new());
    }
    let state = merge_credentials(grantee.id, domain, credentials, now)?;
    match state.admit(&key, now) {
        Some((Role::Member, name)) => Ok(name.to_owned()),
        _ => Err(Error::Credentials),
    }
}

/// Checks the bounds on a guest name proof.
pub fn valid_name_records(grantee: Grantee, records: &[Vec<u8>]) -> bool {
    records.is_empty()
        || !grantee.anonymous
            && records.len() <= MAX_NAME_RECORDS
            && records
                .iter()
                .all(|r| (98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
}

/// Decodes a guest hello, bounding credentials before allocation.
pub fn decode_hello(bytes: &[u8]) -> Result<v1::GuestHello, Error> {
    if bytes.len() > MAX_FRAME {
        return Err(Error::Invalid);
    }
    check_fields(bytes, 2, MAX_CREDENTIALS)?;
    visit_bytes(bytes, &mut |field, value| {
        if field == 1 && value.len() > 32 || field == 2 && value.len() > record::MAX_ENVELOPE_SIZE {
            return Err(Error::Invalid);
        }
        Ok(())
    })?;
    check_nested_token(bytes)?;
    proto::decode(bytes).map_err(|_| Error::Invalid)
}

fn check_nested_token(mut b: &[u8]) -> Result<(), Error> {
    while !b.is_empty() {
        let (tag, n) = proto::varint(b).ok_or(Error::Invalid)?;
        b = &b[n..];
        let n = match tag & 7 {
            0 => proto::varint(b).ok_or(Error::Invalid)?.1,
            1 => 8,
            2 => {
                let (len, n) = proto::varint(b).ok_or(Error::Invalid)?;
                let len = usize::try_from(len).map_err(|_| Error::Invalid)?;
                let end = n.checked_add(len).ok_or(Error::Invalid)?;
                if tag >> 3 == 3 {
                    let token = b.get(n..end).ok_or(Error::Invalid)?;
                    if token.len() > MAX_TOKEN {
                        return Err(Error::Invalid);
                    }
                    check_fields(token, 2, MAX_CREDENTIALS)?;
                    check_token_sizes(token)?;
                }
                end
            }
            5 => 4,
            _ => return Err(Error::Invalid),
        };
        b = b.get(n..).ok_or(Error::Invalid)?;
    }
    Ok(())
}

/// Checks the guest identity and any share against the serving node.
pub fn admit_hello(
    hello: &v1::GuestHello,
    serving: NetworkId,
    node: NodeId,
    key: Key,
    now: i64,
    domain: &Domain,
    anonymous_only: bool,
) -> Result<(Grantee, Option<Token>), Error> {
    if anonymous_only && !hello.network.is_empty() {
        return Err(Error::Invalid);
    }
    let (grantee, _) = guest_identity(hello, serving, key, now, domain)?;
    let token = if let Some(share) = &hello.share {
        let token = verify_wire_token(share, serving, now, domain)?;
        if token.payload.kind != 2
            || token.payload.node_id.as_ref() != node
            || token.payload.grantee.as_ref() != grantee.id
            || token.payload.anonymous != grantee.anonymous
        {
            return Err(Error::Invalid);
        }
        Some(token)
    } else {
        None
    };
    Ok((grantee, token))
}

/// Signs a handshake-bound invite redemption proof.
pub fn sign_invite_proof(
    signer: &Signer,
    domain: &Domain,
    binding: &[u8; 32],
    grantee: Grantee,
    relay: bool,
) -> [u8; 64] {
    signer.sign(&invite_message(domain, binding, &grantee.id, relay))
}

/// Verifies a handshake-bound invite redemption proof.
pub fn verify_invite_proof(
    key: &[u8; 32],
    signature: &[u8; 64],
    domain: &Domain,
    binding: &[u8; 32],
    grantee: Grantee,
    relay: bool,
) -> bool {
    identity::verify_signature(
        key,
        &invite_message(domain, binding, &grantee.id, relay),
        signature,
    )
}

fn invite_message(domain: &Domain, binding: &[u8; 32], id: &[u8; 32], relay: bool) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain.as_str().len() + 18 + 65);
    message.extend_from_slice(domain.as_str().as_bytes());
    message.extend_from_slice(
        if relay {
            identity::INVITE_RELAY_DOMAIN
        } else {
            identity::INVITE_DOMAIN
        }
        .as_bytes(),
    );
    message.push(0);
    message.extend_from_slice(binding);
    message.extend_from_slice(id);
    message
}

/// Decodes a length-prefixed invite message in closed form.
pub fn decode_invite_frame<M: Message + prost::Name + Default>(
    input: &[u8],
) -> Result<(M, usize), Error> {
    let body = frame_body(input, true)?;
    let closed = proto::Closed {
        most: &invite_field_limit,
    };
    Ok((
        closed.decode(body).map_err(|_| Error::Invalid)?,
        body.len() + 4,
    ))
}

fn invite_field_limit(field: &prost_reflect::FieldDescriptor) -> usize {
    match field.name() {
        "name_records" => MAX_NAME_RECORDS,
        "chain" => MAX_CREDENTIALS,
        _ => 0,
    }
}

/// Decodes an invite request, rejecting excessive repeated fields before
/// allocating the decoded message or its name records.
pub fn decode_invite_accept_frame(input: &[u8]) -> Result<(v1::InviteAccept, usize), Error> {
    static DESCRIPTOR: std::sync::LazyLock<Option<prost_reflect::MessageDescriptor>> =
        std::sync::LazyLock::new(|| proto::descriptor("keywire.v1.InviteAccept"));
    let body = frame_body(input, true)?;
    let closed = proto::Closed {
        most: &invite_field_limit,
    };
    closed
        .check(body, DESCRIPTOR.as_ref().ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    Ok((
        closed.decode(body).map_err(|_| Error::Invalid)?,
        body.len() + 4,
    ))
}

/// Encodes a bounded length-prefixed invite or revocation message.
pub fn encode_frame<M: Message>(message: &M) -> Result<Vec<u8>, Error> {
    let n = message.encoded_len();
    if n > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let mut out = Vec::with_capacity(n + 4);
    out.extend_from_slice(&(n as u32).to_be_bytes());
    message.encode(&mut out).map_err(|_| Error::Invalid)?;
    Ok(out)
}

fn frame_body(input: &[u8], empty: bool) -> Result<&[u8], Error> {
    let header: [u8; 4] = input
        .get(..4)
        .ok_or(Error::Invalid)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let n = u32::from_be_bytes(header) as usize;
    if n > MAX_FRAME || !empty && n == 0 {
        return Err(Error::Invalid);
    }
    input.get(4..4 + n).ok_or(Error::Invalid)
}

/// Decodes one length-prefixed revocation batch, checking bounds before allocation.
pub fn decode_revocations(input: &[u8]) -> Result<(Vec<Vec<u8>>, usize), Error> {
    let body = frame_body(input, false)?;
    visit_bytes(body, &mut |field, value| {
        if field == 1 && !(98..=record::MAX_ENVELOPE_SIZE).contains(&value.len()) {
            return Err(Error::Invalid);
        }
        Ok(())
    })?;
    let closed = proto::Closed { most: &|_| 512 };
    let batch: v1::GuestRevocations = closed.decode(body).map_err(|_| Error::Invalid)?;
    if batch.records.is_empty()
        || batch
            .records
            .iter()
            .any(|r| !(98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
    {
        return Err(Error::Invalid);
    }
    Ok((
        batch.records.into_iter().map(|r| r.to_vec()).collect(),
        body.len() + 4,
    ))
}

/// Splits a bounded roster's revocations into wire-sized frames in order.
pub fn revocation_frames(records: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, Error> {
    if records.len() > crate::roster::state::MAX_RECORDS
        || records
            .iter()
            .any(|r| !(98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
    {
        return Err(Error::Invalid);
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < records.len() {
        let mut end = start;
        let mut size = 0;
        while end < records.len() && end - start < 512 {
            let n = 1 + prost::length_delimiter_len(records[end].len()) + records[end].len();
            if size + n > MAX_FRAME {
                break;
            }
            size += n;
            end += 1;
        }
        if end == start {
            return Err(Error::Invalid);
        }
        let batch = v1::GuestRevocations {
            records: records[start..end]
                .iter()
                .map(|r| r.clone().into())
                .collect(),
        };
        out.push(encode_frame(&batch)?);
        start = end;
    }
    Ok(out)
}

/// Merges one revocation batch atomically, returning a candidate roster.
pub fn merge_revocations(
    state: &State,
    records: &[Vec<u8>],
    now: i64,
) -> Result<(State, bool), Error> {
    if records.is_empty()
        || records.len() > 512
        || records
            .iter()
            .any(|r| !(98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
    {
        return Err(Error::Invalid);
    }
    let mut candidate = state.clone();
    let result = candidate
        .apply_revocations(records, now)
        .map_err(|_| Error::Invalid)?;
    if result.results.iter().any(|r| !r.accepted) {
        return Err(Error::Invalid);
    }
    Ok((candidate, result.changed))
}

/// Verifies a network name proof alongside a guest's credentials.
pub fn proven_name(
    network: NetworkId,
    credentials: &[Vec<u8>],
    records: &[Vec<u8>],
    now: i64,
    domain: &Domain,
) -> Result<String, Error> {
    if credentials.is_empty()
        || credentials.len() > MAX_CREDENTIALS
        || !valid_name_records(
            Grantee {
                id: network,
                anonymous: false,
            },
            records,
        )
    {
        return Err(Error::Invalid);
    }
    if credentials
        .iter()
        .any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return Err(Error::Invalid);
    }
    let mut state = State::new(network, domain.as_str()).map_err(|_| Error::Invalid)?;
    let mut all = Vec::with_capacity(credentials.len() + records.len());
    all.extend_from_slice(credentials);
    all.extend_from_slice(records);
    let result = state.apply(&all, now).map_err(|_| Error::Invalid)?;
    if result.results.iter().any(|r| !r.accepted) {
        return Err(Error::Invalid);
    }
    state
        .network_name()
        .map(str::to_owned)
        .ok_or(Error::Invalid)
}

/// Largest permitted configured number of tracked guest networks.
pub const MAX_GUEST_NETWORKS: usize = 1 << 20;
/// Default number of tracked guest networks.
pub const DEFAULT_GUEST_NETWORKS: usize = 64;

/// Errors from a guest roster store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The network is not tracked in the store.
    #[error("guest roster missing")]
    Missing,
    /// A store capacity or record bound was exceeded.
    #[error("guest roster store limit")]
    Limit,
    /// The underlying store failed.
    #[error("guest roster store failure: {0}")]
    Failure(String),
}

/// Persistent storage of retained guest revocation records.
pub trait GuestRosterStore: Send + Sync + std::fmt::Debug {
    /// Lists the networks in the store.
    fn networks(&self) -> Result<Vec<NetworkId>, StoreError>;
    /// Loads a tracked network, failing if it is missing.
    fn load(&self, network: NetworkId) -> Result<Vec<Vec<u8>>, StoreError>;
    /// Atomically replaces records and tracks the network.
    fn save(&self, network: NetworkId, records: &[Vec<u8>]) -> Result<(), StoreError>;
    /// Loads a tracked network while preserving null entries when supported.
    fn load_optional_records(
        &self,
        network: NetworkId,
    ) -> Result<crate::roster::store::StoredRecords, StoreError> {
        Ok(self.load(network)?.into_iter().map(Some).collect())
    }
    /// Saves a tracked network while preserving null entries when supported.
    ///
    /// The default refuses null entries because the basic interface cannot
    /// represent them.
    fn save_optional_records(
        &self,
        network: NetworkId,
        records: &[Option<Vec<u8>>],
    ) -> Result<(), StoreError> {
        if records.len() > crate::roster::state::MAX_RECORDS
            || records.iter().any(|record| {
                record
                    .as_ref()
                    .is_none_or(|record| record.len() > record::MAX_ENVELOPE_SIZE)
            })
        {
            return Err(StoreError::Limit);
        }
        let records: Vec<_> = records.iter().flatten().cloned().collect();
        self.save(network, &records)
    }
    /// Deletes a network, including if it is already absent.
    fn delete(&self, network: NetworkId) -> Result<(), StoreError>;
}

/// Bounded in-memory guest roster storage.
#[derive(Debug)]
pub struct MemoryGuestRosterStore {
    limit: usize,
    records: std::sync::Mutex<
        std::collections::BTreeMap<NetworkId, crate::roster::store::StoredRecords>,
    >,
}
impl MemoryGuestRosterStore {
    /// Creates an empty store with a fixed network capacity.
    pub fn new(limit: usize) -> Result<Self, StoreError> {
        if limit == 0 || limit > MAX_GUEST_NETWORKS {
            return Err(StoreError::Limit);
        }
        Ok(Self {
            limit,
            records: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        })
    }
}
impl GuestRosterStore for MemoryGuestRosterStore {
    fn networks(&self) -> Result<Vec<NetworkId>, StoreError> {
        Ok(self
            .records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))?
            .keys()
            .copied()
            .collect())
    }
    fn load(&self, network: NetworkId) -> Result<Vec<Vec<u8>>, StoreError> {
        Ok(self
            .load_optional_records(network)?
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect())
    }
    fn load_optional_records(
        &self,
        network: NetworkId,
    ) -> Result<crate::roster::store::StoredRecords, StoreError> {
        self.records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))?
            .get(&network)
            .cloned()
            .ok_or(StoreError::Missing)
    }
    fn save(&self, network: NetworkId, records: &[Vec<u8>]) -> Result<(), StoreError> {
        if records.len() > crate::roster::state::MAX_RECORDS
            || records
                .iter()
                .any(|record| record.len() > record::MAX_ENVELOPE_SIZE)
        {
            return Err(StoreError::Limit);
        }
        let mut map = self
            .records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))?;
        if !map.contains_key(&network) && map.len() >= self.limit {
            return Err(StoreError::Limit);
        }
        map.insert(network, records.iter().cloned().map(Some).collect());
        Ok(())
    }
    fn save_optional_records(
        &self,
        network: NetworkId,
        records: &[Option<Vec<u8>>],
    ) -> Result<(), StoreError> {
        if records.len() > crate::roster::state::MAX_RECORDS
            || records
                .iter()
                .flatten()
                .any(|record| record.len() > record::MAX_ENVELOPE_SIZE)
        {
            return Err(StoreError::Limit);
        }
        let mut map = self
            .records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))?;
        if !map.contains_key(&network) && map.len() >= self.limit {
            return Err(StoreError::Limit);
        }
        map.insert(network, records.to_vec());
        Ok(())
    }
    fn delete(&self, network: NetworkId) -> Result<(), StoreError> {
        self.records
            .lock()
            .map_err(|_| StoreError::Failure("lock poisoned".into()))?
            .remove(&network);
        Ok(())
    }
}

/// Maximum application data carried in an invite redemption.
pub const MAX_INVITE_DATA: usize = 1024;

/// Context needed to verify an invite redemption.
#[derive(Debug)]
pub struct InviteContext<'a> {
    /// Serving network.
    pub serving: NetworkId,
    /// Serving node.
    pub node: NodeId,
    /// Authenticated guest.
    pub grantee: Grantee,
    /// Guest credentials, empty for anonymous guests.
    pub credentials: &'a [Vec<u8>],
    /// Noise handshake hash.
    pub binding: &'a [u8; 32],
    /// Current Unix time in milliseconds.
    pub now: i64,
    /// Serving network signature domain.
    pub domain: &'a Domain,
}

/// Validates an invite request's token, binding, data and optional name proof.
/// The application must still decide whether to redeem the invite.
pub fn validate_invite(
    request: &v1::InviteAccept,
    context: &InviteContext<'_>,
) -> Result<(Token, Option<String>), Error> {
    let InviteContext {
        serving,
        node,
        grantee,
        credentials,
        binding,
        now,
        domain,
    } = *context;
    if request.data.len() > MAX_INVITE_DATA
        || request.name_records.len() > MAX_NAME_RECORDS
        || request
            .name_records
            .iter()
            .any(|r| !(98..=record::MAX_ENVELOPE_SIZE).contains(&r.len()))
    {
        return Err(Error::Invalid);
    }
    let token = verify_wire_token(
        request.invite.as_ref().ok_or(Error::Invalid)?,
        serving,
        now,
        domain,
    )?;
    let key: [u8; 32] = token
        .payload
        .invite_key
        .as_ref()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let signature: [u8; 64] = request
        .signature
        .as_ref()
        .try_into()
        .map_err(|_| Error::Invalid)?;
    if token.payload.kind != 1
        || token.payload.node_id.as_ref() != node
        || !verify_invite_proof(&key, &signature, domain, binding, grantee, false)
    {
        return Err(Error::Invalid);
    }
    let name = if request.name_records.is_empty() {
        None
    } else {
        if grantee.anonymous {
            return Err(Error::Invalid);
        }
        let records: Vec<Vec<u8>> = request.name_records.iter().map(|r| r.to_vec()).collect();
        Some(proven_name(grantee.id, credentials, &records, now, domain)?)
    };
    Ok((token, name))
}

/// Checks that a redemption result is the share promised by an invite.
pub fn validate_redeemed_share(
    share: &[u8],
    invite: &Token,
    node: NodeId,
    grantee: Grantee,
    now: i64,
    domain: &Domain,
) -> Result<Token, Error> {
    let token = verify_token(share, invite.network, now, domain)?;
    if invite.payload.kind != 1
        || invite.payload.node_id.as_ref() != node
        || token.node_key != invite.node_key
        || token.payload.kind != 2
        || token.payload.node_id.as_ref() != node
        || token.payload.grantee.as_ref() != grantee.id
        || token.payload.anonymous != grantee.anonymous
        || token.payload.share_id != invite.payload.share_id
    {
        return Err(Error::Invalid);
    }
    Ok(token)
}

/// Judges credentials against a copy of a stored guest revocation roster.
pub fn roster_admits(state: &State, credentials: &[Vec<u8>], key: Key, now: i64) -> bool {
    if credentials.is_empty()
        || credentials.len() > MAX_CREDENTIALS
        || credentials
            .iter()
            .any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    {
        return false;
    }
    let mut copy = state.clone();
    let Ok(result) = copy.apply(credentials, now) else {
        return false;
    };
    result.results.iter().all(|r| r.accepted)
        && matches!(copy.admit(&key, now), Some((Role::Member, _)))
        && copy
            .members(now)
            .iter()
            .any(|m| m.noise_key == key && m.expires_ms > now.max(0) as u64)
}

/// Caller-selected guest concurrency and tracking limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Simultaneous guest handshakes.
    pub handshakes: usize,
    /// Simultaneous guest connections and invite redemptions.
    pub connections: usize,
    /// Simultaneous connections of a grantee.
    pub per_grantee: usize,
    /// Tracked guest networks.
    pub networks: usize,
    /// Time available for invite redemption.
    pub invite_timeout: std::time::Duration,
    /// Time available for one revocation push.
    pub revocation_timeout: std::time::Duration,
    /// Delay after roster changes before a revocation push.
    pub revocation_debounce: std::time::Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            handshakes: 16,
            connections: 64,
            per_grantee: 8,
            networks: DEFAULT_GUEST_NETWORKS,
            invite_timeout: INVITE_TIMEOUT,
            revocation_timeout: REVOCATION_TIMEOUT,
            revocation_debounce: REVOCATION_DEBOUNCE,
        }
    }
}
impl Limits {
    /// Applies Go's defaults to zero values and validates the network maximum.
    pub fn normalized(self) -> Result<Self, Error> {
        let defaults = Self::default();
        let limits = Self {
            handshakes: if self.handshakes == 0 {
                defaults.handshakes
            } else {
                self.handshakes
            },
            connections: if self.connections == 0 {
                defaults.connections
            } else {
                self.connections
            },
            per_grantee: if self.per_grantee == 0 {
                defaults.per_grantee
            } else {
                self.per_grantee
            },
            networks: if self.networks == 0 {
                defaults.networks
            } else {
                self.networks
            },
            invite_timeout: if self.invite_timeout.is_zero() {
                defaults.invite_timeout
            } else {
                self.invite_timeout
            },
            revocation_timeout: if self.revocation_timeout.is_zero() {
                defaults.revocation_timeout
            } else {
                self.revocation_timeout
            },
            revocation_debounce: if self.revocation_debounce.is_zero() {
                defaults.revocation_debounce
            } else {
                self.revocation_debounce
            },
        };
        if limits.networks > MAX_GUEST_NETWORKS {
            return Err(Error::Invalid);
        }
        Ok(limits)
    }
}

/// Checks the guest-serving, store and error-hook configuration combination.
pub fn validate_config(
    guests: bool,
    anonymous_only: bool,
    store: bool,
    error_hook: bool,
) -> Result<(), Error> {
    if !guests && (store || anonymous_only)
        || guests && !anonymous_only && !store
        || anonymous_only && store
        || error_hook && !store
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// Finds the non-conflicting owner node for a serving Noise key.
pub fn serving_node(state: &State, key: &Key) -> Result<NodeId, Error> {
    state
        .owners()
        .iter()
        .find(|o| &o.noise_key == key && !o.conflict)
        .map(|o| o.node_id)
        .ok_or(Error::Invalid)
}

/// Constructs the accepting reply, or the sole reply sent for a refusal.
pub fn guest_reply(local_features: u64, remote_features: u64, share_ended: bool) -> v1::GuestReply {
    v1::GuestReply {
        share_ended,
        features: if share_ended || remote_features == 0 {
            0
        } else {
            local_features
        },
    }
}

/// Reports whether two guests count together against the per-grantee limit.
pub fn same_guest(
    a: Grantee,
    a_share: Option<[u8; 16]>,
    b: Grantee,
    b_share: Option<[u8; 16]>,
) -> bool {
    (a.anonymous
        && b.anonymous
        && a_share.unwrap_or_default() == [0; 16]
        && b_share.unwrap_or_default() == [0; 16])
        || a == b
}

/// The result of routing an incoming stream on a serving guest connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceDecision {
    /// The stream may be handled by the corresponding service.
    Accept,
    /// Reset the stream as refused (code 1).
    Refuse,
    /// Reset a repeated invite attempt as cancelled (code 0).
    Cancel,
}
/// Routes a service number for a guest at the serving node.
/// `extension_claimed` says that an extension serving guests owns the service.
pub fn guest_service(
    service: u8,
    shared: bool,
    anonymous: bool,
    invite_attempted: bool,
    pushing: bool,
    extension_claimed: bool,
) -> ServiceDecision {
    match service {
        0 if shared => ServiceDecision::Accept,
        4 if !shared => {
            if invite_attempted {
                ServiceDecision::Cancel
            } else {
                ServiceDecision::Accept
            }
        }
        8 if shared && !anonymous && !pushing => ServiceDecision::Accept,
        16..=255 if shared && extension_claimed => ServiceDecision::Accept,
        _ => ServiceDecision::Refuse,
    }
}

/// Inputs for preparing a guest-side invite redemption request.
#[derive(Debug)]
pub struct PrepareInvite<'a> {
    /// Encoded invite token.
    pub invite: &'a [u8],
    /// Invite signing key.
    pub signer: &'a Signer,
    /// Serving network.
    pub serving: NetworkId,
    /// Serving Noise key authenticated by the connection.
    pub node_key: Key,
    /// Authenticated guest identity.
    pub grantee: Grantee,
    /// Noise handshake hash.
    pub binding: &'a [u8; 32],
    /// Optional network name proof.
    pub name_records: &'a [Vec<u8>],
    /// Optional application data.
    pub data: &'a [u8],
    /// Current Unix time in milliseconds.
    pub now: i64,
    /// Serving network signature domain.
    pub domain: &'a Domain,
}
/// Verifies an invite and prepares its handshake-bound redemption request.
pub fn prepare_invite(context: &PrepareInvite<'_>) -> Result<(v1::InviteAccept, Token), Error> {
    if context.data.len() > MAX_INVITE_DATA
        || !valid_name_records(context.grantee, context.name_records)
    {
        return Err(Error::Invalid);
    }
    let token = verify_token(context.invite, context.serving, context.now, context.domain)?;
    if token.payload.kind != 1
        || token.node_key != context.node_key
        || token.payload.invite_key.as_ref() != context.signer.public()
    {
        return Err(Error::Invalid);
    }
    let wire: v1::Token = proto::decode(context.invite).map_err(|_| Error::Invalid)?;
    let signature = sign_invite_proof(
        context.signer,
        context.domain,
        context.binding,
        context.grantee,
        false,
    );
    let request = v1::InviteAccept {
        invite: Some(wire),
        signature: signature.to_vec().into(),
        name_records: context
            .name_records
            .iter()
            .map(|r| r.clone().into())
            .collect(),
        data: context.data.to_vec().into(),
    };
    if request.encoded_len() > MAX_FRAME {
        return Err(Error::Invalid);
    }
    Ok((request, token))
}

/// Guest-side invite result refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InviteResultError {
    /// The server is handling another redemption or is at capacity.
    #[error("invite redemption busy")]
    Busy,
    /// The reply or returned share was refused.
    #[error("invite redemption refused")]
    Refused,
}
/// Verifies an invite response and returns the encoded share.
pub fn accept_invite_reply(
    reply: &v1::InviteAccepted,
    invite: &Token,
    grantee: Grantee,
    now: i64,
    domain: &Domain,
) -> Result<Vec<u8>, InviteResultError> {
    if reply.status == 3 {
        return Err(InviteResultError::Busy);
    }
    if reply.status != 1 {
        return Err(InviteResultError::Refused);
    }
    let share = reply.share.as_ref().ok_or(InviteResultError::Refused)?;
    if share.encoded_len() > MAX_TOKEN {
        return Err(InviteResultError::Refused);
    }
    let encoded = share.encode_to_vec();
    let node: NodeId = invite
        .payload
        .node_id
        .as_ref()
        .try_into()
        .map_err(|_| InviteResultError::Refused)?;
    validate_redeemed_share(&encoded, invite, node, grantee, now, domain)
        .map_err(|_| InviteResultError::Refused)?;
    Ok(encoded)
}

/// Default invite redemption time limit.
pub const INVITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Default revocation push time limit.
pub const REVOCATION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Default delay after a roster change before pushing revocations.
pub const REVOCATION_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(500);

/// Builds the guest's first handshake payload from optional local credentials.
pub fn make_hello(
    key: Key,
    local: Option<&State>,
    share: Option<&v1::Token>,
    features: u64,
    now: i64,
) -> Result<v1::GuestHello, Error> {
    if share.is_some_and(|s| {
        s.encoded_len() > MAX_TOKEN
            || s.chain.len() > MAX_CREDENTIALS
            || s.envelope.len() > MAX_ENVELOPE
            || s.chain.iter().any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
    }) {
        return Err(Error::Invalid);
    }
    let (network, records) = if let Some(state) = local {
        let records = state.credentials(&key, now);
        if records.len() > MAX_CREDENTIALS
            || records.iter().any(|r| r.len() > record::MAX_ENVELOPE_SIZE)
        {
            return Err(Error::Invalid);
        }
        (
            state.network_id().to_vec().into(),
            records.into_iter().map(Into::into).collect(),
        )
    } else {
        (Default::default(), Vec::new())
    };
    Ok(v1::GuestHello {
        network,
        records,
        share: share.cloned(),
        features,
    })
}
