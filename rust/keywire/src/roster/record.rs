//! Signed roster record envelopes and canonical payloads.
use crate::identity::{self, Signer};
use crate::proto::{self, v1::RecordPayload};
use prost::Message;
use sha2::{Digest, Sha256};

/// Largest encoded roster envelope.
pub const MAX_ENVELOPE_SIZE: usize = 1536;
/// Largest canonical payload.
pub const MAX_PAYLOAD_SIZE: usize = MAX_ENVELOPE_SIZE - 97;

/// Roster record refusal, carrying the protocol refusal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Protocol refusal code.
    #[error("roster: {0}")]
    Code(&'static str),
}
impl Error {
    /// Returns the protocol refusal code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Code(code) => code,
        }
    }
}

/// A verified signed record, preserving its exact original bytes.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// SHA-256 identifier of the envelope.
    pub id: [u8; 32],
    /// Ed25519 public key of the signer.
    pub signer: [u8; 32],
    /// The exact signed envelope.
    pub envelope: Vec<u8>,
    /// The canonical decoded payload.
    pub payload: RecordPayload,
}

fn signed_message(domain: &str, network: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    identity::domain_message(domain, identity::ROSTER_DOMAIN, &[&[1], network, payload])
}

/// Verifies and decodes an envelope for the specified network and domain.
pub fn parse(envelope: &[u8], network: &[u8; 32], domain: &str) -> Result<Record, Error> {
    if !(98..=MAX_ENVELOPE_SIZE).contains(&envelope.len()) {
        return Err(Error::Code("size"));
    }
    if envelope[0] != 1 {
        return Err(Error::Code("version"));
    }
    if !identity::valid_domain(domain) {
        return Err(Error::Code("domain"));
    }
    let mut signer = [0; 32];
    signer.copy_from_slice(&envelope[1..33]);
    if !identity::valid_signing_key(&signer) {
        return Err(Error::Code("signer_key"));
    }
    if !identity::verify_signature(
        &signer,
        &signed_message(domain, network, &envelope[97..]),
        &envelope[33..97],
    ) {
        return Err(Error::Code("signature"));
    }
    let payload = scan(&envelope[97..])?;
    Ok(Record {
        id: Sha256::digest(envelope).into(),
        signer,
        envelope: envelope.to_vec(),
        payload,
    })
}

/// Validates, encodes and signs a payload.
pub fn sign(
    key: &Signer,
    network: &[u8; 32],
    payload: &RecordPayload,
    domain: &str,
) -> Result<Vec<u8>, Error> {
    let n = payload.encoded_len();
    if n == 0 || n > MAX_PAYLOAD_SIZE {
        return Err(Error::Code("size"));
    }
    if !identity::valid_domain(domain) {
        return Err(Error::Code("domain"));
    }
    let bytes = payload.encode_to_vec();
    scan(&bytes)?;
    let signature = key.sign(&signed_message(domain, network, &bytes));
    let mut out = Vec::with_capacity(97 + n);
    out.push(1);
    out.extend_from_slice(&key.public());
    out.extend_from_slice(&signature);
    out.extend_from_slice(&bytes);
    Ok(out)
}

fn varint(b: &[u8]) -> Result<(u64, usize), Error> {
    proto::varint(b).ok_or_else(|| {
        if b.len() < 10 && b.iter().all(|c| c & 0x80 != 0) {
            Error::Code("trailing")
        } else {
            Error::Code("varint")
        }
    })
}

fn endpoint(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(crate::urls::endpoint)
}

/// Checks and decodes the strict canonical roster payload form.
pub fn scan(bytes: &[u8]) -> Result<RecordPayload, Error> {
    if bytes.len() > MAX_PAYLOAD_SIZE {
        return Err(Error::Code("size"));
    }
    let mut b = bytes;
    let mut seen = 0u16;
    let mut previous = 0;
    let mut kind = 0;
    let mut seq = 0;
    let mut expires = 0;
    let mut noise = None;
    let mut signing = None;
    let mut endpoints: Vec<&[u8]> = Vec::new();
    let mut relays: Vec<&[u8]> = Vec::new();
    while !b.is_empty() {
        let (tag, n) = varint(b)?;
        b = &b[n..];
        let field = tag >> 3;
        let wire = tag & 7;
        if !(1..=11).contains(&field) {
            return Err(Error::Code("field_unknown"));
        }
        let want = if [1, 2, 5, 11].contains(&field) { 0 } else { 2 };
        if wire != want {
            return Err(Error::Code("wire_type"));
        }
        if field == previous && field != 7 && field != 9 {
            return Err(Error::Code("field_duplicate"));
        }
        if field < previous {
            return Err(Error::Code("field_order"));
        }
        previous = field;
        seen |= 1 << field;
        let (v, n) = varint(b)?;
        b = &b[n..];
        if want == 0 {
            if v == 0 {
                return Err(Error::Code("default_encoded"));
            }
            match field {
                1 => {
                    if v > 6 {
                        return Err(Error::Code("kind"));
                    }
                    kind = v;
                }
                11 => {
                    if v != 1 {
                        return Err(Error::Code("range"));
                    }
                }
                2 | 5 => {
                    if v > (1u64 << 53) - 1 {
                        return Err(Error::Code("range"));
                    }
                    if field == 2 {
                        seq = v;
                    } else {
                        expires = v;
                    }
                }
                _ => {}
            }
            continue;
        }
        if v > b.len() as u64 {
            return Err(Error::Code("trailing"));
        }
        let value = &b[..v as usize];
        b = &b[v as usize..];
        if v == 0 && field != 7 && field != 9 {
            return Err(Error::Code("default_encoded"));
        }
        match field {
            3 | 4 => {
                if value.len() != 32 {
                    return Err(Error::Code("key"));
                }
                if field == 3 {
                    noise = Some(value);
                } else {
                    signing = Some(value);
                }
            }
            6 => {
                if !super::valid_name(value) {
                    return Err(Error::Code("name"));
                }
            }
            7 | 9 => {
                let (list, max) = if field == 7 {
                    (&mut endpoints, 6)
                } else {
                    (&mut relays, 2)
                };
                if list.len() == max || !endpoint(value) || list.contains(&value) {
                    return Err(Error::Code("endpoint"));
                }
                list.push(value);
            }
            8 => {
                if value.len() != 16 || value.iter().all(|c| *c == 0) {
                    return Err(Error::Code("node_id"));
                }
            }
            10 if value.len() > 256 => return Err(Error::Code("meta")),
            _ => {}
        }
    }
    let common = (1 << 1) | (1 << 2);
    let (required, allowed) = match kind {
        1 => {
            let r = common | (1 << 3) | (1 << 5) | (1 << 6);
            (r, r | (1 << 4) | (1 << 10) | (1 << 11))
        }
        2 => {
            let r = common | (1 << 3);
            (r, r)
        }
        3 => {
            let r = common | (1 << 3) | (1 << 4) | (1 << 6) | (1 << 8);
            (r, r)
        }
        4 => {
            let r = common | (1 << 4);
            (r, r)
        }
        5 => {
            let r = common | (1 << 6);
            (r, r | (1 << 7) | (1 << 9) | (1 << 10))
        }
        6 => {
            let r = common | (1 << 6);
            (r, r)
        }
        _ => (1 << 1, 1 << 1),
    };
    if required & !seen != 0 {
        return Err(Error::Code("field_missing"));
    }
    if seen & !allowed != 0 {
        return Err(Error::Code("field_forbidden"));
    }
    if noise.is_some_and(|n| n.iter().all(|b| *b == 0)) {
        return Err(Error::Code("key"));
    }
    if let Some(s) = signing {
        let mut k = [0; 32];
        k.copy_from_slice(s);
        if !identity::valid_signing_key(&k) {
            return Err(Error::Code("key"));
        }
    }
    if kind == 1 && expires > seq + 31 * 24 * 60 * 60 * 1000 {
        return Err(Error::Code("range"));
    }
    proto::Closed {
        most: &|field| match field.number() {
            7 => 6,
            9 => 2,
            _ => 0,
        },
    }
    .decode(bytes)
    .map_err(|_| Error::Code("trailing"))
}

/// Chooses the next sequence as the larger of the current clock and the
/// previous sequence plus one, using Go's unsigned wrapping arithmetic.
pub fn next_seq(last: u64, now_ms: u64) -> u64 {
    last.wrapping_add(1).max(now_ms)
}
