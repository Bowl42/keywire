//! Pure discovery wire codecs and validation.

use crate::{
    identity,
    proto::{
        self,
        discovery::{DiscoveryListing, DiscoveryResult},
    },
    urls,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use prost::Message;
use serde::{Deserialize, Serialize};

/// Reach code alphabet.
pub const REACH_ALPHABET: &str = "23456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Length of a reach code.
pub const REACH_LEN: usize = 8;

/// Maximum information bytes.
pub const MAX_INFO: usize = 64;

/// Maximum name proof records.
pub const MAX_NAME_RECORDS: usize = 4;

/// Minimum encoded roster record size.
pub const MIN_NAME_RECORD_SIZE: usize = 98;

/// Maximum encoded roster record size.
pub const MAX_NAME_RECORD_SIZE: usize = 1536;

/// Maximum reach lifetime in milliseconds.
pub const MAX_REACH_TTL_MS: u32 = 600_000;

/// Maximum listing message size.
pub const MAX_LISTING: usize = 6284;

/// Maximum listing result size.
pub const MAX_RESULT: usize = 144;

/// Maximum reach request body size.
pub const MAX_REACH_BODY: usize = 256;

/// Maximum nearby answer size.
pub const MAX_ANSWER: usize = 9169;

/// Maximum number of nearby nodes.
pub const MAX_NEARBY: usize = 16;

/// Invalid discovery message or answer.
#[derive(Debug, thiserror::Error)]
#[error("invalid discovery data")]
pub struct Invalid;

/// Normalizes a typed reach code, returning none if invalid.
pub fn normalize_reach(s: &str) -> Option<String> {
    let mut out = [0; REACH_LEN];
    let mut n = 0;
    for mut c in s.bytes() {
        if c == b' ' || c == b'-' {
            continue;
        }
        c.make_ascii_uppercase();
        if n == REACH_LEN || !REACH_ALPHABET.as_bytes().contains(&c) {
            return None;
        }
        out[n] = c;
        n += 1;
    }
    if n != REACH_LEN {
        return None;
    }
    String::from_utf8(out.to_vec()).ok()
}

/// Checks a reach code in its wire form.
pub fn valid_reach(s: &str) -> bool {
    s.len() == REACH_LEN && s.bytes().all(|c| REACH_ALPHABET.as_bytes().contains(&c))
}

/// Parses the restricted JSON reach request body.
pub fn reach_body(b: &[u8]) -> Result<&str, Invalid> {
    if b.len() > MAX_REACH_BODY {
        return Err(Invalid);
    }
    let s = std::str::from_utf8(b).map_err(|_| Invalid)?;
    let mut i = 0;
    let bytes = s.as_bytes();
    fn ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && b" \t\r\n".contains(&b[*i]) {
            *i += 1;
        }
    }

    fn lit(b: &[u8], i: &mut usize, x: &[u8]) -> Result<(), Invalid> {
        if !b[*i..].starts_with(x) {
            return Err(Invalid);
        }
        *i += x.len();
        Ok(())
    }
    ws(bytes, &mut i);
    lit(bytes, &mut i, b"{")?;
    ws(bytes, &mut i);
    lit(bytes, &mut i, b"\"code\"")?;
    ws(bytes, &mut i);
    lit(bytes, &mut i, b":")?;
    ws(bytes, &mut i);
    lit(bytes, &mut i, b"\"")?;
    let start = i;
    while i < bytes.len() && bytes[i] != b'"' {
        if bytes[i] == b'\\' || bytes[i] < 32 || bytes[i] == 127 {
            return Err(Invalid);
        }
        i += 1;
    }
    let end = i;
    lit(bytes, &mut i, b"\"")?;
    ws(bytes, &mut i);
    lit(bytes, &mut i, b"}")?;
    ws(bytes, &mut i);
    if i != bytes.len() {
        return Err(Invalid);
    }
    Ok(&s[start..end])
}

/// A discovery listing, before verification of its name records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// Whether to list nearby.
    pub nearby: bool,

    /// Reach code, or empty.
    pub reach: String,

    /// Reach lifetime in milliseconds.
    pub reach_ttl_ms: u32,

    /// Application information.
    pub info: Vec<u8>,

    /// Unverified roster records.
    pub name_records: Vec<Vec<u8>>,
}

impl Listing {
    /// Reports whether this listing withdraws the current listing.
    pub fn is_empty(&self) -> bool {
        !self.nearby
            && self.reach.is_empty()
            && self.info.is_empty()
            && self.name_records.is_empty()
    }

    fn validate(&self) -> Result<(), Invalid> {
        if self.info.len() > MAX_INFO
            || self.name_records.len() > MAX_NAME_RECORDS
            || self
                .name_records
                .iter()
                .any(|r| !(MIN_NAME_RECORD_SIZE..=MAX_NAME_RECORD_SIZE).contains(&r.len()))
            || if self.reach.is_empty() {
                self.reach_ttl_ms != 0
            } else {
                !valid_reach(&self.reach) || !(1..=MAX_REACH_TTL_MS).contains(&self.reach_ttl_ms)
            }
        {
            return Err(Invalid);
        }
        Ok(())
    }

    /// Decodes a closed protobuf listing without verifying record signatures.
    pub fn decode(b: &[u8]) -> Result<Self, Invalid> {
        if b.len() > MAX_LISTING {
            return Err(Invalid);
        }
        check_field_lengths(b, true)?;
        let m: DiscoveryListing = proto::Closed {
            most: &|fd| {
                if fd.name() == "name_records" {
                    MAX_NAME_RECORDS
                } else {
                    0
                }
            },
        }
        .decode(b)
        .map_err(|_| Invalid)?;
        let l = Self {
            nearby: m.nearby,
            reach: m.reach,
            reach_ttl_ms: m.reach_ttl_ms,
            info: m.info.to_vec(),
            name_records: m.name_records.into_iter().map(|r| r.to_vec()).collect(),
        };
        l.validate()?;
        Ok(l)
    }

    /// Encodes a validated listing.
    pub fn encode(&self) -> Result<Vec<u8>, Invalid> {
        self.validate()?;
        Ok(DiscoveryListing {
            nearby: self.nearby,
            reach: self.reach.clone(),
            reach_ttl_ms: self.reach_ttl_ms,
            info: self.info.clone().into(),
            name_records: self.name_records.iter().cloned().map(Into::into).collect(),
        }
        .encode_to_vec())
    }
}
// Bound each length-delimited value before prost allocates it. The closed
// decoder remains responsible for validating all protobuf semantics.
fn check_field_lengths(mut b: &[u8], listing: bool) -> Result<(), Invalid> {
    while !b.is_empty() {
        let (tag, n) = proto::varint(b).ok_or(Invalid)?;
        b = b.get(n..).ok_or(Invalid)?;
        match tag & 7 {
            0 => {
                let (_, n) = proto::varint(b).ok_or(Invalid)?;
                b = b.get(n..).ok_or(Invalid)?;
            }
            2 => {
                let (len, n) = proto::varint(b).ok_or(Invalid)?;
                b = b.get(n..).ok_or(Invalid)?;
                let len = usize::try_from(len).map_err(|_| Invalid)?;
                let acceptable = match (listing, tag >> 3) {
                    (true, 2) => len <= REACH_LEN,
                    (true, 4) => len <= MAX_INFO,
                    (true, 5) => (MIN_NAME_RECORD_SIZE..=MAX_NAME_RECORD_SIZE).contains(&len),
                    (false, 2) => len <= urls::MAX_ENDPOINT,
                    _ => true,
                };
                if !acceptable {
                    return Err(Invalid);
                }
                b = b.get(len..).ok_or(Invalid)?;
            }
            1 => b = b.get(8..).ok_or(Invalid)?,
            5 => b = b.get(4..).ok_or(Invalid)?,
            _ => return Err(Invalid),
        }
    }
    Ok(())
}

/// A listing result status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Status {
    /// Listing accepted.
    Ok = 1,

    /// Reach code collision.
    Collision = 2,

    /// Relay busy.
    Busy = 3,

    /// Listing invalid.
    Invalid = 4,
}

/// Decodes a closed listing result.
pub fn decode_result(b: &[u8]) -> Result<(Status, String), Invalid> {
    if b.len() > MAX_RESULT {
        return Err(Invalid);
    }
    check_field_lengths(b, false)?;
    let m: DiscoveryResult = proto::Closed { most: &|_| 0 }
        .decode(b)
        .map_err(|_| Invalid)?;
    if !m.page.is_empty() && !urls::page(&m.page) {
        return Err(Invalid);
    }
    let status = match m.status {
        1 => Status::Ok,
        2 => Status::Collision,
        3 => Status::Busy,
        4 => Status::Invalid,
        _ => return Err(Invalid),
    };
    Ok((status, m.page))
}

/// Encodes a listing result.
pub fn encode_result(status: Status, page: &str) -> Result<Vec<u8>, Invalid> {
    if !page.is_empty() && !urls::page(page) {
        return Err(Invalid);
    }
    Ok(DiscoveryResult {
        status: status as i32,
        page: page.into(),
    }
    .encode_to_vec())
}

/// Decodes a four-byte length-prefixed message and rejects trailing bytes.
pub fn unframe(b: &[u8], max: usize) -> Result<&[u8], Invalid> {
    let head: [u8; 4] = b.get(..4).ok_or(Invalid)?.try_into().map_err(|_| Invalid)?;
    let n = u32::from_be_bytes(head) as usize;
    if n > max || b.len() - 4 != n {
        return Err(Invalid);
    }
    Ok(&b[4..])
}

/// Frames a bounded message.
pub fn frame(b: &[u8], max: usize) -> Result<Vec<u8>, Invalid> {
    if b.len() > max || b.len() > u32::MAX as usize {
        return Err(Invalid);
    }
    let mut out = Vec::with_capacity(4 + b.len());
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
    Ok(out)
}

/// A node in a relay answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Network ID.
    pub network: [u8; 32],

    /// Node ID.
    pub node: [u8; 16],

    /// Static public key.
    pub key: [u8; 32],

    /// Node name.
    pub name: String,

    /// Network name.
    pub network_name: String,

    /// Application information.
    pub info: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonNode {
    network: String,
    node: String,
    key: String,
    name: String,
    #[serde(rename = "networkName")]
    network_name: String,
    info: String,
}

fn hex<const N: usize>(s: &str) -> Result<[u8; N], Invalid> {
    if s.len() != N * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Invalid);
    }
    let mut out = [0; N];
    for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        out[i] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Ok(out)
}

fn node(j: JsonNode) -> Result<Node, Invalid> {
    if (!j.name.is_empty() && !identity::valid_name(j.name.as_bytes()))
        || (!j.network_name.is_empty() && !identity::valid_name(j.network_name.as_bytes()))
        || j.info.len() > 86
        || !j
            .info
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(Invalid);
    }
    let info = URL_SAFE_NO_PAD.decode(j.info).map_err(|_| Invalid)?;
    if info.len() > MAX_INFO {
        return Err(Invalid);
    }
    Ok(Node {
        network: hex(&j.network)?,
        node: hex(&j.node)?,
        key: hex(&j.key)?,
        name: j.name,
        network_name: j.network_name,
        info,
    })
}
// Go's JSON decoder replaces unpaired UTF-16 surrogates with U+FFFD.
fn json_bytes(b: &[u8]) -> Result<Vec<u8>, Invalid> {
    if b.len() > MAX_ANSWER || std::str::from_utf8(b).is_err() {
        return Err(Invalid);
    }
    let mut out = b.to_vec();
    let mut i = 0;
    let mut quoted = false;
    fn unit(b: &[u8]) -> Option<u16> {
        if b.len() < 6 || &b[..2] != b"\\u" {
            return None;
        }
        let mut n = 0u16;
        for &c in &b[2..6] {
            n = n * 16
                + u16::from(match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    b'A'..=b'F' => c - b'A' + 10,
                    _ => return None,
                });
        }
        Some(n)
    }
    while i < b.len() {
        if b[i] == b'"' {
            quoted = !quoted;
            i += 1;
            continue;
        }
        if quoted && b[i] == b'\\' && i + 1 < b.len() {
            if let Some(n) = unit(&b[i..]) {
                if (0xd800..=0xdbff).contains(&n) {
                    if unit(&b[i + 6..]).is_some_and(|low| (0xdc00..=0xdfff).contains(&low)) {
                        i += 12;
                        continue;
                    }
                    out[i..i + 6].copy_from_slice(b"\\ufffd");
                } else if (0xdc00..=0xdfff).contains(&n) {
                    out[i..i + 6].copy_from_slice(b"\\ufffd");
                }
                i += 6;
            } else {
                i += 2;
            }
        } else {
            i += 1;
        }
    }
    Ok(out)
}

/// Decodes one JSON node answer.
pub fn decode_node(b: &[u8]) -> Result<Node, Invalid> {
    let bytes = json_bytes(b)?;
    let fields: std::collections::BTreeMap<String, Box<serde_json::value::RawValue>> =
        serde_json::from_slice(&bytes).map_err(|_| Invalid)?;
    if fields.len() != 6 {
        return Err(Invalid);
    }
    let field = |key: &str| -> Result<String, Invalid> {
        serde_json::from_str(fields.get(key).ok_or(Invalid)?.get()).map_err(|_| Invalid)
    };
    node(JsonNode {
        network: field("network")?,
        node: field("node")?,
        key: field("key")?,
        name: field("name")?,
        network_name: field("networkName")?,
        info: field("info")?,
    })
}

/// Decodes a nearby JSON answer, limiting its length before decoding a seventeenth node.
pub fn decode_nearby(b: &[u8]) -> Result<Vec<Node>, Invalid> {
    use serde::de::{DeserializeSeed, Error, SeqAccess, Visitor};
    struct Refuse;
    impl<'de> DeserializeSeed<'de> for Refuse {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
            Err(D::Error::custom("too many nodes"))
        }
    }
    struct Nodes;
    impl<'de> Visitor<'de> for Nodes {
        type Value = Vec<Node>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded array of nodes")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut nodes = Vec::with_capacity(MAX_NEARBY);
            while nodes.len() < MAX_NEARBY {
                let Some(value) = seq.next_element::<Box<serde_json::value::RawValue>>()? else {
                    return Ok(nodes);
                };
                nodes.push(decode_node(value.get().as_bytes()).map_err(A::Error::custom)?);
            }
            seq.next_element_seed(Refuse)?;
            Ok(nodes)
        }
    }
    let b = json_bytes(b)?;
    let mut deserializer = serde_json::Deserializer::from_slice(&b);
    let nodes =
        serde::de::Deserializer::deserialize_seq(&mut deserializer, Nodes).map_err(|_| Invalid)?;
    deserializer.end().map_err(|_| Invalid)?;
    Ok(nodes)
}

fn reach_character(byte: u8) -> Option<u8> {
    (byte < 240).then(|| REACH_ALPHABET.as_bytes()[usize::from(byte) % REACH_ALPHABET.len()])
}

/// Draws a uniformly distributed reach code using operating-system randomness.
pub fn generate_reach() -> Result<String, identity::RandomError> {
    let mut out = [0; REACH_LEN];
    for c in &mut out {
        loop {
            let mut b = [0];
            getrandom::getrandom(&mut b).map_err(|_| identity::RandomError)?;
            if let Some(character) = reach_character(b[0]) {
                *c = character;
                break;
            }
        }
    }
    // The alphabet is ASCII.
    Ok(out.iter().map(|&c| char::from(c)).collect())
}

/// Writes a reach request for an already valid wire code.
pub fn encode_reach_body(code: &str) -> Result<Vec<u8>, Invalid> {
    if !valid_reach(code) {
        return Err(Invalid);
    }
    Ok(format!("{{\"code\":\"{code}\"}}").into_bytes())
}

fn json_node(n: &Node) -> Result<JsonNode, Invalid> {
    if n.info.len() > MAX_INFO
        || (!n.name.is_empty() && !identity::valid_name(n.name.as_bytes()))
        || (!n.network_name.is_empty() && !identity::valid_name(n.network_name.as_bytes()))
    {
        return Err(Invalid);
    }

    fn hex_string(b: &[u8]) -> String {
        use std::fmt::Write;
        let mut s = String::with_capacity(2 * b.len());
        for c in b {
            let _ = write!(s, "{c:02x}");
        }
        s
    }
    Ok(JsonNode {
        network: hex_string(&n.network),
        node: hex_string(&n.node),
        key: hex_string(&n.key),
        name: n.name.clone(),
        network_name: n.network_name.clone(),
        info: URL_SAFE_NO_PAD.encode(&n.info),
    })
}

/// Encodes a relay's JSON node answer.
pub fn encode_node(n: &Node) -> Result<Vec<u8>, Invalid> {
    serde_json::to_vec(&json_node(n)?).map_err(|_| Invalid)
}

/// Encodes a relay's nearby JSON answer.
pub fn encode_nearby(nodes: &[Node]) -> Result<Vec<u8>, Invalid> {
    if nodes.len() > MAX_NEARBY {
        return Err(Invalid);
    }
    let nodes: Vec<_> = nodes.iter().map(json_node).collect::<Result<_, _>>()?;
    let result = serde_json::to_vec(&nodes).map_err(|_| Invalid)?;
    if result.len() > MAX_ANSWER {
        return Err(Invalid);
    }
    Ok(result)
}

/// Converts a relay URL to the HTTP discovery endpoint at its host.
pub fn endpoint_url(relay: &str, path: &str) -> Result<String, Invalid> {
    if !urls::endpoint(relay) || (path != "/nearby" && path != "/reach") {
        return Err(Invalid);
    }
    let (scheme, rest) = relay.split_once("://").ok_or(Invalid)?;
    let host = rest.split('/').next().ok_or(Invalid)?;
    Ok(format!(
        "{}://{host}{path}",
        if scheme == "wss" { "https" } else { "http" }
    ))
}

/// The relay's policy for comparing client addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameNetwork {
    /// Match only identical normalized addresses.
    #[default]
    SameAddress,

    /// Also match IPv6 addresses with the same first 64 bits.
    SameAddressOrIpv6Prefix64,

    /// Also match private, loopback, and link-local addresses.
    PrivateNetworks,
}

/// Normalize an address by unmapping IPv4-mapped IPv6.
pub fn normalize_address(addr: std::net::IpAddr) -> std::net::IpAddr {
    match addr {
        std::net::IpAddr::V6(a) => a.to_ipv4_mapped().map_or(addr, std::net::IpAddr::V4),
        _ => addr,
    }
}

impl SameNetwork {
    /// Compares two known addresses; an unknown address never matches.
    pub fn matches(self, a: Option<std::net::IpAddr>, b: Option<std::net::IpAddr>) -> bool {
        let (Some(a), Some(b)) = (a, b) else {
            return false;
        };
        let (a, b) = (normalize_address(a), normalize_address(b));
        if a == b {
            return true;
        }
        match self {
            Self::SameAddress => false,
            Self::SameAddressOrIpv6Prefix64 => match (a, b) {
                (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
                    a.octets()[..8] == b.octets()[..8]
                }
                _ => false,
            },
            Self::PrivateNetworks => {
                fn local(a: std::net::IpAddr) -> bool {
                    match a {
                        std::net::IpAddr::V4(a) => {
                            a.is_private() || a.is_loopback() || a.is_link_local()
                        }
                        std::net::IpAddr::V6(a) => {
                            a.is_unique_local() || a.is_loopback() || a.is_unicast_link_local()
                        }
                    }
                }
                local(a) && local(b)
            }
        }
    }
}

/// Reads one frame from a stream, checking its length before allocation and requiring EOF.
pub fn read_frame(reader: &mut impl std::io::Read, max: usize) -> Result<Vec<u8>, Invalid> {
    let mut head = [0; 4];
    reader.read_exact(&mut head).map_err(|_| Invalid)?;
    let len = u32::from_be_bytes(head) as usize;
    if len > max {
        return Err(Invalid);
    }
    let mut data = vec![0; len];
    reader.read_exact(&mut data).map_err(|_| Invalid)?;
    let mut trailing = [0];
    if reader.read(&mut trailing).map_err(|_| Invalid)? != 0 {
        return Err(Invalid);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejection_sampling_is_uniform() {
        let mut counts = [0; 30];
        for b in u8::MIN..=u8::MAX {
            if let Some(c) = reach_character(b) {
                let i = REACH_ALPHABET
                    .as_bytes()
                    .iter()
                    .position(|&x| x == c)
                    .unwrap();
                counts[i] += 1;
            } else {
                assert!(b >= 240);
            }
        }
        assert_eq!(counts, [8; 30]);
    }
}
