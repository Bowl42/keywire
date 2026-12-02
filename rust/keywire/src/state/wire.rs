//! State envelope framing and strict decoding.
use crate::proto::{self, state::Envelope};
use prost::Message;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

/// State protocol version.
pub const VERSION: u32 = 1;
/// Maximum versions in an info or failure message.
pub const MAX_VERSIONS: usize = 16;
/// Maximum entries in a shared batch.
pub const BATCH_ENTRIES: usize = 60;
/// Fixed bucket count.
pub const BUCKETS: usize = 16;
/// Maximum failure code length.
pub const MAX_CODE: usize = 64;
/// Maximum failure message length.
pub const MAX_MESSAGE: usize = 256;

/// A framing or decoding error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// End of the stream at a frame boundary.
    #[error("end of state stream")]
    Eof,
    /// A frame exceeds its bound.
    #[error("state frame exceeds its bound")]
    Frame,
    /// An envelope is malformed.
    #[error("malformed state envelope")]
    Malformed,
    /// An I/O operation failed.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Bounds on repeated fields in envelopes.
#[derive(Debug, Clone, Copy)]
pub struct Counts {
    /// Maximum rows or log entries per page.
    pub page_entries: usize,
    /// Maximum collections per summary.
    pub max_collections: usize,
}

/// Decode a closed-form envelope, checking repeated counts before allocation.
pub fn decode(bytes: &[u8], counts: Counts) -> Result<Envelope, Error> {
    let most = |f: &prost_reflect::FieldDescriptor| match f.full_name() {
        "keywire.state.v1.Info.versions" | "keywire.state.v1.Failure.supported" => MAX_VERSIONS,
        "keywire.state.v1.RowBatch.rows" | "keywire.state.v1.LogBatch.entries" => {
            counts.page_entries
        }
        "keywire.state.v1.CollectionDigests.buckets" => BUCKETS,
        "keywire.state.v1.SyncSummary.collections" => counts.max_collections,
        "keywire.state.v1.SyncBatch.entries" => BATCH_ENTRIES,
        _ => 0,
    };
    let env: Envelope = proto::Closed { most: &most }
        .decode(bytes)
        .map_err(|_| Error::Malformed)?;
    if env.body.is_none() {
        return Err(Error::Malformed);
    }
    Ok(env)
}

/// Read one length-prefixed envelope after checking its declared size.
pub fn read(
    mut input: impl Read,
    bound: usize,
    counts: Counts,
) -> Result<(Envelope, usize), Error> {
    let mut header = [0; 4];
    read_header(&mut input, &mut header)?;
    let n = u32::from_be_bytes(header) as usize;
    if n > bound {
        return Err(Error::Frame);
    }
    let mut bytes = vec![0; n];
    input.read_exact(&mut bytes)?;
    Ok((decode(&bytes, counts)?, n))
}

/// Write one envelope with its four-byte length prefix.
pub fn write(mut output: impl Write, env: &Envelope, bound: usize) -> Result<(), Error> {
    let n = env.encoded_len();
    if n > bound || n > u32::MAX as usize {
        return Err(Error::Frame);
    }
    let mut bytes = Vec::with_capacity(n + 4);
    bytes.extend_from_slice(&(n as u32).to_be_bytes());
    env.encode(&mut bytes).map_err(|_| Error::Malformed)?;
    output.write_all(&bytes)?;
    Ok(())
}

/// Number of bytes in a protobuf varint.
pub fn varint_len(mut n: u64) -> u64 {
    let mut len = 1;
    while n >= 128 {
        n >>= 7;
        len += 1;
    }
    len
}

/// Compute the canonical command digest. Names must fit in 16 bits.
pub fn command_digest(name: &str, payload: &[u8]) -> Result<[u8; 32], Error> {
    let n = u16::try_from(name.len()).map_err(|_| Error::Malformed)?;
    let mut h = Sha256::new();
    h.update(b"keywire state command\0");
    h.update(n.to_be_bytes());
    h.update(name.as_bytes());
    h.update(payload);
    Ok(h.finalize().into())
}

/// Field number of a command body.
pub const BODY_COMMAND: u32 = 6;
/// Field number of a query body.
pub const BODY_QUERY: u32 = 7;
/// Field number of a channel opener body.
pub const BODY_OPEN_CHANNEL: u32 = 10;

/// An opener read up to, but not including, its potentially large payload.
#[derive(Debug)]
pub struct Head<'a, R> {
    input: &'a mut R,
    counts: Counts,
    length: usize,
    bytes: Vec<u8>,
    env: Option<Envelope>,
    /// Protocol version (zero if absent).
    pub version: u32,
    /// Envelope body field number.
    pub body: u32,
    /// Command, query or channel name.
    pub name: String,
    /// Command identifier, if present.
    pub id: Vec<u8>,
    /// Declared payload length.
    pub payload: usize,
}
impl<R: Read> Head<'_, R> {
    /// Whether reading the rest was deferred.
    pub fn deferred(&self) -> bool {
        self.env.is_none()
    }
    /// Consume the head and read and decode the rest of the frame.
    pub fn rest(mut self) -> Result<Envelope, Error> {
        if let Some(env) = self.env {
            return Ok(env);
        }
        let at = self.bytes.len();
        self.bytes.resize(self.length, 0);
        self.input.read_exact(&mut self.bytes[at..])?;
        decode(&self.bytes, self.counts)
    }
}

struct HeadParser<'a, R> {
    input: &'a mut R,
    length: usize,
    bytes: Vec<u8>,
}
impl<R: Read> HeadParser<'_, R> {
    fn left(&self) -> usize {
        self.length - self.bytes.len()
    }
    fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        if n > self.left() {
            return Err(Error::Malformed);
        }
        let at = self.bytes.len();
        self.bytes.resize(at + n, 0);
        self.input.read_exact(&mut self.bytes[at..])?;
        Ok(&self.bytes[at..])
    }
    fn varint(&mut self) -> Result<u64, Error> {
        let mut encoded = [0; 10];
        for i in 0..encoded.len() {
            let c = self.take(1)?[0];
            encoded[i] = c;
            if c < 128 || i == 9 {
                return crate::proto::varint(&encoded[..=i])
                    .map(|(value, _)| value)
                    .ok_or(Error::Malformed);
            }
        }
        Err(Error::Malformed)
    }
    fn tag(&mut self) -> Result<(u32, u8), Error> {
        let t = self.varint()?;
        if t >> 3 == 0 || t >> 3 > (1 << 29) - 1 {
            return Err(Error::Malformed);
        }
        Ok(((t >> 3) as u32, (t & 7) as u8))
    }
}

/// Read an opener's metadata without reading or allocating its payload.
pub fn read_head<R: Read>(
    input: &mut R,
    bound: usize,
    max_name: usize,
    counts: Counts,
) -> Result<Head<'_, R>, Error> {
    let mut header = [0; 4];
    read_header(&mut *input, &mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length > bound {
        return Err(Error::Frame);
    }
    if length == 0 {
        return Err(Error::Malformed);
    }
    let mut p = HeadParser {
        input,
        length,
        bytes: Vec::with_capacity(64.min(length)),
    };
    let (mut body, mut wire) = p.tag()?;
    let mut version = 0;
    if body == 1 {
        let v = p.varint()?;
        if wire != 0 || v == 0 || v > u32::MAX as u64 {
            return Err(Error::Malformed);
        }
        version = v as u32;
        if version == VERSION {
            if p.left() == 0 {
                return Err(Error::Malformed);
            }
            (body, wire) = p.tag()?;
        }
    }
    if version != VERSION {
        body = 0;
    }
    let mut name = String::new();
    let mut id = Vec::new();
    let mut payload = 0;
    let mut env = None;
    if version == VERSION {
        let payload_field = match body {
            BODY_COMMAND => 3,
            BODY_QUERY | BODY_OPEN_CHANNEL => 2,
            _ => 0,
        };
        if payload_field == 0 {
            let at = p.bytes.len();
            p.bytes.resize(length, 0);
            p.input.read_exact(&mut p.bytes[at..])?;
            env = Some(decode(&p.bytes, counts)?);
        } else {
            if wire != 2 || p.varint()? != p.left() as u64 {
                return Err(Error::Malformed);
            }
            let mut previous = 0;
            while p.left() > 0 {
                let (field, wire) = p.tag()?;
                if wire != 2 || field <= previous || field > payload_field {
                    return Err(Error::Malformed);
                }
                previous = field;
                let n = p.varint()?;
                if n == 0 || n > p.left() as u64 {
                    return Err(Error::Malformed);
                }
                let n = n as usize;
                if field == payload_field {
                    if n != p.left() {
                        return Err(Error::Malformed);
                    }
                    payload = n;
                    break;
                }
                if field == payload_field - 1 {
                    if n > max_name {
                        return Err(Error::Malformed);
                    }
                    name = std::str::from_utf8(p.take(n)?)
                        .map_err(|_| Error::Malformed)?
                        .to_owned();
                } else {
                    if n != 16 {
                        return Err(Error::Malformed);
                    }
                    id.extend_from_slice(p.take(n)?);
                }
                if p.bytes.len() > max_name.saturating_add(96) {
                    return Err(Error::Malformed);
                }
            }
            if p.bytes.len() > max_name.saturating_add(96) {
                return Err(Error::Malformed);
            }
        }
    }
    Ok(Head {
        input: p.input,
        counts,
        length,
        bytes: p.bytes,
        env,
        version,
        body,
        name,
        id,
        payload,
    })
}

fn read_header(mut input: impl Read, header: &mut [u8; 4]) -> Result<(), Error> {
    loop {
        match input.read(&mut header[..1]) {
            Ok(0) => return Err(Error::Eof),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    input.read_exact(&mut header[1..])?;
    Ok(())
}

/// Check a refusal code's syntax and length.
pub fn valid_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= MAX_CODE
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Check a refusal message's UTF-8 byte length.
pub fn valid_message(message: &str) -> bool {
    message.len() <= MAX_MESSAGE
}
