//! Pure roster synchronization frame encoding and decoding.

use crate::proto::{
    self,
    v1::{RosterRecords, RosterSummary},
};
use prost::{Message, Name};

/// Signed roster records and canonical payloads.
pub mod record;
/// Roster merge, ownership, and admission.
pub mod state;
/// Persistent and synchronized roster access.
pub mod store;

/// Largest encoded roster sync frame body.
pub const FRAME_LIMIT: usize = 64 * 1024;
/// Largest number of records in a sync exchange.
pub const RECORD_LIMIT: usize = 2048;
/// Largest number of records in a batch.
pub const BATCH_SIZE: usize = 60;

/// A roster sync framing or message error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// A frame or sync message is invalid or exceeds its limit.
    #[error("invalid roster exchange")]
    Invalid,
}

/// Encodes one length-prefixed sync message.
pub fn encode_frame<M: Message>(message: &M) -> Result<Vec<u8>, FrameError> {
    let n = message.encoded_len();
    if n > FRAME_LIMIT {
        return Err(FrameError::Invalid);
    }
    let mut out = Vec::with_capacity(n + 4);
    out.extend_from_slice(&(n as u32).to_be_bytes());
    message.encode(&mut out).map_err(|_| FrameError::Invalid)?;
    Ok(out)
}

/// Decodes one frame and returns the message and number of bytes consumed.
pub fn decode_frame<M: Message + Name + Default>(input: &[u8]) -> Result<(M, usize), FrameError> {
    let header: [u8; 4] = input
        .get(..4)
        .ok_or(FrameError::Invalid)?
        .try_into()
        .map_err(|_| FrameError::Invalid)?;
    let n = u32::from_be_bytes(header) as usize;
    if n > FRAME_LIMIT {
        return Err(FrameError::Invalid);
    }
    let body = input.get(4..4 + n).ok_or(FrameError::Invalid)?;
    Ok((proto::decode(body).map_err(|_| FrameError::Invalid)?, n + 4))
}

// Count the repeated first field without allocating its elements.
fn check_count(input: &[u8], max: usize) -> Result<(), FrameError> {
    let header: [u8; 4] = input
        .get(..4)
        .ok_or(FrameError::Invalid)?
        .try_into()
        .map_err(|_| FrameError::Invalid)?;
    let n = u32::from_be_bytes(header) as usize;
    if n > FRAME_LIMIT {
        return Err(FrameError::Invalid);
    }
    let mut body = input.get(4..4 + n).ok_or(FrameError::Invalid)?;
    let mut count = 0;
    while !body.is_empty() {
        let (tag, used) = proto::varint(body).ok_or(FrameError::Invalid)?;
        body = &body[used..];
        if tag >> 3 == 1 {
            count += 1;
            if count > max {
                return Err(FrameError::Invalid);
            }
        }
        let len = match tag & 7 {
            0 => {
                let (_, used) = proto::varint(body).ok_or(FrameError::Invalid)?;
                used
            }
            1 => 8,
            2 => {
                let (len, used) = proto::varint(body).ok_or(FrameError::Invalid)?;
                let len = usize::try_from(len).map_err(|_| FrameError::Invalid)?;
                used.checked_add(len).ok_or(FrameError::Invalid)?
            }
            5 => 4,
            _ => return Err(FrameError::Invalid),
        };
        body = body.get(len..).ok_or(FrameError::Invalid)?;
    }
    Ok(())
}

/// Decodes and validates a roster summary.
pub fn decode_summary(input: &[u8]) -> Result<(RosterSummary, usize), FrameError> {
    check_count(input, 32)?;
    let (summary, n): (RosterSummary, _) = decode_frame(input)?;
    validate_summary(&summary)?;
    Ok((summary, n))
}

fn validate_summary(summary: &RosterSummary) -> Result<(), FrameError> {
    let mut previous: Option<&[u8]> = None;
    for d in &summary.signers {
        if d.signer.len() != 32
            || d.digest.len() != 32
            || d.max_seq == 0
            || previous.is_some_and(|p| p >= d.signer.as_ref())
        {
            return Err(FrameError::Invalid);
        }
        previous = Some(&d.signer);
    }
    Ok(())
}

/// Encodes records as a bounded sequence of sync frames.
pub fn encode_records(records: &[Vec<u8>]) -> Result<Vec<u8>, FrameError> {
    if records.len() > RECORD_LIMIT {
        return Err(FrameError::Invalid);
    }
    let mut out = Vec::new();
    let mut offset = 0;
    loop {
        let mut count = BATCH_SIZE.min(records.len() - offset);
        while count > 0 {
            let mut size = if offset + count < records.len() {
                2usize
            } else {
                0
            };
            for record in &records[offset..offset + count] {
                size = size
                    .saturating_add(1)
                    .saturating_add(prost::length_delimiter_len(record.len()))
                    .saturating_add(record.len());
            }
            if size <= FRAME_LIMIT {
                break;
            }
            count -= 1;
        }
        if count == 0 && offset < records.len() {
            return Err(FrameError::Invalid);
        }
        let batch = RosterRecords {
            records: records[offset..offset + count]
                .iter()
                .map(|r| r.clone().into())
                .collect(),
            more: offset + count < records.len(),
        };
        out.extend_from_slice(&encode_frame(&batch)?);
        offset += count;
        if offset == records.len() {
            return Ok(out);
        }
    }
}

/// Decodes a sequence of record batches and returns bytes consumed.
pub fn decode_records(mut input: &[u8]) -> Result<(Vec<Vec<u8>>, usize), FrameError> {
    let mut records = Vec::new();
    let mut consumed = 0;
    loop {
        check_count(input, BATCH_SIZE.min(RECORD_LIMIT - records.len()))?;
        let (batch, n): (RosterRecords, _) = decode_frame(input)?;
        if batch.records.len() > BATCH_SIZE
            || batch.more && batch.records.is_empty()
            || batch.records.len() > RECORD_LIMIT - records.len()
        {
            return Err(FrameError::Invalid);
        }
        records.extend(batch.records.into_iter().map(|r| r.to_vec()));
        consumed += n;
        input = &input[n..];
        if !batch.more {
            return Ok((records, consumed));
        }
    }
}

/// Derives a network identifier from its genesis Ed25519 public key and
/// signature domain. Use `keywire` for the default domain.
pub fn network_id(genesis: &[u8; 32], domain: &str) -> Result<[u8; 32], DomainError> {
    use sha2::{Digest, Sha256};
    if domain.is_empty() || domain.len() > 64 || !domain.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(DomainError::Invalid);
    }
    let mut hash = Sha256::new();
    hash.update(domain.as_bytes());
    hash.update(b" network v1\0");
    hash.update(genesis);
    Ok(hash.finalize().into())
}

/// A signature domain is outside the allowed printable ASCII form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    /// Domain is not valid printable ASCII.
    #[error("invalid signature domain")]
    Invalid,
}

/// Reports whether a UTF-8 device or network name meets roster rules.
pub fn valid_name(bytes: &[u8]) -> bool {
    use unicode_general_category::{GeneralCategory, get_general_category};
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let Ok(name) = std::str::from_utf8(bytes) else {
        return false;
    };
    if name.trim() != name {
        return false;
    }
    !name.chars().any(|c| {
        matches!(
            get_general_category(c),
            GeneralCategory::Control
                | GeneralCategory::Format
                | GeneralCategory::LineSeparator
                | GeneralCategory::ParagraphSeparator
        )
    })
}

/// Caller-selected bounds for roster sync frames, at most the wire maxima.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    /// Maximum frame body bytes.
    pub frame: usize,
    /// Maximum records in one exchange.
    pub records: usize,
    /// Maximum records in one batch; must be nonzero.
    pub batch: usize,
    /// Maximum signers in one summary.
    pub signers: usize,
}
impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            frame: FRAME_LIMIT,
            records: RECORD_LIMIT,
            batch: BATCH_SIZE,
            signers: 32,
        }
    }
}
/// Pure frame codec using caller-selected bounds.
#[derive(Debug, Clone, Copy)]
pub struct FrameCodec {
    limits: FrameLimits,
}
impl FrameCodec {
    /// Creates a codec whose limits do not exceed the protocol maxima.
    pub fn new(limits: FrameLimits) -> Result<Self, FrameError> {
        if limits.frame > FRAME_LIMIT
            || limits.records > RECORD_LIMIT
            || limits.batch == 0
            || limits.batch > BATCH_SIZE
            || limits.signers > 32
        {
            return Err(FrameError::Invalid);
        }
        Ok(Self { limits })
    }
    /// Encodes one bounded frame.
    pub fn encode_frame<M: Message>(&self, message: &M) -> Result<Vec<u8>, FrameError> {
        if message.encoded_len() > self.limits.frame {
            return Err(FrameError::Invalid);
        }
        encode_frame(message)
    }
    /// Decodes one bounded frame.
    pub fn decode_frame<M: Message + Name + Default>(
        &self,
        input: &[u8],
    ) -> Result<(M, usize), FrameError> {
        let header: [u8; 4] = input
            .get(..4)
            .ok_or(FrameError::Invalid)?
            .try_into()
            .map_err(|_| FrameError::Invalid)?;
        if u32::from_be_bytes(header) as usize > self.limits.frame {
            return Err(FrameError::Invalid);
        }
        decode_frame(input)
    }
    /// Decodes a bounded, validated summary.
    pub fn decode_summary(&self, input: &[u8]) -> Result<(RosterSummary, usize), FrameError> {
        check_count(input, self.limits.signers)?;
        let (summary, n): (RosterSummary, usize) = self.decode_frame(input)?;
        validate_summary(&summary)?;
        Ok((summary, n))
    }
    /// Encodes records into bounded batches.
    pub fn encode_records(&self, records: &[Vec<u8>]) -> Result<Vec<u8>, FrameError> {
        if records.len() > self.limits.records {
            return Err(FrameError::Invalid);
        }
        let mut out = Vec::new();
        let mut offset = 0;
        loop {
            let mut count = self.limits.batch.min(records.len() - offset);
            while count > 0 {
                let mut size = if offset + count < records.len() {
                    2usize
                } else {
                    0
                };
                for r in &records[offset..offset + count] {
                    size = size
                        .saturating_add(1)
                        .saturating_add(prost::length_delimiter_len(r.len()))
                        .saturating_add(r.len());
                }
                if size <= self.limits.frame {
                    break;
                }
                count -= 1;
            }
            if count == 0 && offset < records.len() {
                return Err(FrameError::Invalid);
            }
            let batch = RosterRecords {
                records: records[offset..offset + count]
                    .iter()
                    .map(|r| r.clone().into())
                    .collect(),
                more: offset + count < records.len(),
            };
            out.extend_from_slice(&self.encode_frame(&batch)?);
            offset += count;
            if offset == records.len() {
                return Ok(out);
            }
        }
    }
    /// Decodes bounded record batches and returns bytes consumed.
    pub fn decode_records(&self, mut input: &[u8]) -> Result<(Vec<Vec<u8>>, usize), FrameError> {
        let mut out = Vec::new();
        let mut consumed = 0;
        loop {
            check_count(
                input,
                self.limits.batch.min(self.limits.records - out.len()),
            )?;
            let (batch, n): (RosterRecords, usize) = self.decode_frame(input)?;
            if batch.more && batch.records.is_empty() {
                return Err(FrameError::Invalid);
            }
            out.extend(batch.records.into_iter().map(|r| r.to_vec()));
            consumed += n;
            input = &input[n..];
            if !batch.more {
                return Ok((out, consumed));
            }
        }
    }
}
