use super::{
    BODY_BYTES, Budget, CONTEXT_BYTES, DECODE_BLOCK_BYTES, Decoder, Error, MAX_BLOCK, SLACK,
    budget::Lease,
};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Errors reading an encoded stream direction.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The underlying stream failed.
    #[error("compression stream read failed: {0}")]
    Io(#[from] io::Error),
    /// The reader was explicitly closed.
    #[error("compression reader closed")]
    Closed,
    /// There is no room within the connection compression budget.
    /// A mux integration should reset this stream with code 1.
    #[error("no room to decode within the compression memory bound")]
    Memory,
    /// The peer sent a malformed or truncated block.
    /// A mux integration should reset this stream with code 0.
    #[error(transparent)]
    Corrupt(#[from] Error),
}
#[derive(Debug)]
enum Phase {
    Head,
    Length { size: usize },
    Body { remaining: usize, size: usize },
    Plain { remaining: usize },
}

/// Reads one compressed stream direction from an asynchronous byte stream.
///
/// Partial block state is retained across I/O errors and cancellation. A
/// malformed block is terminal. Plain blocks do not update the context.
#[derive(Debug)]
pub struct Reader<R> {
    source: R,
    decoder: Decoder,
    phase: Phase,
    wire: Vec<u8>,
    value: usize,
    varint_bytes: usize,
    failed: bool,
    memory_failed: bool,
    ended: bool,
    closed: bool,
    budget: Option<Budget>,
    context_lease: Option<Lease>,
    block_lease: Option<Lease>,
    out_lease: Option<Lease>,
    output: Vec<u8>,
    output_pos: usize,
}
impl<R: AsyncRead + Unpin> Reader<R> {
    /// Wraps a source at the start of a deflate-encoded direction.
    pub fn new(source: R) -> Self {
        Self {
            source,
            decoder: Decoder::new(),
            phase: Phase::Head,
            wire: Vec::new(),
            value: 0,
            varint_bytes: 0,
            failed: false,
            memory_failed: false,
            ended: false,
            closed: false,
            budget: None,
            context_lease: None,
            block_lease: None,
            out_lease: None,
            output: Vec::new(),
            output_pos: 0,
        }
    }
    /// Wraps a source and charges deflate decoding to a shared budget.
    pub fn new_bounded(source: R, budget: Budget) -> Self {
        let mut r = Self::new(source);
        r.budget = Some(budget);
        r
    }
    /// Number of decompressed bytes buffered for a later read.
    pub fn buffered(&self) -> usize {
        self.output.len() - self.output_pos
    }
    /// Releases the decoder state and makes subsequent reads fail as closed.
    pub fn close(&mut self) {
        self.closed = true;
        self.release();
    }
    /// Ends an idle reader when the caller knows no more bytes can arrive.
    /// Returns whether the reader was between blocks.
    pub fn end_if_idle(&mut self) -> bool {
        if self.closed
            || self.failed
            || self.ended
            || !matches!(self.phase, Phase::Head)
            || self.varint_bytes != 0
        {
            return false;
        }
        self.ended = true;
        self.context_lease = None;
        self.decoder = Decoder::new();
        self.wire = Vec::new();
        true
    }
    fn release(&mut self) {
        self.block_lease = None;
        self.out_lease = None;
        self.context_lease = None;
        self.decoder = Decoder::new();
        self.wire = Vec::new();
        self.output = Vec::new();
        self.output_pos = 0;
    }
    fn fail(&mut self, memory: bool) {
        self.failed = true;
        self.memory_failed = memory;
        self.release();
    }
    fn check(&self) -> Result<(), ReadError> {
        if self.closed {
            return Err(ReadError::Closed);
        }
        if self.failed {
            return if self.memory_failed {
                Err(ReadError::Memory)
            } else {
                Err(Error::Corrupt("reader failed").into())
            };
        }
        Ok(())
    }
    async fn header(&mut self) -> Result<(), ReadError> {
        while matches!(self.phase, Phase::Head | Phase::Length { .. }) && !self.ended {
            let mut byte = [0];
            let n = self.source.read(&mut byte).await?;
            if n == 0 {
                if matches!(self.phase, Phase::Head) && self.varint_bytes == 0 {
                    self.ended = true;
                    self.release();
                    return Ok(());
                }
                self.fail(false);
                return Err(Error::Corrupt("truncated uvarint").into());
            }
            let b = byte[0];
            if self.varint_bytes == 3 {
                self.fail(false);
                return Err(Error::Corrupt("uvarint long").into());
            }
            self.value |= usize::from(b & 127) << (7 * self.varint_bytes);
            self.varint_bytes += 1;
            if b >= 128 {
                continue;
            }
            if self.varint_bytes > 1 && b == 0 {
                self.fail(false);
                return Err(Error::Corrupt("uvarint form").into());
            }
            let value = self.value;
            self.value = 0;
            self.varint_bytes = 0;
            match self.phase {
                Phase::Head => {
                    if !(2..=2 * MAX_BLOCK + 1).contains(&value) {
                        self.fail(false);
                        return Err(Error::Corrupt("head").into());
                    }
                    let size = value / 2;
                    self.phase = if value & 1 == 1 {
                        Phase::Plain { remaining: size }
                    } else {
                        Phase::Length { size }
                    };
                }
                Phase::Length { size } => {
                    if value == 0 || value > size + SLACK {
                        self.fail(false);
                        return Err(Error::Corrupt("length").into());
                    }
                    if let Some(budget) = &self.budget {
                        let new_context = self.context_lease.is_none();
                        let need = DECODE_BLOCK_BYTES + if new_context { CONTEXT_BYTES } else { 0 };
                        let Some(mut lease) = budget.reserve(need) else {
                            self.fail(true);
                            return Err(ReadError::Memory);
                        };
                        if new_context {
                            self.context_lease = Some(lease.split(CONTEXT_BYTES));
                        }
                        self.block_lease = Some(lease.split(BODY_BYTES));
                        self.out_lease = Some(lease);
                    }
                    self.wire = Vec::with_capacity(BODY_BYTES);
                    self.phase = Phase::Body {
                        remaining: value,
                        size,
                    };
                }
                _ => {
                    self.fail(false);
                    return Err(Error::Corrupt("reader state").into());
                }
            }
        }
        Ok(())
    }
    /// Reads up to `out.len()` bytes, or zero at the end of the direction.
    /// Plain data is returned as it arrives; truncation is reported on the
    /// following read. Deflate output is bounded and produced a block at a time.
    pub async fn read(&mut self, out: &mut [u8]) -> Result<usize, ReadError> {
        self.check()?;
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.buffered() > 0 {
                let n = out.len().min(self.buffered());
                out[..n].copy_from_slice(&self.output[self.output_pos..self.output_pos + n]);
                self.output_pos += n;
                if self.output_pos == self.output.len() {
                    self.output = Vec::new();
                    self.output_pos = 0;
                    self.out_lease = None;
                }
                return Ok(n);
            }
            if self.ended {
                return Ok(0);
            }
            self.header().await?;
            if self.ended {
                return Ok(0);
            }
            if let Phase::Plain { remaining } = self.phase {
                if !self.wire.is_empty() {
                    let n = out.len().min(self.wire.len());
                    out[..n].copy_from_slice(&self.wire[..n]);
                    self.wire.drain(..n);
                    return Ok(n);
                }
                let limit = remaining.min(out.len());
                let n = self.source.read(&mut out[..limit]).await?;
                if n == 0 {
                    self.fail(false);
                    return Err(Error::Corrupt("plain truncated").into());
                }
                if n == remaining {
                    self.phase = Phase::Head;
                    self.wire = Vec::new();
                } else {
                    self.phase = Phase::Plain {
                        remaining: remaining - n,
                    };
                }
                return Ok(n);
            }
            if let Some(data) = self.next_block(true).await? {
                self.output = data;
            }
        }
    }
    /// Returns the next complete block, or `None` at a block boundary at EOF.
    /// If `read` consumed part of a block, returns that block's remainder.
    pub async fn read_block(&mut self) -> Result<Option<Vec<u8>>, ReadError> {
        self.check()?;
        if self.buffered() > 0 {
            let out = self.output[self.output_pos..].to_vec();
            self.output = Vec::new();
            self.output_pos = 0;
            self.out_lease = None;
            return Ok(Some(out));
        }
        self.next_block(false).await
    }
    async fn next_block(&mut self, keep_output: bool) -> Result<Option<Vec<u8>>, ReadError> {
        if self.ended {
            return Ok(None);
        }
        loop {
            self.header().await?;
            if self.ended {
                return Ok(None);
            }
            let remaining = match self.phase {
                Phase::Body { remaining, .. } | Phase::Plain { remaining } => remaining,
                _ => {
                    self.fail(false);
                    return Err(Error::Corrupt("reader state").into());
                }
            };
            if matches!(self.phase, Phase::Plain { .. })
                && self.wire.capacity() < self.wire.len() + remaining
            {
                self.wire.reserve_exact(remaining);
            }
            let mut buf = [0u8; 8192];
            let n = self.source.read(&mut buf[..remaining.min(8192)]).await?;
            if n == 0 {
                let reason = if matches!(self.phase, Phase::Plain { .. }) {
                    "plain truncated"
                } else {
                    "truncated body"
                };
                self.fail(false);
                return Err(Error::Corrupt(reason).into());
            }
            self.wire.extend_from_slice(&buf[..n]);
            if n < remaining {
                self.phase = match self.phase {
                    Phase::Plain { .. } => Phase::Plain {
                        remaining: remaining - n,
                    },
                    Phase::Body { size, .. } => Phase::Body {
                        remaining: remaining - n,
                        size,
                    },
                    _ => {
                        self.fail(false);
                        return Err(Error::Corrupt("reader state").into());
                    }
                };
                continue;
            }
            if matches!(self.phase, Phase::Plain { .. }) {
                let out = std::mem::take(&mut self.wire);
                self.phase = Phase::Head;
                return Ok(Some(out));
            }
            let size = match self.phase {
                Phase::Body { size, .. } => size,
                _ => {
                    self.fail(false);
                    return Err(Error::Corrupt("reader state").into());
                }
            };
            self.wire.extend_from_slice(&[0, 0, 255, 255]);
            match self.decoder.inflate_body(size, &self.wire) {
                Ok(out) => {
                    self.wire = Vec::new();
                    self.block_lease = None;
                    if !keep_output {
                        self.out_lease = None;
                    }
                    self.phase = Phase::Head;
                    return Ok(Some(out));
                }
                Err(e) => {
                    self.fail(false);
                    return Err(e.into());
                }
            }
        }
    }
    /// Returns the underlying stream, discarding any partial block.
    pub fn into_inner(self) -> R {
        self.source
    }
}
