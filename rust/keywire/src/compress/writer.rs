use super::{Budget, ENCODER_BYTES, Encoder, Error, MAX_BLOCK, budget::Lease, encode_plain};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Errors writing an encoded stream direction.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The underlying stream failed.
    #[error("compression stream write failed: {0}")]
    Io(#[from] io::Error),
    /// A previous in-progress block did not finish sending.
    #[error("compression writer has an unfinished block")]
    Interrupted,
    /// A block could not be encoded.
    #[error(transparent)]
    Encode(#[from] Error),
}

#[derive(Debug)]
pub(crate) struct EncoderState {
    encoder: Option<Encoder>,
    encoder_lease: Option<Lease>,
    context: Vec<u8>,
    context_lease: Option<Lease>,
    pub(crate) used: Instant,
    pins: usize,
}
impl EncoderState {
    fn new() -> Self {
        Self {
            encoder: None,
            encoder_lease: None,
            context: Vec::new(),
            context_lease: None,
            used: Instant::now(),
            pins: 0,
        }
    }
    pub(crate) fn is_holding_memory(&self) -> bool {
        self.encoder_lease.is_some() || self.context_lease.is_some()
    }
    pub(crate) fn give_up_encoder(&mut self, budget: &Budget) {
        if self.pins != 0 {
            return;
        }
        if let Some(encoder) = self.encoder.take() {
            let data = encoder.history();
            let mut context = Vec::new();
            if !data.is_empty() {
                context = Vec::with_capacity(super::WINDOW);
                context.extend_from_slice(data);
            }
            drop(encoder);
            self.encoder_lease = None;
            self.context_lease = None;
            if !context.is_empty()
                && let Some(lease) = budget.reserve_context()
            {
                self.context = context;
                self.context_lease = Some(lease);
            }
        }
    }
    pub(crate) fn give_up_context(&mut self) {
        if self.encoder.is_none() && self.pins == 0 {
            self.context = Vec::new();
            self.context_lease = None;
        }
    }
}

#[derive(Debug)]
pub(crate) struct EncoderPin(Arc<Mutex<EncoderState>>);
impl Drop for EncoderPin {
    fn drop(&mut self) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.pins -= 1;
    }
}
/// Writes individual blocks to an asynchronous byte stream.
///
/// A block in progress is retained across I/O errors and cancellation;
/// `flush` completes it before a subsequent block can be written.
#[derive(Debug)]
pub struct Writer<W> {
    sink: W,
    state: Arc<Mutex<EncoderState>>,
    budget: Option<Budget>,
    compress: bool,
    closed: bool,
    pending: Vec<u8>,
    offset: usize,
    sampled: usize,
    made: usize,
    plain: usize,
    run: usize,
}
impl<W: AsyncWrite + Unpin> Writer<W> {
    /// Wraps a sink at the start of a deflate-encoded direction.
    pub fn new(sink: W) -> Self {
        Self {
            sink,
            state: Arc::new(Mutex::new(EncoderState::new())),
            budget: None,
            compress: true,
            closed: false,
            pending: Vec::new(),
            offset: 0,
            sampled: 0,
            made: 0,
            plain: 0,
            run: 0,
        }
    }
    /// Wraps a sink and charges its encoder to a shared budget.
    pub fn new_bounded(sink: W, budget: Budget) -> Self {
        let mut w = Self::new(sink);
        w.budget = Some(budget);
        w
    }
    /// Enables or disables compression for subsequent blocks.
    pub fn set_compression(&mut self, enabled: bool) {
        self.compress = enabled;
    }
    /// Reports whether compression is enabled for subsequent blocks.
    pub fn compressing(&self) -> bool {
        self.compress && !self.closed
    }
    /// Sends data in blocks of at most 65536 bytes.
    pub async fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        let mut written = 0;
        for block in data.chunks(MAX_BLOCK) {
            self.write_block(block).await?;
            written += block.len();
        }
        Ok(written)
    }
    /// Gives up the encoder; subsequent blocks are plain.
    pub fn close_encoder(&mut self) {
        self.closed = true;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.encoder = None;
        state.encoder_lease = None;
        state.give_up_context();
    }
    pub(crate) fn budget(&self) -> Option<Budget> {
        self.budget.clone()
    }
    pub(crate) fn pin_encoder(&mut self) -> Option<EncoderPin> {
        if !self.compress || self.closed || self.plain != 0 {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.encoder.is_none() {
            let allowed = match &self.budget {
                Some(budget) => match budget.reserve(
                    ENCODER_BYTES
                        - if state.context_lease.is_some() {
                            super::CONTEXT_BYTES
                        } else {
                            0
                        },
                ) {
                    Some(lease) => {
                        state.encoder_lease = Some(lease);
                        true
                    }
                    None => false,
                },
                None => true,
            };
            if !allowed {
                return None;
            }
            let mut encoder = Encoder::new();
            encoder.reset(&state.context);
            state.context = Vec::new();
            state.encoder = Some(encoder);
            if let Some(budget) = &self.budget
                && !budget.register(&self.state)
            {
                state.give_up_encoder(budget);
                return None;
            }
        }
        state.used = Instant::now();
        state.pins += 1;
        Some(EncoderPin(Arc::clone(&self.state)))
    }
    pub(crate) fn make_reserved(
        &mut self,
        data: &[u8],
        deflate: bool,
        fast: bool,
    ) -> Result<Vec<u8>, Error> {
        if !deflate {
            return encode_plain(data);
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let encoder = state.encoder.as_mut().ok_or(Error::Encoder)?;
        let block = if fast {
            encoder.encode_block_fast(data)?
        } else {
            encoder.encode_block(data)?
        };
        state.used = Instant::now();
        self.sampled += data.len();
        self.made += block.len();
        if self.sampled >= 16384 {
            if self.made * 100 >= self.sampled * 95 {
                self.run = (self.run * 2).clamp(65536, 1048576);
                self.plain = self.run;
            } else {
                self.run = 0;
            }
            self.sampled = 0;
            self.made = 0;
        }
        Ok(block)
    }
    pub(crate) fn take_encoder(&self) -> Option<Encoder> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encoder
            .take()
    }
    pub(crate) fn replace_encoder(&self, encoder: Encoder) -> Option<Encoder> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encoder
            .replace(encoder)
    }
    pub(crate) fn sample(&mut self, n: usize, made: usize) {
        self.sampled += n;
        self.made += made;
        if self.sampled >= 16384 {
            if self.made * 100 >= self.sampled * 95 {
                self.run = (self.run * 2).clamp(65536, 1048576);
                self.plain = self.run;
            } else {
                self.run = 0;
            }
            self.sampled = 0;
            self.made = 0;
        }
    }
    pub(crate) fn plain_sent(&mut self, n: usize) {
        self.plain = self.plain.saturating_sub(n);
    }
    /// Sends one nonempty block, at most 65536 bytes.
    ///
    /// If cancelled, call `flush` to finish the staged block before
    /// submitting further input.
    pub async fn write_block(&mut self, data: &[u8]) -> Result<(), WriteError> {
        if data.is_empty() || data.len() > MAX_BLOCK {
            return Err(Error::InvalidSize.into());
        }
        self.flush().await?;
        let mut deflate = false;
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if self.compress && !self.closed && self.plain == 0 {
                if state.encoder.is_none() {
                    let allowed = match &self.budget {
                        Some(budget) => match budget.reserve(
                            ENCODER_BYTES
                                - if state.context_lease.is_some() {
                                    super::CONTEXT_BYTES
                                } else {
                                    0
                                },
                        ) {
                            Some(lease) => {
                                state.encoder_lease = Some(lease);
                                true
                            }
                            None => false,
                        },
                        None => true,
                    };
                    if allowed {
                        let mut encoder = Encoder::new();
                        encoder.reset(&state.context);
                        state.context = Vec::new();
                        state.encoder = Some(encoder);
                        if let Some(budget) = &self.budget
                            && !budget.register(&self.state)
                        {
                            state.give_up_encoder(budget);
                        }
                    }
                }
                if let Some(encoder) = state.encoder.as_mut() {
                    self.pending = if data.len() >= 32768 {
                        encoder.encode_block_fast(data)?
                    } else {
                        encoder.encode_block(data)?
                    };
                    state.used = Instant::now();
                    deflate = true;
                }
            }
        }
        if !deflate {
            self.pending = encode_plain(data)?;
        }
        if deflate {
            self.sampled += data.len();
            self.made += self.pending.len();
            if self.sampled >= 16384 {
                if self.made * 100 >= self.sampled * 95 {
                    self.run = (self.run * 2).clamp(65536, 1048576);
                    self.plain = self.run;
                } else {
                    self.run = 0;
                }
                self.sampled = 0;
                self.made = 0;
            }
        } else {
            self.plain = self.plain.saturating_sub(data.len());
        }
        self.flush().await
    }
    /// Completes any staged block and flushes the underlying stream.
    pub async fn flush(&mut self) -> Result<(), WriteError> {
        while self.offset < self.pending.len() {
            let n = self.sink.write(&self.pending[self.offset..]).await?;
            if n == 0 {
                return Err(
                    io::Error::new(io::ErrorKind::WriteZero, "compression stream stalled").into(),
                );
            }
            self.offset += n;
        }
        self.pending.clear();
        self.offset = 0;
        self.sink.flush().await?;
        Ok(())
    }
    /// Flushes pending data and shuts down the write direction.
    pub async fn shutdown(&mut self) -> Result<(), WriteError> {
        self.flush().await?;
        self.sink.shutdown().await?;
        self.close_encoder();
        Ok(())
    }
    /// Returns the underlying sink, discarding any partially written block.
    pub fn into_inner(self) -> W {
        self.sink
    }
}

#[cfg(test)]
#[path = "writer_budget_tests.rs"]
mod budget_tests;
