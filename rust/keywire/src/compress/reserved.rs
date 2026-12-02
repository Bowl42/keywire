use super::{Budget, Error, MAX_BLOCK, SLACK, WriteError, Writer};
use std::{
    future::Future,
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Largest permitted encoded block for an input of `size` bytes.
pub fn max_encoded(size: usize) -> Option<usize> {
    if size == 0 || size > MAX_BLOCK {
        None
    } else {
        Some(size + SLACK + 6)
    }
}

/// A destination that reserves credit before a block is encoded.
///
/// `Permit` owns the reservation and must release unused credit if it is
/// dropped. `write_reserved` sends the entire block or fails the stream;
/// it returns any unused credit. A patient reservation ignores the stream's
/// write deadline, allowing already queued data to be sent. Cancelling
/// `reserve` must leave the sink ready for another reservation.
pub trait Sink: Send {
    /// A reservation which releases its credit when dropped.
    type Permit: Send;
    /// Reserves `size` bytes, reporting whether credit was not immediately available.
    fn reserve(
        &mut self,
        size: usize,
        patient: bool,
    ) -> impl Future<Output = io::Result<(bool, Self::Permit)>> + Send;
    /// Sends one whole block against its reservation.
    fn write_reserved(
        &mut self,
        permit: Self::Permit,
        block: &[u8],
    ) -> impl Future<Output = io::Result<()>> + Send;
    /// Ends the write direction after the last block.
    fn shutdown(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

/// The error from a multi-block reserved write, including its completed prefix.
#[derive(Debug, thiserror::Error)]
#[error("compression write failed after {written} bytes: {source}")]
pub struct WriteFailure {
    /// Input bytes contained in fully sent blocks.
    pub written: usize,
    /// The failure of the next block.
    #[source]
    pub source: WriteError,
}

struct SendGuard {
    failed: Arc<AtomicBool>,
    complete: bool,
}
impl Drop for SendGuard {
    fn drop(&mut self) {
        if !self.complete {
            self.failed.store(true, Ordering::Release);
        }
    }
}

/// Encodes and sends whole blocks after reserving destination credit.
#[derive(Debug)]
pub struct ReservedWriter<S> {
    sink: S,
    codec: Writer<tokio::io::Sink>,
    waited: bool,
    failed: Arc<AtomicBool>,
}
impl<S: Sink> ReservedWriter<S> {
    /// Wraps a credit-aware sink.
    pub fn new(sink: S) -> Self {
        Self {
            sink,
            codec: Writer::new(tokio::io::sink()),
            waited: false,
            failed: Arc::new(AtomicBool::new(false)),
        }
    }
    /// Wraps a sink, charging the encoder to a shared budget.
    pub fn new_bounded(sink: S, budget: Budget) -> Self {
        Self {
            sink,
            codec: Writer::new_bounded(tokio::io::sink(), budget),
            waited: false,
            failed: Arc::new(AtomicBool::new(false)),
        }
    }
    /// Enables or disables compression for later writes.
    pub fn set_compression(&mut self, enabled: bool) {
        self.codec.set_compression(enabled);
    }
    /// Reports whether compression is enabled for later writes.
    pub fn compressing(&self) -> bool {
        self.codec.compressing()
    }
    /// Sends input in blocks, reporting the completed input prefix on failure.
    pub async fn write(&mut self, data: &[u8], patient: bool) -> Result<usize, WriteFailure> {
        let mut written = 0;
        for block in data.chunks(MAX_BLOCK) {
            if let Err(source) = self.write_block(block, patient).await {
                return Err(WriteFailure { written, source });
            }
            written += block.len();
        }
        Ok(written)
    }
    pub(crate) async fn write_with_deadline(
        &mut self,
        data: &[u8],
        deadline: &mut tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    ) -> Result<usize, WriteFailure> {
        let mut written = 0;
        for block in data.chunks(MAX_BLOCK) {
            if let Err(source) = self.block_with_deadline(block, Some(deadline), false).await {
                return Err(WriteFailure { written, source });
            }
            written += block.len();
        }
        Ok(written)
    }
    /// Reserves credit, then sends a nonempty block in one sink operation.
    pub async fn write_block(&mut self, data: &[u8], patient: bool) -> Result<(), WriteError> {
        self.block_with_deadline(data, None, patient).await
    }
    async fn block_with_deadline(
        &mut self,
        data: &[u8],
        mut deadline: Option<&mut tokio::sync::watch::Receiver<Option<tokio::time::Instant>>>,
        patient: bool,
    ) -> Result<(), WriteError> {
        if data.is_empty() || data.len() > MAX_BLOCK {
            return Err(Error::InvalidSize.into());
        }
        if self.failed.load(Ordering::Acquire) {
            return Err(WriteError::Interrupted);
        }
        let pin = self.codec.pin_encoder();
        let deflate = pin.is_some();
        let max = if deflate {
            data.len() + SLACK + 6
        } else {
            data.len() + 3
        };
        let (waited, permit) = if let Some(receiver) = deadline.as_mut() {
            let mut interrupted_wait = false;
            loop {
                let at = *receiver.borrow_and_update();
                if at.is_some_and(|d| tokio::time::Instant::now() >= d) {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "write deadline").into());
                }
                let timer = async {
                    match at {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    biased;
                    changed=receiver.changed()=> { if changed.is_err() { return Err(io::Error::new(io::ErrorKind::BrokenPipe,"deadline source closed").into()); } interrupted_wait=true; }
                    result=self.sink.reserve(max,patient)=> { let (waited,permit)=result?; break (waited || interrupted_wait, permit); }
                    ()=timer=> { return Err(io::Error::new(io::ErrorKind::TimedOut,"write deadline").into()); }
                }
            }
        } else {
            self.sink.reserve(max, patient).await?
        };
        self.waited = waited;
        let mut guard = SendGuard {
            failed: Arc::clone(&self.failed),
            complete: false,
        };
        let block = self
            .codec
            .make_reserved(data, deflate, data.len() >= 32768 && !waited)?;
        if let Err(error) = self.sink.write_reserved(permit, &block).await {
            if !deflate {
                guard.complete = true;
            }
            return Err(error.into());
        }
        if !deflate {
            self.codec.plain_sent(data.len());
        }
        guard.complete = true;
        drop(pin);
        Ok(())
    }
    pub(crate) async fn write_pair(
        &mut self,
        data: std::sync::Arc<Vec<u8>>,
        mut helper: super::Encoder,
    ) -> Result<super::Encoder, WriteError> {
        if self.failed.load(Ordering::Acquire) {
            return Err(WriteError::Interrupted);
        }
        if self.waited {
            self.write(&data, true).await.map_err(|e| e.source)?;
            return Ok(helper);
        }
        let Some(pin) = self.codec.pin_encoder() else {
            self.write(&data, true).await.map_err(|e| e.source)?;
            return Ok(helper);
        };
        let mut guard = SendGuard {
            failed: Arc::clone(&self.failed),
            complete: false,
        };
        helper.reset(&data[MAX_BLOCK - super::WINDOW..MAX_BLOCK]);
        let mut primary = self.codec.take_encoder().ok_or(Error::Encoder)?;
        let data_second = std::sync::Arc::clone(&data);
        let job = tokio::task::spawn_blocking(move || {
            let block = &data_second[MAX_BLOCK..];
            let result = if block.len() >= 32768 {
                helper.encode_block_fast(block)
            } else {
                helper.encode_block(block)
            };
            (helper, result)
        });
        let first = primary.encode_block_fast(&data[..MAX_BLOCK]);
        let _ = self.codec.replace_encoder(primary);
        let (helper, second) = job.await.map_err(|e| io::Error::other(e.to_string()))?;
        let first = first?;
        let second = second?;
        let mut waited = false;
        for (block, size) in [(&first, MAX_BLOCK), (&second, data.len() - MAX_BLOCK)] {
            let (late, permit) = self.sink.reserve(size + SLACK + 6, true).await?;
            waited |= late;
            self.sink.write_reserved(permit, block).await?;
            self.codec.sample(size, block.len());
        }
        self.waited = waited;
        let old = self.codec.replace_encoder(helper).ok_or(Error::Encoder)?;
        guard.complete = true;
        drop(pin);
        Ok(old)
    }
    /// Ends the direction and releases encoder memory.
    pub async fn shutdown(&mut self) -> Result<(), WriteError> {
        let result = self.sink.shutdown().await;
        self.codec.close_encoder();
        result?;
        Ok(())
    }
    pub(crate) fn budget(&self) -> Option<Budget> {
        self.codec.budget()
    }
    /// Gives up the encoder; subsequent blocks are plain.
    pub fn close_encoder(&mut self) {
        self.codec.close_encoder();
    }
    /// Returns the credit-aware sink.
    pub fn into_inner(self) -> S {
        self.sink
    }
}
