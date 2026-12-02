//! Application streams with optional bounded block compression.
use crate::{
    compress::{self, Budget, Reader, ReservedQueue, ReservedWriter, Sink},
    mux,
};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
    time::Instant,
};

/// Failure reading or writing an application stream.
#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    /// The underlying stream failed.
    #[error("stream: {0}")]
    Io(#[from] io::Error),
    /// The peer sent an invalid compressed block.
    #[error("malformed compressed stream")]
    Compression,
    /// The connection's compression memory budget was exhausted.
    #[error("compression memory exhausted")]
    CompressionMemory,
    /// The compression writer failed.
    #[error("compression writer: {0}")]
    Write(#[from] compress::QueueError),
    /// The stream could not be reset or closed.
    #[error("stream: {0}")]
    Session(#[from] mux::SessionError),
    /// The stream's sending side could not be closed.
    #[error("stream: {0}")]
    Reservation(#[from] mux::ReservationError),
}

#[derive(Debug)]
struct Permit {
    stream: mux::Stream,
    amount: usize,
    active: bool,
}
impl Drop for Permit {
    fn drop(&mut self) {
        if self.active {
            let _ = self.stream.write_reserved(&[], self.amount);
        }
    }
}
#[derive(Debug)]
struct StreamSink(mux::Stream);
impl Sink for StreamSink {
    type Permit = Permit;
    async fn reserve(&mut self, size: usize, patient: bool) -> io::Result<(bool, Permit)> {
        let waited = self
            .0
            .reserve(size, patient)
            .await
            .map_err(io::Error::other)?;
        Ok((
            waited,
            Permit {
                stream: self.0.clone(),
                amount: size,
                active: true,
            },
        ))
    }
    async fn write_reserved(&mut self, mut permit: Permit, block: &[u8]) -> io::Result<()> {
        let result = self
            .0
            .write_reserved(block, permit.amount)
            .map_err(io::Error::other);
        permit.active = false;
        result
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        self.0.close_write().map_err(io::Error::other)
    }
}
#[derive(Debug)]
enum ReadSide {
    Plain(mux::Stream),
    Compressed(Box<Reader<mux::Stream>>),
}
#[derive(Debug)]
enum WriteSide {
    Plain(Mutex<mux::Stream>),
    Compressed(ReservedQueue<StreamSink>),
}

/// A bidirectional application or extension stream.
///
/// Compression state and memory reservations are shared with other streams
/// on the same connection. Reads and writes can run concurrently.
#[derive(Debug)]
pub struct Stream {
    inner: mux::Stream,
    peer_key: crate::identity::Key,
    peer: Option<crate::network::Peer>,
    route: (bool, bool),
    guest: Option<crate::guest_server::GuestPeer>,
    read: Arc<Mutex<ReadSide>>,
    write: WriteSide,
    plain_only: bool,
}
impl Stream {
    pub(crate) fn new(
        stream: mux::Stream,
        peer_key: crate::identity::Key,
        peer: Option<crate::network::Peer>,
        route: (bool, bool),
        guest: Option<crate::guest_server::GuestPeer>,
        budget: Budget,
        compress_writes: bool,
    ) -> Self {
        let encoded = stream.encoding() == mux::ENCODING_DEFLATE;
        let (read, write) = if encoded {
            let reader = Reader::new_bounded(stream.clone(), budget.clone());
            let queue = ReservedQueue::new(ReservedWriter::new_bounded(
                StreamSink(stream.clone()),
                budget,
            ));
            queue.set_compression(compress_writes);
            (
                ReadSide::Compressed(Box::new(reader)),
                WriteSide::Compressed(queue),
            )
        } else {
            (
                ReadSide::Plain(stream.clone()),
                WriteSide::Plain(Mutex::new(stream.clone())),
            )
        };
        let read = Arc::new(Mutex::new(read));
        if let WriteSide::Compressed(queue) = &write {
            let ended = stream.clone();
            let read = Arc::clone(&read);
            let queue = queue.clone();
            tokio::spawn(async move {
                ended.ended().await;
                queue.close().await;
                if ended.failed() {
                    if let ReadSide::Compressed(reader) = &mut *read.lock().await {
                        reader.close();
                    }
                } else if ended.drained()
                    && let Ok(mut side) = read.try_lock()
                    && let ReadSide::Compressed(reader) = &mut *side
                {
                    reader.end_if_idle();
                }
            });
        }
        Self {
            inner: stream,
            peer_key,
            peer,
            route,
            guest,
            read,
            write,
            plain_only: !compress_writes,
        }
    }
    /// Whether this stream uses block encoding in both directions.
    pub fn compressed(&self) -> bool {
        matches!(self.write, WriteSide::Compressed(_))
    }
    /// The wire stream identifier.
    pub fn id(&self) -> u64 {
        self.inner.id()
    }
    /// The authenticated Noise key of the device on the other end.
    pub fn peer_key(&self) -> crate::identity::Key {
        self.peer_key
    }
    /// Peer details at connection time, or `None` if the peer was unknown to
    /// the local roster or the connection is not tracked by a network.
    pub fn peer(&self) -> Option<&crate::network::Peer> {
        self.peer.as_ref()
    }
    pub(crate) fn route(&self) -> (bool, bool) {
        self.route
    }
    /// Guest identity and grant, for a stream from an accepted guest.
    pub fn guest_peer(&self) -> Option<&crate::guest_server::GuestPeer> {
        self.guest.as_ref()
    }
    /// Enable or disable compression of subsequent writes on this stream.
    pub fn set_write_compression(&self, enabled: bool) {
        if let WriteSide::Compressed(queue) = &self.write {
            queue.set_compression(enabled && !self.plain_only);
        }
    }
    /// Set both read and write deadlines, or clear both with `None`.
    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.set_read_deadline(deadline);
        self.set_write_deadline(deadline);
    }
    /// Set the deadline for reads.
    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.inner.set_read_deadline(deadline);
    }
    /// Set the deadline for writes and draining.
    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        self.inner.set_write_deadline(deadline);
        if let WriteSide::Compressed(queue) = &self.write {
            queue.set_deadline(deadline);
        }
    }
    /// Read bytes from the peer; zero means that the peer closed its write side
    /// or that the supplied buffer is empty. An empty plain-stream read waits
    /// for data, closure, or an error; an empty compressed-stream read does not.
    pub async fn read(&self, output: &mut [u8]) -> Result<usize, StreamError> {
        let mut read = self.read.lock().await;
        match &mut *read {
            ReadSide::Plain(stream) if output.is_empty() => Ok(stream.read_empty().await?),
            ReadSide::Plain(stream) => Ok(stream.read(output).await?),
            ReadSide::Compressed(reader) => {
                // A reset discards decoded data as well as mux input.
                if self.inner.clone().read(&mut []).await? != 0 {
                    return Err(io::Error::other("invalid empty read").into());
                }
                match reader.read(output).await {
                    Ok(n) => {
                        if self.inner.drained() {
                            reader.end_if_idle();
                        }
                        Ok(n)
                    }
                    Err(compress::ReadError::Corrupt(_)) => {
                        let _ = self.inner.clone().reset(mux::CODE_CANCEL);
                        Err(StreamError::Compression)
                    }
                    Err(compress::ReadError::Memory) => {
                        let _ = self.inner.clone().reset(mux::CODE_REFUSED);
                        Err(StreamError::CompressionMemory)
                    }
                    Err(compress::ReadError::Io(e)) => Err(StreamError::Io(e)),
                    Err(compress::ReadError::Closed) => Ok(self.inner.clone().read(output).await?),
                }
            }
        }
    }
    /// Write bytes, returning the number accepted.
    pub async fn write(&self, data: &[u8]) -> Result<usize, StreamError> {
        match &self.write {
            WriteSide::Plain(stream) => Ok(stream.lock().await.write(data).await?),
            WriteSide::Compressed(queue) => {
                if data.is_empty() {
                    return Ok(0);
                }
                if let Some(error) = self.inner.write_error() {
                    return Err(error.into());
                }
                match queue.write(data).await {
                    Err(compress::QueueError::Closed) => Err(self
                        .inner
                        .write_error()
                        .unwrap_or(mux::ReservationError::WriteClosed)
                        .into()),
                    result => Ok(result?),
                }
            }
        }
    }
    /// Wait for accepted writes to drain.
    pub async fn flush(&self) -> Result<(), StreamError> {
        match &self.write {
            WriteSide::Plain(stream) => Ok(stream.lock().await.flush().await?),
            WriteSide::Compressed(queue) => Ok(queue.flush().await?),
        }
    }
    /// Wait for queued compressed writes; uncompressed writes need no drain.
    pub async fn drain(&self) -> Result<(), StreamError> {
        match &self.write {
            WriteSide::Plain(_) => Ok(()),
            WriteSide::Compressed(queue) => Ok(queue.drain().await?),
        }
    }
    /// Finish the sending direction after accepted writes.
    pub async fn close_write(&self) -> Result<(), StreamError> {
        match &self.write {
            WriteSide::Plain(_) => Ok(self.inner.close_write()?),
            WriteSide::Compressed(queue) => Ok(queue.close_write().await?),
        }
    }
    /// Close the stream gracefully, preserving accepted writes.
    pub async fn close(&self) -> Result<(), StreamError> {
        match &self.write {
            WriteSide::Plain(_) => Ok(self.inner.close()?),
            WriteSide::Compressed(queue) => {
                self.inner.close_read();
                let result = queue.close_write().await;
                if let ReadSide::Compressed(reader) = &mut *self.read.lock().await {
                    reader.close();
                }
                Ok(result?)
            }
        }
    }
    /// Wait until the stream resets, both directions close, or its session fails.
    pub async fn ended(&self) {
        self.inner.ended().await;
    }
    /// Reset the stream with a protocol or application code.
    pub async fn reset(&self, code: u64) -> Result<(), StreamError> {
        self.inner.clone().reset(code)?;
        if let WriteSide::Compressed(queue) = &self.write {
            queue.close().await;
        }
        if let ReadSide::Compressed(reader) = &mut *self.read.lock().await {
            reader.close();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::{io::AsyncWriteExt, sync::Notify};

    struct BlockedRecords(Arc<Notify>);
    impl mux::RecordTransport for BlockedRecords {
        async fn send_record(&self, _: &[u8]) -> io::Result<()> {
            self.0.notify_one();
            std::future::pending().await
        }
        async fn receive_record(&self, _: &mut [u8]) -> io::Result<usize> {
            std::future::pending().await
        }
        async fn close(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn compressed_drain_honors_deadline_while_queue_is_blocked() {
        let writing = Arc::new(Notify::new());
        let session = mux::Session::new(
            Arc::new(BlockedRecords(writing.clone())),
            mux::Config {
                dialer: true,
                encodings: true,
                max_conn_buffer: 65_540,
                ..Default::default()
            },
        )
        .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), writing.notified())
            .await
            .unwrap();
        let encoded = session
            .open_encoded_stream(0, mux::ENCODING_DEFLATE)
            .await
            .unwrap();
        let mut filler = session.open_service_stream(0).await.unwrap();
        filler.write_all(&vec![1; 65_536]).await.unwrap();
        let stream = Arc::new(Stream::new(
            encoded,
            [0; 32],
            None,
            (false, false),
            None,
            Budget::new(4 << 20),
            true,
        ));
        let first_stream = stream.clone();
        let first = tokio::spawn(async move { first_stream.write(&[1; 100]).await });
        tokio::task::yield_now().await;
        tokio::time::timeout(std::time::Duration::from_secs(1), stream.write(&[2; 100]))
            .await
            .unwrap()
            .unwrap();
        stream.set_write_deadline(Some(Instant::now() + std::time::Duration::from_millis(30)));
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), stream.drain())
            .await
            .unwrap();
        assert!(matches!(
            result,
            Err(StreamError::Write(compress::QueueError::Deadline { .. }))
        ));
        first.abort();
        session.close();
    }
}
