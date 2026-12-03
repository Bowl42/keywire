//! Bounded, ordered message paths and encrypted mux records.

use std::{future::Future, io};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{Mutex, watch},
};

use crate::{mux, noise};

mod rtc;
mod websocket;
pub use rtc::{DataChannel, RtcPath};
pub use websocket::{SUBPROTOCOL, WebSocketError, WebSocketPath};

/// Maximum size of a device path message, including its handshake header.
pub const MAX_WIRE_MESSAGE: usize = noise::MAX_MESSAGE + 2;
/// Maximum size of a relay path message, including its network header.
pub const MAX_RELAY_WIRE_MESSAGE: usize = noise::MAX_MESSAGE + 34;

/// An ordered, reliable path of complete messages.
///
/// Calls in each direction are serialized. Closing wakes pending operations.
pub trait Path: Send + Sync {
    /// Send one bounded message.
    fn send(&self, message: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Receive one message, rejecting one larger than the supplied buffer.
    fn receive(&self, buffer: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// This end's socket view when the path is directly over a loopback socket.
    fn loopback_view(&self) -> Option<crate::compress::loopback::View> {
        None
    }
    /// Whether this path uses a WebRTC data channel.
    fn is_webrtc(&self) -> bool {
        false
    }
    /// Close the path and wake pending operations.
    fn close(&self) -> impl Future<Output = io::Result<()>> + Send;
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "path closed")
}
fn oversized() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "message exceeds limit")
}

/// A message path using four-byte big-endian lengths over a byte stream.
#[derive(Debug)]
pub struct FramedStream<T> {
    read: Mutex<Option<ReadHalf<T>>>,
    write: Mutex<Option<WriteHalf<T>>>,
    closed: watch::Sender<bool>,
    reset: Option<mux::Stream>,
}
impl<T> Drop for FramedStream<T> {
    fn drop(&mut self) {
        if let Some(stream) = &self.reset {
            let _ = stream.clone().reset(mux::CODE_CANCEL);
        }
    }
}

// Dropping a partially completed frame must close the underlying stream.
struct FramedGuard<'a, T> {
    path: &'a FramedStream<T>,
    armed: bool,
}
impl<T> Drop for FramedGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.path.closed.send_replace(true);
            if let Some(stream) = &self.path.reset {
                let _ = stream.clone().reset(mux::CODE_CANCEL);
            }
            if let Ok(mut read) = self.path.read.try_lock() {
                read.take();
            }
            if let Ok(mut write) = self.path.write.try_lock() {
                write.take();
            }
        }
    }
}

impl<T: AsyncRead + AsyncWrite> FramedStream<T> {
    /// Wrap a bidirectional byte stream.
    pub fn new(stream: T) -> Self {
        let (read, write) = tokio::io::split(stream);
        let (closed, _) = watch::channel(false);
        Self {
            read: Mutex::new(Some(read)),
            write: Mutex::new(Some(write)),
            closed,
            reset: None,
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> FramedStream<T> {
    /// Receive a message using a buffer obtained after its length is validated.
    ///
    /// The buffer is reused when its capacity is sufficient; otherwise a new
    /// buffer is allocated only after checking the wire limit. Cancellation or
    /// an invalid or incomplete frame closes the path.
    pub async fn receive_pooled<F>(&self, get: F) -> io::Result<Vec<u8>>
    where
        F: FnOnce() -> Vec<u8> + Send,
    {
        let mut guard = FramedGuard {
            path: self,
            armed: true,
        };
        let mut signal = self.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let operation = async {
            let mut slot = self.read.lock().await;
            let read = slot.as_mut().ok_or_else(closed)?;
            let mut header = [0; 4];
            read.read_exact(&mut header).await?;
            let len = u32::from_be_bytes(header) as usize;
            if len > MAX_WIRE_MESSAGE {
                return Err(oversized());
            }
            let mut buffer = get();
            if buffer.capacity() < len {
                buffer = Vec::with_capacity(len);
            }
            buffer.resize(len, 0);
            read.read_exact(&mut buffer).await?;
            Ok(buffer)
        };
        let result = tokio::select! { biased; _ = signal.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
}

impl FramedStream<mux::Stream> {
    /// Wrap a mux stream, resetting it when the path closes or is cancelled.
    ///
    /// This is useful when carrying a framed connection inside another
    /// connection: path failure aborts both directions of the outer stream.
    pub fn from_mux(stream: mux::Stream) -> Self {
        let mut path = Self::new(stream.clone());
        path.reset = Some(stream);
        path
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Path for FramedStream<T> {
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        if message.len() > MAX_WIRE_MESSAGE {
            let _ = self.close().await;
            return Err(oversized());
        }
        let mut guard = FramedGuard {
            path: self,
            armed: true,
        };
        let mut signal = self.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let operation = async {
            let mut slot = self.write.lock().await;
            let write = slot.as_mut().ok_or_else(closed)?;
            write
                .write_all(&(message.len() as u32).to_be_bytes())
                .await?;
            write.write_all(message).await
        };
        let result = tokio::select! { biased; _ = signal.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut guard = FramedGuard {
            path: self,
            armed: true,
        };
        let mut signal = self.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let operation = async {
            let mut slot = self.read.lock().await;
            let read = slot.as_mut().ok_or_else(closed)?;
            let mut header = [0; 4];
            read.read_exact(&mut header).await?;
            let len = u32::from_be_bytes(header) as usize;
            if len > MAX_WIRE_MESSAGE || len > buffer.len() {
                return Err(oversized());
            }
            read.read_exact(&mut buffer[..len]).await?;
            Ok(len)
        };
        let result = tokio::select! { biased; _ = signal.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
    async fn close(&self) -> io::Result<()> {
        self.closed.send_replace(true);
        if let Some(stream) = &self.reset {
            let _ = stream.clone().reset(mux::CODE_CANCEL);
        }
        self.read.lock().await.take();
        self.write.lock().await.take();
        Ok(())
    }
}

/// A Noise-encrypted record channel over a message path.
#[derive(Debug)]
pub struct NoiseTransport<P> {
    path: P,
    send: Mutex<noise::Cipher>,
    receive: Mutex<noise::Cipher>,
}

impl<P> NoiseTransport<P> {
    /// Construct a channel from the completed handshake's directional ciphers.
    pub fn new(path: P, send: noise::Cipher, receive: noise::Cipher) -> Self {
        Self {
            path,
            send: Mutex::new(send),
            receive: Mutex::new(receive),
        }
    }
}

impl<P: Path> mux::RecordTransport for NoiseTransport<P> {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        if record.len() > mux::MAX_RECORD {
            let _ = self.path.close().await;
            return Err(oversized());
        }
        let mut cipher = self.send.lock().await;
        let message = cipher.encrypt(record).map_err(io::Error::other)?;
        let result = self.path.send(&message).await;
        if result.is_err() {
            let _ = self.path.close().await;
        }
        result
    }
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut cipher = self.receive.lock().await;
        let mut message = vec![0; noise::MAX_MESSAGE];
        let result = async {
            let len = self.path.receive(&mut message).await?;
            if len > message.len() {
                return Err(oversized());
            }
            message.truncate(len);
            cipher
                .decrypt_in_place(&[], &mut message)
                .map_err(io::Error::other)?;
            if message.len() > buffer.len() {
                return Err(oversized());
            }
            buffer[..message.len()].copy_from_slice(&message);
            Ok(message.len())
        }
        .await;
        if result.is_err() {
            let _ = self.path.close().await;
        }
        result
    }
    async fn close(&self) -> io::Result<()> {
        self.path.close().await
    }
}
