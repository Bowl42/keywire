//! Bounded descriptions exchanged over the peer-to-peer signaling stream.

use crate::{
    mux,
    path::{FramedStream, Path},
};
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};

/// Maximum length, in bytes, of a peer-to-peer session description.
pub const MAX_RTC_DESCRIPTION: usize = 16 * 1024;

/// A failed peer-to-peer session description exchange.
#[derive(Debug, thiserror::Error)]
pub enum RtcSignalError {
    /// The description exceeds the protocol limit.
    #[error("session description exceeds limit")]
    TooLarge,
    /// The description is not UTF-8 text.
    #[error("session description is not UTF-8")]
    InvalidText,
    /// The underlying stream failed or was closed.
    #[error("signaling stream: {0}")]
    Io(#[from] io::Error),
}

/// A framed exchange of complete peer-to-peer session descriptions.
///
/// Dropping a pending send or receive closes the underlying framed path.
#[derive(Debug)]
pub struct RtcSignal<T> {
    path: FramedStream<T>,
}

impl<T: AsyncRead + AsyncWrite> RtcSignal<T> {
    /// Wrap a bidirectional byte stream using keywire's four-byte framing.
    pub fn new(stream: T) -> Self {
        Self {
            path: FramedStream::new(stream),
        }
    }
}

impl RtcSignal<mux::Stream> {
    /// Wrap a mux signaling stream, resetting it when the path is closed.
    pub fn from_mux(stream: mux::Stream) -> Self {
        Self {
            path: FramedStream::from_mux(stream),
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> RtcSignal<T> {
    /// Send one bounded UTF-8 offer or answer.
    pub async fn send(&self, description: &str) -> Result<(), RtcSignalError> {
        if description.len() > MAX_RTC_DESCRIPTION {
            let _ = self.path.close().await;
            return Err(RtcSignalError::TooLarge);
        }
        self.path.send(description.as_bytes()).await?;
        Ok(())
    }

    /// Receive one bounded UTF-8 offer or answer.
    ///
    /// A description exceeding the limit or containing invalid text closes
    /// the signaling path before returning an error.
    pub async fn receive(&self) -> Result<String, RtcSignalError> {
        let mut buffer = vec![0; MAX_RTC_DESCRIPTION];
        let len = match self.path.receive(&mut buffer).await {
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(RtcSignalError::TooLarge);
            }
            Err(error) => return Err(error.into()),
        };
        if len > MAX_RTC_DESCRIPTION {
            let _ = self.path.close().await;
            return Err(RtcSignalError::TooLarge);
        }
        buffer.truncate(len);
        match String::from_utf8(buffer) {
            Ok(description) => Ok(description),
            Err(_) => {
                let _ = self.path.close().await;
                Err(RtcSignalError::InvalidText)
            }
        }
    }

    /// Close the exchange and wake any pending operations.
    pub async fn close(&self) -> Result<(), RtcSignalError> {
        self.path.close().await?;
        Ok(())
    }
}
