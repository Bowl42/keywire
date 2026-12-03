//! WebRTC data-channel message path.

use super::{MAX_WIRE_MESSAGE, Path};
use std::{fmt, future::Future, io, sync::Arc};
use tokio::sync::{Mutex, watch};

/// A reliable, ordered, negotiated WebRTC data channel and its peer connection.
///
/// Implementations must retain message boundaries, reject messages that do not
/// fit the supplied buffer, and wake pending reads and writes when closed.
pub trait DataChannel: Send + Sync + 'static {
    /// Receive a message, returning its byte length and whether it is text.
    fn receive(&self, buffer: &mut [u8]) -> impl Future<Output = io::Result<(usize, bool)>> + Send;
    /// Send one binary message, waiting for write capacity.
    fn send(&self, message: &[u8]) -> impl Future<Output = io::Result<()>> + Send;
    /// Close both the channel and its peer connection.
    fn close(&self) -> impl Future<Output = io::Result<()>> + Send;
}

/// A bounded message path over a negotiated WebRTC data channel.
///
/// Cancellation of an in-flight read or write closes the path. Calls in each
/// direction are serialized; each received message must be binary.
pub struct RtcPath<C: DataChannel> {
    channel: Arc<C>,
    read: Mutex<()>,
    write: Mutex<()>,
    closing: watch::Sender<bool>,
    stopped: watch::Receiver<bool>,
}
impl<C: DataChannel> fmt::Debug for RtcPath<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RtcPath")
            .field("closed", &*self.closing.borrow())
            .finish_non_exhaustive()
    }
}
impl<C: DataChannel> Drop for RtcPath<C> {
    fn drop(&mut self) {
        self.closing.send_replace(true);
    }
}
struct Guard<'a> {
    closing: &'a watch::Sender<bool>,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.closing.send_replace(true);
        }
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "rtc path closed")
}
impl<C: DataChannel> RtcPath<C> {
    /// Create a path in a Tokio runtime, taking ownership of the channel.
    pub fn new(channel: C) -> Self {
        let channel = Arc::new(channel);
        let (closing, mut close_rx) = watch::channel(false);
        let (stopped_tx, stopped) = watch::channel(false);
        let closer = Arc::clone(&channel);
        tokio::spawn(async move {
            if !*close_rx.borrow() {
                let _ = close_rx.changed().await;
            }
            let _ = closer.close().await;
            stopped_tx.send_replace(true);
        });
        Self {
            channel,
            read: Mutex::new(()),
            write: Mutex::new(()),
            closing,
            stopped,
        }
    }
}
impl<C: DataChannel> Path for RtcPath<C> {
    fn is_webrtc(&self) -> bool {
        true
    }
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        let mut guard = Guard {
            closing: &self.closing,
            armed: true,
        };
        if message.len() > MAX_WIRE_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "message exceeds limit",
            ));
        }
        let mut closed_rx = self.closing.subscribe();
        if *closed_rx.borrow() {
            return Err(closed());
        }
        let operation = async {
            let _lock = self.write.lock().await;
            self.channel.send(message).await
        };
        let result = tokio::select! { biased; _ = closed_rx.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut guard = Guard {
            closing: &self.closing,
            armed: true,
        };
        let mut closed_rx = self.closing.subscribe();
        if *closed_rx.borrow() {
            return Err(closed());
        }
        let operation = async {
            let _lock = self.read.lock().await;
            // The extra byte lets a channel report a message larger than the
            // wire limit without allocating according to a peer's length.
            let mut bytes = vec![0; MAX_WIRE_MESSAGE + 1];
            let (len, text) = self.channel.receive(&mut bytes).await?;
            if text || len > MAX_WIRE_MESSAGE || len > buffer.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid data channel message",
                ));
            }
            buffer[..len].copy_from_slice(&bytes[..len]);
            Ok(len)
        };
        let result = tokio::select! { biased; _ = closed_rx.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
    async fn close(&self) -> io::Result<()> {
        self.closing.send_replace(true);
        let mut stopped = self.stopped.clone();
        if !*stopped.borrow() {
            let _ = stopped.changed().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;
    #[derive(Debug)]
    struct Fake {
        incoming: Mutex<mpsc::Receiver<(Vec<u8>, bool)>>,
        outgoing: mpsc::Sender<(Vec<u8>, bool)>,
        closed: watch::Sender<bool>,
    }
    impl DataChannel for Fake {
        async fn receive(&self, buffer: &mut [u8]) -> io::Result<(usize, bool)> {
            let mut rx = self.incoming.lock().await;
            let (message, text) = rx.recv().await.ok_or_else(closed)?;
            if message.len() > buffer.len() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            buffer[..message.len()].copy_from_slice(&message);
            Ok((message.len(), text))
        }
        async fn send(&self, message: &[u8]) -> io::Result<()> {
            self.outgoing
                .send((message.to_vec(), false))
                .await
                .map_err(|_| closed())
        }
        async fn close(&self) -> io::Result<()> {
            self.closed.send_replace(true);
            Ok(())
        }
    }
    type FakePair = (
        RtcPath<Fake>,
        mpsc::Sender<(Vec<u8>, bool)>,
        watch::Receiver<bool>,
    );
    fn pair() -> FakePair {
        let (tx, rx) = mpsc::channel(1);
        let (out, _out_rx) = mpsc::channel(1);
        let (closed, closed_rx) = watch::channel(false);
        (
            RtcPath::new(Fake {
                incoming: Mutex::new(rx),
                outgoing: out,
                closed,
            }),
            tx,
            closed_rx,
        )
    }
    #[tokio::test]
    async fn accepts_maximum_binary_message() {
        let (path, tx, _) = pair();
        tx.send((vec![3; MAX_WIRE_MESSAGE], false)).await.unwrap();
        let mut bytes = vec![0; MAX_WIRE_MESSAGE];
        assert_eq!(path.receive(&mut bytes).await.unwrap(), MAX_WIRE_MESSAGE);
        assert!(bytes.iter().all(|&b| b == 3));
        path.close().await.unwrap();
    }
    #[tokio::test]
    async fn text_and_oversized_messages_close_the_path() {
        for (size, text) in [(1, true), (MAX_WIRE_MESSAGE + 1, false)] {
            let (path, tx, mut closed_rx) = pair();
            tx.send((vec![0; size], text)).await.unwrap();
            assert!(path.receive(&mut vec![0; MAX_WIRE_MESSAGE]).await.is_err());
            if !*closed_rx.borrow() {
                closed_rx.changed().await.unwrap();
            }
            assert!(*closed_rx.borrow());
        }
    }
    #[tokio::test]
    async fn cancelling_read_closes_the_channel() {
        let (path, _tx, mut closed_rx) = pair();
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(10),
                path.receive(&mut [0; 4])
            )
            .await
            .is_err()
        );
        if !*closed_rx.borrow() {
            closed_rx.changed().await.unwrap();
        }
        assert!(*closed_rx.borrow());
    }
    #[tokio::test]
    async fn rejects_oversized_write() {
        let (path, _tx, mut closed_rx) = pair();
        assert!(path.send(&vec![0; MAX_WIRE_MESSAGE + 1]).await.is_err());
        if !*closed_rx.borrow() {
            closed_rx.changed().await.unwrap();
        }
        assert!(*closed_rx.borrow());
    }
}
