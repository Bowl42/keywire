//! Wire operations shared by node and relay forwarding.
//!
//! Authorization and concurrency limits belong to the carrier that calls these
//! operations. A forward carries only bytes; it does not authenticate either
//! endpoint. The caller must run an end-to-end handshake over the result.

/// Network integration for Node forwarding.
pub mod network;
/// Node-side forwarding service.
pub mod node;

use std::{io, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::mux::{self, Session, Stream};

/// Service on which a device requests a forward.
pub const SERVICE_REQUEST: u8 = 2;
/// Service on which a carrier delivers a forwarded connection.
pub const SERVICE_DELIVER: u8 = 3;
/// Service on which a relay delivers an invite pairing.
pub const SERVICE_PAIR: u8 = 4;
/// Service on which a relay delivers a knock.
pub const SERVICE_KNOCK: u8 = 5;
/// Default maximum simultaneous forwards requested on a node connection.
pub const FORWARDS_PER_CONNECTION: usize = 8;
/// Default maximum simultaneous forwards through a node.
pub const FORWARDS_PER_NODE: usize = 64;
/// Default maximum delivered forwards on a connection.
pub const FORWARDED_PER_CONNECTION: usize = 32;
/// Default time to read a forwarding request.
pub const SERVICE_TIMEOUT: Duration = Duration::from_secs(5);
const COPY_BUFFER: usize = 32 * 1024;

/// A forwarding refusal or transport failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Target is not admitted to the network.
    #[error("forward target is not admitted")]
    NotAdmitted,
    /// No usable connection reaches the target.
    #[error("forward target is unreachable")]
    Unreachable,
    /// A forwarding limit was reached.
    #[error("forward carrier is busy")]
    Busy,
    /// The carrier refuses this request.
    #[error("forward refused")]
    Refused,
    /// The carrier replied with an unknown status byte.
    #[error("unknown forward status {0}")]
    UnknownStatus(u8),
    /// The request exceeded its deadline.
    #[error("forward setup timed out")]
    Timeout,
    /// The underlying mux could not open a stream.
    #[error("forward mux: {0}")]
    Mux(#[from] mux::SessionError),
    /// The forwarded end-to-end handshake failed.
    #[error(transparent)]
    Handshake(#[from] crate::connection::Error),
    /// A stream read or write failed.
    #[error("forward stream: {0}")]
    Io(#[from] io::Error),
}

/// Interpret the single byte returned by a forwarding carrier.
pub fn status(byte: u8) -> Result<(), Error> {
    match byte {
        1 => Ok(()),
        2 => Err(Error::NotAdmitted),
        3 => Err(Error::Unreachable),
        4 => Err(Error::Busy),
        5 => Err(Error::Refused),
        other => Err(Error::UnknownStatus(other)),
    }
}

struct ResetOnDrop(Option<Stream>);
impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(mut stream) = self.0.take() {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}

/// Ask a carrier to forward to a key (32 bytes) or relay Node ID (16 bytes).
///
/// The deadline covers both stream opening and the status response. A failed
/// or cancelled request resets its stream. The returned stream is ready for an
/// end-to-end framed handshake.
pub async fn request(session: &Session, target: &[u8], timeout: Duration) -> Result<Stream, Error> {
    if target.len() != 16 && target.len() != 32 {
        return Err(Error::Refused);
    }
    tokio::time::timeout(timeout, async {
        let mut stream = session.open_service_stream(SERVICE_REQUEST).await?;
        let mut reset = ResetOnDrop(Some(stream.clone()));
        stream.write_all(target).await?;
        let reply = stream.read_u8().await?;
        status(reply)?;
        reset.0 = None;
        Ok(stream)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Request a forwarded stream and authenticate the target end to end with IK.
///
/// `target` is a relay Node ID or a forwarding Node's target Noise key. The
/// deadline covers opening the stream and completing the device handshake.
/// The returned connection is independent of a `Network` registry.
pub async fn dial_device(
    carrier: &Session,
    target: &[u8],
    config: &crate::connection::HandshakeConfig,
    remote: crate::identity::Key,
    credentials: &[&[u8]],
    mux_config: mux::Config,
    timeout: Duration,
) -> Result<crate::connection::Conn, Error> {
    tokio::time::timeout(timeout, async {
        let stream = request(carrier, target, timeout).await?;
        let path = crate::path::FramedStream::from_mux(stream);
        Ok(crate::connection::dial(path, config, remote, credentials, mux_config).await?)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Read a fixed-size target from a forwarding request within the deadline.
///
/// `N` is normally 16 for relays and 32 for nodes. A failed or cancelled
/// read resets the stream.
pub async fn read_target<const N: usize>(
    stream: &mut Stream,
    timeout: Duration,
) -> Result<[u8; N], Error> {
    if N != 16 && N != 32 {
        return Err(Error::Refused);
    }
    let mut reset = ResetOnDrop(Some(stream.clone()));
    let mut target = [0; N];
    tokio::time::timeout(timeout, stream.read_exact(&mut target))
        .await
        .map_err(|_| Error::Timeout)??;
    reset.0 = None;
    Ok(target)
}

/// Send a refusal and close the write side without waiting for more credit.
pub fn refuse(stream: &Stream, reason: u8) -> Result<(), mux::SessionError> {
    stream.reply_and_close(reason)
}

async fn copy(mut source: Stream, mut destination: Stream) -> io::Result<()> {
    let mut buffer = [0; COPY_BUFFER];
    loop {
        let count = source.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        destination.write_all(&buffer[..count]).await?;
    }
}

/// Join two mux streams until either direction or carrier ends.
///
/// Both legs are reset with cancel when the first copy ends or this future is
/// dropped. Each direction uses a fixed 32 KiB buffer.
pub async fn pipe(first: Stream, second: Stream) {
    let _first_reset = ResetOnDrop(Some(first.clone()));
    let _second_reset = ResetOnDrop(Some(second.clone()));
    tokio::select! {
        _ = copy(first.clone(), second.clone()) => {},
        _ = copy(second, first) => {},
    }
}
