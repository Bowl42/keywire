//! Bounded revocation push streams for guest connections.

use crate::{guest, mux, roster::store::Roster};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The guest revocation service number.
pub const SERVICE: u8 = 8;

/// A revocation stream failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The stream failed or was reset.
    #[error("revocation stream: {0}")]
    Io(#[from] std::io::Error),
    /// The batch was malformed or outside its limits.
    #[error("invalid revocation batch")]
    Decode,
    /// The local roster could not be read.
    #[error("roster: {0}")]
    Roster(#[from] crate::roster::store::Error),
    /// The batch was refused by the receiving roster.
    #[error("revocation batch refused: {0}")]
    Refused(&'static str),
    /// The push exceeded its deadline.
    #[error("revocation push timed out")]
    Timeout,
    /// The multiplexer could not open the service stream.
    #[error("session: {0}")]
    Session(#[from] mux::SessionError),
}

/// Reads one bounded frame. A clean EOF between frames ends a push.
pub async fn read_batch<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<Vec<u8>>>, Error> {
    let mut header = [0_u8; 4];
    if reader.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut header[1..]).await?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > guest::MAX_FRAME {
        return Err(Error::Decode);
    }
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&header);
    frame.resize(4 + len, 0);
    reader.read_exact(&mut frame[4..]).await?;
    let (records, _) = guest::decode_revocations(&frame).map_err(|_| Error::Decode)?;
    Ok(Some(records))
}

/// Writes a complete push and waits until the receiver acknowledges it by
/// closing its write side. Empty sets do not open or write a stream.
pub async fn push(
    session: &mux::Session,
    records: &[Vec<u8>],
    timeout: Duration,
) -> Result<(), Error> {
    if records.is_empty() {
        return Ok(());
    }
    let frames = guest::revocation_frames(records).map_err(|_| Error::Decode)?;
    tokio::time::timeout(timeout, async {
        let mut stream = session.open_service_stream(SERVICE).await?;
        struct Cancel(mux::Stream, bool);
        impl Drop for Cancel {
            fn drop(&mut self) {
                if self.1 {
                    let _ = self.0.reset(mux::CODE_CANCEL);
                }
            }
        }
        let mut cancel = Cancel(stream.clone(), true);
        let result = async {
            for frame in frames {
                stream.write_all(&frame).await?;
            }
            stream.close_write().map_err(std::io::Error::other)?;
            let mut byte = [0_u8; 1];
            if stream.read(&mut byte).await? != 0 {
                return Err(Error::Decode);
            }
            Ok(())
        }
        .await;
        if result.is_ok() {
            cancel.1 = false;
        }
        result
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Receives and applies batches in order, acknowledging only after all have
/// been applied. Earlier successful batches remain applied on a later refusal.
/// The callback must persist each batch before returning success.
pub async fn receive<S, F>(mut stream: S, timeout: Duration, mut apply: F) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(&[Vec<u8>]) -> Result<(), &'static str>,
{
    tokio::time::timeout(timeout, async {
        while let Some(batch) = read_batch(&mut stream).await? {
            apply(&batch).map_err(Error::Refused)?;
        }
        stream.shutdown().await?;
        Ok(())
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Serializes revocation pushes on one guest connection.
#[derive(Debug, Default)]
pub struct Receiver {
    active: std::sync::atomic::AtomicBool,
}

impl Receiver {
    /// Processes a mux service stream, refusing simultaneous pushes and
    /// resetting refused batches with the protocol's refused code.
    pub async fn serve<F>(
        &self,
        mut stream: mux::Stream,
        timeout: Duration,
        apply: F,
    ) -> Result<(), Error>
    where
        F: FnMut(&[Vec<u8>]) -> Result<(), &'static str>,
    {
        use std::sync::atomic::Ordering;
        if self
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = stream.reset(mux::CODE_REFUSED);
            return Err(Error::Refused("busy"));
        }
        struct Release<'a>(&'a std::sync::atomic::AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _release = Release(&self.active);
        let result = receive(stream.clone(), timeout, apply).await;
        if let Err(error) = &result {
            let code = match error {
                Error::Decode | Error::Refused(_) => mux::CODE_REFUSED,
                _ => mux::CODE_CANCEL,
            };
            let _ = stream.reset(code);
        }
        result
    }
}

/// Starts the single coalescing push worker for a shared network guest.
/// It pushes immediately and after changes settle, until the session closes.
/// Dropping the task is unnecessary; it unregisters its watcher on exit.
pub fn start_pusher(
    session: mux::Session,
    roster: Arc<Roster>,
    timeout: Duration,
    debounce: Duration,
) -> Result<tokio::task::JoinHandle<()>, Error> {
    let (changed, mut changes) = tokio::sync::mpsc::channel::<()>(1);
    let id = roster.watch(Arc::new(move || {
        let _ = changed.try_send(());
    }))?;
    struct WatchGuard(Arc<Roster>, u64);
    impl Drop for WatchGuard {
        fn drop(&mut self) {
            let _ = self.0.unwatch(self.1);
        }
    }
    let guard = WatchGuard(roster.clone(), id);
    Ok(tokio::spawn(async move {
        let _guard = guard;
        let mut last = Vec::new();
        let mut first = true;
        loop {
            if !first {
                tokio::select! {
                    _ = session.closed() => break,
                    notification = changes.recv() => if notification.is_none() { break },
                }
                loop {
                    tokio::select! {
                        _ = session.closed() => return,
                        notification = changes.recv() => if notification.is_none() { return; },
                        _ = tokio::time::sleep(debounce) => break,
                    }
                }
            }
            first = false;
            let Ok(snapshot) = roster.snapshot() else {
                continue;
            };
            let set = snapshot.revocations();
            if set != last {
                last = set;
                tokio::select! {
                    _ = session.closed() => break,
                    _ = push(&session, &last, timeout) => {},
                }
            }
        }
    }))
}
