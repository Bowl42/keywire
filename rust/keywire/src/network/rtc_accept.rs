//! Admission of a path bound to an authenticated signaling peer.

use super::{Error, Network, SharedPath, now_ms};
use crate::{connection, identity::Key, noise::Pattern, path::Path};
use std::{sync::Arc, time::Duration};

struct CloseOnDrop<P: Path + 'static> {
    path: Option<Arc<P>>,
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    timeout: Duration,
}

impl<P: Path + 'static> Drop for CloseOnDrop<P> {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else { return };
        let permit = self.permit.take();
        let timeout = self.timeout;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(timeout, path.close()).await;
            });
        }
    }
}

impl Network {
    /// Accept a peer-to-peer path offered by an authenticated device.
    ///
    /// The caller must obtain `offered` from the authenticated connection
    /// that carried the offer. Only an admitted device using IK and the same
    /// Noise key may establish the new direct connection. The pending
    /// handshake limit and configured handshake timeout apply.
    pub async fn accept_rtc_path<P: Path + 'static>(
        &self,
        path: P,
        offered: Key,
    ) -> Result<connection::Conn, Error> {
        let path = Arc::new(path);
        if self.is_closed() {
            let _ = path.close().await;
            return Err(Error::Closed);
        }
        self.start();
        let admitted = match self.0.cfg.roster.snapshot() {
            Ok(roster) => roster.admit(&offered, now_ms()).is_some(),
            Err(error) => {
                let _ = path.close().await;
                return Err(error.into());
            }
        };
        if !admitted {
            let _ = path.close().await;
            return Err(Error::NotAdmitted);
        }
        let permit = match self.permit() {
            Ok(permit) => permit,
            Err(error) => {
                let _ = path.close().await;
                return Err(error);
            }
        };
        // Keep the slot until cancellation cleanup finishes, bounding both
        // pending handshakes and asynchronous path closures together.
        let mut guard = CloseOnDrop {
            path: Some(path.clone()),
            permit: Some(permit),
            timeout: self.0.cfg.limits.handshake_timeout,
        };
        self.0.lock().sync_setup_started = true;
        let first = tokio::select! {
            result = connection::read_first(path.as_ref(), self.0.cfg.limits.handshake_timeout) => result?,
            _ = self.wait_closed() => {
                let _ = path.close().await;
                return Err(Error::Closed);
            }
        };
        if first.pattern() != Pattern::Ik {
            let _ = path.close().await;
            return Err(connection::Error::UnsupportedPattern.into());
        }
        let result = self
            .accept_first_route_elapsed(
                SharedPath(path),
                &first,
                None,
                Duration::ZERO,
                None,
                Some(offered),
            )
            .await;
        if result.is_ok() {
            guard.path = None;
        }
        result
    }
}
