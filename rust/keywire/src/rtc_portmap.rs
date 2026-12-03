//! Router-assisted ICE candidates for WebRTC paths.

use crate::portmap;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::sync::{Mutex, oneshot};

/// Router mapping settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// Maximum time spent on a router operation.
    pub wait: Duration,
    /// Delay before retrying an unresponsive router.
    pub retry: Duration,
    /// Requested mapping lifetime.
    pub lifetime: Duration,
    /// Maximum input description size in bytes.
    pub max_description: usize,
    /// Limits for the router protocols.
    pub portmap: portmap::Config,
    /// Override automatic IPv4 gateway selection.
    pub gateway: Option<Ipv4Addr>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            wait: Duration::from_secs(3),
            retry: Duration::from_secs(600),
            lifetime: Duration::from_secs(7200),
            max_description: 16 << 10,
            portmap: portmap::Config::default(),
            gateway: None,
        }
    }
}

/// Invalid description size or configured bound.
#[derive(Debug, thiserror::Error)]
#[error("rtc: session description exceeds limit")]
pub struct DescriptionTooLarge;

/// Serializes router operations and remembers an unresponsive router.
#[derive(Clone, Debug)]
pub struct Mapper {
    inner: Arc<Inner>,
}
#[derive(Debug)]
struct Inner {
    config: Config,
    skip_until: Mutex<Option<tokio::time::Instant>>,
    reset_requested: AtomicBool,
}
/// An active mapping, removed asynchronously when this value is dropped.
#[derive(Debug)]
pub struct Lease {
    release: Option<oneshot::Sender<()>>,
}
#[cfg(test)]
pub(crate) fn test_lease() -> (Lease, oneshot::Receiver<()>) {
    let (release, receiver) = oneshot::channel();
    (
        Lease {
            release: Some(release),
        },
        receiver,
    )
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }
}
impl Mapper {
    /// Construct a mapper with the given router limits.
    pub fn new(config: Config) -> Self {
        Self {
            inner: Arc::new(Inner {
                config,
                skip_until: Mutex::new(None),
                reset_requested: AtomicBool::new(false),
            }),
        }
    }
    /// Forget a router failure after a network change.
    pub async fn reset(&self) {
        self.inner.reset_requested.store(false, Ordering::Release);
        *self.inner.skip_until.lock().await = None;
    }
    /// Request a reset before the next router operation without waiting for it.
    pub fn request_reset(&self) {
        self.inner.reset_requested.store(true, Ordering::Release);
    }
    fn apply_reset(&self, skip: &mut Option<tokio::time::Instant>) {
        if self.inner.reset_requested.swap(false, Ordering::AcqRel) {
            *skip = None;
        }
    }
    /// Add a mapped candidate to a local SDP, when a router mapping succeeds.
    ///
    /// The returned lease keeps the mapping alive; dropping it removes the mapping.
    /// If mapping fails, the original description is returned with no lease.
    pub async fn map_path(
        &self,
        sdp: &str,
    ) -> Result<(String, Option<Lease>), DescriptionTooLarge> {
        if self.inner.config.max_description > 65537
            || sdp.len() > self.inner.config.max_description
        {
            return Err(DescriptionTooLarge);
        }
        let operation = async {
            let mut skip = self.inner.skip_until.lock().await;
            self.apply_reset(&mut skip);
            if skip.is_some_and(|until| tokio::time::Instant::now() < until) {
                return None;
            }
            let gateway = match self.inner.config.gateway.map_or_else(portmap::gateway, Ok) {
                Ok(gateway) => gateway,
                Err(_) => {
                    *skip = tokio::time::Instant::now().checked_add(self.inner.config.retry);
                    return None;
                }
            };
            let source = portmap::source(gateway, &self.inner.config.portmap)
                .await
                .ok()?;
            let (line, local) = host_candidate(sdp, IpAddr::V4(source))?;
            let mapping = match portmap::map(
                gateway.into(),
                local,
                self.inner.config.lifetime,
                &self.inner.config.portmap,
            )
            .await
            {
                Ok(mapping) => mapping,
                Err(_) => {
                    *skip = tokio::time::Instant::now().checked_add(self.inner.config.retry);
                    return None;
                }
            };
            let result = insert_candidate(sdp, line, local, mapping.external);
            Some((result, gateway, local, mapping))
        };
        match tokio::time::timeout(self.inner.config.wait, operation).await {
            Ok(Some((description, gateway, local, mapping))) => {
                let (tx, rx) = oneshot::channel();
                let inner = self.inner.clone();
                tokio::spawn(async move {
                    keep(inner, gateway.into(), local, mapping, rx).await;
                });
                Ok((description, Some(Lease { release: Some(tx) })))
            }
            Ok(None) => Ok((sdp.to_owned(), None)),
            Err(_) => {
                if let Ok(mut skip) = self.inner.skip_until.try_lock() {
                    *skip = tokio::time::Instant::now().checked_add(self.inner.config.retry);
                }
                Ok((sdp.to_owned(), None))
            }
        }
    }
}
impl Default for Mapper {
    fn default() -> Self {
        Self::new(Config::default())
    }
}
async fn keep(
    inner: Arc<Inner>,
    gateway: IpAddr,
    local: SocketAddr,
    mut mapping: portmap::Mapping,
    mut release: oneshot::Receiver<()>,
) {
    loop {
        let remaining = mapping
            .expires
            .and_then(|expires| expires.duration_since(SystemTime::now()).ok())
            .unwrap_or_default();
        tokio::select! {
            _ = &mut release => {
                let _ = tokio::time::timeout(inner.config.wait, async {
                    let _lock = inner.skip_until.lock().await;
                    portmap::unmap(gateway, &mapping, local, &inner.config.portmap).await
                }).await;
                return;
            }
            _ = tokio::time::sleep(remaining / 2) => {}
        }
        let result = tokio::time::timeout(inner.config.wait, async {
            let _lock = inner.skip_until.lock().await;
            portmap::map(gateway, local, inner.config.lifetime, &inner.config.portmap).await
        })
        .await;
        if let Ok(Ok(next)) = result {
            mapping = next;
        } else if mapping
            .expires
            .and_then(|expires| expires.duration_since(SystemTime::now()).ok())
            .unwrap_or_default()
            < Duration::from_secs(60)
        {
            let _ = release.await;
            return;
        }
    }
}
fn insert_candidate(sdp: &str, line: &str, local: SocketAddr, external: SocketAddr) -> String {
    let candidate = format!(
        "\r\na=candidate:keywiremap 1 udp 1694498815 {} {} typ srflx raddr {} rport {}",
        external.ip(),
        external.port(),
        local.ip(),
        local.port()
    );
    // `line` comes from `host_candidate` and is a slice of `sdp`.
    let end = line.as_ptr() as usize - sdp.as_ptr() as usize + line.len();
    let mut result = String::with_capacity(sdp.len() + candidate.len());
    result.push_str(&sdp[..end]);
    result.push_str(&candidate);
    result.push_str(&sdp[end..]);
    result
}
fn host_candidate(sdp: &str, address: IpAddr) -> Option<(&str, SocketAddr)> {
    for line in sdp.lines() {
        let rest = match line.strip_prefix("a=candidate:") {
            Some(rest) => rest,
            None => continue,
        };
        let mut fields = rest.split_whitespace();
        let (
            Some(_),
            Some(_),
            Some(transport),
            Some(_),
            Some(ip),
            Some(port),
            Some(typ),
            Some(kind),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            continue;
        };
        if !transport.eq_ignore_ascii_case("udp") || typ != "typ" || kind != "host" {
            continue;
        }
        let Ok(ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        if ip.to_canonical() == address && port != 0 {
            return Some((line.trim_end_matches('\r'), SocketAddr::new(address, port)));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_change_resets_router_retry_without_spawning_tasks() {
        let mapper = Mapper::default();
        let mut retry = Some(tokio::time::Instant::now() + Duration::from_secs(600));
        mapper.apply_reset(&mut retry);
        assert!(retry.is_some());
        mapper.request_reset();
        mapper.request_reset();
        mapper.apply_reset(&mut retry);
        assert!(retry.is_none());
        retry = Some(tokio::time::Instant::now() + Duration::from_secs(600));
        mapper.apply_reset(&mut retry);
        assert!(retry.is_some());
    }
    #[test]
    fn mapped_candidate_follows_the_selected_host() {
        let sdp = "v=0\r\na=candidate:1 1 udp 2130706431 198.51.100.7 40001 typ host\r\na=candidate:2 1 udp 2130706431 192.0.2.10 40002 typ host\r\na=end-of-candidates\r\n";
        let (line, local) = host_candidate(sdp, "192.0.2.10".parse().unwrap()).unwrap();
        let result = insert_candidate(sdp, line, local, "203.0.113.1:61000".parse().unwrap());
        assert_eq!(
            result,
            "v=0\r\na=candidate:1 1 udp 2130706431 198.51.100.7 40001 typ host\r\na=candidate:2 1 udp 2130706431 192.0.2.10 40002 typ host\r\na=candidate:keywiremap 1 udp 1694498815 203.0.113.1 61000 typ srflx raddr 192.0.2.10 rport 40002\r\na=end-of-candidates\r\n"
        );
    }

    #[tokio::test]
    async fn rejects_oversized_description_before_router_access() {
        let mapper = Mapper::new(Config {
            max_description: 3,
            ..Config::default()
        });
        assert!(mapper.map_path("1234").await.is_err());
    }

    #[test]
    fn selects_router_facing_udp_host_candidate() {
        let sdp = "v=0\r\na=candidate:1 1 udp 123 198.51.100.7 40001 typ host\r\na=candidate:2 1 UDP 123 192.0.2.10 40002 typ host\r\na=candidate:3 1 udp 123 192.0.2.10 50000 typ srflx\r\n";
        let (line, addr) = host_candidate(sdp, "192.0.2.10".parse().unwrap()).unwrap();
        assert_eq!(line, "a=candidate:2 1 UDP 123 192.0.2.10 40002 typ host");
        assert_eq!(addr.to_string(), "192.0.2.10:40002");
        assert!(host_candidate(sdp, "192.0.2.11".parse().unwrap()).is_none());
        assert!(
            host_candidate(
                "a=candidate:1 1 udp 1 192.0.2.10 0 typ host",
                "192.0.2.10".parse().unwrap()
            )
            .is_none()
        );
    }
}
