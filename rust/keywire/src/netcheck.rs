//! NAT and router diagnostics using shared STUN sockets.

use crate::{portmap, stun};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

/// Default STUN request timeout.
pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(2);
/// Default router probe timeout.
pub const DEFAULT_PORTMAP_TIMEOUT: Duration = Duration::from_secs(3);

/// Limits and timeouts for a network check.
#[derive(Debug, Clone)]
pub struct Config {
    /// Relay URLs, asked before additional STUN servers.
    pub relays: Vec<String>,
    /// Additional STUN server host:port strings.
    pub stun: Vec<String>,
    /// Maximum total input server count.
    pub max_servers: usize,
    /// Maximum server address length.
    pub max_address_len: usize,
    /// Timeout per STUN server including DNS.
    pub stun_timeout: Duration,
    /// Timeout for the router probe.
    pub portmap_timeout: Duration,
    /// Router protocol settings.
    pub portmap: portmap::Config,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            relays: Vec::new(),
            stun: Vec::new(),
            max_servers: 256,
            max_address_len: 256,
            stun_timeout: DEFAULT_STUN_TIMEOUT,
            portmap_timeout: DEFAULT_PORTMAP_TIMEOUT,
            portmap: portmap::Config::default(),
        }
    }
}
/// One STUN server's observations.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StunCheck {
    /// Server host and port.
    pub server: String,
    /// Observed IPv4 socket address, if answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<SocketAddr>,
    /// Observed IPv6 socket address, if answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<SocketAddr>,
    /// Round trip of the first answer, in milliseconds.
    #[serde(skip_serializing_if = "is_zero")]
    pub rtt_ms: u64,
}
/// Results of a network check.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetReport {
    /// STUN results in input order.
    pub servers: Vec<StunCheck>,
    /// Whether at least two observed IPv4 ports differ, or unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ports_vary: Option<bool>,
    /// Router mapping protocol and external address, if obtained.
    #[serde(skip_serializing_if = "option_is_empty")]
    pub port_map: Option<String>,
    /// Reason the router probe failed, if attempted.
    #[serde(skip_serializing_if = "option_is_empty")]
    pub port_map_error: Option<String>,
}
fn is_zero(value: &u64) -> bool {
    *value == 0
}
fn option_is_empty(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
}
/// Invalid network check configuration.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An input exceeded its configured bound.
    #[error("invalid or excessive STUN server inputs")]
    Servers,
    /// A timeout or server limit cannot be used.
    #[error("invalid network check configuration")]
    Config,
}
pub(crate) fn validate_config(config: &Config) -> Result<(), Error> {
    if config.max_servers > stun::DEFAULT_MAX_REQUESTS
        || config.max_address_len > 4096
        || config.stun_timeout.is_zero()
        || config.portmap_timeout.is_zero()
        || tokio::time::Instant::now()
            .checked_add(config.stun_timeout)
            .is_none()
        || tokio::time::Instant::now()
            .checked_add(config.portmap_timeout)
            .is_none()
    {
        Err(Error::Config)
    } else {
        Ok(())
    }
}
/// Runs STUN and router probes concurrently. Dropping the future cancels them.
pub async fn check(config: &Config) -> Result<NetReport, Error> {
    validate_config(config)?;
    let servers = stun::server_addresses(
        &config.relays,
        &config.stun,
        config.max_servers,
        config.max_address_len,
    )
    .map_err(|_| Error::Servers)?;
    let v4 = stun::Client::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        stun::DEFAULT_RESEND,
    )
    .await
    .ok();
    let v6 = stun::Client::bind(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        stun::DEFAULT_RESEND,
    )
    .await
    .ok();
    let mut tasks = FuturesUnordered::new();
    for (index, server) in servers.into_iter().enumerate() {
        let (v4, v6) = (v4.as_ref(), v6.as_ref());
        tasks.push(async move {
            (
                index,
                check_server(server, v4, v6, config.stun_timeout).await,
            )
        });
    }
    let router = async {
        let Some(client) = &v4 else {
            return (None, None);
        };
        let Ok(port) = client.local_addr().map(|a| a.port()) else {
            return (None, None);
        };
        check_router(port, &config.portmap, config.portmap_timeout).await
    };
    let collect = async {
        let mut reports = Vec::with_capacity(tasks.len());
        while let Some(item) = tasks.next().await {
            reports.push(item);
        }
        reports.sort_unstable_by_key(|(index, _)| *index);
        reports
            .into_iter()
            .map(|(_, report)| report)
            .collect::<Vec<_>>()
    };
    let (servers, (port_map, port_map_error)) = tokio::join!(collect, router);
    let mut ports = servers.iter().filter_map(|r| r.ipv4.map(|a| a.port()));
    let first = ports.next();
    let second = ports.next();
    let ports_vary = first
        .zip(second)
        .map(|(first, second)| first != second || ports.any(|port| port != first));
    Ok(NetReport {
        servers,
        ports_vary,
        port_map,
        port_map_error,
    })
}
async fn check_server(
    server: String,
    v4: Option<&stun::Client>,
    v6: Option<&stun::Client>,
    timeout: Duration,
) -> StunCheck {
    let mut report = StunCheck {
        server: server.clone(),
        ipv4: None,
        ipv6: None,
        rtt_ms: 0,
    };
    let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
        return report;
    };
    let resolved = tokio::time::timeout_at(deadline, tokio::net::lookup_host(&server)).await;
    let Ok(Ok(addresses)) = resolved else {
        return report;
    };
    let mut addr4 = None;
    let mut addr6 = None;
    for address in addresses {
        match address {
            SocketAddr::V4(_) if addr4.is_none() => addr4 = Some(address),
            SocketAddr::V6(address) => {
                if let Some(mapped) = address.ip().to_ipv4_mapped() {
                    if addr4.is_none() {
                        addr4 = Some(SocketAddr::new(mapped.into(), address.port()));
                    }
                } else if addr6.is_none() {
                    addr6 = Some(SocketAddr::V6(address));
                }
            }
            _ => (),
        }
        if addr4.is_some() && addr6.is_some() {
            break;
        }
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    async fn ask(
        client: Option<&stun::Client>,
        addr: Option<SocketAddr>,
        timeout: Duration,
    ) -> Option<(SocketAddr, Duration)> {
        match (client, addr) {
            (Some(client), Some(addr)) => client.binding(addr, timeout).await.ok(),
            _ => None,
        }
    }
    let (v4, v6) = tokio::join!(ask(v4, addr4, remaining), ask(v6, addr6, remaining));
    {
        if let Some((address, rtt)) = v4 {
            report.ipv4 = Some(address);
            report.rtt_ms = (rtt.as_millis() as u64).max(1);
        }
        if let Some((address, rtt)) = v6 {
            report.ipv6 = Some(address);
            if report.rtt_ms == 0 {
                report.rtt_ms = (rtt.as_millis() as u64).max(1);
            }
        }
    }
    report
}
async fn check_router(
    port: u16,
    config: &portmap::Config,
    timeout: Duration,
) -> (Option<String>, Option<String>) {
    let Ok(gateway) = portmap::gateway() else {
        return (None, Some("no gateway".into()));
    };
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let Some(deadline) = tokio::time::Instant::now().checked_add(timeout) else {
        return (None, Some("the router forwards no port".into()));
    };
    match tokio::time::timeout_at(
        deadline,
        portmap::map(IpAddr::V4(gateway), local, Duration::from_secs(30), config),
    )
    .await
    {
        Ok(Ok(mapping)) => {
            let protocol = match mapping.protocol {
                portmap::Protocol::Pcp => "pcp",
                portmap::Protocol::NatPmp => "nat-pmp",
                portmap::Protocol::Upnp => "upnp",
            };
            let result = format!("{protocol} {}", mapping.external);
            finish_unmap(
                deadline,
                portmap::unmap(IpAddr::V4(gateway), &mapping, local, config),
                result,
            )
            .await
        }
        Ok(Err(portmap::Error::DoubleNat(_))) => {
            (None, Some("the router is behind another NAT".into()))
        }
        Ok(Err(_)) | Err(_) => (None, Some("the router forwards no port".into())),
    }
}

async fn finish_unmap<F: std::future::Future>(
    deadline: tokio::time::Instant,
    unmap: F,
    result: String,
) -> (Option<String>, Option<String>) {
    let _ = tokio::time::timeout_at(deadline, unmap).await;
    (Some(result), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[tokio::test(start_paused = true)]
    async fn unmapping_is_bounded_but_a_timeout_does_not_discard_a_mapping() {
        let dropped = Arc::new(AtomicBool::new(false));
        struct Guard(Arc<AtomicBool>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let guard = Guard(dropped.clone());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let result = finish_unmap(
            deadline,
            async move {
                let _guard = guard;
                std::future::pending::<()>().await;
            },
            "pcp 192.0.2.1:1234".into(),
        )
        .await;
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(result, (Some("pcp 192.0.2.1:1234".into()), None));
    }
}
