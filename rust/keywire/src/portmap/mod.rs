//! UDP port mapping using PCP, NAT-PMP and UPnP IGD.
//!
//! Dropping a mapping does not remove it; call [`unmap`] explicitly.

mod udp;
mod upnp;
mod xml_names;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::{Duration, SystemTime},
};
use thiserror::Error;
use tokio::net::UdpSocket;

/// The longest requested mapping lifetime.
pub const MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Protocol used to create a mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    /// Port Control Protocol.
    Pcp,
    /// NAT Port Mapping Protocol.
    NatPmp,
    /// UPnP Internet Gateway Device.
    Upnp,
}
/// Settings for discovery and per-request limits.
///
/// Each HTTP framing limit may be at most 1 MiB.
#[derive(Clone, Debug)]
pub struct Config {
    /// PCP and NAT-PMP gateway port.
    pub gateway_port: u16,
    /// SSDP search destination.
    pub ssdp: SocketAddrV4,
    /// Time allowed for each UDP exchange.
    pub udp_wait: Duration,
    /// Interval between retransmissions.
    pub resend: Duration,
    /// Time allowed for SSDP discovery.
    pub ssdp_wait: Duration,
    /// Time allowed for each HTTP request.
    pub http_wait: Duration,
    /// Maximum UPnP response body, in bytes.
    pub max_body: usize,
    /// Maximum received PCP or NAT-PMP datagram, in bytes (4 through 65535).
    pub max_udp_packet: usize,
    /// Maximum received SSDP datagram, in bytes (1 through 65535).
    pub max_ssdp_packet: usize,
    /// Maximum HTTP response headers including interim responses, in bytes.
    pub max_http_headers: usize,
    /// Maximum line length of a chunk header, in bytes.
    pub max_http_chunk_line: usize,
    /// Maximum chunk framing overhead, in bytes.
    pub max_http_chunk_overhead: usize,
    /// Maximum HTTP trailer size, in bytes.
    pub max_http_trailer: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            gateway_port: 5351,
            ssdp: SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
            udp_wait: Duration::from_millis(500),
            resend: Duration::from_millis(250),
            ssdp_wait: Duration::from_secs(1),
            http_wait: Duration::from_secs(1),
            max_body: 64 << 10,
            max_udp_packet: 1100,
            max_ssdp_packet: 2048,
            max_http_headers: 16 << 10,
            max_http_chunk_line: 4096,
            max_http_chunk_overhead: 16 << 10,
            max_http_trailer: 4096,
        }
    }
}
impl Config {
    fn validate(&self) -> Result<(), Error> {
        const MAX_HTTP_LIMIT: usize = 1 << 20;
        if !(4..=65535).contains(&self.max_udp_packet)
            || !(1..=65535).contains(&self.max_ssdp_packet)
            || !(1..=MAX_HTTP_LIMIT).contains(&self.max_http_headers)
            || !(1..=MAX_HTTP_LIMIT).contains(&self.max_http_chunk_line)
            || self.max_http_chunk_overhead > MAX_HTTP_LIMIT
            || !(2..=MAX_HTTP_LIMIT).contains(&self.max_http_trailer)
        {
            return Err(Error::InvalidConfig);
        }
        Ok(())
    }
}
/// An active UDP mapping.
#[derive(Clone, Debug)]
pub struct Mapping {
    /// Address advertised to other peers.
    pub external: SocketAddr,
    /// IPv6 zone returned by UPnP, when present on an unreachable address.
    pub external_zone: Option<String>,
    /// Protocol that created the mapping.
    pub protocol: Protocol,
    /// Approximate expiration, absent when a router exposed a private address before mapping.
    pub expires: Option<SystemTime>,
    upnp: Option<upnp::Device>,
}
#[cfg(test)]
pub(crate) fn test_mapping(external: SocketAddr, lifetime: Duration) -> Mapping {
    Mapping {
        external,
        external_zone: None,
        protocol: Protocol::Pcp,
        expires: SystemTime::now().checked_add(lifetime),
        upnp: None,
    }
}
/// Failures to create or remove a mapping.
#[derive(Debug, Error)]
pub enum Error {
    /// Gateway or local endpoint is invalid.
    #[error("portmap: invalid endpoint")]
    InvalidEndpoint,
    /// A configured buffer limit, retry interval or deadline cannot be used.
    #[error("portmap: invalid configuration")]
    InvalidConfig,
    /// Requested lifetime is out of range.
    #[error("portmap: lifetime out of range")]
    InvalidLifetime,
    /// A router reported an external address behind another NAT.
    #[error("portmap: router is behind another NAT")]
    DoubleNat(Box<Mapping>),
    /// An input/output operation failed.
    #[error("portmap: {0}")]
    Io(#[from] std::io::Error),
    /// No matching response arrived within the configured wait.
    #[error("portmap: no answer")]
    NoAnswer,
    /// The gateway does not support PCP version 2.
    #[error("portmap: gateway does not speak PCP version 2")]
    UnsupportedPcp,
    /// PCP returned an IPv6 address for an IPv4 mapping request.
    #[error("portmap: PCP granted {0} to an IPv4 request")]
    PcpIpv6Address(std::net::Ipv6Addr),
    /// Router rejected a protocol operation.
    #[error("portmap: {0}")]
    Protocol(&'static str),
    /// Router supplied a numeric result or SOAP fault.
    #[error("portmap: router error {0}")]
    Router(isize),
    /// A UPnP response exceeded its configured limit.
    #[error("portmap: UPnP response too large")]
    TooLarge,
    /// No protocol succeeded.
    #[error("portmap: PCP, NAT-PMP and UPnP failed: {0}; {1}; {2}")]
    AllFailed(Box<Error>, Box<Error>, Box<Error>),
}

fn ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}
fn reachable(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_private()
        || (a == 100 && (64..=127).contains(&b)))
}
fn expiration(seconds: u32) -> Result<SystemTime, Error> {
    SystemTime::now()
        .checked_add(Duration::from_secs(u64::from(seconds)))
        .ok_or(Error::Protocol("mapping expiration is out of range"))
}
async fn endpoints(
    gateway: IpAddr,
    local: SocketAddr,
    cfg: &Config,
) -> Result<(Ipv4Addr, SocketAddrV4), Error> {
    let gateway = ipv4(gateway).ok_or(Error::InvalidEndpoint)?;
    if local.port() == 0 {
        return Err(Error::InvalidEndpoint);
    }
    let local_ip =
        if local.ip().is_unspecified() || ipv4(local.ip()).is_some_and(|ip| ip.is_unspecified()) {
            source(gateway, cfg).await?
        } else {
            ipv4(local.ip()).ok_or(Error::InvalidEndpoint)?
        };
    Ok((gateway, SocketAddrV4::new(local_ip, local.port())))
}
/// Find the local IPv4 address used to reach a gateway.
pub async fn source(gateway: Ipv4Addr, config: &Config) -> Result<Ipv4Addr, Error> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.connect((gateway, config.gateway_port)).await?;
    ipv4(socket.local_addr()?.ip()).ok_or(Error::InvalidEndpoint)
}
/// Forward a UDP port, trying PCP, NAT-PMP, then UPnP.
/// Wrap this future in a timeout to bound the whole operation.
pub async fn map(
    gateway: IpAddr,
    local: SocketAddr,
    lifetime: Duration,
    config: &Config,
) -> Result<Mapping, Error> {
    config.validate()?;
    let (gateway, local) = endpoints(gateway, local, config).await?;
    if !(Duration::from_secs(1)..=MAX_LIFETIME).contains(&lifetime) {
        return Err(Error::InvalidLifetime);
    }
    let secs = lifetime.as_secs() as u32;
    let pcp = match udp::pcp_map(gateway, local, secs, config).await {
        Ok(m) => return Ok(m),
        Err(e @ Error::DoubleNat(_)) => return Err(e),
        Err(e) => e,
    };
    let nat = match udp::natpmp_map(gateway, local, secs, config).await {
        Ok(m) => return Ok(m),
        Err(e @ Error::DoubleNat(_)) => return Err(e),
        Err(e) => e,
    };
    match upnp::map(gateway, local, secs, config).await {
        Ok(m) => Ok(m),
        Err(e @ Error::DoubleNat(_)) => Err(e),
        Err(e) => Err(Error::AllFailed(Box::new(pcp), Box::new(nat), Box::new(e))),
    }
}
/// Remove a mapping created for the same gateway and local address.
pub async fn unmap(
    gateway: IpAddr,
    mapping: &Mapping,
    local: SocketAddr,
    config: &Config,
) -> Result<(), Error> {
    config.validate()?;
    let (gateway, local) = endpoints(gateway, local, config).await?;
    match mapping.protocol {
        Protocol::Pcp => udp::pcp_unmap(gateway, local, mapping.external, config).await,
        Protocol::NatPmp => udp::natpmp_unmap(gateway, local, config).await,
        Protocol::Upnp => upnp::unmap(mapping, config).await,
    }
}
/// Limits for reading the Linux IPv4 routing table.
#[derive(Clone, Debug)]
pub struct GatewayConfig {
    /// Maximum Linux routing table bytes to read, from 1 through 64 MiB.
    pub max_table_bytes: usize,
    /// Maximum Linux routing table line size, from 1 through 64 MiB.
    pub max_line_bytes: usize,
}
impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            max_table_bytes: 1 << 20,
            max_line_bytes: 64 << 10,
        }
    }
}
impl GatewayConfig {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=64 << 20).contains(&self.max_table_bytes)
            || !(1..=64 << 20).contains(&self.max_line_bytes)
        {
            return Err(Error::InvalidConfig);
        }
        Ok(())
    }
}
/// Find the IPv4 default gateway using the default Linux routing table limits.
pub fn gateway() -> Result<Ipv4Addr, Error> {
    gateway_with_config(&GatewayConfig::default())
}
/// Find the IPv4 default gateway using caller-specified routing table limits.
#[cfg(target_os = "linux")]
pub fn gateway_with_config(config: &GatewayConfig) -> Result<Ipv4Addr, Error> {
    use std::io::Read;
    config.validate()?;
    let mut data = vec![0; config.max_table_bytes];
    let mut file = std::fs::File::open("/proc/net/route")?;
    let mut used = 0;
    while used < data.len() {
        let n = file.read(&mut data[used..])?;
        if n == 0 {
            break;
        }
        used += n;
    }
    data.truncate(used);
    parse_linux_routes_with_limit(&data, config.max_line_bytes)
}
#[cfg(test)]
fn parse_linux_routes(data: &[u8]) -> Result<Ipv4Addr, Error> {
    parse_linux_routes_with_limit(data, GatewayConfig::default().max_line_bytes)
}
#[cfg(any(test, target_os = "linux"))]
fn parse_linux_routes_with_limit(data: &[u8], max_line_bytes: usize) -> Result<Ipv4Addr, Error> {
    if data
        .split(|&b| b == b'\n')
        .any(|line| line.len() >= max_line_bytes)
    {
        return Err(Error::Protocol("route table line too long"));
    }
    let mut best: Option<(u64, Ipv4Addr)> = None;
    for line in data.split(|&b| b == b'\n').skip(1) {
        let line = String::from_utf8_lossy(line);
        let mut f = line.split_whitespace();
        let (_, dest, gw, flags, _, _, metric, mask) = match (
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
        ) {
            (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f), Some(g), Some(h)) => {
                (a, b, c, d, e, f, g, h)
            }
            _ => continue,
        };
        if dest != "00000000" || mask != "00000000" {
            continue;
        }
        if !gw.bytes().all(|b| b.is_ascii_hexdigit())
            || !flags.bytes().all(|b| b.is_ascii_hexdigit())
            || !metric.bytes().all(|b| b.is_ascii_digit())
        {
            continue;
        }
        if let (Ok(gw), Ok(flags), Ok(metric)) = (
            u32::from_str_radix(gw, 16),
            u16::from_str_radix(flags, 16),
            metric.parse::<u64>(),
        ) && gw != 0
            && flags & 3 == 3
            && metric != u64::MAX
            && best.is_none_or(|(m, _)| metric < m)
        {
            best = Some((metric, Ipv4Addr::from(gw.to_ne_bytes())));
        }
    }
    best.map(|(_, ip)| ip)
        .ok_or(Error::Protocol("no IPv4 default gateway"))
}
/// Find the IPv4 default gateway from the native routing table.
///
/// Linux-specific table and line limits do not apply to the native API.
/// The native route provider selects the first usable default route; it does
/// not expose Windows route metrics or the macOS interface-scope flag.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "windows"
))]
pub fn gateway_with_config(config: &GatewayConfig) -> Result<Ipv4Addr, Error> {
    config.validate()?;
    let mut gateway = None;
    getifs::route_ipv4_table_by_filter(|route| {
        record_default_gateway(&mut gateway, route.is_default(), route.gateway());
        false
    })?;
    gateway.ok_or(Error::Protocol("no IPv4 default gateway"))
}

#[cfg(any(
    test,
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "windows"
))]
fn record_default_gateway(
    selected: &mut Option<Ipv4Addr>,
    is_default: bool,
    gateway: Option<Ipv4Addr>,
) {
    if selected.is_none() && is_default {
        *selected = gateway.filter(|ip| !ip.is_unspecified());
    }
}

/// Report that gateway discovery is unavailable on this platform.
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
    target_os = "windows"
)))]
pub fn gateway_with_config(config: &GatewayConfig) -> Result<Ipv4Addr, Error> {
    config.validate()?;
    Err(Error::Protocol(
        "default gateway lookup unsupported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_limits_are_checked_and_linux_line_limit_is_enforced() {
        let mut config = GatewayConfig {
            max_table_bytes: 0,
            ..GatewayConfig::default()
        };
        assert!(matches!(config.validate(), Err(Error::InvalidConfig)));
        config.max_table_bytes = 1;
        config.max_line_bytes = (64 << 20) + 1;
        assert!(matches!(config.validate(), Err(Error::InvalidConfig)));
        let row = b"header\neth0 00000000 0100000A 0003 0 0 1 00000000\n";
        assert!(parse_linux_routes_with_limit(row, 43).is_ok());
        assert!(parse_linux_routes_with_limit(row, 42).is_err());
    }
    #[test]
    fn linux_routes_select_the_lowest_valid_metric() -> Result<(), Error> {
        let rows = "header\neth0 00000000 0100000A 0003 0 0 30 00000000\neth1 00000000 0200000A 0003 0 0 5 00000000\neth2 00000000 0300000A 0001 0 0 1 00000000\neth3 00000000 0400000A 0003 0 0 1 FFFFFFFF\n";
        assert_eq!(
            parse_linux_routes(rows.as_bytes())?,
            Ipv4Addr::from(0x0200000au32.to_ne_bytes())
        );
        assert!(
            parse_linux_routes(b"header\neth0 00000000 00000000 0003 0 0 1 00000000\n").is_err()
        );
        assert!(
            parse_linux_routes(format!("header\n{}\n", "x".repeat(64 * 1024)).as_bytes()).is_err()
        );
        assert!(
            parse_linux_routes(
                b"header\neth0 00000000 0100000A 0003 0 0 18446744073709551615 00000000\n"
            )
            .is_err()
        );
        assert_eq!(
            parse_linux_routes(b"header\neth\xff 00000000 0100000A 0003 0 0 1 00000000\n")?,
            Ipv4Addr::from(0x0100000au32.to_ne_bytes())
        );
        for row in [
            b"header\neth0 00000000 +0100000A 0003 0 0 1 00000000\n".as_slice(),
            b"header\neth0 00000000 0100000A +0003 0 0 1 00000000\n".as_slice(),
            b"header\neth0 00000000 0100000A 0003 0 0 +1 00000000\n".as_slice(),
        ] {
            assert!(parse_linux_routes(row).is_err());
        }
        Ok(())
    }
    #[test]
    fn native_routes_choose_first_usable_ipv4_default_gateway() {
        let mut selected = None;
        record_default_gateway(&mut selected, false, Some(Ipv4Addr::new(192, 0, 2, 9)));
        record_default_gateway(&mut selected, true, None);
        record_default_gateway(&mut selected, true, Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(selected, None);
        record_default_gateway(&mut selected, true, Some(Ipv4Addr::new(192, 0, 2, 1)));
        record_default_gateway(&mut selected, true, Some(Ipv4Addr::new(192, 0, 2, 2)));
        assert_eq!(selected, Some(Ipv4Addr::new(192, 0, 2, 1)));
    }
}
