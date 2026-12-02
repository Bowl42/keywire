//! STUN binding requests and responses over UDP.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{self, Instant},
};

/// Standard STUN server port.
pub const STUN_PORT: u16 = 3478;
const COOKIE: u32 = 0x2112_a442;
/// Default maximum received STUN datagram size.
pub const DEFAULT_PACKET_SIZE: usize = 1500;
const MAX_UDP_PACKET: usize = 65535;

/// STUN failures.
#[derive(Debug, Error)]
pub enum Error {
    /// A socket operation failed.
    #[error("STUN socket: {0}")]
    Io(#[from] std::io::Error),
    /// The deadline expired.
    #[error("STUN request timed out")]
    Timeout,
    /// A response lacked a valid mapped address.
    #[error("STUN answer without an address")]
    MissingAddress,
    /// Random transaction ID generation failed.
    #[error("STUN random source failed")]
    Random,
    /// A packet limit or retransmission interval cannot be used.
    #[error("invalid STUN configuration")]
    InvalidConfig,
    /// The configured number of simultaneous requests is in use.
    #[error("too many STUN requests")]
    Capacity,
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    !crc
}
fn header(kind: u16, id: [u8; 12], length: u16) -> [u8; 20] {
    let mut b = [0; 20];
    b[..2].copy_from_slice(&kind.to_be_bytes());
    b[2..4].copy_from_slice(&length.to_be_bytes());
    b[4..8].copy_from_slice(&COOKIE.to_be_bytes());
    b[8..20].copy_from_slice(&id);
    b
}
fn fingerprint(b: &mut Vec<u8>) {
    let v = crc32(b) ^ 0x5354_554e;
    b.extend_from_slice(&[0x80, 0x28, 0, 4]);
    b.extend_from_slice(&v.to_be_bytes());
}
/// Encode a binding request with the supplied transaction ID and fingerprint.
pub fn binding_request(id: [u8; 12]) -> Vec<u8> {
    let mut b = Vec::with_capacity(28);
    b.extend_from_slice(&header(1, id, 8));
    fingerprint(&mut b);
    b
}
fn valid(b: &[u8]) -> bool {
    if b.len() < 20 || b[4..8] != COOKIE.to_be_bytes() {
        return false;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if len + 20 > b.len() {
        return false;
    }
    let b = &b[..len + 20];
    let mut pos = 20;
    while pos < b.len() {
        if b.len() - pos < 4 {
            return false;
        }
        let n = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
        let padded = (n + 3) & !3;
        if padded > b.len() - pos - 4 {
            return false;
        }
        pos += 4 + padded;
    }
    true
}
/// Encode a binding success response for a sender address.
pub fn binding_response(id: [u8; 12], addr: SocketAddr) -> Vec<u8> {
    let (family, ip): (u8, Vec<u8>) = match addr.ip().to_canonical() {
        IpAddr::V4(a) => (1, a.octets().to_vec()),
        IpAddr::V6(a) => (2, a.octets().to_vec()),
    };
    let attr_len = 4 + ip.len();
    let mut b = Vec::with_capacity(20 + 4 + attr_len + 8);
    b.extend_from_slice(&header(0x101, id, (4 + attr_len + 8) as u16));
    b.extend_from_slice(&[0, 0x20, 0, attr_len as u8, 0, family]);
    b.extend_from_slice(&(addr.port() ^ (COOKIE >> 16) as u16).to_be_bytes());
    let mut mask = [0; 16];
    mask[..4].copy_from_slice(&COOKIE.to_be_bytes());
    mask[4..].copy_from_slice(&id);
    for (a, m) in ip.iter().zip(mask) {
        b.push(a ^ m);
    }
    fingerprint(&mut b);
    b
}
/// Decode the mapped address in a matching binding success response.
pub fn mapped_address(b: &[u8], id: [u8; 12]) -> Result<SocketAddr, Error> {
    if !valid(b) || u16::from_be_bytes([b[0], b[1]]) & 0x3fff != 0x101 || b[8..20] != id {
        return Err(Error::MissingAddress);
    }
    let b = &b[..20 + u16::from_be_bytes([b[2], b[3]]) as usize];
    let mut p = 20;
    let mut integrity = false;
    while p < b.len() {
        let kind = u16::from_be_bytes([b[p], b[p + 1]]);
        let n = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        let v = &b[p + 4..p + 4 + n];
        if kind == 0x0008 || kind == 0x001c {
            integrity = true;
        }
        if matches!(kind, 0x20 | 0x8020) && !integrity {
            if n <= 4 {
                return Err(Error::MissingAddress);
            }
            let port = u16::from_be_bytes([v[2], v[3]]) ^ (COOKIE >> 16) as u16;
            let mut mask = [0; 16];
            mask[..4].copy_from_slice(&COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(&id);
            let ip = match (u16::from_be_bytes([v[0], v[1]]), n) {
                (1, 5..=8) => {
                    let mut a = [0; 4];
                    for i in 0..n - 4 {
                        a[i] = v[4 + i] ^ mask[i];
                    }
                    IpAddr::V4(Ipv4Addr::from(a))
                }
                (2, 5..=20) => {
                    let mut a = [0; 16];
                    for i in 0..n - 4 {
                        a[i] = v[4 + i] ^ mask[i];
                    }
                    IpAddr::V6(Ipv6Addr::from(a)).to_canonical()
                }
                _ => return Err(Error::MissingAddress),
            };
            return Ok(SocketAddr::new(ip, port));
        }
        p += 4 + ((n + 3) & !3);
    }
    Err(Error::MissingAddress)
}
/// Serve binding requests, with at most `per_second` responses per second.
/// Dropping the future stops the server.
pub async fn serve(socket: &UdpSocket, per_second: usize) -> Result<(), Error> {
    serve_with_packet_limit(socket, per_second, DEFAULT_PACKET_SIZE).await
}

/// Serve binding requests with an explicit maximum received datagram size.
pub async fn serve_with_packet_limit(
    socket: &UdpSocket,
    per_second: usize,
    max_packet: usize,
) -> Result<(), Error> {
    if !(20..=MAX_UDP_PACKET).contains(&max_packet) {
        return Err(Error::InvalidConfig);
    }
    let mut buf = vec![0; max_packet];
    let mut window = Instant::now();
    let mut sent = 0;
    loop {
        let (n, from) = socket.recv_from(&mut buf).await?;
        let b = &buf[..n];
        if !valid(b) || u16::from_be_bytes([b[0], b[1]]) & 0x3fff != 1 {
            continue;
        }
        if window.elapsed() >= Duration::from_secs(1) {
            window = Instant::now();
            sent = 0;
        }
        if sent >= per_second {
            continue;
        }
        sent += 1;
        let mut id = [0; 12];
        id.copy_from_slice(&b[8..20]);
        let response = binding_response(id, from);
        let _ = socket.send_to(&response, from).await;
    }
}
/// Default relay response rate per second.
pub const DEFAULT_RATE: usize = 2000;
/// Default request retransmission interval.
pub const DEFAULT_RESEND: Duration = Duration::from_millis(500);
/// Default maximum number of simultaneous requests.
pub const DEFAULT_MAX_REQUESTS: usize = 256;

/// Limits and retransmission timing for a STUN client.
#[derive(Clone, Debug)]
pub struct Config {
    /// Interval between transmissions of one binding request.
    pub resend: Duration,
    /// Maximum number of concurrent binding requests.
    pub max_requests: usize,
    /// Maximum received datagram size, from 20 through 65535 bytes.
    pub max_packet: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            resend: DEFAULT_RESEND,
            max_requests: DEFAULT_MAX_REQUESTS,
            max_packet: DEFAULT_PACKET_SIZE,
        }
    }
}

type Pending = Vec<([u8; 12], mpsc::Sender<Result<SocketAddr, Error>>)>;

#[derive(Debug)]
struct Registration {
    id: [u8; 12],
    pending: Arc<Mutex<Pending>>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.retain(|(id, _)| *id != self.id);
        }
    }
}
/// A client using one UDP socket for concurrent binding requests.
#[derive(Clone, Debug)]
pub struct Client {
    socket: Arc<UdpSocket>,
    pending: Arc<Mutex<Pending>>,
    max_requests: usize,
    max_packet: usize,
    resend: Duration,
}
impl Client {
    /// Bind a socket with the default concurrent-request limit.
    pub async fn bind(addr: SocketAddr, resend: Duration) -> Result<Self, Error> {
        Self::bind_with_limit(addr, resend, DEFAULT_MAX_REQUESTS).await
    }
    /// Bind a socket with an explicit limit on concurrent requests.
    pub async fn bind_with_limit(
        addr: SocketAddr,
        resend: Duration,
        max_requests: usize,
    ) -> Result<Self, Error> {
        Self::bind_with_config(
            addr,
            Config {
                resend,
                max_requests,
                ..Config::default()
            },
        )
        .await
    }
    /// Bind a socket with explicit request, packet and retransmission limits.
    pub async fn bind_with_config(addr: SocketAddr, config: Config) -> Result<Self, Error> {
        if config.resend.is_zero()
            || Instant::now().checked_add(config.resend).is_none()
            || !(20..=MAX_UDP_PACKET).contains(&config.max_packet)
        {
            return Err(Error::InvalidConfig);
        }
        Ok(Self {
            socket: Arc::new(UdpSocket::bind(addr).await?),
            pending: Arc::new(Mutex::new(Vec::new())),
            max_requests: config.max_requests,
            max_packet: config.max_packet,
            resend: config.resend,
        })
    }
    /// Return the local socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.socket.local_addr()?)
    }
    /// Ask a server for the observed address, bounded by `timeout`.
    pub async fn binding(
        &self,
        server: SocketAddr,
        timeout: Duration,
    ) -> Result<(SocketAddr, Duration), Error> {
        let mut id = [0; 12];
        getrandom::fill(&mut id).map_err(|_| Error::Random)?;
        let mut rx = {
            let mut pending = self.pending.lock().map_err(|_| Error::Capacity)?;
            if pending.len() >= self.max_requests || pending.iter().any(|(old, _)| *old == id) {
                return Err(Error::Capacity);
            }
            let (tx, rx) = mpsc::channel(1);
            pending.push((id, tx));
            rx
        };
        let _registration = Registration {
            id,
            pending: self.pending.clone(),
        };
        let request = binding_request(id);
        time::timeout(timeout, async {
            let mut buf = vec![0; self.max_packet];
            loop {
                let sent = Instant::now();
                self.socket.send_to(&request, server).await?;
                let deadline = sent.checked_add(self.resend).ok_or(Error::InvalidConfig)?;
                loop {
                    tokio::select! {
                        result = rx.recv() => return result.ok_or(Error::MissingAddress)?.map(|address| (address, sent.elapsed())),
                        received = self.socket.recv_from(&mut buf) => {
                            let (n, _) = received?;
                            let b = &buf[..n];
                            if valid(b)
                                && let Ok(pending) = self.pending.lock()
                                    && let Some((other, tx)) = pending.iter().find(|(other,_)| b[8..20] == *other) {
                                        let _ = tx.try_send(mapped_address(b, *other));
                                    }
                        }
                        _ = time::sleep_until(deadline) => break,
                    }
                }
            }
        }).await.map_err(|_| Error::Timeout)?
    }
}

/// Collect distinct relay and configured STUN addresses in their original order.
/// Relay URLs use port 3478; other addresses must have host and port components.
/// Both the number and length of inputs and results are bounded by the caller.
pub fn server_addresses(
    relays: &[String],
    others: &[String],
    max_addresses: usize,
    max_address_len: usize,
) -> Result<Vec<String>, Error> {
    if relays.len().saturating_add(others.len()) > max_addresses
        || relays
            .iter()
            .chain(others)
            .any(|s| s.len() > max_address_len)
    {
        return Err(Error::Capacity);
    }
    let mut addresses = Vec::with_capacity(relays.len().saturating_add(others.len()));
    for relay in relays {
        if let Some(host) = relay_host(relay) {
            let ipv6 = host.contains(':');
            let size = host.len().saturating_add(if ipv6 { 7 } else { 5 });
            if size > max_address_len {
                return Err(Error::Capacity);
            }
            let addr = if ipv6 {
                format!("[{host}]:{STUN_PORT}")
            } else {
                format!("{host}:{STUN_PORT}")
            };
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
    }
    for addr in others {
        if valid_host_port(addr) && !addresses.contains(addr) {
            addresses.push(addr.clone());
        }
    }
    Ok(addresses)
}

// Go's URL parser preserves the spelling of host names and decodes IPv6 zones.
fn relay_host(raw: &str) -> Option<String> {
    if raw.bytes().any(|c| c.is_ascii_control()) {
        return None;
    }
    let (scheme, rest) = if let Some(rest) = raw.strip_prefix("//") {
        ("", rest)
    } else {
        let (scheme, rest) = raw.split_once("://")?;
        if scheme.is_empty()
            || !scheme.as_bytes()[0].is_ascii_alphabetic()
            || !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            return None;
        }
        (scheme, rest)
    };
    let (before_fragment, fragment) = rest
        .split_once('#')
        .map_or((rest, None), |(a, b)| (a, Some(b)));
    let before_query = before_fragment.split('?').next()?;
    if !valid_escapes(before_query) || fragment.is_some_and(|f| !valid_escapes(f)) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = if let Some((user, hostport)) = authority.rsplit_once('@') {
        if !user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&c))
        {
            return None;
        }
        hostport
    } else {
        authority
    };
    let (host, port) = if let Some(bracketed) = hostport.strip_prefix('[') {
        let end = bracketed.rfind(']')?;
        let host = &bracketed[..end];
        let suffix = &bracketed[end + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?)
        };
        let (address, zone) = host
            .find("%25")
            .map_or((host, None), |index| (&host[..index], Some(&host[index..])));
        if !valid_go_host(address) || zone.is_some_and(|zone| !valid_go_zone(zone)) {
            return None;
        }
        let decoded = percent_encoding::percent_decode_str(host)
            .decode_utf8()
            .ok()?;
        let (ip, zone) = decoded
            .split_once('%')
            .map_or((decoded.as_ref(), None), |(ip, zone)| (ip, Some(zone)));
        ip.parse::<std::net::Ipv6Addr>().ok()?;
        if zone.is_some_and(str::is_empty) {
            return None;
        }
        (decoded.into_owned(), port)
    } else {
        if hostport.contains('[') {
            return None;
        }
        let split = hostport.rsplit_once(':');
        let (host, port) = match split {
            Some((host, port)) => {
                if (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
                    && host.contains(':')
                {
                    return None;
                }
                (host, Some(port))
            }
            None => (hostport, None),
        };
        if !valid_go_host(host) {
            return None;
        }
        (
            percent_encoding::percent_decode_str(host)
                .decode_utf8()
                .ok()?
                .into_owned(),
            port,
        )
    };
    if host.is_empty() || port.is_some_and(|port| !port.bytes().all(|c| c.is_ascii_digit())) {
        return None;
    }
    Some(host)
}
// Escapes in a URL zone may encode a percent sign, a space, or a byte that
// Go permits unescaped in a host. Escaped non-ASCII bytes are refused.
fn valid_go_zone(zone: &str) -> bool {
    let mut bytes = zone.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (Some(high), Some(low)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            let (Some(high), Some(low)) = ((high as char).to_digit(16), (low as char).to_digit(16))
            else {
                return false;
            };
            let decoded = (high * 16 + low) as u8;
            if decoded != b'%' && decoded != b' ' && !valid_go_host_ascii(decoded) {
                return false;
            }
        } else if byte < 128 && !valid_go_host_ascii(byte) {
            return false;
        }
    }
    true
}
fn valid_go_host_ascii(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!\"$&'()*+,-.:;<=>]_~".contains(&byte)
}
fn valid_go_host(host: &str) -> bool {
    let mut bytes = host.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let (Some(high), Some(low)) = (bytes.next(), bytes.next()) else {
                return false;
            };
            let (Some(high), Some(low)) = ((high as char).to_digit(16), (low as char).to_digit(16))
            else {
                return false;
            };
            let decoded = high * 16 + low;
            if decoded < 128 && decoded != 37 {
                return false;
            }
        } else if byte < 128 && !valid_go_host_ascii(byte) {
            return false;
        }
    }
    true
}

fn valid_host_port(addr: &str) -> bool {
    if let Some(rest) = addr.strip_prefix('[') {
        let Some((host, port)) = rest.split_once(']') else {
            return false;
        };
        let Some(port) = port.strip_prefix(':') else {
            return false;
        };
        !host.contains(['[', ']']) && !port.contains(['[', ']', ':'])
    } else {
        !addr.contains(['[', ']']) && addr.matches(':').count() == 1
    }
}

fn valid_escapes(value: &str) -> bool {
    let mut chars = value.bytes();
    while let Some(c) = chars.next() {
        if c == b'%'
            && !matches!((chars.next(), chars.next()), (Some(a),Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit())
        {
            return false;
        }
    }
    true
}

/// Convert server addresses to STUN URLs for use by an ICE implementation.
/// The caller supplies the maximum number and length of resulting URLs.
pub fn server_urls(
    addresses: &[String],
    max_urls: usize,
    max_url_len: usize,
) -> Result<Vec<String>, Error> {
    if addresses.len() > max_urls
        || addresses
            .iter()
            .any(|address| address.len().saturating_add(5) > max_url_len)
    {
        return Err(Error::Capacity);
    }
    Ok(addresses
        .iter()
        .map(|address| format!("stun:{address}"))
        .collect())
}
