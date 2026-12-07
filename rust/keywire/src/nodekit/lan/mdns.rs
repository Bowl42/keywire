//! Bounded multicast DNS advertising and discovery over IPv4.

use super::{Advert, AdvertError, local, valid_service};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    task::JoinHandle,
    time::{Instant, timeout_at},
};

/// Maximum number of nodes returned by one search.
pub const MAX_FOUND: usize = 32;
/// Maximum records retained during a search.
pub const MAX_CACHED_RECORDS: usize = 256;
const MAX_PACKET: usize = 65_535;
const MAX_TXT_FIELDS: usize = MAX_PACKET / 2;
const MULTICAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

/// An advertised node and an address at which to knock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Node name.
    pub name: String,
    /// Network name, or empty if unnamed.
    pub network_name: String,
    /// Network identifier.
    pub network: [u8; 32],
    /// Node static key.
    pub key: [u8; 32],
    /// Knock URL at a reachable local address.
    pub url: String,
}
/// LAN discovery or advertisement error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The DNS-SD service name is invalid.
    #[error("invalid DNS-SD service name")]
    Service,
    /// An advertisement is invalid.
    #[error(transparent)]
    Advert(#[from] AdvertError),
    /// The advertiser has been closed.
    #[error("advertiser is closed")]
    Closed,
    /// The socket could not be opened or used.
    #[error("multicast DNS: {0}")]
    Io(#[from] io::Error),
    /// The requested deadline cannot be represented.
    #[error("invalid discovery timeout")]
    Timeout,
}
fn socket() -> io::Result<(UdpSocket, Vec<Ipv4Addr>)> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT).into())?;
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    let addresses = interfaces.into_iter().filter_map(|interface| {
        if !interface.is_oper_up() {
            return None;
        }
        match interface.ip() {
            IpAddr::V4(addr) => Some(addr),
            IpAddr::V6(_) => None,
        }
    });
    let (mut interfaces, joined) = join_interfaces(addresses, |addr| {
        socket.join_multicast_v4(&MULTICAST, &addr)
    });
    if !joined {
        socket.join_multicast_v4(&MULTICAST, &Ipv4Addr::UNSPECIFIED)?;
    }
    if interfaces.is_empty() {
        interfaces.push(Ipv4Addr::UNSPECIFIED);
    }
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(255)?;
    socket.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(socket.into())?, interfaces))
}

fn advert_ipv6_socket() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), MDNS_PORT).into())?;
    let multicast: Ipv6Addr = "ff02::fb".parse().map_err(io::Error::other)?;
    let mut indices = Vec::with_capacity(64);
    for interface in if_addrs::get_if_addrs().unwrap_or_default() {
        if !interface.is_oper_up() || !interface.ip().is_ipv6() {
            continue;
        }
        if let Some(index) = interface.index
            && index != 0
            && !indices.contains(&index)
            && indices.len() < 64
        {
            indices.push(index);
        }
    }
    let mut joined = false;
    for index in indices {
        joined |= socket.join_multicast_v6(&multicast, index).is_ok();
    }
    if !joined {
        socket.join_multicast_v6(&multicast, 0)?;
    }
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

fn advert_sockets() -> io::Result<Vec<UdpSocket>> {
    let ipv4 = socket().map(|(socket, _)| socket);
    let ipv6 = advert_ipv6_socket();
    let mut sockets = Vec::with_capacity(2);
    if let Ok(socket) = ipv6 {
        sockets.push(socket);
    }
    match ipv4 {
        Ok(socket) => sockets.push(socket),
        Err(error) if sockets.is_empty() => return Err(error),
        Err(_) => (),
    }
    Ok(sockets)
}
fn join_interfaces(
    addresses: impl IntoIterator<Item = Ipv4Addr>,
    mut join: impl FnMut(Ipv4Addr) -> io::Result<()>,
) -> (Vec<Ipv4Addr>, bool) {
    let mut interfaces = Vec::with_capacity(64);
    let mut joined = false;
    for addr in addresses {
        if addr.is_unspecified() || interfaces.contains(&addr) {
            continue;
        }
        if interfaces.len() == 64 {
            if !addr.is_loopback() && interfaces.iter().all(Ipv4Addr::is_loopback) {
                interfaces.pop();
            } else {
                continue;
            }
        }
        joined |= join(addr).is_ok();
        interfaces.push(addr);
    }
    (interfaces, joined)
}
fn query_socket() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(255)?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}
async fn send_multicast(
    socket: &UdpSocket,
    bytes: &[u8],
    interfaces: &[Ipv4Addr],
) -> io::Result<()> {
    send_to_interfaces(socket, bytes, interfaces, multicast()).await
}
#[derive(Default)]
struct InterfaceAttempts {
    has_non_loopback: bool,
    non_loopback_success: bool,
    loopback_success: bool,
    non_loopback_error: Option<io::Error>,
    loopback_error: Option<io::Error>,
}
impl InterfaceAttempts {
    fn record(&mut self, interface: Ipv4Addr, result: io::Result<()>) {
        if interface.is_loopback() {
            match result {
                Ok(()) => self.loopback_success = true,
                Err(error) => self.loopback_error = Some(error),
            }
        } else {
            self.has_non_loopback = true;
            match result {
                Ok(()) => self.non_loopback_success = true,
                Err(error) => self.non_loopback_error = Some(error),
            }
        }
    }
    fn finish(self) -> io::Result<()> {
        if self.non_loopback_success || (!self.has_non_loopback && self.loopback_success) {
            return Ok(());
        }
        Err(if self.has_non_loopback {
            self.non_loopback_error
        } else {
            self.loopback_error
        }
        .unwrap_or_else(|| io::Error::other("no multicast interface")))
    }
}
async fn send_to_interfaces(
    socket: &UdpSocket,
    bytes: &[u8],
    interfaces: &[Ipv4Addr],
    destination: SocketAddr,
) -> io::Result<()> {
    let mut sends = InterfaceAttempts::default();
    for &interface in interfaces {
        let result = match socket2::SockRef::from(socket).set_multicast_if_v4(&interface) {
            Ok(()) => socket.send_to(bytes, destination).await.map(|_| ()),
            Err(error) => Err(error),
        };
        sends.record(interface, result);
    }
    sends.finish()
}
fn multicast() -> SocketAddr {
    SocketAddrV4::new(MULTICAST, MDNS_PORT).into()
}
fn service_name(service: &str) -> String {
    format!("{service}.local.")
}
fn instance_name(advert: &Advert) -> String {
    format!("{}.{}.local.", advert.instance(), advert.service)
}
fn host_name(advert: &Advert) -> String {
    format!("{}.local.", advert.instance())
}
fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}
fn put_name(out: &mut Vec<u8>, name: &str) {
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}
#[cfg(test)]
fn question(service: &str) -> Vec<u8> {
    question_name(&service_name(service))
}
#[cfg(test)]
fn question_name(name: &str) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    put_name(&mut out, name);
    put_u16(&mut out, 12);
    put_u16(&mut out, 1);
    out
}
fn outbound_question(name: &str) -> io::Result<Vec<u8>> {
    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("DNS query randomness unavailable"))?;
    let encoded = encode_presentation_name(name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS name"))?;
    let mut query = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(&encoded);
    put_u16(&mut query, 12);
    put_u16(&mut query, 1);
    query[..2].copy_from_slice(&id);
    Ok(query)
}
fn encode_presentation_name(name: &str) -> Option<Vec<u8>> {
    let bytes = name.as_bytes();
    if bytes == b"." {
        return Some(vec![0]);
    }
    let mut out = vec![0];
    let mut label = 0;
    let mut i = 0;
    while i < bytes.len() {
        let mut value = bytes[i];
        i += 1;
        if value == b'.' {
            let len = out.len() - label - 1;
            if len == 0 || len > 63 {
                return None;
            }
            out[label] = len as u8;
            if i == bytes.len() {
                out.push(0);
                return (out.len() <= 255).then_some(out);
            }
            label = out.len();
            out.push(0);
            continue;
        }
        if value == b'\\' {
            value = *bytes.get(i)?;
            i += 1;
            if value.is_ascii_digit()
                && bytes.get(i).is_some_and(u8::is_ascii_digit)
                && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
            {
                let number = u16::from(value - b'0') * 100
                    + u16::from(bytes[i] - b'0') * 10
                    + u16::from(bytes[i + 1] - b'0');
                value = u8::try_from(number).ok()?;
                i += 2;
            }
        }
        if out.len() - label > 63 || out.len() >= 254 {
            return None;
        }
        out.push(value);
    }
    None
}
fn record(out: &mut Vec<u8>, name: &str, kind: u16, ttl: u32, body: &[u8]) {
    put_name(out, name);
    put_u16(out, kind);
    put_u16(out, 1);
    put_u32(out, ttl);
    put_u16(out, body.len() as u16);
    out.extend_from_slice(body);
}
struct AdvertRecords {
    service: String,
    instance: String,
    host: String,
    enumeration: Vec<u8>,
    ptr: Vec<u8>,
    srv: Vec<u8>,
    txt: Vec<u8>,
    addresses: Vec<Vec<u8>>,
}
impl AdvertRecords {
    fn new(advert: &Advert, ttl: u32) -> Result<Self, AdvertError> {
        let txt = advert.txt()?;
        let service = service_name(&advert.service);
        let instance = instance_name(advert);
        let host = host_name(advert);
        let mut data = Vec::with_capacity(256);
        let mut enumeration = Vec::new();
        put_name(&mut data, &service);
        record(
            &mut enumeration,
            "_services._dns-sd._udp.local.",
            12,
            ttl,
            &data,
        );
        data.clear();
        put_name(&mut data, &instance);
        let mut ptr = Vec::new();
        record(&mut ptr, &service, 12, ttl, &data);
        data.clear();
        put_u16(&mut data, 10);
        put_u16(&mut data, 1);
        put_u16(&mut data, advert.port);
        put_name(&mut data, &host);
        let mut srv = Vec::new();
        record(&mut srv, &instance, 33, ttl, &data);
        data.clear();
        for entry in txt {
            data.push(entry.len() as u8);
            data.extend_from_slice(entry.as_bytes());
        }
        let mut txt = Vec::new();
        record(&mut txt, &instance, 16, ttl, &data);
        let mut addresses = Vec::with_capacity(advert.addrs.len());
        for address in &advert.addrs {
            if let IpAddr::V4(address) = address {
                let mut encoded = Vec::new();
                record(&mut encoded, &host, 1, ttl, &address.octets());
                addresses.push(encoded);
            }
        }
        Ok(Self {
            service,
            instance,
            host,
            enumeration,
            ptr,
            srv,
            txt,
            addresses,
        })
    }
    fn add(&self, packet: &mut Answer, name: &str, kind: u16) -> Option<()> {
        if name == "_services._dns-sd._udp.local." && matches!(kind, 12 | 255) {
            packet.add(&self.enumeration)?;
        } else if name == self.service && matches!(kind, 12 | 255) {
            packet.add(&self.ptr)?;
            self.add_instance(packet, 255)?;
        } else if name == self.instance {
            self.add_instance(packet, kind)?;
        } else if name == self.host && kind == 1 {
            self.add_addresses(packet)?;
        }
        Some(())
    }
    fn add_addresses(&self, packet: &mut Answer) -> Option<()> {
        for address in &self.addresses {
            packet.add(address)?;
        }
        Some(())
    }
    fn add_instance(&self, packet: &mut Answer, kind: u16) -> Option<()> {
        if matches!(kind, 33 | 255) {
            packet.add(&self.srv)?;
        }
        if matches!(kind, 1 | 33 | 255) {
            self.add_addresses(packet)?;
        }
        if matches!(kind, 16 | 255) {
            packet.add(&self.txt)?;
        }
        Some(())
    }
}
struct Answer {
    bytes: Vec<u8>,
    count: u16,
}
impl Answer {
    fn new(id: u16) -> Self {
        let mut bytes = vec![0, 0, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        bytes[..2].copy_from_slice(&id.to_be_bytes());
        Self { bytes, count: 0 }
    }
    fn add(&mut self, record: &[u8]) -> Option<()> {
        if record.len() > MAX_PACKET - self.bytes.len() {
            return None;
        }
        self.count = self.count.checked_add(1)?;
        self.bytes.extend_from_slice(record);
        Some(())
    }
    fn finish(mut self) -> Option<Vec<u8>> {
        if self.count == 0 {
            return None;
        }
        self.bytes[6..8].copy_from_slice(&self.count.to_be_bytes());
        Some(self.bytes)
    }
}
#[cfg(test)]
fn advertisement(advert: &Advert, ttl: u32) -> Result<Vec<u8>, AdvertError> {
    let records = AdvertRecords::new(advert, ttl)?;
    let mut answer = Answer::new(0);
    // A validated advert has a fixed, small maximum size.
    let _ = records.add(&mut answer, &records.service, 12);
    Ok(answer.finish().unwrap_or_default())
}
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
// Compression pointers are bounded by the packet length and a fixed hop limit.
fn read_name(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let mut cursor = *pos;
    let mut end = None;
    let mut out = String::new();
    let mut wire_len = 0usize;
    let mut pointers = 0;
    for _ in 0..256 {
        let len = *bytes.get(cursor)?;
        if len & 0xc0 == 0xc0 {
            pointers += 1;
            if pointers > 126 {
                return None;
            }
            let next = usize::from(len & 0x3f) << 8 | usize::from(*bytes.get(cursor + 1)?);
            if end.is_none() {
                end = Some(cursor + 2);
            }
            if next >= bytes.len() {
                return None;
            }
            cursor = next;
            continue;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        cursor += 1;
        if len == 0 {
            *pos = end.unwrap_or(cursor);
            if out.is_empty() {
                out.push('.');
            }
            return Some(out);
        }
        let label = bytes.get(cursor..cursor + usize::from(len))?;
        wire_len += label.len() + 1;
        if wire_len >= 255 {
            return None;
        }
        for &byte in label {
            if matches!(
                byte,
                b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\'
            ) {
                out.push('\\');
                out.push(char::from(byte));
            } else if !(b' '..=b'~').contains(&byte) {
                out.push('\\');
                out.push(char::from(b'0' + byte / 100));
                out.push(char::from(b'0' + byte / 10 % 10));
                out.push(char::from(b'0' + byte % 10));
            } else {
                out.push(char::from(byte));
            }
        }
        out.push('.');
        cursor += usize::from(len);
    }
    None
}
#[derive(Debug, Clone, PartialEq, Eq)]
enum Data {
    Ptr(String),
    Srv { port: u16, host: String },
    Txt(Vec<u8>),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsRecord {
    name: String,
    data: Data,
}
#[derive(Debug, Clone, Default)]
struct PendingEntry {
    name: String,
    port: u16,
    txt: Option<Vec<u8>>,
    ipv4: Option<Ipv4Addr>,
    has_ipv6: bool,
    sent: bool,
}

#[derive(Debug, Clone, Default)]
struct Cache {
    entries: Vec<PendingEntry>,
    names: Vec<(String, usize)>,
    last: Option<usize>,
}
impl Cache {
    fn ensure(&mut self, name: &str) -> Option<usize> {
        if let Some((_, index)) = self.names.iter().find(|(key, _)| key == name) {
            return Some(*index);
        }
        if self.names.len() == MAX_CACHED_RECORDS || self.entries.len() == MAX_CACHED_RECORDS {
            return None;
        }
        let index = self.entries.len();
        self.entries.push(PendingEntry {
            name: name.to_owned(),
            ..Default::default()
        });
        self.names.push((name.to_owned(), index));
        Some(index)
    }
    fn alias(&mut self, name: &str, index: usize) {
        if let Some((_, old)) = self.names.iter_mut().find(|(key, _)| key == name) {
            *old = index;
        } else if self.names.len() < MAX_CACHED_RECORDS {
            self.names.push((name.to_owned(), index));
        }
    }
    fn packet(&mut self, bytes: &[u8]) {
        self.last = None;
        if bytes.len() < 12 || bytes.len() > MAX_PACKET {
            return;
        }
        let questions = usize::from(u16_at(bytes, 4).unwrap_or(0));
        let answers = usize::from(u16_at(bytes, 6).unwrap_or(0));
        let authorities = usize::from(u16_at(bytes, 8).unwrap_or(0));
        let count = answers + authorities + usize::from(u16_at(bytes, 10).unwrap_or(0));
        let mut pos = 12;
        for _ in 0..questions {
            if read_name(bytes, &mut pos).is_none() || bytes.get(pos..pos + 4).is_none() {
                return;
            }
            pos += 4;
        }
        let mut updates = Vec::new();
        for index in 0..count {
            let Some(name) = read_name(bytes, &mut pos) else {
                return;
            };
            let (Some(kind), Some(_class), Some(_ttl), Some(len)) = (
                u16_at(bytes, pos),
                u16_at(bytes, pos + 2),
                u32_at(bytes, pos + 4),
                u16_at(bytes, pos + 8),
            ) else {
                return;
            };
            pos += 10;
            let end = match pos.checked_add(usize::from(len)) {
                Some(end) if end <= bytes.len() => end,
                _ => return,
            };
            let data = match kind {
                12 => {
                    let mut p = pos;
                    read_name(bytes, &mut p).filter(|_| p == end).map(Data::Ptr)
                }
                33 if len >= 7 => {
                    let mut p = pos + 6;
                    let port = u16_at(bytes, pos + 4);
                    match (port, read_name(bytes, &mut p)) {
                        (Some(port), Some(host)) if p == end => Some(Data::Srv { port, host }),
                        _ => None,
                    }
                }
                16 => {
                    let mut offset = pos;
                    while offset < end {
                        offset += 1 + usize::from(bytes[offset]);
                    }
                    (offset == end).then(|| Data::Txt(bytes[pos..end].to_vec()))
                }
                1 if len == 4 => Some(Data::A(Ipv4Addr::new(
                    bytes[pos],
                    bytes[pos + 1],
                    bytes[pos + 2],
                    bytes[pos + 3],
                ))),
                28 if len == 16 => {
                    let mut octets = [0; 16];
                    octets.copy_from_slice(&bytes[pos..end]);
                    Some(Data::Aaaa(Ipv6Addr::from(octets)))
                }
                _ => None,
            };
            pos = end;
            if matches!(kind, 1 | 12 | 16 | 28 | 33) && data.is_none() {
                return;
            }
            if (index < answers || index >= answers + authorities)
                && let Some(data) = data
                && updates.len() < MAX_CACHED_RECORDS
            {
                updates.push(DnsRecord { name, data });
            }
        }
        for record in updates {
            let index = match &record.data {
                Data::Ptr(target) => self.ensure(target),
                _ => self.ensure(&record.name),
            };
            let Some(index) = index else { continue };
            match record.data {
                Data::Ptr(_) => (),
                Data::Srv { port, host } => {
                    if host != record.name {
                        self.alias(&host, index);
                    }
                    self.entries[index].port = port;
                }
                Data::Txt(txt) => self.entries[index].txt = Some(txt),
                Data::A(ip) => self.entries[index].ipv4 = Some(ip),
                Data::Aaaa(_) => self.entries[index].has_ipv6 = true,
            }
            self.last = Some(index);
        }
    }
    fn collect(
        &mut self,
        service: &str,
        prefixes: &[(Ipv4Addr, u8)],
        result: &mut Vec<Found>,
    ) -> Option<String> {
        let index = self.last?;
        let entry = &mut self.entries[index];
        if entry.port == 0 || entry.txt.is_none() || (entry.ipv4.is_none() && !entry.has_ipv6) {
            return Some(entry.name.clone());
        }
        if entry.sent {
            return None;
        }
        // The Go client emits each complete entry once, including entries
        // that the keywire discovery layer subsequently refuses.
        entry.sent = true;
        let txt = entry.txt.as_deref()?;
        if !entry.name.ends_with(&format!(".{}", service_name(service))) {
            return None;
        }
        if let Some(found) = parse_txt(txt, entry.port, entry.ipv4, prefixes) {
            if let Some(old) = result.iter_mut().find(|old| old.key == found.key) {
                *old = found;
            } else if result.len() < MAX_FOUND {
                result.push(found);
            }
        }
        None
    }
    #[cfg(test)]
    fn found(&self, service: &str, prefixes: &[(Ipv4Addr, u8)]) -> Vec<Found> {
        let mut cache = self.clone();
        let mut result = Vec::with_capacity(MAX_FOUND);
        for index in 0..cache.entries.len() {
            cache.entries[index].sent = false;
            cache.last = Some(index);
            let _ = cache.collect(service, prefixes, &mut result);
        }
        result.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
        result
    }
}
pub(super) fn parse_txt(
    txt: &[u8],
    port: u16,
    resolved: Option<Ipv4Addr>,
    prefixes: &[(Ipv4Addr, u8)],
) -> Option<Found> {
    if port == 0 || txt.len() > MAX_PACKET || prefixes.len() > 256 {
        return None;
    }
    let mut fields = Vec::new();
    let mut p = 0;
    while p < txt.len() {
        if fields.len() == MAX_TXT_FIELDS {
            return None;
        }
        let len = usize::from(txt[p]);
        p += 1;
        let field = txt.get(p..p + len)?;
        p += len;
        fields.push(field);
    }
    if *fields.first()? != b"v=1" {
        return None;
    }
    let mut keys = BTreeSet::new();
    let mut network = None;
    let mut key = None;
    let mut path = None;
    let mut name = None;
    let mut network_name = None;
    let mut listed = None;
    for field in &fields[1..] {
        let equal = field.iter().position(|byte| *byte == b'=')?;
        let (k, value) = field.split_at(equal);
        let value = &value[1..];
        if !keys.insert(k) {
            return None;
        }
        match k {
            b"net" => {
                network = Some(crate::identity::parse_hex(std::str::from_utf8(value).ok()?).ok()?)
            }
            b"key" => {
                key = Some(crate::identity::parse_hex(std::str::from_utf8(value).ok()?).ok()?)
            }
            b"path" => path = Some(std::str::from_utf8(value).ok()?),
            b"name" => name = Some(std::str::from_utf8(value).ok()?),
            b"network" => network_name = Some(std::str::from_utf8(value).ok()?),
            b"addrs" => listed = Some(std::str::from_utf8(value).ok()?),
            _ => (),
        }
    }
    let path = path?;
    let name = name?;
    let network_name_present = network_name.is_some();
    let network_name = network_name.unwrap_or("");
    if path.len() > 64
        || !path.starts_with('/')
        || !crate::identity::valid_name(name.as_bytes())
        || (!network_name.is_empty() && !crate::identity::valid_name(network_name.as_bytes()))
        || (network_name_present && network_name.is_empty())
    {
        return None;
    }
    let mut addrs = Vec::with_capacity(super::MAX_ADVERT_ADDRS + 1);
    for raw in listed?.split(',') {
        if addrs.len() == super::MAX_ADVERT_ADDRS {
            return None;
        }
        let addr: Ipv4Addr = raw.parse().ok()?;
        if addr.to_string() != raw {
            return None;
        }
        addrs.push(addr);
    }
    if let Some(addr) = resolved {
        addrs.push(addr);
    }
    let mut first = None;
    let mut selected = None;
    for addr in addrs {
        if !local(addr.into()) && !addr.is_loopback() {
            continue;
        }
        if first.is_none() {
            first = Some(addr);
        }
        for &(net, bits) in prefixes {
            if bits > 32 {
                continue;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let base = u32::from(net) & mask;
            let value = u32::from(addr);
            if value & mask == base && (value != base || bits >= 31) {
                selected = Some(addr);
                break;
            }
        }
        if selected.is_some() {
            break;
        }
    }
    let addr = selected.or(first)?;
    let url = format!("ws://{addr}:{port}{path}");
    if !crate::urls::endpoint(&url) {
        return None;
    }
    Some(Found {
        name: name.into(),
        network_name: network_name.into(),
        network: network?,
        key: key?,
        url,
    })
}
pub(super) fn local_prefixes() -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::with_capacity(64);
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            if let if_addrs::IfAddr::V4(addr) = interface.addr {
                if out.len() == 256 {
                    break;
                }
                let bits = u32::from(addr.netmask).count_ones() as u8;
                out.push((
                    Ipv4Addr::from(u32::from(addr.ip) & u32::from(addr.netmask)),
                    bits,
                ));
            }
        }
    }
    out
}
/// Discovers a service over multicast for `wait`, returning at most 32 nodes.
pub async fn discover(service: &str, wait: Duration) -> Result<Vec<Found>, Error> {
    if !valid_service(service) {
        return Err(Error::Service);
    }
    let deadline = Instant::now().checked_add(wait).ok_or(Error::Timeout)?;
    let (multicast, interfaces) = socket()?;
    let unicast = query_socket()?;
    send_multicast(
        &unicast,
        &outbound_question(&service_name(service))?,
        &interfaces,
    )
    .await?;
    let prefixes = local_prefixes();
    collect_answers(
        &multicast,
        &unicast,
        service,
        &prefixes,
        &interfaces,
        self::multicast(),
        deadline,
    )
    .await
}
async fn collect_answers(
    multicast: &UdpSocket,
    unicast: &UdpSocket,
    service: &str,
    prefixes: &[(Ipv4Addr, u8)],
    interfaces: &[Ipv4Addr],
    followup_destination: SocketAddr,
    deadline: Instant,
) -> Result<Vec<Found>, Error> {
    let mut cache = Cache::default();
    let mut found = Vec::with_capacity(MAX_FOUND);
    let mut multicast_buf = vec![0; MAX_PACKET];
    let mut unicast_buf = vec![0; MAX_PACKET];
    loop {
        if Instant::now() >= deadline {
            break;
        }
        let received = async {
            tokio::select! {
                result = multicast.recv_from(&mut multicast_buf) => {
                    result.map(|(len, _)| cache.packet(&multicast_buf[..len]))
                },
                result = unicast.recv_from(&mut unicast_buf) => {
                    result.map(|(len, _)| cache.packet(&unicast_buf[..len]))
                },
            }
        };
        match timeout_at(deadline, received).await {
            Ok(Ok(())) => {
                if let Some(name) = cache.collect(service, prefixes, &mut found) {
                    // Go ignores a failed follow-up and keeps listening. The
                    // search deadline still bounds this socket operation.
                    if let Ok(query) = outbound_question(&name) {
                        let _ = timeout_at(
                            deadline,
                            send_to_interfaces(unicast, &query, interfaces, followup_destination),
                        )
                        .await;
                    }
                }
            }
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
    Ok(found)
}
type ActiveAdvert = (Advert, Vec<JoinHandle<()>>);

/// One active multicast DNS advertisement. Dropping it stops the responder.
#[derive(Debug, Default)]
pub struct Advertiser {
    current: Option<ActiveAdvert>,
    closed: bool,
}
impl Advertiser {
    /// Advertises the supplied node, replacing the previous advertisement.
    pub async fn set(&mut self, advert: Advert) -> Result<(), Error> {
        self.set_with_sockets(advert, advert_sockets).await
    }

    async fn set_with_sockets(
        &mut self,
        advert: Advert,
        open: impl FnOnce() -> io::Result<Vec<UdpSocket>>,
    ) -> Result<(), Error> {
        advert.validate()?;
        if self.closed {
            return Err(Error::Closed);
        }
        if self.current.as_ref().is_some_and(|(old, _)| {
            old.service == advert.service
                && old.txt().ok() == advert.txt().ok()
                && old.datagrams == advert.datagrams
        }) {
            return Ok(());
        }
        self.stop().await;
        let records = Arc::new(AdvertRecords::new(&advert, 120)?);
        let sockets = open()?;
        if sockets.is_empty() || sockets.len() > 2 {
            return Err(io::Error::other("invalid multicast listeners").into());
        }
        let mut tasks = Vec::with_capacity(sockets.len());
        for responder in sockets {
            let records = records.clone();
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0; MAX_PACKET];
                while let Ok((len, peer)) = responder.recv_from(&mut buf).await {
                    if let Some((multicast, unicast)) = query_answers(&buf[..len], &records) {
                        // The Go responder currently sends both response categories to
                        // the source address, even for multicast questions.
                        for packet in [multicast, unicast].into_iter().flatten() {
                            let _ = responder.send_to(&packet, peer).await;
                        }
                    }
                }
            }));
        }
        // Multicast DNS goes on advertising if datagrams cannot be answered,
        // as when another process holds the port.
        let answering = advert
            .datagrams
            .map(|d| super::datagram::answer(&advert, d))
            .transpose();
        let result = match answering {
            Ok(task) => {
                tasks.extend(task);
                Ok(())
            }
            Err(e) => Err(e),
        };
        self.current = Some((advert, tasks));
        result
    }
    /// Withdraws the current advertisement.
    pub async fn stop(&mut self) {
        if let Some((_, tasks)) = self.current.take() {
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                let _ = task.await;
            }
        }
    }
    /// Withdraws the advertisement and prevents subsequent publication.
    pub async fn close(&mut self) {
        self.closed = true;
        self.stop().await;
    }
}
impl Drop for Advertiser {
    fn drop(&mut self) {
        if let Some((_, tasks)) = self.current.take() {
            for task in tasks {
                task.abort();
            }
        }
    }
}
type QueryAnswers = (Option<Vec<u8>>, Option<Vec<u8>>);

fn query_answers(bytes: &[u8], records: &AdvertRecords) -> Option<QueryAnswers> {
    if bytes.len() < 12 || bytes.len() > MAX_PACKET || u16_at(bytes, 2)? & 0xfa0f != 0 {
        return None;
    }
    let mut multicast = Answer::new(0);
    let mut unicast = Answer::new(u16_at(bytes, 0)?);
    let mut pos = 12;
    for _ in 0..u16_at(bytes, 4)? {
        let name = read_name(bytes, &mut pos)?;
        let kind = u16_at(bytes, pos)?;
        let class = u16_at(bytes, pos + 2)?;
        pos += 4;
        let answer = if class & 0x8000 != 0 {
            &mut unicast
        } else {
            &mut multicast
        };
        records.add(answer, &name, kind)?;
    }
    // The Go DNS parser checks the complete packet, even unused known answers.
    let extra = usize::from(u16_at(bytes, 6)?)
        + usize::from(u16_at(bytes, 8)?)
        + usize::from(u16_at(bytes, 10)?);
    for _ in 0..extra {
        read_name(bytes, &mut pos)?;
        let length = usize::from(u16_at(bytes, pos + 8)?);
        pos = pos.checked_add(10)?.checked_add(length)?;
        if pos > bytes.len() {
            return None;
        }
    }
    Some((multicast.finish(), unicast.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn advert() -> Advert {
        Advert {
            service: "_example._tcp".into(),
            network: [1; 32],
            key: [2; 32],
            name: "Synthetic Node’s".into(),
            network_name: "Synthetic home".into(),
            port: 7878,
            path: "/knock".into(),
            addrs: vec!["192.168.1.20".parse().unwrap(), "10.0.0.5".parse().unwrap()],
            datagrams: None,
        }
    }
    #[tokio::test]
    async fn advertiser_starts_without_sending_and_answers_queries_until_stopped() {
        let ad = advert();
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = responder.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut advertiser = Advertiser::default();
        advertiser
            .set_with_sockets(ad.clone(), || Ok(vec![responder]))
            .await
            .unwrap();
        advertiser
            .set_with_sockets(ad.clone(), || Err(io::Error::other("must not reopen")))
            .await
            .unwrap();
        let mut buffer = vec![0; MAX_PACKET];
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buffer))
                .await
                .is_err()
        );
        client
            .send_to(&question(&ad.service), address)
            .await
            .unwrap();
        let (size, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let mut cache = Cache::default();
        cache.packet(&buffer[..size]);
        let found = cache.found(&ad.service, &[]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, ad.key);
        advertiser.stop().await;
        client
            .send_to(&question(&ad.service), address)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn advertiser_replacement_matches_go_validation_and_listener_failure_order() {
        let ad = advert();
        let responder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = responder.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut advertiser = Advertiser::default();
        advertiser
            .set_with_sockets(ad.clone(), || Ok(vec![responder]))
            .await
            .unwrap();

        let mut invalid = ad.clone();
        invalid.name.clear();
        assert!(matches!(
            advertiser
                .set_with_sockets(invalid, || Err(io::Error::other("must not open")))
                .await,
            Err(Error::Advert(_))
        ));
        let mut port_only = ad.clone();
        port_only.port += 1;
        advertiser
            .set_with_sockets(port_only, || Err(io::Error::other("must not reopen")))
            .await
            .unwrap();
        client
            .send_to(&question(&ad.service), address)
            .await
            .unwrap();
        let mut buffer = vec![0; MAX_PACKET];
        let (size, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let mut cache = Cache::default();
        cache.packet(&buffer[..size]);
        let found = cache.found(&ad.service, &[]);
        assert_eq!(found.len(), 1);
        assert!(found[0].url.contains(&format!(":{}", ad.port)));

        let mut changed = ad.clone();
        changed.name = "Replacement".into();
        assert!(matches!(
            advertiser
                .set_with_sockets(changed, || Err(io::Error::other("listener failed")))
                .await,
            Err(Error::Io(_))
        ));
        client
            .send_to(&question(&ad.service), address)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), client.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn advertiser_answers_ipv4_and_ipv6_queries_on_separate_sockets() {
        let Ok(ipv6) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let ipv4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address4 = ipv4.local_addr().unwrap();
        let address6 = ipv6.local_addr().unwrap();
        let client4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let ad = advert();
        let mut advertiser = Advertiser::default();
        advertiser
            .set_with_sockets(ad.clone(), || Ok(vec![ipv4, ipv6]))
            .await
            .unwrap();
        for (client, address) in [(&client4, address4), (&client6, address6)] {
            client
                .send_to(&question(&ad.service), address)
                .await
                .unwrap();
            let mut buffer = vec![0; MAX_PACKET];
            let (size, _) =
                tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            let mut cache = Cache::default();
            cache.packet(&buffer[..size]);
            let found = cache.found(&ad.service, &[]);
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].key, ad.key);
        }
        advertiser.close().await;
    }
    #[test]
    fn failed_membership_does_not_hide_a_non_loopback_send_failure() {
        let loopback = Ipv4Addr::LOCALHOST;
        let lan = Ipv4Addr::new(192, 0, 2, 1);
        let (interfaces, joined) = join_interfaces([loopback, lan], |addr| {
            if addr == lan {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "join denied",
                ))
            } else {
                Ok(())
            }
        });
        assert!(joined);
        assert_eq!(interfaces, [loopback, lan]);
        let mut attempts = InterfaceAttempts::default();
        for addr in interfaces {
            let result = if addr == lan {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "send denied",
                ))
            } else {
                Ok(())
            };
            attempts.record(addr, result);
        }
        assert_eq!(
            attempts.finish().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let (interfaces, joined) = join_interfaces([lan], |_| Err(io::Error::other("denied")));
        assert!(!joined);
        assert_eq!(interfaces, [lan]);
        let loopbacks = (1..=64).map(|last| Ipv4Addr::new(127, 0, 0, last));
        let (interfaces, joined) = join_interfaces(loopbacks.chain([lan]), |_| Ok(()));
        assert!(joined);
        assert_eq!(interfaces.len(), 64);
        assert!(interfaces.contains(&lan));
    }

    #[test]
    fn multicast_requires_a_successful_non_loopback_send_when_available() {
        let loopback = Ipv4Addr::LOCALHOST;
        let lan = Ipv4Addr::new(192, 0, 2, 1);
        let mut sends = InterfaceAttempts::default();
        sends.record(loopback, Ok(()));
        sends.record(
            lan,
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LAN denied",
            )),
        );
        assert_eq!(
            sends.finish().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let mut sends = InterfaceAttempts::default();
        sends.record(
            lan,
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "LAN denied",
            )),
        );
        sends.record(loopback, Err(io::Error::other("loopback failed")));
        assert_eq!(
            sends.finish().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let mut sends = InterfaceAttempts::default();
        sends.record(loopback, Ok(()));
        assert!(sends.finish().is_ok());
        let mut sends = InterfaceAttempts::default();
        sends.record(
            loopback,
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
        );
        sends.record(lan, Ok(()));
        assert!(sends.finish().is_ok());
        assert!(InterfaceAttempts::default().finish().is_err());
    }
    #[tokio::test]
    async fn multicast_send_accepts_loopback_when_it_is_the_only_interface() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        send_to_interfaces(
            &sender,
            b"test",
            &[Ipv4Addr::LOCALHOST],
            receiver.local_addr().unwrap(),
        )
        .await
        .unwrap();
        let mut buffer = [0; 8];
        let (length, _) = receiver.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..length], b"test");
    }
    fn raw_txt(fields: &[String]) -> Vec<u8> {
        let mut out = Vec::new();
        for f in fields {
            out.push(f.len() as u8);
            out.extend_from_slice(f.as_bytes());
        }
        out
    }
    #[tokio::test]
    async fn discovery_reads_unicast_and_multicast_sockets() {
        let multicast = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let unicast = query_socket().unwrap();
        assert_ne!(unicast.local_addr().unwrap().port(), MDNS_PORT);
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first = advert();
        let mut second = first.clone();
        second.key = [3; 32];
        second.name = "Second node".into();
        sender
            .send_to(
                &advertisement(&first, 120).unwrap(),
                multicast.local_addr().unwrap(),
            )
            .await
            .unwrap();
        sender
            .send_to(
                &advertisement(&second, 120).unwrap(),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, unicast.local_addr().unwrap().port()),
            )
            .await
            .unwrap();
        let found = collect_answers(
            &multicast,
            &unicast,
            &first.service,
            &[],
            &[],
            super::multicast(),
            Instant::now() + Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|node| node.key == first.key));
        assert!(found.iter().any(|node| node.key == second.key));
    }
    #[tokio::test]
    async fn discovery_retains_the_first_complete_datagram_during_the_search() {
        let multicast = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let unicast = query_socket().unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first = advert();
        let mut changed = first.clone();
        changed.name = "Changed node".into();
        let target = multicast.local_addr().unwrap();
        for (advert, ttl) in [(&first, 120), (&changed, 120), (&changed, 0)] {
            sender
                .send_to(&advertisement(advert, ttl).unwrap(), target)
                .await
                .unwrap();
        }
        let found = collect_answers(
            &multicast,
            &unicast,
            &first.service,
            &[],
            &[],
            super::multicast(),
            Instant::now() + Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, first.name);
    }
    #[tokio::test]
    async fn discovery_queries_incomplete_entries_and_accepts_the_response() {
        let multicast = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let unicast = query_socket().unwrap();
        let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let mut answer = Answer::new(0);
        answer.add(&records.ptr).unwrap();
        responder
            .send_to(&answer.finish().unwrap(), multicast.local_addr().unwrap())
            .await
            .unwrap();
        let interfaces = [Ipv4Addr::LOCALHOST];
        let collect = collect_answers(
            &multicast,
            &unicast,
            &ad.service,
            &[],
            &interfaces,
            responder.local_addr().unwrap(),
            Instant::now() + Duration::from_secs(1),
        );
        let respond = async {
            let mut buf = [0; MAX_PACKET];
            let (len, source) =
                tokio::time::timeout(Duration::from_millis(500), responder.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            let mut position = 12;
            assert_eq!(
                read_name(&buf[..len], &mut position).as_deref(),
                Some(records.instance.as_str())
            );
            assert_eq!(u16_at(&buf[..len], position), Some(12));
            assert_eq!(u16_at(&buf[..len], position + 2), Some(1));
            responder
                .send_to(&advertisement(&ad, 120).unwrap(), source)
                .await
                .unwrap();
        };
        let (found, ()) = tokio::join!(collect, respond);
        let found = found.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, ad.key);
    }
    #[test]
    fn malformed_txt_rejects_the_entire_packet() {
        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let mut bad_txt = Vec::new();
        record(&mut bad_txt, &records.instance, 16, 120, &[5, b'a']);
        let mut answer = Answer::new(0);
        answer.add(&records.srv).unwrap();
        answer.add(&bad_txt).unwrap();
        answer.add(&records.addresses[0]).unwrap();
        let mut cache = Cache::default();
        cache.packet(&answer.finish().unwrap());
        assert!(cache.entries.is_empty());
        cache.packet(&advertisement(&ad, 120).unwrap());
        let mut found = Vec::new();
        cache.collect(&ad.service, &[], &mut found);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, ad.key);
    }
    #[test]
    fn complete_entries_need_an_address_but_not_a_ptr() {
        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let mut answer = Answer::new(0);
        answer.add(&records.srv).unwrap();
        answer.add(&records.txt).unwrap();
        let mut cache = Cache::default();
        cache.packet(&answer.finish().unwrap());
        assert!(cache.found(&ad.service, &[]).is_empty());
        let mut answer = Answer::new(0);
        answer.add(&records.addresses[0]).unwrap();
        cache.packet(&answer.finish().unwrap());
        assert_eq!(cache.found(&ad.service, &[]).len(), 1);

        let mut ipv6_only = Cache::default();
        let mut answer = Answer::new(0);
        answer.add(&records.srv).unwrap();
        answer.add(&records.txt).unwrap();
        let mut address = Vec::new();
        record(
            &mut address,
            &records.host,
            28,
            120,
            &Ipv6Addr::LOCALHOST.octets(),
        );
        answer.add(&address).unwrap();
        ipv6_only.packet(&answer.finish().unwrap());
        assert_eq!(ipv6_only.found(&ad.service, &[]).len(), 1);
    }
    #[test]
    fn discovery_emits_only_the_last_entry_touched_by_each_packet() {
        let first = advert();
        let mut second = first.clone();
        second.key = [3; 32];
        second.name = "Second node".into();
        let a = AdvertRecords::new(&first, 120).unwrap();
        let b = AdvertRecords::new(&second, 120).unwrap();
        let mut answer = Answer::new(0);
        for record in [
            &a.srv,
            &a.txt,
            &a.addresses[0],
            &b.srv,
            &b.txt,
            &b.addresses[0],
        ] {
            answer.add(record).unwrap();
        }
        let mut cache = Cache::default();
        let mut found = Vec::new();
        cache.packet(&answer.finish().unwrap());
        let _ = cache.collect(&first.service, &[], &mut found);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, second.key);

        let mut answer = Answer::new(0);
        answer.add(&a.txt).unwrap();
        cache.packet(&answer.finish().unwrap());
        let _ = cache.collect(&first.service, &[], &mut found);
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|entry| entry.key == first.key));
    }
    #[test]
    fn incomplete_entry_requests_the_instance_and_complete_entries_do_not() {
        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let mut cache = Cache::default();
        let mut found = Vec::new();
        let mut answer = Answer::new(0);
        answer.add(&records.ptr).unwrap();
        cache.packet(&answer.finish().unwrap());
        let name = cache.collect(&ad.service, &[], &mut found).unwrap();
        assert_eq!(name, records.instance);
        let query = question_name(&name);
        assert_eq!(u16_at(&query, 2), Some(0));
        assert_eq!(u16_at(&query, 4), Some(1));
        let mut position = 12;
        assert_eq!(
            read_name(&query, &mut position).as_deref(),
            Some(name.as_str())
        );
        assert_eq!(u16_at(&query, position), Some(12));
        assert_eq!(u16_at(&query, position + 2), Some(1));
        assert_eq!(position + 4, query.len());
        let ids = (0..16)
            .map(|_| {
                let outbound = outbound_question(&name).unwrap();
                assert_eq!(&outbound[2..], &query[2..]);
                [outbound[0], outbound[1]]
            })
            .collect::<BTreeSet<_>>();
        assert!(ids.len() > 1);

        cache.packet(&advertisement(&ad, 120).unwrap());
        assert!(cache.collect(&ad.service, &[], &mut found).is_none());
        assert_eq!(found.len(), 1);
        cache.packet(&advertisement(&ad, 120).unwrap());
        assert!(cache.collect(&ad.service, &[], &mut found).is_none());
        assert_eq!(found.len(), 1);
        cache.packet(&question(&ad.service));
        assert!(cache.collect(&ad.service, &[], &mut found).is_none());
    }
    #[test]
    fn srv_alias_discards_an_address_received_before_the_alias() {
        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let mut cache = Cache::default();
        let mut first = Answer::new(0);
        first.add(&records.addresses[0]).unwrap();
        cache.packet(&first.finish().unwrap());
        let mut second = Answer::new(0);
        second.add(&records.srv).unwrap();
        second.add(&records.txt).unwrap();
        cache.packet(&second.finish().unwrap());
        assert!(cache.found(&ad.service, &[]).is_empty());
        let mut third = Answer::new(0);
        third.add(&records.addresses[0]).unwrap();
        cache.packet(&third.finish().unwrap());
        assert_eq!(cache.found(&ad.service, &[]).len(), 1);
    }
    #[test]
    fn records_round_trip_select_addresses_and_goodbye() {
        let ad = advert();
        let packet = advertisement(&ad, 120).unwrap();
        let mut cache = Cache::default();
        cache.packet(&packet);
        let found = cache.found(&ad.service, &[("10.0.0.0".parse().unwrap(), 24)]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "ws://10.0.0.5:7878/knock");
        assert_eq!(found[0].network, ad.network);
        assert_eq!(found[0].key, ad.key);
        assert_eq!(found[0].name, ad.name);
        assert_eq!(found[0].network_name, ad.network_name);
        assert_eq!(
            cache.found(&ad.service, &[])[0].url,
            "ws://192.168.1.20:7878/knock"
        );
        assert!(cache.found("_other._tcp", &[]).is_empty());
        cache.packet(&advertisement(&ad, 0).unwrap());
        assert_eq!(cache.found(&ad.service, &[]).len(), 1);
    }
    #[test]
    fn discovery_keeps_first_complete_entry_when_records_change_or_disappear() {
        let advert = advert();
        let mut cache = Cache::default();
        let mut found = Vec::new();
        cache.packet(&advertisement(&advert, 120).unwrap());
        let _ = cache.collect(&advert.service, &[], &mut found);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, advert.name);

        let mut changed = advert.clone();
        changed.name = "Changed node".into();
        cache.packet(&advertisement(&changed, 120).unwrap());
        let _ = cache.collect(&advert.service, &[], &mut found);
        assert_eq!(found[0].name, advert.name);
        cache.packet(&advertisement(&changed, 0).unwrap());
        let _ = cache.collect(&advert.service, &[], &mut found);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, advert.name);

        let mut zero_ttl = Cache::default();
        zero_ttl.packet(&advertisement(&advert, 0).unwrap());
        assert_eq!(zero_ttl.found(&advert.service, &[]).len(), 1);

        // The Go mDNS client sends a complete entry only once, even if
        // its first TXT data is invalid and a later packet corrects it.
        let records = AdvertRecords::new(&advert, 120).unwrap();
        let mut bad_txt = records.txt.clone();
        let version = bad_txt.windows(3).position(|v| v == b"v=1").unwrap();
        bad_txt[version + 2] = b'2';
        let mut answer = Answer::new(0);
        answer.add(&records.srv).unwrap();
        answer.add(&bad_txt).unwrap();
        answer.add(&records.addresses[0]).unwrap();
        let mut cache = Cache::default();
        let mut found = Vec::new();
        cache.packet(&answer.finish().unwrap());
        let _ = cache.collect(&advert.service, &[], &mut found);
        assert!(cache.entries.iter().any(|entry| entry.sent));
        assert!(found.is_empty());
        cache.packet(&advertisement(&advert, 120).unwrap());
        let _ = cache.collect(&advert.service, &[], &mut found);
        assert!(found.is_empty());
    }
    #[test]
    fn discovery_ignores_authority_records_but_accepts_additional_records() {
        let advert = advert();
        let mut packet = advertisement(&advert, 120).unwrap();
        let records = u16_at(&packet, 6).unwrap();
        packet[6..8].copy_from_slice(&0u16.to_be_bytes());
        packet[8..10].copy_from_slice(&records.to_be_bytes());
        let mut cache = Cache::default();
        cache.packet(&packet);
        assert!(cache.found(&advert.service, &[]).is_empty());
        packet[8..10].copy_from_slice(&0u16.to_be_bytes());
        packet[10..12].copy_from_slice(&records.to_be_bytes());
        cache.packet(&packet);
        assert_eq!(cache.found(&advert.service, &[]).len(), 1);
    }
    #[test]
    fn discovery_accepts_record_classes_like_the_go_mdns_client() {
        let advert = advert();
        let mut packet = advertisement(&advert, 120).unwrap();
        let count = u16_at(&packet, 6).unwrap();
        let mut pos = 12;
        for _ in 0..count {
            read_name(&packet, &mut pos).unwrap();
            packet[pos + 2..pos + 4].copy_from_slice(&3u16.to_be_bytes());
            let len = usize::from(u16_at(&packet, pos + 8).unwrap());
            pos += 10 + len;
        }
        let mut cache = Cache::default();
        cache.packet(&packet);
        assert_eq!(cache.found(&advert.service, &[]).len(), 1);
        packet[2..4].copy_from_slice(&0u16.to_be_bytes());
        let mut query_cache = Cache::default();
        query_cache.packet(&packet);
        assert_eq!(query_cache.found(&advert.service, &[]).len(), 1);
    }
    #[test]
    fn wire_records_interoperate_with_go_mdns() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };

        let packet = advertisement(&advert(), 120).unwrap();
        let cache_dir = std::env::var_os("GOCACHE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("keywire-go-test-cache"));
        std::fs::create_dir_all(&cache_dir).unwrap();
        let mut child = Command::new("go")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../go"))
            .env("GOENV", "off")
            .env("GOCACHEPROG", "")
            .env("GOCACHE", cache_dir)
            .arg("run")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/nodekit_mdns_wire.go"
            ))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&packet).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.len() <= MAX_PACKET);
        let mut cache = Cache::default();
        cache.packet(&output.stdout);
        let found = cache.found("_example._tcp", &[("10.0.0.0".parse().unwrap(), 24)]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].url, "ws://10.0.0.5:7878/knock");
        assert_eq!(found[0].name, "Synthetic Node’s");
        assert_eq!(found[0].network, [1; 32]);
        assert_eq!(found[0].key, [2; 32]);
    }
    #[test]
    fn txt_refuses_reference_invalid_cases() {
        let ad = advert();
        let initial = ad.txt().unwrap();
        let parse = |fields: &[String]| parse_txt(&raw_txt(fields), ad.port, None, &[]);
        assert!(parse(&initial).is_some());
        let mut later = initial.clone();
        later.push("later=field".into());
        assert!(parse(&later).is_some());
        for (index, replacement) in [
            (0, "v=2"),
            (1, "net=01"),
            (2, "key=AA"),
            (3, "path=/a b"),
            (4, "addrs=010.0.0.5"),
            (4, "addrs=8.8.8.8"),
            (5, "name="),
            (6, "network="),
        ] {
            let mut fields = initial.clone();
            fields[index] = replacement.into();
            assert!(parse(&fields).is_none(), "{replacement}");
        }
        let mut duplicate = initial.clone();
        duplicate.push(initial[2].clone());
        assert!(parse(&duplicate).is_none());
        let mut bare = initial.clone();
        bare.push("bare".into());
        assert!(parse(&bare).is_none());
        assert!(parse_txt(&raw_txt(&initial), 0, None, &[]).is_none());
        assert!(parse_txt(&raw_txt(&initial)[..3], 1, None, &[]).is_none());
        let mut repeated = initial.clone();
        repeated[4] = format!("addrs={}", vec!["10.0.0.1"; 13].join(","));
        assert!(parse(&repeated).is_none());
    }
    #[test]
    fn unknown_txt_fields_allow_non_utf8_bytes_but_remain_unique() {
        let ad = advert();
        let mut txt = raw_txt(&ad.txt().unwrap());
        let unknown = b"future=\xff\xfe";
        txt.push(unknown.len() as u8);
        txt.extend_from_slice(unknown);
        assert!(parse_txt(&txt, ad.port, None, &[]).is_some());
        txt.push(unknown.len() as u8);
        txt.extend_from_slice(unknown);
        assert!(parse_txt(&txt, ad.port, None, &[]).is_none());

        let invalid_name = b"name=\xff";
        // Replace the existing name rather than adding a duplicate key.
        let fields = ad.txt().unwrap();
        let mut txt = raw_txt(&fields[..5]);
        txt.push(invalid_name.len() as u8);
        txt.extend_from_slice(invalid_name);
        assert!(parse_txt(&txt, ad.port, None, &[]).is_none());
    }
    #[test]
    fn found_fuzz_seeds() {
        let ad = advert();
        let prefixes = [("10.0.0.0".parse().unwrap(), 24)];
        let found = parse_txt(&raw_txt(&ad.txt().unwrap()), 7878, None, &prefixes).unwrap();
        assert_eq!(found.url, "ws://10.0.0.5:7878/knock");
        let malformed = ["v=1".into(), r"net=\999".into(), "addrs=,".into()];
        assert!(parse_txt(&raw_txt(&malformed), 1, None, &prefixes).is_none());
    }
    #[test]
    fn mutated_found_fuzz_seeds_preserve_go_discovery_invariants() {
        let prefixes = [("10.0.0.0".parse().unwrap(), 24)];
        let seed = raw_txt(&advert().txt().unwrap());
        let check = |txt: &[u8], port, resolved| {
            if let Some(found) = parse_txt(txt, port, resolved, &prefixes) {
                assert!(crate::identity::valid_name(found.name.as_bytes()));
                assert!(crate::urls::endpoint(&found.url));
                let authority = found
                    .url
                    .strip_prefix("ws://")
                    .unwrap()
                    .split('/')
                    .next()
                    .unwrap();
                let address: std::net::SocketAddr = authority.parse().unwrap();
                assert!(local(address.ip()) || address.ip().is_loopback());
                assert_eq!(address.port(), port);
            }
        };
        for port in [0, 1, 7878, u16::MAX] {
            for resolved in [None, Some("192.168.1.20".parse().unwrap())] {
                for end in 0..=seed.len() {
                    check(&seed[..end], port, resolved);
                }
                for index in 0..seed.len() {
                    for byte in [0, 1, b'=', b',', b'/', b'9', b'a', 127, 255] {
                        let mut mutated = seed.clone();
                        mutated[index] = byte;
                        check(&mutated, port, resolved);
                    }
                }
            }
        }
    }
    #[test]
    fn txt_values_preserve_bytes_that_go_mdns_presents_with_escapes() {
        let prefixes = [("10.0.0.0".parse().unwrap(), 24)];
        for name in ["a.b", "’", "+12x", "end\\", "999"] {
            let mut ad = advert();
            ad.name = name.into();
            let found = parse_txt(&raw_txt(&ad.txt().unwrap()), ad.port, None, &prefixes)
                .expect("valid raw TXT value");
            assert_eq!(found.name, name);
        }
    }
    #[test]
    fn names_queries_and_invalid_compression_are_bounded() {
        let ad = advert();
        let q = question(&ad.service);
        assert!(
            query_answers(&q, &AdvertRecords::new(&ad, 120).unwrap())
                .unwrap()
                .0
                .is_some()
        );
        let mut other = ad.clone();
        other.service = "_other._tcp".into();
        assert!(
            query_answers(&q, &AdvertRecords::new(&other, 120).unwrap())
                .unwrap()
                .0
                .is_none()
        );
        let mut p = 0;
        assert!(read_name(&[0xc0, 0], &mut p).is_none());
        let mut p = 0;
        assert!(read_name(&[0xc0, 255], &mut p).is_none());
        let mut cache = Cache::default();
        for n in 0..q.len() {
            cache.packet(&q[..n]);
        }
        assert!(cache.entries.is_empty());
    }
    #[test]
    fn dns_presentation_names_round_trip_arbitrary_label_bytes() {
        let raw = [4, b'a', b'.', b'\\', 255, 4, b't', b'e', b's', b't', 0];
        let mut position = 0;
        let name = read_name(&raw, &mut position).unwrap();
        assert_eq!(name, r"a\.\\\255.test.");
        assert_eq!(position, raw.len());
        assert_eq!(encode_presentation_name(&name).unwrap(), raw);
        let query = outbound_question(&name).unwrap();
        assert_eq!(&query[12..12 + raw.len()], raw);
        assert_eq!(read_name(&[0], &mut 0).as_deref(), Some("."));
        assert_eq!(encode_presentation_name(".").unwrap(), [0]);
        for invalid in ["no-final-dot", "a..b.", r"a\999.", r"a\"] {
            assert!(encode_presentation_name(invalid).is_none());
        }
        let mut chain = Vec::new();
        for i in 0..126u16 {
            let next = (i + 1) * 2;
            chain.push(0xc0 | (next >> 8) as u8);
            chain.push(next as u8);
        }
        chain.extend_from_slice(&[1, b'a', 1, b'b', 0]);
        assert_eq!(read_name(&chain, &mut 0).as_deref(), Some("a.b."));
        let mut chain = Vec::new();
        for i in 0..127u16 {
            let next = (i + 1) * 2;
            chain.push(0xc0 | (next >> 8) as u8);
            chain.push(next as u8);
        }
        chain.extend_from_slice(&[1, b'a', 1, b'b', 0]);
        assert!(read_name(&chain, &mut 0).is_none());
    }
    #[test]
    fn questions_follow_go_name_type_and_header_rules() {
        let ad = advert();
        let service = service_name(&ad.service);
        let instance = instance_name(&ad);
        let host = host_name(&ad);
        let matches = |name: &str, kind: u16, flags: u16| {
            let mut packet = vec![0; 12];
            packet[2..4].copy_from_slice(&flags.to_be_bytes());
            packet[5] = 1;
            put_name(&mut packet, name);
            put_u16(&mut packet, kind);
            put_u16(&mut packet, 1);
            query_answers(&packet, &AdvertRecords::new(&ad, 120).unwrap())
                .is_some_and(|(m, u)| m.is_some() || u.is_some())
        };
        for kind in [12, 255] {
            assert!(matches(&service, kind, 0));
        }
        for kind in [1, 16, 33, 255] {
            assert!(matches(&instance, kind, 0));
        }
        assert!(matches(&host, 1, 0));
        for (name, kind) in [
            (&service, 1),
            (&instance, 12),
            (&instance, 28),
            (&host, 28),
            (&host, 255),
        ] {
            assert!(!matches(name, kind, 0));
        }
        for flags in [0x8000, 0x0800, 0x0200, 0x0001] {
            assert!(!matches(&service, 12, flags));
        }
        let mut malformed = question(&ad.service);
        malformed[5] = 2;
        assert!(query_answers(&malformed, &AdvertRecords::new(&ad, 120).unwrap()).is_none());
    }
    #[test]
    fn question_answers_match_go_zone() {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };

        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let names = [
            "_services._dns-sd._udp.local.".to_owned(),
            records.service.clone(),
            records.instance.clone(),
            records.host.clone(),
            "_unknown._tcp.local.".to_owned(),
        ];
        let mut input = Vec::new();
        for name in &names {
            for kind in [1u16, 12, 16, 28, 33, 255] {
                let mut q = vec![0x12, 0x34, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
                for class in [1u16, 0x8001] {
                    put_name(&mut q, name);
                    put_u16(&mut q, kind);
                    put_u16(&mut q, class);
                }
                let (multicast, unicast) = query_answers(&q, &records).unwrap();
                for packet in [Some(q), multicast, unicast] {
                    let packet = packet.unwrap_or_default();
                    put_u16(&mut input, u16::try_from(packet.len()).unwrap());
                    input.extend_from_slice(&packet);
                }
            }
        }
        let cache_dir = std::env::var_os("GOCACHE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("keywire-go-test-cache"));
        std::fs::create_dir_all(&cache_dir).unwrap();
        let mut child = Command::new("go")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../go"))
            .env("GOENV", "off")
            .env("GOCACHEPROG", "")
            .env("GOCACHE", cache_dir)
            .arg("run")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/nodekit_mdns_queries.go"
            ))
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[test]
    fn questions_reject_oversized_answers_and_truncated_known_records() {
        let ad = advert();
        let records = AdvertRecords::new(&ad, 120).unwrap();
        let mut q = vec![0; 12];
        q[4..6].copy_from_slice(&500u16.to_be_bytes());
        for _ in 0..500 {
            put_name(&mut q, &records.service);
            put_u16(&mut q, 12);
            put_u16(&mut q, 1);
        }
        assert!(query_answers(&q, &records).is_none());
        let mut malformed = question(&ad.service);
        malformed[7] = 1;
        malformed.push(0);
        assert!(query_answers(&malformed, &records).is_none());
    }
    #[test]
    fn rejects_network_address_except_small_prefixes() {
        let ad = advert();
        let txt = raw_txt(&ad.txt().unwrap());
        let network = "192.168.1.0".parse().unwrap();
        assert_eq!(
            parse_txt(&txt, ad.port, None, &[(network, 24)])
                .unwrap()
                .url,
            "ws://192.168.1.20:7878/knock"
        );
        let mut fields = ad.txt().unwrap();
        fields[4] = "addrs=192.168.1.0,10.0.0.5".into();
        assert_eq!(
            parse_txt(
                &raw_txt(&fields),
                ad.port,
                None,
                &[(network, 24), ("10.0.0.0".parse().unwrap(), 24)]
            )
            .unwrap()
            .url,
            "ws://10.0.0.5:7878/knock"
        );
        assert_eq!(
            parse_txt(&raw_txt(&fields), ad.port, None, &[(network, 31)])
                .unwrap()
                .url,
            "ws://192.168.1.0:7878/knock"
        );
    }
}
