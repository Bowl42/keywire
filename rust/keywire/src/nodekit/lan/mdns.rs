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
    let mut joined = Vec::with_capacity(64);
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            if !interface.is_oper_up() {
                continue;
            }
            if let IpAddr::V4(addr) = interface.ip() {
                if addr.is_unspecified() || joined.contains(&addr) {
                    continue;
                }
                if socket.join_multicast_v4(&MULTICAST, &addr).is_ok() {
                    joined.push(addr);
                }
                if joined.len() == 64 {
                    break;
                }
            }
        }
    }
    if joined.is_empty() {
        socket.join_multicast_v4(&MULTICAST, &Ipv4Addr::UNSPECIFIED)?;
        joined.push(Ipv4Addr::UNSPECIFIED);
    }
    socket.set_multicast_loop_v4(true)?;
    socket.set_multicast_ttl_v4(255)?;
    socket.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(socket.into())?, joined))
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
    let mut success = false;
    let mut last_error = None;
    for interface in interfaces {
        if let Err(e) = socket2::SockRef::from(socket).set_multicast_if_v4(interface) {
            last_error = Some(e);
            continue;
        }
        match socket.send_to(bytes, multicast()).await {
            Ok(_) => success = true,
            Err(e) => last_error = Some(e),
        }
    }
    if success {
        Ok(())
    } else {
        Err(last_error.unwrap_or_else(|| io::Error::other("no multicast interface")))
    }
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
fn question(service: &str) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    put_name(&mut out, &service_name(service));
    put_u16(&mut out, 12);
    put_u16(&mut out, 1);
    out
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
    for _ in 0..128 {
        let len = *bytes.get(cursor)?;
        if len & 0xc0 == 0xc0 {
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
            return Some(out);
        }
        let label = bytes.get(cursor..cursor + usize::from(len))?;
        let text = std::str::from_utf8(label).ok()?;
        if out.len() + text.len() + 1 > 255 {
            return None;
        }
        out.push_str(text);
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
#[derive(Debug, Default)]
struct Cache {
    records: Vec<DnsRecord>,
}
impl Cache {
    fn packet(&mut self, bytes: &[u8]) {
        if bytes.len() < 12
            || bytes.len() > MAX_PACKET
            || u16_at(bytes, 2).unwrap_or(0) & 0x8000 == 0
        {
            return;
        }
        let questions = usize::from(u16_at(bytes, 4).unwrap_or(0));
        let count = usize::from(u16_at(bytes, 6).unwrap_or(0))
            + usize::from(u16_at(bytes, 8).unwrap_or(0))
            + usize::from(u16_at(bytes, 10).unwrap_or(0));
        let mut pos = 12;
        for _ in 0..questions {
            if read_name(bytes, &mut pos).is_none() || bytes.get(pos..pos + 4).is_none() {
                return;
            }
            pos += 4;
        }
        let mut updates = Vec::new();
        for _ in 0..count {
            let Some(name) = read_name(bytes, &mut pos) else {
                return;
            };
            let (Some(kind), Some(class), Some(ttl), Some(len)) = (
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
            let data = if class & 0x7fff != 1 {
                None
            } else {
                match kind {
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
                    16 => Some(Data::Txt(bytes[pos..end].to_vec())),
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
                }
            };
            pos = end;
            if class & 0x7fff == 1 && matches!(kind, 1 | 12 | 28 | 33) && data.is_none() {
                return;
            }
            if let Some(data) = data
                && updates.len() < MAX_CACHED_RECORDS
            {
                updates.push((DnsRecord { name, data }, ttl));
            }
        }
        for (record, ttl) in updates {
            if ttl == 0 {
                self.records.retain(|old| old != &record);
                continue;
            }
            if matches!(record.data, Data::Srv { .. } | Data::Txt(_)) {
                self.records.retain(|old| {
                    !(old.name == record.name
                        && std::mem::discriminant(&old.data)
                            == std::mem::discriminant(&record.data))
                });
            }
            if !self.records.contains(&record) && self.records.len() < MAX_CACHED_RECORDS {
                self.records.push(record);
            }
        }
    }
    fn found(&self, service: &str, prefixes: &[(Ipv4Addr, u8)]) -> Vec<Found> {
        let wanted = service_name(service);
        let mut result: Vec<Found> = Vec::with_capacity(MAX_FOUND);
        for srv in &self.records {
            let Data::Srv { port, host } = &srv.data else {
                continue;
            };
            let instance = &srv.name;
            if !instance.ends_with(&format!(".{wanted}")) {
                continue;
            }
            let Some(txt) = self.records.iter().find_map(|r| match &r.data {
                Data::Txt(txt) if &r.name == instance => Some(txt.as_slice()),
                _ => None,
            }) else {
                continue;
            };
            let resolved = self.records.iter().find_map(|r| match r.data {
                Data::A(addr) if r.name == *host => Some(addr),
                _ => None,
            });
            if resolved.is_none()
                && !self
                    .records
                    .iter()
                    .any(|r| r.name == *host && matches!(r.data, Data::Aaaa(_)))
            {
                continue;
            }
            if let Some(found) = parse_txt(txt, *port, resolved, prefixes) {
                if let Some(old) = result.iter_mut().find(|old| old.key == found.key) {
                    *old = found;
                } else if result.len() < MAX_FOUND {
                    result.push(found);
                }
            }
        }
        result.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
        result
    }
}
fn parse_txt(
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
fn local_prefixes() -> Vec<(Ipv4Addr, u8)> {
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
    send_multicast(&unicast, &question(service), &interfaces).await?;
    let prefixes = local_prefixes();
    collect_answers(&multicast, &unicast, service, &prefixes, deadline).await
}
async fn collect_answers(
    multicast: &UdpSocket,
    unicast: &UdpSocket,
    service: &str,
    prefixes: &[(Ipv4Addr, u8)],
    deadline: Instant,
) -> Result<Vec<Found>, Error> {
    let mut cache = Cache::default();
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
            Ok(Ok(())) => (),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => break,
        }
    }
    Ok(cache.found(service, prefixes))
}
type ActiveAdvert = (Advert, Arc<UdpSocket>, Vec<Ipv4Addr>, JoinHandle<()>);

/// One active multicast DNS advertisement. Dropping it stops the responder.
#[derive(Debug, Default)]
pub struct Advertiser {
    current: Option<ActiveAdvert>,
    closed: bool,
}
impl Advertiser {
    /// Advertises the supplied node, replacing the previous advertisement.
    pub async fn set(&mut self, advert: Advert) -> Result<(), Error> {
        advert.validate()?;
        if self.closed {
            return Err(Error::Closed);
        }
        if self.current.as_ref().is_some_and(|(old, _, _, _)| {
            old.service == advert.service && old.txt().ok() == advert.txt().ok()
        }) {
            return Ok(());
        }
        self.stop().await;
        let packet = advertisement(&advert, 120)?;
        let (socket, interfaces) = socket()?;
        let socket = Arc::new(socket);
        send_multicast(&socket, &packet, &interfaces).await?;
        let responder = socket.clone();
        let records = AdvertRecords::new(&advert, 120)?;
        let task = tokio::spawn(async move {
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
        });
        self.current = Some((advert, socket, interfaces, task));
        Ok(())
    }
    /// Withdraws the current advertisement.
    pub async fn stop(&mut self) {
        if let Some((advert, socket, interfaces, task)) = self.current.take() {
            task.abort();
            if let Ok(packet) = advertisement(&advert, 0) {
                let _ = send_multicast(&socket, &packet, &interfaces).await;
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
        if let Some((_, _, _, task)) = self.current.take() {
            task.abort();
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
        }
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
            Instant::now() + Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(found.len(), 2);
        assert!(found.iter().any(|node| node.key == first.key));
        assert!(found.iter().any(|node| node.key == second.key));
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
        assert!(cache.found(&ad.service, &[]).is_empty());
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
        assert!(cache.records.is_empty());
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
