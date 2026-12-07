//! Datagram discovery, for networks where multicast DNS does not get
//! through (spec/lan.md, "Datagram discovery").
//!
//! A device asks by UDP: once by multicast to a group the application
//! names, and once by unicast to each host of its own local IPv4 networks.
//! A Node answers each query to the asker alone with what its multicast
//! DNS advertisement holds. An answer is never larger than its query, goes
//! only to local sources, a few times a second each, and proves nothing:
//! the knock's handshake does.

use super::mdns::{Error, Found, MAX_FOUND, discover, local_prefixes, parse_txt};
use super::{Advert, AdvertError, local, valid_service};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    task::JoinHandle,
    time::{Instant, sleep, timeout_at},
};

/// Size of a query; queries are padded to it so an answer is never larger.
pub const QUERY_SIZE: usize = 1024;
/// Maximum hosts one scan asks by unicast, over all of this device's networks.
pub const MAX_SCAN_HOSTS: usize = 1024;
/// Largest datagram read: one Ethernet frame's payload.
const MAX_DATAGRAM: usize = 1500;
const MAX_ANSWER_FIELDS: usize = 16;
const ANSWERS_PER_SOURCE: u32 = 4;
const ANSWERS_PER_SECOND: u32 = 256;
const MAX_SOURCES: usize = 1024;
const QUERY_MAGIC: &[u8; 4] = b"kwq1";
const ANSWER_MAGIC: &[u8; 4] = b"kwa1";

/// Where a Node also answers datagram queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagrams {
    /// IPv4 multicast group the application's devices ask at; see [`valid_group`].
    pub group: Ipv4Addr,
    /// UDP port at which the Node answers, which devices ask at.
    pub port: u16,
}
impl Datagrams {
    pub(super) fn validate(&self) -> Result<(), AdvertError> {
        if !valid_group(self.group) || self.port == 0 {
            return Err(AdvertError::Datagrams);
        }
        Ok(())
    }
}

/// Reports whether a group is one for datagram discovery: an IPv4 group of
/// the local network (224.0.0.0/24) or administratively scoped
/// (239.0.0.0/8), neither of which routers pass beyond the network.
pub fn valid_group(group: Ipv4Addr) -> bool {
    let o = group.octets();
    (o[0] == 224 && o[1] == 0 && o[2] == 0) || o[0] == 239
}

fn encode_query(nonce: &[u8; 16], service: &str) -> Vec<u8> {
    let mut b = vec![0; QUERY_SIZE];
    b[..4].copy_from_slice(QUERY_MAGIC);
    b[4..20].copy_from_slice(nonce);
    b[20] = service.len() as u8;
    b[21..21 + service.len()].copy_from_slice(service.as_bytes());
    b
}

fn read_query(b: &[u8], service: &str) -> Option<[u8; 16]> {
    if b.len() < QUERY_SIZE || b.len() > MAX_DATAGRAM || &b[..4] != QUERY_MAGIC {
        return None;
    }
    let n = usize::from(b[20]);
    if b.get(21..21 + n)? != service.as_bytes() {
        return None;
    }
    b[4..20].try_into().ok()
}

/// The answer to every query, its nonce left zero: the knock port, then the
/// advertisement's TXT entries as DNS character strings.
fn encode_answer(advert: &Advert) -> Result<Vec<u8>, AdvertError> {
    let mut b = Vec::with_capacity(QUERY_SIZE);
    b.extend_from_slice(ANSWER_MAGIC);
    b.extend_from_slice(&[0; 16]);
    b.extend_from_slice(&advert.port.to_be_bytes());
    for field in advert.txt()? {
        let len = u8::try_from(field.len()).map_err(|_| AdvertError::Datagrams)?;
        b.push(len);
        b.extend_from_slice(field.as_bytes());
    }
    if b.len() > QUERY_SIZE {
        return Err(AdvertError::Datagrams);
    }
    Ok(b)
}

/// The knock port and TXT bytes of an answer to the query with nonce.
fn read_answer<'a>(b: &'a [u8], nonce: &[u8; 16]) -> Option<(u16, &'a [u8])> {
    if b.len() < 23 || b.len() > QUERY_SIZE || &b[..4] != ANSWER_MAGIC || &b[4..20] != nonce {
        return None;
    }
    let txt = &b[22..];
    let (mut at, mut fields) = (0, 0);
    while at < txt.len() {
        if fields == MAX_ANSWER_FIELDS {
            return None;
        }
        at += 1 + usize::from(txt[at]);
        fields += 1;
    }
    (at == txt.len()).then(|| (u16::from_be_bytes([b[20], b[21]]), txt))
}

/// Answers counted in one-second windows.
#[derive(Default)]
struct Limiter {
    window: Option<Instant>,
    total: u32,
    per: HashMap<IpAddr, u32>,
}
impl Limiter {
    fn allow(&mut self, addr: IpAddr, now: Instant) -> bool {
        if self
            .window
            .is_none_or(|w| now.saturating_duration_since(w) >= Duration::from_secs(1))
        {
            self.window = Some(now);
            self.total = 0;
            self.per.clear();
        }
        let n = self.per.get(&addr).copied();
        if self.total >= ANSWERS_PER_SECOND
            || n.unwrap_or(0) >= ANSWERS_PER_SOURCE
            || (n.is_none() && self.per.len() >= MAX_SOURCES)
        {
            return false;
        }
        self.total += 1;
        self.per.insert(addr, n.unwrap_or(0) + 1);
        true
    }
}

/// IPv4 addresses of this device's interfaces that are up, loopback included.
fn interface_addrs() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            if let if_addrs::IfAddr::V4(a) = interface.addr
                && !out.contains(&a.ip)
                && out.len() < 64
            {
                out.push(a.ip);
            }
        }
    }
    out
}

/// Listens at `datagrams` and answers queries for `advert` until aborted.
pub(super) fn answer(advert: &Advert, datagrams: Datagrams) -> Result<JoinHandle<()>, Error> {
    let body = encode_answer(advert)?;
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, datagrams.port).into())?;
    // Joining fails where an interface takes no multicast; unicast queries
    // are still answered there.
    for addr in interface_addrs() {
        let _ = socket.join_multicast_v4(&datagrams.group, &addr);
    }
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket.into())?;
    let service = advert.service.clone();
    Ok(tokio::spawn(async move {
        let mut limit = Limiter::default();
        let mut buf = vec![0; MAX_DATAGRAM + 1];
        let mut out = body.clone();
        loop {
            let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                // A transient error; a closed socket ends the task by abort.
                sleep(Duration::from_millis(10)).await;
                continue;
            };
            let SocketAddr::V4(from) = from else { continue };
            let addr = IpAddr::V4(*from.ip());
            let Some(nonce) = read_query(&buf[..n], &service) else {
                continue;
            };
            if from.port() == 0
                || (!local(addr) && !from.ip().is_loopback())
                || out.len() > n
                || !limit.allow(addr, Instant::now())
            {
                continue;
            }
            out.copy_from_slice(&body);
            out[4..20].copy_from_slice(&nonce);
            let _ = socket.send_to(&out, from).await;
        }
    }))
}

/// This device's local IPv4 networks, each with its own address, on
/// interfaces that are not loopback.
fn own_networks() -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            if let if_addrs::IfAddr::V4(a) = interface.addr
                && !a.ip.is_loopback()
                && local(a.ip.into())
                && out.len() < 256
            {
                out.push((a.ip, u32::from(a.netmask).count_ones() as u8));
            }
        }
    }
    out
}

/// The hosts to ask by unicast: each whole network of 1024 addresses or
/// fewer, else the /24 holding the device's address; never a network's own
/// or broadcast address, nor any of a /31 or /32. At most [`MAX_SCAN_HOSTS`],
/// the first networks first.
fn scan_hosts(networks: &[(Ipv4Addr, u8)]) -> Vec<Ipv4Addr> {
    let mut hosts = Vec::new();
    for &(addr, bits) in networks {
        if bits > 30 {
            continue;
        }
        let bits = if bits < 22 { 24 } else { bits };
        let size = 1u32 << (32 - bits);
        let base = u32::from(addr) & !(size - 1);
        for i in 1..size - 1 {
            if hosts.len() == MAX_SCAN_HOSTS {
                return hosts;
            }
            let host = Ipv4Addr::from(base + i);
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    hosts
}

async fn send(socket: &UdpSocket, query: &[u8], to: SocketAddrV4) {
    if socket.send_to(query, to).await.is_err() {
        // A full buffer empties in a moment.
        sleep(Duration::from_millis(5)).await;
        let _ = socket.send_to(query, to).await;
    }
}

/// Asks by multicast on each interface, then by unicast to each host, a few
/// at a time so as not to overrun the socket's buffer.
async fn ask(
    socket: &UdpSocket,
    raw: &Socket,
    query: &[u8],
    group: Ipv4Addr,
    ports: &[u16],
    hosts: &[Ipv4Addr],
) {
    for addr in interface_addrs() {
        if raw.set_multicast_if_v4(&addr).is_ok() {
            for &port in ports {
                send(socket, query, SocketAddrV4::new(group, port)).await;
            }
        }
    }
    let mut sent = 0usize;
    for &host in hosts {
        for &port in ports {
            send(socket, query, SocketAddrV4::new(host, port)).await;
            sent += 1;
            if sent.is_multiple_of(64) {
                sleep(Duration::from_millis(2)).await;
            }
        }
    }
}

/// Asks for Nodes of `service` by datagram at each of `ports`: by multicast
/// to `group`, and by unicast to each host of this device's local IPv4
/// networks. Reports, by name, those that answer within `wait`, at most 32.
pub async fn scan(
    service: &str,
    group: Ipv4Addr,
    ports: &[u16],
    wait: Duration,
) -> Result<Vec<Found>, Error> {
    scan_hosts_at(service, group, ports, &scan_hosts(&own_networks()), wait).await
}

async fn scan_hosts_at(
    service: &str,
    group: Ipv4Addr,
    ports: &[u16],
    hosts: &[Ipv4Addr],
    wait: Duration,
) -> Result<Vec<Found>, Error> {
    if !valid_service(service) {
        return Err(Error::Service);
    }
    if !valid_group(group) || ports.is_empty() || ports.len() > 4 || ports.contains(&0) {
        return Err(Error::Advert(AdvertError::Datagrams));
    }
    let deadline = Instant::now().checked_add(wait).ok_or(Error::Timeout)?;
    let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    raw.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    raw.set_multicast_ttl_v4(1)?;
    raw.set_multicast_loop_v4(true)?;
    raw.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(raw.try_clone()?.into())?;
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let query = encode_query(&nonce, service);
    let prefixes = local_prefixes();
    let mut found: Vec<Found> = Vec::new();
    let receive = async {
        let mut buf = vec![0; MAX_DATAGRAM];
        while let Ok(read) = timeout_at(deadline, socket.recv_from(&mut buf)).await {
            // Some systems report an unreachable port on the next read.
            let Ok((n, SocketAddr::V4(from))) = read else {
                continue;
            };
            let addr = *from.ip();
            if !local(addr.into()) && !addr.is_loopback() {
                continue;
            }
            let Some((port, txt)) = read_answer(&buf[..n], &nonce) else {
                continue;
            };
            if let Some(f) = parse_txt(txt, port, Some(addr), &prefixes)
                && found.len() < MAX_FOUND
                && !found.iter().any(|seen| seen.key == f.key)
            {
                found.push(f);
            }
        }
    };
    let asking = async {
        let _ = timeout_at(deadline, ask(&socket, &raw, &query, group, ports, hosts)).await;
    };
    tokio::join!(receive, asking);
    found.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
    Ok(found)
}

/// Finds Nodes of `service` both ways at once for `wait`, by multicast DNS
/// and by datagram (see [`scan`]): by name, one per key, multicast DNS's
/// first; an error only if neither way could look.
pub async fn look(
    service: &str,
    group: Ipv4Addr,
    ports: &[u16],
    wait: Duration,
) -> Result<Vec<Found>, Error> {
    let (browsed, scanned) =
        tokio::join!(discover(service, wait), scan(service, group, ports, wait));
    let (browsed, scanned) = match (browsed, scanned) {
        (Err(e), Err(_)) => return Err(e),
        (b, s) => (b.unwrap_or_default(), s.unwrap_or_default()),
    };
    let mut found: Vec<Found> = Vec::new();
    for f in browsed.into_iter().chain(scanned) {
        if found.len() < MAX_FOUND && !found.iter().any(|seen| seen.key == f.key) {
            found.push(f);
        }
    }
    found.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.key.cmp(&b.key)));
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn advert() -> Advert {
        Advert {
            service: "_kwtest._tcp".into(),
            network: [1; 32],
            key: [2; 32],
            name: "Synthetic Node".into(),
            network_name: "Synthetic home".into(),
            port: 7878,
            path: "/knock".into(),
            addrs: vec!["192.168.1.20".parse().unwrap(), "10.0.0.5".parse().unwrap()],
            datagrams: None,
        }
    }

    #[test]
    fn groups() {
        for g in ["224.0.0.167", "239.255.0.42", "239.0.0.1"] {
            assert!(valid_group(g.parse().unwrap()), "{g}");
        }
        for g in ["224.0.1.1", "230.1.2.3", "10.0.0.1"] {
            assert!(!valid_group(g.parse().unwrap()), "{g}");
        }
    }

    #[test]
    fn an_answer_is_never_larger_than_its_query() {
        let mut a = advert();
        a.name = "n".repeat(64);
        a.network_name = "w".repeat(64);
        a.path = format!("/{}", "p".repeat(63));
        a.addrs = (0..12)
            .map(|i| IpAddr::V4(Ipv4Addr::new(192, 168, 100, 100 + i)))
            .collect();
        let body = encode_answer(&a).unwrap();
        assert!(body.len() <= QUERY_SIZE);
        assert_eq!(encode_query(&[1; 16], "_kwtest._tcp").len(), QUERY_SIZE);
    }

    #[test]
    fn queries_and_answers_read() {
        let nonce = [7; 16];
        let q = encode_query(&nonce, "_kwtest._tcp");
        assert_eq!(read_query(&q, "_kwtest._tcp"), Some(nonce));
        assert_eq!(read_query(&q[..QUERY_SIZE - 1], "_kwtest._tcp"), None);
        assert_eq!(
            read_query(&encode_query(&nonce, "_other._tcp"), "_kwtest._tcp"),
            None
        );
        let mut body = encode_answer(&advert()).unwrap();
        body[4..20].copy_from_slice(&nonce);
        let (port, txt) = read_answer(&body, &nonce).unwrap();
        let prefixes = [(Ipv4Addr::new(10, 0, 0, 0), 24)];
        let f = parse_txt(txt, port, Some(Ipv4Addr::new(10, 0, 0, 5)), &prefixes).unwrap();
        assert_eq!(f.url, "ws://10.0.0.5:7878/knock");
        assert_eq!(f.name, "Synthetic Node");
        assert!(read_answer(&body, &[8; 16]).is_none());
        body.push(9);
        assert!(read_answer(&body, &nonce).is_none());
    }

    #[test]
    fn hosts() {
        let n = |s: &str, b| (s.parse().unwrap(), b);
        assert_eq!(scan_hosts(&[n("192.168.1.20", 24)]).len(), 254);
        assert_eq!(scan_hosts(&[n("10.1.2.3", 22)]).len(), 1022);
        assert_eq!(scan_hosts(&[n("10.0.0.1", 30)]).len(), 2);
        assert!(scan_hosts(&[n("100.100.1.1", 32), n("10.0.0.1", 31)]).is_empty());
        assert_eq!(
            scan_hosts(&[n("10.1.2.3", 22), n("192.168.1.20", 24)]).len(),
            MAX_SCAN_HOSTS
        );
        let wide = scan_hosts(&[n("10.20.30.40", 16)]);
        assert_eq!(
            (wide.len(), wide[0], wide[253]),
            (
                254,
                Ipv4Addr::new(10, 20, 30, 1),
                Ipv4Addr::new(10, 20, 30, 254)
            )
        );
    }

    #[test]
    fn limiter() {
        let mut l = Limiter::default();
        let now = Instant::now();
        let (a, b) = (IpAddr::from([10, 0, 0, 1]), IpAddr::from([10, 0, 0, 2]));
        for _ in 0..ANSWERS_PER_SOURCE {
            assert!(l.allow(a, now));
        }
        assert!(!l.allow(a, now) && l.allow(b, now));
        assert!(l.allow(a, now + Duration::from_secs(1)));
    }

    fn free_port() -> u16 {
        std::net::UdpSocket::bind("0.0.0.0:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test]
    async fn an_advertiser_answers_a_scan() {
        let port = free_port();
        let group = Ipv4Addr::new(239, 255, 0, 42);
        let mut a = advert();
        a.datagrams = Some(Datagrams { group, port });
        let mut adv = super::super::mdns::Advertiser::default();
        adv.set(a.clone()).await.unwrap();
        let here = [Ipv4Addr::LOCALHOST];
        let wait = Duration::from_millis(500);
        let found = scan_hosts_at("_kwtest._tcp", group, &[port], &here, wait)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key, a.key);
        assert!(found[0].url.ends_with(":7878/knock"));
        let other = scan_hosts_at("_other._tcp", group, &[port], &here, wait)
            .await
            .unwrap();
        assert!(other.is_empty());
        adv.stop().await;
        let gone = scan_hosts_at("_kwtest._tcp", group, &[port], &here, wait)
            .await
            .unwrap();
        assert!(gone.is_empty());
    }

    #[tokio::test]
    async fn answers_to_one_source_are_bounded() {
        let port = free_port();
        let mut a = advert();
        a.datagrams = Some(Datagrams {
            group: Ipv4Addr::new(239, 255, 0, 42),
            port,
        });
        let mut adv = super::super::mdns::Advertiser::default();
        adv.set(a).await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = encode_query(&[3; 16], "_kwtest._tcp");
        for _ in 0..ANSWERS_PER_SOURCE + 4 {
            socket.send_to(&q, ("127.0.0.1", port)).await.unwrap();
        }
        let mut got = 0;
        let mut buf = [0; MAX_DATAGRAM];
        let until = Instant::now() + Duration::from_millis(300);
        while let Ok(Ok((n, _))) = timeout_at(until, socket.recv_from(&mut buf)).await {
            assert!(n <= QUERY_SIZE);
            got += 1;
        }
        assert_eq!(got, ANSWERS_PER_SOURCE);
    }
}
