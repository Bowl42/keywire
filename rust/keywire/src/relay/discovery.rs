//! Bounded relay discovery listings and lookups.

use crate::{
    discovery::{self, Listing, Node, SameNetwork, Status},
    identity::Domain,
    mux::{self, Stream},
    relay::{
        server::{Registration, Service},
        sessions::Id,
    },
    roster::state::State,
    urls,
};
use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore},
};

/// Limits and policy for the relay's listing service.
#[derive(Debug, Clone)]
pub struct Config {
    /// Signature domain used to verify name proofs.
    pub domain: Domain,
    /// Optional application page returned in listing results.
    pub page: String,
    /// Network comparison used for nearby lookups.
    pub same_network: SameNetwork,
    /// Maximum tracked registrations, fixed before allocation.
    pub max_sessions: usize,
    /// Maximum accepted listing streams per session per minute; zero uses the default.
    pub listings_per_minute: usize,
    /// Time allowed for each listing read and result write; zero uses the default.
    pub listing_timeout: Duration,
    /// Allowed browser origins, each a validated HTTP origin.
    pub origins: Vec<String>,
    /// Header to trust from configured proxy addresses, or none.
    pub client_ip_header: Option<String>,
    /// Proxy address ranges whose client address header is trusted.
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Concurrent discovery HTTP requests; zero uses the default.
    pub requests: usize,
    /// Reach lookups allowed per address per minute; zero uses the default.
    pub reach_per_minute: usize,
    /// Nearby lookups allowed per address per minute; zero uses the default.
    pub nearby_per_minute: usize,
    /// Maximum distinct client addresses counted per minute; zero uses the default.
    pub addresses: usize,
    /// Time allowed to receive a reach request body; zero uses the default.
    pub body_timeout: Duration,
    /// Time allowed to send a discovery HTTP answer; zero uses the default.
    pub write_timeout: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            domain: Domain::default(),
            page: String::new(),
            same_network: SameNetwork::SameAddress,
            max_sessions: 1024,
            listings_per_minute: 6,
            listing_timeout: Duration::from_secs(5),
            origins: Vec::new(),
            client_ip_header: None,
            trusted_proxies: Vec::new(),
            requests: 64,
            reach_per_minute: 10,
            nearby_per_minute: 30,
            addresses: 4096,
            body_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
        }
    }
}
/// Invalid listing service configuration.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("invalid relay discovery configuration")]
pub struct InvalidConfig;

#[derive(Debug)]
struct Held {
    listing: Listing,
    network_name: String,
    expires: Option<Instant>,
}
#[derive(Debug)]
struct Entry {
    registration: Arc<Registration>,
    held: Option<Held>,
    streaming: bool,
    window: Instant,
    count: usize,
}
impl Entry {
    fn begin_listing(&mut self, now: Instant, limit: usize) -> bool {
        if now.saturating_duration_since(self.window) >= Duration::from_secs(60) {
            self.window = now;
            self.count = 0;
        }
        if self.streaming || self.count >= limit {
            return false;
        }
        self.streaming = true;
        self.count += 1;
        true
    }
}
#[derive(Debug)]
struct Counts {
    reach: usize,
    nearby: usize,
}
#[derive(Debug)]
struct Window {
    since: Instant,
    addresses: HashMap<IpAddr, Counts>,
}
#[derive(Debug)]
struct Inner {
    config: Config,
    entries: Mutex<HashMap<Id, Entry>>,
    requests: Arc<Semaphore>,
    counts: Mutex<Window>,
}
impl Inner {
    fn lock(&self) -> MutexGuard<'_, HashMap<Id, Entry>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn clear_stream(&self, id: Id) {
        if let Some(e) = self.lock().get_mut(&id) {
            e.streaming = false;
        }
    }
}

/// A discovery directory implementing the relay's owner service.
#[derive(Debug, Clone)]
pub struct Directory(Arc<Inner>);
impl Directory {
    /// Create a directory with validated limits.
    pub fn new(mut config: Config) -> Result<Self, InvalidConfig> {
        let defaults = Config::default();
        if config.requests == 0 {
            config.requests = defaults.requests;
        }
        if config.reach_per_minute == 0 {
            config.reach_per_minute = defaults.reach_per_minute;
        }
        if config.nearby_per_minute == 0 {
            config.nearby_per_minute = defaults.nearby_per_minute;
        }
        if config.addresses == 0 {
            config.addresses = defaults.addresses;
        }
        if config.listings_per_minute == 0 {
            config.listings_per_minute = defaults.listings_per_minute;
        }
        if config.listing_timeout.is_zero() {
            config.listing_timeout = defaults.listing_timeout;
        }
        if config.body_timeout.is_zero() {
            config.body_timeout = defaults.body_timeout;
        }
        if config.write_timeout.is_zero() {
            config.write_timeout = defaults.write_timeout;
        }
        if (!config.page.is_empty() && !urls::page(&config.page))
            || !(1..=1 << 20).contains(&config.max_sessions)
            || !(1..=600).contains(&config.listings_per_minute)
            || [
                config.listing_timeout,
                config.body_timeout,
                config.write_timeout,
            ]
            .into_iter()
            .any(|d| !(Duration::from_millis(10)..=Duration::from_secs(60)).contains(&d))
            || config.origins.len() > 16
            || config
                .origins
                .iter()
                .enumerate()
                .any(|(i, o)| !urls::origin(o) || config.origins[..i].contains(o))
            || config.trusted_proxies.len() > 64
            || config.client_ip_header.is_some() != !config.trusted_proxies.is_empty()
            || config.client_ip_header.as_ref().is_some_and(|h| {
                h.is_empty()
                    || !h
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            })
            || !(1..=4096).contains(&config.requests)
            || !(1..=1000).contains(&config.reach_per_minute)
            || !(1..=1000).contains(&config.nearby_per_minute)
            || !(1..=1 << 20).contains(&config.addresses)
        {
            return Err(InvalidConfig);
        }
        for proxy in &mut config.trusted_proxies {
            if let ipnet::IpNet::V6(v6) = *proxy
                && let Some(v4) = v6.addr().to_ipv4_mapped()
            {
                let bits = v6.prefix_len().checked_sub(96).ok_or(InvalidConfig)?;
                *proxy = ipnet::IpNet::V4(
                    ipnet::Ipv4Net::new(v4, bits)
                        .map_err(|_| InvalidConfig)?
                        .trunc(),
                );
            }
            *proxy = proxy.trunc();
        }
        if !config.page.is_empty() {
            let (scheme, rest) = config.page.split_once("://").ok_or(InvalidConfig)?;
            let host = rest.split('/').next().ok_or(InvalidConfig)?;
            let origin = format!("{scheme}://{host}");
            if !config.origins.contains(&origin) {
                config.origins.push(origin);
            }
        }
        let requests = Arc::new(Semaphore::new(config.requests));
        Ok(Self(Arc::new(Inner {
            config,
            entries: Mutex::new(HashMap::new()),
            requests,
            counts: Mutex::new(Window {
                since: Instant::now(),
                addresses: HashMap::new(),
            }),
        })))
    }
    pub(crate) fn options(&self) -> &Config {
        &self.0.config
    }
    pub(crate) fn slot(&self) -> Option<OwnedSemaphorePermit> {
        self.0.requests.clone().try_acquire_owned().ok()
    }
    pub(crate) fn client_address(
        &self,
        peer: IpAddr,
        headers: &[httparse::Header<'_>],
    ) -> Option<IpAddr> {
        let peer = discovery::normalize_address(peer);
        let Some(header) = &self.0.config.client_ip_header else {
            return Some(peer);
        };
        if !self
            .0
            .config
            .trusted_proxies
            .iter()
            .any(|p| p.contains(&peer))
        {
            return Some(peer);
        }
        let mut found = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(header));
        let value = found.next()?;
        if found.next().is_some() {
            return None;
        }
        let raw = std::str::from_utf8(value.value)
            .ok()?
            .trim_matches([' ', '\t']);
        if raw.bytes().any(|b| matches!(b, b',' | b' ' | b'\t')) {
            return None;
        }
        raw.parse::<IpAddr>().ok().map(discovery::normalize_address)
    }
    pub(crate) fn allowed_origin(&self, headers: &[httparse::Header<'_>]) -> Option<String> {
        let mut found = headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("origin"));
        let value = std::str::from_utf8(found.next()?.value).ok()?;
        if found.next().is_some() {
            return None;
        }
        if self.0.config.origins.iter().any(|o| o == value) {
            Some(value.to_owned())
        } else {
            None
        }
    }
    pub(crate) fn count(&self, addr: IpAddr, reach: bool) -> bool {
        let mut window = self.0.counts.lock().unwrap_or_else(|e| e.into_inner());
        if window.since.elapsed() >= Duration::from_secs(60) {
            window.since = Instant::now();
            window.addresses.clear();
        }
        if !window.addresses.contains_key(&addr)
            && window.addresses.len() >= self.0.config.addresses
        {
            return false;
        }
        let count = window.addresses.entry(addr).or_insert(Counts {
            reach: 0,
            nearby: 0,
        });
        let (value, limit) = if reach {
            (&mut count.reach, self.0.config.reach_per_minute)
        } else {
            (&mut count.nearby, self.0.config.nearby_per_minute)
        };
        if *value >= limit {
            false
        } else {
            *value += 1;
            true
        }
    }
    /// Look up a normalized, live reach code at the current time.
    pub fn reach(&self, code: &str) -> Option<Node> {
        if !discovery::valid_reach(code) {
            return None;
        }
        let now = Instant::now();
        self.0.lock().values().find_map(|entry| {
            let held = entry.held.as_ref()?;
            if held.listing.reach == code && held.expires.is_some_and(|expiry| now < expiry) {
                Some(node(entry, held))
            } else {
                None
            }
        })
    }
    /// Return at most sixteen nearby Nodes, most recently registered first.
    pub fn nearby(&self, from: Option<IpAddr>) -> Vec<Node> {
        let entries = self.0.lock();
        let mut found: Vec<_> = Vec::with_capacity(discovery::MAX_NEARBY + 1);
        for entry in entries.values() {
            let Some(held) = &entry.held else { continue };
            if !held.listing.nearby
                || !self
                    .0
                    .config
                    .same_network
                    .matches(from, entry.registration.from)
            {
                continue;
            }
            let pos = found
                .iter()
                .position(|(since, _): &(SystemTime, Node)| *since < entry.registration.since)
                .unwrap_or(found.len());
            if pos < discovery::MAX_NEARBY {
                found.insert(pos, (entry.registration.since, node(entry, held)));
                if found.len() > discovery::MAX_NEARBY {
                    found.pop();
                }
            }
        }
        found.into_iter().map(|(_, node)| node).collect()
    }
    fn apply(&self, id: Id, listing: Listing, name: String, now: Instant) -> Status {
        let mut entries = self.0.lock();
        if !entries.contains_key(&id) {
            return Status::Invalid;
        }
        if !listing.reach.is_empty()
            && entries.iter().any(|(other_id, entry)| {
                *other_id != id
                    && entry.held.as_ref().is_some_and(|h| {
                        h.listing.reach == listing.reach
                            && h.expires.is_some_and(|until| now < until)
                    })
            })
        {
            return Status::Collision;
        }
        let Some(entry) = entries.get_mut(&id) else {
            return Status::Invalid;
        };
        if listing.is_empty() {
            entry.held = None;
        } else {
            let expires = if listing.reach.is_empty() {
                None
            } else {
                now.checked_add(Duration::from_millis(u64::from(listing.reach_ttl_ms)))
            };
            entry.held = Some(Held {
                listing,
                network_name: name,
                expires,
            });
        }
        Status::Ok
    }
    async fn listing(&self, registration: Arc<Registration>, mut stream: Stream) {
        let now = Instant::now();
        let wall_now = SystemTime::now();
        let busy = {
            let mut entries = self.0.lock();
            let Some(entry) = entries.get_mut(&registration.id) else {
                let _ = stream.reset(mux::CODE_CANCEL);
                return;
            };
            !entry.begin_listing(now, self.0.config.listings_per_minute)
        };
        if busy {
            self.answer(&mut stream, Status::Busy).await;
            return;
        }
        let mut guard = ListingGuard {
            directory: self.clone(),
            id: registration.id,
            armed: true,
        };
        let status =
            match tokio::time::timeout(self.0.config.listing_timeout, read_listing(&mut stream))
                .await
            {
                Ok(Ok(listing)) => {
                    let name = if listing.name_records.is_empty() {
                        Some(String::new())
                    } else {
                        verify_name(
                            &registration,
                            &listing.name_records,
                            &self.0.config.domain,
                            wall_now,
                        )
                    };
                    match name {
                        Some(name) => self.apply(registration.id, listing, name, now),
                        None => Status::Invalid,
                    }
                }
                _ => Status::Invalid,
            };
        self.0.clear_stream(registration.id);
        guard.armed = false;
        self.answer(&mut stream, status).await;
    }
    async fn answer(&self, stream: &mut Stream, status: Status) {
        let result = discovery::encode_result(status, &self.0.config.page)
            .and_then(|b| discovery::frame(&b, discovery::MAX_RESULT));
        let Ok(bytes) = result else {
            let _ = stream.reset(mux::CODE_CANCEL);
            return;
        };
        let result = tokio::time::timeout(self.0.config.listing_timeout, async {
            stream.write_all(&bytes).await?;
            stream.shutdown().await
        })
        .await;
        if !matches!(result, Ok(Ok(()))) {
            let _ = stream.reset(mux::CODE_CANCEL);
        }
    }
}
struct ListingGuard {
    directory: Directory,
    id: Id,
    armed: bool,
}
impl Drop for ListingGuard {
    fn drop(&mut self) {
        if self.armed {
            self.directory.0.clear_stream(self.id);
        }
    }
}
impl Service for Directory {
    fn registered(&self, registration: Arc<Registration>) {
        let mut entries = self.0.lock();
        if entries.len() >= self.0.config.max_sessions {
            let replaced = entries.iter().find_map(|(id, entry)| {
                (entry.registration.network == registration.network
                    && entry.registration.node == registration.node)
                    .then_some(*id)
            });
            if let Some(id) = replaced {
                entries.remove(&id);
            }
        }
        if entries.len() < self.0.config.max_sessions {
            entries.insert(
                registration.id,
                Entry {
                    registration,
                    held: None,
                    streaming: false,
                    window: Instant::now(),
                    count: 0,
                },
            );
        }
    }
    fn ended(&self, registration: Arc<Registration>) {
        self.0.lock().remove(&registration.id);
    }
    fn serve(
        &self,
        registration: Arc<Registration>,
        stream: Stream,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let directory = self.clone();
        Box::pin(async move { directory.listing(registration, stream).await })
    }
}
async fn read_listing(stream: &mut Stream) -> Result<Listing, ()> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.map_err(|_| ())?;
    let size = u32::from_be_bytes(header) as usize;
    if size > discovery::MAX_LISTING {
        return Err(());
    }
    let mut data = vec![0; size];
    stream.read_exact(&mut data).await.map_err(|_| ())?;
    let mut extra = [0];
    if stream.read(&mut extra).await.map_err(|_| ())? != 0 {
        return Err(());
    }
    Listing::decode(&data).map_err(|_| ())
}
fn verify_name(
    registration: &Registration,
    extra: &[Vec<u8>],
    domain: &Domain,
    now: SystemTime,
) -> Option<String> {
    let now = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
    let mut roster = State::new(registration.network, domain.as_str()).ok()?;
    let mut credentials = registration.credentials();
    credentials.extend_from_slice(extra);
    let result = roster.apply(&credentials, now).ok()?;
    if result.results.iter().any(|r| !r.accepted) {
        return None;
    }
    roster.network_name().map(str::to_owned)
}
fn node(entry: &Entry, held: &Held) -> Node {
    Node {
        network: entry.registration.network,
        node: entry.registration.node,
        key: entry.registration.key,
        name: entry.registration.name.clone(),
        network_name: held.network_name.clone(),
        info: held.listing.info.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        relay::{admission::Admission, sessions::Sessions},
        roster::state::Role,
    };

    #[test]
    fn request_counts_reset_and_a_full_table_keeps_known_addresses() {
        let directory = Directory::new(Config {
            reach_per_minute: 2,
            nearby_per_minute: 3,
            addresses: 2,
            ..Config::default()
        })
        .unwrap();
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        let second: IpAddr = "192.0.2.2".parse().unwrap();
        let third: IpAddr = "192.0.2.3".parse().unwrap();
        assert!(directory.count(first, true));
        assert!(directory.count(first, true));
        assert!(!directory.count(first, true));
        for _ in 0..3 {
            assert!(directory.count(first, false));
        }
        assert!(!directory.count(first, false));
        assert!(directory.count(second, false));
        assert!(!directory.count(third, false));
        assert!(directory.count(second, true));

        directory.0.counts.lock().unwrap().since = Instant::now() - Duration::from_secs(60);
        assert!(directory.count(first, false));
        assert!(directory.count(first, true));
        assert!(directory.count(third, true));
        assert!(!directory.count(second, true));
    }

    #[test]
    fn listing_lookups_follow_replacement_expiry_withdrawal_and_session_end() {
        let directory = Directory::new(Config::default()).unwrap();
        let now = Instant::now();
        let mut sessions = Sessions::new(Default::default()).unwrap();
        let id = sessions
            .attach(
                [1; 32],
                [1; 32],
                Admission::Device {
                    role: Role::Owner,
                    name: "Synthetic A".to_owned(),
                    claim: None,
                },
                now,
            )
            .unwrap()
            .id;
        let address: IpAddr = "192.168.1.10".parse().unwrap();
        let mut registration = Registration::for_test(id, 1, "Synthetic A");
        registration.from = Some(address);
        let registration = Arc::new(registration);
        directory.registered(registration.clone());
        assert!(directory.nearby(Some(address)).is_empty());
        let listing = |code: &str, nearby| Listing {
            nearby,
            reach: code.to_owned(),
            reach_ttl_ms: 60_000,
            info: vec![1, 2, 3],
            ..Default::default()
        };
        assert_eq!(
            directory.apply(id, listing("ABCD2345", true), String::new(), now),
            Status::Ok
        );
        let nearby = directory.nearby(Some(address));
        assert_eq!(nearby.len(), 1);
        assert_eq!(nearby[0].network, [1; 32]);
        assert_eq!(nearby[0].node, [1; 16]);
        assert_eq!(nearby[0].key, [1; 32]);
        assert_eq!(nearby[0].name, "Synthetic A");
        assert_eq!(nearby[0].info, [1, 2, 3]);
        assert_eq!(directory.reach("ABCD2345"), Some(nearby[0].clone()));
        assert!(
            directory
                .nearby(Some("192.168.1.11".parse().unwrap()))
                .is_empty()
        );

        assert_eq!(
            directory.apply(id, listing("WXYZ2345", false), String::new(), now),
            Status::Ok
        );
        assert!(directory.reach("ABCD2345").is_none());
        assert!(directory.nearby(Some(address)).is_empty());
        assert!(directory.reach("WXYZ2345").is_some());
        directory
            .0
            .lock()
            .get_mut(&id)
            .unwrap()
            .held
            .as_mut()
            .unwrap()
            .expires = Some(now);
        assert!(directory.reach("WXYZ2345").is_none());

        assert_eq!(
            directory.apply(id, listing("MNPQ2345", true), String::new(), now),
            Status::Ok
        );
        assert_eq!(
            directory.apply(id, Listing::default(), String::new(), now),
            Status::Ok
        );
        assert!(directory.reach("MNPQ2345").is_none());
        assert!(directory.nearby(Some(address)).is_empty());
        assert_eq!(
            directory.apply(id, listing("MNPQ2345", true), String::new(), now),
            Status::Ok
        );
        directory.ended(registration);
        assert!(directory.reach("MNPQ2345").is_none());
        assert!(directory.nearby(Some(address)).is_empty());
        assert_eq!(
            directory.apply(id, listing("MNPQ2345", true), String::new(), now),
            Status::Invalid
        );
    }

    #[test]
    fn listing_limit_resets_at_the_minute_without_releasing_an_active_stream() {
        let now = Instant::now();
        let mut sessions = Sessions::new(Default::default()).unwrap();
        let id = sessions
            .attach(
                [1; 32],
                [1; 32],
                Admission::Device {
                    role: Role::Owner,
                    name: "node".to_owned(),
                    claim: None,
                },
                now,
            )
            .unwrap()
            .id;
        let registration = Arc::new(Registration::for_test(id, 1, "node"));
        let mut entry = Entry {
            registration,
            held: None,
            streaming: false,
            window: now,
            count: 0,
        };
        for _ in 0..6 {
            assert!(entry.begin_listing(now, 6));
            assert!(!entry.begin_listing(now, 6));
            entry.streaming = false;
        }
        assert!(!entry.begin_listing(now + Duration::from_secs(60) - Duration::from_nanos(1), 6));
        assert!(entry.begin_listing(now + Duration::from_secs(60), 6));
        assert!(!entry.begin_listing(now + Duration::from_secs(120), 6));
        assert_eq!(entry.count, 0);
        entry.streaming = false;
        assert!(entry.begin_listing(now + Duration::from_secs(120), 6));
        assert_eq!(entry.count, 1);
    }

    #[test]
    fn collision_preserves_the_previous_listing_until_the_code_expires() {
        let directory = Directory::new(Config::default()).unwrap();
        let now = Instant::now();
        let mut sessions = Sessions::new(Default::default()).unwrap();
        let mut register = |byte, name: &str| {
            let id = sessions
                .attach(
                    [byte; 32],
                    [byte; 32],
                    Admission::Device {
                        role: Role::Owner,
                        name: name.to_owned(),
                        claim: None,
                    },
                    now,
                )
                .unwrap()
                .id;
            let registration = Arc::new(Registration::for_test(id, byte, name));
            directory.registered(registration.clone());
            registration
        };
        let first = register(1, "first");
        let second = register(2, "second");
        let reach = || Listing {
            reach: "ABCD2345".into(),
            reach_ttl_ms: 60_000,
            ..Default::default()
        };
        assert_eq!(
            directory.apply(first.id, reach(), String::new(), now),
            Status::Ok
        );
        assert_eq!(
            directory.apply(
                second.id,
                Listing {
                    nearby: true,
                    ..Default::default()
                },
                String::new(),
                now
            ),
            Status::Ok
        );
        assert_eq!(
            directory.apply(second.id, reach(), String::new(), now),
            Status::Collision
        );
        let entries = directory.0.lock();
        let held = entries[&second.id].held.as_ref().unwrap();
        assert!(held.listing.nearby);
        assert!(held.listing.reach.is_empty());
        drop(entries);
        assert_eq!(
            directory.apply(first.id, reach(), String::new(), now),
            Status::Ok
        );
        assert_eq!(
            directory.apply(
                second.id,
                reach(),
                String::new(),
                now + Duration::from_secs(60)
            ),
            Status::Ok
        );
        let entries = directory.0.lock();
        assert_eq!(
            entries[&second.id].held.as_ref().unwrap().listing.reach,
            "ABCD2345"
        );
    }

    #[test]
    fn concurrent_replacements_are_atomic_and_bound_to_the_session() {
        let directory = Directory::new(Config::default()).unwrap();
        let mut sessions = Sessions::new(Default::default()).unwrap();
        let now = Instant::now();
        let mut register = |byte, name: &str| {
            let id = sessions
                .attach(
                    [byte; 32],
                    [byte; 32],
                    Admission::Device {
                        role: Role::Owner,
                        name: name.to_owned(),
                        claim: None,
                    },
                    now,
                )
                .unwrap()
                .id;
            Arc::new(Registration::for_test(id, byte, name))
        };
        let old = register(1, "old");
        let replacing = register(2, "new");
        directory.registered(old.clone());
        directory.registered(replacing.clone());
        let listing = |code: &str| Listing {
            nearby: true,
            reach: code.to_owned(),
            reach_ttl_ms: 60_000,
            info: code.as_bytes().to_vec(),
            ..Default::default()
        };
        assert_eq!(
            directory.apply(old.id, listing("ABCD2345"), String::new(), now),
            Status::Ok
        );
        assert_eq!(
            directory.apply(replacing.id, listing("WXYZ2345"), String::new(), now),
            Status::Ok
        );
        directory.ended(old.clone());
        assert!(directory.reach("ABCD2345").is_none());
        assert_eq!(directory.reach("WXYZ2345").unwrap().name, "new");

        std::thread::scope(|scope| {
            for i in 0..32 {
                let directory = directory.clone();
                let id = replacing.id;
                scope.spawn(move || {
                    let code = if i % 2 == 0 { "MNPQ2345" } else { "RSTV2345" };
                    assert_eq!(
                        directory.apply(id, listing(code), String::new(), now),
                        Status::Ok
                    );
                });
            }
        });
        let first = directory.reach("MNPQ2345");
        let second = directory.reach("RSTV2345");
        assert_ne!(first.is_some(), second.is_some());
        let (code, result) = if let Some(node) = first {
            ("MNPQ2345", node)
        } else {
            ("RSTV2345", second.unwrap())
        };
        assert_eq!(result.info, code.as_bytes());
        assert_eq!(result.name, "new");
        assert!(directory.reach("WXYZ2345").is_none());
        directory.ended(replacing.clone());
        assert!(directory.reach(code).is_none());
        assert_eq!(
            directory.apply(replacing.id, Listing::default(), String::new(), now),
            Status::Invalid
        );
    }

    #[test]
    fn zero_limits_and_timeouts_take_go_defaults() {
        let directory = Directory::new(Config {
            requests: 0,
            reach_per_minute: 0,
            nearby_per_minute: 0,
            addresses: 0,
            listings_per_minute: 0,
            listing_timeout: Duration::ZERO,
            body_timeout: Duration::ZERO,
            write_timeout: Duration::ZERO,
            ..Config::default()
        })
        .unwrap();
        let options = directory.options();
        let defaults = Config::default();
        assert_eq!(options.requests, defaults.requests);
        assert_eq!(options.reach_per_minute, defaults.reach_per_minute);
        assert_eq!(options.nearby_per_minute, defaults.nearby_per_minute);
        assert_eq!(options.addresses, defaults.addresses);
        assert_eq!(options.listings_per_minute, defaults.listings_per_minute);
        assert_eq!(options.listing_timeout, defaults.listing_timeout);
        assert_eq!(options.body_timeout, defaults.body_timeout);
        assert_eq!(options.write_timeout, defaults.write_timeout);
    }
}
