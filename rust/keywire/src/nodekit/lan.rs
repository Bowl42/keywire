//! Local network endpoint construction and service validation.

/// Multicast DNS advertising and discovery.
pub mod datagram;
pub mod mdns;

use std::net::IpAddr;

/// Maximum addresses accepted and endpoints returned by [`endpoints`].
pub const MAX_ENDPOINT_ADDRS: usize = 64;

/// Invalid LAN endpoint parameters.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The scheme is not ws or wss.
    #[error("scheme must be ws or wss")]
    Scheme,
    /// Too many addresses were supplied.
    #[error("at most 64 addresses")]
    Addresses,
    /// The host is not one lowercase DNS label.
    #[error("host must be one lowercase DNS label")]
    Host,
    /// The port or path cannot make a valid endpoint.
    #[error("port and path must make valid endpoints")]
    PortOrPath,
}

/// Reports whether a service type is a valid TCP DNS-SD service name.
pub fn valid_service(service: &str) -> bool {
    let Some(name) = service
        .strip_prefix('_')
        .and_then(|s| s.strip_suffix("._tcp"))
    else {
        return false;
    };
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name.bytes().any(|c| c.is_ascii_lowercase())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Constructs ordered, deduplicated URLs for reachable LAN listener addresses.
pub fn endpoints(
    scheme: &str,
    host: &str,
    addrs: &[IpAddr],
    port: u16,
    path: &str,
) -> Result<Vec<String>, Error> {
    endpoints_inner(
        scheme,
        host,
        addrs.len(),
        addrs.iter().copied().map(|addr| (addr, false)),
        port,
        path,
    )
}

/// Constructs LAN URLs from interface addresses, skipping scoped IPv6 addresses.
///
/// IPv4-mapped IPv6 addresses are normalized to IPv4 before checking their
/// zone, as in Go. The input count is checked before addresses are copied.
pub fn endpoints_for_interfaces(
    scheme: &str,
    host: &str,
    addrs: &[InterfaceAddress],
    port: u16,
    path: &str,
) -> Result<Vec<String>, Error> {
    endpoints_inner(
        scheme,
        host,
        addrs.len(),
        addrs.iter().map(|addr| {
            (
                addr.address,
                addr.zone.as_deref().is_some_and(|zone| !zone.is_empty()),
            )
        }),
        port,
        path,
    )
}

fn endpoints_inner(
    scheme: &str,
    host: &str,
    count: usize,
    addrs: impl Iterator<Item = (IpAddr, bool)> + Clone,
    port: u16,
    path: &str,
) -> Result<Vec<String>, Error> {
    if scheme != "ws" && scheme != "wss" {
        return Err(Error::Scheme);
    }
    if count > MAX_ENDPOINT_ADDRS {
        return Err(Error::Addresses);
    }
    if !host.is_empty()
        && (host.len() > 63
            || host.starts_with('-')
            || host.ends_with('-')
            || !host
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
    {
        return Err(Error::Host);
    }
    if port == 0
        || path.len() > 64
        || !path.starts_with('/')
        || !crate::urls::endpoint(&format!("ws://10.0.0.1:1{path}"))
    {
        return Err(Error::PortOrPath);
    }
    let mut out = Vec::with_capacity((count + 1).min(MAX_ENDPOINT_ADDRS));
    let mut add = |url: String| {
        if out.len() < MAX_ENDPOINT_ADDRS && crate::urls::endpoint(&url) && !out.contains(&url) {
            out.push(url);
        }
    };
    if !host.is_empty() {
        add(format!("{scheme}://{host}.local:{port}{path}"));
    }
    for v4 in [true, false] {
        for (addr, zoned) in addrs.clone() {
            let (addr, zoned) = match addr {
                IpAddr::V6(a) => a
                    .to_ipv4_mapped()
                    .map_or((addr, zoned), |v4| (IpAddr::V4(v4), false)),
                IpAddr::V4(_) => (addr, false),
            };
            if zoned
                || addr.is_ipv4() != v4
                || addr.is_unspecified()
                || addr.is_loopback()
                || addr.is_multicast()
                || matches!(addr, IpAddr::V6(a) if a.is_unicast_link_local())
            {
                continue;
            }
            match addr {
                IpAddr::V4(a) => add(format!("{scheme}://{a}:{port}{path}")),
                IpAddr::V6(a) => add(format!("{scheme}://[{a}]:{port}{path}")),
            }
        }
    }
    Ok(out)
}

/// Maximum IPv4 addresses in an advertisement.
pub const MAX_ADVERT_ADDRS: usize = 12;

/// An mDNS advertisement's application-supplied fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advert {
    /// Application DNS-SD service type.
    pub service: String,
    /// Network identifier.
    pub network: [u8; 32],
    /// Node static public key.
    pub key: [u8; 32],
    /// Node name.
    pub name: String,
    /// Network name, or empty if unnamed.
    pub network_name: String,
    /// Knock listener port.
    pub port: u16,
    /// Knock listener path.
    pub path: String,
    /// Distinct local IPv4 addresses.
    pub addrs: Vec<IpAddr>,
    /// Where the Node also answers datagram queries, if it does; see
    /// [`datagram::scan`].
    pub datagrams: Option<datagram::Datagrams>,
}

/// Invalid advertisement fields.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AdvertError {
    /// An address list is empty, excessive, duplicated, or not local IPv4.
    #[error("advertisement must contain 1 to 12 distinct local IPv4 addresses")]
    Addresses,
    /// The service type is invalid.
    #[error("invalid service type")]
    Service,
    /// The network ID or key is zero.
    #[error("network and key are required")]
    Identity,
    /// A name is invalid.
    #[error("invalid advertisement name")]
    Name,
    /// The listener port or path is invalid.
    #[error("invalid advertisement port or path")]
    Endpoint,
    /// The datagram group or port is invalid, or an answer would be too large.
    #[error("invalid datagram group, port or answer")]
    Datagrams,
}

/// Reports whether an address is private, link-local, or in shared address space.
pub fn local(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            a.is_private() || a.is_link_local() || (u32::from(a) & 0xffc0_0000) == 0x6440_0000
        }
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or_else(
            || a.is_unique_local() || a.is_unicast_link_local(),
            |a| local(IpAddr::V4(a)),
        ),
    }
}
impl Advert {
    /// Validates all fields before publishing or constructing endpoints.
    pub fn validate(&self) -> Result<(), AdvertError> {
        if self.addrs.is_empty() || self.addrs.len() > MAX_ADVERT_ADDRS {
            return Err(AdvertError::Addresses);
        }
        if !valid_service(&self.service) {
            return Err(AdvertError::Service);
        }
        if self.network == [0; 32] || self.key == [0; 32] {
            return Err(AdvertError::Identity);
        }
        if !crate::identity::valid_name(self.name.as_bytes())
            || (!self.network_name.is_empty()
                && !crate::identity::valid_name(self.network_name.as_bytes()))
        {
            return Err(AdvertError::Name);
        }
        if self.port == 0
            || self.path.len() > 64
            || !self.path.starts_with('/')
            || !crate::urls::endpoint(&format!("ws://10.0.0.1:1{}", self.path))
        {
            return Err(AdvertError::Endpoint);
        }
        for (i, addr) in self.addrs.iter().enumerate() {
            if !addr.is_ipv4() || !local(*addr) || self.addrs[..i].contains(addr) {
                return Err(AdvertError::Addresses);
            }
        }
        if let Some(d) = &self.datagrams {
            d.validate()?;
        }
        Ok(())
    }
    /// Returns the stable DNS-SD instance and host label.
    pub fn instance(&self) -> String {
        let mut out = String::from("kw-");
        use std::fmt::Write;
        for byte in &self.key[..8] {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }
    /// Constructs this advertisement's LAN URLs after validation.
    pub fn endpoints(&self) -> Result<Vec<String>, AdvertError> {
        self.validate()?;
        endpoints("ws", &self.instance(), &self.addrs, self.port, &self.path)
            .map_err(|_| AdvertError::Endpoint)
    }
    /// Returns the ordered DNS-SD TXT entries after validation.
    pub fn txt(&self) -> Result<Vec<String>, AdvertError> {
        self.validate()?;
        fn hex(bytes: &[u8]) -> String {
            use std::fmt::Write;
            let mut out = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                let _ = write!(out, "{b:02x}");
            }
            out
        }
        let addrs = self
            .addrs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut out = vec![
            "v=1".into(),
            format!("net={}", hex(&self.network)),
            format!("key={}", hex(&self.key)),
            format!("path={}", self.path),
            format!("addrs={addrs}"),
            format!("name={}", self.name),
        ];
        if !self.network_name.is_empty() {
            out.push(format!("network={}", self.network_name));
        }
        Ok(out)
    }
}

/// Maximum interface addresses returned by [`addresses`].
pub const MAX_INTERFACE_ADDRS: usize = 256;

/// A local interface address, with an interface name for IPv6 link-local addresses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterfaceAddress {
    /// The normalized IP address.
    pub address: IpAddr,
    /// Interface zone for an IPv6 address; an empty value means no zone.
    pub zone: Option<String>,
}
/// Lists local addresses on active interfaces, sorted and deduplicated.
pub fn addresses() -> std::io::Result<Vec<InterfaceAddress>> {
    let interfaces = if_addrs::get_if_addrs()?;
    let mut result = Vec::new();
    for interface in interfaces {
        if !interface.is_oper_up() {
            continue;
        }
        let address = match interface.ip() {
            IpAddr::V6(a) => a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4),
            a => a,
        };
        if !local(address) {
            continue;
        }
        let zone = if matches!(address, IpAddr::V6(a) if a.is_unicast_link_local()) {
            Some(interface.name)
        } else {
            None
        };
        let addr = InterfaceAddress { address, zone };
        if !result.contains(&addr) {
            if result.len() == MAX_INTERFACE_ADDRS {
                return Err(std::io::Error::other("too many interface addresses"));
            }
            result.push(addr);
        }
    }
    result.sort_unstable();
    Ok(result)
}
