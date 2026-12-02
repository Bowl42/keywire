//! Validation of the shared URL grammar.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Maximum endpoint or page length in bytes.
pub const MAX_ENDPOINT: usize = 128;

/// Maximum origin length in bytes.
pub const MAX_ORIGIN: usize = 200;

fn valid(s: &str, schemes: &[&str]) -> bool {
    let Some((scheme, rest)) = s.split_once("://") else {
        return false;
    };
    if !schemes.contains(&scheme) {
        return false;
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !path
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._~/".contains(&c))
    {
        return false;
    }
    let (host, port) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return false;
        };
        let h = &authority[1..end];
        let Ok(ip) = h.parse::<Ipv6Addr>() else {
            return false;
        };
        if ip.to_string() != h || ip.to_ipv4_mapped().is_some() {
            return false;
        }
        ("", &authority[end + 1..])
    } else {
        let (h, p) = authority
            .split_once(':')
            .map_or((authority, ""), |(h, _)| (h, &authority[h.len()..]));
        if h.is_empty() || h.len() > 253 {
            return false;
        }
        for label in h.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            {
                return false;
            }
        }
        let last = h.rsplit('.').next().unwrap_or("");
        if last.bytes().all(|c| c.is_ascii_digit()) && h.parse::<Ipv4Addr>().is_err() {
            return false;
        }
        (h, p)
    };
    let _ = host;
    port.is_empty()
        || port.strip_prefix(':').is_some_and(|p| {
            !p.is_empty()
                && p.len() <= 5
                && !p.starts_with('0')
                && p.bytes().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n > 0)
        })
}

/// Reports whether an endpoint is a valid ws or wss URL.
pub fn endpoint(s: &str) -> bool {
    s.len() <= MAX_ENDPOINT && valid(s, &["ws", "wss"])
}

/// Reports whether a page is a valid http or https URL.
pub fn page(s: &str) -> bool {
    s.len() <= MAX_ENDPOINT && valid(s, &["http", "https"])
}

/// Reports whether an origin is a valid pathless http or https URL.
pub fn origin(s: &str) -> bool {
    s.len() <= MAX_ORIGIN
        && s.split_once("://").is_some_and(|(_, r)| !r.contains('/'))
        && valid(s, &["http", "https"])
}

/// Reports whether a host and required port follow the grammar.
pub fn host_port(s: &str) -> bool {
    s.len() <= MAX_ENDPOINT
        && !s.contains('/')
        && s.rfind(':')
            .is_some_and(|i| !s.starts_with('[') || s[..i].ends_with(']'))
        && valid(&format!("ws://{s}"), &["ws"])
}

/// Extracts the network ID from the last path element of a relay dial.
pub fn relay_url_network(path: &str) -> Option<[u8; 32]> {
    let last = path.rsplit('/').next()?;
    if last.len() != 64
        || !last
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    let mut id = [0; 32];
    for (i, pair) in last.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let digit = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
        id[i] = digit(pair[0]) * 16 + digit(pair[1]);
    }
    Some(id)
}

/// Appends a network ID to a valid relay base URL, cleaning its path as Go's JoinPath does.
pub fn relay_network_url(base: &str, network: &[u8; 32]) -> Option<String> {
    if !endpoint(base) {
        return None;
    }
    let (authority, path) = base
        .split_once("://")?
        .1
        .split_once('/')
        .unwrap_or((base.split_once("://")?.1, ""));
    let scheme = base.split_once("://")?.0;
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut out = format!("{scheme}://{authority}");
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    out.push('/');
    use std::fmt::Write;
    for byte in network {
        write!(out, "{byte:02x}").ok()?;
    }
    Some(out)
}
