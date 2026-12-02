use super::{Config, Error, Mapping, Protocol, expiration, reachable};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use quick_xml::{Reader, events::Event};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time,
};
use url::Url;

const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
#[derive(Clone, Debug)]
pub(super) struct Device {
    control: Url,
    target: String,
    service: &'static str,
    empty_auth: bool,
}
fn empty_auth(raw: &str) -> bool {
    let rest = raw
        .split_once("://")
        .map(|(_, rest)| rest)
        .or_else(|| raw.strip_prefix("//"));
    rest.and_then(|rest| rest.split(['/', '?', '#']).next())
        .and_then(|authority| authority.rsplit_once('@'))
        .is_some_and(|(user, _)| user.is_empty() || user == ":")
}
fn on_gateway(url: &Url, gateway: Ipv4Addr) -> bool {
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(ip),
        Some(url::Host::Ipv6(ip)) => super::ipv4(IpAddr::V6(ip)),
        _ => None,
    };
    url.scheme() == "http" && ip == Some(gateway)
}

// net/url validates escapes in the path, user information, and fragment,
// but preserves an unparsed query even when it contains malformed escapes.
fn valid_url_escapes(raw: &str) -> bool {
    let (before_fragment, fragment) = raw
        .split_once('#')
        .map_or((raw, None), |(a, b)| (a, Some(b)));
    let before_query = before_fragment
        .split_once('?')
        .map_or(before_fragment, |(a, _)| a);
    let opaque = before_query.split_once(':').is_some_and(|(scheme, rest)| {
        !scheme.is_empty()
            && scheme.as_bytes()[0].is_ascii_alphabetic()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
            && !rest.starts_with('/')
    });
    [(!opaque).then_some(before_query), fragment]
        .into_iter()
        .flatten()
        .all(|part| {
            let bytes = part.as_bytes();
            let mut index = 0;
            while index < bytes.len() {
                if bytes[index] == b'%' {
                    let Some(digits) = bytes.get(index + 1..index + 3) else {
                        return false;
                    };
                    if !digits.iter().all(u8::is_ascii_hexdigit) {
                        return false;
                    }
                    index += 3;
                } else {
                    index += 1;
                }
            }
            true
        })
}
// Check the literal before URL normalization: Go accepts only IP literals here.
fn parse_gateway_url(raw: &str, gateway: Ipv4Addr) -> Option<Url> {
    if raw.bytes().any(|c| c.is_ascii_control()) || !valid_url_escapes(raw) {
        return None;
    }
    let (_, authority) = raw.split_once("://")?;
    let authority = authority.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        let (ip, suffix) = rest.split_once(']')?;
        if !suffix.is_empty() && !suffix.starts_with(':') {
            return None;
        }
        ip
    } else {
        match hostport.rsplit_once(':') {
            Some((host, _)) => host,
            None => hostport,
        }
    };
    let ip = host.parse::<IpAddr>().ok().and_then(super::ipv4)?;
    if ip != gateway {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    on_gateway(&url, gateway).then_some(url)
}

// Unlike a URL used for resolving a reference, the original description URL
// is requested without removing dot segments.
fn request_target(raw: &str) -> Option<String> {
    let (_, rest) = raw.split_once("://")?;
    let start = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let path_and_query = rest[start..].split('#').next()?;
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let digits = bytes.get(i + 1..i + 3)?;
            if !digits.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let hex = std::str::from_utf8(digits).ok()?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let valid_raw = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/[]%".contains(&b));
    let mut target = String::with_capacity(path_and_query.len().saturating_mul(3).max(1));
    if path.is_empty() {
        target.push('/');
    } else if valid_raw {
        target.push_str(path);
    } else {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for b in decoded {
            if b.is_ascii_alphanumeric() || b"-._~$&+,/:;=@".contains(&b) {
                target.push(char::from(b));
            } else {
                target.push('%');
                target.push(char::from(HEX[usize::from(b >> 4)]));
                target.push(char::from(HEX[usize::from(b & 15)]));
            }
        }
    }
    if let Some(query) = query {
        target.push('?');
        target.push_str(query);
    }
    Some(target)
}

// Go resolves dot segments on the escaped path. In particular, %2e is a
// normal path segment and must not be collapsed as a literal dot.
fn resolve_path(base: &str, reference: &str) -> String {
    let full = if reference.is_empty() {
        base.to_owned()
    } else if reference.starts_with('/') {
        reference.to_owned()
    } else {
        let end = base.rfind('/').map_or(0, |i| i + 1);
        format!("{}{reference}", &base[..end])
    };
    if full.is_empty() {
        return String::new();
    }
    let mut result = String::with_capacity(full.len() + 1);
    result.push('/');
    let mut first = true;
    let mut last = "";
    for part in full.split('/') {
        last = part;
        match part {
            "." => first = false,
            ".." => {
                let end = result[1..].rfind('/').map_or(1, |i| i + 1);
                result.truncate(end);
                first = result.len() == 1;
            }
            _ => {
                if !first {
                    result.push('/');
                }
                result.push_str(part);
                first = false;
            }
        }
    }
    if last == "." || last == ".." {
        result.push('/');
    }
    if result.starts_with("//") {
        result.remove(0);
    }
    result
}

fn resolve_target(base: &str, reference: &str) -> Option<String> {
    if reference.bytes().any(|b| b.is_ascii_control()) || !valid_url_escapes(reference) {
        return None;
    }
    let (base_path, base_query) = base
        .split_once('?')
        .map_or((base, None), |(p, q)| (p, Some(q)));
    let without_fragment = reference.split('#').next()?;
    let absolute = without_fragment.contains("://") || without_fragment.starts_with("//");
    let (path, query, empty_path) = if absolute {
        let raw = if without_fragment.starts_with("//") {
            format!("http:{without_fragment}")
        } else {
            without_fragment.to_owned()
        };
        let target = request_target(&raw)?;
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p.to_owned(), Some(q.to_owned())),
            None => (target.clone(), None),
        };
        (path, query, false)
    } else {
        let (raw_path, raw_query) = without_fragment
            .split_once('?')
            .map_or((without_fragment, None), |(p, q)| (p, Some(q)));
        let synthetic = format!(
            "http://127.0.0.1/{}",
            raw_path.strip_prefix('/').unwrap_or(raw_path)
        );
        let encoded = request_target(&synthetic)?;
        let path = if raw_path.starts_with('/') {
            encoded
        } else {
            encoded[1..].to_owned()
        };
        (path, raw_query.map(str::to_owned), raw_path.is_empty())
    };
    let resolved = resolve_path(if absolute { "" } else { base_path }, &path);
    let mut target = if resolved.is_empty() {
        "/".to_owned()
    } else {
        resolved
    };
    let query = if !absolute && empty_path && query.is_none() {
        base_query.map(str::to_owned)
    } else {
        query
    };
    if let Some(query) = query {
        target.push('?');
        target.push_str(&query);
    }
    Some(target)
}

fn ssdp_location(packet: &[u8], gateway: Ipv4Addr) -> Option<(Url, String, bool)> {
    let headers = parse_response_headers(packet).ok()?;
    if headers.status != 200 {
        return None;
    }
    let _ = response_framing(&headers).ok()?;
    let raw = headers
        .fields
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("location"))?
        .1
        .as_str();
    Some((
        parse_gateway_url(raw, gateway)?,
        request_target(raw)?,
        empty_auth(raw),
    ))
}
async fn discover(gateway: Ipv4Addr, local: Ipv4Addr, cfg: &Config) -> Result<Device, Error> {
    let socket = UdpSocket::bind((local, 0)).await?;
    for service in SERVICES {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {}\r\n\r\n",
            cfg.ssdp, service
        );
        socket.send_to(msg.as_bytes(), cfg.ssdp).await?;
    }
    cfg.validate()?;
    let mut buf = vec![0; cfg.max_ssdp_packet];
    let (location, target, auth) = time::timeout(cfg.ssdp_wait, async {
        loop {
            let (n, from) = socket.recv_from(&mut buf).await?;
            if super::ipv4(from.ip()) != Some(gateway) {
                continue;
            }
            if let Some(url) = ssdp_location(&buf[..n], gateway) {
                return Ok::<_, Error>(url);
            }
        }
    })
    .await
    .map_err(|_| Error::NoAnswer)??;
    let (status, body) =
        http_with_target("GET", &location, Some(&target), None, &[], cfg, auth).await?;
    if status != 200 {
        return Err(Error::Protocol("UPnP HTTP status"));
    }
    description_with_auth(&body, &location, &target, gateway, auth)
}
fn valid_xml_characters(value: &str) -> bool {
    value.chars().all(|c| matches!(c, '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}'))
}
fn normalize_xml(raw: &str) -> String {
    let mut result = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            result.push('\n');
        } else {
            result.push(c);
        }
    }
    result
}
fn decode_xml_raw(raw: &[u8], attribute: bool) -> Result<String, Error> {
    let raw = std::str::from_utf8(raw).map_err(|_| Error::Protocol("invalid UPnP XML"))?;
    if (attribute && raw.contains('<')) || (!attribute && raw.contains("]]>")) {
        return Err(Error::Protocol("invalid UPnP XML"));
    }
    let normalized = normalize_xml(raw);
    let mut prepared = String::with_capacity(normalized.len());
    let mut tail = normalized.as_str();
    while let Some(index) = tail.find('&') {
        prepared.push_str(&tail[..index]);
        tail = &tail[index..];
        let Some(end) = tail.find(';') else {
            return Err(Error::Protocol("invalid UPnP XML"));
        };
        let entity = &tail[1..end];
        let numeric = entity.strip_prefix('#').and_then(|number| {
            let (digits, radix) = number.strip_prefix('x').map_or((number, 10), |s| (s, 16));
            if digits.is_empty()
                || !digits.bytes().all(|b| {
                    if radix == 16 {
                        b.is_ascii_hexdigit()
                    } else {
                        b.is_ascii_digit()
                    }
                })
            {
                return None;
            }
            u32::from_str_radix(digits, radix).ok()
        });
        if numeric.is_some_and(|n| (0xd800..=0xdfff).contains(&n)) {
            prepared.push('\u{fffd}');
        } else {
            prepared.push_str(&tail[..=end]);
        }
        tail = &tail[end + 1..];
    }
    prepared.push_str(tail);
    let text =
        quick_xml::escape::unescape(&prepared).map_err(|_| Error::Protocol("invalid UPnP XML"))?;
    if !valid_xml_characters(&text) {
        return Err(Error::Protocol("invalid UPnP XML"));
    }
    Ok(text.into_owned())
}
fn xml_text(e: &quick_xml::events::BytesText<'_>) -> Result<String, Error> {
    decode_xml_raw(e.as_ref(), false)
}
fn xml_name(name: &[u8]) -> Result<(), Error> {
    let name = std::str::from_utf8(name).map_err(|_| Error::Protocol("invalid UPnP XML"))?;
    if !super::xml_names::valid(name) {
        return Err(Error::Protocol("invalid UPnP XML"));
    }
    Ok(())
}
fn xml_start(e: &quick_xml::events::BytesStart<'_>) -> Result<(), Error> {
    xml_name(e.name().as_ref())?;
    let mut attrs = e.attributes();
    attrs.with_checks(false);
    for attr in attrs {
        let attr = attr.map_err(|_| Error::Protocol("invalid UPnP XML"))?;
        xml_name(attr.key.as_ref())?;
        decode_xml_raw(attr.value.as_ref(), true)?;
    }
    Ok(())
}

// The reference decoder searches the raw processing instruction for these
// fields and treats absent or malformed fields as empty.
fn xml_instruction_field<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut offset = 0;
    while offset < data.len() {
        let relative = data[offset..]
            .windows(key.len())
            .position(|part| part == key)?;
        let quote_at = offset + relative + key.len();
        let &quote = data.get(quote_at)?;
        offset = quote_at + 1;
        if quote == b'\'' || quote == b'"' {
            let end = data[offset..].iter().position(|&c| c == quote)?;
            return Some(&data[offset..offset + end]);
        }
    }
    None
}
fn xml_declaration(e: &quick_xml::events::BytesDecl<'_>) -> Result<(), Error> {
    let data: &[u8] = e.as_ref();
    if let Some(version) = xml_instruction_field(data, b"version=")
        && !version.is_empty()
        && version != b"1.0"
    {
        return Err(Error::Protocol("unsupported UPnP XML version"));
    }
    if let Some(encoding) = xml_instruction_field(data, b"encoding=")
        && !encoding.is_empty()
        && !encoding.eq_ignore_ascii_case(b"utf-8")
    {
        return Err(Error::Protocol("unsupported UPnP XML encoding"));
    }
    Ok(())
}
fn local_name(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&c| c == b':') {
        Some(index) if index > 0 && index + 1 < bytes.len() => &bytes[index + 1..],
        _ => bytes,
    }
}
#[derive(Default)]
struct XmlDevice {
    services: Vec<XmlService>,
    children: Vec<usize>,
}
#[derive(Default)]
struct XmlService {
    service_type: String,
    control: String,
}
#[derive(Clone, Copy)]
enum XmlNode {
    Root,
    Device(usize),
    DeviceList(usize),
    ServiceList(usize),
    Service(usize, usize),
    ServiceType(usize, usize),
    Control(usize, usize),
    Base,
    Other,
}
#[cfg(test)]
fn description(
    body: &[u8],
    location: &Url,
    location_target: &str,
    gateway: Ipv4Addr,
) -> Result<Device, Error> {
    description_with_auth(body, location, location_target, gateway, false)
}
fn description_with_auth(
    body: &[u8],
    location: &Url,
    location_target: &str,
    gateway: Ipv4Addr,
    location_empty_auth: bool,
) -> Result<Device, Error> {
    let mut reader = Reader::from_reader(body);
    reader.config_mut().expand_empty_elements = true;
    let mut nodes: Vec<XmlNode> = Vec::new();
    let max_nodes = body.len() / 3 + 1;
    let mut devices = vec![XmlDevice::default()];
    let mut base = String::new();
    let mut seen_root = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                xml_start(&e)?;
                if nodes.len() >= max_nodes {
                    return Err(Error::TooLarge);
                }
                let name = e.name();
                let name = local_name(name.as_ref());
                let node = match (nodes.last().copied(), name) {
                    (None, _) if !seen_root => {
                        seen_root = true;
                        XmlNode::Root
                    }
                    (Some(XmlNode::Root), b"URLBase") => {
                        base.clear();
                        XmlNode::Base
                    }
                    (Some(XmlNode::Root), b"device") => XmlNode::Device(0),
                    (Some(XmlNode::Device(parent)), b"deviceList") => XmlNode::DeviceList(parent),
                    (Some(XmlNode::DeviceList(parent)), b"device") => {
                        let index = devices.len();
                        devices.push(XmlDevice::default());
                        devices[parent].children.push(index);
                        XmlNode::Device(index)
                    }
                    (Some(XmlNode::Device(index)), b"serviceList") => XmlNode::ServiceList(index),
                    (Some(XmlNode::ServiceList(index)), b"service") => {
                        let service = devices[index].services.len();
                        devices[index].services.push(XmlService::default());
                        XmlNode::Service(index, service)
                    }
                    (Some(XmlNode::Service(index, service)), b"serviceType") => {
                        devices[index].services[service].service_type.clear();
                        XmlNode::ServiceType(index, service)
                    }
                    (Some(XmlNode::Service(index, service)), b"controlURL") => {
                        devices[index].services[service].control.clear();
                        XmlNode::Control(index, service)
                    }
                    _ => XmlNode::Other,
                };
                nodes.push(node);
            }
            Ok(Event::Text(e)) => {
                let text = xml_text(&e)?;
                match nodes.last() {
                    Some(XmlNode::Base) => base.push_str(&text),
                    Some(XmlNode::ServiceType(i, j)) => {
                        devices[*i].services[*j].service_type.push_str(&text)
                    }
                    Some(XmlNode::Control(i, j)) => {
                        devices[*i].services[*j].control.push_str(&text)
                    }
                    _ => {}
                }
            }
            Ok(Event::CData(e)) => {
                let text = e
                    .decode()
                    .map_err(|_| Error::Protocol("invalid UPnP XML"))?;
                if !valid_xml_characters(&text) {
                    return Err(Error::Protocol("invalid UPnP XML"));
                }
                let text = normalize_xml(&text);
                match nodes.last() {
                    Some(XmlNode::Base) => base.push_str(&text),
                    Some(XmlNode::ServiceType(i, j)) => {
                        devices[*i].services[*j].service_type.push_str(&text)
                    }
                    Some(XmlNode::Control(i, j)) => {
                        devices[*i].services[*j].control.push_str(&text)
                    }
                    _ => {}
                }
            }
            Ok(Event::Decl(e)) => xml_declaration(&e)?,
            Ok(Event::End(_)) => {
                if nodes.pop().is_none() {
                    return Err(Error::Protocol("invalid UPnP description"));
                }
                if nodes.is_empty() && seen_root {
                    break;
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return Err(Error::Protocol("invalid UPnP description")),
            _ => {}
        }
    }
    if !seen_root || !nodes.is_empty() {
        return Err(Error::Protocol("invalid UPnP description"));
    }
    let mut controls: [Option<String>; 3] = [None, None, None];
    let mut pending = vec![0usize];
    while let Some(i) = pending.pop() {
        for service in &devices[i].services {
            if let Some(index) = SERVICES.iter().position(|s| *s == service.service_type)
                && controls[index].is_none()
            {
                controls[index] = Some(service.control.clone());
            }
        }
        pending.extend(devices[i].children.iter().rev().copied());
    }
    let base = (!base.is_empty()).then_some(base);
    if let Some(raw) = base.as_deref()
        && (location.join(raw).is_err() || !valid_url_escapes(raw))
    {
        return Err(Error::Protocol("invalid UPnP base URL"));
    }
    for (i, control) in controls.into_iter().enumerate() {
        if let Some(control) = control {
            let absolute = control.contains("://") || control.starts_with("//");
            let base_url = match base.as_deref() {
                Some(raw) => parse_gateway_url(raw, gateway).or_else(|| Url::parse(raw).ok()),
                None => Some(location.clone()),
            };
            let url = if absolute {
                let raw = if control.starts_with("//") {
                    format!(
                        "{}:{control}",
                        base_url.as_ref().map_or("http", Url::scheme)
                    )
                } else {
                    control.clone()
                };
                parse_gateway_url(&raw, gateway)
            } else {
                if let Some(raw) = base.as_deref()
                    && parse_gateway_url(raw, gateway).is_none()
                {
                    return Err(Error::Protocol("UPnP control URL is not on gateway"));
                }
                base_url
                    .and_then(|url| url.join(&control).ok())
                    .filter(|url| on_gateway(url, gateway))
            }
            .ok_or(Error::Protocol("UPnP control URL is not on gateway"))?;
            let base_target = match base.as_deref() {
                Some(raw) if !absolute => request_target(raw),
                _ => Some(location_target.to_owned()),
            }
            .ok_or(Error::Protocol("invalid UPnP base URL"))?;
            let target = resolve_target(&base_target, &control)
                .ok_or(Error::Protocol("invalid UPnP control URL"))?;
            return Ok(Device {
                control: url,
                target,
                service: SERVICES[i],
                empty_auth: if absolute {
                    empty_auth(&control)
                } else {
                    base.as_deref().map_or(location_empty_auth, empty_auth)
                },
            });
        }
    }
    Err(Error::Protocol("UPnP device has no WAN connection service"))
}

fn value(body: &[u8], name: &[u8]) -> Option<String> {
    let mut reader = Reader::from_reader(body);
    let mut depth = 0usize;
    let mut found = false;
    let mut result = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                xml_start(&e).ok()?;
                if !found && local_name(e.name().as_ref()) == name {
                    found = true;
                    depth = 1;
                } else if found {
                    depth += 1;
                }
            }
            Ok(Event::Empty(e)) => {
                xml_start(&e).ok()?;
                if !found && local_name(e.name().as_ref()) == name {
                    return Some(String::new());
                }
            }
            Ok(Event::Text(e)) => {
                let text = xml_text(&e).ok()?;
                if found && depth == 1 {
                    result.push_str(&text);
                }
            }
            Ok(Event::CData(e)) => {
                let text = e.decode().ok()?;
                if !valid_xml_characters(&text) {
                    return None;
                }
                if found && depth == 1 {
                    result.push_str(&normalize_xml(&text));
                }
            }
            Ok(Event::Decl(e)) => xml_declaration(&e).ok()?,
            Ok(Event::End(_)) if found => {
                depth -= 1;
                if depth == 0 {
                    return Some(result.trim().to_owned());
                }
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

fn parse_status(line: &str) -> Option<u16> {
    let (version, rest) = line.trim_end_matches('\r').split_once(' ')?;
    let version = version.strip_prefix("HTTP/")?;
    let (major, minor) = version.split_once('.')?;
    if major.len() != 1
        || minor.len() != 1
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let code = rest.trim_start_matches(' ').split(' ').next()?;
    if code.len() != 3 {
        return None;
    }
    let parsed: i16 = code.parse().ok()?;
    u16::try_from(parsed).ok()
}

struct ResponseHeaders {
    status: u16,
    version: (u8, u8),
    fields: Vec<(String, String)>,
}

fn parse_response_headers(bytes: &[u8]) -> Result<ResponseHeaders, Error> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split_inclusive('\n');
    let line = lines
        .next()
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(Error::Protocol("invalid HTTP status"))?;
    let status = parse_status(line).ok_or(Error::Protocol("invalid HTTP status"))?;
    let version = line.as_bytes();
    let version = (version[5] - b'0', version[7] - b'0');
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in lines {
        let line = line
            .strip_suffix('\n')
            .ok_or(Error::Protocol("invalid HTTP headers"))?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            return Ok(ResponseHeaders {
                status,
                version,
                fields,
            });
        }
        if line.bytes().any(|b| (b < 32 && b != b'\t') || b == 127) {
            return Err(Error::Protocol("invalid HTTP headers"));
        }
        if line.starts_with([' ', '\t']) {
            let (_, value) = fields
                .last_mut()
                .ok_or(Error::Protocol("invalid HTTP headers"))?;
            value.push(' ');
            value.push_str(line.trim_matches([' ', '\t']));
            continue;
        }
        let (key, value) = line
            .split_once(':')
            .ok_or(Error::Protocol("invalid HTTP headers"))?;
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(Error::Protocol("invalid HTTP headers"));
        }
        fields.push((key.to_owned(), value.trim_matches([' ', '\t']).to_owned()));
    }
    Err(Error::Protocol("invalid HTTP headers"))
}

fn response_framing(headers: &ResponseHeaders) -> Result<(Option<usize>, bool, bool), Error> {
    let mut length = None;
    let mut length_text: Option<&str> = None;
    let mut transfer = None;
    let mut encoding = None;
    for (key, value) in &headers.fields {
        if key.eq_ignore_ascii_case("content-length") {
            let value = value.trim_matches([' ', '\t']);
            if length_text.is_some_and(|old| old != value) {
                return Err(Error::Protocol("conflicting HTTP lengths"));
            }
            length_text = Some(value);
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Protocol("invalid HTTP length"));
            }
            let parsed = value
                .parse::<i64>()
                .map_err(|_| Error::Protocol("invalid HTTP length"))?;
            length =
                Some(usize::try_from(parsed).map_err(|_| Error::Protocol("invalid HTTP length"))?);
        } else if key.eq_ignore_ascii_case("transfer-encoding") && headers.version >= (1, 1) {
            if transfer.is_some() || !value.eq_ignore_ascii_case("chunked") {
                return Err(Error::Protocol("unsupported HTTP transfer encoding"));
            }
            transfer = Some(true);
        } else if key.eq_ignore_ascii_case("content-encoding") && encoding.is_none() {
            encoding = Some(value.eq_ignore_ascii_case("gzip"));
        }
    }
    Ok((length, transfer.unwrap_or(false), encoding.unwrap_or(false)))
}
#[cfg(test)]
async fn read_headers(stream: &mut TcpStream) -> Result<Vec<u8>, Error> {
    read_headers_limited(stream, Config::default().max_http_headers).await
}
async fn read_headers_limited(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(limit.min(1024));
    let mut byte = [0; 1];
    while out.len() < limit {
        stream.read_exact(&mut byte).await?;
        out.push(byte[0]);
        if out.ends_with(b"\n\n") || out.ends_with(b"\n\r\n") {
            return Ok(out);
        }
    }
    Err(Error::TooLarge)
}
async fn read_line(stream: &mut TcpStream, limit: usize) -> Result<Vec<u8>, Error> {
    let mut line = Vec::with_capacity(limit.min(32));
    let mut byte = [0; 1];
    while line.len() < limit {
        stream.read_exact(&mut byte).await?;
        line.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(line);
        }
    }
    Err(Error::TooLarge)
}
struct BoundedBody {
    bytes: Vec<u8>,
    max: usize,
    too_large: Arc<AtomicBool>,
}
impl std::io::Write for BoundedBody {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.max.saturating_sub(self.bytes.len()) {
            self.too_large.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("body limit exceeded"));
        }
        let needed = self.bytes.len() + bytes.len();
        if needed > self.bytes.capacity() {
            let target = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.max);
            self.bytes
                .try_reserve_exact(target - self.bytes.len())
                .map_err(std::io::Error::other)?;
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
async fn transfer_body<W: std::io::Write>(
    stream: &mut TcpStream,
    content: Option<usize>,
    chunked: bool,
    max_plain: Option<usize>,
    writer: &mut W,
    cfg: &Config,
) -> Result<(), Error> {
    let mut buf = [0; 4096];
    let mut total = 0usize;
    if !chunked
        && let (Some(n), Some(limit)) = (content, max_plain)
        && n > limit
    {
        return Err(Error::TooLarge);
    }
    if chunked {
        let mut excess = 0usize;
        loop {
            let line = read_line(stream, cfg.max_http_chunk_line).await?;
            if !line.ends_with(b"\r\n") {
                return Err(Error::Protocol("invalid HTTP chunk"));
            }
            if line[..line.len() - 2].contains(&b'\r') || line[..line.len() - 2].contains(&b'\n') {
                return Err(Error::Protocol("invalid HTTP chunk"));
            }
            let text = std::str::from_utf8(&line[..line.len() - 2])
                .map_err(|_| Error::Protocol("invalid HTTP chunk"))?;
            let text = text.trim_end_matches([' ', '\t']);
            let size = text.split(';').next().unwrap_or("");
            if size.is_empty() || !size.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(Error::Protocol("invalid HTTP chunk"));
            }
            let mut remaining = usize::from_str_radix(size, 16)
                .map_err(|_| Error::Protocol("invalid HTTP chunk"))?;
            excess = excess
                .saturating_add(line.len())
                .saturating_sub(16usize.saturating_add(remaining.saturating_mul(2)));
            if excess > cfg.max_http_chunk_overhead {
                return Err(Error::Protocol("HTTP chunk overhead too large"));
            }
            if let Some(limit) = max_plain
                && remaining > limit.saturating_sub(total)
            {
                return Err(Error::TooLarge);
            }
            if remaining == 0 {
                let mut trailer = Vec::with_capacity(cfg.max_http_trailer);
                loop {
                    let remaining = cfg.max_http_trailer.saturating_sub(trailer.len());
                    if remaining == 0 {
                        return Err(Error::TooLarge);
                    }
                    let line = read_line(stream, remaining).await?;
                    if line.len() > cfg.max_http_trailer.saturating_sub(trailer.len()) {
                        return Err(Error::TooLarge);
                    }
                    trailer.extend_from_slice(&line);
                    if line == b"\r\n" || line == b"\n" {
                        break;
                    }
                }
                if trailer != b"\r\n" {
                    if !trailer.ends_with(b"\r\n\r\n") {
                        return Err(Error::Protocol("invalid HTTP trailers"));
                    }
                    let mut headers = Vec::with_capacity(cfg.max_http_trailer + 17);
                    headers.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
                    headers.extend_from_slice(&trailer);
                    parse_response_headers(&headers)?;
                }
                break;
            }
            while remaining > 0 {
                let capacity = remaining.min(buf.len());
                let n = stream.read(&mut buf[..capacity]).await?;
                if n == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                }
                writer.write_all(&buf[..n])?;
                remaining -= n;
                total += n;
            }
            let mut end = [0; 2];
            stream.read_exact(&mut end).await?;
            if end != *b"\r\n" {
                return Err(Error::Protocol("invalid HTTP chunk"));
            }
        }
    } else if let Some(mut remaining) = content {
        while remaining > 0 {
            let capacity = remaining.min(buf.len());
            let n = stream.read(&mut buf[..capacity]).await?;
            if n == 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            writer.write_all(&buf[..n])?;
            remaining -= n;
        }
    } else {
        loop {
            let capacity = max_plain.map_or(buf.len(), |limit| {
                limit.saturating_sub(total).saturating_add(1).min(buf.len())
            });
            let n = stream.read(&mut buf[..capacity]).await?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            total += n;
        }
    }
    Ok(())
}
async fn read_body(
    stream: &mut TcpStream,
    content: Option<usize>,
    chunked: bool,
    gzip: bool,
    limit: usize,
    cfg: &Config,
) -> Result<Vec<u8>, Error> {
    let too_large = Arc::new(AtomicBool::new(false));
    let sink = BoundedBody {
        bytes: Vec::new(),
        max: limit,
        too_large: too_large.clone(),
    };
    if gzip {
        let mut decoder = flate2::write::MultiGzDecoder::new(sink);
        let transfer = transfer_body(stream, content, chunked, None, &mut decoder, cfg).await;
        if too_large.load(Ordering::Relaxed) {
            return Err(Error::TooLarge);
        }
        transfer?;
        let result = decoder.finish();
        if too_large.load(Ordering::Relaxed) {
            return Err(Error::TooLarge);
        }
        Ok(result?.bytes)
    } else {
        let mut sink = sink;
        let transfer = transfer_body(stream, content, chunked, Some(limit), &mut sink, cfg).await;
        if too_large.load(Ordering::Relaxed) {
            return Err(Error::TooLarge);
        }
        transfer?;
        Ok(sink.bytes)
    }
}

#[cfg(test)]
async fn http(
    method: &str,
    url: &Url,
    action: Option<&str>,
    body: &[u8],
    cfg: &Config,
) -> Result<(u16, Vec<u8>), Error> {
    http_with_target(method, url, None, action, body, cfg, false).await
}
async fn http_with_target(
    method: &str,
    url: &Url,
    target: Option<&str>,
    action: Option<&str>,
    body: &[u8],
    cfg: &Config,
    empty_auth: bool,
) -> Result<(u16, Vec<u8>), Error> {
    cfg.validate()?;
    time::timeout(
        cfg.http_wait,
        http_inner(method, url, target, action, body, cfg, empty_auth),
    )
    .await
    .map_err(|_| Error::NoAnswer)?
}
async fn http_inner(
    method: &str,
    url: &Url,
    target: Option<&str>,
    action: Option<&str>,
    body: &[u8],
    cfg: &Config,
    empty_auth: bool,
) -> Result<(u16, Vec<u8>), Error> {
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip,
        Some(url::Host::Ipv6(ip)) => super::ipv4(IpAddr::V6(ip)).ok_or(Error::InvalidEndpoint)?,
        _ => return Err(Error::InvalidEndpoint),
    };
    let port = url.port_or_known_default().ok_or(Error::InvalidEndpoint)?;
    let mut stream = TcpStream::connect((ip, port)).await?;
    let mut path = url.path().to_owned();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let extra = action
        .map(|a| {
            format!(
                "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}\"\r\n",
                a
            )
        })
        .unwrap_or_default();
    let auth = if empty_auth || !url.username().is_empty() || url.password().is_some() {
        let user = url.username();
        let pass = url.password().unwrap_or("");
        let mut credentials =
            Vec::with_capacity(user.len().saturating_add(pass.len()).saturating_add(1));
        credentials.extend(percent_decode_str(user));
        credentials.push(b':');
        credentials.extend(percent_decode_str(pass));
        format!("Authorization: Basic {}\r\n", STANDARD.encode(credentials))
    } else {
        String::new()
    };
    let host = url.host_str().ok_or(Error::InvalidEndpoint)?;
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    // Match the reference HTTP client's empty GET and POST framing.
    let length = if method == "POST" || !body.is_empty() {
        format!("Content-Length: {}\r\n", body.len())
    } else {
        String::new()
    };
    let path = target.unwrap_or(&path);
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Go-http-client/1.1\r\n{length}{auth}{extra}Accept-Encoding: gzip\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.write_all(body).await?;
    let mut header_bytes = 0usize;
    loop {
        let remaining = cfg.max_http_headers.saturating_sub(header_bytes);
        if remaining == 0 {
            return Err(Error::TooLarge);
        }
        let headers = read_headers_limited(&mut stream, remaining).await?;
        header_bytes = header_bytes.saturating_add(headers.len());
        if header_bytes > cfg.max_http_headers {
            return Err(Error::TooLarge);
        }
        let headers = parse_response_headers(&headers)?;
        let status = headers.status;
        let (length, chunked, gzip) = response_framing(&headers)?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let body = if status == 101 || status == 204 || status == 304 {
            Vec::new()
        } else {
            read_body(&mut stream, length, chunked, gzip, cfg.max_body, cfg).await?
        };
        return Ok((status, body));
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
async fn soap(
    device: &Device,
    action: &str,
    args: &[(&str, String)],
    cfg: &Config,
) -> Result<Vec<u8>, Error> {
    let mut body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{}\">",
        escape(device.service)
    );
    for (name, val) in args {
        body.push_str(&format!("<{name}>{}</{name}>", escape(val)));
    }
    body.push_str(&format!("</u:{action}></s:Body></s:Envelope>"));
    let (status, response) = http_with_target(
        "POST",
        &device.control,
        Some(&device.target),
        Some(&format!("{}#{action}", device.service)),
        body.as_bytes(),
        cfg,
        device.empty_auth,
    )
    .await?;
    if status != 200 {
        if let Some(code) = value(&response, b"errorCode").and_then(|s| s.parse().ok()) {
            return Err(Error::Router(code));
        }
        return Err(Error::Protocol("UPnP HTTP status"));
    }
    Ok(response)
}
fn args(local: SocketAddrV4, life: u32) -> Vec<(&'static str, String)> {
    let port = local.port().to_string();
    vec![
        ("NewRemoteHost", String::new()),
        ("NewExternalPort", port.clone()),
        ("NewProtocol", "UDP".into()),
        ("NewInternalPort", port),
        ("NewInternalClient", local.ip().to_string()),
        ("NewEnabled", "1".into()),
        ("NewPortMappingDescription", "keywire".into()),
        ("NewLeaseDuration", life.to_string()),
    ]
}

fn external_address(body: &[u8]) -> Option<(IpAddr, Option<String>)> {
    let raw = value(body, b"NewExternalIPAddress")?;
    let (ip, zone) = match raw.split_once('%') {
        Some((ip, zone)) if !zone.is_empty() => {
            let ip = ip.parse::<std::net::Ipv6Addr>().ok()?.to_canonical();
            let zone = matches!(ip, IpAddr::V6(_)).then(|| zone.to_owned());
            (ip, zone)
        }
        Some(_) => return None,
        None => (raw.parse::<IpAddr>().ok()?.to_canonical(), None),
    };
    Some((ip, zone))
}
pub(super) async fn map(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    life: u32,
    cfg: &Config,
) -> Result<Mapping, Error> {
    let device = discover(gateway, *local.ip(), cfg).await?;
    let body = soap(&device, "GetExternalIPAddress", &[], cfg).await?;
    let (ip, zone) =
        external_address(&body).ok_or(Error::Protocol("invalid UPnP external address"))?;
    if !super::ipv4(ip).is_some_and(reachable) {
        return Err(Error::DoubleNat(Box::new(Mapping {
            external: SocketAddr::new(ip, 0),
            external_zone: zone,
            protocol: Protocol::Upnp,
            expires: None,
            upnp: None,
        })));
    }
    let mut port = None;
    if device.service == SERVICES[0] {
        match soap(&device, "AddAnyPortMapping", &args(local, life), cfg).await {
            Ok(b) => {
                let p = value(&b, b"NewReservedPort")
                    .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|p| *p != 0)
                    .ok_or(Error::Protocol("UPnP reserved no port"))?;
                port = Some(p);
            }
            Err(Error::Router(401 | 602)) => {}
            Err(e) => return Err(e),
        }
    }
    if port.is_none() {
        match soap(&device, "AddPortMapping", &args(local, life), cfg).await {
            Err(Error::Router(725)) => {
                soap(&device, "AddPortMapping", &args(local, 0), cfg).await?;
            }
            result => {
                result?;
            }
        }
        port = Some(local.port());
    }
    Ok(Mapping {
        external: SocketAddr::new(ip, port.unwrap_or(local.port())),
        external_zone: None,
        protocol: Protocol::Upnp,
        expires: Some(expiration(life)?),
        upnp: Some(device),
    })
}
pub(super) async fn unmap(mapping: &Mapping, cfg: &Config) -> Result<(), Error> {
    let device = mapping
        .upnp
        .as_ref()
        .ok_or(Error::Protocol("UPnP mapping has no device"))?;
    soap(
        device,
        "DeletePortMapping",
        &[
            ("NewRemoteHost", String::new()),
            ("NewExternalPort", mapping.external.port().to_string()),
            ("NewProtocol", "UDP".into()),
        ],
        cfg,
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn empty_user_info_sends_basic_auth_and_survives_relative_control_urls()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await?;
                let headers = read_headers(&mut stream)
                    .await
                    .map_err(std::io::Error::other)?;
                let headers = String::from_utf8(headers).map_err(std::io::Error::other)?;
                assert!(
                    headers.contains("Authorization: Basic Og==\r\n"),
                    "{headers}"
                );
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await?;
            }
            Ok::<_, std::io::Error>(())
        });
        let raw = format!("http://@127.0.0.1:{port}/description");
        let packet = format!("HTTP/1.1 200 OK\r\nLocation: {raw}\r\n\r\n");
        let (url, target, auth) =
            ssdp_location(packet.as_bytes(), Ipv4Addr::LOCALHOST).ok_or("invalid URL")?;
        http_with_target(
            "GET",
            &url,
            Some(&target),
            None,
            &[],
            &Config::default(),
            auth,
        )
        .await?;
        let body = format!(
            "<root><device><serviceList><service><serviceType>{}</serviceType><controlURL>/control</controlURL></service></serviceList></device></root>",
            SERVICES[0]
        );
        let device =
            description_with_auth(body.as_bytes(), &url, &target, Ipv4Addr::LOCALHOST, auth)?;
        soap(&device, "GetExternalIPAddress", &[], &Config::default()).await?;
        server.await??;
        Ok(())
    }
    #[test]
    fn control_url_empty_credentials_follow_reference_resolution()
    -> Result<(), Box<dyn std::error::Error>> {
        let location = Url::parse("http://127.0.0.1/desc")?;
        for (base, control, inherited, expected) in [
            ("", "/control", true, true),
            ("http://@127.0.0.1/base", "/control", false, true),
            ("http://127.0.0.1/base", "/control", true, false),
            ("", "http://@127.0.0.1/control", false, true),
            ("", "http://127.0.0.1/control", true, false),
        ] {
            let body = format!(
                "<root><URLBase>{base}</URLBase><device><serviceList><service><serviceType>{}</serviceType><controlURL>{control}</controlURL></service></serviceList></device></root>",
                SERVICES[0]
            );
            let device = description_with_auth(
                body.as_bytes(),
                &location,
                "/desc",
                Ipv4Addr::LOCALHOST,
                inherited,
            )?;
            assert_eq!(
                device.empty_auth, expected,
                "base {base:?}, control {control:?}"
            );
        }
        Ok(())
    }
    #[test]
    fn body_capacity_never_exceeds_the_configured_limit() -> Result<(), std::io::Error> {
        use std::io::Write;
        let too_large = Arc::new(AtomicBool::new(false));
        let mut body = BoundedBody {
            bytes: Vec::new(),
            max: 17,
            too_large: too_large.clone(),
        };
        body.write_all(&[0; 16])?;
        body.write_all(&[1])?;
        assert_eq!(body.bytes.len(), 17);
        assert!(body.bytes.capacity() <= 17);
        assert!(body.write_all(&[2]).is_err());
        assert!(too_large.load(Ordering::Relaxed));
        Ok(())
    }
    use std::time::Duration;

    #[tokio::test]
    async fn configurable_http_header_and_chunk_limits_are_enforced()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        let header = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for (limit, succeeds) in [(header.len() - 1, false), (header.len(), true)] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let _ = read_headers(&mut stream).await;
                stream.write_all(header).await?;
                Ok::<_, std::io::Error>(())
            });
            let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
            let cfg = Config {
                max_http_headers: limit,
                ..Config::default()
            };
            let result = http("GET", &url, None, &[], &cfg).await;
            if succeeds {
                assert_eq!(result?.1, b"");
            } else {
                assert!(matches!(result, Err(Error::TooLarge)));
            }
            server.await??;
        }
        for (line_limit, trailer_limit, succeeds) in [(2, 8, false), (3, 7, false), (3, 8, true)] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let _ = read_headers(&mut stream).await;
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX: a\r\n\r\n").await;
                Ok::<_, std::io::Error>(())
            });
            let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
            let cfg = Config {
                max_http_chunk_line: line_limit,
                max_http_trailer: trailer_limit,
                ..Config::default()
            };
            let result = http("GET", &url, None, &[], &cfg).await;
            if succeeds {
                assert_eq!(result?.1, b"x");
            } else {
                assert!(result.is_err());
            }
            server.await??;
        }
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let _ = read_headers(&mut stream).await;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;abcdefghijklmnopqrst\r\nx\r\n0\r\n\r\n").await;
            Ok::<_, std::io::Error>(())
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
        let cfg = Config {
            max_http_chunk_overhead: 0,
            ..Config::default()
        };
        assert!(matches!(
            http("GET", &url, None, &[], &cfg).await,
            Err(Error::Protocol("HTTP chunk overhead too large"))
        ));
        server.await??;
        Ok(())
    }

    #[test]
    fn response_headers_follow_go_validation_and_folding() -> Result<(), Error> {
        let headers = parse_response_headers(b"HTTP/1.1 200 OK\r\nX-Test: first\r\n\tsecond\r\nContent-Length: 03\r\nContent-Length: 03\r\n\r\n")?;
        assert_eq!(headers.fields[0].1, "first second");
        assert_eq!(response_framing(&headers)?.0, Some(3));
        for raw in [
            b"HTTP/1.1 200 OK\r\nBroken\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nBad Header: x\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nX: \x01\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\n\tcontinued\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nX: incomplete\r\n".as_slice(),
        ] {
            assert!(parse_response_headers(raw).is_err());
        }
        let old =
            parse_response_headers(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: identity\r\n\r\n")?;
        assert!(!response_framing(&old)?.1);
        assert_eq!(parse_status("HTTP/10.1 200 OK"), None);
        assert_eq!(parse_status("HTTP/1.1 +99"), Some(99));
        Ok(())
    }

    #[test]
    fn xml_entity_and_line_endings_match_go() -> Result<(), Error> {
        assert_eq!(
            decode_xml_raw(b"a\r\nb\rc\td&#13;e&#xD800;", false)?,
            "a\nb\nc\td\re\u{fffd}"
        );
        assert_eq!(decode_xml_raw(b"]]&gt;", false)?, "]]>");
        assert!(decode_xml_raw(b"]]>", false).is_err());
        assert!(decode_xml_raw(b"a<b", true).is_err());
        assert_eq!(decode_xml_raw(b"a&lt;b", true)?, "a<b");
        assert!(decode_xml_raw(b"&#x110000;", false).is_err());
        Ok(())
    }

    #[test]
    fn ssdp_rejects_invalid_http_framing() {
        let gateway = Ipv4Addr::LOCALHOST;
        for header in [
            "Content-Length: -1\r\n",
            "Content-Length: 1\r\nContent-Length: 01\r\n",
            "Transfer-Encoding: identity\r\n",
        ] {
            let packet =
                format!("HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1/desc\r\n{header}\r\n");
            assert!(ssdp_location(packet.as_bytes(), gateway).is_none());
        }
    }

    #[tokio::test]
    async fn http_rejects_invalid_reference_framing() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        for header in [
            "Content-Length: +1\r\n",
            "Content-Length: -0\r\n",
            "Content-Length: 01\r\nContent-Length: 1\r\n",
            "Content-Length: 9223372036854775808\r\n",
            "Transfer-Encoding: identity\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let _ = read_headers(&mut stream).await;
                stream
                    .write_all(format!("HTTP/1.1 200 OK\r\n{header}\r\n").as_bytes())
                    .await?;
                Ok::<_, std::io::Error>(())
            });
            let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
            assert!(
                matches!(
                    http("GET", &url, None, &[], &Config::default()).await,
                    Err(Error::Protocol(_))
                ),
                "{header}"
            );
            server.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn soap_preserves_signed_fault_codes() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        for (code, expected) in [
            ("-17", Some(-17)),
            ("+725", Some(725)),
            ("99999999999999999999999999", None),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let _ = read_headers(&mut stream).await;
                let body = format!("<error><errorCode>{code}</errorCode></error>");
                stream
                    .write_all(
                        format!(
                            "HTTP/1.1 500 Error\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                Ok::<_, std::io::Error>(())
            });
            let device = Device {
                control: Url::parse(&format!("http://127.0.0.1:{port}/control"))?,
                target: "/control".to_owned(),
                service: SERVICES[0],
                empty_auth: false,
            };
            let result = soap(&device, "GetExternalIPAddress", &[], &Config::default()).await;
            match expected {
                Some(code) => {
                    assert!(matches!(result, Err(Error::Router(actual)) if actual == code))
                }
                None => assert!(matches!(result, Err(Error::Protocol(_)))),
            }
            server.await??;
        }
        Ok(())
    }

    #[test]
    fn control_targets_match_go_escaped_path_resolution() {
        for (base, reference, expected) in [
            ("/a/%2e/desc?x=1", "../control", "/a/control"),
            ("/a/%2e/desc?x=1", "%2e/../control", "/a/%2e/control"),
            ("/a/%2e/desc?x=1", "", "/a/%2e/desc?x=1"),
            ("/a/desc", "http://127.0.0.1/a/%2e/../ctl", "/a/ctl"),
            ("/a/desc", "../a//x/./", "/a//x/"),
        ] {
            assert_eq!(resolve_target(base, reference).as_deref(), Some(expected));
        }
        assert!(resolve_target("/desc", "/bad%+1").is_none());
        assert!(resolve_target("/desc", "/bad\nInjected: header").is_none());
    }

    #[tokio::test]
    async fn soap_uses_escaped_control_target() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let headers = read_headers(&mut stream)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            assert!(headers.starts_with(b"POST /a/%2e/control HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
            Ok::<_, std::io::Error>(())
        });
        let location = Url::parse(&format!("http://127.0.0.1:{port}/a/desc"))?;
        let body = format!(
            "<root><device><serviceList><service><serviceType>{}</serviceType><controlURL>%2e/control</controlURL></service></serviceList></device></root>",
            SERVICES[0]
        );
        let device = description(body.as_bytes(), &location, "/a/desc", Ipv4Addr::LOCALHOST)?;
        soap(&device, "GetExternalIPAddress", &[], &Config::default()).await?;
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn description_request_preserves_dot_segments_and_escaped_path()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let headers = read_headers(&mut stream)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            assert!(headers.starts_with(b"GET /a/../%2e/device?q=1 HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await?;
            Ok::<_, std::io::Error>(())
        });
        let packet = format!(
            "HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1:{port}/a/../%2e/device?q=1\r\n\r\n"
        );
        let (url, target, auth) =
            ssdp_location(packet.as_bytes(), Ipv4Addr::LOCALHOST).ok_or("missing location")?;
        assert_eq!(
            http_with_target(
                "GET",
                &url,
                Some(&target),
                None,
                &[],
                &Config::default(),
                auth
            )
            .await?
            .0,
            200
        );
        server.await??;
        Ok(())
    }

    #[test]
    fn description_target_encodes_paths_and_rejects_invalid_escapes() {
        assert_eq!(
            request_target("http://127.0.0.1/a b?x=%zz#part").as_deref(),
            Some("/a%20b?x=%zz")
        );
        assert_eq!(request_target("http://127.0.0.1?").as_deref(), Some("/?"));
        assert!(request_target("http://127.0.0.1/%zz").is_none());
    }

    #[test]
    fn ssdp_requires_complete_valid_headers_and_uses_first_location() {
        let gateway = Ipv4Addr::LOCALHOST;
        let prefix = "HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1/device\r\n";
        assert!(ssdp_location(format!("{prefix}\r\n").as_bytes(), gateway).is_some());
        for suffix in [
            "",
            "Broken\r\n\r\n",
            "Bad Header: x\r\n\r\n",
            "Bad: \u{1}\r\n\r\n",
        ] {
            assert!(ssdp_location(format!("{prefix}{suffix}").as_bytes(), gateway).is_none());
        }
        let duplicate = b"HTTP/1.1 200 OK\r\nLocation: http://127.0.0.2/\r\nLocation: http://127.0.0.1/\r\n\r\n";
        assert!(ssdp_location(duplicate, gateway).is_none());
    }

    #[tokio::test]
    async fn http_uses_reference_request_framing() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        for (method, body) in [("GET", b"".as_slice()), ("POST", b"abc".as_slice())] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let headers = read_headers(&mut stream)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                let headers = String::from_utf8_lossy(&headers);
                assert!(headers.starts_with(&format!("{method} /device HTTP/1.1\r\n")));
                assert!(headers.contains("User-Agent: Go-http-client/1.1\r\n"));
                assert_eq!(headers.contains("Content-Length:"), method == "POST");
                if method == "POST" {
                    assert!(headers.contains("Content-Length: 3\r\n"));
                }
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await?;
                Ok::<_, std::io::Error>(())
            });
            let url = Url::parse(&format!("http://127.0.0.1:{port}/device"))?;
            assert_eq!(
                http(method, &url, None, body, &Config::default()).await?.0,
                200
            );
            server.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn http_accepts_interim_responses_chunking_and_basic_auth()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let headers = read_headers(&mut stream)
                .await
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let headers = String::from_utf8_lossy(&headers);
            if !headers.contains("Authorization: Basic dXNlcjpwYXNz") {
                return Err(std::io::Error::other("missing authorization"));
            }
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ntest\r\n0\r\n\r\n").await?;
            Ok::<_, std::io::Error>(())
        });
        let url = Url::parse(&format!("http://user:pass@127.0.0.1:{port}/"))?;
        let (status, body) = http("GET", &url, None, &[], &Config::default()).await?;
        assert_eq!(status, 200);
        assert_eq!(body, b"test");
        server.await??;
        Ok(())
    }
    #[tokio::test]
    async fn http_streams_multimember_gzip_and_bounds_decompressed_body()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::Write;
        use tokio::net::TcpListener;
        let mut encoded = Vec::new();
        for part in [b"abc".as_slice(), b"def".as_slice()] {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(part)?;
            encoded.extend_from_slice(&encoder.finish()?);
        }
        for limit in [6, 5] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let body = encoded.clone();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let headers = read_headers(&mut stream)
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                if !String::from_utf8_lossy(&headers).contains("Accept-Encoding: gzip") {
                    return Err(std::io::Error::other("missing gzip offer"));
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await?;
                stream.write_all(&body).await?;
                Ok::<_, std::io::Error>(())
            });
            let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
            let config = Config {
                max_body: limit,
                ..Config::default()
            };
            let result = http("GET", &url, None, &[], &config).await;
            if limit == 6 {
                assert_eq!(result?.1, b"abcdef");
            } else {
                assert!(matches!(result, Err(Error::TooLarge)));
            }
            server.await??;
        }
        Ok(())
    }
    #[tokio::test]
    async fn http_rejects_length_before_reading_body() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            let _ = read_headers(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n")
                .await?;
            tokio::time::sleep(Duration::from_secs(1)).await;
            Ok::<_, std::io::Error>(())
        });
        let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            http("GET", &url, None, &[], &Config::default()),
        )
        .await?;
        assert!(matches!(result, Err(Error::TooLarge)));
        server.abort();
        Ok(())
    }
    #[tokio::test]
    async fn http_rejects_malformed_and_excessive_chunks() -> Result<(), Box<dyn std::error::Error>>
    {
        use tokio::net::TcpListener;
        let cases = [
            b"+1\r\nx\r\n0\r\n\r\n".to_vec(),
            b" 1\r\nx\r\n0\r\n\r\n".to_vec(),
            b"1\nx\r\n0\r\n\r\n".to_vec(),
            b"0\r\ninvalid trailer\r\n\r\n".to_vec(),
            b"0\r\nX-Test: \x01\r\n\r\n".to_vec(),
            b"0\r\n\n".to_vec(),
            format!("0\r\nX-Test: {}\r\n\r\n", "x".repeat(4096)).into_bytes(),
            format!("1;{}\r\nx\r\n0\r\n\r\n", "x".repeat(4095)).into_bytes(),
            format!(
                "{}0\r\n\r\n",
                format!("1;{}\r\nx\r\n", "x".repeat(3000)).repeat(6)
            )
            .into_bytes(),
        ];
        for body in cases {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let port = listener.local_addr()?.port();
            let task = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await?;
                let _ = read_headers(&mut stream).await;
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    .await?;
                let _ = stream.write_all(&body).await;
                Ok::<_, std::io::Error>(())
            });
            let url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
            assert!(
                http("GET", &url, None, &[], &Config::default())
                    .await
                    .is_err()
            );
            task.await??;
        }
        Ok(())
    }
    #[test]
    fn status_parser_checks_protocol_and_three_digit_code() {
        assert_eq!(parse_status("HTTP/1.1 200 OK"), Some(200));
        assert_eq!(parse_status("HTTP/1.0 404"), Some(404));
        assert_eq!(parse_status("not-http 200 OK"), None);
        assert_eq!(parse_status("HTTP/1.1 20 OK"), None);
        assert_eq!(parse_status("HTTP/1.x 200 OK"), None);
    }
    #[test]
    fn gateway_url_checks_the_original_host() {
        let gateway = Ipv4Addr::LOCALHOST;
        assert!(parse_gateway_url("http://user:pass@127.0.0.1/", gateway).is_some());
        assert!(parse_gateway_url("http://[::ffff:127.0.0.1]/", gateway).is_some());
        assert!(parse_gateway_url("http://127.1/", gateway).is_none());
        assert!(parse_gateway_url("http://2130706433/", gateway).is_none());
        assert!(parse_gateway_url("http://127.0.0.2/", gateway).is_none());
        assert!(parse_gateway_url("http://127.0.0.1/\tpath", gateway).is_none());
        assert!(parse_gateway_url("http://127.0.0.1/desc#%zz", gateway).is_none());
        assert!(parse_gateway_url("http://127.0.0.1/desc?x=%zz", gateway).is_some());
        assert!(valid_url_escapes("x:%zz"));
        assert!(resolve_target("/desc", "/control#%zz").is_none());
    }
    #[test]
    fn description_checks_structure_xml_and_parent_priority() -> Result<(), Error> {
        let location = Url::parse("http://127.0.0.1/desc").map_err(|_| Error::InvalidEndpoint)?;
        let bad = br#"<root><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/fake</controlURL></service></root>"#;
        assert!(description(bad, &location, "/desc", Ipv4Addr::LOCALHOST).is_err());
        for invalid in [
            br#"<root bad="&unknown;"/>"#.as_slice(),
            br#"<root bad/>"#.as_slice(),
            br#"<root bad="&#0;"/>"#.as_slice(),
            b"<root>\x01</root>".as_slice(),
            br#"<root><ignored bad="&unknown;"/></root>"#.as_slice(),
        ] {
            assert!(description(invalid, &location, "/desc", Ipv4Addr::LOCALHOST).is_err());
        }
        let service = "<device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/control</controlURL></service></serviceList></device>";
        assert!(
            description(
                format!("<root>{service}</root>").as_bytes(),
                &location,
                "/desc",
                Ipv4Addr::LOCALHOST
            )
            .is_ok()
        );
        for declaration in [
            "<?xml encoding=\"UTF-8\"?>",
            "<?xml version=\"1.0\" encoding=\"uTf-8\"?>",
            "<?xml version=\"1.0\" encoding=\"\"?>",
            "<?xml version=\"1.0\" encoding = \"unsupported\"?>",
        ] {
            assert!(
                description(
                    format!("{declaration}<root>{service}</root>").as_bytes(),
                    &location,
                    "/desc",
                    Ipv4Addr::LOCALHOST
                )
                .is_ok(),
                "{declaration}"
            );
        }
        for declaration in [
            "<?xml version=\"1.1\"?>",
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>",
            "<?xml encoding=\"utf8\"?>",
        ] {
            assert!(
                description(
                    format!("{declaration}<root>{service}</root>").as_bytes(),
                    &location,
                    "/desc",
                    Ipv4Addr::LOCALHOST
                )
                .is_err(),
                "{declaration}"
            );
        }
        assert!(
            value(
                b"<?xml encoding=\"utf8\"?><root><errorCode>725</errorCode></root>",
                b"errorCode"
            )
            .is_none()
        );
        assert!(
            description(
                format!("<root>{service}</root><broken").as_bytes(),
                &location,
                "/desc",
                Ipv4Addr::LOCALHOST
            )
            .is_ok()
        );
        for malformed in [
            "<ignored bad=\"&unknown;\"/>",
            "<ignored bad/>",
            "<ignored bad=\"&#0;\"/>",
            "<ignored>\u{1}</ignored>",
            "<ignored 1bad=\"x\"/>",
            "<1bad/>",
            "<a::b/>",
        ] {
            assert!(
                description(
                    format!("<root>{malformed}{service}</root>").as_bytes(),
                    &location,
                    "/desc",
                    Ipv4Addr::LOCALHOST
                )
                .is_err()
            );
        }
        assert!(
            value(
                br#"<root bad="&unknown;"><errorCode>725</errorCode></root>"#,
                b"errorCode"
            )
            .is_none()
        );
        assert!(value(b"<root>\x01<errorCode>725</errorCode></root>", b"errorCode").is_none());
        assert!(value(b"<root><:errorCode>725</:errorCode></root>", b"errorCode").is_none());
        assert_eq!(
            value(
                br#"<root a="x" a="y"><errorCode>725</errorCode></root>"#,
                b"errorCode"
            )
            .as_deref(),
            Some("725")
        );
        let bad_base = br#"<root><URLBase>http://127.0.0.1/%zz</URLBase><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>http://127.0.0.1/control</controlURL></service></serviceList></device></root>"#;
        assert!(description(bad_base, &location, "/desc", Ipv4Addr::LOCALHOST).is_err());
        assert!(description(b"<root><device>", &location, "/desc", Ipv4Addr::LOCALHOST).is_err());
        let nested = br#"<root><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/child</controlURL></service></serviceList></device></deviceList><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/parent</controlURL></service></serviceList></device></root>"#;
        assert_eq!(
            description(nested, &location, "/desc", Ipv4Addr::LOCALHOST)?
                .control
                .path(),
            "/parent"
        );
        Ok(())
    }
    #[test]
    fn xml_value_collects_split_text_and_cdata() {
        assert_eq!(
            value(b"<x> a&amp;<![CDATA[b]]> c </x>", b"x").as_deref(),
            Some("a&b c")
        );
    }
    #[test]
    fn description_prioritizes_services_and_refuses_remote_control() -> Result<(), Error> {
        let location =
            Url::parse("http://127.0.0.1:123/desc").map_err(|_| Error::InvalidEndpoint)?;
        let body = br#"<root><device><serviceList>
          <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/v1</controlURL></service>
          <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>/v2</controlURL></service>
        </serviceList></device></root>"#;
        let device = description(body, &location, "/desc", Ipv4Addr::LOCALHOST)?;
        assert_eq!(device.service, SERVICES[0]);
        assert_eq!(device.control.path(), "/v2");
        let remote = br#"<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>http://192.0.2.1/ctl</controlURL></service></serviceList></device></root>"#;
        assert!(description(remote, &location, "/desc", Ipv4Addr::LOCALHOST).is_err());
        Ok(())
    }
    #[test]
    fn xml_values_decode_entities_and_reject_malformed() {
        assert_eq!(
            value(b"<a><x>  a&amp;b </x></a>", b"x").as_deref(),
            Some("a&b")
        );
        assert_eq!(value(b"<a><x>&invalid;</x></a>", b"x"), None);
    }
}
