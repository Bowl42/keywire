//! Bounded HTTP and WebSocket hosting for the relay.
//!
//! Optional discovery endpoints are the host's concern.

mod discovery_handler;

pub use discovery_handler::{DiscoveryHandler, DiscoveryRequest};

use crate::{
    discovery,
    identity::NetworkId,
    relay::{
        discovery::Directory,
        server::{self, Relay},
        websocket::RelayPath,
    },
    urls,
};
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpListener,
    sync::Semaphore,
    task::JoinSet,
};

/// Maximum HTTP request header size, matching the standard Go HTTP default.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 1 << 20;
/// Maximum simultaneously accepted HTTP connections by default.
pub const DEFAULT_MAX_CONNECTIONS: usize = 2048;

/// Limits and Network admission for the HTTP host.
#[derive(Debug, Clone)]
pub struct Config {
    /// Networks served, or an empty list to serve all Networks.
    pub networks: Vec<NetworkId>,
    /// Maximum concurrent connections, including live sessions.
    pub max_connections: usize,
    /// Maximum bytes read while parsing HTTP headers.
    pub max_header_bytes: usize,
    /// Maximum time to read and upgrade the request.
    pub header_timeout: Duration,
    /// Discovery directory, when endpoints and client-address resolution are enabled.
    pub discovery: Option<Arc<Directory>>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            networks: Vec::new(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            header_timeout: Duration::from_secs(10),
            discovery: None,
        }
    }
}

/// An HTTP host configuration or listener error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A configured bound is invalid.
    #[error("invalid relay HTTP configuration")]
    Config,
    /// A parsed discovery request exceeds a handler bound.
    #[error("invalid discovery HTTP request")]
    Request,
    /// The listener failed.
    #[error("relay HTTP listener: {0}")]
    Io(#[from] io::Error),
}

/// A bounded HTTP host for a relay.
#[derive(Debug, Clone)]
pub struct Host {
    relay: Relay,
    config: Arc<Config>,
    connections: Arc<Semaphore>,
    discovery_prefix: Arc<str>,
}
impl Host {
    /// Construct a host with fixed limits and a Network allowlist.
    pub fn new(relay: Relay, config: Config) -> Result<Self, Error> {
        if config.max_connections == 0
            || config.max_connections > Semaphore::MAX_PERMITS
            || config.max_header_bytes < 1024
            || config.max_header_bytes > 16 * 1024 * 1024
            || config.header_timeout.is_zero()
            || tokio::time::Instant::now()
                .checked_add(config.header_timeout)
                .is_none()
        {
            return Err(Error::Config);
        }
        let connections = Arc::new(Semaphore::new(config.max_connections));
        Ok(Self {
            relay,
            config: Arc::new(config),
            connections,
            discovery_prefix: Arc::from(""),
        })
    }
    /// Mount discovery beneath a path prefix, such as `/discovery`.
    ///
    /// An empty prefix restores the default root endpoints. The prefix must
    /// start with `/`, have no trailing slash, and be at most 256 bytes.
    pub fn with_discovery_prefix(mut self, prefix: &str) -> Result<Self, Error> {
        if !discovery_handler::valid_prefix(prefix) {
            return Err(Error::Config);
        }
        self.discovery_prefix = Arc::from(prefix);
        Ok(self)
    }
    /// Serve a bound TCP listener until the relay closes or the listener fails.
    ///
    /// Closing the relay also interrupts pending handshakes and active sessions.
    pub async fn serve(&self, listener: TcpListener) -> Result<(), Error> {
        let mut closed = self.relay.shutdown();
        let mut tasks = JoinSet::new();
        loop {
            if *closed.borrow() {
                break;
            }
            let permit = tokio::select! {
                _ = closed.changed() => break,
                permit = self.connections.clone().acquire_owned() => match permit { Ok(p) => p, Err(_) => break },
            };
            let accepted = tokio::select! {
                _ = closed.changed() => break,
                result = listener.accept() => result?,
            };
            let host = self.clone();
            tasks.spawn(async move {
                let _permit = permit;
                host.connection(accepted.0, accepted.1.ip()).await;
            });
            while tasks.try_join_next().is_some() {}
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
    /// Serve one HTTP connection supplied by the caller.
    ///
    /// The host's connection limit applies to these connections as well as
    /// listener-managed connections. A closed relay answers requests with a
    /// service-unavailable response.
    pub async fn serve_connection<S>(&self, mut stream: S, peer: IpAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(_permit) = self.connections.clone().try_acquire_owned() else {
            let _ = tokio::time::timeout(
                self.config.header_timeout,
                response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "busy\n",
                    "text/plain; charset=utf-8",
                    false,
                ),
            )
            .await;
            return;
        };
        self.connection(stream, peer).await;
    }

    /// Serve TLS connections on a bound listener until the relay closes.
    pub async fn serve_tls(
        &self,
        listener: TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> Result<(), Error> {
        let mut closed = self.relay.shutdown();
        let mut tasks = JoinSet::new();
        loop {
            if *closed.borrow() {
                break;
            }
            let permit = tokio::select! {
                _ = closed.changed() => break,
                permit = self.connections.clone().acquire_owned() => match permit { Ok(p) => p, Err(_) => break },
            };
            let accepted = tokio::select! {
                _ = closed.changed() => break,
                result = listener.accept() => result?,
            };
            let host = self.clone();
            let acceptor = acceptor.clone();
            tasks.spawn(async move {
                let _permit = permit;
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(host.config.header_timeout, acceptor.accept(accepted.0))
                        .await
                {
                    host.connection(stream, accepted.1.ip()).await;
                }
            });
            while tasks.try_join_next().is_some() {}
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
    async fn connection<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        mut stream: S,
        peer: IpAddr,
    ) {
        let read = tokio::time::timeout(
            self.config.header_timeout,
            read_header(&mut stream, self.config.max_header_bytes),
        )
        .await;
        let data = match read {
            Ok(Ok(data)) => data,
            _ => return,
        };
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut request = httparse::Request::new(&mut headers);
        let header_end = match request.parse(&data) {
            Ok(httparse::Status::Complete(end)) => end,
            _ => return,
        };
        let (Some(method), Some(target)) = (request.method, request.path) else {
            return;
        };
        if *self.relay.shutdown().borrow() {
            let _ = response(
                &mut stream,
                503,
                "Service Unavailable",
                "closed\n",
                "text/plain; charset=utf-8",
                false,
            )
            .await;
            return;
        }
        let raw_path = target.split('?').next().unwrap_or("");
        let path = match percent_encoding::percent_decode_str(raw_path).decode_utf8() {
            Ok(path) => path,
            Err(_) => {
                let _ = response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "no network\n",
                    "text/plain; charset=utf-8",
                    false,
                )
                .await;
                return;
            }
        };
        if method == "GET" && path == "/healthz" {
            let body = format!(
                "{{\"ok\":true,\"version\":\"dev\",\"sessions\":{}}}\n",
                self.relay.sessions()
            );
            let _ = response(&mut stream, 200, "OK", &body, "application/json", true).await;
            return;
        }
        let discovery_path = path.strip_prefix(&*self.discovery_prefix);
        if let Some(directory) = &self.config.discovery
            && let Some(discovery_path @ ("/reach" | "/nearby")) = discovery_path
        {
            discovery_request(
                &mut stream,
                directory,
                peer,
                method,
                discovery_path,
                request.headers,
                &data[header_end..],
            )
            .await;
            return;
        }
        let from = self
            .config
            .discovery
            .as_ref()
            .and_then(|directory| directory.client_address(peer, request.headers));
        let permit = match self.relay.try_reserve() {
            Ok(permit) => permit,
            Err(server::Error::Closed) => {
                let _ = response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "closed\n",
                    "text/plain; charset=utf-8",
                    false,
                )
                .await;
                return;
            }
            Err(_) => {
                let _ = response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    "busy\n",
                    "text/plain; charset=utf-8",
                    false,
                )
                .await;
                return;
            }
        };
        let Some(network) = urls::relay_url_network(&path) else {
            let _ = response(
                &mut stream,
                400,
                "Bad Request",
                "no network\n",
                "text/plain; charset=utf-8",
                false,
            )
            .await;
            return;
        };
        if !self.config.networks.is_empty() && !self.config.networks.contains(&network) {
            let _ = response(
                &mut stream,
                403,
                "Forbidden",
                "network not served\n",
                "text/plain; charset=utf-8",
                false,
            )
            .await;
            return;
        }
        let prefixed = Prefixed {
            inner: stream,
            prefix: data,
            offset: 0,
        };
        let result =
            tokio::time::timeout(self.config.header_timeout, RelayPath::accept(prefixed)).await;
        if let Ok(Ok(path)) = result {
            let replacement = path.clone();
            let _ = self
                .relay
                .serve_reserved(
                    path,
                    network,
                    permit,
                    from,
                    Some(Box::pin(async move { replacement.replace().await })),
                    None,
                )
                .await;
        }
    }
}

async fn discovery_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    directory: &Directory,
    peer: IpAddr,
    method: &str,
    path: &str,
    headers: &[httparse::Header<'_>],
    prefix: &[u8],
) {
    let origin = directory.allowed_origin(headers);
    let options = directory.options();
    let Some(address) = directory.client_address(peer, headers) else {
        discovery_response(
            stream,
            options.write_timeout,
            400,
            "Bad Request",
            b"bad request\n",
            false,
            origin.as_deref(),
            None,
        )
        .await;
        return;
    };
    let Some(_permit) = directory.slot() else {
        discovery_response(
            stream,
            options.write_timeout,
            503,
            "Service Unavailable",
            b"busy\n",
            false,
            origin.as_deref(),
            None,
        )
        .await;
        return;
    };
    let expected = if path == "/reach" { "POST" } else { "GET" };
    if method == "OPTIONS" {
        let extra = format!(
            "Access-Control-Allow-Methods: {expected}\r\nAccess-Control-Allow-Headers: Content-Type\r\n"
        );
        discovery_response(
            stream,
            options.write_timeout,
            204,
            "No Content",
            b"",
            false,
            origin.as_deref(),
            Some(&extra),
        )
        .await;
        return;
    }
    if method != expected {
        let extra = format!("Allow: {expected}, OPTIONS\r\n");
        discovery_response(
            stream,
            options.write_timeout,
            405,
            "Method Not Allowed",
            b"method not allowed\n",
            false,
            origin.as_deref(),
            Some(&extra),
        )
        .await;
        return;
    }
    let is_reach = path == "/reach";
    if !directory.count(address, is_reach) {
        discovery_response(
            stream,
            options.write_timeout,
            429,
            "Too Many Requests",
            b"busy\n",
            false,
            origin.as_deref(),
            None,
        )
        .await;
        return;
    }
    if !is_reach {
        match discovery::encode_nearby(&directory.nearby(Some(address))) {
            Ok(body) => {
                discovery_response(
                    stream,
                    options.write_timeout,
                    200,
                    "OK",
                    &body,
                    true,
                    origin.as_deref(),
                    None,
                )
                .await
            }
            Err(_) => {
                discovery_response(
                    stream,
                    options.write_timeout,
                    500,
                    "Internal Server Error",
                    b"internal\n",
                    false,
                    origin.as_deref(),
                    None,
                )
                .await
            }
        }
        return;
    }
    let body = tokio::time::timeout(
        options.body_timeout,
        read_http_body(stream, headers, prefix),
    )
    .await;
    let typed = body
        .ok()
        .and_then(Result::ok)
        .and_then(|body| discovery::reach_body(&body).ok().map(str::to_owned));
    let Some(typed) = typed else {
        discovery_response(
            stream,
            options.write_timeout,
            400,
            "Bad Request",
            b"bad request\n",
            false,
            origin.as_deref(),
            None,
        )
        .await;
        return;
    };
    let node = discovery::normalize_reach(&typed).and_then(|code| directory.reach(&code));
    let Some(node) = node else {
        discovery_response(
            stream,
            options.write_timeout,
            404,
            "Not Found",
            b"not found\n",
            false,
            origin.as_deref(),
            None,
        )
        .await;
        return;
    };
    match discovery::encode_node(&node) {
        Ok(body) => {
            discovery_response(
                stream,
                options.write_timeout,
                200,
                "OK",
                &body,
                true,
                origin.as_deref(),
                None,
            )
            .await
        }
        Err(_) => {
            discovery_response(
                stream,
                options.write_timeout,
                500,
                "Internal Server Error",
                b"internal\n",
                false,
                origin.as_deref(),
                None,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn discovery_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    timeout: Duration,
    status: u16,
    reason: &str,
    body: &[u8],
    json: bool,
    origin: Option<&str>,
    extra: Option<&str>,
) {
    let _ = tokio::time::timeout(timeout, async {
        let content = if json { "application/json" } else { "text/plain; charset=utf-8" };
        let mut header = format!("HTTP/1.1 {status} {reason}\r\nContent-Type: {content}\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
        if let Some(origin) = origin { header.push_str("Access-Control-Allow-Origin: "); header.push_str(origin); header.push_str("\r\nVary: Origin\r\n"); }
        if let Some(extra) = extra { header.push_str(extra); }
        header.push_str("\r\n");
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.shutdown().await
    }).await;
}

async fn read_http_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    headers: &[httparse::Header<'_>],
    prefix: &[u8],
) -> io::Result<Vec<u8>> {
    let mut transfer = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("transfer-encoding"));
    let encoding = transfer
        .next()
        .map(|h| std::str::from_utf8(h.value).unwrap_or(""));
    if transfer.next().is_some() {
        return Err(io::Error::other("invalid transfer encoding"));
    }
    let mut lengths = headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"));
    let length = lengths.next().map(|h| {
        std::str::from_utf8(h.value)
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
    });
    if lengths.next().is_some() || length == Some(None) || encoding.is_some() && length.is_some() {
        return Err(io::Error::other("invalid content length"));
    }
    let mut reader = Prefixed {
        inner: stream,
        prefix: prefix.to_vec(),
        offset: 0,
    };
    if let Some(encoding) = encoding {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(io::Error::other("invalid transfer encoding"));
        }
        let mut body = Vec::with_capacity(discovery::MAX_REACH_BODY);
        loop {
            let line = read_line(&mut reader, 1024).await?;
            let size_text = line.split(|b| *b == b';').next().unwrap_or(&[]);
            let text = std::str::from_utf8(size_text).map_err(io::Error::other)?;
            let size = usize::from_str_radix(text, 16).map_err(io::Error::other)?;
            if size > discovery::MAX_REACH_BODY - body.len() {
                return Err(io::Error::other("body too large"));
            }
            if size == 0 {
                for _ in 0..128 {
                    if read_line(&mut reader, 8192).await?.is_empty() {
                        return Ok(body);
                    }
                }
                return Err(io::Error::other("too many trailers"));
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader.read_exact(&mut body[start..]).await?;
            let mut end = [0; 2];
            reader.read_exact(&mut end).await?;
            if end != *b"\r\n" {
                return Err(io::Error::other("invalid chunk"));
            }
        }
    }
    let length = length.flatten().unwrap_or(0);
    if length > discovery::MAX_REACH_BODY {
        return Err(io::Error::other("body too large"));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).await?;
    Ok(body)
}
async fn read_line<S: AsyncRead + Unpin>(stream: &mut S, limit: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    while line.len() < limit {
        let byte = stream.read_u8().await?;
        if byte == b'\r' {
            if stream.read_u8().await? == b'\n' {
                return Ok(line);
            }
            return Err(io::Error::other("invalid line"));
        }
        line.push(byte);
    }
    Err(io::Error::other("line too large"))
}

async fn read_header<S: AsyncRead + Unpin>(stream: &mut S, limit: usize) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut chunk = [0; 4096];
    let mut scanned = 0;
    loop {
        if data[scanned..].windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(data);
        }
        scanned = data.len().saturating_sub(3);
        let remaining = limit.saturating_sub(data.len());
        if remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
        let allowed = remaining.min(chunk.len());
        let count = stream.read(&mut chunk[..allowed]).await?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP header",
            ));
        }
        data.extend_from_slice(&chunk[..count]);
    }
}
async fn response(
    stream: &mut (impl AsyncWrite + Unpin),
    status: u16,
    reason: &str,
    body: &str,
    content_type: &str,
    no_store: bool,
) -> io::Result<()> {
    let cache = if no_store {
        "Cache-Control: no-store\r\n"
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\n{cache}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.shutdown().await
}

/// Replays the bounded HTTP prefix to the WebSocket handshake parser.
struct Prefixed<S> {
    inner: S,
    prefix: Vec<u8>,
    offset: usize,
}
impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let count = buf.remaining().min(self.prefix.len() - self.offset);
            buf.put_slice(&self.prefix[self.offset..self.offset + count]);
            self.offset += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use crate::relay::discovery::Config as DirectoryConfig;

    #[tokio::test]
    async fn default_rate_limits_refuse_before_reading_request_body() {
        let directory = Directory::new(DirectoryConfig::default()).unwrap();
        let address = "127.0.0.1".parse().unwrap();
        for _ in 0..10 {
            assert!(directory.count(address, true));
        }
        let (mut server, mut peer) = tokio::io::duplex(4096);
        let headers = [httparse::Header {
            name: "Content-Length",
            value: b"19",
        }];
        // The peer remains open and never supplies the body. Reading it would
        // leave this request pending until its five-second body timeout.
        tokio::time::timeout(
            Duration::from_millis(500),
            discovery_request(
                &mut server,
                &directory,
                address,
                "POST",
                "/reach",
                &headers,
                &[],
            ),
        )
        .await
        .unwrap();
        drop(server);
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 429"));

        for _ in 0..30 {
            assert!(directory.count(address, false));
        }
        assert!(!directory.count(address, false));

        for i in 0..4095_u32 {
            let peer = std::net::Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8).into();
            assert!(directory.count(peer, false));
        }
        assert!(directory.count("10.0.0.0".parse().unwrap(), false));
        assert!(!directory.count("192.0.2.1".parse().unwrap(), false));
    }

    #[tokio::test]
    async fn default_request_limit_rejects_the_sixty_fifth_until_a_slot_is_free() {
        let directory = Directory::new(DirectoryConfig::default()).unwrap();
        let mut permits = Vec::with_capacity(64);
        for _ in 0..64 {
            permits.push(directory.slot().expect("default request slot"));
        }
        assert!(directory.slot().is_none());

        async fn nearby(directory: &Directory) -> String {
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            discovery_request(
                &mut writer,
                directory,
                "127.0.0.1".parse().unwrap(),
                "GET",
                "/nearby",
                &[],
                &[],
            )
            .await;
            drop(writer);
            let mut response = Vec::new();
            reader.read_to_end(&mut response).await.unwrap();
            String::from_utf8(response).unwrap()
        }

        assert!(nearby(&directory).await.starts_with("HTTP/1.1 503"));
        drop(permits.pop());
        assert!(nearby(&directory).await.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn address_and_slot_refusals_precede_method_checks_and_keep_cors() {
        let directory = Directory::new(DirectoryConfig {
            requests: 1,
            origins: vec!["https://site.example".into()],
            client_ip_header: Some("X-Client-IP".into()),
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
            nearby_per_minute: 1,
            ..Default::default()
        })
        .unwrap();
        let permit = directory.slot().unwrap();
        async fn send(directory: &Directory, method: &str, valid_address: bool) -> String {
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            let origin = httparse::Header {
                name: "Origin",
                value: b"https://site.example",
            };
            let client = httparse::Header {
                name: "X-Client-IP",
                value: b"192.0.2.1",
            };
            let headers = [origin, client];
            discovery_request(
                &mut writer,
                directory,
                "127.0.0.1".parse().unwrap(),
                method,
                "/nearby",
                if valid_address {
                    &headers
                } else {
                    &headers[..1]
                },
                &[],
            )
            .await;
            drop(writer);
            let mut response = Vec::new();
            reader.read_to_end(&mut response).await.unwrap();
            String::from_utf8(response).unwrap()
        }
        let missing_address = send(&directory, "OPTIONS", false).await;
        assert!(missing_address.starts_with("HTTP/1.1 400"));
        assert!(missing_address.contains("Access-Control-Allow-Origin: https://site.example"));
        for method in ["OPTIONS", "PUT", "GET"] {
            let busy = send(&directory, method, true).await;
            assert!(busy.starts_with("HTTP/1.1 503"), "{busy}");
            assert!(busy.contains("Access-Control-Allow-Origin: https://site.example"));
        }
        drop(permit);
        assert!(
            send(&directory, "OPTIONS", true)
                .await
                .starts_with("HTTP/1.1 204")
        );
        assert!(
            send(&directory, "PUT", true)
                .await
                .starts_with("HTTP/1.1 405")
        );
        assert!(
            send(&directory, "GET", true)
                .await
                .starts_with("HTTP/1.1 200")
        );
        assert!(
            send(&directory, "GET", true)
                .await
                .starts_with("HTTP/1.1 429")
        );
    }

    #[tokio::test]
    async fn blocked_responses_release_the_request_slot() {
        let directory = Directory::new(DirectoryConfig {
            requests: 1,
            write_timeout: Duration::from_millis(100),
            ..Default::default()
        })
        .unwrap();
        for (method, path, body) in [
            ("GET", "/nearby", &b""[..]),
            ("PUT", "/nearby", &b""[..]),
            ("POST", "/reach", &b"{\"code\":\"ABCD2345\"}"[..]),
        ] {
            let (mut stream, _unread) = tokio::io::duplex(1);
            let directory_for_task = directory.clone();
            let task = tokio::spawn(async move {
                let headers = [httparse::Header {
                    name: "Content-Length",
                    value: b"19",
                }];
                discovery_request(
                    &mut stream,
                    &directory_for_task,
                    "127.0.0.1".parse().unwrap(),
                    method,
                    path,
                    &headers,
                    body,
                )
                .await;
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(directory.slot().is_none());
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap();
            assert!(directory.slot().is_some());
        }
    }
}
