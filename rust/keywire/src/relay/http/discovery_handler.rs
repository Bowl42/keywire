//! Standalone HTTP/1 discovery handling.

use super::{DEFAULT_MAX_HEADER_BYTES, Error, discovery_request, read_header, response};
use crate::relay::discovery::Directory;
use std::{io, net::IpAddr, sync::Arc, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};

pub(super) fn valid_prefix(prefix: &str) -> bool {
    prefix.len() <= 256
        && (prefix.is_empty()
            || (prefix.starts_with('/')
                && !prefix.ends_with('/')
                && !prefix.bytes().any(|b| b <= b' ' || b == b'?' || b == b'#')))
}

/// Request parts supplied by an HTTP/1 router that has already read the headers.
#[derive(Debug)]
pub struct DiscoveryRequest<'a> {
    /// Actual socket peer address, before any proxy header is applied.
    pub peer: IpAddr,
    /// HTTP method.
    pub method: &'a str,
    /// Decoded request path, including the configured mount prefix.
    pub path: &'a str,
    /// Header names and values, preserving duplicates and their order.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// Body bytes already read from the stream after the header.
    pub buffered_body: &'a [u8],
}

/// A discovery-only HTTP/1 handler that does not require a relay host.
///
/// A caller accepts connections and passes each stream and peer address to
/// [`DiscoveryHandler::serve`]. The directory may also serve relay sessions.
#[derive(Debug, Clone)]
pub struct DiscoveryHandler {
    directory: Arc<Directory>,
    prefix: Arc<str>,
    max_header_bytes: usize,
    header_timeout: Duration,
}
impl DiscoveryHandler {
    /// Creates a handler with the relay host's default header limits.
    pub fn new(directory: Arc<Directory>) -> Self {
        Self {
            directory,
            prefix: Arc::from(""),
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            header_timeout: Duration::from_secs(10),
        }
    }
    /// Mounts endpoints under a prefix such as `/discovery`; empty means root.
    pub fn with_prefix(mut self, prefix: &str) -> Result<Self, Error> {
        if !valid_prefix(prefix) {
            return Err(Error::Config);
        }
        self.prefix = Arc::from(prefix);
        Ok(self)
    }
    /// Sets the header byte and read-time bounds before accepting connections.
    pub fn with_header_limits(
        mut self,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<Self, Error> {
        if !(1024..=16 * 1024 * 1024).contains(&max_bytes)
            || timeout.is_zero()
            || tokio::time::Instant::now().checked_add(timeout).is_none()
        {
            return Err(Error::Config);
        }
        self.max_header_bytes = max_bytes;
        self.header_timeout = timeout;
        Ok(self)
    }
    /// Serves a request parsed by the caller's HTTP/1 router.
    ///
    /// Returns `false` without writing when the path is outside this handler.
    /// On a match, writes the full HTTP/1 response and closes the write half.
    /// The stream supplies body bytes not already in `buffered_body`.
    /// The caller validates HTTP syntax and bounds accepted connections.
    pub async fn serve_request<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        request: DiscoveryRequest<'_>,
    ) -> Result<bool, Error> {
        if request.headers.len() > 128 || request.buffered_body.len() > 4096 {
            return Err(Error::Request);
        }
        let mut length = request.method.len().saturating_add(request.path.len());
        for (name, value) in request.headers {
            length = length
                .saturating_add(name.len())
                .saturating_add(value.len());
        }
        if length > self.max_header_bytes {
            return Err(Error::Request);
        }
        let Some(path @ ("/reach" | "/nearby")) = request.path.strip_prefix(&*self.prefix) else {
            return Ok(false);
        };
        let mut headers = [httparse::EMPTY_HEADER; 128];
        for (slot, (name, value)) in headers.iter_mut().zip(request.headers) {
            *slot = httparse::Header { name, value };
        }
        discovery_request(
            stream,
            &self.directory,
            request.peer,
            request.method,
            path,
            &headers[..request.headers.len()],
            request.buffered_body,
        )
        .await;
        Ok(true)
    }
    /// Serves one HTTP/1 request and closes the write half after the response.
    ///
    /// The caller bounds accepted connections and supplies the actual socket
    /// peer so the directory can apply its trusted-proxy policy.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        peer: IpAddr,
    ) -> Result<(), Error> {
        let data = tokio::time::timeout(
            self.header_timeout,
            read_header(&mut stream, self.max_header_bytes),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP header timeout"))??;
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut request = httparse::Request::new(&mut headers);
        let header_end = match request.parse(&data) {
            Ok(httparse::Status::Complete(end)) => end,
            _ => {
                return Err(
                    io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP request").into(),
                );
            }
        };
        let (Some(method), Some(target)) = (request.method, request.path) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP request").into());
        };
        let raw_path = target.split('?').next().unwrap_or("");
        let path = percent_encoding::percent_decode_str(raw_path)
            .decode_utf8()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP path"))?;
        if let Some(path @ ("/reach" | "/nearby")) = path.strip_prefix(&*self.prefix) {
            discovery_request(
                &mut stream,
                &self.directory,
                peer,
                method,
                path,
                request.headers,
                &data[header_end..],
            )
            .await;
        } else {
            tokio::time::timeout(
                self.directory.options().write_timeout,
                response(
                    &mut stream,
                    404,
                    "Not Found",
                    "404 page not found\n",
                    "text/plain; charset=utf-8",
                    false,
                ),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP write timeout"))??;
        }
        Ok(())
    }
}
