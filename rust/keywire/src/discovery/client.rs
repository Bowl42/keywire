//! HTTP discovery client.

use super::{MAX_ANSWER, Node};
use crate::discovery;
use std::time::Duration;

/// Default timeout for an HTTP discovery request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// A discovery HTTP request failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The relay URL is invalid.
    #[error("invalid relay URL")]
    Url,
    /// The relay is busy or rate-limiting requests.
    #[error("relay busy")]
    Busy,
    /// The relay does not provide nearby discovery.
    #[error("relay does not list nearby nodes")]
    NearbyUnavailable,
    /// The relay answered with another unsuccessful status.
    #[error("relay answered HTTP {0}")]
    Status(u16),
    /// The relay response exceeds its bound or is malformed.
    #[error("malformed relay answer")]
    Answer,
    /// An HTTP request failed.
    #[error("discovery HTTP request: {0}")]
    Http(#[from] reqwest::Error),
}

/// A client for a relay's nearby and reach endpoints.
#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
}
impl Client {
    /// Creates a client with a total request timeout and redirects disabled.
    pub fn new(timeout: Duration) -> Result<Self, Error> {
        Self::with_builder(reqwest::Client::builder(), timeout)
    }
    /// Creates a client with customized HTTP settings and a total request timeout.
    ///
    /// The supplied timeout and the refusal of redirects override those settings
    /// on the builder. Other settings, such as TLS roots and default headers,
    /// are retained.
    pub fn with_builder(builder: reqwest::ClientBuilder, timeout: Duration) -> Result<Self, Error> {
        Ok(Self {
            http: builder
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
        })
    }
    /// Creates a client with the Go default ten-second request timeout.
    pub fn with_defaults() -> Result<Self, Error> {
        Self::new(DEFAULT_TIMEOUT)
    }
    /// Lists at most sixteen nodes on the client's network.
    pub async fn nearby(&self, relay: &str) -> Result<Vec<Node>, Error> {
        let target = discovery::endpoint_url(relay, "/nearby").map_err(|_| Error::Url)?;
        let body = self
            .ask(self.http.get(target))
            .await?
            .ok_or(Error::NearbyUnavailable)?;
        discovery::decode_nearby(&body).map_err(|_| Error::Answer)
    }
    /// Looks up a typed reach code; invalid codes cause no HTTP request.
    pub async fn reach(&self, relay: &str, typed: &str) -> Result<Option<Node>, Error> {
        let target = discovery::endpoint_url(relay, "/reach").map_err(|_| Error::Url)?;
        let Some(code) = discovery::normalize_reach(typed) else {
            return Ok(None);
        };
        let body = discovery::encode_reach_body(&code).map_err(|_| Error::Answer)?;
        let request = self
            .http
            .post(target)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.ask(request)
            .await?
            .map(|body| discovery::decode_node(&body).map_err(|_| Error::Answer))
            .transpose()
    }
    async fn ask(&self, request: reqwest::RequestBuilder) -> Result<Option<Vec<u8>>, Error> {
        let mut response = request.send().await?;
        match response.status().as_u16() {
            200 => (),
            404 => return Ok(None),
            429 | 503 => return Err(Error::Busy),
            status => return Err(Error::Status(status)),
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_ANSWER as u64)
        {
            return Err(Error::Answer);
        }
        let mut body = Vec::with_capacity(MAX_ANSWER);
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_ANSWER - body.len() {
                return Err(Error::Answer);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }
}
