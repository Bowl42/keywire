use super::{MAX_RELAY_WIRE_MESSAGE, Path, closed, oversized};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use std::{
    io,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::{Mutex, watch},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{
        self, Message,
        client::IntoClientRequest,
        handshake::server::{Request, Response},
        protocol::{
            WebSocketConfig,
            frame::{CloseFrame, coding::CloseCode},
        },
    },
};

/// WebSocket subprotocol for this protocol version.
pub const SUBPROTOCOL: &str = "keywire.v1";

/// A WebSocket path setup error.
#[derive(Debug, thiserror::Error)]
pub enum WebSocketError {
    /// The WebSocket handshake or transport failed.
    #[error("websocket: {0}")]
    WebSocket(#[from] tungstenite::Error),
    /// The peer did not negotiate the required subprotocol.
    #[error("websocket: required subprotocol not negotiated")]
    Subprotocol,
    /// The peer uses another protocol version.
    #[error("websocket: incompatible version")]
    IncompatibleVersion,
    /// Another process replaced the peer registration.
    #[error("websocket: registration replaced")]
    Replaced,
    /// The requested size bound is invalid.
    #[error("websocket: invalid message limit")]
    InvalidLimit,
}

fn config(limit: usize) -> Result<WebSocketConfig, WebSocketError> {
    if limit == 0 || limit > MAX_RELAY_WIRE_MESSAGE {
        return Err(WebSocketError::InvalidLimit);
    }
    Ok(WebSocketConfig::default()
        .max_message_size(Some(limit))
        .max_frame_size(Some(limit)))
}
fn version(s: &str) -> bool {
    s.strip_prefix("keywire.v")
        .is_some_and(|n| !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
}
fn io_error(e: tungstenite::Error) -> io::Error {
    io::Error::other(e)
}

/// A path carrying one binary WebSocket message per path message.
#[derive(Debug)]
pub struct WebSocketPath<T> {
    send: Mutex<Option<SplitSink<WebSocketStream<T>, Message>>>,
    receive: Mutex<Option<SplitStream<WebSocketStream<T>>>>,
    closed: watch::Sender<bool>,
    closing: AtomicBool,
    limit: usize,
    loopback: Option<crate::compress::loopback::View>,
}
struct WebSocketGuard<'a, T> {
    path: &'a WebSocketPath<T>,
    armed: bool,
}
impl<T> Drop for WebSocketGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.path.closed.send_replace(true);
            if let Ok(mut send) = self.path.send.try_lock() {
                send.take();
            }
            if let Ok(mut receive) = self.path.receive.try_lock() {
                receive.take();
            }
        }
    }
}
impl<T: AsyncRead + AsyncWrite + Unpin> WebSocketPath<T> {
    fn new(ws: WebSocketStream<T>, limit: usize) -> Self {
        let (send, receive) = ws.split();
        let (closed, _) = watch::channel(false);
        Self {
            send: Mutex::new(Some(send)),
            receive: Mutex::new(Some(receive)),
            closed,
            closing: AtomicBool::new(false),
            limit,
            loopback: None,
        }
    }
    /// Wrap a WebSocket upgraded by an HTTP server.
    ///
    /// The server must select `keywire.v1` and configure both its maximum
    /// message and frame sizes no larger than `limit` before reading any
    /// WebSocket messages. This method checks those bounds rather than
    /// relying on a limit applied after allocation. Use [`Self::accept`] when
    /// keywire should perform the HTTP upgrade itself.
    pub fn from_upgraded(
        ws: WebSocketStream<T>,
        selected_subprotocol: &str,
        limit: usize,
    ) -> Result<Self, WebSocketError> {
        config(limit)?;
        if selected_subprotocol != SUBPROTOCOL {
            return Err(WebSocketError::Subprotocol);
        }
        let settings = ws.get_config();
        if settings.max_message_size.is_none_or(|max| max > limit)
            || settings.max_frame_size.is_none_or(|max| max > limit)
        {
            return Err(WebSocketError::InvalidLimit);
        }
        Ok(Self::new(ws, limit))
    }
    /// Accept a WebSocket upgrade on a byte stream.
    ///
    /// A different keywire version is upgraded and closed with code 4002.
    pub async fn accept(stream: T, limit: usize) -> Result<Self, WebSocketError> {
        let cfg = config(limit)?;
        let selected = Arc::new(StdMutex::new(None::<String>));
        let chosen = selected.clone();
        let callback = move |request: &Request, mut response: Response| {
            let mut other = None;
            let mut current = false;
            for value in request.headers().get_all("sec-websocket-protocol") {
                if let Ok(value) = value.to_str() {
                    for token in value.split(',').map(str::trim) {
                        if token == SUBPROTOCOL {
                            current = true;
                        } else if other.is_none() && version(token) {
                            other = Some(token.to_owned());
                        }
                    }
                }
            }
            let token = if current {
                Some(SUBPROTOCOL.to_owned())
            } else {
                other
            };
            if let Some(ref token) = token
                && let Ok(value) = token.parse()
            {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", value);
            }
            if let Ok(mut selected) = chosen.lock() {
                *selected = token;
            }
            Ok(response)
        };
        let mut ws =
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(cfg)).await?;
        let token = selected.lock().ok().and_then(|s| s.clone());
        match token.as_deref() {
            Some(SUBPROTOCOL) => Ok(Self::new(ws, limit)),
            Some(_) => {
                let _ = ws
                    .close(Some(CloseFrame {
                        code: CloseCode::Library(4002),
                        reason: "incompatible version".into(),
                    }))
                    .await;
                Err(WebSocketError::IncompatibleVersion)
            }
            None => {
                let _ = ws
                    .close(Some(CloseFrame {
                        code: CloseCode::Protocol,
                        reason: "unsupported subprotocol".into(),
                    }))
                    .await;
                Err(WebSocketError::Subprotocol)
            }
        }
    }

    /// Close a replaced relay registration with status 4001.
    ///
    /// The close frame and the peer's reply each have a five-second deadline.
    /// Any data messages arriving during the close handshake are discarded.
    pub async fn close_replaced(&self) -> io::Result<()>
    where
        T: Send,
    {
        self.close_replaced_with_timeout(Duration::from_secs(5))
            .await
    }

    /// Close a replaced registration with a deadline for each handshake phase.
    pub async fn close_replaced_with_timeout(&self, timeout: Duration) -> io::Result<()>
    where
        T: Send,
    {
        if timeout.is_zero()
            || timeout.as_nanos() > i64::MAX as u128
            || std::time::Instant::now().checked_add(timeout).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid websocket close timeout",
            ));
        }
        if self.closing.swap(true, Ordering::AcqRel) || *self.closed.borrow() {
            return Err(closed());
        }
        let mut guard = WebSocketGuard {
            path: self,
            armed: true,
        };
        let mut signal = self.closed.subscribe();
        let send = async {
            let mut slot = self.send.lock().await;
            let sink = slot.as_mut().ok_or_else(closed)?;
            sink.send(Message::Close(Some(CloseFrame {
                code: CloseCode::Library(4001),
                reason: "replaced".into(),
            })))
            .await
            .map_err(io_error)
        };
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "websocket close timed out");
        let sent = tokio::select! {
            _ = signal.changed() => Ok(()),
            result = tokio::time::timeout(timeout, send) => result.map_err(|_| timed_out()).and_then(|r| r),
        };
        let result = if let Err(error) = sent {
            Err(error)
        } else if *signal.borrow() {
            Ok(())
        } else {
            let receive = async {
                let mut slot = self.receive.lock().await;
                let stream = slot.as_mut().ok_or_else(closed)?;
                loop {
                    match stream.next().await {
                        Some(Ok(Message::Close(Some(frame))))
                            if frame.code == CloseCode::Library(4001) =>
                        {
                            return Ok(());
                        }
                        Some(Ok(Message::Close(_))) | None => return Err(closed()),
                        Some(Ok(_)) => {}
                        Some(Err(error)) => return Err(io_error(error)),
                    }
                }
            };
            let received = tokio::select! {
                biased;
                _ = signal.changed() => Ok(()),
                result = tokio::time::timeout(timeout, receive) => result.map_err(|_| timed_out()).and_then(|r| r),
            };
            if *signal.borrow() { Ok(()) } else { received }
        };
        self.close().await?;
        guard.armed = false;
        result
    }
}
fn socket_view(socket: &TcpStream) -> Option<crate::compress::loopback::View> {
    crate::compress::loopback::View::new(socket.local_addr().ok()?, socket.peer_addr().ok()?).ok()
}
impl WebSocketPath<TcpStream> {
    /// Accept an upgrade directly on a TCP socket, retaining its loopback addresses.
    pub async fn accept_tcp(stream: TcpStream, limit: usize) -> Result<Self, WebSocketError> {
        let view = socket_view(&stream);
        let mut path = Self::accept(stream, limit).await?;
        path.loopback = view;
        Ok(path)
    }
}
impl WebSocketPath<MaybeTlsStream<TcpStream>> {
    /// Dial a WebSocket URL, offering the required subprotocol.
    pub async fn dial(url: &str, limit: usize) -> Result<Self, WebSocketError> {
        let cfg = config(limit)?;
        let mut request = url.into_client_request()?;
        request.headers_mut().insert(
            "sec-websocket-protocol",
            SUBPROTOCOL
                .parse()
                .map_err(|_| WebSocketError::Subprotocol)?,
        );
        let (mut ws, response) =
            tokio_tungstenite::connect_async_with_config(request, Some(cfg), false).await?;
        if response
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok())
            != Some(SUBPROTOCOL)
        {
            let _ = ws.close(None).await;
            return Err(WebSocketError::Subprotocol);
        }
        let socket = match ws.get_ref() {
            MaybeTlsStream::Plain(socket) => Some(socket),
            MaybeTlsStream::Rustls(stream) => Some(stream.get_ref().0),
            _ => None,
        };
        let view = socket.and_then(socket_view);
        let mut path = Self::new(ws, limit);
        path.loopback = view;
        Ok(path)
    }
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Path for WebSocketPath<T> {
    fn loopback_view(&self) -> Option<crate::compress::loopback::View> {
        self.loopback
    }
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        if self.closing.load(Ordering::Acquire) {
            return Err(closed());
        }
        if message.len() > self.limit {
            let _ = self.close().await;
            return Err(oversized());
        }
        let mut guard = WebSocketGuard {
            path: self,
            armed: true,
        };
        let mut signal = self.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let operation = async {
            let mut slot = self.send.lock().await;
            if self.closing.load(Ordering::Acquire) {
                return Err(closed());
            }
            slot.as_mut()
                .ok_or_else(closed)?
                .send(Message::Binary(message.to_vec().into()))
                .await
                .map_err(io_error)
        };
        let result =
            tokio::select! { biased; _ = signal.changed() => Err(closed()), r = operation => r };
        if result.is_ok() || self.closing.load(Ordering::Acquire) {
            guard.armed = false;
        }
        result
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut guard = WebSocketGuard {
            path: self,
            armed: true,
        };
        let mut signal = self.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let mut refused_text = false;
        let operation = async {
            let mut slot = self.receive.lock().await;
            let stream = slot.as_mut().ok_or_else(closed)?;
            loop {
                match stream.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > buffer.len() {
                            return Err(oversized());
                        }
                        buffer[..bytes.len()].copy_from_slice(&bytes);
                        return Ok(bytes.len());
                    }
                    Some(Ok(Message::Text(_))) => {
                        refused_text = true;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket text message",
                        ));
                    }
                    Some(Ok(Message::Close(frame))) => match frame.map(|f| f.code) {
                        Some(CloseCode::Library(4002)) => {
                            return Err(io::Error::other(WebSocketError::IncompatibleVersion));
                        }
                        Some(CloseCode::Library(4001)) => {
                            return Err(io::Error::other(WebSocketError::Replaced));
                        }
                        _ => return Err(closed()),
                    },
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => return Err(io_error(e)),
                    None => return Err(closed()),
                }
            }
        };
        let result =
            tokio::select! { biased; _ = signal.changed() => Err(closed()), r = operation => r };
        if result.is_ok() || refused_text {
            guard.armed = false;
        }
        result
    }
    async fn close(&self) -> io::Result<()> {
        self.closed.send_replace(true);
        self.receive.lock().await.take();
        self.send.lock().await.take();
        Ok(())
    }
}
