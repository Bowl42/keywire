//! Server-side WebSocket path with a replacement close signal.

use crate::{
    path::{Path, SUBPROTOCOL, WebSocketError},
    relay::MAX_RELAY_MESSAGE,
};
use futures_util::{
    SinkExt, StreamExt,
    stream::{SplitSink, SplitStream},
};
use std::{
    io,
    sync::{Arc, Mutex as StdMutex},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::{Mutex, watch},
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{
            WebSocketConfig,
            frame::{CloseFrame, coding::CloseCode},
        },
    },
};

type Sink<T> = SplitSink<WebSocketStream<T>, Message>;
type Source<T> = SplitStream<WebSocketStream<T>>;

struct Inner<T> {
    sink: Mutex<Option<Sink<T>>>,
    source: Mutex<Option<Source<T>>>,
    closed: watch::Sender<bool>,
}

pub(super) struct RelayPath<T>(Arc<Inner<T>>);
impl<T> Clone for RelayPath<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
struct Guard<'a, T> {
    inner: &'a Inner<T>,
    armed: bool,
}
impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.inner.closed.send_replace(true);
            if let Ok(mut sink) = self.inner.sink.try_lock() {
                sink.take();
            }
            if let Ok(mut source) = self.inner.source.try_lock() {
                source.take();
            }
        }
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "path closed")
}
fn version(s: &str) -> bool {
    s.strip_prefix("keywire.v")
        .is_some_and(|n| !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RelayPath<T> {
    pub(super) async fn accept(stream: T) -> Result<Self, WebSocketError> {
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
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(MAX_RELAY_MESSAGE))
            .max_frame_size(Some(MAX_RELAY_MESSAGE));
        let mut ws =
            tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(cfg)).await?;
        let token = selected.lock().ok().and_then(|s| s.clone());
        match token.as_deref() {
            Some(SUBPROTOCOL) => {
                let (sink, source) = ws.split();
                let (closed, _) = watch::channel(false);
                Ok(Self(Arc::new(Inner {
                    sink: Mutex::new(Some(sink)),
                    source: Mutex::new(Some(source)),
                    closed,
                })))
            }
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
    pub(super) async fn replace(&self) {
        let mut sink = self.0.sink.lock().await;
        if let Some(sink) = sink.as_mut() {
            let _ = sink
                .send(Message::Close(Some(CloseFrame {
                    code: CloseCode::Library(4001),
                    reason: "replaced".into(),
                })))
                .await;
        }
    }
}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Path for RelayPath<T> {
    async fn send(&self, message: &[u8]) -> io::Result<()> {
        if message.len() > MAX_RELAY_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "message exceeds limit",
            ));
        }
        let mut guard = Guard {
            inner: &self.0,
            armed: true,
        };
        let mut signal = self.0.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let operation = async {
            let mut sink = self.0.sink.lock().await;
            sink.as_mut()
                .ok_or_else(closed)?
                .send(Message::Binary(message.to_vec().into()))
                .await
                .map_err(io::Error::other)
        };
        let result = tokio::select! { biased; _ = signal.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut guard = Guard {
            inner: &self.0,
            armed: true,
        };
        let mut signal = self.0.closed.subscribe();
        if *signal.borrow() {
            return Err(closed());
        }
        let operation = async {
            let mut source = self.0.source.lock().await;
            let source = source.as_mut().ok_or_else(closed)?;
            loop {
                match source.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        if bytes.len() > buffer.len() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "message exceeds buffer",
                            ));
                        }
                        buffer[..bytes.len()].copy_from_slice(&bytes);
                        return Ok(bytes.len());
                    }
                    Some(Ok(Message::Text(_))) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "websocket text message",
                        ));
                    }
                    Some(Ok(Message::Close(_))) | None => return Err(closed()),
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(io::Error::other(error)),
                }
            }
        };
        let result = tokio::select! { biased; _ = signal.changed() => Err(closed()), result = operation => result };
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
    async fn close(&self) -> io::Result<()> {
        self.0.closed.send_replace(true);
        self.0.source.lock().await.take();
        self.0.sink.lock().await.take();
        Ok(())
    }
}
