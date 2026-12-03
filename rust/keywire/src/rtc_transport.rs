//! UDP and SCTP driver for a negotiated WebRTC data channel.

use crate::{
    path::{DataChannel, MAX_WIRE_MESSAGE, Path, RtcPath},
    rtc, rtc_signal,
};
use std::{io, net::SocketAddr, sync::Arc, time::Instant};
use str0m::{
    Candidate, Event, Input, Output, Rtc,
    change::{SdpAnswer, SdpOffer},
    channel::{ChannelConfig, ChannelId},
    net::{Protocol, Receive},
};
use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc, oneshot, watch},
};

/// Errors during WebRTC channel setup.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Invalid local configuration.
    #[error("rtc: invalid configuration")]
    Config,
    /// The signalling path failed.
    #[error("rtc: signalling: {0}")]
    Signal(#[from] rtc_signal::Error),
    /// The UDP socket failed.
    #[error("rtc: socket: {0}")]
    Io(#[from] io::Error),
    /// SDP, ICE, DTLS, or SCTP failed.
    #[error("rtc: {0}")]
    Transport(String),
    /// The data channel did not open before the setup deadline.
    #[error("rtc: setup timed out")]
    Timeout,
}
fn error(e: impl std::fmt::Display) -> Error {
    Error::Transport(e.to_string())
}
fn channel_config() -> ChannelConfig {
    ChannelConfig {
        label: "keywire".into(),
        negotiated: Some(0),
        ..Default::default()
    }
}
async fn create(local: SocketAddr, config: &rtc::Config) -> Result<(Rtc, UdpSocket), Error> {
    config.validate().map_err(|_| Error::Config)?;
    if local.ip().is_unspecified() || local.ip().is_multicast() {
        return Err(Error::Config);
    }
    let socket = UdpSocket::bind(local).await?;
    let address = socket.local_addr()?;
    let provider = Arc::new(keywire_rtc_crypto::default_provider());
    let cert = provider
        .dtls_provider
        .generate_certificate()
        .ok_or(Error::Config)?;
    let mut rtc = Rtc::builder()
        .set_crypto_provider(provider)
        .set_dtls_cert(cert)
        .set_sctp_max_message_size(MAX_WIRE_MESSAGE as u32)
        .set_sctp_max_buffered_amount(MAX_WIRE_MESSAGE * 2)
        .build(Instant::now());
    rtc.add_local_candidate(Candidate::host(address, "udp").map_err(error)?);
    Ok((rtc, socket))
}

/// Offer a negotiated channel using an already established signalling path.
///
/// `local` must name a concrete local IP address; port zero chooses an ephemeral port.
pub async fn offer<P: Path>(
    signal: &P,
    local: SocketAddr,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    tokio::time::timeout(config.setup_timeout, async {
        let (mut engine, socket) = create(local, config).await?;
        let mut changes = engine.sdp_api();
        let id = changes.add_channel_with_config(channel_config());
        let (offer, pending) = changes.apply().ok_or(Error::Config)?;
        let answer = rtc_signal::offer(signal, &offer.to_sdp_string(), config).await?;
        let answer = SdpAnswer::from_sdp_string(&answer).map_err(error)?;
        engine
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(error)?;
        start(engine, socket, id).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}

/// Answer a negotiated channel offer on an established signalling path.
pub async fn answer<P: Path>(
    signal: &P,
    local: SocketAddr,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    tokio::time::timeout(config.setup_timeout, async {
        let (mut engine, socket) = create(local, config).await?;
        let offer = rtc_signal::receive(signal, config).await?;
        let offer = SdpOffer::from_sdp_string(&offer).map_err(error)?;
        let answer = engine.sdp_api().accept_offer(offer).map_err(error)?;
        let mut changes = engine.sdp_api();
        let id = changes.add_channel_with_config(channel_config());
        if changes.apply().is_some() {
            return Err(Error::Config);
        }
        rtc_signal::send(signal, &answer.to_sdp_string(), config).await?;
        let _ = signal.close().await;
        start(engine, socket, id).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}

struct Write {
    bytes: Vec<u8>,
    done: oneshot::Sender<io::Result<()>>,
}
/// A bounded handle to a running negotiated data channel.
#[derive(Debug)]
pub struct Channel {
    writes: mpsc::Sender<Write>,
    reads: Mutex<mpsc::Receiver<Vec<u8>>>,
    closed: watch::Sender<bool>,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.closed.send_replace(true);
    }
}
impl DataChannel for Channel {
    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        let b = self.reads.lock().await.recv().await.ok_or_else(closed)?;
        if b.len() > buf.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buf[..b.len()].copy_from_slice(&b);
        Ok((b.len(), false))
    }
    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > MAX_WIRE_MESSAGE {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let permit = self.writes.reserve().await.map_err(|_| closed())?;
        let (tx, rx) = oneshot::channel();
        permit.send(Write {
            bytes: bytes.to_vec(),
            done: tx,
        });
        rx.await.map_err(|_| closed())?
    }
    async fn close(&self) -> io::Result<()> {
        self.closed.send_replace(true);
        Ok(())
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "rtc channel closed")
}
async fn start(engine: Rtc, socket: UdpSocket, id: ChannelId) -> Result<RtcPath<Channel>, Error> {
    let (writes, write_rx) = mpsc::channel(1);
    let (read_tx, reads) = mpsc::channel(1);
    let (closed_tx, closed_rx) = watch::channel(false);
    let (opened_tx, opened_rx) = oneshot::channel();
    let channel = Channel {
        writes,
        reads: Mutex::new(reads),
        closed: closed_tx,
    };
    tokio::spawn(run(
        engine, socket, id, write_rx, read_tx, closed_rx, opened_tx,
    ));
    opened_rx
        .await
        .map_err(|_| Error::Transport("channel closed before opening".into()))?;
    Ok(RtcPath::new(channel))
}
async fn run(
    mut engine: Rtc,
    socket: UdpSocket,
    id: ChannelId,
    mut writes: mpsc::Receiver<Write>,
    reads: mpsc::Sender<Vec<u8>>,
    mut closed_rx: watch::Receiver<bool>,
    opened: oneshot::Sender<()>,
) {
    let mut opened = Some(opened);
    let mut pending: Option<Write> = None;
    let Ok(destination) = socket.local_addr() else {
        return;
    };
    let mut buffer = vec![0; 65535];
    loop {
        if let Some(item) = pending.take() {
            match engine
                .channel(id)
                .map(|mut channel| channel.write(true, &item.bytes))
            {
                Some(Ok(true)) => {
                    let _ = item.done.send(Ok(()));
                }
                Some(Ok(false)) => pending = Some(item),
                _ => {
                    let _ = item.done.send(Err(closed()));
                    return;
                }
            }
        }
        let deadline = loop {
            match engine.poll_output() {
                Ok(Output::Timeout(deadline)) => break deadline,
                Ok(Output::Transmit(packet)) => {
                    if socket
                        .send_to(&packet.contents, packet.destination)
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Ok(Output::Event(Event::ChannelOpen(channel, _))) if channel == id => {
                    if let Some(opened) = opened.take() {
                        let _ = opened.send(());
                    }
                }
                Ok(Output::Event(Event::ChannelData(data))) if data.id == id => {
                    if !data.binary
                        || data.data.len() > MAX_WIRE_MESSAGE
                        || reads.try_send(data.data).is_err()
                    {
                        return;
                    }
                }
                Ok(Output::Event(Event::ChannelClose(channel))) if channel == id => return,
                Ok(Output::Event(Event::IceConnectionStateChange(
                    str0m::IceConnectionState::Disconnected,
                ))) => return,
                Ok(Output::Event(_)) => {}
                Err(_) => return,
            }
        };
        tokio::select! {
            _ = closed_rx.changed() => return,
            item = writes.recv(), if pending.is_none() => match item { Some(item) => pending = Some(item), None => return },
            received = socket.recv_from(&mut buffer) => {
                let Ok((size, source)) = received else { return };
                if let Ok(packet) = Receive::new(Protocol::Udp, source, destination, &buffer[..size])
                    && engine.handle_input(Input::Receive(Instant::now(), packet)).is_err()
                {
                    return;
                }
            }
            _ = tokio::time::sleep_until(deadline.into()) => { if engine.handle_input(Input::Timeout(Instant::now())).is_err() { return; } }
        }
    }
}
