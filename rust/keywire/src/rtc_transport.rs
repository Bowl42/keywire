//! UDP and SCTP driver for a negotiated WebRTC data channel.

use crate::{
    path::{DataChannel, MAX_WIRE_MESSAGE, Path, RtcPath},
    rtc, rtc_portmap, rtc_signal, stun,
};
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};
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
    /// The mapped session description exceeds its configured limit.
    #[error(transparent)]
    PortMap(#[from] rtc_portmap::DescriptionTooLarge),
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
// Up to ten configured names can each resolve to one address per family.
const MAX_STUN_SERVERS: usize = 20;

async fn gather(
    socket: &UdpSocket,
    servers: &[SocketAddr],
    config: &rtc::Config,
    reflexive: &watch::Sender<bool>,
) -> Result<Vec<Candidate>, Error> {
    let local = socket.local_addr()?;
    let mut pending = Vec::with_capacity(servers.len());
    for &server in servers {
        if server.is_ipv4() != local.is_ipv4()
            || pending.iter().any(|(address, _, _)| *address == server)
        {
            continue;
        }
        let mut id = [0; 12];
        getrandom::fill(&mut id).map_err(|_| Error::Transport("random source failed".into()))?;
        let request = stun::binding_request(id);
        if socket.send_to(&request, server).await.is_ok() {
            pending.push((server, id, request));
        }
    }
    let mut candidates = Vec::with_capacity(pending.len());
    if pending.is_empty() {
        return Ok(candidates);
    }
    let mut deadline = tokio::time::Instant::now() + config.gather_wait;
    let mut resend = tokio::time::Instant::now() + stun::DEFAULT_RESEND;
    let mut buffer = [0; stun::DEFAULT_PACKET_SIZE];
    let mut changed = reflexive.subscribe();
    let mut shortened = false;
    loop {
        if !shortened && *changed.borrow_and_update() {
            shortened = true;
            deadline = deadline.min(tokio::time::Instant::now() + config.gather_after_reflexive);
        }
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let (size, source) = received?;
                let Some(index) = pending.iter().position(|(server, id, _)| {
                    *server == source && stun::mapped_address(&buffer[..size], *id).is_ok()
                }) else { continue };
                let (_, id, _) = pending.swap_remove(index);
                let Ok(address) = stun::mapped_address(&buffer[..size], id) else { continue };
                if let Ok(candidate) = Candidate::server_reflexive(address, local, "udp") {
                    candidates.push(candidate);
                    reflexive.send_replace(true);
                }
                if pending.is_empty() { return Ok(candidates); }
            }
            _ = changed.changed(), if !shortened => {},
            _ = tokio::time::sleep_until(deadline) => return Ok(candidates),
            _ = tokio::time::sleep_until(resend) => {
                for (server, _, request) in &pending {
                    let _ = socket.send_to(request, server).await;
                }
                resend = tokio::time::Instant::now() + stun::DEFAULT_RESEND;
            }
        }
    }
}

async fn create(
    locals: &[SocketAddr],
    config: &rtc::Config,
    servers: &[SocketAddr],
) -> Result<(Rtc, Vec<Arc<UdpSocket>>), Error> {
    config.validate().map_err(|_| Error::Config)?;
    if servers.len() > MAX_STUN_SERVERS
        || locals.is_empty()
        || locals.len() > config.max_interfaces
        || locals
            .iter()
            .any(|local| local.ip().is_unspecified() || local.ip().is_multicast())
    {
        return Err(Error::Config);
    }
    let provider = Arc::new(keywire_rtc_crypto::default_provider());
    let cert = provider
        .dtls_provider
        .generate_certificate()
        .ok_or(Error::Config)?;
    let mut builder = Rtc::builder()
        .set_crypto_provider(provider)
        .set_dtls_cert(cert)
        .set_sctp_max_message_size(MAX_WIRE_MESSAGE as u32)
        .set_sctp_max_buffered_amount(MAX_WIRE_MESSAGE * 2);
    builder.set_initial_stun_rto(Duration::from_millis(200));
    builder.set_max_stun_rto(Duration::from_millis(200));
    builder.set_max_stun_retransmits(usize::from(config.binding_requests - 1));
    let mut rtc = builder.build(Instant::now());
    let mut sockets = Vec::with_capacity(locals.len());
    for (index, &local) in locals.iter().enumerate() {
        if locals[..index].contains(&local) {
            continue;
        }
        let socket = match UdpSocket::bind(local).await {
            Ok(socket) => socket,
            Err(error) if locals.len() == 1 => return Err(error.into()),
            Err(_) => continue,
        };
        let address = socket.local_addr()?;
        if let Ok(candidate) = Candidate::host(address, "udp") {
            rtc.add_local_candidate(candidate);
            sockets.push(Arc::new(socket));
        }
    }
    if sockets.is_empty() {
        return Err(Error::Config);
    }
    let (reflexive, _) = watch::channel(false);
    let gathers = sockets
        .iter()
        .map(|socket| gather(socket, servers, config, &reflexive));
    for candidates in futures_util::future::join_all(gathers)
        .await
        .into_iter()
        .flatten()
    {
        for candidate in candidates {
            rtc.add_local_candidate(candidate);
        }
    }
    Ok((rtc, sockets))
}

/// Offer a negotiated channel using an already established signalling path.
///
/// `local` must name a concrete local IP address; port zero chooses an ephemeral port.
pub async fn offer<P: Path>(
    signal: &P,
    local: SocketAddr,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    offer_with_stun(signal, local, &[], config).await
}

/// Offer a channel, gathering server-reflexive candidates from at most twenty STUN addresses.
pub async fn offer_with_stun<P: Path>(
    signal: &P,
    local: SocketAddr,
    servers: &[SocketAddr],
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    offer_with_mapping(signal, local, servers, None, config).await
}

/// Offer a channel with STUN servers and an optional router mapper.
pub async fn offer_with_mapping<P: Path>(
    signal: &P,
    local: SocketAddr,
    servers: &[SocketAddr],
    mapper: Option<&rtc_portmap::Mapper>,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    offer_with_interfaces(signal, &[local], servers, mapper, config).await
}

/// Offer a channel on a bounded set of local interface addresses.
pub async fn offer_with_interfaces<P: Path>(
    signal: &P,
    locals: &[SocketAddr],
    servers: &[SocketAddr],
    mapper: Option<&rtc_portmap::Mapper>,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    tokio::time::timeout(config.setup_timeout, async {
        let (mut engine, sockets) = create(locals, config, servers).await?;
        let mut changes = engine.sdp_api();
        let id = changes.add_channel_with_config(channel_config());
        let (offer, pending) = changes.apply().ok_or(Error::Config)?;
        let description = offer.to_sdp_string();
        let (description, lease) = mapped_description(&description, mapper).await?;
        let answer = rtc_signal::offer(signal, &description, config).await?;
        let answer = SdpAnswer::from_sdp_string(&answer).map_err(error)?;
        engine
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(error)?;
        start(engine, sockets, id, lease, config).await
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
    answer_with_stun(signal, local, &[], config).await
}

/// Answer a channel, gathering server-reflexive candidates from at most twenty STUN addresses.
pub async fn answer_with_stun<P: Path>(
    signal: &P,
    local: SocketAddr,
    servers: &[SocketAddr],
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    answer_with_mapping(signal, local, servers, None, config).await
}

/// Answer a channel with STUN servers and an optional router mapper.
pub async fn answer_with_mapping<P: Path>(
    signal: &P,
    local: SocketAddr,
    servers: &[SocketAddr],
    mapper: Option<&rtc_portmap::Mapper>,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    answer_with_interfaces(signal, &[local], servers, mapper, config).await
}

/// Answer a channel on a bounded set of local interface addresses.
pub async fn answer_with_interfaces<P: Path>(
    signal: &P,
    locals: &[SocketAddr],
    servers: &[SocketAddr],
    mapper: Option<&rtc_portmap::Mapper>,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    tokio::time::timeout(config.setup_timeout, async {
        config.validate().map_err(|_| Error::Config)?;
        if servers.len() > MAX_STUN_SERVERS
            || locals.is_empty()
            || locals.len() > config.max_interfaces
        {
            return Err(Error::Config);
        }
        let offer = rtc_signal::receive(signal, config).await?;
        let offer = parse_offer(&offer, config)?;
        answer_received(signal, offer, locals, servers, mapper, config).await
    })
    .await
    .map_err(|_| Error::Timeout)?
}

pub(crate) fn parse_offer(offer: &str, config: &rtc::Config) -> Result<SdpOffer, Error> {
    config.validate().map_err(|_| Error::Config)?;
    if offer.len() > config.max_description {
        return Err(rtc_signal::Error::Description.into());
    }
    SdpOffer::from_sdp_string(offer).map_err(error)
}

pub(crate) async fn answer_received<P: Path>(
    signal: &P,
    offer: SdpOffer,
    locals: &[SocketAddr],
    servers: &[SocketAddr],
    mapper: Option<&rtc_portmap::Mapper>,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    tokio::time::timeout(config.setup_timeout, async {
        config.validate().map_err(|_| Error::Config)?;
        let (mut engine, sockets) = create(locals, config, servers).await?;
        let answer = engine.sdp_api().accept_offer(offer).map_err(error)?;
        let mut changes = engine.sdp_api();
        let id = changes.add_channel_with_config(channel_config());
        if changes.apply().is_some() {
            return Err(Error::Config);
        }
        let description = answer.to_sdp_string();
        let (description, lease) = mapped_description(&description, mapper).await?;
        rtc_signal::send(signal, &description, config).await?;
        // A mux reset can overtake queued stream data. Keep signaling open
        // until the channel opens, so the peer receives the complete answer.
        let path = start(engine, sockets, id, lease, config).await?;
        let _ = signal.close().await;
        Ok(path)
    })
    .await
    .map_err(|_| Error::Timeout)?
}

async fn mapped_description(
    description: &str,
    mapper: Option<&rtc_portmap::Mapper>,
) -> Result<(String, Option<rtc_portmap::Lease>), Error> {
    match mapper {
        Some(mapper) => Ok(mapper.map_path(description).await?),
        None => Ok((description.to_owned(), None)),
    }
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
    lease: Arc<StdMutex<Option<rtc_portmap::Lease>>>,
}
struct LeaseGuard(Arc<StdMutex<Option<rtc_portmap::Lease>>>);
impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }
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
        self.lease
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        Ok(())
    }
}
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "rtc channel closed")
}
async fn start(
    engine: Rtc,
    sockets: Vec<Arc<UdpSocket>>,
    id: ChannelId,
    lease: Option<rtc_portmap::Lease>,
    config: &rtc::Config,
) -> Result<RtcPath<Channel>, Error> {
    let (writes, write_rx) = mpsc::channel(1);
    let (read_tx, reads) = mpsc::channel(1);
    let (closed_tx, closed_rx) = watch::channel(false);
    let (opened_tx, opened_rx) = oneshot::channel();
    let lease = Arc::new(StdMutex::new(lease));
    let channel = Channel {
        writes,
        reads: Mutex::new(reads),
        closed: closed_tx,
        lease: lease.clone(),
    };
    tokio::spawn(run(
        engine,
        sockets,
        id,
        write_rx,
        read_tx,
        RunControl {
            closed: closed_rx,
            opened: opened_tx,
            lease,
            max_datagrams: config.max_datagrams,
            max_datagram_size: config.max_datagram_size,
        },
    ));
    opened_rx
        .await
        .map_err(|_| Error::Transport("channel closed before opening".into()))?;
    Ok(RtcPath::new(channel))
}
struct RunControl {
    closed: watch::Receiver<bool>,
    opened: oneshot::Sender<()>,
    lease: Arc<StdMutex<Option<rtc_portmap::Lease>>>,
    max_datagrams: usize,
    max_datagram_size: usize,
}

struct Datagram {
    bytes: Vec<u8>,
    source: SocketAddr,
    destination: SocketAddr,
}

struct Readers(Vec<tokio::task::JoinHandle<()>>);
impl Drop for Readers {
    fn drop(&mut self) {
        for reader in &self.0 {
            reader.abort();
        }
    }
}

async fn run(
    mut engine: Rtc,
    sockets: Vec<Arc<UdpSocket>>,
    id: ChannelId,
    mut writes: mpsc::Receiver<Write>,
    reads: mpsc::Sender<Vec<u8>>,
    control: RunControl,
) {
    let _lease = LeaseGuard(control.lease);
    let mut closed_rx = control.closed;
    let mut opened = Some(control.opened);
    let mut pending: Option<Write> = None;
    // A full wire message spans many UDP packets. Leave room for a burst
    // while keeping the total number of queued datagrams fixed.
    let (packets, mut incoming) = mpsc::channel(control.max_datagrams);
    let mut readers = Vec::with_capacity(sockets.len());
    for socket in &sockets {
        let socket = socket.clone();
        let packets = packets.clone();
        let max_datagram_size = control.max_datagram_size;
        readers.push(tokio::spawn(async move {
            let Ok(destination) = socket.local_addr() else {
                return;
            };
            let mut buffer = vec![0; max_datagram_size];
            loop {
                let Ok((size, source)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                if let Ok(permit) = packets.try_reserve() {
                    permit.send(Datagram {
                        bytes: buffer[..size].to_vec(),
                        source,
                        destination,
                    });
                }
            }
        }));
    }
    drop(packets);
    let _readers = Readers(readers);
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
                    let socket = sockets
                        .iter()
                        .find(|socket| socket.local_addr().ok() == Some(packet.source))
                        .or_else(|| {
                            sockets.iter().find(|socket| {
                                socket.local_addr().ok().is_some_and(|address| {
                                    address.is_ipv4() == packet.destination.is_ipv4()
                                })
                            })
                        });
                    let Some(socket) = socket else { return };
                    // A candidate can be unreachable while another interface
                    // works. ICE retries and ranks those pairs independently.
                    let _ = socket.send_to(&packet.contents, packet.destination).await;
                }
                Ok(Output::Event(Event::ChannelOpen(channel, _))) if channel == id => {
                    if let Some(opened) = opened.take() {
                        let _ = opened.send(());
                    }
                }
                Ok(Output::Event(Event::ChannelData(data))) if data.id == id => {
                    if !data.binary || data.data.len() > MAX_WIRE_MESSAGE {
                        return;
                    }
                    // A slow reader applies backpressure rather than losing a
                    // valid message or closing the connection. Retain at most
                    // this one message while waiting for the bounded queue.
                    tokio::select! {
                        result = reads.send(data.data) => if result.is_err() { return; },
                        _ = closed_rx.changed() => return,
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
            received = incoming.recv() => {
                let Some(received) = received else { return };
                if let Ok(packet) = Receive::new(Protocol::Udp, received.source, received.destination, &received.bytes)
                    && engine.handle_input(Input::Receive(Instant::now(), packet)).is_err()
                {
                    return;
                }
            }
            _ = tokio::time::sleep_until(deadline.into()) => { if engine.handle_input(Input::Timeout(Instant::now())).is_err() { return; } }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closing_a_channel_releases_its_router_mapping_once() {
        let (lease, released) = rtc_portmap::test_lease();
        let (writes, _write_rx) = mpsc::channel(1);
        let (_read_tx, reads) = mpsc::channel(1);
        let (closed, _) = watch::channel(false);
        let channel = Channel {
            writes,
            reads: Mutex::new(reads),
            closed,
            lease: Arc::new(StdMutex::new(Some(lease))),
        };
        channel.close().await.unwrap();
        released.await.unwrap();
        channel.close().await.unwrap();
        assert!(channel.lease.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn transport_failure_releases_its_router_mapping() {
        let (lease, released) = rtc_portmap::test_lease();
        let shared = Arc::new(StdMutex::new(Some(lease)));
        let guard = LeaseGuard(shared.clone());
        drop(guard);
        released.await.unwrap();
        assert!(shared.lock().unwrap().is_none());
    }
}
