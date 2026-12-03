//! UDP and SCTP driver for a negotiated WebRTC data channel.

use crate::{
    path::{DataChannel, MAX_WIRE_MESSAGE, Path, RtcPath},
    rtc, rtc_signal,
};
use std::{future::poll_fn, io, net::SocketAddr, sync::Arc, task::Poll, time::Instant};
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
async fn create(
    local: SocketAddr,
    config: &rtc::Config,
) -> Result<(Rtc, Vec<Arc<UdpSocket>>), Error> {
    config.validate().map_err(|_| Error::Config)?;
    if local.ip().is_unspecified() || local.ip().is_multicast() {
        return Err(Error::Config);
    }
    let mut sockets = Vec::with_capacity(config.max_local_candidates);
    sockets.push(Arc::new(UdpSocket::bind(local).await?));
    for &ip in &config.local_candidates {
        if ip.is_unspecified()
            || ip.is_multicast()
            || ip == local.ip()
            || sockets
                .iter()
                .any(|socket| socket.local_addr().is_ok_and(|address| address.ip() == ip))
        {
            continue;
        }
        if let Ok(socket) = UdpSocket::bind(SocketAddr::new(ip, 0)).await {
            sockets.push(Arc::new(socket));
        }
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
    builder.set_initial_stun_rto(config.binding_interval);
    builder.set_max_stun_rto(config.binding_interval);
    builder.set_max_stun_retransmits(usize::from(config.binding_requests.saturating_sub(1)));
    let mut rtc = builder.build(Instant::now());
    let mut gathers = tokio::task::JoinSet::new();
    let mut resolvers = tokio::task::JoinSet::new();
    for hostname in &config.stun_hostnames {
        let hostname = hostname.clone();
        let timeout = config.gather_wait;
        resolvers.spawn(async move {
            match tokio::time::timeout(timeout, tokio::net::lookup_host(hostname)).await {
                Ok(Ok(addresses)) => first_per_family(addresses),
                _ => [None; 2],
            }
        });
    }
    let mut servers = Servers {
        addresses: config.stun_servers.clone(),
        finished: resolvers.is_empty(),
    };
    let (server_tx, server_rx) = watch::channel(servers.clone());
    let (reflexive, _) = watch::channel(false);
    for socket in &sockets {
        let address = socket.local_addr()?;
        rtc.add_local_candidate(Candidate::host(address, "udp").map_err(error)?);
        let socket = socket.clone();
        let config = config.clone();
        let reflexive = reflexive.clone();
        let servers = server_rx.clone();
        gathers.spawn(async move { gather(&socket, address, &config, reflexive, servers).await });
    }
    while !gathers.is_empty() {
        tokio::select! {
            result = gathers.join_next() => if let Some(result) = result {
                for candidate in result.map_err(error)?? { rtc.add_local_candidate(candidate); }
            },
            result = resolvers.join_next(), if !resolvers.is_empty() => {
                if let Some(Ok(pair)) = result {
                    for address in pair.into_iter().flatten() {
                        if servers.addresses.len() == config.max_stun_servers { break; }
                        if !servers.addresses.contains(&address) { servers.addresses.push(address); }
                    }
                }
                servers.finished = resolvers.is_empty();
                server_tx.send_replace(servers.clone());
            }
        }
    }
    Ok((rtc, sockets))
}

#[derive(Clone)]
struct Servers {
    addresses: Vec<SocketAddr>,
    finished: bool,
}
fn first_per_family(addresses: impl IntoIterator<Item = SocketAddr>) -> [Option<SocketAddr>; 2] {
    let mut result = [None; 2];
    for address in addresses {
        let index = usize::from(address.is_ipv6());
        if result[index].is_none() {
            result[index] = Some(address);
        }
        if result.iter().all(Option::is_some) {
            break;
        }
    }
    result
}

async fn gather(
    socket: &UdpSocket,
    local: SocketAddr,
    config: &rtc::Config,
    reflexive: watch::Sender<bool>,
    mut servers: watch::Receiver<Servers>,
) -> Result<Vec<Candidate>, Error> {
    let mut candidates = Vec::with_capacity(config.max_stun_servers);
    let mut pending = Vec::with_capacity(config.max_stun_servers);
    let end = tokio::time::Instant::now() + config.gather_wait;
    let mut seen_reflexive = reflexive.subscribe();
    let mut deadline = if *seen_reflexive.borrow() {
        end.min(tokio::time::Instant::now() + config.gather_after_reflexive)
    } else {
        end
    };
    let mut retry = tokio::time::Instant::now() + config.stun_retry_interval;
    let mut buffer = [0u8; 1500];
    loop {
        let current = servers.borrow_and_update().clone();
        for server in current.addresses {
            if server.is_ipv4() != local.is_ipv4()
                || pending.iter().any(|(existing, _, _)| *existing == server)
            {
                continue;
            }
            let mut id = [0; 12];
            getrandom::fill(&mut id).map_err(error)?;
            let _ = socket
                .send_to(&crate::stun::binding_request(id), server)
                .await;
            pending.push((server, id, false));
        }
        if current.finished && pending.iter().all(|(_, _, answered)| *answered) {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            changed = servers.changed(), if !current.finished => if changed.is_err() { break; },
            changed = seen_reflexive.changed(), if !*seen_reflexive.borrow() => {
                if changed.is_ok() { deadline = deadline.min(tokio::time::Instant::now() + config.gather_after_reflexive); }
            }
            _ = tokio::time::sleep_until(retry) => {
                for (server, id, answered) in &pending {
                    if !answered { let _ = socket.send_to(&crate::stun::binding_request(*id), *server).await; }
                }
                retry = tokio::time::Instant::now() + config.stun_retry_interval;
            }
            received = socket.recv_from(&mut buffer), if !pending.is_empty() => {
                let (n, source) = received?;
                for (server, id, answered) in &mut pending {
                    if !*answered && source == *server
                        && let Ok(mapped) = crate::stun::mapped_address(&buffer[..n], *id) {
                        *answered = true;
                        reflexive.send_replace(true);
                        if let Ok(candidate) = Candidate::server_reflexive(mapped, local, "udp") { candidates.push(candidate); }
                        deadline = deadline.min(tokio::time::Instant::now() + config.gather_after_reflexive);
                        break;
                    }
                }
            }
        }
    }
    Ok(candidates)
}
async fn mapped(
    sdp: String,
    config: &rtc::Config,
) -> Result<(String, Option<crate::rtc_portmap::Lease>), Error> {
    match &config.port_mapper {
        Some(mapper) => mapper.map_path(&sdp).await.map_err(error),
        None => Ok((sdp, None)),
    }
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
        let (offer, lease) = mapped(offer.to_sdp_string(), config).await?;
        let answer = rtc_signal::offer(signal, &offer, config).await?;
        let answer = SdpAnswer::from_sdp_string(&answer).map_err(error)?;
        engine
            .sdp_api()
            .accept_answer(pending, answer)
            .map_err(error)?;
        start(engine, socket, id, lease, config.channel_queue).await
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
        let offer = rtc_signal::receive(signal, config).await?;
        let offer = SdpOffer::from_sdp_string(&offer).map_err(error)?;
        let (mut engine, socket) = create(local, config).await?;
        let answer = engine.sdp_api().accept_offer(offer).map_err(error)?;
        let mut changes = engine.sdp_api();
        let id = changes.add_channel_with_config(channel_config());
        if changes.apply().is_some() {
            return Err(Error::Config);
        }
        let (answer, lease) = mapped(answer.to_sdp_string(), config).await?;
        rtc_signal::send(signal, &answer, config).await?;
        start(engine, socket, id, lease, config.channel_queue).await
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
    lease: std::sync::Mutex<Option<crate::rtc_portmap::Lease>>,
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
        self.lease.lock().unwrap_or_else(|e| e.into_inner()).take();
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
    lease: Option<crate::rtc_portmap::Lease>,
    queue: usize,
) -> Result<RtcPath<Channel>, Error> {
    let (writes, write_rx) = mpsc::channel(queue);
    let (read_tx, reads) = mpsc::channel(queue);
    let (closed_tx, closed_rx) = watch::channel(false);
    let (opened_tx, opened_rx) = oneshot::channel();
    let channel = Channel {
        writes,
        reads: Mutex::new(reads),
        closed: closed_tx,
        lease: std::sync::Mutex::new(lease),
    };
    tokio::spawn(run(
        engine, sockets, id, write_rx, read_tx, closed_rx, opened_tx,
    ));
    opened_rx
        .await
        .map_err(|_| Error::Transport("channel closed before opening".into()))?;
    Ok(RtcPath::new(channel))
}
async fn run(
    mut engine: Rtc,
    sockets: Vec<Arc<UdpSocket>>,
    id: ChannelId,
    mut writes: mpsc::Receiver<Write>,
    reads: mpsc::Sender<Vec<u8>>,
    mut closed_rx: watch::Receiver<bool>,
    opened: oneshot::Sender<()>,
) {
    let mut opened = Some(opened);
    let mut pending: Option<Write> = None;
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
                    if let Some(socket) = sockets
                        .iter()
                        .find(|socket| socket.local_addr().ok() == Some(packet.source))
                    {
                        let _ = socket.send_to(&packet.contents, packet.destination).await;
                    }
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
                    tokio::select! {
                        result = reads.send(data.data) => if result.is_err() { return; },
                        _ = closed_rx.changed() => return,
                    }
                }
                Ok(Output::Event(Event::ChannelClose(channel))) if channel == id => return,
                Ok(Output::Event(Event::IceConnectionStateChange(
                    str0m::IceConnectionState::Disconnected,
                ))) => {
                    return;
                }
                Ok(Output::Event(_)) => {}
                Err(_) => return,
            }
        };
        tokio::select! {
            _ = closed_rx.changed() => return,
            item = writes.recv(), if pending.is_none() => match item { Some(item) => pending = Some(item), None => return },
            received = receive_any(&sockets, &mut buffer) => {
                let Ok((size, source, destination)) = received else { return };
                if let Ok(packet) = Receive::new(Protocol::Udp, source, destination, &buffer[..size])
                    && engine.handle_input(Input::Receive(Instant::now(), packet)).is_err() { return; }
            }
            _ = tokio::time::sleep_until(deadline.into()) => { if engine.handle_input(Input::Timeout(Instant::now())).is_err() { return; } }
        }
    }
}

async fn receive_any(
    sockets: &[Arc<UdpSocket>],
    buffer: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    poll_fn(|cx| {
        for socket in sockets {
            let mut buf = tokio::io::ReadBuf::new(buffer);
            match socket.poll_recv_from(cx, &mut buf) {
                Poll::Ready(Ok(source)) => {
                    return Poll::Ready(
                        socket
                            .local_addr()
                            .map(|destination| (buf.filled().len(), source, destination)),
                    );
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_resolution_selects_one_address_per_family() {
        let v4: SocketAddr = "192.0.2.1:3478".parse().unwrap();
        let second: SocketAddr = "192.0.2.2:3478".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        assert_eq!(first_per_family([v4, second, v6]), [Some(v4), Some(v6)]);
        assert_eq!(first_per_family([v6]), [None, Some(v6)]);
        assert_eq!(first_per_family([]), [None, None]);
    }

    #[tokio::test]
    async fn reflexive_candidate_bounds_wait_for_pending_dns() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut packet = [0; 1500];
            let (_, from) = server.recv_from(&mut packet).await.unwrap();
            let id = packet[8..20].try_into().unwrap();
            let response = crate::stun::binding_response(id, "198.51.100.7:45000".parse().unwrap());
            server.send_to(&response, from).await.unwrap();
        });
        let config = rtc::Config {
            gather_wait: std::time::Duration::from_secs(1),
            gather_after_reflexive: std::time::Duration::from_millis(20),
            ..Default::default()
        };
        let (reflexive, _) = watch::channel(false);
        let (_server_tx, server_rx) = watch::channel(Servers {
            addresses: vec![server_addr],
            finished: false,
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            gather(&socket, local, &config, reflexive, server_rx),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(result.len(), 1);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn gathers_server_reflexive_candidate_on_channel_socket() {
        gather_candidate(false).await;
        gather_candidate(true).await;
    }

    async fn gather_candidate(use_hostname: bool) {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut packet = [0u8; 1500];
            let (size, from) = server.recv_from(&mut packet).await.unwrap();
            assert!(size >= 20);
            let id: [u8; 12] = packet[8..20].try_into().unwrap();
            let response = crate::stun::binding_response(id, "198.51.100.7:45000".parse().unwrap());
            server.send_to(&response, from).await.unwrap();
            from
        });
        let config = rtc::Config {
            stun_servers: if use_hostname {
                vec![]
            } else {
                vec![server_addr]
            },
            stun_hostnames: if use_hostname {
                vec![server_addr.to_string()]
            } else {
                vec![]
            },
            ..rtc::Config::default()
        };
        let (mut engine, socket) = create("127.0.0.1:0".parse().unwrap(), &config)
            .await
            .unwrap();
        assert_eq!(task.await.unwrap(), socket[0].local_addr().unwrap());
        let mut changes = engine.sdp_api();
        changes.add_channel_with_config(channel_config());
        let (offer, _) = changes.apply().unwrap();
        let sdp = offer.to_sdp_string();
        assert!(sdp.contains("198.51.100.7 45000 typ srflx"), "{sdp}");
    }
}
