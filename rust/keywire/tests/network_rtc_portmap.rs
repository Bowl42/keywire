//! Router mapping cases corresponding to Go's WebRTC port-mapping tests.
use keywire::{
    path::{FramedStream, Path},
    rtc,
    rtc_portmap::{Config, Mapper},
    rtc_transport,
};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc};

const SDP: &str =
    "v=0\r\na=candidate:1 1 udp 2130706431 127.0.0.1 40002 typ host\r\na=end-of-candidates\r\n";

async fn router(
    answer: Arc<AtomicBool>,
) -> (
    Mapper,
    mpsc::Receiver<(u32, u16)>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let (events, received) = mpsc::channel(8);
    let maps = Arc::new(AtomicUsize::new(0));
    let count = maps.clone();
    let task = tokio::spawn(async move {
        let mut request = [0u8; 1500];
        loop {
            let (size, source) = socket.recv_from(&mut request).await.unwrap();
            if size < 60 || request[0] != 2 || request[1] != 1 {
                continue;
            }
            let lifetime = u32::from_be_bytes(request[4..8].try_into().unwrap());
            let port = u16::from_be_bytes(request[40..42].try_into().unwrap());
            if lifetime > 0 {
                count.fetch_add(1, Ordering::SeqCst);
            }
            if !answer.load(Ordering::SeqCst) {
                continue;
            }
            let mut response = request[..60].to_vec();
            response[1] = 0x81;
            response[42..44].copy_from_slice(&61000u16.to_be_bytes());
            response[44..60]
                .copy_from_slice(&Ipv4Addr::new(203, 0, 113, 1).to_ipv6_mapped().octets());
            socket.send_to(&response, source).await.unwrap();
            let _ = events.send((lifetime, port)).await;
        }
    });
    let mut config = Config {
        gateway: Some(Ipv4Addr::LOCALHOST),
        wait: Duration::from_secs(2),
        ..Default::default()
    };
    config.portmap.gateway_port = port;
    config.portmap.ssdp = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    config.portmap.udp_wait = Duration::from_millis(300);
    config.portmap.resend = Duration::from_secs(1);
    config.portmap.ssdp_wait = Duration::from_millis(30);
    config.portmap.http_wait = Duration::from_millis(30);
    (Mapper::new(config), received, maps, task)
}

#[tokio::test]
async fn mapped_candidate_is_removed_when_the_lease_ends() {
    let (mapper, mut events, _, task) = router(Arc::new(AtomicBool::new(true))).await;
    let (description, lease) = mapper.map_path(SDP).await.unwrap();
    assert!(description.contains("a=candidate:keywiremap 1 udp 1694498815 203.0.113.1 61000 typ srflx raddr 127.0.0.1 rport 40002"));
    assert_eq!(events.recv().await.unwrap(), (7200, 40002));
    drop(lease.unwrap());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap(),
        (0, 40002)
    );
    task.abort();
}

#[tokio::test]
async fn refusing_router_is_not_retried_until_network_change() {
    let answer = Arc::new(AtomicBool::new(false));
    let (mapper, mut events, maps, task) = router(answer.clone()).await;
    for _ in 0..3 {
        let (description, lease) = mapper.map_path(SDP).await.unwrap();
        assert_eq!(description, SDP);
        assert!(lease.is_none());
    }
    assert_eq!(maps.load(Ordering::SeqCst), 1);
    answer.store(true, Ordering::SeqCst);
    mapper.request_reset();
    let (description, lease) = mapper.map_path(SDP).await.unwrap();
    assert_ne!(description, SDP);
    assert_eq!(events.recv().await.unwrap(), (7200, 40002));
    assert_eq!(maps.load(Ordering::SeqCst), 2);
    drop(lease.unwrap());
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap(),
        (0, 40002)
    );
    task.abort();
}

#[tokio::test]
async fn channel_uses_and_releases_a_real_router_mapping() {
    let (mapper, mut events, _, task) = router(Arc::new(AtomicBool::new(true))).await;
    let local = (Ipv4Addr::LOCALHOST, 0).into();
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let config = rtc::Config {
        port_mapper: Some(mapper.clone()),
        ..Default::default()
    };
    let answer_config = rtc::Config {
        port_mapper: None,
        ..Default::default()
    };
    let (offered, answered) = tokio::join!(
        rtc_transport::offer(&a, local, &config),
        rtc_transport::answer(&b, local, &answer_config)
    );
    let offered = offered.unwrap();
    let answered = answered.unwrap();
    let (lifetime, local_port) = events.recv().await.unwrap();
    assert_eq!(lifetime, 7200);
    assert_ne!(local_port, 0);
    offered.send(b"mapped").await.unwrap();
    let mut data = [0; 6];
    assert_eq!(answered.receive(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"mapped");
    offered.close().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .unwrap(),
        (0, local_port)
    );
    answered.close().await.unwrap();
    task.abort();
}
