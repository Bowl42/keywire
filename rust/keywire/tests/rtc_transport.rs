use keywire::{
    path::{FramedStream, MAX_WIRE_MESSAGE, Path},
    rtc, rtc_portmap, rtc_transport, stun,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

#[tokio::test]
async fn negotiated_channels_exchange_binary_messages() {
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let config = rtc::Config::default();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (offer, answer) = tokio::join!(
        rtc_transport::offer(&a, addr, &config),
        rtc_transport::answer(&b, addr, &config)
    );
    let offer = offer.unwrap();
    let answer = answer.unwrap();
    let message = vec![0x5a; MAX_WIRE_MESSAGE];
    offer.send(&message).await.unwrap();
    let mut received = vec![0; MAX_WIRE_MESSAGE];
    let size = tokio::time::timeout(Duration::from_secs(5), answer.receive(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..size], message);
    answer.send(b"reply").await.unwrap();
    let size = tokio::time::timeout(Duration::from_secs(5), offer.receive(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..size], b"reply");
    offer.close().await.unwrap();
    answer.close().await.unwrap();
}

#[tokio::test]
async fn stun_gathering_uses_the_data_socket_and_does_not_wait_for_a_silent_server() {
    use tokio::net::UdpSocket;
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server = UdpSocket::bind(local).await.unwrap();
    let live = server.local_addr().unwrap();
    let silent = UdpSocket::bind(local).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let (observed_tx, observed_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut buffer = [0; 1500];
        let (n, source) = server.recv_from(&mut buffer).await.unwrap();
        assert!(n >= 20);
        let id: [u8; 12] = buffer[8..20].try_into().unwrap();
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), source.port());
        server
            .send_to(&stun::binding_response(id, mapped), source)
            .await
            .unwrap();
        let _ = observed_tx.send(source);
    });
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let config = rtc::Config {
        gather_wait: Duration::from_secs(2),
        gather_after_reflexive: Duration::from_millis(50),
        ..Default::default()
    };
    let start = tokio::time::Instant::now();
    let offer = tokio::spawn(async move {
        rtc_transport::offer_with_stun(&a, local, &[live, silent_addr], &config).await
    });
    let mut frame = vec![0; rtc::MAX_DESCRIPTION];
    let n = tokio::time::timeout(Duration::from_secs(1), b.receive(&mut frame))
        .await
        .unwrap()
        .unwrap();
    let description = std::str::from_utf8(&frame[..n]).unwrap();
    let observed = observed_rx.await.unwrap();
    assert!(description.contains(" typ srflx"), "{description}");
    assert!(description.contains(&format!("127.0.0.2 {} typ srflx", observed.port())));
    assert!(description.contains(&format!("127.0.0.1 {} typ host", observed.port())));
    assert!(start.elapsed() < Duration::from_secs(1));
    offer.abort();
    server_task.await.unwrap();
}

#[tokio::test]
async fn stun_server_limit_is_checked_before_binding() {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (a, _) = tokio::io::duplex(32);
    let signal = FramedStream::new(a);
    let servers = [local; 21];
    assert!(matches!(
        rtc_transport::offer_with_stun(&signal, local, &servers, &rtc::Config::default()).await,
        Err(rtc_transport::Error::Config)
    ));
}

#[tokio::test]
async fn answer_rejects_oversized_offer_before_contacting_stun() {
    use tokio::io::AsyncWriteExt;
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let stun = tokio::net::UdpSocket::bind(local).await.unwrap();
    let server = stun.local_addr().unwrap();
    let (a, mut b) = tokio::io::duplex(32);
    b.write_all(&((rtc::MAX_DESCRIPTION + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    let signal = FramedStream::new(a);
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        rtc_transport::answer_with_stun(&signal, local, &[server], &rtc::Config::default()),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(rtc_transport::Error::Signal(_))));
    let mut packet = [0; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), stun.recv_from(&mut packet))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn first_reflexive_candidate_shortens_gathering_on_every_interface() {
    let v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let v6: SocketAddr = "[::1]:0".parse().unwrap();
    let Ok(silent) = tokio::net::UdpSocket::bind(v6).await else {
        return;
    };
    let live = tokio::net::UdpSocket::bind(v4).await.unwrap();
    let servers = [live.local_addr().unwrap(), silent.local_addr().unwrap()];
    let serving = tokio::spawn(async move {
        let mut request = [0; 1500];
        let (size, source) = live.recv_from(&mut request).await.unwrap();
        assert!(size >= 20);
        let id = request[8..20].try_into().unwrap();
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), source.port());
        live.send_to(&stun::binding_response(id, mapped), source)
            .await
            .unwrap();
    });
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let config = rtc::Config {
        gather_wait: Duration::from_secs(2),
        gather_after_reflexive: Duration::from_millis(50),
        ..Default::default()
    };
    let offer = tokio::spawn(async move {
        rtc_transport::offer_with_interfaces(&a, &[v4, v6], &servers, None, &config).await
    });
    let mut frame = vec![0; rtc::MAX_DESCRIPTION];
    let n = tokio::time::timeout(Duration::from_secs(1), b.receive(&mut frame))
        .await
        .unwrap()
        .unwrap();
    let description = std::str::from_utf8(&frame[..n]).unwrap();
    assert!(description.contains(" typ srflx"));
    offer.abort();
    serving.abort();
}

#[tokio::test]
async fn offer_checks_the_router_mapper_before_sending_the_description() {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (a, b) = tokio::io::duplex(128 * 1024);
    let signal = FramedStream::new(a);
    let other = FramedStream::new(b);
    let mapper = rtc_portmap::Mapper::new(rtc_portmap::Config {
        max_description: 1,
        ..Default::default()
    });
    assert!(matches!(
        rtc_transport::offer_with_mapping(
            &signal,
            local,
            &[],
            Some(&mapper),
            &rtc::Config::default()
        )
        .await,
        Err(rtc_transport::Error::PortMap(_))
    ));
    let mut bytes = [0; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), other.receive(&mut bytes))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn channel_uses_ipv6_when_the_other_peer_has_no_ipv4_candidate() {
    let v4: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let v6: SocketAddr = "[::1]:0".parse().unwrap();
    if tokio::net::UdpSocket::bind(v6).await.is_err() {
        return;
    }
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let config = rtc::Config {
        setup_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let offered = [v4, v6];
    let answered = [v6];
    let (offer, answer) = tokio::join!(
        rtc_transport::offer_with_interfaces(&a, &offered, &[], None, &config),
        rtc_transport::answer_with_interfaces(&b, &answered, &[], None, &config)
    );
    let offer = offer.unwrap();
    let answer = answer.unwrap();
    offer.send(b"ipv6").await.unwrap();
    let mut received = [0; 8];
    let n = tokio::time::timeout(Duration::from_secs(5), answer.receive(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..n], b"ipv6");
    offer.close().await.unwrap();
    answer.close().await.unwrap();
}

#[tokio::test]
async fn interface_count_is_checked_before_opening_sockets() {
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (a, _) = tokio::io::duplex(32);
    let signal = FramedStream::new(a);
    let config = rtc::Config {
        max_interfaces: 1,
        ..Default::default()
    };
    assert!(matches!(
        rtc_transport::offer_with_interfaces(&signal, &[local, local], &[], None, &config).await,
        Err(rtc_transport::Error::Config)
    ));
}

#[tokio::test]
async fn slow_reader_preserves_messages_and_connection() {
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let config = rtc::Config::default();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (offer, answer) = tokio::join!(
        rtc_transport::offer(&a, addr, &config),
        rtc_transport::answer(&b, addr, &config)
    );
    let offer = offer.unwrap();
    let answer = answer.unwrap();
    offer.send(b"first").await.unwrap();
    offer.send(b"second").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut received = [0; 32];
    for expected in [&b"first"[..], &b"second"[..]] {
        let size = tokio::time::timeout(Duration::from_secs(5), answer.receive(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..size], expected);
    }
    answer.send(b"reply").await.unwrap();
    let size = tokio::time::timeout(Duration::from_secs(5), offer.receive(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..size], b"reply");
    offer.close().await.unwrap();
    answer.close().await.unwrap();
}
