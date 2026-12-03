use keywire::{
    netcheck::{self, Config},
    stun,
};
use std::{net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;

async fn server(mapped: SocketAddr) -> (String, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let mut request = [0; 256];
        let (n, peer) = socket.recv_from(&mut request).await.unwrap();
        if n >= 20 {
            let id: [u8; 12] = request[8..20].try_into().unwrap();
            socket
                .send_to(&stun::binding_response(id, mapped), peer)
                .await
                .unwrap();
        }
    });
    (address, task)
}
#[tokio::test]
async fn check_compares_ports_and_preserves_order() {
    let (first, a) = server("192.0.2.1:1001".parse().unwrap()).await;
    let (second, b) = server("192.0.2.1:1002".parse().unwrap()).await;
    let config = Config {
        stun: vec![first.clone(), second.clone()],
        stun_timeout: Duration::from_secs(1),
        portmap_timeout: Duration::from_millis(10),
        ..Config::default()
    };
    let report = netcheck::check(&config).await.unwrap();
    assert_eq!(
        report
            .servers
            .iter()
            .map(|r| r.server.as_str())
            .collect::<Vec<_>>(),
        [first, second]
    );
    assert_eq!(report.ports_vary, Some(true));
    assert_eq!(report.servers[0].ipv4.unwrap().port(), 1001);
    assert_eq!(report.servers[1].ipv4.unwrap().port(), 1002);
    assert!(report.servers.iter().all(|r| r.rtt_ms >= 1));
    a.await.unwrap();
    b.await.unwrap();
}

#[tokio::test]
async fn probes_share_one_ipv4_socket_across_distinct_servers() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let servers = vec![
        first.local_addr().unwrap().to_string(),
        second.local_addr().unwrap().to_string(),
    ];
    let respond = |socket: UdpSocket| {
        tokio::spawn(async move {
            let mut request = [0; 256];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            assert!(size >= 20);
            let id = request[8..20].try_into().unwrap();
            socket
                .send_to(&stun::binding_response(id, peer), peer)
                .await
                .unwrap();
            peer
        })
    };
    let first = respond(first);
    let second = respond(second);
    let report = netcheck::check(&Config {
        stun: servers,
        stun_timeout: Duration::from_secs(1),
        portmap_timeout: Duration::from_millis(10),
        ..Config::default()
    })
    .await
    .unwrap();
    let first = first.await.unwrap();
    let second = second.await.unwrap();
    assert_eq!(first, second);
    assert_eq!(report.servers[0].ipv4, Some(first));
    assert_eq!(report.servers[1].ipv4, Some(second));
    assert_eq!(report.ports_vary, Some(false));
}

#[tokio::test]
async fn mapped_ipv6_server_uses_the_ipv4_socket() {
    let (server, task) = server("192.0.2.4:1234".parse().unwrap()).await;
    let port = server.parse::<SocketAddr>().unwrap().port();
    let address = format!("[::ffff:127.0.0.1]:{port}");
    let config = Config {
        stun: vec![address],
        stun_timeout: Duration::from_secs(1),
        portmap_timeout: Duration::from_millis(10),
        ..Config::default()
    };
    let report = netcheck::check(&config).await.unwrap();
    assert_eq!(report.servers.len(), 1);
    assert_eq!(
        report.servers[0].ipv4,
        Some("192.0.2.4:1234".parse().unwrap())
    );
    assert_eq!(report.servers[0].ipv6, None);
    task.await.unwrap();
}

#[tokio::test]
async fn ipv6_only_answer_reports_ipv6_and_leaves_port_variation_unknown() {
    let Ok(socket) = UdpSocket::bind("[::1]:0").await else {
        // The Go probe leaves IPv6 empty on hosts without an IPv6 socket.
        return;
    };
    let server = socket.local_addr().unwrap().to_string();
    let mapped: SocketAddr = "[2001:db8::42]:4567".parse().unwrap();
    let task = tokio::spawn(async move {
        let mut request = [0; 256];
        let (size, peer) = socket.recv_from(&mut request).await.unwrap();
        assert!(size >= 20);
        let id = request[8..20].try_into().unwrap();
        socket
            .send_to(&stun::binding_response(id, mapped), peer)
            .await
            .unwrap();
    });
    let report = netcheck::check(&Config {
        stun: vec![server.clone()],
        stun_timeout: Duration::from_secs(1),
        portmap_timeout: Duration::from_millis(10),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(report.servers.len(), 1);
    assert_eq!(report.servers[0].server, server);
    assert_eq!(report.servers[0].ipv4, None);
    assert_eq!(report.servers[0].ipv6, Some(mapped));
    assert!(report.servers[0].rtt_ms >= 1);
    assert_eq!(report.ports_vary, None);
    task.await.unwrap();
}

#[tokio::test]
async fn dual_stack_report_prefers_ipv4_rtt_even_when_ipv6_answers_first() {
    let Ok(ipv6) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let port = ipv6.local_addr().unwrap().port();
    let ipv4 = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
    let server = format!("localhost:{port}");
    let (has_v4, has_v6) = tokio::net::lookup_host(&server)
        .await
        .unwrap()
        .fold((false, false), |(v4, v6), addr| {
            (v4 || addr.is_ipv4(), v6 || addr.is_ipv6())
        });
    if !has_v4 || !has_v6 {
        return;
    }
    let answer = |socket: UdpSocket, mapped: SocketAddr, delay: Duration| {
        tokio::spawn(async move {
            let mut request = [0; 256];
            let (size, peer) = socket.recv_from(&mut request).await.unwrap();
            assert!(size >= 20);
            let id = request[8..20].try_into().unwrap();
            tokio::time::sleep(delay).await;
            socket
                .send_to(&stun::binding_response(id, mapped), peer)
                .await
                .unwrap();
        })
    };
    let mapped4 = "192.0.2.1:1234".parse().unwrap();
    let mapped6 = "[2001:db8::1]:4321".parse().unwrap();
    let v4 = answer(ipv4, mapped4, Duration::from_millis(120));
    let v6 = answer(ipv6, mapped6, Duration::ZERO);
    let report = netcheck::check(&Config {
        stun: vec![server],
        stun_timeout: Duration::from_secs(2),
        portmap_timeout: Duration::from_millis(10),
        ..Config::default()
    })
    .await
    .unwrap();
    v4.await.unwrap();
    v6.await.unwrap();
    assert_eq!(report.servers[0].ipv4, Some(mapped4));
    assert_eq!(report.servers[0].ipv6, Some(mapped6));
    assert!(report.servers[0].rtt_ms >= 100);
    assert_eq!(report.ports_vary, None);
}
#[tokio::test]
async fn check_refuses_excessive_inputs_and_invalid_timeouts() {
    let cfg = Config {
        max_servers: 0,
        stun: vec!["127.0.0.1:1".into()],
        ..Config::default()
    };
    assert!(matches!(
        netcheck::check(&cfg).await,
        Err(netcheck::Error::Servers)
    ));
    let cfg = Config {
        stun_timeout: Duration::ZERO,
        ..Config::default()
    };
    assert!(matches!(
        netcheck::check(&cfg).await,
        Err(netcheck::Error::Config)
    ));
}

#[tokio::test]
async fn check_reports_equal_ports_and_preserves_failed_server() {
    let (first, a) = server("192.0.2.1:1001".parse().unwrap()).await;
    let (second, b) = server("192.0.2.2:1001".parse().unwrap()).await;
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_address = silent.local_addr().unwrap().to_string();
    let config = Config {
        stun: vec![first, silent_address.clone(), second],
        stun_timeout: Duration::from_millis(100),
        portmap_timeout: Duration::from_millis(10),
        ..Config::default()
    };
    let report = netcheck::check(&config).await.unwrap();
    assert_eq!(report.ports_vary, Some(false));
    assert_eq!(report.servers.len(), 3);
    assert_eq!(report.servers[1].server, silent_address);
    assert_eq!(report.servers[1].ipv4, None);
    assert_eq!(report.servers[1].ipv6, None);
    assert_eq!(report.servers[1].rtt_ms, 0);
    a.await.unwrap();
    b.await.unwrap();
}

#[tokio::test]
async fn fewer_than_two_ipv4_answers_leave_port_variation_unknown() {
    let (address, task) = server("192.0.2.1:1001".parse().unwrap()).await;
    let config = Config {
        stun: vec![address],
        stun_timeout: Duration::from_secs(1),
        portmap_timeout: Duration::from_millis(10),
        ..Config::default()
    };
    let report = netcheck::check(&config).await.unwrap();
    assert_eq!(report.servers.len(), 1);
    assert_eq!(report.ports_vary, None);
    task.await.unwrap();
}
