use keywire::portmap::{self, Config, Error, Protocol};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::mpsc,
};

const IP: Ipv4Addr = Ipv4Addr::LOCALHOST;
const EXTERNAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
fn config(port: u16, ssdp: SocketAddrV4) -> Config {
    Config {
        gateway_port: port,
        ssdp,
        udp_wait: Duration::from_millis(80),
        resend: Duration::from_millis(30),
        ssdp_wait: Duration::from_millis(100),
        http_wait: Duration::from_secs(1),
        max_body: 65536,
        ..Config::default()
    }
}
fn local() -> SocketAddr {
    SocketAddr::from((IP, 40000))
}
fn external() -> SocketAddr {
    SocketAddr::from((EXTERNAL, 41000))
}
async fn sockets() -> Result<(UdpSocket, UdpSocket), Box<dyn std::error::Error>> {
    Ok((
        UdpSocket::bind((IP, 0)).await?,
        UdpSocket::bind((IP, 0)).await?,
    ))
}
fn pcp_reply(req: &[u8], ip: Ipv4Addr) -> Option<Vec<u8>> {
    if req.len() != 60 || req[0] != 2 {
        return None;
    }
    let mut b = vec![0; 60];
    b[0] = 2;
    b[1] = 0x81;
    b[4..8].copy_from_slice(&req[4..8]);
    b[24..60].copy_from_slice(&req[24..60]);
    b[42..44].copy_from_slice(&41000u16.to_be_bytes());
    b[44..60].copy_from_slice(&ip.to_ipv6_mapped().octets());
    Some(b)
}
async fn fake_pcp(
    socket: UdpSocket,
    ip: Ipv4Addr,
    reply: Option<UdpSocket>,
    tx: mpsc::Sender<Vec<u8>>,
) {
    let mut buf = [0; 1100];
    while let Ok((n, from)) = socket.recv_from(&mut buf).await {
        let req = buf[..n].to_vec();
        if let Some(res) = pcp_reply(&req, ip) {
            let _ = tx.send(req).await;
            let source = reply.as_ref().unwrap_or(&socket);
            let _ = source.send_to(&res, from).await;
        }
    }
}
#[tokio::test]
async fn pcp_renews_unmaps_and_cleans_up_double_nat() -> Result<(), Box<dyn std::error::Error>> {
    let (sock, silent) = sockets().await?;
    let port = sock.local_addr()?.port();
    let ssdp = match silent.local_addr()? {
        SocketAddr::V4(a) => a,
        _ => return Err("not IPv4".into()),
    };
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(fake_pcp(sock, EXTERNAL, None, tx));
    let cfg = config(port, ssdp);
    let m = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(3600), &cfg).await?;
    assert_eq!(m.protocol, Protocol::Pcp);
    assert_eq!(m.external, external());
    portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(3600), &cfg).await?;
    portmap::unmap(IpAddr::V4(IP), &m, local(), &cfg).await?;
    let a = rx.recv().await.ok_or("missing request")?;
    let b = rx.recv().await.ok_or("missing request")?;
    let c = rx.recv().await.ok_or("missing request")?;
    assert_eq!(&a[24..36], &b[24..36]);
    assert_eq!(&a[24..36], &c[24..36]);
    assert_eq!(&c[4..8], &[0; 4]);
    task.abort();
    let sock = UdpSocket::bind((IP, 0)).await?;
    let cfg = config(sock.local_addr()?.port(), ssdp);
    let (tx, mut rx) = mpsc::channel(4);
    let task = tokio::spawn(fake_pcp(sock, Ipv4Addr::new(100, 64, 3, 4), None, tx));
    assert!(matches!(
        portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await,
        Err(Error::DoubleNat(_))
    ));
    rx.recv().await.ok_or("missing map")?;
    let delete = rx.recv().await.ok_or("missing deletion")?;
    assert_eq!(&delete[4..8], &[0; 4]);
    task.abort();
    Ok(())
}
#[tokio::test]
async fn natpmp_fallback_and_unmap() -> Result<(), Box<dyn std::error::Error>> {
    let (sock, silent) = sockets().await?;
    let ssdp = match silent.local_addr()? {
        SocketAddr::V4(a) => a,
        _ => return Err("not IPv4".into()),
    };
    let cfg = config(sock.local_addr()?.port(), ssdp);
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut b = [0; 1100];
        while let Ok((n, from)) = sock.recv_from(&mut b).await {
            let req = &b[..n];
            let answer = if req.first() != Some(&0) {
                vec![0, 0x81, 0, 1, 0, 0, 0, 0]
            } else if req.len() == 2 {
                let mut r = vec![0, 0x80, 0, 0, 0, 0, 0, 1];
                r.extend_from_slice(&EXTERNAL.octets());
                r
            } else if req.len() == 12 {
                let mut r = vec![0; 16];
                r[1] = 0x81;
                r[8..10].copy_from_slice(&req[4..6]);
                r[10..12].copy_from_slice(&41000u16.to_be_bytes());
                r[12..16].copy_from_slice(&req[8..12]);
                let _ = tx.send(req.to_vec()).await;
                r
            } else {
                continue;
            };
            let _ = sock.send_to(&answer, from).await;
        }
    });
    let m = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await?;
    assert_eq!(m.protocol, Protocol::NatPmp);
    assert_eq!(m.external, external());
    portmap::unmap(IpAddr::V4(IP), &m, local(), &cfg).await?;
    rx.recv().await.ok_or("missing map")?;
    let deletion = rx.recv().await.ok_or("missing deletion")?;
    assert_eq!(&deletion[8..12], &[0; 4]);
    task.abort();
    Ok(())
}

#[tokio::test]
async fn ipv6_pcp_grant_is_removed_before_natpmp_fallback() -> Result<(), Box<dyn std::error::Error>>
{
    let (sock, silent) = sockets().await?;
    let SocketAddr::V4(ssdp) = silent.local_addr()? else {
        return Err("not IPv4".into());
    };
    let cfg = config(sock.local_addr()?.port(), ssdp);
    let external: std::net::Ipv6Addr = "2001:db8::1234".parse()?;
    let (tx, mut rx) = mpsc::channel(8);
    let task = tokio::spawn(async move {
        let mut b = [0; 1100];
        while let Ok((n, from)) = sock.recv_from(&mut b).await {
            let req = &b[..n];
            let answer = if req.len() == 60 && req[0] == 2 {
                let _ = tx.send(req.to_vec()).await;
                let Some(mut r) = pcp_reply(req, EXTERNAL) else {
                    continue;
                };
                r[44..60].copy_from_slice(&external.octets());
                r
            } else if req == [0, 0] {
                let mut r = vec![0, 0x80, 0, 0, 0, 0, 0, 1];
                r.extend_from_slice(&EXTERNAL.octets());
                r
            } else if req.len() == 12 && req[0] == 0 {
                let mut r = vec![0; 16];
                r[1] = 0x81;
                r[8..10].copy_from_slice(&req[4..6]);
                r[10..12].copy_from_slice(&41000u16.to_be_bytes());
                r[12..16].copy_from_slice(&req[8..12]);
                r
            } else {
                continue;
            };
            let _ = sock.send_to(&answer, from).await;
        }
    });
    let mapping = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await?;
    assert_eq!(mapping.protocol, Protocol::NatPmp);
    let _request = rx.recv().await.ok_or("missing PCP request")?;
    let removal = rx.recv().await.ok_or("missing PCP removal")?;
    assert_eq!(&removal[4..8], &[0; 4]);
    assert_eq!(&removal[44..60], &external.octets());
    task.abort();
    Ok(())
}
#[tokio::test]
async fn ignores_pcp_answers_from_wrong_source() -> Result<(), Box<dyn std::error::Error>> {
    let (sock, other) = sockets().await?;
    let silent = UdpSocket::bind((IP, 0)).await?;
    let ssdp = match silent.local_addr()? {
        SocketAddr::V4(a) => a,
        _ => return Err("not IPv4".into()),
    };
    let cfg = config(sock.local_addr()?.port(), ssdp);
    let (tx, _rx) = mpsc::channel(16);
    let task = tokio::spawn(fake_pcp(sock, EXTERNAL, Some(other), tx));
    assert!(
        portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg)
            .await
            .is_err()
    );
    task.abort();
    Ok(())
}
const DESCRIPTION: &str = r#"<?xml version="1.0"?><root><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></deviceList></device></root>"#;
async fn fake_igd(listener: TcpListener, description: String, tx: mpsc::Sender<String>) {
    let mut refused_permanent = false;
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut data = Vec::new();
        let mut buf = [0; 1024];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 || n > 65536usize.saturating_sub(data.len()) {
                break;
            }
            data.extend_from_slice(&buf[..n]);
            if let Some(p) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = String::from_utf8_lossy(&data[..p]);
                let len = header
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if data.len() >= p + 4 + len {
                    break;
                }
            }
        }
        let req = String::from_utf8_lossy(&data).to_string();
        let mut status = "200 OK";
        let body = if req.starts_with("GET ") {
            description.clone()
        } else {
            let _ = tx.send(req.clone()).await;
            if req.contains("#GetExternalIPAddress") {
                let external = if description.contains("scoped-ipv6-case") {
                    "fe80::1%link-name".to_owned()
                } else if description.contains("mapped-ipv6-case") {
                    format!("::ffff:{EXTERNAL}%link-name")
                } else if description.contains("private-address-case") {
                    Ipv4Addr::new(100, 64, 3, 4).to_string()
                } else {
                    EXTERNAL.to_string()
                };
                format!("<NewExternalIPAddress>{external}</NewExternalIPAddress>")
            } else if description.contains("signed-port-case") && req.contains("#AddAnyPortMapping")
            {
                "<NewReservedPort>+41000</NewReservedPort>".to_string()
            } else if description.contains("reserved-case") && req.contains("#AddAnyPortMapping") {
                "<NewReservedPort>41000</NewReservedPort>".to_string()
            } else if description.contains("WANIPConnection:2")
                && req.contains("#AddAnyPortMapping")
            {
                status = "500 Internal Server Error";
                "<errorCode>401</errorCode>".to_string()
            } else if description.contains("WANIPConnection:2")
                && req.contains("#AddPortMapping")
                && !refused_permanent
            {
                refused_permanent = true;
                status = "500 Internal Server Error";
                "<errorCode>725</errorCode>".to_string()
            } else {
                String::new()
            }
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
    }
}
async fn igd_setup(
    description: String,
) -> Result<
    (
        Config,
        mpsc::Receiver<String>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ),
    Box<dyn std::error::Error>,
> {
    let listener = TcpListener::bind((IP, 0)).await?;
    let address = listener.local_addr()?;
    let (tx, rx) = mpsc::channel(8);
    let http = tokio::spawn(fake_igd(listener, description, tx));
    let ssdp = UdpSocket::bind((IP, 0)).await?;
    let ssdp_addr = match ssdp.local_addr()? {
        SocketAddr::V4(a) => a,
        _ => return Err("not IPv4".into()),
    };
    let task = tokio::spawn(async move {
        let mut b = [0; 2048];
        while let Ok((_, from)) = ssdp.recv_from(&mut b).await {
            let response =
                format!("HTTP/1.1 200 OK\r\nLOCATION: http://{address}/desc.xml\r\n\r\n");
            let _ = ssdp.send_to(response.as_bytes(), from).await;
        }
    });
    let silent = UdpSocket::bind((IP, 0)).await?;
    let port = silent.local_addr()?.port();
    drop(silent);
    Ok((config(port, ssdp_addr), rx, http, task))
}
#[tokio::test]
async fn upnp_fallback_and_delete() -> Result<(), Box<dyn std::error::Error>> {
    let (cfg, mut rx, http, ssdp) = igd_setup(DESCRIPTION.into()).await?;
    let m = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await?;
    assert_eq!(m.protocol, Protocol::Upnp);
    assert_eq!(m.external, SocketAddr::from((EXTERNAL, 40000)));
    portmap::unmap(IpAddr::V4(IP), &m, local(), &cfg).await?;
    let get = rx.recv().await.ok_or("missing external address")?;
    let add = rx.recv().await.ok_or("missing add")?;
    let del = rx.recv().await.ok_or("missing delete")?;
    assert!(get.contains("#GetExternalIPAddress"));
    assert!(
        add.contains("#AddPortMapping")
            && add.contains("<NewInternalClient>127.0.0.1</NewInternalClient>")
    );
    assert!(
        del.contains("#DeletePortMapping")
            && del.contains("<NewExternalPort>40000</NewExternalPort>")
    );
    http.abort();
    ssdp.abort();
    Ok(())
}
#[tokio::test]
async fn rejects_oversized_description() -> Result<(), Box<dyn std::error::Error>> {
    let (mut cfg, mut rx, http, ssdp) =
        igd_setup(format!("<root>{}</root>", " ".repeat(1024))).await?;
    cfg.max_body = 64;
    let result = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await;
    assert!(matches!(result,Err(Error::AllFailed(_,_,err)) if matches!(*err,Error::TooLarge)));
    assert!(rx.try_recv().is_err());
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn ssdp_packet_limit_rejects_a_truncated_location() -> Result<(), Box<dyn std::error::Error>>
{
    let (mut cfg, mut calls, http, ssdp) = igd_setup(DESCRIPTION.to_owned()).await?;
    cfg.max_ssdp_packet = 30;
    assert!(matches!(
        portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await,
        Err(Error::AllFailed(_, _, _))
    ));
    assert!(calls.try_recv().is_err());
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn upnp_igd2_falls_back_to_permanent_lease() -> Result<(), Box<dyn std::error::Error>> {
    let description = DESCRIPTION.replace("WANIPConnection:1", "WANIPConnection:2");
    let (cfg, mut calls, http, ssdp) = igd_setup(description).await?;
    let mapping = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await?;
    assert_eq!(mapping.protocol, Protocol::Upnp);
    calls.recv().await.ok_or("missing address")?;
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing add any")?
            .contains("#AddAnyPortMapping")
    );
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing add")?
            .contains("<NewLeaseDuration>30</NewLeaseDuration>")
    );
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing permanent add")?
            .contains("<NewLeaseDuration>0</NewLeaseDuration>")
    );
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn upnp_igd2_uses_reserved_port() -> Result<(), Box<dyn std::error::Error>> {
    let description = format!(
        "{}<!--reserved-case-->",
        DESCRIPTION.replace("WANIPConnection:1", "WANIPConnection:2")
    );
    let (cfg, mut calls, http, ssdp) = igd_setup(description).await?;
    let mapping = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await?;
    assert_eq!(mapping.external, external());
    calls.recv().await.ok_or("missing address")?;
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing add any")?
            .contains("#AddAnyPortMapping")
    );
    portmap::unmap(IpAddr::V4(IP), &mapping, local(), &cfg).await?;
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing deletion")?
            .contains("<NewExternalPort>41000</NewExternalPort>")
    );
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn upnp_igd2_refuses_signed_reserved_port() -> Result<(), Box<dyn std::error::Error>> {
    let description = format!(
        "{}<!--signed-port-case-->",
        DESCRIPTION.replace("WANIPConnection:1", "WANIPConnection:2")
    );
    let (cfg, mut calls, http, ssdp) = igd_setup(description).await?;
    let result = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await;
    assert!(matches!(result, Err(portmap::Error::AllFailed(_, _, _))));
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing address")?
            .contains("#GetExternalIPAddress")
    );
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing add any")?
            .contains("#AddAnyPortMapping")
    );
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_endpoints_and_lifetimes() {
    let config = Config::default();
    for invalid in [
        Config {
            max_udp_packet: 3,
            ..config.clone()
        },
        Config {
            max_ssdp_packet: 65536,
            ..config.clone()
        },
        Config {
            max_http_headers: 0,
            ..config.clone()
        },
        Config {
            max_http_chunk_line: 1 << 21,
            ..config.clone()
        },
        Config {
            max_http_chunk_overhead: 1 << 21,
            ..config.clone()
        },
        Config {
            max_http_trailer: 1,
            ..config.clone()
        },
    ] {
        assert!(matches!(
            portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &invalid).await,
            Err(Error::InvalidConfig)
        ));
    }
    assert!(matches!(
        portmap::map(IpAddr::V4(IP), local(), Duration::ZERO, &config).await,
        Err(Error::InvalidLifetime)
    ));
    assert!(matches!(
        portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(86401), &config).await,
        Err(Error::InvalidLifetime)
    ));
    assert!(matches!(
        portmap::map(
            IpAddr::V4(IP),
            SocketAddr::from((IP, 0)),
            Duration::from_secs(30),
            &config
        )
        .await,
        Err(Error::InvalidEndpoint)
    ));
    assert!(matches!(
        portmap::map(
            IpAddr::V4(IP),
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 40000),
            Duration::ZERO,
            &config
        )
        .await,
        Err(Error::InvalidLifetime)
    ));
    assert!(matches!(
        portmap::map(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            local(),
            Duration::from_secs(30),
            &config
        )
        .await,
        Err(Error::InvalidEndpoint)
    ));
}

#[tokio::test]
async fn upnp_double_nat_stops_before_creating_mapping() -> Result<(), Box<dyn std::error::Error>> {
    let description = format!("{DESCRIPTION}<!--private-address-case-->");
    let (cfg, mut calls, http, ssdp) = igd_setup(description).await?;
    match portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await {
        Err(Error::DoubleNat(mapping)) => {
            assert_eq!(mapping.external, SocketAddr::from(([100, 64, 3, 4], 0)));
            assert_eq!(mapping.protocol, Protocol::Upnp);
            assert!(mapping.expires.is_none());
            assert!(matches!(
                portmap::unmap(IpAddr::V4(IP), &mapping, local(), &cfg).await,
                Err(Error::Protocol("UPnP mapping has no device"))
            ));
        }
        result => return Err(format!("unexpected mapping: {result:?}").into()),
    }
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing address request")?
            .contains("#GetExternalIPAddress")
    );
    assert!(calls.try_recv().is_err());
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn upnp_scoped_ipv6_retains_the_reported_zone() -> Result<(), Box<dyn std::error::Error>> {
    let description = format!("{DESCRIPTION}<!--scoped-ipv6-case-->");
    let (cfg, mut calls, http, ssdp) = igd_setup(description).await?;
    match portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await {
        Err(Error::DoubleNat(mapping)) => {
            assert_eq!(mapping.external, "[fe80::1]:0".parse()?);
            assert_eq!(mapping.external_zone.as_deref(), Some("link-name"));
            assert!(mapping.expires.is_none());
        }
        result => return Err(format!("unexpected mapping: {result:?}").into()),
    }
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing address request")?
            .contains("#GetExternalIPAddress")
    );
    assert!(calls.try_recv().is_err());
    http.abort();
    ssdp.abort();
    Ok(())
}

#[tokio::test]
async fn upnp_unmaps_scoped_ipv4_mapped_addresses() -> Result<(), Box<dyn std::error::Error>> {
    let description = format!("{DESCRIPTION}<!--mapped-ipv6-case-->");
    let (cfg, mut calls, http, ssdp) = igd_setup(description).await?;
    let mapping = portmap::map(IpAddr::V4(IP), local(), Duration::from_secs(30), &cfg).await?;
    assert_eq!(
        mapping.external,
        SocketAddr::from((EXTERNAL, local().port()))
    );
    assert!(mapping.external_zone.is_none());
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing address request")?
            .contains("#GetExternalIPAddress")
    );
    assert!(
        calls
            .recv()
            .await
            .ok_or("missing mapping request")?
            .contains("#AddPortMapping")
    );
    http.abort();
    ssdp.abort();
    Ok(())
}
