use super::{Config, Error, Mapping, Protocol, expiration, reachable};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::OnceLock,
};
use tokio::{
    net::UdpSocket,
    time::{self, Instant},
};

async fn dial(gateway: Ipv4Addr, local: Ipv4Addr, cfg: &Config) -> Result<UdpSocket, Error> {
    let socket = UdpSocket::bind((local, 0)).await?;
    socket.connect((gateway, cfg.gateway_port)).await?;
    Ok(socket)
}
async fn exchange<T>(
    socket: &UdpSocket,
    request: &[u8],
    cfg: &Config,
    parse: impl Fn(&[u8]) -> Option<T>,
) -> Result<T, Error> {
    if cfg.resend.is_zero() {
        return Err(Error::InvalidConfig);
    }
    let end = Instant::now()
        .checked_add(cfg.udp_wait)
        .ok_or(Error::InvalidConfig)?;
    cfg.validate()?;
    let mut buf = vec![0; cfg.max_udp_packet];
    while Instant::now() < end {
        socket.send(request).await?;
        let next = Instant::now()
            .checked_add(cfg.resend)
            .unwrap_or(end)
            .min(end);
        loop {
            match time::timeout_at(next, socket.recv(&mut buf)).await {
                Err(_) => break,
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(n)) => {
                    if let Some(result) = parse(&buf[..n]) {
                        return Ok(result);
                    }
                }
            }
        }
    }
    Err(Error::NoAnswer)
}
fn nonce(gateway: Ipv4Addr, local: SocketAddrV4) -> Result<[u8; 12], Error> {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    if KEY.get().is_none() {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| Error::Protocol("random source failed"))?;
        let _ = KEY.set(key);
    }
    let key = KEY.get().ok_or(Error::Protocol("random source failed"))?;
    let mut h =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| Error::Protocol("invalid nonce key"))?;
    h.update(&gateway.octets());
    h.update(&local.ip().octets());
    h.update(&local.port().to_be_bytes());
    let mut n = [0; 12];
    n.copy_from_slice(&h.finalize().into_bytes()[..12]);
    Ok(n)
}
fn mapped(ip: Ipv4Addr) -> [u8; 16] {
    ip.to_ipv6_mapped().octets()
}
async fn pcp_call(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    external: SocketAddr,
    lifetime: u32,
    cfg: &Config,
) -> Result<(SocketAddr, u32), Error> {
    let sock = dial(gateway, *local.ip(), cfg).await?;
    let nonce = nonce(gateway, local)?;
    let mut req = [0u8; 60];
    req[0] = 2;
    req[1] = 1;
    req[4..8].copy_from_slice(&lifetime.to_be_bytes());
    req[8..24].copy_from_slice(&mapped(*local.ip()));
    req[24..36].copy_from_slice(&nonce);
    req[36] = 17;
    req[40..42].copy_from_slice(&local.port().to_be_bytes());
    req[42..44].copy_from_slice(&external.port().to_be_bytes());
    let external_ip = match external.ip() {
        std::net::IpAddr::V4(ip) => mapped(ip),
        std::net::IpAddr::V6(ip) => ip.octets(),
    };
    req[44..60].copy_from_slice(&external_ip);
    let (code, granted, addr) = exchange(&sock, &req, cfg, |b| {
        if b.len() < 4 {
            return None;
        }
        if b[0] != 2 {
            return Some((1, 0, SocketAddr::from(([0, 0, 0, 0], 0))));
        }
        if b.len() < 60
            || b[1] != 0x81
            || b[24..36] != nonce
            || b[36] != 17
            || b[40..42] != local.port().to_be_bytes()
        {
            return None;
        }
        let mut ip = [0; 16];
        ip.copy_from_slice(&b[44..60]);
        let ip = Ipv6Addr::from(ip).to_canonical();
        Some((
            b[3],
            u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            SocketAddr::new(ip, u16::from_be_bytes([b[42], b[43]])),
        ))
    })
    .await?;
    if code == 1 {
        return Err(Error::UnsupportedPcp);
    }
    if code != 0 {
        return Err(Error::Router(isize::from(code)));
    }
    Ok((addr, granted))
}
pub(super) async fn pcp_map(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    life: u32,
    cfg: &Config,
) -> Result<Mapping, Error> {
    let (external, granted) = pcp_call(
        gateway,
        local,
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local.port()).into(),
        life,
        cfg,
    )
    .await?;
    if granted == 0 || external.port() == 0 {
        return Err(Error::Protocol("PCP granted no mapping"));
    }
    if let std::net::IpAddr::V6(ip) = external.ip() {
        let _ = pcp_unmap(gateway, local, external, cfg).await;
        return Err(Error::PcpIpv6Address(ip));
    }
    let mapping = Mapping {
        external,
        external_zone: None,
        protocol: Protocol::Pcp,
        expires: Some(expiration(granted)?),
        upnp: None,
    };
    if !super::ipv4(external.ip()).is_some_and(reachable) {
        let _ = pcp_unmap(gateway, local, external, cfg).await;
        return Err(Error::DoubleNat(Box::new(mapping)));
    }
    Ok(mapping)
}
pub(super) async fn pcp_unmap(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    ext: SocketAddr,
    cfg: &Config,
) -> Result<(), Error> {
    pcp_call(gateway, local, ext, 0, cfg).await.map(|_| ())
}
async fn nat_address(sock: &UdpSocket, cfg: &Config) -> Result<Ipv4Addr, Error> {
    let (code, addr) = exchange(sock, &[0, 0], cfg, |b| {
        if b.len() < 12 || b[0] != 0 || b[1] != 0x80 {
            return None;
        }
        Some((
            u16::from_be_bytes([b[2], b[3]]),
            Ipv4Addr::new(b[8], b[9], b[10], b[11]),
        ))
    })
    .await?;
    if code != 0 {
        return Err(Error::Router(code as isize));
    }
    Ok(addr)
}
async fn nat_call(
    sock: &UdpSocket,
    port: u16,
    suggest: u16,
    life: u32,
    cfg: &Config,
) -> Result<(u16, u32), Error> {
    let mut req = [0; 12];
    req[1] = 1;
    req[4..6].copy_from_slice(&port.to_be_bytes());
    req[6..8].copy_from_slice(&suggest.to_be_bytes());
    req[8..12].copy_from_slice(&life.to_be_bytes());
    let (code, external, granted) = exchange(sock, &req, cfg, |b| {
        if b.len() < 16 || b[0] != 0 || b[1] != 0x81 || b[8..10] != port.to_be_bytes() {
            return None;
        }
        Some((
            u16::from_be_bytes([b[2], b[3]]),
            u16::from_be_bytes([b[10], b[11]]),
            u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        ))
    })
    .await?;
    if code != 0 {
        return Err(Error::Router(code as isize));
    }
    Ok((external, granted))
}
pub(super) async fn natpmp_map(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    life: u32,
    cfg: &Config,
) -> Result<Mapping, Error> {
    let sock = dial(gateway, *local.ip(), cfg).await?;
    let ip = nat_address(&sock, cfg).await?;
    if !reachable(ip) {
        return Err(Error::DoubleNat(Box::new(Mapping {
            external: SocketAddr::from((ip, 0)),
            external_zone: None,
            protocol: Protocol::NatPmp,
            expires: None,
            upnp: None,
        })));
    }
    let (port, granted) = nat_call(&sock, local.port(), local.port(), life, cfg).await?;
    if port == 0 || granted == 0 {
        return Err(Error::Protocol("NAT-PMP granted no mapping"));
    }
    Ok(Mapping {
        external: SocketAddr::from((ip, port)),
        external_zone: None,
        protocol: Protocol::NatPmp,
        expires: Some(expiration(granted)?),
        upnp: None,
    })
}
pub(super) async fn natpmp_unmap(
    gateway: Ipv4Addr,
    local: SocketAddrV4,
    cfg: &Config,
) -> Result<(), Error> {
    let sock = dial(gateway, *local.ip(), cfg).await?;
    nat_call(&sock, local.port(), 0, 0, cfg).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddrV4;
    use std::time::Duration;

    fn test_config(port: u16) -> Config {
        Config {
            gateway_port: port,
            udp_wait: Duration::from_millis(400),
            resend: Duration::from_millis(40),
            ..Config::default()
        }
    }
    fn success(request: &[u8], ip: Ipv4Addr, lifetime: u32) -> [u8; 60] {
        let mut response = [0u8; 60];
        response[0] = 2;
        response[1] = 0x81;
        response[4..8].copy_from_slice(&lifetime.to_be_bytes());
        response[24..60].copy_from_slice(&request[24..60]);
        response[42..44].copy_from_slice(&41000u16.to_be_bytes());
        response[44..60].copy_from_slice(&mapped(ip));
        response
    }

    #[tokio::test]
    async fn configured_udp_packet_limit_is_enforced() -> Result<(), Box<dyn std::error::Error>> {
        for (limit, succeeds) in [(59, false), (60, true)] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mut config = test_config(server.local_addr()?.port());
            config.max_udp_packet = limit;
            config.udp_wait = Duration::from_millis(60);
            let task = tokio::spawn(async move {
                let mut bytes = [0; 1100];
                let (n, from) = server.recv_from(&mut bytes).await?;
                server
                    .send_to(
                        &success(&bytes[..n], Ipv4Addr::new(198, 51, 100, 7), 30),
                        from,
                    )
                    .await?;
                if !succeeds {
                    time::sleep(Duration::from_millis(100)).await;
                }
                Ok::<_, std::io::Error>(())
            });
            let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000);
            let result = pcp_map(Ipv4Addr::LOCALHOST, local, 30, &config).await;
            if succeeds {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::NoAnswer)));
            }
            task.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn pcp_reports_unsupported_version_separately() -> Result<(), Box<dyn std::error::Error>>
    {
        for version_reply in [true, false] {
            let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let config = test_config(server.local_addr()?.port());
            let task = tokio::spawn(async move {
                let mut bytes = [0; 1100];
                let (n, from) = server.recv_from(&mut bytes).await?;
                if version_reply {
                    server.send_to(&[0, 0x81, 0, 1], from).await?;
                } else {
                    let mut reply = success(&bytes[..n], Ipv4Addr::LOCALHOST, 30);
                    reply[3] = 1;
                    server.send_to(&reply, from).await?;
                }
                Ok::<_, std::io::Error>(())
            });
            let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000);
            assert!(matches!(
                pcp_map(Ipv4Addr::LOCALHOST, local, 30, &config).await,
                Err(Error::UnsupportedPcp)
            ));
            task.await??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn pcp_ignores_mismatched_datagrams_and_retransmits()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let config = test_config(server.local_addr()?.port());
        let task = tokio::spawn(async move {
            let mut bytes = [0; 1100];
            let (n, from) = server.recv_from(&mut bytes).await?;
            if n != 60 {
                return Err(std::io::Error::other("invalid request"));
            }
            let initial = bytes[..n].to_vec();
            let mut wrong_nonce = success(&initial, Ipv4Addr::new(198, 51, 100, 7), 30);
            wrong_nonce[24] ^= 1;
            server.send_to(&wrong_nonce, from).await?;
            let mut wrong_protocol = success(&initial, Ipv4Addr::new(198, 51, 100, 7), 30);
            wrong_protocol[36] = 6;
            server.send_to(&wrong_protocol, from).await?;
            let mut wrong_port = success(&initial, Ipv4Addr::new(198, 51, 100, 7), 30);
            wrong_port[40] ^= 1;
            server.send_to(&wrong_port, from).await?;
            server.send_to(&[2, 0x81, 0], from).await?;
            let (n, from) = server.recv_from(&mut bytes).await?;
            if bytes[..n] != initial {
                return Err(std::io::Error::other("changed retransmission"));
            }
            server
                .send_to(&success(&initial, Ipv4Addr::new(198, 51, 100, 7), 30), from)
                .await?;
            Ok::<_, std::io::Error>(())
        });
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000);
        let result = pcp_map(Ipv4Addr::LOCALHOST, local, 30, &config).await?;
        assert_eq!(
            result.external,
            SocketAddr::from(([198, 51, 100, 7], 41000))
        );
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn pcp_rejects_a_zero_lease() -> Result<(), Box<dyn std::error::Error>> {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let config = test_config(server.local_addr()?.port());
        let task = tokio::spawn(async move {
            let mut bytes = [0; 1100];
            let (n, from) = server.recv_from(&mut bytes).await?;
            if n != 60 {
                return Err(std::io::Error::other("invalid request"));
            }
            server
                .send_to(
                    &success(&bytes[..n], Ipv4Addr::new(198, 51, 100, 7), 0),
                    from,
                )
                .await?;
            Ok::<_, std::io::Error>(())
        });
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000);
        assert!(matches!(
            pcp_map(Ipv4Addr::LOCALHOST, local, 30, &config).await,
            Err(Error::Protocol("PCP granted no mapping"))
        ));
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn pcp_cleans_up_an_unreachable_ipv6_mapping() -> Result<(), Box<dyn std::error::Error>> {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let config = test_config(server.local_addr()?.port());
        let external: Ipv6Addr = "2001:db8::1234".parse()?;
        let task = tokio::spawn(async move {
            let mut bytes = [0; 1100];
            let (n, from) = server.recv_from(&mut bytes).await?;
            let mut reply = success(&bytes[..n], Ipv4Addr::LOCALHOST, 30);
            reply[44..60].copy_from_slice(&external.octets());
            server.send_to(&reply, from).await?;
            let (n, from) = server.recv_from(&mut bytes).await?;
            assert_eq!(n, 60);
            assert_eq!(&bytes[4..8], &[0; 4]);
            assert_eq!(&bytes[42..44], &41000u16.to_be_bytes());
            assert_eq!(&bytes[44..60], &external.octets());
            let mut reply = success(&bytes[..n], Ipv4Addr::LOCALHOST, 0);
            reply[44..60].copy_from_slice(&external.octets());
            server.send_to(&reply, from).await?;
            Ok::<_, std::io::Error>(())
        });
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000);
        let result = pcp_map(Ipv4Addr::LOCALHOST, local, 30, &config).await;
        assert!(matches!(result, Err(Error::PcpIpv6Address(ip)) if ip == external));
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn natpmp_private_external_address_does_not_create_a_mapping()
    -> Result<(), Box<dyn std::error::Error>> {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let config = test_config(server.local_addr()?.port());
        let task = tokio::spawn(async move {
            let mut bytes = [0; 1100];
            let (n, from) = server.recv_from(&mut bytes).await?;
            if bytes[..n] != [0, 0] {
                return Err(std::io::Error::other("invalid address request"));
            }
            server
                .send_to(&[0, 0x80, 0, 0, 0, 0, 0, 1, 10, 1, 2, 3], from)
                .await?;
            let again =
                time::timeout(Duration::from_millis(80), server.recv_from(&mut bytes)).await;
            if again.is_ok() {
                return Err(std::io::Error::other("mapping unexpectedly requested"));
            }
            Ok::<_, std::io::Error>(())
        });
        let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40000);
        match natpmp_map(Ipv4Addr::LOCALHOST, local, 30, &config).await {
            Err(Error::DoubleNat(mapping)) => {
                assert_eq!(mapping.external, SocketAddr::from(([10, 1, 2, 3], 0)));
                assert!(mapping.expires.is_none());
            }
            other => return Err(format!("unexpected result: {other:?}").into()),
        }
        task.await??;
        Ok(())
    }
}
