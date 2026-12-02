use keywire::stun::{self, Client, Error};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::net::UdpSocket;

#[test]
fn relay_ipv6_zone_escapes_follow_go_url_rules() -> Result<(), Box<dyn std::error::Error>> {
    let relays = [
        "http://[::1%25a%2Fb]".to_owned(),
        "http://[::1%25a%20b]".to_owned(),
        "http://[::1%25z%25x]".to_owned(),
        "http://[::1%25a%5Db]".to_owned(),
        "http://[::1%25%C3%A9]".to_owned(),
    ];
    assert_eq!(
        stun::server_addresses(&relays, &[], 5, 80)?,
        ["[::1%a b]:3478", "[::1%z%x]:3478", "[::1%a]b]:3478"]
    );
    Ok(())
}

#[test]
fn mapped_addresses_round_trip_and_refuse_truncation() {
    let id = [7; 12];
    for ip in [
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let address = SocketAddr::new(ip, 4567);
        let response = stun::binding_response(id, address);
        assert_eq!(stun::mapped_address(&response, id).ok(), Some(address));
        assert!(stun::mapped_address(&response[..response.len() - 1], id).is_err());
        assert!(stun::mapped_address(&response, [8; 12]).is_err());
    }
}

#[tokio::test]
async fn server_answers_binding_and_ignores_other_messages()
-> Result<(), Box<dyn std::error::Error>> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = server.local_addr()?;
    let task = tokio::spawn(async move { stun::serve(&server, stun::DEFAULT_RATE).await });
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.send_to(b"not a STUN message", addr).await?;
    let mut indication = stun::binding_request([1; 12]);
    indication[1] = 0x11;
    socket.send_to(&indication, addr).await?;
    socket
        .send_to(&stun::binding_request([2; 12]), addr)
        .await?;
    let mut buf = [0; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buf)).await??;
    assert_eq!(
        stun::mapped_address(&buf[..n], [2; 12])?,
        socket.local_addr()?
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut buf))
            .await
            .is_err()
    );
    task.abort();
    Ok(())
}

#[tokio::test]
async fn client_times_out_on_silent_server() -> Result<(), Box<dyn std::error::Error>> {
    let silent = UdpSocket::bind("127.0.0.1:0").await?;
    let client = Client::bind("127.0.0.1:0".parse()?, Duration::from_millis(10)).await?;
    assert!(matches!(
        client
            .binding(silent.local_addr()?, Duration::from_millis(40))
            .await,
        Err(Error::Timeout)
    ));
    Ok(())
}

#[tokio::test]
async fn configurable_packet_limits_apply_before_decoding() -> Result<(), Box<dyn std::error::Error>>
{
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let address = server.local_addr()?;
    let task = tokio::spawn(async move { stun::serve_with_packet_limit(&server, 100, 28).await });
    for (limit, succeeds) in [(39, false), (40, true)] {
        let client = Client::bind_with_config(
            "127.0.0.1:0".parse()?,
            stun::Config {
                max_packet: limit,
                resend: Duration::from_millis(10),
                ..Default::default()
            },
        )
        .await?;
        let result = client.binding(address, Duration::from_millis(80)).await;
        if succeeds {
            assert_eq!(result?.0, client.local_addr()?);
        } else {
            assert!(matches!(result, Err(Error::Timeout)));
        }
    }
    assert!(matches!(
        Client::bind_with_config(
            "127.0.0.1:0".parse()?,
            stun::Config {
                max_packet: 19,
                ..Default::default()
            }
        )
        .await,
        Err(Error::InvalidConfig)
    ));
    assert!(matches!(
        Client::bind_with_config(
            "127.0.0.1:0".parse()?,
            stun::Config {
                max_packet: 65536,
                ..Default::default()
            }
        )
        .await,
        Err(Error::InvalidConfig)
    ));
    task.abort();
    Ok(())
}

#[tokio::test]
async fn client_retries_after_unmatched_and_malformed_datagrams()
-> Result<(), Box<dyn std::error::Error>> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let address = server.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0; 1500];
        let (n, from) = server.recv_from(&mut buf).await?;
        let original = buf[..n].to_vec();
        let mut id = [0; 12];
        id.copy_from_slice(&buf[8..20]);
        let mut other = id;
        other[0] ^= 1;
        server
            .send_to(&stun::binding_response(other, from), from)
            .await?;
        let mut truncated = stun::binding_response(id, from);
        truncated.pop();
        server.send_to(&truncated, from).await?;
        let (n, again_from) = server.recv_from(&mut buf).await?;
        if from != again_from || buf[..n] != original {
            return Err(std::io::Error::other("retransmission changed"));
        }
        server
            .send_to(&stun::binding_response(id, from), from)
            .await?;
        Ok::<_, std::io::Error>(())
    });
    let client = Client::bind("127.0.0.1:0".parse()?, Duration::from_millis(20)).await?;
    assert_eq!(
        client.binding(address, Duration::from_secs(1)).await?.0,
        client.local_addr()?
    );
    task.await??;
    Ok(())
}

#[tokio::test]
async fn client_refuses_the_first_valid_but_wrong_type_answer()
-> Result<(), Box<dyn std::error::Error>> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let address = server.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buf = [0; 1500];
        let (n, from) = server.recv_from(&mut buf).await?;
        if n != 28 {
            return Err(std::io::Error::other("unexpected request"));
        }
        server.send_to(&buf[..n], from).await?;
        Ok::<_, std::io::Error>(())
    });
    let client = Client::bind("127.0.0.1:0".parse()?, Duration::from_millis(20)).await?;
    assert!(matches!(
        client.binding(address, Duration::from_secs(1)).await,
        Err(Error::MissingAddress)
    ));
    task.await??;
    Ok(())
}

#[tokio::test]
async fn concurrent_requests_share_socket_and_do_not_wait_for_silent_server()
-> Result<(), Box<dyn std::error::Error>> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = server.local_addr()?;
    let server_task = tokio::spawn(async move { stun::serve(&server, stun::DEFAULT_RATE).await });
    let silent = UdpSocket::bind("127.0.0.1:0").await?;
    let client = Client::bind("127.0.0.1:0".parse()?, Duration::from_millis(20)).await?;
    let expected = client.local_addr()?;
    let (quiet, first, second) = tokio::join!(
        client.binding(silent.local_addr()?, Duration::from_millis(150)),
        client.binding(addr, Duration::from_millis(100)),
        client.binding(addr, Duration::from_millis(100)),
    );
    assert!(matches!(quiet, Err(Error::Timeout)));
    assert_eq!(first?.0, expected);
    assert_eq!(second?.0, expected);
    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn concurrent_bindings_route_reversed_answers_to_their_transactions()
-> Result<(), Box<dyn std::error::Error>> {
    let first_server = UdpSocket::bind("127.0.0.1:0").await?;
    let second_server = UdpSocket::bind("127.0.0.1:0").await?;
    let first_address = first_server.local_addr()?;
    let second_address = second_server.local_addr()?;
    let expected_first: SocketAddr = "192.0.2.1:10101".parse()?;
    let expected_second: SocketAddr = "192.0.2.2:20202".parse()?;
    let task = tokio::spawn(async move {
        let mut first = [0; 1500];
        let mut second = [0; 1500];
        let (first_n, first_from) = first_server.recv_from(&mut first).await?;
        let (second_n, second_from) = second_server.recv_from(&mut second).await?;
        if first_n != 28 || second_n != 28 || first_from != second_from {
            return Err(std::io::Error::other("unexpected requests"));
        }
        let mut first_id = [0; 12];
        first_id.copy_from_slice(&first[8..20]);
        let mut second_id = [0; 12];
        second_id.copy_from_slice(&second[8..20]);
        second_server
            .send_to(
                &stun::binding_response(second_id, expected_second),
                second_from,
            )
            .await?;
        first_server
            .send_to(
                &stun::binding_response(first_id, expected_first),
                first_from,
            )
            .await?;
        Ok::<_, std::io::Error>(())
    });
    let client = Client::bind("127.0.0.1:0".parse()?, Duration::from_millis(50)).await?;
    let (first, second) = tokio::join!(
        client.binding(first_address, Duration::from_secs(1)),
        client.binding(second_address, Duration::from_secs(1)),
    );
    assert_eq!(first?.0, expected_first);
    assert_eq!(second?.0, expected_second);
    task.await??;
    Ok(())
}

#[tokio::test]
async fn server_enforces_rate_limit() -> Result<(), Box<dyn std::error::Error>> {
    let server = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = server.local_addr()?;
    let task = tokio::spawn(async move { stun::serve(&server, 1).await });
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client
        .send_to(&stun::binding_request([1; 12]), addr)
        .await?;
    client
        .send_to(&stun::binding_request([2; 12]), addr)
        .await?;
    let mut b = [0; 1500];
    tokio::time::timeout(Duration::from_secs(1), client.recv_from(&mut b)).await??;
    assert!(
        tokio::time::timeout(Duration::from_millis(40), client.recv_from(&mut b))
            .await
            .is_err()
    );
    task.abort();
    Ok(())
}

#[test]
fn server_addresses_keep_order_and_deduplicate() -> Result<(), Box<dyn std::error::Error>> {
    let relays = [
        "wss://example.test:443/path".to_string(),
        "ws://example.test".to_string(),
        "wss://[::1]".to_string(),
    ];
    let others = [
        "example.test:3478".to_string(),
        "other.test:55".to_string(),
        "invalid".to_string(),
    ];
    assert_eq!(
        stun::server_addresses(&relays, &others, 6, 128)?,
        ["example.test:3478", "[::1]:3478", "other.test:55"]
    );
    assert!(matches!(
        stun::server_addresses(&relays, &others, 2, 128),
        Err(Error::Capacity)
    ));
    Ok(())
}

#[test]
fn request_fingerprint_matches_crc32_reference() {
    assert_eq!(
        stun::binding_request([0; 12]),
        [
            0x00, 0x01, 0x00, 0x08, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0x80, 0x28, 0, 4, 0xb2, 0xaa, 0xf9, 0xf6
        ]
    );
}

#[test]
fn relay_hosts_preserve_case_and_ipv6_zones_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let relays = [
        "wss://ExAMPle.com:443/p".into(),
        "//EXAMPLE/x".into(),
        "ws://127.1/path".into(),
        "ws://[fe80::1%25en0]".into(),
        "ws://x:abc".into(),
        "ws://High.Example:999999999".into(),
    ];
    let others = ["[x]:a".into(), "a:b]".into(), "foo[bar]:x".into()];
    assert_eq!(
        stun::server_addresses(&relays, &others, 9, 128)?,
        [
            "ExAMPle.com:3478",
            "EXAMPLE:3478",
            "127.1:3478",
            "[fe80::1%en0]:3478",
            "High.Example:3478",
            "[x]:a"
        ]
    );
    Ok(())
}

#[test]
fn partial_xor_address_matches_reference_decoder() -> Result<(), Box<dyn std::error::Error>> {
    let id = [0; 12];
    let mut message = stun::binding_response(id, "192.0.2.1:1234".parse()?);
    message[22..24].copy_from_slice(&5u16.to_be_bytes());
    assert_eq!(
        stun::mapped_address(&message, id)?,
        "192.0.0.0:1234".parse()?
    );
    message[22..24].copy_from_slice(&4u16.to_be_bytes());
    assert!(stun::mapped_address(&message, id).is_err());
    Ok(())
}

#[test]
fn relay_urls_refuse_invalid_escapes_like_go() -> Result<(), Box<dyn std::error::Error>> {
    let relays = [
        "ws://x/%zz".into(),
        "ws://foo%2Ebar".into(),
        "ws://x/path?value=%zz".into(),
        "ws://%E2%9C%93/x".into(),
    ];
    assert_eq!(
        stun::server_addresses(&relays, &[], 4, 128)?,
        ["x:3478", "✓:3478"]
    );
    Ok(())
}

#[test]
fn stun_urls_preserve_address_order_and_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let addresses = ["host:3478".into(), "[::1]:123".into()];
    assert_eq!(
        stun::server_urls(&addresses, 2, 32)?,
        ["stun:host:3478", "stun:[::1]:123"]
    );
    assert!(matches!(
        stun::server_urls(&addresses, 1, 32),
        Err(Error::Capacity)
    ));
    assert!(matches!(
        stun::server_urls(&addresses, 2, 13),
        Err(Error::Capacity)
    ));
    Ok(())
}

#[tokio::test]
async fn client_bounds_requests_and_releases_cancelled_slots()
-> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let disabled =
        Client::bind_with_limit("127.0.0.1:0".parse()?, Duration::from_millis(50), 0).await?;
    assert!(matches!(
        disabled
            .binding(socket.local_addr()?, Duration::from_secs(1))
            .await,
        Err(Error::Capacity)
    ));
    let client =
        Client::bind_with_limit("127.0.0.1:0".parse()?, Duration::from_millis(50), 1).await?;
    let address = socket.local_addr()?;
    let busy = client.clone();
    let task = tokio::spawn(async move { busy.binding(address, Duration::from_secs(1)).await });
    let mut buf = [0; 1500];
    tokio::time::timeout(Duration::from_secs(1), socket.recv_from(&mut buf)).await??;
    assert!(matches!(
        client.binding(address, Duration::from_millis(20)).await,
        Err(Error::Capacity)
    ));
    task.abort();
    let _ = task.await;
    assert!(matches!(
        client.binding(address, Duration::from_millis(30)).await,
        Err(Error::Timeout)
    ));
    assert!(matches!(
        Client::bind("127.0.0.1:0".parse()?, Duration::ZERO).await,
        Err(Error::InvalidConfig)
    ));
    Ok(())
}

#[test]
fn mapped_address_accepts_legacy_type_and_refuses_invalid_first_attribute()
-> Result<(), Box<dyn std::error::Error>> {
    let id = [3; 12];
    let expected: SocketAddr = "192.0.2.1:1234".parse()?;
    let mut response = stun::binding_response(id, expected);
    response[20..22].copy_from_slice(&0x8020u16.to_be_bytes());
    assert_eq!(stun::mapped_address(&response, id)?, expected);
    let mut duplicate = Vec::with_capacity(response.len() + 4);
    duplicate.extend_from_slice(&response[..20]);
    duplicate.extend_from_slice(&[0, 0x20, 0, 0]);
    duplicate.extend_from_slice(&response[20..]);
    let length = u16::from_be_bytes([response[2], response[3]]) + 4;
    duplicate[2..4].copy_from_slice(&length.to_be_bytes());
    assert!(stun::mapped_address(&duplicate, id).is_err());
    Ok(())
}

#[test]
fn binding_responses_match_go_reference_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let id = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
    for (address, expected) in [
        (
            "192.0.2.1:4321",
            "010100142112a442000102030405060708090a0b00200008000131f3e112a64380280004912ffa90",
        ),
        (
            "[2001:db8::1]:4321",
            "010100202112a442000102030405060708090a0b00200014000231f30113a9fa000102030405060708090a0a8028000475f0037b",
        ),
    ] {
        let address = address.parse()?;
        let bytes = hex::decode(expected)?;
        assert_eq!(stun::binding_response(id, address), bytes);
        assert_eq!(stun::mapped_address(&bytes, id)?, address);
    }
    Ok(())
}

#[test]
fn relay_url_accepts_a_space_in_the_path() -> Result<(), Box<dyn std::error::Error>> {
    let relays = ["ws://Space.Example/a b".to_string()];
    assert_eq!(
        stun::server_addresses(&relays, &[], 1, 128)?,
        ["Space.Example:3478"]
    );
    Ok(())
}

#[test]
fn relay_hosts_match_go_url_parser_for_nonstandard_hosts() -> Result<(), Box<dyn std::error::Error>>
{
    let relays = [
        "ws://::1:3478".into(),
        "ws://a:b:12".into(),
        "http://a:b:12".into(),
        "ws://foo%25bar/x".into(),
        "ws://foo!bar/x".into(),
    ];
    assert_eq!(
        stun::server_addresses(&relays, &[], 5, 128)?,
        ["[::1]:3478", "[a:b]:3478", "foo%bar:3478", "foo!bar:3478"]
    );
    Ok(())
}
