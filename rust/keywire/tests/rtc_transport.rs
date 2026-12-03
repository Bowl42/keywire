use keywire::{
    path::{FramedStream, MAX_WIRE_MESSAGE, Path},
    rtc, rtc_transport,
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
async fn negotiates_over_an_additional_ipv6_interface() {
    let (a, b) = tokio::io::duplex(128 * 1024);
    let a = FramedStream::new(a);
    let b = FramedStream::new(b);
    let offer_config = rtc::Config {
        local_candidates: vec![std::net::Ipv6Addr::LOCALHOST.into()],
        ..Default::default()
    };
    let answer_config = rtc::Config::default();
    let (offer, answer) = tokio::join!(
        rtc_transport::offer(&a, "127.0.0.1:0".parse().unwrap(), &offer_config),
        rtc_transport::answer(&b, "[::1]:0".parse().unwrap(), &answer_config)
    );
    let offer = offer.unwrap();
    let answer = answer.unwrap();
    offer.send(b"ipv6").await.unwrap();
    let mut received = [0; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), answer.receive(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..n], b"ipv6");
    offer.close().await.unwrap();
    answer.close().await.unwrap();
}
