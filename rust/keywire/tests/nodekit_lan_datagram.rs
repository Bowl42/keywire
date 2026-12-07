use keywire::nodekit::lan::{
    Advert, addresses,
    datagram::{self, Datagrams},
    mdns::Advertiser,
};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};

const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 0, 42);

fn advert(key: u8, port: u16) -> Option<Advert> {
    let addrs: Vec<IpAddr> = addresses()
        .ok()?
        .into_iter()
        .map(|a| a.address)
        .filter(|a| a.is_ipv4() && keywire::nodekit::lan::local(*a))
        .take(12)
        .collect();
    (!addrs.is_empty()).then(|| Advert {
        service: "_kwtest._tcp".into(),
        network: [1; 32],
        key: [key; 32],
        name: "Synthetic Node".into(),
        network_name: String::new(),
        port: 7878,
        path: "/knock".into(),
        addrs,
        datagrams: Some(Datagrams { group: GROUP, port }),
    })
}

fn free_port() -> u16 {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// Scanning the network itself needs one, which not every machine running
// tests is on.
#[tokio::test]
async fn scan_on_the_network_when_enabled() {
    if std::env::var_os("KEYWIRE_LAN_TEST").is_none() {
        return;
    }
    let port = free_port();
    let Some(advert) = advert(2, port) else {
        return;
    };
    let mut advertiser = Advertiser::default();
    advertiser.set(advert.clone()).await.unwrap();
    let start = Instant::now();
    let found = datagram::scan("_kwtest._tcp", GROUP, &[port], Duration::from_secs(1))
        .await
        .unwrap();
    eprintln!("scanned in {:?}", start.elapsed());
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].key, advert.key);
}

// Interop with another implementation: KEYWIRE_DATAGRAM_PEER is the port
// at which it answers for key 0xcd…, found here; and the port at which
// this one answers for key 0xef…, for it to find, for twenty seconds.
#[tokio::test]
async fn interop_with_a_peer_when_enabled() {
    let Some(ports) = std::env::var("KEYWIRE_DATAGRAM_PEER").ok() else {
        return;
    };
    let (theirs, ours) = ports.split_once(',').unwrap();
    let (theirs, ours): (u16, u16) = (theirs.parse().unwrap(), ours.parse().unwrap());
    let found = datagram::scan("_kwtest._tcp", GROUP, &[theirs], Duration::from_secs(1))
        .await
        .unwrap();
    assert!(found.iter().any(|f| f.key == [0xcd; 32]), "found {found:?}");
    let mut advertiser = Advertiser::default();
    advertiser.set(advert(0xef, ours).unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(20)).await;
}
