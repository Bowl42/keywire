mod support;

use keywire::nodekit::lan::{
    Advert,
    mdns::{self, Advertiser},
};
use std::{io::Write, process::Command, time::Duration};

fn advert(service: &str) -> Advert {
    Advert {
        service: service.into(),
        network: [1; 32],
        key: [2; 32],
        name: "Synthetic Node’s".into(),
        network_name: "Synthetic Network".into(),
        port: 7878,
        path: "/knock".into(),
        addrs: vec!["192.168.1.20".parse().unwrap()],
        datagrams: None,
    }
}

#[tokio::test]
async fn multicast_advertising_and_discovery_when_enabled() {
    if std::env::var_os("KEYWIRE_LAN_TEST").is_none() {
        return;
    }
    let advert = advert("_kwtest._tcp");
    let mut advertiser = Advertiser::default();
    advertiser.set(advert.clone()).await.unwrap();
    let nodes = mdns::discover(&advert.service, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        nodes
            .iter()
            .any(|n| n.key == advert.key && n.network == advert.network && n.name == advert.name)
    );
    advertiser.close().await;
    assert!(matches!(
        advertiser.set(advert).await,
        Err(mdns::Error::Closed)
    ));
}

#[tokio::test]
async fn go_discovers_rust_advertisement() {
    let binary = support::helper("lan");
    let advert = advert("_kwrustgo._tcp");
    let mut advertiser = Advertiser::default();
    advertiser.set(advert.clone()).await.unwrap();
    let service = advert.service;
    let output = tokio::task::spawn_blocking(move || {
        Command::new(binary).args(["discover", &service]).output()
    })
    .await
    .unwrap()
    .unwrap();
    advertiser.close().await;
    assert!(
        output.status.success(),
        "Go discovery failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["found"], true);
}

#[tokio::test]
async fn rust_discovers_go_advertisement() {
    let advert = advert("_kwgorust._tcp");
    let mut child =
        support::Process::start(support::helper("lan"), &["advertise", &advert.service]);
    let ready: serde_json::Value = child.json();
    assert_eq!(ready["ready"], true);
    let found = mdns::discover(&advert.service, Duration::from_secs(3))
        .await
        .unwrap();
    child.0.stdin.take().unwrap().write_all(b"x").unwrap();
    assert!(child.0.wait().unwrap().success());
    assert!(
        found.iter().any(|node| {
            node.key == advert.key
                && node.network == advert.network
                && node.name == advert.name
                && node.network_name == advert.network_name
                && node.url == "ws://192.168.1.20:7878/knock"
        }),
        "Go advertisement not found: {found:?}"
    );
}
