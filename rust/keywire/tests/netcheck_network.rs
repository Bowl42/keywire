use keywire::{
    Limits, Network,
    discovery::publisher::{self, Publisher},
    identity::Domain,
    netcheck,
    nodekit::{
        identity::MemoryIdentity,
        node::{Node, SelfInfo},
    },
    relay::network::{Client, ClientConfig},
    roster::store::MemoryStore,
    stun,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::UdpSocket;

fn network() -> (Network, keywire::identity::Keypair) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let node = Node::open(
        &MemoryIdentity::default(),
        Arc::new(MemoryStore::default()),
        &SelfInfo {
            name: "owner".into(),
            meta: vec![],
        },
        &Domain::default(),
        now,
    )
    .unwrap();
    let key = node.identity.keypair.clone();
    let config = node
        .network_config("example.test", &Domain::default(), Limits::default())
        .unwrap();
    (Network::new(config).unwrap(), key)
}

#[test]
fn network_report_json_matches_go_field_names_and_omissions() {
    let report = netcheck::NetReport {
        servers: vec![
            netcheck::StunCheck {
                server: "stun.example:3478".into(),
                ipv4: Some("192.0.2.1:1234".parse().unwrap()),
                ipv6: Some("[2001:db8::1]:5678".parse().unwrap()),
                rtt_ms: 12,
            },
            netcheck::StunCheck {
                server: "unavailable.example:3478".into(),
                ipv4: None,
                ipv6: None,
                rtt_ms: 0,
            },
        ],
        ports_vary: Some(false),
        port_map: Some("PCP 192.0.2.1:1234".into()),
        port_map_error: Some(String::new()),
    };
    assert_eq!(
        serde_json::to_value(report).unwrap(),
        serde_json::json!({
            "servers": [
                {"server": "stun.example:3478", "ipv4": "192.0.2.1:1234", "ipv6": "[2001:db8::1]:5678", "rttMs": 12},
                {"server": "unavailable.example:3478"}
            ],
            "portsVary": false,
            "portMap": "PCP 192.0.2.1:1234"
        })
    );
    assert_eq!(
        serde_json::to_value(netcheck::NetReport::default()).unwrap(),
        serde_json::json!({"servers": []})
    );
}

#[tokio::test]
async fn network_check_uses_current_relay_urls_before_additional_stun_servers() {
    let (network, key) = network();
    assert!(network.relay_urls().is_empty());
    let relay = "ws://127.0.0.1:1".to_string();
    let client = Client::new(
        network.clone(),
        key,
        vec![relay.clone()],
        ClientConfig::default(),
    )
    .unwrap();
    assert_eq!(
        network.relay_urls().as_slice(),
        std::slice::from_ref(&relay)
    );
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap().to_string();
    let worker = tokio::spawn(async move {
        let mut request = [0; 256];
        let (len, peer) = socket.recv_from(&mut request).await.unwrap();
        assert!(len >= 20);
        let id = request[8..20].try_into().unwrap();
        socket
            .send_to(
                &stun::binding_response(id, "192.0.2.1:1234".parse().unwrap()),
                peer,
            )
            .await
            .unwrap();
    });
    let config = netcheck::Config {
        relays: vec![relay],
        stun: vec![address.clone()],
        stun_timeout: Duration::from_millis(100),
        portmap_timeout: Duration::from_millis(10),
        ..Default::default()
    };
    let report = network.net_check(&config).await.unwrap();
    assert_eq!(
        report
            .servers
            .iter()
            .map(|server| server.server.as_str())
            .collect::<Vec<_>>(),
        ["127.0.0.1:3478", &address]
    );
    assert_eq!(report.servers[1].ipv4.unwrap().port(), 1234);
    worker.await.unwrap();
    let bounded = netcheck::Config {
        max_servers: 1,
        ..config
    };
    assert!(matches!(
        network.net_check(&bounded).await,
        Err(netcheck::Error::Servers)
    ));
    let invalid = netcheck::Config {
        stun_timeout: Duration::ZERO,
        ..bounded
    };
    assert!(matches!(
        network.net_check(&invalid).await,
        Err(netcheck::Error::Config)
    ));
    client
        .manager()
        .set_urls(vec!["ws://localhost:2".into()])
        .unwrap();
    assert_eq!(network.relay_urls(), ["ws://localhost:2"]);
    client.close();
    network.close();
}

#[tokio::test]
async fn publisher_attaches_to_network_registrations_and_observes_close() {
    let (network, key) = network();
    let publisher = Publisher::for_network(&network, Default::default()).unwrap();
    let mut pages = publisher.watch_pages().unwrap();
    let client = Client::new(
        network.clone(),
        key.clone(),
        vec![],
        ClientConfig::default(),
    )
    .unwrap();
    client.close();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), pages.changed())
            .await
            .is_err()
    );
    let replacement = Client::new(
        network.clone(),
        key.clone(),
        vec![],
        ClientConfig::default(),
    )
    .unwrap();
    drop(client);
    let latest = Client::new(network.clone(), key, vec![], ClientConfig::default()).unwrap();
    drop(replacement);
    latest
        .manager()
        .set_urls(vec!["ws://localhost:1".into()])
        .unwrap();
    assert_eq!(network.relay_urls(), ["ws://localhost:1"]);
    network.close();
    tokio::time::timeout(Duration::from_secs(1), async {
        while pages.changed().await.is_ok() {}
    })
    .await
    .unwrap();
    assert!(matches!(
        Publisher::for_network(&network, Default::default()),
        Err(publisher::Error::Network(keywire::network::Error::Closed))
    ));
}

#[tokio::test]
async fn network_relay_watches_are_bounded_and_close_with_the_network() {
    let (network, _) = network();
    let registrations = network.relay_registrations().unwrap();
    let mut watches: Vec<_> = (0..keywire::relay::watch::MAX_WATCHES)
        .map(|_| registrations.watch().unwrap())
        .collect();
    assert!(matches!(
        registrations.watch(),
        Err(keywire::relay::watch::Error::Busy)
    ));
    drop(watches.pop());
    let mut last = registrations.watch().unwrap();
    network.close();
    assert!(last.changed().await.is_err());
    assert!(matches!(
        registrations.watch(),
        Err(keywire::relay::watch::Error::Closed)
    ));
}
