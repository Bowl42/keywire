use keywire::{
    Limits, Network,
    discovery::{
        client,
        publisher::{Listing, Options, Publisher},
    },
    identity::{Domain, Keypair},
    nodekit::{
        identity::MemoryIdentity,
        node::{Node, SelfInfo},
    },
    relay::{
        discovery::{Config as DirectoryConfig, Directory},
        http::{self, Host},
        network::{Client as RelayClient, ClientConfig},
        server::{Config as RelayConfig, Relay},
    },
    roster::store::MemoryStore,
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;

#[tokio::test]
async fn network_publisher_lists_an_owner_at_a_relay() {
    let directory = Arc::new(Directory::new(DirectoryConfig::default()).unwrap());
    let mut config = RelayConfig::new(Keypair::from_private([44; 32]));
    config.service = Some(directory.clone());
    let relay = Relay::new(config).unwrap();
    let host = Host::new(
        relay.clone(),
        http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { host.serve(listener).await.unwrap() });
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
    let network = Network::new(
        node.network_config("example.test", &Domain::default(), Limits::default())
            .unwrap(),
    )
    .unwrap();
    let publisher = Publisher::for_network(&network, Options::default()).unwrap();
    let code = publisher
        .publish(&Listing {
            nearby: true,
            reach_ttl: Duration::from_secs(60),
            info: vec![1, 2, 3],
            ..Default::default()
        })
        .unwrap();
    let client = RelayClient::new(
        network.clone(),
        key.clone(),
        vec![url.clone()],
        ClientConfig::default(),
    )
    .unwrap();
    let mut watch = network.relay_registrations().unwrap().watch().unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while watch.registrations().is_empty() {
            watch.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let lookup = client::Client::with_defaults().unwrap();
    let found = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(found) = lookup.reach(&url, &code).await.unwrap() {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(found.network, network.network_id());
    assert_eq!(found.key, network.local_key());
    assert_eq!(found.info, [1, 2, 3]);
    let nearby = lookup.nearby(&url).await.unwrap();
    assert_eq!(nearby.as_slice(), std::slice::from_ref(&found));
    let typed = format!("{}-{}", &code[..4], &code[4..]).to_ascii_lowercase();
    assert_eq!(lookup.reach(&url, &typed).await.unwrap(), Some(found));
    let other = if code == "ZZZZZZZZ" {
        "YYYYYYYY"
    } else {
        "ZZZZZZZZ"
    };
    assert!(lookup.reach(&url, other).await.unwrap().is_none());
    // A refused replacement must not tear down the existing registration or
    // withdraw the already published listing.
    assert!(
        RelayClient::new(
            network.clone(),
            key.clone(),
            vec!["not a relay URL".into()],
            ClientConfig::default(),
        )
        .is_err()
    );
    assert_eq!(network.relay_urls().as_slice(), std::slice::from_ref(&url));
    assert_eq!(watch.registrations().len(), 1);
    assert_eq!(
        lookup.reach(&url, &code).await.unwrap().unwrap().info,
        [1, 2, 3]
    );
    let invalid_config = ClientConfig {
        handshake_timeout: Duration::ZERO,
        ..Default::default()
    };
    assert!(
        RelayClient::new(
            network.clone(),
            key.clone(),
            vec![url.clone()],
            invalid_config,
        )
        .is_err()
    );
    assert_eq!(network.relay_urls().as_slice(), std::slice::from_ref(&url));
    assert_eq!(watch.registrations().len(), 1);
    client.close();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !watch.registrations().is_empty() {
            watch.changed().await.unwrap();
        }
        while lookup.reach(&url, &code).await.unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    let replacement = RelayClient::new(
        network.clone(),
        key,
        vec![url.clone()],
        ClientConfig::default(),
    )
    .unwrap();
    let found_again = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(found) = lookup.reach(&url, &code).await.unwrap() {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(found_again.key, network.local_key());
    assert_eq!(found_again.info, [1, 2, 3]);
    assert_eq!(publisher.code(), code);
    publisher.close();
    replacement.close();
    network.close();
    relay.close();
    server.await.unwrap();
}
