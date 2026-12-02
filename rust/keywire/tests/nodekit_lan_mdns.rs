use keywire::nodekit::lan::{
    Advert,
    mdns::{self, Advertiser},
};
use std::time::Duration;

#[tokio::test]
async fn multicast_advertising_and_discovery_when_enabled() {
    if std::env::var_os("KEYWIRE_LAN_TEST").is_none() {
        return;
    }
    let advert = Advert {
        service: "_kwtest._tcp".into(),
        network: [1; 32],
        key: [2; 32],
        name: "Synthetic Node".into(),
        network_name: "Synthetic Network".into(),
        port: 7878,
        path: "/knock".into(),
        addrs: vec!["192.168.1.20".parse().unwrap(), "10.0.0.5".parse().unwrap()],
    };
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
async fn go_discovers_rust_advertisement_when_enabled() {
    if std::env::var_os("KEYWIRE_LAN_GO_TEST").is_none() {
        return;
    }
    let advert = Advert {
        service: "_kwtest._tcp".into(),
        network: [1; 32],
        key: [2; 32],
        name: "Synthetic Node".into(),
        network_name: "Synthetic Network".into(),
        port: 7878,
        path: "/knock".into(),
        addrs: vec!["192.168.1.20".parse().unwrap()],
    };
    let mut advertiser = Advertiser::default();
    advertiser.set(advert).await.unwrap();
    let mut random = [0; 8];
    getrandom::fill(&mut random).unwrap();
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("keywire-lan-{suffix}.go"));
    std::fs::write(&path, r#"package main
import (
    "context"
    "fmt"
    "time"
    "github.com/Bowl42/keywire/go/nodekit/lan"
)
func main() {
    found, err := lan.Discover(context.Background(), "_kwtest._tcp", 2*time.Second)
    if err != nil { panic(err) }
    for _, node := range found {
        if node.Name == "Synthetic Node" && node.Key[0] == 2 && node.Network[0] == 1 { fmt.Print("found"); return }
    }
}
"#).unwrap();
    let go_tmp = std::env::temp_dir().join("keywire-go-tmp");
    let go_cache = std::env::temp_dir().join("keywire-go-cache");
    std::fs::create_dir_all(&go_tmp).unwrap();
    std::fs::create_dir_all(&go_cache).unwrap();
    let source = path.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("go")
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../go"))
            .env("GOENV", "off")
            .env("GOCACHEPROG", "")
            .env("GOTMPDIR", go_tmp)
            .env("GOCACHE", go_cache)
            .arg("run")
            .arg(source)
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    let _ = std::fs::remove_file(path);
    advertiser.close().await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"found");
}
