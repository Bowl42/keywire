use keywire::nodekit::{self, lan};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn merge_order_deduplication_cap_and_refusals() {
    let a = ["wss://node.example", "ws://a.local:1/"];
    let b = [
        "ws://a.local:1/",
        "ws://box.lan:7700/",
        "ws://[fd00::1]:7700/",
    ];
    assert_eq!(
        nodekit::merge_endpoints(&[&a, &[], &b]).unwrap(),
        [a[0], a[1], b[1], b[2]]
    );
    assert!(nodekit::merge_endpoints(&[]).unwrap().is_empty());
    let six = [
        "ws://a.example",
        "ws://b.example",
        "ws://c.example",
        "ws://d.example",
        "ws://e.example",
        "ws://f.example",
    ];
    assert_eq!(
        nodekit::merge_endpoints(&[&six, &["bad"]]).unwrap_err(),
        nodekit::EndpointError { list: 1, index: 0 }
    );
    assert_eq!(
        nodekit::merge_endpoints(&[&six, &["ws://g.example"]])
            .unwrap()
            .len(),
        6
    );
    assert!(nodekit::merge_endpoints(&[&["http://a.example"]]).is_err());
}

#[test]
fn lan_endpoints_order_skips_and_limits() {
    let addrs: Vec<IpAddr> = [
        "fd00::7",
        "192.168.1.5",
        "fe80::1",
        "::ffff:10.0.0.2",
        "0.0.0.0",
        "127.0.0.1",
        "224.0.0.251",
        "::1",
        "192.168.1.5",
        "2001:db8::9",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    assert_eq!(
        lan::endpoints("ws", "desk", &addrs, 8443, "/ws").unwrap(),
        [
            "ws://desk.local:8443/ws",
            "ws://192.168.1.5:8443/ws",
            "ws://10.0.0.2:8443/ws",
            "ws://[fd00::7]:8443/ws",
            "ws://[2001:db8::9]:8443/ws"
        ]
    );
    assert_eq!(
        lan::endpoints("wss", "", &addrs[1..2], 443, "/k").unwrap(),
        ["wss://192.168.1.5:443/k"]
    );
    for (scheme, host, port, path) in [
        ("http", "a", 1, "/"),
        ("ws", "Desk", 1, "/"),
        ("ws", "a.local", 1, "/"),
        ("ws", "-a", 1, "/"),
        ("ws", "a", 0, "/"),
        ("ws", "a", 1, ""),
        ("ws", "a", 1, "/a b"),
    ] {
        assert!(lan::endpoints(scheme, host, &[], port, path).is_err());
    }
    assert!(lan::endpoints("ws", "a", &[], 1, &format!("/{}", "a".repeat(64))).is_err());
    assert!(lan::endpoints("ws", &"a".repeat(64), &[], 1, "/").is_err());
    let many: Vec<_> = (1..=65)
        .map(|n| IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)))
        .collect();
    assert!(lan::endpoints("ws", "a", &many, 1, "/").is_err());
    let urls = lan::endpoints("ws", "desk", &many[..64], 9000, "/ws").unwrap();
    assert_eq!(urls.len(), 64);
    assert_eq!(urls[63], "ws://10.0.0.63:9000/ws");
    for scheme in ["ws", "wss"] {
        assert_eq!(
            lan::endpoints(
                scheme,
                &"a".repeat(63),
                &[],
                65535,
                &format!("/{}", "p".repeat(40))
            )
            .unwrap()
            .len(),
            1
        );
    }
}

#[test]
fn service_names() {
    for name in ["_a._tcp", "_a1-b._tcp", "_abcdefghijklmno._tcp"] {
        assert!(lan::valid_service(name));
    }
    for name in [
        "",
        "_tcp",
        "_._tcp",
        "_KW._tcp",
        "_kw._udp",
        "_-kw._tcp",
        "_kw-._tcp",
        "_k--w._tcp",
        "_123._tcp",
        "_abcdefghijklmnop._tcp",
        "_k_w._tcp",
        "_kw._tcp.local",
    ] {
        assert!(!lan::valid_service(name));
    }
}

#[test]
fn advertisement_validation_and_wire_entries() {
    let mut ad = lan::Advert {
        service: "_example._tcp".into(),
        network: [1; 32],
        key: [0xab; 32],
        name: "desk".into(),
        network_name: "home".into(),
        port: 7000,
        path: "/knock".into(),
        addrs: vec!["192.168.0.9".parse().unwrap()],
    };
    assert_eq!(ad.instance(), "kw-abababababababab");
    assert_eq!(
        ad.endpoints().unwrap(),
        [
            "ws://kw-abababababababab.local:7000/knock",
            "ws://192.168.0.9:7000/knock"
        ]
    );
    let txt = ad.txt().unwrap();
    assert_eq!(
        txt,
        [
            "v=1".to_string(),
            format!("net={}", "01".repeat(32)),
            format!("key={}", "ab".repeat(32)),
            "path=/knock".into(),
            "addrs=192.168.0.9".into(),
            "name=desk".into(),
            "network=home".into()
        ]
    );
    ad.addrs.push(ad.addrs[0]);
    assert_eq!(ad.validate(), Err(lan::AdvertError::Addresses));
    ad.addrs = vec!["8.8.8.8".parse().unwrap()];
    assert_eq!(ad.validate(), Err(lan::AdvertError::Addresses));
    ad.addrs = vec!["100.64.1.1".parse().unwrap()];
    assert!(ad.validate().is_ok());
    ad.path = "/bad?x".into();
    assert_eq!(ad.validate(), Err(lan::AdvertError::Endpoint));
    ad.addrs = vec!["10.0.0.1".parse().unwrap(); 1 << 20];
    assert_eq!(ad.validate(), Err(lan::AdvertError::Addresses));
}
