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
    assert!(nodekit::merge_endpoints(&[&["ws://[fe80::1%25en0]:1/"]]).is_err());
    let ten: Vec<_> = (1..=10).map(|i| format!("ws://10.0.0.{i}:1/")).collect();
    let ten_refs: Vec<_> = ten.iter().map(String::as_str).collect();
    let capped = nodekit::merge_endpoints(&[&["ws://u.example"], &ten_refs]).unwrap();
    assert_eq!(capped.len(), 6);
    assert_eq!(capped[0], "ws://u.example");
    assert_eq!(capped[1], ten[0]);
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
    assert_eq!(
        lan::endpoints("ws", "", &["10.1.2.3".parse().unwrap()], 80, "/k").unwrap(),
        ["ws://10.1.2.3:80/k"]
    );
    for (scheme, host, port, path) in [
        ("http", "a", 1, "/"),
        ("", "a", 1, "/"),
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
    for name in [
        "_kwtest._tcp",
        "_a._tcp",
        "_a1-b._tcp",
        "_abcdefghijklmno._tcp",
    ] {
        assert!(lan::valid_service(name));
    }
    for name in [
        "",
        "_tcp",
        "kwtest._tcp",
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
        datagrams: None,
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

#[test]
fn scoped_interface_addresses_follow_go_endpoint_rules() {
    use lan::InterfaceAddress;
    let addresses = [
        InterfaceAddress {
            address: "fd00::1".parse().unwrap(),
            zone: Some("en0".into()),
        },
        InterfaceAddress {
            address: "fe80::1".parse().unwrap(),
            zone: Some("en0".into()),
        },
        InterfaceAddress {
            address: "fd00::2".parse().unwrap(),
            zone: None,
        },
        InterfaceAddress {
            address: "fd00::3".parse().unwrap(),
            zone: Some(String::new()),
        },
        InterfaceAddress {
            address: "::ffff:10.0.0.2".parse().unwrap(),
            zone: Some("en0".into()),
        },
        InterfaceAddress {
            address: "192.168.1.7".parse().unwrap(),
            zone: None,
        },
    ];
    assert_eq!(
        lan::endpoints_for_interfaces("ws", "", &addresses, 1, "/").unwrap(),
        [
            "ws://10.0.0.2:1/",
            "ws://192.168.1.7:1/",
            "ws://[fd00::2]:1/",
            "ws://[fd00::3]:1/",
        ]
    );
    let zoned = InterfaceAddress {
        address: "fd00::1".parse().unwrap(),
        zone: Some("en0".into()),
    };
    assert!(
        lan::endpoints_for_interfaces("ws", "", std::slice::from_ref(&zoned), 1, "/")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        lan::endpoints_for_interfaces("ws", "", &vec![zoned; 65], 1, "/"),
        Err(lan::Error::Addresses)
    );
}

#[test]
fn lan_endpoints_feed_nodekit_merge_in_priority_order() {
    let addresses: Vec<IpAddr> = (1..=64)
        .map(|n| Ipv4Addr::new(10, 0, 0, n).into())
        .collect();
    let lan_urls = lan::endpoints("ws", "desk", &addresses, 9000, "/ws").unwrap();
    let refs: Vec<_> = lan_urls.iter().map(String::as_str).collect();
    let merged = nodekit::merge_endpoints(&[&refs]).unwrap();
    assert_eq!(merged.len(), 6);
    assert_eq!(merged[0], "ws://desk.local:9000/ws");
    assert_eq!(merged[1], "ws://10.0.0.1:9000/ws");
}

#[tokio::test]
async fn every_go_advert_refusal_is_checked_before_advertising() {
    use lan::{Advert, mdns::Advertiser};
    let valid = Advert {
        service: "_example._tcp".into(),
        network: [1; 32],
        key: [2; 32],
        name: "Synthetic Node’s".into(),
        network_name: "Synthetic home".into(),
        port: 7878,
        path: "/knock".into(),
        datagrams: None,
        addrs: vec!["192.168.1.20".parse().unwrap(), "10.0.0.5".parse().unwrap()],
    };
    valid.validate().unwrap();
    let mut cases = Vec::new();
    let mut case = valid.clone();
    case.service = "_KW._tcp".into();
    cases.push(case);
    let mut case = valid.clone();
    case.key = [0; 32];
    cases.push(case);
    let mut case = valid.clone();
    case.network = [0; 32];
    cases.push(case);
    let mut case = valid.clone();
    case.name.clear();
    cases.push(case);
    let mut case = valid.clone();
    case.network_name = " x".into();
    cases.push(case);
    let mut case = valid.clone();
    case.port = 0;
    cases.push(case);
    let mut case = valid.clone();
    case.path = "knock".into();
    cases.push(case);
    let mut case = valid.clone();
    case.path = "/knock?x".into();
    cases.push(case);
    let mut case = valid.clone();
    case.path = format!("/{}", "a".repeat(64));
    cases.push(case);
    let mut case = valid.clone();
    case.addrs.clear();
    cases.push(case);
    let mut case = valid.clone();
    case.addrs = (1..=13)
        .map(|n| Ipv4Addr::new(10, 0, 0, n).into())
        .collect();
    cases.push(case);
    let mut case = valid.clone();
    case.addrs.push(case.addrs[0]);
    cases.push(case);
    let mut case = valid.clone();
    case.addrs = vec!["8.8.8.8".parse().unwrap()];
    cases.push(case);
    let mut case = valid;
    case.addrs = vec!["fd00::1".parse().unwrap()];
    cases.push(case);
    let mut advertiser = Advertiser::default();
    for case in cases {
        assert!(case.validate().is_err());
        assert!(advertiser.set(case).await.is_err());
    }
}
