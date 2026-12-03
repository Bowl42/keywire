use keywire::discovery::*;
use serde_json::Value;
#[test]
fn shared_reach() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/reach.json"
    ))
    .unwrap();
    assert_eq!(v["alphabet"].as_str().unwrap(), REACH_ALPHABET);
    for c in v["valid"].as_array().unwrap() {
        assert_eq!(
            normalize_reach(c["typed"].as_str().unwrap()).as_deref(),
            c["code"].as_str()
        );
    }
    for s in v["invalid"].as_array().unwrap() {
        assert_eq!(normalize_reach(s.as_str().unwrap()), None);
    }
    assert!(valid_reach("ABCD2345"));
    assert!(!valid_reach("abcd2345"));
}
#[test]
fn shared_bodies() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/reach-bodies.json"
    ))
    .unwrap();
    for c in v["valid"].as_array().unwrap() {
        let b = hex::decode(c["hex"].as_str().unwrap()).unwrap();
        assert_eq!(reach_body(&b).unwrap(), c["code"].as_str().unwrap());
    }
    for c in v["invalid"].as_array().unwrap() {
        let b = hex::decode(c["hex"].as_str().unwrap()).unwrap();
        assert!(reach_body(&b).is_err(), "{c}");
    }
}
#[test]
fn largest_answer() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/answers.json"
    ))
    .unwrap();
    let answer = v["answer"].as_str().unwrap();
    assert_eq!(v["maxAnswer"].as_u64().unwrap() as usize, MAX_ANSWER);
    assert!(answer.len() <= MAX_ANSWER);
    assert!(answer.contains("<<<"));
    assert!(!answer.contains("\\u003c"));
    let nodes = decode_nearby(answer.as_bytes()).unwrap();
    assert_eq!(nodes.len(), MAX_NEARBY);
    assert_eq!(encode_nearby(&nodes).unwrap(), answer.as_bytes());
}
#[test]
fn shared_info() {
    let v: Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/info.json"
    ))
    .unwrap();
    let mut n = serde_json::json!({"network":"00".repeat(32),"node":"00".repeat(16),"key":"00".repeat(32),"name":"","networkName":"","info":""});
    for c in v["valid"].as_array().unwrap() {
        n["info"] = c["info"].clone();
        let b = serde_json::to_vec(&n).unwrap();
        assert_eq!(
            hex::encode(decode_node(&b).unwrap().info),
            c["hex"].as_str().unwrap()
        );
    }
    for c in v["invalid"].as_array().unwrap() {
        n["info"] = c.clone();
        assert!(
            decode_node(&serde_json::to_vec(&n).unwrap()).is_err(),
            "{c}"
        );
    }
}
#[test]
fn listing_limits_and_closed_messages() {
    assert_eq!(std::hint::black_box(MAX_LISTING), 6284);
    let mut l = Listing {
        nearby: true,
        reach: "ABCD2345".into(),
        reach_ttl_ms: 600_000,
        info: vec![7; 64],
        name_records: vec![vec![1; 1536]; 4],
    };
    let b = l.encode().unwrap();
    assert!(b.len() <= MAX_LISTING);
    assert_eq!(Listing::decode(&b).unwrap(), l);
    l.info.push(0);
    assert!(l.encode().is_err());
    l.info.pop();
    l.reach_ttl_ms += 1;
    assert!(l.encode().is_err());
    assert!(Listing::decode(&[0x30, 1]).is_err());
    assert!(decode_result(&[8, 5]).is_err());
    assert!(unframe(&[0, 0, 0, 1, 0, 0], 1).is_err());
}

#[test]
fn result_and_frame_cases() {
    for status in [Status::Ok, Status::Collision, Status::Busy, Status::Invalid] {
        let b = encode_result(status, "https://example.test/join").unwrap();
        assert_eq!(
            decode_result(&b).unwrap(),
            (status, "https://example.test/join".into())
        );
        let f = frame(&b, MAX_RESULT).unwrap();
        assert_eq!(read_frame(&mut &f[..], MAX_RESULT).unwrap(), b);
    }
    for b in [
        &[][..],
        &[8, 0],
        &[8, 5],
        &[8, 1, 24, 1],
        &[8, 1, 8, 1],
        &[16, 1],
    ] {
        assert!(decode_result(b).is_err(), "{b:?}");
    }
    struct FailAfterHeader {
        header: bool,
    }
    impl std::io::Read for FailAfterHeader {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            assert!(!self.header, "read past oversized header");
            self.header = true;
            b.copy_from_slice(&((MAX_LISTING + 1) as u32).to_be_bytes());
            Ok(4)
        }
    }
    assert!(read_frame(&mut FailAfterHeader { header: false }, MAX_LISTING).is_err());
    for b in [&[][..], &[0, 0, 0], &[0, 0, 0, 2, 1], &[0, 0, 0, 1, 1, 2]] {
        assert!(read_frame(&mut &b[..], MAX_LISTING).is_err());
    }
}
#[test]
fn node_encoding_and_address_rules() {
    let n = Node {
        network: [1; 32],
        node: [2; 16],
        key: [3; 32],
        name: "Desk".into(),
        network_name: "Network".into(),
        info: vec![0xff; 64],
    };
    assert_eq!(decode_node(&encode_node(&n).unwrap()).unwrap(), n);
    assert_eq!(
        decode_nearby(&encode_nearby(std::slice::from_ref(&n)).unwrap()).unwrap(),
        vec![n.clone()]
    );
    assert!(encode_nearby(&vec![n; 17]).is_err());
    assert_eq!(
        endpoint_url("wss://example.test/path", "/reach").unwrap(),
        "https://example.test/reach"
    );
    assert!(endpoint_url("https://example.test", "/reach").is_err());
    let addr = |s: &str| Some(s.parse().unwrap());
    assert!(SameNetwork::SameAddress.matches(addr("::ffff:192.0.2.1"), addr("192.0.2.1")));
    assert!(
        SameNetwork::SameAddressOrIpv6Prefix64.matches(addr("2001:db8::1"), addr("2001:db8::2"))
    );
    assert!(
        !SameNetwork::SameAddressOrIpv6Prefix64
            .matches(addr("2001:db8::1"), addr("2001:db8:0:1::1"))
    );
    assert!(SameNetwork::PrivateNetworks.matches(addr("10.1.2.3"), addr("192.168.50.7")));
    assert!(!SameNetwork::PrivateNetworks.matches(None, None));
    for _ in 0..100 {
        assert!(valid_reach(&generate_reach().unwrap()));
    }
    assert_eq!(
        encode_reach_body("ABCD2345").unwrap(),
        b"{\"code\":\"ABCD2345\"}"
    );
}

#[test]
fn listing_field_bounds_and_refusals() {
    use keywire::proto::discovery::DiscoveryListing;
    use prost::Message;
    let encode = |m: DiscoveryListing| m.encode_to_vec();
    let empty = DiscoveryListing::default;
    let accepted = [
        empty(),
        DiscoveryListing {
            nearby: true,
            ..empty()
        },
        DiscoveryListing {
            reach: "23456789".into(),
            reach_ttl_ms: 1,
            ..empty()
        },
        DiscoveryListing {
            info: vec![1; 64].into(),
            ..empty()
        },
        DiscoveryListing {
            name_records: vec![vec![7; 98].into(), vec![7; 1536].into()],
            ..empty()
        },
    ];
    for m in accepted {
        assert!(Listing::decode(&encode(m)).is_ok());
    }
    let refused = [
        DiscoveryListing {
            reach: "23456789".into(),
            ..empty()
        },
        DiscoveryListing {
            reach_ttl_ms: 1,
            ..empty()
        },
        DiscoveryListing {
            reach: "23456789".into(),
            reach_ttl_ms: 600001,
            ..empty()
        },
        DiscoveryListing {
            reach: "abcdefgh".into(),
            reach_ttl_ms: 1,
            ..empty()
        },
        DiscoveryListing {
            reach: "2345678".into(),
            reach_ttl_ms: 1,
            ..empty()
        },
        DiscoveryListing {
            reach: "23456780".into(),
            reach_ttl_ms: 1,
            ..empty()
        },
        DiscoveryListing {
            info: vec![0; 65].into(),
            ..empty()
        },
        DiscoveryListing {
            name_records: vec![vec![7; 98].into(); 5],
            ..empty()
        },
        DiscoveryListing {
            name_records: vec![vec![7; 97].into()],
            ..empty()
        },
        DiscoveryListing {
            name_records: vec![vec![7; 1537].into()],
            ..empty()
        },
        DiscoveryListing {
            name_records: vec![Vec::new().into()],
            ..empty()
        },
    ];
    for m in refused {
        assert!(Listing::decode(&encode(m)).is_err());
    }
    for b in [
        &[0x4a, 1, 1][..],
        &[8, 1, 8, 1],
        &[8, 0],
        &[34, 1, 1, 8, 1],
        &[32, 1],
        &[34, 10, 1],
    ] {
        assert!(Listing::decode(b).is_err(), "{b:?}");
    }
}

#[test]
fn json_answer_compatibility_and_refusals() {
    let good = format!(
        "{{\"network\":\"{}\",\"node\":\"{}\",\"key\":\"{}\",\"name\":\"Desk\",\"networkName\":\"\",\"info\":\"AQID\"}}",
        "ab".repeat(32),
        "cd".repeat(16),
        "ef".repeat(32)
    );
    let duplicate = good.replacen("\"name\":\"Desk\"", "\"name\":3,\"name\":\"Desk\"", 1);
    assert_eq!(decode_node(duplicate.as_bytes()).unwrap().name, "Desk");
    let invalid_last = good.replacen("\"name\":\"Desk\"", "\"name\":\"Desk\",\"name\":3", 1);
    assert!(decode_node(invalid_last.as_bytes()).is_err());
    let huge = good.replacen("\"name\":\"Desk\"", "\"name\":1e9999,\"name\":\"Desk\"", 1);
    assert_eq!(decode_node(huge.as_bytes()).unwrap().name, "Desk");
    let deep = format!("{}0{}", "[".repeat(200), "]".repeat(200));
    let nested = good.replacen(
        "\"name\":\"Desk\"",
        &format!("\"name\":{deep},\"name\":\"Desk\""),
        1,
    );
    assert_eq!(decode_node(nested.as_bytes()).unwrap().name, "Desk");
    let surrogate = good.replace("Desk", "\\ud800");
    assert_eq!(decode_node(surrogate.as_bytes()).unwrap().name, "�");
    for body in [
        "[]".into(),
        "null".into(),
        "{".into(),
        format!("{good}x"),
        good.replace("Desk", " Desk"),
        good.replace("Desk", "\\n"),
        good.replace("AQID", "AQ=="),
        good.replace("AQID", "AQJ"),
        good.replace("AQID", "+/8"),
        good.replace("cdcdcdcd", "CDCDCDCD"),
        good.replace("\"name\":\"Desk\"", "\"name\":1"),
        good.replace("\"name\":\"Desk\",", ""),
        good.replacen('}', ",\"x\":\"\"}", 1),
    ] {
        assert!(decode_node(body.as_bytes()).is_err(), "{body}");
    }
    let array = format!("[{}]", vec![good; 17].join(","));
    assert!(decode_nearby(array.as_bytes()).is_err());
    for s in ["null", "{}", "[null]", "[]x"] {
        assert!(decode_nearby(s.as_bytes()).is_err());
    }
}

#[test]
fn same_network_policies_cover_all_go_address_cases() {
    use keywire::discovery::SameNetwork::{
        PrivateNetworks, SameAddress, SameAddressOrIpv6Prefix64,
    };
    let cases = [
        (SameAddress, "203.0.113.1", "203.0.113.1", true),
        (SameAddress, "203.0.113.1", "203.0.113.2", false),
        (SameAddress, "10.1.2.3", "192.168.50.7", false),
        (SameAddress, "10.1.2.3", "10.1.2.4", false),
        (SameAddress, "::1", "127.0.0.1", false),
        (SameAddress, "2001:db8::1", "2001:db8::2", false),
        (
            SameAddressOrIpv6Prefix64,
            "2001:db8::1",
            "2001:db8::2",
            true,
        ),
        (
            SameAddressOrIpv6Prefix64,
            "2001:db8::1",
            "2001:db8:0:1::1",
            false,
        ),
        (SameAddressOrIpv6Prefix64, "10.1.2.3", "10.1.2.4", false),
        (
            SameAddressOrIpv6Prefix64,
            "203.0.113.1",
            "203.0.113.1",
            true,
        ),
        (PrivateNetworks, "10.1.2.3", "192.168.50.7", true),
        (PrivateNetworks, "::1", "fe80::1", true),
        (PrivateNetworks, "10.1.2.3", "203.0.113.1", false),
        (PrivateNetworks, "203.0.113.1", "203.0.113.2", false),
    ];
    for (policy, left, right, expected) in cases {
        assert_eq!(
            policy.matches(Some(left.parse().unwrap()), Some(right.parse().unwrap())),
            expected,
            "{policy:?}: {left}, {right}"
        );
    }
    for policy in [SameAddress, SameAddressOrIpv6Prefix64, PrivateNetworks] {
        assert!(!policy.matches(None, None));
        assert!(!policy.matches(None, Some("10.0.0.1".parse().unwrap())));
    }
}
