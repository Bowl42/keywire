use keywire::urls;
use serde_json::Value;
#[test]
fn shared_urls() {
    let v: Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/urls.json")).unwrap();
    for s in v["endpoint"]["valid"].as_array().unwrap() {
        assert!(urls::endpoint(s.as_str().unwrap()), "{s}");
    }
    for c in v["endpoint"]["invalid"].as_array().unwrap() {
        assert!(!urls::endpoint(c["url"].as_str().unwrap()), "{c}");
    }
}
#[test]
fn host_ports() {
    for s in [
        "stun.example.com:3478",
        "192.0.2.1:3478",
        "[2001:db8::1]:3478",
    ] {
        assert!(urls::host_port(s), "{s}");
    }
    for s in [
        "stun.example.com",
        "stun.example.com:",
        "stun.example.com:0",
        "[2001:db8::1]",
        "2001:db8::1:3478",
        "stun.example.com:3478/x",
        "STUN.example.com:3478",
        ":3478",
    ] {
        assert!(!urls::host_port(s), "{s}");
    }
}
#[test]
fn relay_paths() {
    let id = [0xab; 32];
    let text = hex::encode(id);
    for p in [format!("/{text}"), format!("/relay/{text}"), text.clone()] {
        assert_eq!(urls::relay_url_network(&p), Some(id));
    }
    for p in [
        format!("/{}/", text),
        format!("/{}", text.to_uppercase()),
        format!("/{text}?x"),
        format!("/{}", &text[..62]),
        format!("/{text}00"),
    ] {
        assert_eq!(urls::relay_url_network(&p), None);
    }
    assert_eq!(
        urls::relay_network_url("wss://example.test/a//b/../", &id),
        Some(format!("wss://example.test/a/{text}"))
    );
    assert!(urls::relay_network_url("http://example.test", &id).is_none());
}

#[test]
fn page_and_origin_grammar() {
    for page in [
        "http://example.test",
        "https://example.test/",
        "https://[2001:db8::1]:443/a-b_~",
    ] {
        assert!(urls::page(page));
    }
    for page in [
        "ws://example.test",
        "http://example.test/?x",
        "https://user@example.test",
        "https://example.test/#x",
    ] {
        assert!(!urls::page(page));
    }
    for origin in [
        "http://localhost:8080",
        "https://[2001:db8::1]:8443",
        "http://192.0.2.1",
    ] {
        assert!(urls::origin(origin));
    }
    for origin in [
        "*",
        "null",
        "https://example.test/",
        "https://example.test?x",
        "wss://example.test",
    ] {
        assert!(!urls::origin(origin));
    }
    assert!(urls::page(&format!("http://a/{}", "x".repeat(119))));
    assert!(!urls::page(&format!("http://a/{}", "x".repeat(120))));
}
