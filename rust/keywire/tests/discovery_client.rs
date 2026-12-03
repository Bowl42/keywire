use keywire::discovery::{
    self,
    client::{Client, Error},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn server(status: u16, body: Vec<u8>) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/ignored", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = vec![0; 1024];
        let n = stream.read(&mut request).await.unwrap();
        request.truncate(n);
        let header = format!(
            "HTTP/1.1 {status} test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        request
    });
    (url, task)
}
fn node() -> discovery::Node {
    discovery::Node {
        network: [1; 32],
        node: [2; 16],
        key: [3; 32],
        name: "desk".into(),
        network_name: "".into(),
        info: vec![1, 2, 3],
    }
}

#[tokio::test]
async fn invalid_reach_codes_never_connect_but_still_validate_the_relay_url() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = format!("ws://{}/", listener.local_addr().unwrap());
    let client = Client::with_defaults().unwrap();
    for code in ["not a code", "", "12345678", "2345-678"] {
        assert!(client.reach(&relay, code).await.unwrap().is_none());
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    assert!(matches!(
        client.reach("http://relay.example/", "not a code").await,
        Err(Error::Url)
    ));
}

#[tokio::test]
async fn customized_transport_retains_headers_and_never_follows_redirects() {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-keywire-test", "custom".parse().unwrap());
    let builder = reqwest::Client::builder()
        .default_headers(headers)
        .redirect(reqwest::redirect::Policy::limited(10));
    let client = Client::with_builder(builder, std::time::Duration::from_secs(2)).unwrap();
    let (url, request) = server(200, b"[]".to_vec()).await;
    assert!(client.nearby(&url).await.unwrap().is_empty());
    assert!(
        String::from_utf8(request.await.unwrap())
            .unwrap()
            .to_ascii_lowercase()
            .contains("x-keywire-test: custom\r\n")
    );

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let target_address = target.local_addr().unwrap();
    let response = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream.write_all(format!("HTTP/1.1 302 Found\r\nLocation: http://{target_address}/nearby\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    });
    assert!(matches!(client.nearby(&url).await, Err(Error::Status(302))));
    response.await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), target.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn customized_transport_uses_the_supplied_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        let mut byte = [0];
        stream.read(&mut byte).await.unwrap()
    });
    let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(60));
    let client = Client::with_builder(builder, std::time::Duration::from_millis(50)).unwrap();
    assert!(matches!(client.nearby(&url).await, Err(Error::Http(error)) if error.is_timeout()));
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap(),
        0
    );
}
#[tokio::test]
async fn nearby_and_reach_requests_and_refusals() {
    let client = Client::with_defaults().unwrap();
    let wanted = node();
    let (url, task) = server(
        200,
        discovery::encode_nearby(std::slice::from_ref(&wanted)).unwrap(),
    )
    .await;
    assert_eq!(
        client.nearby(&url).await.unwrap().as_slice(),
        std::slice::from_ref(&wanted)
    );
    assert!(
        String::from_utf8(task.await.unwrap())
            .unwrap()
            .starts_with("GET /nearby HTTP/1.1\r\n")
    );
    let (url, task) = server(200, discovery::encode_node(&wanted).unwrap()).await;
    assert_eq!(client.reach(&url, "2345-6789").await.unwrap(), Some(wanted));
    let request = String::from_utf8(task.await.unwrap()).unwrap();
    assert!(request.starts_with("POST /reach HTTP/1.1\r\n"));
    assert!(
        request
            .to_ascii_lowercase()
            .contains("content-type: application/json")
    );
    assert!(
        client
            .reach("ws://127.0.0.1:1", "bad")
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        client.reach("https://example.org", "bad").await,
        Err(Error::Url)
    ));
    assert!(matches!(
        client.reach("http://relay.example/", "23456789").await,
        Err(Error::Url)
    ));
    let oversized_relay = format!("ws://relay.example/{}", "a".repeat(200));
    assert!(matches!(
        client.nearby(&oversized_relay).await,
        Err(Error::Url)
    ));
    for status in [429, 503] {
        let (url, _) = server(status, vec![]).await;
        assert!(matches!(client.nearby(&url).await, Err(Error::Busy)));
    }
    let (url, _) = server(404, vec![]).await;
    assert!(matches!(
        client.nearby(&url).await,
        Err(Error::NearbyUnavailable)
    ));
    let (url, _) = server(404, vec![]).await;
    assert!(client.reach(&url, "23456789").await.unwrap().is_none());
    for status in [302, 418] {
        let (url, _) = server(status, vec![]).await;
        assert!(matches!(client.nearby(&url).await, Err(Error::Status(_))));
    }
    for body in [
        b"null".to_vec(),
        b"{}".to_vec(),
        vec![b' '; discovery::MAX_ANSWER + 1],
    ] {
        let (url, _) = server(200, body).await;
        assert!(matches!(client.nearby(&url).await, Err(Error::Answer)));
    }
}

#[tokio::test]
async fn largest_shared_answer_is_accepted() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/answers.json"
    ))
    .unwrap();
    let answer = fixture["answer"].as_str().unwrap().as_bytes().to_vec();
    let (url, task) = server(200, answer).await;
    assert_eq!(
        Client::with_defaults()
            .unwrap()
            .nearby(&url)
            .await
            .unwrap()
            .len(),
        16
    );
    task.await.unwrap();
}

#[tokio::test]
async fn client_reach_checks_every_shared_info_vector() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../testdata/vectors/discovery/info.json"
    ))
    .unwrap();
    let template: serde_json::Value =
        serde_json::from_slice(&discovery::encode_node(&node()).unwrap()).unwrap();
    let client = Client::with_defaults().unwrap();
    for case in vectors["valid"].as_array().unwrap() {
        let mut body = template.clone();
        body["info"] = case["info"].clone();
        let (url, task) = server(200, serde_json::to_vec(&body).unwrap()).await;
        let found = client.reach(&url, "23456789").await.unwrap().unwrap();
        assert_eq!(hex::encode(found.info), case["hex"].as_str().unwrap());
        task.await.unwrap();
    }
    for case in vectors["invalid"].as_array().unwrap() {
        let mut body = template.clone();
        body["info"] = case.clone();
        let (url, task) = server(200, serde_json::to_vec(&body).unwrap()).await;
        assert!(
            matches!(client.reach(&url, "23456789").await, Err(Error::Answer)),
            "{case}"
        );
        task.await.unwrap();
    }
}

#[tokio::test]
async fn malformed_reach_and_nearby_answers_are_refused() {
    let client = Client::with_defaults().unwrap();
    let good = String::from_utf8(discovery::encode_node(&node()).unwrap()).unwrap();
    let replacements = [
        ("\"name\":\"desk\"", "\"name\":1".to_string()),
        ("\"name\":\"desk\"", "\"name\":\" desk\"".to_string()),
        ("\"info\":\"AQID\"", "\"info\":\"AQ==\"".to_string()),
        ("\"info\":\"AQID\"", "\"info\":\"AQJ\"".to_string()),
        ("\"info\":\"AQID\"", "\"info\":\"+/8\"".to_string()),
        (
            "\"info\":\"AQID\"",
            format!("\"info\":\"{}\"", "A".repeat(88)),
        ),
        (
            "\"node\":\"02020202020202020202020202020202\"",
            "\"node\":\"0202\"".to_string(),
        ),
        (
            "\"node\":\"02020202020202020202020202020202\"",
            "\"node\":\"CDCDCDCDCDCDCDCDCDCDCDCDCDCDCDCD\"".to_string(),
        ),
    ];
    let mut invalid = vec![
        b"[]".to_vec(),
        b"null".to_vec(),
        b"{".to_vec(),
        b"{}".to_vec(),
    ];
    invalid.push(format!("{good}x").into_bytes());
    invalid.push(format!("{},\"extra\":\"\"}}", good.trim_end_matches('}')).into_bytes());
    for (from, to) in replacements {
        assert!(good.contains(from));
        invalid.push(good.replacen(from, &to, 1).into_bytes());
    }
    let mut bad_utf8 = good
        .replace("\"name\":\"desk\"", "\"name\":\"!\"")
        .into_bytes();
    let index = bad_utf8.iter().position(|&byte| byte == b'!').unwrap();
    bad_utf8[index] = 0xff;
    invalid.push(bad_utf8);
    for body in invalid {
        let (url, task) = server(200, body).await;
        assert!(matches!(
            client.reach(&url, "23456789").await,
            Err(Error::Answer)
        ));
        task.await.unwrap();
    }
    for body in [
        format!("[{}]", vec![good.as_str(); 17].join(",")),
        good.clone(),
        format!("[{good},null]"),
    ] {
        let (url, task) = server(200, body.into_bytes()).await;
        assert!(matches!(client.nearby(&url).await, Err(Error::Answer)));
        task.await.unwrap();
    }
}

#[tokio::test]
async fn chunked_answer_is_bounded_without_content_length() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        let _ = stream.read(&mut request).await.unwrap();
        let body = vec![b' '; discovery::MAX_ANSWER + 1];
        let headers = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
            body.len()
        );
        stream.write_all(headers.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
    });
    assert!(matches!(
        Client::with_defaults().unwrap().nearby(&url).await,
        Err(Error::Answer)
    ));
    task.await.unwrap();
}
