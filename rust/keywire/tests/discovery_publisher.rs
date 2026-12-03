use keywire::{
    discovery::{
        self, Status,
        publisher::{self, Listing, Options, Publisher, Refusal},
    },
    mux::{self, RecordTransport, Session},
    relay::watch::Registrations,
};
use std::{
    io,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
};

#[derive(Debug)]
struct Records {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl RecordTransport for Records {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        self.tx
            .send(record.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, buf: &mut [u8]) -> io::Result<usize> {
        let data = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if data.len() > buf.len() {
            return Err(io::Error::other("too large"));
        }
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}
fn sessions() -> (Session, Session) {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    (a, b)
}
fn setup() -> (Registrations, Session, mpsc::Receiver<mux::Stream>) {
    let (a, b) = sessions();
    let (tx, rx) = mpsc::channel(8);
    b.register_service(6, move |s| {
        let _ = tx.try_send(s);
    })
    .unwrap();
    let regs = Registrations::new(vec!["ws://relay.example".into()]).unwrap();
    regs.register("ws://relay.example", a).unwrap();
    (regs, b, rx)
}
async fn take(rx: &mut mpsc::Receiver<mux::Stream>) -> (mux::Stream, discovery::Listing) {
    let mut stream = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let mut header = [0; 4];
    stream.read_exact(&mut header).await.unwrap();
    let n = u32::from_be_bytes(header) as usize;
    assert!(n <= discovery::MAX_LISTING);
    let mut bytes = vec![0; n];
    stream.read_exact(&mut bytes).await.unwrap();
    let mut end = [0];
    assert_eq!(stream.read(&mut end).await.unwrap(), 0);
    (stream, discovery::Listing::decode(&bytes).unwrap())
}
async fn answer(mut stream: mux::Stream, status: Status, page: &str) {
    let bytes = discovery::encode_result(status, page).unwrap();
    stream
        .write_all(&discovery::frame(&bytes, discovery::MAX_RESULT).unwrap())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
}
fn options() -> Options {
    Options {
        timeout: Duration::from_secs(1),
        backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(20),
        ..Default::default()
    }
}

#[tokio::test]
async fn busy_retry_publishes_the_latest_listing_after_backoff() {
    let (regs, server, mut streams) = setup();
    let publisher = Publisher::new(
        regs.clone(),
        Options {
            backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(100),
            ..options()
        },
    )
    .unwrap();
    let mut changed = publisher.watch_pages().unwrap();
    publisher
        .publish(&Listing {
            info: b"first".to_vec(),
            ..Default::default()
        })
        .unwrap();
    let (stream, first) = take(&mut streams).await;
    assert_eq!(first.info, b"first");
    answer(stream, Status::Busy, "https://pair.example/join").await;
    tokio::time::timeout(Duration::from_secs(1), changed.changed())
        .await
        .unwrap()
        .unwrap();
    publisher
        .publish(&Listing {
            nearby: true,
            info: b"latest".to_vec(),
            ..Default::default()
        })
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(20), streams.recv())
            .await
            .is_err()
    );
    let (stream, latest) = take(&mut streams).await;
    assert!(latest.nearby);
    assert_eq!(latest.info, b"latest");
    answer(stream, Status::Ok, "").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(250), streams.recv())
            .await
            .is_err()
    );
    publisher.close();
    regs.close();
    server.close();
}

#[tokio::test]
async fn invalid_listing_is_not_retried_but_a_new_publication_is_sent() {
    let (regs, server, mut streams) = setup();
    let failures = Arc::new(StdMutex::new(Vec::new()));
    let captured = failures.clone();
    let mut opts = options();
    opts.on_error = Some(Arc::new(move |url, error| {
        captured.lock().unwrap().push((url.to_owned(), error));
    }));
    let publisher = Publisher::new(regs.clone(), opts).unwrap();
    publisher
        .publish(&Listing {
            name_records: vec![vec![7; 200]],
            ..Default::default()
        })
        .unwrap();
    let (stream, first) = take(&mut streams).await;
    assert_eq!(first.name_records, [vec![7; 200]]);
    answer(stream, Status::Invalid, "").await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while failures.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        failures.lock().unwrap().as_slice(),
        &[("ws://relay.example".into(), Refusal::Invalid)]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), streams.recv())
            .await
            .is_err()
    );
    publisher
        .publish(&Listing {
            nearby: true,
            ..Default::default()
        })
        .unwrap();
    let (stream, next) = take(&mut streams).await;
    assert!(next.nearby);
    assert!(next.name_records.is_empty());
    answer(stream, Status::Ok, "").await;
    publisher.close();
    regs.close();
    server.close();
}
#[tokio::test]
async fn publication_refresh_busy_invalid_and_pages() {
    let (regs, server, mut streams) = setup();
    let failures = Arc::new(StdMutex::new(Vec::new()));
    let captured = failures.clone();
    let mut opts = options();
    opts.on_error = Some(Arc::new(move |url, error| {
        captured.lock().unwrap().push((url.to_owned(), error))
    }));
    let publisher = Publisher::new(regs.clone(), opts).unwrap();
    let mut pages = publisher.watch_pages().unwrap();
    let listing = Listing {
        nearby: true,
        reach_ttl: Duration::from_secs(60),
        info: vec![1],
        ..Default::default()
    };
    let code = publisher.publish(&listing).unwrap();
    assert!(discovery::valid_reach(&code));
    let (stream, wire) = take(&mut streams).await;
    assert_eq!(wire.reach, code);
    assert_eq!(wire.info, [1]);
    answer(stream, Status::Busy, "https://pair.example/join").await;
    tokio::time::timeout(Duration::from_secs(1), pages.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(publisher.pages()[0].page, "https://pair.example/join");
    publisher
        .refresh(&Listing {
            nearby: true,
            info: vec![2],
            ..Default::default()
        })
        .unwrap();
    let (stream, wire) = take(&mut streams).await;
    assert_eq!(wire.info, [2]);
    assert_eq!(wire.reach, code);
    answer(stream, Status::Invalid, "https://pair.example/join").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        failures.lock().unwrap().as_slice(),
        &[("ws://relay.example".into(), Refusal::Invalid)]
    );
    assert!(streams.try_recv().is_err());
    publisher
        .refresh(&Listing {
            info: vec![3],
            ..Default::default()
        })
        .unwrap();
    let (stream, wire) = take(&mut streams).await;
    assert_eq!(wire.info, [3]);
    assert_eq!(wire.reach, code);
    answer(stream, Status::Ok, "").await;
    publisher.publish(&Listing::default()).unwrap();
    let (stream, wire) = take(&mut streams).await;
    assert!(wire.is_empty());
    answer(stream, Status::Ok, "").await;
    publisher.close();
    if pages.changed().await.is_ok() {
        assert!(pages.changed().await.is_err());
    }
    regs.close();
    server.close();
}
#[tokio::test]
async fn collision_redraws_at_most_three_times() {
    let (regs, server, mut streams) = setup();
    let codes = Arc::new(StdMutex::new(Vec::new()));
    let captured = codes.clone();
    let errors = Arc::new(StdMutex::new(Vec::new()));
    let capture_errors = errors.clone();
    let mut opts = options();
    opts.on_code = Some(Arc::new(move |code| {
        captured.lock().unwrap().push(code.to_owned())
    }));
    opts.on_error = Some(Arc::new(move |_, error| {
        capture_errors.lock().unwrap().push(error)
    }));
    let publisher = Publisher::new(regs.clone(), opts).unwrap();
    publisher
        .publish(&Listing {
            reach_ttl: Duration::from_secs(60),
            ..Default::default()
        })
        .unwrap();
    for _ in 0..4 {
        let (stream, wire) = take(&mut streams).await;
        assert!(discovery::valid_reach(&wire.reach));
        answer(stream, Status::Collision, "").await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(codes.lock().unwrap().len(), publisher::MAX_REDRAWS);
    assert_eq!(*errors.lock().unwrap(), [Refusal::Collision]);
    assert!(streams.try_recv().is_err());
    regs.close();
    server.close();
}
#[tokio::test]
async fn options_and_listing_validation_precede_publication() {
    let regs = Registrations::new(vec![]).unwrap();
    assert!(
        Publisher::new(
            regs.clone(),
            Options {
                timeout: Duration::from_millis(1),
                ..Default::default()
            }
        )
        .is_err()
    );
    let p = Publisher::new(regs.clone(), options()).unwrap();
    for listing in [
        Listing {
            info: vec![0; 65],
            ..Default::default()
        },
        Listing {
            reach_ttl: Duration::from_micros(1),
            ..Default::default()
        },
        Listing {
            reach_ttl: Duration::from_millis(600_001),
            ..Default::default()
        },
        Listing {
            name_records: vec![vec![0; 98]; 5],
            ..Default::default()
        },
        Listing {
            name_records: vec![vec![0; 97]],
            ..Default::default()
        },
    ] {
        assert!(p.publish(&listing).is_err());
    }
    assert!(
        p.refresh(&Listing {
            reach_ttl: Duration::from_secs(1),
            ..Default::default()
        })
        .is_err()
    );
    p.close();
    assert!(p.publish(&Listing::default()).is_ok());
    regs.close();
}

#[tokio::test]
async fn publishes_on_replacement_and_forgets_old_page() {
    let (regs, first, mut streams) = setup();
    let publisher = Publisher::new(regs.clone(), options()).unwrap();
    let mut changed = publisher.watch_pages().unwrap();
    publisher
        .publish(&Listing {
            info: vec![7],
            ..Default::default()
        })
        .unwrap();
    let (stream, _) = take(&mut streams).await;
    answer(stream, Status::Ok, "https://pair.example/join").await;
    tokio::time::timeout(Duration::from_secs(1), changed.changed())
        .await
        .unwrap()
        .unwrap();
    let mut snapshot = publisher.pages();
    assert_eq!(snapshot.len(), 1);
    assert_eq!(snapshot[0].relay, "ws://relay.example");
    assert_eq!(snapshot[0].page, "https://pair.example/join");
    snapshot[0].page = "changed".into();
    assert_eq!(publisher.pages()[0].page, "https://pair.example/join");
    let (a, b) = sessions();
    let (tx, mut next) = mpsc::channel(8);
    b.register_service(6, move |s| {
        let _ = tx.try_send(s);
    })
    .unwrap();
    regs.register("ws://relay.example", a).unwrap();
    let (stream, wire) = take(&mut next).await;
    assert_eq!(wire.info, [7]);
    tokio::time::timeout(Duration::from_secs(1), changed.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(publisher.pages().is_empty());
    answer(stream, Status::Ok, "").await;
    publisher.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), changed.changed())
            .await
            .unwrap()
            .is_err()
    );
    regs.close();
    first.close();
    b.close();
}

#[tokio::test]
async fn empty_page_does_not_notify_and_a_later_page_does() {
    let (registrations, server, mut streams) = setup();
    let publisher = Publisher::new(registrations.clone(), options()).unwrap();
    let mut changed = publisher.watch_pages().unwrap();
    publisher.publish(&Listing::default()).unwrap();
    let (stream, _) = take(&mut streams).await;
    answer(stream, Status::Ok, "").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), changed.changed())
            .await
            .is_err()
    );
    assert!(publisher.pages().is_empty());

    publisher
        .publish(&Listing {
            info: vec![1],
            ..Default::default()
        })
        .unwrap();
    let (stream, listing) = take(&mut streams).await;
    assert_eq!(listing.info, [1]);
    answer(stream, Status::Ok, "https://pair.example/join").await;
    tokio::time::timeout(Duration::from_secs(1), changed.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(publisher.pages()[0].relay, "ws://relay.example");
    assert_eq!(publisher.pages()[0].page, "https://pair.example/join");

    publisher.close();
    registrations.close();
    server.close();
}

#[tokio::test]
async fn unserved_service_is_not_retried() {
    let (a, b) = sessions();
    let regs = Registrations::new(vec!["ws://relay.example".into()]).unwrap();
    regs.register("ws://relay.example", a).unwrap();
    let publisher = Publisher::new(regs.clone(), options()).unwrap();
    publisher.publish(&Listing::default()).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(publisher.pages().is_empty());
    regs.close();
    b.close();
}

#[tokio::test]
async fn service_refusal_is_permanent_and_oversized_results_are_retried() {
    let (regs, server, mut streams) = setup();
    let publisher = Publisher::new(regs.clone(), options()).unwrap();
    publisher.publish(&Listing::default()).unwrap();
    let (mut stream, _) = take(&mut streams).await;
    stream
        .write_all(&((discovery::MAX_RESULT + 1) as u32).to_be_bytes())
        .await
        .unwrap();
    let (mut retried, _) = take(&mut streams).await;
    retried.reset(1).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    publisher
        .refresh(&Listing {
            info: vec![1],
            ..Default::default()
        })
        .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(streams.try_recv().is_err());
    regs.close();
    server.close();
}

#[tokio::test]
async fn malformed_trailing_and_late_results_are_retried_without_refusal() {
    for kind in 0..3 {
        let (registrations, server, mut streams) = setup();
        let failures = Arc::new(StdMutex::new(Vec::new()));
        let observed = failures.clone();
        let mut opts = options();
        opts.timeout = Duration::from_millis(80);
        opts.on_error = Some(Arc::new(move |_, error| {
            observed.lock().unwrap().push(error)
        }));
        let publisher = Publisher::new(registrations.clone(), opts).unwrap();
        publisher
            .publish(&Listing {
                nearby: true,
                ..Default::default()
            })
            .unwrap();
        let (mut stream, first) = take(&mut streams).await;
        match kind {
            0 => {
                stream
                    .write_all(&discovery::frame(&[8, 9], discovery::MAX_RESULT).unwrap())
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
            1 => {
                let mut result = discovery::frame(
                    &discovery::encode_result(Status::Ok, "").unwrap(),
                    discovery::MAX_RESULT,
                )
                .unwrap();
                result.push(0);
                stream.write_all(&result).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            _ => (),
        }
        let (retried, second) = take(&mut streams).await;
        assert_eq!(first, second);
        answer(retried, Status::Ok, "").await;
        assert!(failures.lock().unwrap().is_empty());
        publisher.close();
        registrations.close();
        server.close();
    }
}

#[tokio::test]
async fn refresh_after_expiry_does_not_republish_a_reach_code() {
    let (registrations, server, mut streams) = setup();
    let publisher = Publisher::new(registrations.clone(), options()).unwrap();
    let code = publisher
        .publish(&Listing {
            reach_ttl: Duration::from_millis(500),
            info: vec![1],
            ..Default::default()
        })
        .unwrap();
    let (stream, first) = take(&mut streams).await;
    assert_eq!(first.reach, code);
    answer(stream, Status::Ok, "").await;
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert!(publisher.code().is_empty());
    publisher
        .refresh(&Listing {
            info: vec![2],
            ..Default::default()
        })
        .unwrap();
    let (stream, refreshed) = take(&mut streams).await;
    assert_eq!(refreshed.info, [2]);
    assert!(refreshed.reach.is_empty());
    assert_eq!(refreshed.reach_ttl_ms, 0);
    answer(stream, Status::Ok, "").await;
    registrations.close();
    server.close();
}

#[tokio::test]
async fn closing_registrations_stops_pending_publication() {
    let (registrations, server, mut streams) = setup();
    let publisher = Publisher::new(registrations.clone(), options()).unwrap();
    let mut pages = publisher.watch_pages().unwrap();
    publisher
        .publish(&Listing {
            info: vec![9],
            ..Default::default()
        })
        .unwrap();
    let (mut pending, _) = take(&mut streams).await;
    registrations.close();
    tokio::time::timeout(Duration::from_secs(1), async {
        while pages.changed().await.is_ok() {}
    })
    .await
    .unwrap();
    assert!(publisher.publish(&Listing::default()).is_ok());
    let mut byte = [0];
    let result = tokio::time::timeout(Duration::from_secs(1), pending.read(&mut byte)).await;
    assert!(matches!(result, Ok(Ok(0) | Err(_))));
    server.close();
}

#[tokio::test]
async fn closing_network_stops_pending_publication() {
    use keywire::{
        Limits, Network,
        identity::Domain,
        nodekit::{
            identity::MemoryIdentity,
            node::{Node, SelfInfo},
        },
        roster::store::MemoryStore,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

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
    let network = Network::new(
        node.network_config("example.test", &Domain::default(), Limits::default())
            .unwrap(),
    )
    .unwrap();
    let registrations = network.relay_registrations().unwrap();
    let url = "ws://relay.example";
    registrations.set_urls(vec![url.into()]).unwrap();
    let (client, server) = sessions();
    let (tx, mut streams) = mpsc::channel(1);
    server
        .register_service(6, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    registrations.register(url, client).unwrap();
    let publisher = Publisher::for_network(&network, options()).unwrap();
    let mut pages = publisher.watch_pages().unwrap();
    publisher
        .publish(&Listing {
            nearby: true,
            ..Default::default()
        })
        .unwrap();
    let (mut pending, _) = take(&mut streams).await;

    network.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while pages.changed().await.is_ok() {}
    })
    .await
    .unwrap();
    let mut byte = [0];
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), pending.read(&mut byte)).await,
        Ok(Ok(0) | Err(_))
    ));
    server.close();
}

#[tokio::test(start_paused = true)]
async fn stopped_publisher_keeps_local_updates_and_closes_page_watches() {
    let registrations = Registrations::new(vec![]).unwrap();
    let publisher = Publisher::new(registrations.clone(), options()).unwrap();
    let mut existing = publisher.watch_pages().unwrap();
    publisher.close();
    assert!(existing.changed().await.is_err());
    let mut after_close = publisher.watch_pages().unwrap();
    assert!(after_close.changed().await.is_err());

    let code = publisher
        .publish(&Listing {
            reach_ttl: Duration::from_secs(2),
            ..Default::default()
        })
        .unwrap();
    assert!(discovery::valid_reach(&code));
    assert_eq!(publisher.code(), code);
    publisher
        .refresh(&Listing {
            info: vec![1, 2, 3],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(publisher.code(), code);
    assert!(publisher.pages().is_empty());
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(publisher.code().is_empty());
    publisher.refresh(&Listing::default()).unwrap();
    assert!(publisher.code().is_empty());
    assert!(
        publisher
            .publish(&Listing {
                info: vec![0; 65],
                ..Default::default()
            })
            .is_err()
    );
    registrations.close();
}

#[tokio::test]
async fn rapid_replacements_still_publish_to_the_latest_registration() {
    let (registrations, original, mut streams) = setup();
    let publisher = Publisher::new(registrations.clone(), options()).unwrap();
    publisher
        .publish(&Listing {
            info: vec![42],
            ..Default::default()
        })
        .unwrap();
    let (_pending, _) = take(&mut streams).await;
    let mut latest = None;
    for _ in 0..32 {
        let (client, server) = sessions();
        let (tx, rx) = mpsc::channel(1);
        server
            .register_service(6, move |stream| {
                let _ = tx.try_send(stream);
            })
            .unwrap();
        registrations
            .register("ws://relay.example", client)
            .unwrap();
        if let Some((old, _)) = latest.replace((server, rx)) {
            old.close();
        }
        tokio::task::yield_now().await;
    }
    let (server, mut streams) = latest.unwrap();
    let (stream, listing) = take(&mut streams).await;
    assert_eq!(listing.info, [42]);
    answer(stream, Status::Ok, "").await;
    registrations.close();
    original.close();
    server.close();
}
