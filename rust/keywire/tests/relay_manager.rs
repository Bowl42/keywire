use keywire::relay::manager::{Config, DialFuture, Dialer, Error, Manager};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

#[tokio::test(start_paused = true)]
async fn failed_attempts_retry_and_invalid_reconfiguration_is_atomic() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    let cancellations = Arc::new(AtomicUsize::new(0));
    let stopped = cancellations.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        let attempt = counter.fetch_add(1, Ordering::SeqCst);
        if attempt < 2 {
            Box::pin(async { Err(io::Error::other("unreachable").into()) })
        } else {
            let guard = Cancelled(stopped.clone());
            Box::pin(async move {
                let _guard = guard;
                std::future::pending().await
            })
        }
    });
    let manager = Manager::new(vec!["ws://relay.test".into()], Config::default(), dial).unwrap();
    let mut changed = manager.subscribe();
    while manager.status()[0].next_attempt.is_none() {
        changed.changed().await.unwrap();
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(manager.status()[0].last_error, "unreachable");
    assert!(matches!(
        manager.set_urls(vec!["http://bad".into()]),
        Err(Error::Watch(_))
    ));
    assert_eq!(manager.status()[0].url, "ws://relay.test");
    for _ in 0..10 {
        manager.set_urls(vec!["ws://relay.test".into()]).unwrap();
        tokio::task::yield_now().await;
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    while attempts.load(Ordering::SeqCst) < 2 {
        changed.changed().await.unwrap();
    }
    while manager.status()[0].next_attempt.is_none() {
        changed.changed().await.unwrap();
    }
    tokio::time::advance(Duration::from_secs(3)).await;
    while attempts.load(Ordering::SeqCst) < 3 {
        changed.changed().await.unwrap();
    }
    manager.close();
    tokio::task::yield_now().await;
    assert_eq!(cancellations.load(Ordering::SeqCst), 1);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert!(manager.status().is_empty());
    assert!(matches!(manager.set_urls(Vec::new()), Err(Error::Closed)));
}

struct Cancelled(Arc<AtomicUsize>);
impl Drop for Cancelled {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
#[tokio::test]
async fn removing_url_cancels_dial_and_closes_watches() {
    let starts = Arc::new(AtomicUsize::new(0));
    let stops = Arc::new(AtomicUsize::new(0));
    let dial_starts = starts.clone();
    let dial_stops = stops.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        let guard = Cancelled(dial_stops.clone());
        dial_starts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let _guard = guard;
            std::future::pending().await
        })
    });
    let manager = Manager::new(vec!["wss://relay.test".into()], Config::default(), dial).unwrap();
    let mut watch = manager.registrations().watch().unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while starts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager.set_urls(Vec::new()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while stops.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager.close();
    assert!(watch.changed().await.is_err());
}

#[tokio::test]
async fn dial_error_text_is_bounded_on_utf8_boundaries() {
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        Box::pin(async { Err(io::Error::other(format!("a{}", "🙂".repeat(1000))).into()) })
    });
    let manager = Manager::new(vec!["ws://relay.test".into()], Config::default(), dial).unwrap();
    let mut changed = manager.subscribe();
    while manager.status()[0].next_attempt.is_none() {
        changed.changed().await.unwrap();
    }
    let status = &manager.status()[0];
    assert!(status.last_error.len() <= 512);
    assert_eq!(status.last_error.len(), 509);
    manager.close();
}

#[tokio::test]
async fn concurrent_on_demand_acquisitions_share_and_cancel_attempt() {
    let starts = Arc::new(AtomicUsize::new(0));
    let stops = Arc::new(AtomicUsize::new(0));
    let dial_starts = starts.clone();
    let dial_stops = stops.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        dial_starts.fetch_add(1, Ordering::SeqCst);
        let guard = Cancelled(dial_stops.clone());
        Box::pin(async move {
            let _guard = guard;
            std::future::pending().await
        })
    });
    let manager = Manager::new(Vec::new(), Config::default(), dial).unwrap();
    let first_manager = manager.clone();
    let first = tokio::spawn(async move {
        first_manager
            .acquire("ws://relay.test", Duration::from_secs(5))
            .await
    });
    while starts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let second_manager = manager.clone();
    let second = tokio::spawn(async move {
        second_manager
            .acquire("ws://relay.test", Duration::from_secs(5))
            .await
    });
    tokio::task::yield_now().await;
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    first.abort();
    tokio::task::yield_now().await;
    assert_eq!(stops.load(Ordering::SeqCst), 0);
    second.abort();
    tokio::time::timeout(Duration::from_secs(1), async {
        while stops.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager.close();
}

#[tokio::test]
async fn on_demand_errors_are_returned_and_a_new_request_retries() {
    let starts = Arc::new(AtomicUsize::new(0));
    let counter = starts.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        counter.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(io::Error::other("unreachable").into()) })
    });
    let manager = Manager::new(Vec::new(), Config::default(), dial).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            manager
                .acquire("ws://relay.test", Duration::from_secs(1))
                .await,
            Err(keywire::relay::manager::AcquireError::Dial(_))
        ));
    }
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert!(manager.status().is_empty());
    manager.close();
}

#[derive(Debug)]
struct Records {
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}
impl keywire::mux::RecordTransport for Records {
    async fn send_record(&self, data: &[u8]) -> io::Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let data = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if data.len() > buffer.len() {
            return Err(io::Error::other("too large"));
        }
        buffer[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn configured_session_reconnects_after_peer_closes() {
    let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let peer_sessions = peers.clone();
    let starts = Arc::new(AtomicUsize::new(0));
    let counter = starts.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        counter.fetch_add(1, Ordering::SeqCst);
        let (a_tx, b_rx) = tokio::sync::mpsc::channel(8);
        let (b_tx, a_rx) = tokio::sync::mpsc::channel(8);
        let a = keywire::mux::Session::new(
            Arc::new(Records {
                tx: a_tx,
                rx: tokio::sync::Mutex::new(a_rx),
            }),
            keywire::mux::Config {
                dialer: true,
                ..Default::default()
            },
        )
        .unwrap();
        let b = keywire::mux::Session::new(
            Arc::new(Records {
                tx: b_tx,
                rx: tokio::sync::Mutex::new(b_rx),
            }),
            keywire::mux::Config::default(),
        )
        .unwrap();
        peer_sessions.lock().unwrap().push(b);
        Box::pin(async move { Ok(a) })
    });
    let manager = Manager::new(vec!["ws://relay.test".into()], Config::default(), dial).unwrap();
    let mut changed = manager.subscribe();
    while !manager.status()[0].connected {
        changed.changed().await.unwrap();
    }
    let first = manager
        .acquire("ws://relay.test", Duration::from_secs(2))
        .await
        .unwrap();
    let old_session = first.session().clone();
    drop(first);
    peers.lock().unwrap()[0].close();
    old_session.closed().await;
    while manager.status()[0].connected {
        changed.changed().await.unwrap();
    }
    tokio::time::advance(Duration::from_secs(3)).await;
    while !manager.status()[0].connected {
        changed.changed().await.unwrap();
    }
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert!(manager.status()[0].since.is_some());
    assert_eq!(
        manager
            .registrations()
            .watch()
            .unwrap()
            .registrations()
            .len(),
        1
    );
    manager.close();
}

#[tokio::test]
async fn configured_sessions_are_reused_and_replaced_with_settings() {
    let starts = Arc::new(AtomicUsize::new(0));
    let counter = starts.clone();
    let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let peer_sessions = peers.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        counter.fetch_add(1, Ordering::SeqCst);
        let (a_tx, b_rx) = tokio::sync::mpsc::channel(8);
        let (b_tx, a_rx) = tokio::sync::mpsc::channel(8);
        let a = keywire::mux::Session::new(
            Arc::new(Records {
                tx: a_tx,
                rx: tokio::sync::Mutex::new(a_rx),
            }),
            keywire::mux::Config {
                dialer: true,
                ..Default::default()
            },
        )
        .unwrap();
        let b = keywire::mux::Session::new(
            Arc::new(Records {
                tx: b_tx,
                rx: tokio::sync::Mutex::new(b_rx),
            }),
            keywire::mux::Config::default(),
        )
        .unwrap();
        peer_sessions.lock().unwrap().push(b);
        Box::pin(async move { Ok(a) })
    });
    let manager = Manager::new(vec!["ws://first.test".into()], Config::default(), dial).unwrap();
    let mut changed = manager.subscribe();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !manager.status()[0].connected {
            changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(manager.status()[0].since.is_some());
    let first = manager
        .acquire("ws://first.test", Duration::from_secs(1))
        .await
        .unwrap();
    let session = first.session().clone();
    drop(first);
    let second = manager
        .acquire("ws://first.test", Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    drop(second);
    manager.set_urls(vec!["ws://second.test".into()]).unwrap();
    tokio::time::timeout(Duration::from_secs(2), session.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !manager.status()[0].connected {
            changed.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(manager.status()[0].url, "ws://second.test");
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    manager.close();
}

#[tokio::test(start_paused = true)]
async fn idle_on_demand_sessions_are_reused_then_closed() {
    let starts = Arc::new(AtomicUsize::new(0));
    let counter = starts.clone();
    let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let peer_sessions = peers.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        counter.fetch_add(1, Ordering::SeqCst);
        let (a_tx, b_rx) = tokio::sync::mpsc::channel(8);
        let (b_tx, a_rx) = tokio::sync::mpsc::channel(8);
        let a = keywire::mux::Session::new(
            Arc::new(Records {
                tx: a_tx,
                rx: tokio::sync::Mutex::new(a_rx),
            }),
            keywire::mux::Config {
                dialer: true,
                ..Default::default()
            },
        )
        .unwrap();
        let b = keywire::mux::Session::new(
            Arc::new(Records {
                tx: b_tx,
                rx: tokio::sync::Mutex::new(b_rx),
            }),
            keywire::mux::Config::default(),
        )
        .unwrap();
        peer_sessions.lock().unwrap().push(b);
        Box::pin(async move { Ok(a) })
    });
    let manager = Manager::new(Vec::new(), Config::default(), dial).unwrap();
    let lease = manager
        .acquire("ws://relay.test", Duration::from_secs(2))
        .await
        .unwrap();
    let session = lease.session().clone();
    drop(lease);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(29)).await;
    let lease = manager
        .acquire("ws://relay.test", Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 1);
    drop(lease);
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::timeout(Duration::from_secs(1), session.closed())
        .await
        .unwrap();
    let _lease = manager
        .acquire("ws://relay.test", Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    manager.close();
}

#[tokio::test]
async fn on_demand_url_count_is_bounded() {
    let starts = Arc::new(AtomicUsize::new(0));
    let counter = starts.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        counter.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    });
    let manager = Manager::new(Vec::new(), Config::default(), dial).unwrap();
    let mut tasks = Vec::new();
    for index in 0..keywire::relay::manager::MAX_SESSIONS {
        let manager = manager.clone();
        tasks.push(tokio::spawn(async move {
            manager
                .acquire(&format!("ws://relay-{index}.test"), Duration::from_secs(5))
                .await
        }));
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while starts.load(Ordering::SeqCst) < keywire::relay::manager::MAX_SESSIONS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        manager
            .acquire("ws://overflow.test", Duration::from_secs(1))
            .await,
        Err(keywire::relay::manager::AcquireError::Capacity)
    ));
    for task in tasks {
        task.abort();
    }
    manager.close();
}

#[tokio::test]
async fn removing_wanted_url_cancels_shared_attempt_with_live_waiter() {
    let starts = Arc::new(AtomicUsize::new(0));
    let stops = Arc::new(AtomicUsize::new(0));
    let dial_starts = starts.clone();
    let dial_stops = stops.clone();
    let dial: Dialer = Arc::new(move |_| -> DialFuture {
        dial_starts.fetch_add(1, Ordering::SeqCst);
        let guard = Cancelled(dial_stops.clone());
        Box::pin(async move {
            let _guard = guard;
            std::future::pending().await
        })
    });
    let manager = Manager::new(vec!["ws://relay.test".into()], Config::default(), dial).unwrap();
    while starts.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    let clone = manager.clone();
    let waiting = tokio::spawn(async move {
        clone
            .acquire("ws://relay.test", Duration::from_secs(5))
            .await
    });
    tokio::task::yield_now().await;
    manager.set_urls(Vec::new()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        result,
        Err(keywire::relay::manager::AcquireError::Dial(_))
    ));
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    manager.close();
}

#[tokio::test]
async fn configured_url_waits_for_a_free_pool_entry() {
    let starts = Arc::new(AtomicUsize::new(0));
    let configured_starts = Arc::new(AtomicUsize::new(0));
    let all = starts.clone();
    let configured = configured_starts.clone();
    let dial: Dialer = Arc::new(move |url| -> DialFuture {
        all.fetch_add(1, Ordering::SeqCst);
        if url == "ws://configured.test" {
            configured.fetch_add(1, Ordering::SeqCst);
        }
        Box::pin(std::future::pending())
    });
    let manager = Manager::new(Vec::new(), Config::default(), dial).unwrap();
    let mut tasks = Vec::new();
    for index in 0..keywire::relay::manager::MAX_SESSIONS {
        let manager = manager.clone();
        tasks.push(tokio::spawn(async move {
            manager
                .acquire(&format!("ws://relay-{index}.test"), Duration::from_secs(5))
                .await
        }));
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while starts.load(Ordering::SeqCst) < keywire::relay::manager::MAX_SESSIONS {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    manager
        .set_urls(vec!["ws://configured.test".into()])
        .unwrap();
    assert_eq!(manager.status()[0].url, "ws://configured.test");
    assert!(!manager.status()[0].connected);
    assert_eq!(configured_starts.load(Ordering::SeqCst), 0);
    tasks.pop().unwrap().abort();
    tokio::time::timeout(Duration::from_secs(2), async {
        while configured_starts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for task in tasks {
        task.abort();
    }
    manager.close();
}
