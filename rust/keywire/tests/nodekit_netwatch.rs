#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
use keywire::nodekit::netwatch;

#[tokio::test(start_paused = true)]
async fn caller_source_coalesces_and_falls_back_when_closed() {
    use keywire::nodekit::netwatch::{Changes, Error, Watcher};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    let (_, oversized) = tokio::sync::mpsc::channel(2);
    assert!(matches!(
        Changes::from_receiver(oversized),
        Err(Error::Capacity)
    ));
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    let source = Changes::from_receiver(receiver).unwrap();
    let observed = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let changed = observed.clone();
    let failed = failures.clone();
    let task = tokio::spawn(async move {
        Watcher::default()
            .run_with(
                Ok(source),
                move || {
                    changed.fetch_add(1, Ordering::SeqCst);
                },
                move |_| {
                    failed.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await
    });
    sender.try_send(()).unwrap();
    assert!(sender.try_send(()).is_err());
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(observed.load(Ordering::SeqCst), 1);
    drop(sender);
    tokio::task::yield_now().await;
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(observed.load(Ordering::SeqCst), 2);
    task.abort();
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[tokio::test]
async fn native_route_source_opens_and_stops_when_dropped() {
    match netwatch::changes() {
        Ok(source) => drop(source),
        Err(netwatch::Error::Io(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
        }
        Err(error) => panic!("cannot open notifications: {error}"),
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
#[test]
fn notifications_require_a_runtime() {
    assert!(matches!(netwatch::changes(), Err(netwatch::Error::Runtime)));
}

#[tokio::test(start_paused = true)]
async fn sustained_changes_are_delivered_by_the_five_debounce_deadline() {
    use keywire::nodekit::netwatch::{Changes, Watcher};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    let events = Arc::new(AtomicUsize::new(0));
    let seen = events.clone();
    let task = tokio::spawn(async move {
        Watcher {
            debounce: Duration::from_secs(1),
            poll: Duration::from_secs(60),
            fallback: Duration::from_secs(60),
        }
        .run_with(
            Ok(Changes::from_receiver(receiver).unwrap()),
            move || {
                seen.fetch_add(1, Ordering::SeqCst);
            },
            |error| panic!("{error}"),
        )
        .await
    });
    tokio::task::yield_now().await;
    sender.send(()).await.unwrap();
    tokio::task::yield_now().await;
    for _ in 0..5 {
        tokio::time::advance(Duration::from_millis(900)).await;
        sender.send(()).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(events.load(Ordering::SeqCst), 0);
    }
    tokio::time::advance(Duration::from_millis(499)).await;
    tokio::task::yield_now().await;
    assert_eq!(events.load(Ordering::SeqCst), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(events.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn unavailable_notifications_start_fallback_polling() {
    use keywire::nodekit::netwatch::{Error, Watcher};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    let events = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let changed = events.clone();
    let failed = failures.clone();
    let task = tokio::spawn(async move {
        Watcher {
            fallback: Duration::from_secs(3),
            ..Watcher::default()
        }
        .run_with(
            Err(Error::Unsupported),
            move || {
                changed.fetch_add(1, Ordering::SeqCst);
            },
            move |_| {
                failed.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
    });
    tokio::task::yield_now().await;
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert_eq!(events.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test(start_paused = true)]
async fn stopped_source_preserves_pending_change_and_resets_poll_schedule() {
    use keywire::nodekit::netwatch::{Changes, Watcher};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    let events = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let changed = events.clone();
    let failed = failures.clone();
    let task = tokio::spawn(async move {
        Watcher {
            debounce: Duration::from_secs(2),
            poll: Duration::from_secs(20),
            fallback: Duration::from_secs(5),
        }
        .run_with(
            Ok(Changes::from_receiver(receiver).unwrap()),
            move || {
                changed.fetch_add(1, Ordering::SeqCst);
            },
            move |_| {
                failed.fetch_add(1, Ordering::SeqCst);
            },
        )
        .await
    });
    tokio::task::yield_now().await;
    sender.send(()).await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(sender);
    tokio::task::yield_now().await;
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    assert_eq!(events.load(Ordering::SeqCst), 0);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(events.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert_eq!(events.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(events.load(Ordering::SeqCst), 2);
    task.abort();
}
