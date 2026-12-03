use keywire::{
    pair_connection::{WaitError, keep_alive, watch},
    path::{FramedStream, Path},
};
use std::{future::pending, time::Duration};
use tokio::sync::oneshot;

#[tokio::test]
async fn keepalive_refuses_zero_and_unrepresentable_intervals() {
    let (a, _b) = tokio::io::duplex(1024);
    let path = FramedStream::new(a);
    for interval in [
        Duration::ZERO,
        Duration::from_nanos(i64::MAX as u64 + 1),
        Duration::MAX,
    ] {
        assert!(matches!(
            tokio::time::timeout(
                Duration::from_millis(100),
                keep_alive(&path, interval, pending::<Result<(), WaitError>>())
            )
            .await,
            Ok(Err(WaitError::InvalidInterval))
        ));
    }
    assert!(
        keep_alive(&path, Duration::from_nanos(1), async { Ok(()) })
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn keepalives_allow_a_long_wait_then_done() {
    let (a, b) = tokio::io::duplex(1024);
    let dialer = FramedStream::new(a);
    let responder = FramedStream::new(b);
    let (ack, acked) = oneshot::channel();
    let watcher = watch(&responder, Duration::from_millis(150), async {
        let _ = acked.await;
    });
    let dial = async {
        keep_alive(&dialer, Duration::from_millis(20), async {
            tokio::time::sleep(Duration::from_millis(220)).await;
            ack.send(()).unwrap();
            Ok(())
        })
        .await
        .unwrap();
        dialer.send(&[1]).await.unwrap();
    };
    let (result, ()) = tokio::join!(watcher, dial);
    result.unwrap();
}

#[tokio::test]
async fn stopping_keepalives_ends_a_pending_wait() {
    let (a, b) = tokio::io::duplex(1024);
    let dialer = FramedStream::new(a);
    let responder = FramedStream::new(b);
    let (stop, stopped) = oneshot::channel();
    let sender = tokio::spawn(async move {
        let result = keep_alive(&dialer, Duration::from_millis(10), async {
            stopped.await.map_err(|_| WaitError::UnexpectedMessage)
        })
        .await;
        // Keep the path open so that the responder must use its idle deadline.
        (result, dialer)
    });
    let watcher =
        tokio::spawn(async move { watch(&responder, Duration::from_millis(100), pending()).await });

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !watcher.is_finished(),
        "keepalives failed to sustain the wait"
    );
    stop.send(()).unwrap();
    let (result, _dialer) = sender.await.unwrap();
    result.unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), watcher)
            .await
            .unwrap()
            .unwrap(),
        Err(WaitError::Idle)
    ));
}

#[tokio::test]
async fn silence_and_premature_done_are_refused() {
    let (a, b) = tokio::io::duplex(1024);
    let dialer = FramedStream::new(a);
    let responder = FramedStream::new(b);
    let wait = watch(&responder, Duration::from_millis(30), pending());
    let send = async { dialer.send(&[1]).await.unwrap() };
    let (result, ()) = tokio::join!(wait, send);
    assert!(matches!(result, Err(WaitError::UnexpectedMessage)));
    let (a, b) = tokio::io::duplex(1024);
    let _dialer = FramedStream::new(a);
    let responder = FramedStream::new(b);
    assert!(matches!(
        watch(&responder, Duration::from_millis(20), pending()).await,
        Err(WaitError::Idle)
    ));
}
