use keywire::{
    pair_connection::{WaitError, keep_alive, watch},
    path::{FramedStream, Path},
};
use std::{future::pending, time::Duration};
use tokio::sync::oneshot;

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
