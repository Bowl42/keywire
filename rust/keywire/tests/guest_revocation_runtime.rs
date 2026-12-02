use keywire::{
    guest,
    guest_revocation_runtime::{self as runtime, Error},
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn batches_are_applied_in_order_and_acknowledged() {
    let (mut sender, receiver) = tokio::io::duplex(200_000);
    let records = vec![vec![9; 1536]; 90];
    let frames = guest::revocation_frames(&records).unwrap();
    assert!(frames.len() > 1);
    let observed = Arc::new(Mutex::new(Vec::new()));
    let target = observed.clone();
    let (sent, received) = tokio::join!(
        async {
            for frame in frames {
                sender.write_all(&frame).await.unwrap();
            }
            sender.shutdown().await.unwrap();
            let mut b = [0; 1];
            sender.read(&mut b).await.unwrap()
        },
        runtime::receive(receiver, Duration::from_secs(1), move |batch| {
            target.lock().unwrap().extend_from_slice(batch);
            Ok(())
        })
    );
    assert_eq!(sent, 0);
    received.unwrap();
    assert_eq!(*observed.lock().unwrap(), records);
}

#[tokio::test]
async fn refuses_invalid_length_before_body_and_keeps_prior_batch() {
    let (mut sender, receiver) = tokio::io::duplex(4096);
    let frame = guest::revocation_frames(&[vec![1; 98]]).unwrap().remove(0);
    let mut count = 0;
    let (_, result) = tokio::join!(
        async {
            sender.write_all(&frame).await.unwrap();
            sender.write_all(&65537_u32.to_be_bytes()).await.unwrap();
        },
        runtime::receive(receiver, Duration::from_secs(1), |_| {
            count += 1;
            Ok(())
        })
    );
    assert!(matches!(result, Err(Error::Decode)));
    assert_eq!(count, 1);
}

#[tokio::test]
async fn partial_headers_and_timed_out_pushes_are_errors() {
    let (mut a, mut b) = tokio::io::duplex(16);
    a.write_all(&[0, 0]).await.unwrap();
    a.shutdown().await.unwrap();
    assert!(matches!(
        runtime::read_batch(&mut b).await,
        Err(Error::Io(_))
    ));
    let (_a, b) = tokio::io::duplex(16);
    assert!(matches!(
        runtime::receive(b, Duration::from_millis(10), |_| Ok(())).await,
        Err(Error::Timeout)
    ));
}
