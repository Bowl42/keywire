use keywire::path::{FramedStream, MAX_WIRE_MESSAGE, Path};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

struct CountReads {
    io: tokio::io::DuplexStream,
    bytes: Arc<AtomicUsize>,
}
impl AsyncRead for CountReads {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        self.bytes
            .fetch_add(buf.filled().len() - before, Ordering::Relaxed);
        result
    }
}
impl AsyncWrite for CountReads {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn framed_round_trip_including_empty_and_maximum_messages() {
    let (left, right) = tokio::io::duplex(4096);
    let sender = FramedStream::new(left);
    let receiver = FramedStream::new(right);
    let largest = vec![7; MAX_WIRE_MESSAGE];
    let writer = async {
        sender.send(&[]).await.unwrap();
        sender.send(b"hello").await.unwrap();
        sender.send(&largest).await.unwrap();
    };
    let reader = async {
        let mut buf = vec![0; MAX_WIRE_MESSAGE];
        assert_eq!(receiver.receive(&mut buf).await.unwrap(), 0);
        assert_eq!(receiver.receive(&mut buf).await.unwrap(), 5);
        assert_eq!(&buf[..5], b"hello");
        assert_eq!(receiver.receive(&mut buf).await.unwrap(), MAX_WIRE_MESSAGE);
        assert_eq!(buf, largest);
    };
    tokio::join!(writer, reader);
}

#[tokio::test]
async fn framed_rejects_oversized_header_before_reading_the_body() {
    let (local, mut remote) = tokio::io::duplex(16);
    let bytes = Arc::new(AtomicUsize::new(0));
    let path = FramedStream::new(CountReads {
        io: local,
        bytes: bytes.clone(),
    });
    remote.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
    remote.write_all(b"unread").await.unwrap();
    let mut buf = [0; 8];
    assert_eq!(
        path.receive(&mut buf).await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(bytes.load(Ordering::Relaxed), 4);
    assert!(path.receive(&mut buf).await.is_err());
    assert!(path.send(b"after failure").await.is_err());
}

#[tokio::test]
async fn framed_truncated_header_and_body_close_both_directions() {
    for input in [&[0, 0][..], &[0, 0, 0, 3, b'a'][..]] {
        let (local, mut remote) = tokio::io::duplex(16);
        let path = FramedStream::new(local);
        remote.write_all(input).await.unwrap();
        remote.shutdown().await.unwrap();
        let mut buf = [0; 8];
        assert!(path.receive(&mut buf).await.is_err());
        assert!(path.send(b"after failure").await.is_err());
    }
}

#[tokio::test]
async fn framed_oversize_write_closes_the_path_without_sending() {
    let (local, mut remote) = tokio::io::duplex(16);
    let path = FramedStream::new(local);
    let message = vec![0; MAX_WIRE_MESSAGE + 1];
    assert_eq!(
        path.send(&message).await.unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    let mut byte = [0];
    assert_eq!(remote.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn cancelling_blocked_framed_reads_and_writes_closes_the_path() {
    for write in [false, true] {
        let (local, mut remote) = tokio::io::duplex(8);
        let path = FramedStream::new(local);
        if write {
            assert!(
                tokio::time::timeout(Duration::from_millis(30), path.send(&[1; 32]))
                    .await
                    .is_err()
            );
        } else {
            let mut buffer = [0; 8];
            assert!(
                tokio::time::timeout(Duration::from_millis(30), path.receive(&mut buffer))
                    .await
                    .is_err()
            );
        }
        assert!(path.send(b"after cancellation").await.is_err());
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), remote.read_to_end(&mut bytes))
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn framed_pooled_receive_reuses_or_grows_after_validating_length() {
    let (left, right) = tokio::io::duplex(128);
    let sender = FramedStream::new(left);
    let receiver = FramedStream::new(right);
    let writer = async {
        sender.send(b"hello").await.unwrap();
        sender.send(b"longer message").await.unwrap();
        sender.send(&[]).await.unwrap();
        sender.send(&vec![7; MAX_WIRE_MESSAGE]).await.unwrap();
    };
    let reader = async {
        let reusable = Vec::with_capacity(32);
        let original = reusable.as_ptr();
        let received = receiver.receive_pooled(|| reusable).await.unwrap();
        assert_eq!(received, b"hello");
        assert_eq!(received.as_ptr(), original);
        let received = receiver.receive_pooled(Vec::new).await.unwrap();
        assert_eq!(received, b"longer message");
        assert!(receiver.receive_pooled(Vec::new).await.unwrap().is_empty());
        let largest = Vec::with_capacity(MAX_WIRE_MESSAGE);
        let original = largest.as_ptr();
        let received = receiver.receive_pooled(|| largest).await.unwrap();
        assert_eq!(received.len(), MAX_WIRE_MESSAGE);
        assert!(received.iter().all(|byte| *byte == 7));
        assert_eq!(received.as_ptr(), original);
    };
    tokio::join!(writer, reader);
}

#[tokio::test]
async fn framed_pooled_receive_does_not_request_buffer_for_oversized_frame() {
    let (local, mut remote) = tokio::io::duplex(16);
    let path = FramedStream::new(local);
    remote
        .write_all(&((MAX_WIRE_MESSAGE as u32) + 1).to_be_bytes())
        .await
        .unwrap();
    let called = AtomicUsize::new(0);
    let error = path
        .receive_pooled(|| {
            called.fetch_add(1, Ordering::Relaxed);
            Vec::new()
        })
        .await
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(called.load(Ordering::Relaxed), 0);
    assert!(path.receive_pooled(Vec::new).await.is_err());
}

#[tokio::test]
async fn framed_pooled_receive_waits_for_the_complete_header_before_borrowing() {
    let (local, mut remote) = tokio::io::duplex(16);
    let read_bytes = Arc::new(AtomicUsize::new(0));
    let path = Arc::new(FramedStream::new(CountReads {
        io: local,
        bytes: Arc::clone(&read_bytes),
    }));
    let calls = Arc::new(AtomicUsize::new(0));
    let receiving = {
        let path = Arc::clone(&path);
        let calls = Arc::clone(&calls);
        tokio::spawn(async move {
            path.receive_pooled(|| {
                calls.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            })
            .await
        })
    };
    remote.write_all(&[0, 0]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while read_bytes.load(Ordering::Relaxed) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    remote.write_all(&[0, 3]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while calls.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    remote.write_all(b"abc").await.unwrap();
    assert_eq!(receiving.await.unwrap().unwrap(), b"abc");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn framed_concurrent_writers_preserve_complete_messages() {
    const WRITERS: usize = 16;
    const MESSAGE_LEN: usize = 1024;
    let (local, remote) = tokio::io::duplex(16);
    let sender = Arc::new(FramedStream::new(local));
    let receiver = FramedStream::new(remote);
    let barrier = Arc::new(tokio::sync::Barrier::new(WRITERS));
    let mut writers = Vec::with_capacity(WRITERS);
    for id in 0..WRITERS {
        let sender = Arc::clone(&sender);
        let barrier = Arc::clone(&barrier);
        writers.push(tokio::spawn(async move {
            let message = vec![id as u8; MESSAGE_LEN];
            barrier.wait().await;
            sender.send(&message).await
        }));
    }
    let mut seen = [false; WRITERS];
    for _ in 0..WRITERS {
        let mut message = [0; MESSAGE_LEN];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), receiver.receive(&mut message))
                .await
                .unwrap()
                .unwrap(),
            MESSAGE_LEN
        );
        let id = usize::from(message[0]);
        assert!(id < WRITERS && !seen[id]);
        assert!(message.iter().all(|byte| usize::from(*byte) == id));
        seen[id] = true;
    }
    for writer in writers {
        writer.await.unwrap().unwrap();
    }
    assert!(seen.into_iter().all(|received| received));
}
