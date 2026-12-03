use keywire::path::{FramedStream, MAX_WIRE_MESSAGE, Path};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn round_trip_and_maximum() {
    let (a, b) = tokio::io::duplex(MAX_WIRE_MESSAGE + 4);
    let (a, b) = (FramedStream::new(a), FramedStream::new(b));
    let mut buffer = vec![0; MAX_WIRE_MESSAGE];
    for message in [vec![], b"hello".to_vec(), vec![7; MAX_WIRE_MESSAGE]] {
        a.send(&message).await.unwrap();
        let n = b.receive(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..n], message);
    }
}

#[tokio::test]
async fn pooled_reads_reuse_capacity_and_refuse_oversize_before_requesting_a_buffer() {
    let (a, b) = tokio::io::duplex(MAX_WIRE_MESSAGE + 4);
    let (a, b) = (FramedStream::new(a), FramedStream::new(b));
    let mut buffer = Vec::with_capacity(MAX_WIRE_MESSAGE);
    let original = buffer.as_ptr();
    for message in [vec![], b"hello".to_vec(), vec![7; MAX_WIRE_MESSAGE]] {
        a.send(&message).await.unwrap();
        buffer = b.receive_pooled(|| buffer).await.unwrap();
        assert_eq!(buffer, message);
        assert_eq!(buffer.as_ptr(), original);
    }

    let (mut a, b) = tokio::io::duplex(8);
    a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
    let b = FramedStream::new(b);
    let requested = std::sync::atomic::AtomicBool::new(false);
    let result = b
        .receive_pooled(|| {
            requested.store(true, std::sync::atomic::Ordering::Relaxed);
            Vec::new()
        })
        .await;
    assert!(result.is_err());
    assert!(!requested.load(std::sync::atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn oversize_and_truncation_close_the_path() {
    for input in [
        &[255, 255, 255, 255, 1][..],
        &[0, 0][..],
        &[0, 0, 0, 3, 1][..],
    ] {
        let (mut a, b) = tokio::io::duplex(16);
        a.write_all(input).await.unwrap();
        a.shutdown().await.unwrap();
        let b = FramedStream::new(b);
        assert!(b.receive(&mut [0; 8]).await.is_err());
        assert!(b.receive(&mut [0; 8]).await.is_err());
    }
    let (a, _) = tokio::io::duplex(16);
    let a = FramedStream::new(a);
    assert!(a.send(&vec![0; MAX_WIRE_MESSAGE + 1]).await.is_err());
    assert!(a.send(&[]).await.is_err());
}

#[tokio::test]
async fn cancellation_closes_the_path() {
    let (a, mut b) = tokio::io::duplex(8);
    let a = std::sync::Arc::new(FramedStream::new(a));
    let path = a.clone();
    let task = tokio::spawn(async move { path.receive(&mut [0; 8]).await });
    tokio::task::yield_now().await;
    task.abort();
    let _ = task.await;
    assert!(a.send(&[]).await.is_err());
    use tokio::io::AsyncReadExt;
    assert_eq!(b.read(&mut [0; 1]).await.unwrap(), 0);
}

#[tokio::test]
async fn oversized_frame_is_rejected_before_reading_its_body() {
    use std::{
        pin::Pin,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct Input {
        data: &'static [u8],
        offset: usize,
        read: Arc<AtomicUsize>,
    }
    impl AsyncRead for Input {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let remaining = &self.data[self.offset..];
            let count = remaining.len().min(buffer.remaining());
            buffer.put_slice(&remaining[..count]);
            self.offset += count;
            self.read.fetch_add(count, Ordering::Relaxed);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Input {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for input in [&b"\xff\xff\xff\xffunread"[..], &b"\0\0\0\x09unread"[..]] {
        let read = Arc::new(AtomicUsize::new(0));
        let path = FramedStream::new(Input {
            data: input,
            offset: 0,
            read: read.clone(),
        });
        assert!(path.receive(&mut [0; 8]).await.is_err());
        assert_eq!(read.load(Ordering::Relaxed), 4);
        assert!(path.receive(&mut [0; 8]).await.is_err());
    }
}

#[tokio::test]
async fn close_does_not_wait_for_a_blocked_stream_shutdown() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct SlowShutdown;
    impl AsyncRead for SlowShutdown {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for SlowShutdown {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }
    let path = FramedStream::new(SlowShutdown);
    tokio::time::timeout(Duration::from_millis(200), path.close())
        .await
        .unwrap()
        .unwrap();
    assert!(path.receive(&mut [0; 1]).await.is_err());
}

#[tokio::test]
async fn cancelling_a_blocked_write_closes_both_path_directions() {
    use std::{sync::Arc, time::Duration};
    use tokio::io::AsyncReadExt;

    let (a, mut b) = tokio::io::duplex(8);
    let path = Arc::new(FramedStream::new(a));
    let writer = path.clone();
    let writing = tokio::spawn(async move { writer.send(&[7; 64]).await });
    tokio::task::yield_now().await;
    assert!(!writing.is_finished());
    writing.abort();
    assert!(writing.await.unwrap_err().is_cancelled());
    assert!(path.receive(&mut [0; 1]).await.is_err());
    let total = tokio::time::timeout(Duration::from_secs(2), async {
        let mut output = [0; 8];
        let mut total = 0;
        loop {
            let count = b.read(&mut output).await.unwrap();
            if count == 0 {
                break total;
            }
            total += count;
            assert!(total <= 8);
        }
    })
    .await
    .unwrap();
    assert!(total <= 8);
}
