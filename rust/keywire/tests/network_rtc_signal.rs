use keywire::network::{MAX_RTC_DESCRIPTION, RtcSignal, RtcSignalError};
use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

#[tokio::test]
async fn descriptions_round_trip_at_both_size_boundaries() {
    let (a, b) = tokio::io::duplex(MAX_RTC_DESCRIPTION + 4);
    let sender = RtcSignal::new(a);
    let receiver = RtcSignal::new(b);
    for value in [
        String::new(),
        "offer".into(),
        "a".repeat(MAX_RTC_DESCRIPTION),
    ] {
        sender.send(&value).await.unwrap();
        assert_eq!(receiver.receive().await.unwrap(), value);
    }
    assert!(matches!(
        sender.send(&"a".repeat(MAX_RTC_DESCRIPTION + 1)).await,
        Err(RtcSignalError::TooLarge)
    ));
    assert!(receiver.receive().await.is_err());
}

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
    ) -> Poll<io::Result<()>> {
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
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

use std::io;

#[tokio::test]
async fn oversized_descriptions_are_refused_before_reading_the_body() {
    for data in [&b"\0\0\x40\x01unread"[..], &b"\xff\xff\xff\xffunread"[..]] {
        let read = Arc::new(AtomicUsize::new(0));
        let signal = RtcSignal::new(Input {
            data,
            offset: 0,
            read: read.clone(),
        });
        assert!(matches!(
            signal.receive().await,
            Err(RtcSignalError::TooLarge)
        ));
        assert_eq!(read.load(Ordering::Relaxed), 4);
        assert!(signal.receive().await.is_err());
    }
}

#[tokio::test]
async fn invalid_text_and_truncated_frames_close_the_exchange() {
    for data in [&b"\0\0\0\x01\xff"[..], &b"\0\0\0\x03x"[..]] {
        let (mut input, output) = tokio::io::duplex(32);
        input.write_all(data).await.unwrap();
        input.shutdown().await.unwrap();
        let signal = RtcSignal::new(output);
        let error = signal.receive().await.unwrap_err();
        if data.len() == 5 && data[3] == 1 {
            assert!(matches!(error, RtcSignalError::InvalidText));
        } else {
            assert!(matches!(error, RtcSignalError::Io(_)));
        }
        assert!(signal.receive().await.is_err());
    }
}

#[tokio::test]
async fn cancelling_a_description_read_closes_the_path() {
    let (left, mut right) = tokio::io::duplex(32);
    let signal = Arc::new(RtcSignal::new(left));
    let reading = {
        let signal = signal.clone();
        tokio::spawn(async move { signal.receive().await })
    };
    tokio::task::yield_now().await;
    reading.abort();
    assert!(reading.await.unwrap_err().is_cancelled());
    assert_eq!(right.read(&mut [0; 1]).await.unwrap(), 0);
    assert!(signal.send("later").await.is_err());
}

#[tokio::test]
async fn cancelling_a_description_write_closes_the_path() {
    let (left, mut right) = tokio::io::duplex(1);
    let signal = Arc::new(RtcSignal::new(left));
    let writing = {
        let signal = signal.clone();
        tokio::spawn(async move { signal.send("offer").await })
    };
    tokio::task::yield_now().await;
    writing.abort();
    assert!(writing.await.unwrap_err().is_cancelled());
    let mut received = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        right.read_to_end(&mut received),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(received.len() <= 1);
    assert!(signal.send("later").await.is_err());
}

#[tokio::test]
async fn closing_a_mux_signal_resets_its_stream() {
    use keywire::mux;
    use tokio::sync::{Mutex, mpsc};

    struct Records {
        send: mpsc::Sender<Vec<u8>>,
        receive: Mutex<mpsc::Receiver<Vec<u8>>>,
    }
    impl mux::RecordTransport for Records {
        async fn send_record(&self, data: &[u8]) -> io::Result<()> {
            self.send
                .send(data.to_vec())
                .await
                .map_err(|_| io::Error::other("closed"))
        }
        async fn receive_record(&self, out: &mut [u8]) -> io::Result<usize> {
            let data = self
                .receive
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::other("closed"))?;
            if data.len() > out.len() {
                return Err(io::Error::other("oversized"));
            }
            out[..data.len()].copy_from_slice(&data);
            Ok(data.len())
        }
        async fn close(&self) -> io::Result<()> {
            Ok(())
        }
    }
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = mux::Session::new(
        Arc::new(Records {
            send: a_tx,
            receive: Mutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = mux::Session::new(
        Arc::new(Records {
            send: b_tx,
            receive: Mutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    let (arrived, mut incoming) = mpsc::channel(1);
    b.register_service(7, move |stream| {
        let _ = arrived.try_send(stream);
    })
    .unwrap();
    let signal = RtcSignal::from_mux(a.open_service_stream(7).await.unwrap());
    let mut remote = tokio::time::timeout(std::time::Duration::from_secs(2), incoming.recv())
        .await
        .unwrap()
        .unwrap();
    signal.close().await.unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(2), remote.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_CANCEL);
    assert!(reset.remote);
    a.close();
    b.close();
}
