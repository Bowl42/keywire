use keywire::{
    mux,
    roster::{state::State, store},
    roster_sync::{self, Backend, SessionConfig},
};
use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex as AsyncMutex, mpsc},
};

#[derive(Debug)]
struct Records {
    tx: mpsc::Sender<Vec<u8>>,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}
impl mux::RecordTransport for Records {
    async fn send_record(&self, data: &[u8]) -> io::Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, out: &mut [u8]) -> io::Result<usize> {
        let record = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if record.len() > out.len() {
            return Err(io::Error::other("oversized"));
        }
        out[..record.len()].copy_from_slice(&record);
        Ok(record.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}
struct Memory(Mutex<State>);
impl Backend for Memory {
    fn snapshot(&self) -> Result<State, store::Error> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), store::Error> {
        roster_sync::apply_records(&mut self.0.lock().unwrap(), records, 0).unwrap();
        Ok(())
    }
}
#[tokio::test]
async fn stalled_incoming_exchange_is_reset() {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = mux::Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: AsyncMutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = mux::Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: AsyncMutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    let backend = Arc::new(Memory(Mutex::new(State::new([0; 32], "keywire").unwrap())));
    let sync = Arc::new(
        roster_sync::Session::new(
            backend,
            SessionConfig {
                timeout: Duration::from_millis(30),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    b.register_service(1, move |stream| {
        let sync = sync.clone();
        tokio::spawn(async move {
            let _ = sync.serve_mux(stream).await;
        });
    })
    .unwrap();
    let mut stream = a.open_service_stream(1).await.unwrap();
    let mut byte = [0];
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
        .await
        .unwrap();
    assert!(result.is_err());
    a.close();
    b.close();
}

#[tokio::test]
async fn backend_save_failure_resets_the_exchange() {
    use keywire::{proto::v1::RosterSummary, roster::store::StoreError};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    struct Failing {
        state: State,
        calls: AtomicUsize,
    }
    impl Backend for Failing {
        fn snapshot(&self) -> Result<State, store::Error> {
            Ok(self.state.clone())
        }
        fn apply_sync(&self, _: &[Vec<u8>]) -> Result<(), store::Error> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(store::Error::Store(StoreError::Failure(
                "save failed".into(),
            )))
        }
    }
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = mux::Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: AsyncMutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = mux::Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: AsyncMutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    let backend = Arc::new(Failing {
        state: State::new([0; 32], "keywire").unwrap(),
        calls: AtomicUsize::new(0),
    });
    let sync =
        Arc::new(roster_sync::Session::new(backend.clone(), SessionConfig::default()).unwrap());
    b.register_service(1, move |stream| {
        let sync = sync.clone();
        tokio::spawn(async move {
            let _ = sync.serve_mux(stream).await;
        });
    })
    .unwrap();
    let mut stream = a.open_service_stream(1).await.unwrap();
    stream
        .write_all(&keywire::roster::encode_frame(&RosterSummary::default()).unwrap())
        .await
        .unwrap();
    for _ in 0..2 {
        let mut header = [0; 4];
        stream.read_exact(&mut header).await.unwrap();
        let size = u32::from_be_bytes(header) as usize;
        assert!(size <= keywire::roster::FRAME_LIMIT);
        let mut payload = vec![0; size];
        stream.read_exact(&mut payload).await.unwrap();
    }
    stream
        .write_all(&keywire::roster::encode_records(&[]).unwrap())
        .await
        .unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut [0]))
        .await
        .unwrap()
        .unwrap_err();
    let reset = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<mux::ResetError>())
        .unwrap();
    assert_eq!(reset.code, mux::CODE_CANCEL);
    assert!(reset.remote);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    assert!(backend.state.records().is_empty());
    a.close();
    b.close();
}

#[tokio::test]
async fn oversized_summary_header_resets_the_service_stream() {
    use tokio::io::AsyncWriteExt;
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = mux::Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: AsyncMutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = mux::Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: AsyncMutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    let backend = Arc::new(Memory(Mutex::new(State::new([0; 32], "keywire").unwrap())));
    let sync = Arc::new(roster_sync::Session::new(backend, SessionConfig::default()).unwrap());
    b.register_service(1, move |stream| {
        let sync = sync.clone();
        tokio::spawn(async move {
            let _ = sync.serve_mux(stream).await;
        });
    })
    .unwrap();
    let mut stream = a.open_service_stream(1).await.unwrap();
    stream.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>())
            .is_some()
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn concurrent_sync_service_streams_past_the_limit_are_reset() {
    use tokio::io::AsyncWriteExt;
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = mux::Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: AsyncMutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = mux::Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: AsyncMutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    let backend = Arc::new(Memory(Mutex::new(State::new([0; 32], "keywire").unwrap())));
    let sync = Arc::new(
        roster_sync::Session::new(
            backend,
            SessionConfig {
                concurrent: 2,
                timeout: Duration::from_secs(5),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    b.register_service(1, move |stream| {
        let sync = sync.clone();
        tokio::spawn(async move {
            let _ = sync.serve_mux(stream).await;
        });
    })
    .unwrap();
    let mut streams = Vec::new();
    for _ in 0..2 {
        let mut stream = a.open_service_stream(1).await.unwrap();
        stream
            .write_all(
                &keywire::roster::encode_frame(&keywire::proto::v1::RosterSummary::default())
                    .unwrap(),
            )
            .await
            .unwrap();
        for _ in 0..2 {
            let mut header = [0; 4];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut header))
                .await
                .unwrap()
                .unwrap();
            let length = u32::from_be_bytes(header) as usize;
            assert!(length <= keywire::roster::FRAME_LIMIT);
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
        }
        streams.push(stream);
    }
    let mut excess = a.open_service_stream(1).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), excess.read(&mut [0]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_CANCEL,
            remote: true
        })
    );
    assert_eq!(streams.len(), 2);
    a.close();
    b.close();
}
