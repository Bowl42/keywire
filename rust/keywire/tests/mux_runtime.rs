use keywire::mux::{Config, RecordTransport, Session};
use std::{io, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
};

fn raw_config() -> Config {
    Config {
        service_timeout: std::time::Duration::ZERO,
        ..Config::default()
    }
}

#[derive(Debug)]
struct MemoryRecords {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl RecordTransport for MemoryRecords {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        self.tx
            .send(record.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let record = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if record.len() > buffer.len() {
            return Err(io::Error::other("record too large"));
        }
        buffer[..record.len()].copy_from_slice(&record);
        Ok(record.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn opens_transfers_and_half_closes() {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    assert_eq!(outbound.id(), inbound.id());
    outbound.write_all(b"hello").await.unwrap();
    outbound.shutdown().await.unwrap();
    let mut received = Vec::new();
    inbound.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"hello");
    inbound.write_all(b"reply").await.unwrap();
    inbound.shutdown().await.unwrap();
    let mut reply = Vec::new();
    outbound.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"reply");
    a.close();
    b.close();
}

#[tokio::test]
async fn interleaved_stream_reads_match_fifo_reference() {
    use std::collections::VecDeque;
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outgoing = a.open_stream().unwrap();
    let mut incoming = b.accept_stream().await.unwrap();
    let mut expected = VecDeque::new();
    let mut seed = 0x5eed_u64;
    for step in 0..1000_u32 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let size = ((seed >> 32) as usize) % 2048;
        if seed & 1 == 0 {
            let data: Vec<u8> = (0..size).map(|i| (step as usize + i) as u8).collect();
            outgoing.write_all(&data).await.unwrap();
            expected.extend(data);
        } else {
            let size = size.min(expected.len());
            let mut data = vec![0; size];
            incoming.read_exact(&mut data).await.unwrap();
            let reference: Vec<_> = expected.drain(..size).collect();
            assert_eq!(data, reference);
        }
    }
    let mut data = vec![0; expected.len()];
    incoming.read_exact(&mut data).await.unwrap();
    assert!(data.into_iter().eq(expected));
    a.close();
    b.close();
}

#[tokio::test]
async fn stream_deadlines_expire_and_can_be_cleared() {
    use tokio::time::{Duration, Instant};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    inbound.set_read_deadline(Some(Instant::now() + Duration::from_millis(10)));
    let mut byte = [0];
    assert_eq!(
        inbound.read(&mut byte).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    outbound.set_write_deadline(Some(Instant::now() - Duration::from_millis(1)));
    assert_eq!(
        outbound.write(&[42]).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    outbound.set_write_deadline(None);
    inbound.set_read_deadline(None);
    outbound.write_all(&[42]).await.unwrap();
    inbound.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [42]);
    a.close();
    b.close();
}

#[tokio::test]
async fn transfer_larger_than_initial_stream_window() {
    use keywire::mux::{CONN_WINDOW, STREAM_WINDOW};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            stream_window: 2 * STREAM_WINDOW,
            conn_window: 2 * CONN_WINDOW,
            ..raw_config()
        },
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    let data = vec![0x5a; STREAM_WINDOW as usize + 128 * 1024];
    let mut got = vec![0; data.len()];
    let (sent, read) = tokio::join!(outbound.write_all(&data), inbound.read_exact(&mut got));
    sent.unwrap();
    read.unwrap();
    assert_eq!(data, got);
    a.close();
    b.close();
}

#[derive(Debug)]
struct SilentRecords;
impl RecordTransport for SilentRecords {
    async fn send_record(&self, _record: &[u8]) -> io::Result<()> {
        Ok(())
    }
    async fn receive_record(&self, _buffer: &mut [u8]) -> io::Result<usize> {
        std::future::pending().await
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn silent_peer_times_out() {
    use keywire::mux::SessionError;
    use tokio::time::{Duration, sleep};
    let session = Session::new(
        Arc::new(SilentRecords),
        Config {
            keep_alive: Duration::from_millis(5),
            timeout: Duration::from_millis(15),
            ..raw_config()
        },
    )
    .unwrap();
    sleep(Duration::from_millis(50)).await;
    assert!(matches!(session.open_stream(), Err(SessionError::Timeout)));
}

#[tokio::test]
async fn answering_keepalives_keeps_both_sessions_alive() {
    use tokio::time::{Duration, sleep};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let config = Config {
        keep_alive: Duration::from_millis(10),
        timeout: Duration::from_millis(100),
        ..raw_config()
    };
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..config.clone()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        config,
    )
    .unwrap();
    sleep(Duration::from_millis(250)).await;
    assert_eq!(a.error(), None);
    assert_eq!(b.error(), None);
    a.close();
    b.close();
}

#[tokio::test]
async fn reset_returns_connection_credit() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let data = vec![3; STREAM_WINDOW as usize];
    timeout(Duration::from_secs(5), async {
        for _ in 0..8 {
            let mut outbound = a.open_stream().unwrap();
            let mut inbound = b.accept_stream().await.unwrap();
            outbound.write_all(&data).await.unwrap();
            let mut byte = [0];
            inbound.read_exact(&mut byte).await.unwrap();
            inbound.reset(7).unwrap();
        }
    })
    .await
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn stalled_connection_credit_closes_session() {
    use keywire::mux::{STREAM_WINDOW, SessionError};
    use tokio::time::{Duration, timeout};
    let session = Session::new(
        Arc::new(SilentRecords),
        Config {
            stall_timeout: Duration::from_millis(20),
            ..raw_config()
        },
    )
    .unwrap();
    let data = vec![0; STREAM_WINDOW as usize];
    for _ in 0..4 {
        let mut stream = session.open_stream().unwrap();
        stream.write_all(&data).await.unwrap();
    }
    let mut blocked = session.open_stream().unwrap();
    let error = timeout(Duration::from_secs(2), blocked.write_all(&[1]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<SessionError>()),
        Some(SessionError::Stalled)
    ));
}

#[derive(Debug)]
struct CaptureRecords {
    sent: mpsc::Sender<Vec<u8>>,
}
impl RecordTransport for CaptureRecords {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        self.sent
            .send(record.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, _buffer: &mut [u8]) -> io::Result<usize> {
        std::future::pending().await
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn ready_streams_take_turns() {
    use keywire::mux::{Frame, RecordFrames};
    use tokio::time::{Duration, timeout};
    let (sent, mut records) = mpsc::channel(16);
    let session = Session::new(
        Arc::new(CaptureRecords { sent }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let mut first = session.open_stream().unwrap();
    let mut second = session.open_stream().unwrap();
    first.write_all(&vec![1; 64 * 1024]).await.unwrap();
    second.write_all(&vec![2; 64 * 1024]).await.unwrap();
    let mut ids = Vec::new();
    timeout(Duration::from_secs(2), async {
        while ids.len() < 2 {
            let record = records.recv().await.unwrap();
            for frame in RecordFrames::new(&record).unwrap() {
                if let Frame::Data { stream, data } = frame.unwrap() {
                    assert!(data.len() <= 16 * 1024);
                    if ids.len() < 2 {
                        ids.push(stream);
                    }
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(ids, vec![first.id(), second.id()]);
    session.close();
}

#[tokio::test]
async fn ping_burst_coalesces_to_latest_pong() {
    use keywire::mux::{Frame, RecordFrames, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        raw_config(),
    )
    .unwrap();
    let mut record = Vec::new();
    for i in 0u8..100 {
        record.extend(encode_frame(&Frame::Ping([i; 8])).unwrap());
    }
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let record = sent.recv().await.unwrap();
            if let Some(payload) = RecordFrames::new(&record)
                .unwrap()
                .find_map(|frame| match frame.unwrap() {
                    Frame::Pong(payload) => Some(payload),
                    _ => None,
                })
            {
                assert_eq!(payload, [99; 8]);
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(session.open_stream().is_ok());
    session.close();
}

#[tokio::test]
async fn completed_stream_releases_limit_and_preserves_unread_data() {
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let config = Config {
        max_streams: 1,
        ..raw_config()
    };
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..config.clone()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        config,
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    outbound.write_all(b"buffered").await.unwrap();
    outbound.shutdown().await.unwrap();
    inbound.shutdown().await.unwrap();
    timeout(Duration::from_secs(2), async {
        while a.stream_count() != 0 || b.stream_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut got = Vec::new();
    inbound.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"buffered");
    assert!(a.open_stream().is_ok());
    a.close();
    b.close();
}

#[tokio::test]
async fn service_routing_and_encodings() {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            encodings: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            encodings: true,
            ..Config::default()
        },
    )
    .unwrap();
    let (service_tx, mut service_rx) = mpsc::channel(1);
    b.register_extension(16, move |stream| {
        let _ = service_tx.try_send(stream);
    })
    .unwrap();
    for encoding in [0, 1] {
        for service in [0, 16] {
            let mut outbound = a.open_encoded_stream(service, encoding).await.unwrap();
            assert_eq!(outbound.encoding(), encoding);
            outbound.write_all(b"payload").await.unwrap();
            let mut inbound = if service == 0 {
                b.accept_stream().await.unwrap()
            } else {
                service_rx.recv().await.unwrap()
            };
            assert_eq!(inbound.encoding(), encoding);
            let mut got = [0; 7];
            inbound.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"payload");
        }
    }
    a.close();
    b.close();
}

#[tokio::test]
async fn encoding_is_omitted_without_negotiation() {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config::default(),
    )
    .unwrap();
    let mut outgoing = a.open_encoded_stream(0, 1).await.unwrap();
    outgoing.write_all(b"payload").await.unwrap();
    let mut incoming = b.accept_stream().await.unwrap();
    assert_eq!(incoming.encoding(), 0);
    let mut received = [0; 7];
    incoming.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"payload");
    a.close();
    b.close();
}

#[tokio::test]
async fn missing_service_and_unknown_service_are_refused() {
    use keywire::mux::{Frame, RecordFrames, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            service_timeout: Duration::from_millis(15),
            ..Config::default()
        },
    )
    .unwrap();
    incoming
        .send(encode_frame(&Frame::Open { stream: 1 }).unwrap())
        .await
        .unwrap();
    let mut record = encode_frame(&Frame::Open { stream: 3 }).unwrap();
    record.extend(
        encode_frame(&Frame::Data {
            stream: 3,
            data: &[15],
        })
        .unwrap(),
    );
    incoming.send(record).await.unwrap();
    let mut refused = Vec::new();
    timeout(Duration::from_secs(2), async {
        while refused.len() != 2 {
            let record = sent.recv().await.unwrap();
            for frame in RecordFrames::new(&record).unwrap() {
                if let Frame::Reset { stream, code } = frame.unwrap() {
                    assert_eq!(code, 1);
                    refused.push(stream);
                }
            }
        }
    })
    .await
    .unwrap();
    refused.sort_unstable();
    assert_eq!(refused, [1, 3]);
    session.close();
}

#[tokio::test]
async fn goaway_follows_open_and_drains_after_streams_end() {
    use keywire::mux::SessionError;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    a.go_away();
    assert!(matches!(a.open_stream(), Err(SessionError::GoingAway)));
    let mut inbound = timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), b.peer_goaway())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(b.open_stream(), Err(SessionError::GoingAway)));
    outbound.write_all(b"before drain").await.unwrap();
    inbound.write_all(b"reply").await.unwrap();
    outbound.shutdown().await.unwrap();
    inbound.shutdown().await.unwrap();
    let mut data = Vec::new();
    inbound.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"before drain");
    let mut reply = Vec::new();
    outbound.read_to_end(&mut reply).await.unwrap();
    assert_eq!(reply, b"reply");
    timeout(Duration::from_secs(2), async {
        while a.error().is_none() || b.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(a.error(), Some(SessionError::Drained));
    assert_eq!(b.error(), Some(SessionError::Drained));
}

#[derive(Debug, Default)]
struct BlockingRecords {
    send_started: tokio::sync::Notify,
    closed: tokio::sync::Notify,
    closed_flag: std::sync::atomic::AtomicBool,
}
impl RecordTransport for BlockingRecords {
    async fn send_record(&self, _record: &[u8]) -> io::Result<()> {
        self.send_started.notify_one();
        self.closed.notified().await;
        Err(io::Error::other("closed"))
    }
    async fn receive_record(&self, _buffer: &mut [u8]) -> io::Result<usize> {
        self.closed.notified().await;
        Err(io::Error::other("closed"))
    }
    async fn close(&self) -> io::Result<()> {
        self.closed_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.closed.notify_waiters();
        Ok(())
    }
}

#[tokio::test]
async fn close_interrupts_blocked_transport_writer() {
    use tokio::time::{Duration, timeout};
    let records = Arc::new(BlockingRecords::default());
    let session = Session::new(records.clone(), raw_config()).unwrap();
    timeout(Duration::from_secs(2), records.send_started.notified())
        .await
        .unwrap();
    session.close();
    timeout(Duration::from_secs(2), async {
        while !records
            .closed_flag
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn close_read_discards_data_and_returns_credit() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    inbound.close_read();
    let bytes = vec![8; 2 * STREAM_WINDOW as usize];
    timeout(Duration::from_secs(2), outbound.write_all(&bytes))
        .await
        .unwrap()
        .unwrap();
    inbound.write_all(b"ok").await.unwrap();
    let mut reply = [0; 2];
    outbound.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    assert!(inbound.read(&mut reply).await.is_err());
    a.close();
    b.close();
}

#[tokio::test]
async fn remote_reset_preserves_code_and_origin() {
    use keywire::mux::ResetError;
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    inbound.reset(37).unwrap();
    assert!(inbound.write_all(b"after reset").await.is_err());
    let mut byte = [0];
    let error = outbound.read(&mut byte).await.unwrap_err();
    assert_eq!(
        error.get_ref().and_then(|e| e.downcast_ref::<ResetError>()),
        Some(&ResetError {
            code: 37,
            remote: true
        })
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn concurrent_probes_share_ping_and_measure_rtt() {
    use keywire::mux::{Frame, decode_frame, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        raw_config(),
    )
    .unwrap();
    // Consume the independent startup heartbeat.
    let initial = timeout(Duration::from_secs(2), sent.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(decode_frame(&initial).unwrap().0, Frame::Ping(_)));
    let first = {
        let s = session.clone();
        tokio::spawn(async move { s.probe(Duration::from_secs(1)).await })
    };
    let second = {
        let s = session.clone();
        tokio::spawn(async move { s.probe(Duration::from_secs(1)).await })
    };
    tokio::task::yield_now().await;
    let ping = timeout(Duration::from_secs(2), sent.recv())
        .await
        .unwrap()
        .unwrap();
    let Frame::Ping(payload) = decode_frame(&ping).unwrap().0 else {
        panic!("expected ping")
    };
    incoming
        .send(encode_frame(&Frame::Pong([0; 8])).unwrap())
        .await
        .unwrap();
    assert!(!first.is_finished());
    incoming
        .send(encode_frame(&Frame::Pong(payload)).unwrap())
        .await
        .unwrap();
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    assert!(!session.rtt().is_zero());
    assert!(
        timeout(Duration::from_millis(10), sent.recv())
            .await
            .is_err()
    );
    session.close();
}

#[tokio::test]
async fn probe_timeout_fails_session() {
    use keywire::mux::SessionError;
    use tokio::time::Duration;
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    assert_eq!(
        session.probe(Duration::from_millis(10)).await,
        Err(SessionError::Timeout)
    );
    assert_eq!(session.error(), Some(SessionError::Timeout));
}

#[tokio::test]
async fn reserved_write_returns_unused_credit_and_honors_deadline() {
    use keywire::mux::ReservationError;
    use tokio::time::{Duration, Instant};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    outbound.set_write_deadline(Some(Instant::now() - Duration::from_millis(1)));
    assert_eq!(
        outbound.reserve(10, false).await,
        Err(ReservationError::Timeout)
    );
    assert_eq!(outbound.reserve(10, true).await, Ok(false));
    assert_eq!(
        outbound.write_reserved(b"abc", 11),
        Err(ReservationError::Invalid)
    );
    outbound.write_reserved(b"abc", 10).unwrap();
    let mut got = [0; 3];
    inbound.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"abc");
    outbound.set_write_deadline(None);
    assert_eq!(
        outbound
            .reserve(keywire::mux::STREAM_WINDOW as usize - 3, false)
            .await,
        Ok(false)
    );
    outbound
        .write_reserved(&[], keywire::mux::STREAM_WINDOW as usize - 3)
        .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn roster_restriction_resets_existing_and_refuses_other_services() {
    use keywire::mux::{ResetError, SessionError};
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config::default(),
    )
    .unwrap();
    let (roster_tx, mut roster_rx) = mpsc::channel(1);
    b.register_service(1, move |stream| {
        let _ = roster_tx.try_send(stream);
    })
    .unwrap();
    assert_eq!(
        b.register_extension(1, |_| {}),
        Err(SessionError::InvalidConfig)
    );
    b.register_extension(16, |_| {}).unwrap();
    assert_eq!(
        b.register_extension(16, |_| {}),
        Err(SessionError::InvalidConfig)
    );
    let mut existing = a.open_service_stream(0).await.unwrap();
    let _accepted = b.accept_stream().await.unwrap();
    b.restrict_to_roster().unwrap();
    let mut byte = [0];
    let err = existing.read(&mut byte).await.unwrap_err();
    assert_eq!(
        err.get_ref().and_then(|e| e.downcast_ref::<ResetError>()),
        Some(&ResetError {
            code: 1,
            remote: true
        })
    );
    let mut refused = a.open_service_stream(16).await.unwrap();
    let err = timeout(Duration::from_secs(2), refused.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.get_ref().and_then(|e| e.downcast_ref::<ResetError>()),
        Some(&ResetError {
            code: 1,
            remote: true
        })
    );
    let _roster = a.open_service_stream(1).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), roster_rx.recv())
            .await
            .unwrap()
            .is_some()
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn cancelled_service_open_does_not_allocate_a_stream() {
    use keywire::mux::{STREAM_WINDOW, SessionError};
    use tokio::time::{Duration, timeout};
    let session = Session::new(
        Arc::new(SilentRecords),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let bytes = vec![0; STREAM_WINDOW as usize];
    for _ in 0..4 {
        let mut stream = session.open_stream().unwrap();
        stream.write_all(&bytes).await.unwrap();
    }
    assert!(
        timeout(Duration::from_millis(10), session.open_service_stream(0))
            .await
            .is_err()
    );
    assert_eq!(session.stream_count(), 4);
    let waiting = {
        let session = session.clone();
        tokio::spawn(async move { session.open_service_stream(0).await })
    };
    tokio::task::yield_now().await;
    session.go_away();
    assert!(matches!(
        waiting.await.unwrap(),
        Err(SessionError::GoingAway)
    ));
    assert_eq!(session.stream_count(), 4);
    session.close();
}

#[tokio::test]
async fn service_reply_closes_write_direction() {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut requester = a.open_stream().unwrap();
    let responder = b.accept_stream().await.unwrap();
    responder.reply_and_close(9).unwrap();
    let mut data = Vec::new();
    requester.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, [9]);
    a.close();
    b.close();
}

#[tokio::test]
async fn close_write_wakes_a_blocked_writer() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    stream
        .write_all(&vec![0; STREAM_WINDOW as usize])
        .await
        .unwrap();
    let control = stream.clone();
    let blocked = tokio::spawn(async move { stream.write_all(&[1]).await });
    tokio::task::yield_now().await;
    control.close_write().unwrap();
    assert!(
        timeout(Duration::from_secs(2), blocked)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    session.close();
}

#[tokio::test]
async fn protocol_violations_close_session() {
    use keywire::mux::{
        CONN_WINDOW, Frame, MAX_CONN_WINDOW, MAX_STREAM_WINDOW, STREAM_WINDOW, SessionError,
        encode_frame,
    };
    use tokio::time::{Duration, timeout};
    let cases = vec![
        vec![Frame::Open { stream: 2 }],
        vec![Frame::Open { stream: 3 }, Frame::Open { stream: 1 }],
        vec![Frame::Data {
            stream: 5,
            data: b"x",
        }],
        vec![
            Frame::Open { stream: 1 },
            Frame::Close { stream: 1 },
            Frame::Data {
                stream: 1,
                data: b"x",
            },
        ],
        vec![Frame::GoAway, Frame::GoAway],
        vec![Frame::GoAway, Frame::Open { stream: 1 }],
        vec![Frame::Window {
            stream: 0,
            increment: MAX_CONN_WINDOW - CONN_WINDOW + 1,
        }],
        vec![
            Frame::Open { stream: 1 },
            Frame::Window {
                stream: 1,
                increment: MAX_STREAM_WINDOW - STREAM_WINDOW + 1,
            },
        ],
    ];
    for frames in cases {
        let (outgoing, _sent) = mpsc::channel(32);
        let (incoming, receive) = mpsc::channel(8);
        let session = Session::new(
            Arc::new(MemoryRecords {
                tx: outgoing,
                rx: Mutex::new(receive),
            }),
            raw_config(),
        )
        .unwrap();
        let mut record = Vec::new();
        for frame in frames {
            record.extend(encode_frame(&frame).unwrap());
        }
        incoming.send(record).await.unwrap();
        timeout(Duration::from_secs(2), async {
            while session.error().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(session.error(), Some(SessionError::Protocol));
    }
}

#[tokio::test]
async fn empty_record_is_protocol_error() {
    use keywire::mux::SessionError;
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        raw_config(),
    )
    .unwrap();
    incoming.send(Vec::new()).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while session.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(session.error(), Some(SessionError::Protocol));
}

#[tokio::test]
async fn probe_survives_heartbeat_replacement() {
    use keywire::mux::{Frame, decode_frame, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            keep_alive: Duration::from_millis(20),
            ..raw_config()
        },
    )
    .unwrap();
    let _startup = sent.recv().await.unwrap();
    let probe = {
        let session = session.clone();
        tokio::spawn(async move { session.probe(Duration::from_secs(1)).await })
    };
    let original = timeout(Duration::from_secs(1), sent.recv())
        .await
        .unwrap()
        .unwrap();
    let Frame::Ping(original) = decode_frame(&original).unwrap().0 else {
        panic!("expected ping")
    };
    let replacement = timeout(Duration::from_secs(1), sent.recv())
        .await
        .unwrap()
        .unwrap();
    let Frame::Ping(replacement) = decode_frame(&replacement).unwrap().0 else {
        panic!("expected ping")
    };
    incoming
        .send(encode_frame(&Frame::Pong(original)).unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert!(!probe.is_finished());
    incoming
        .send(encode_frame(&Frame::Pong(replacement)).unwrap())
        .await
        .unwrap();
    assert_eq!(probe.await.unwrap(), Ok(()));
    session.close();
}

#[tokio::test]
async fn cancelled_probe_keeps_session_alive() {
    use tokio::time::Duration;
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let probe = {
        let session = session.clone();
        tokio::spawn(async move { session.probe(Duration::from_secs(1)).await })
    };
    tokio::task::yield_now().await;
    probe.abort();
    let _ = probe.await;
    assert_eq!(session.error(), None);
    assert!(session.open_stream().is_ok());
    session.close();
}

#[tokio::test]
async fn prepared_session_installs_handler_before_reading() {
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config::default(),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    prepared
        .session()
        .register_service(2, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    let _stream = a.open_service_stream(2).await.unwrap();
    assert!(timeout(Duration::from_millis(10), rx.recv()).await.is_err());
    let b = prepared.start();
    assert!(
        timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .is_some()
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_table_is_shared_by_sessions() {
    use keywire::mux::{ExtensionTable, SessionError};
    use tokio::time::{Duration, timeout};
    let table = Arc::new(ExtensionTable::new());
    let (tx, mut rx) = mpsc::channel(2);
    table
        .register(16, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    assert_eq!(table.register(15, |_| {}), Err(SessionError::InvalidConfig));
    assert_eq!(table.register(16, |_| {}), Err(SessionError::InvalidConfig));
    for _ in 0..2 {
        let (a_tx, b_rx) = mpsc::channel(8);
        let (b_tx, a_rx) = mpsc::channel(8);
        let a = Session::new(
            Arc::new(MemoryRecords {
                tx: a_tx,
                rx: Mutex::new(a_rx),
            }),
            Config {
                dialer: true,
                ..Config::default()
            },
        )
        .unwrap();
        let b = Session::new(
            Arc::new(MemoryRecords {
                tx: b_tx,
                rx: Mutex::new(b_rx),
            }),
            Config {
                extensions: Some(table.clone()),
                ..Config::default()
            },
        )
        .unwrap();
        let _stream = a.open_service_stream(16).await.unwrap();
        assert!(
            timeout(Duration::from_secs(2), rx.recv())
                .await
                .unwrap()
                .is_some()
        );
        a.close();
        b.close();
    }
}

#[tokio::test]
async fn small_writes_share_records() {
    use keywire::mux::{Frame, RecordFrames};
    use tokio::time::{Duration, timeout};
    let (sent, mut records) = mpsc::channel(32);
    let session = Session::new(Arc::new(CaptureRecords { sent }), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    for _ in 0..1000 {
        stream.write_all(b"0123456789").await.unwrap();
    }
    stream.shutdown().await.unwrap();
    let (mut received, mut count, mut closed) = (0, 0, false);
    timeout(Duration::from_secs(2), async {
        while !closed {
            let record = records.recv().await.unwrap();
            count += 1;
            for frame in RecordFrames::new(&record).unwrap() {
                match frame.unwrap() {
                    Frame::Data { data, .. } => received += data.len(),
                    Frame::Close { .. } => closed = true,
                    _ => {}
                }
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(received, 10_000);
    assert!(count < 250);
    session.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_streams_exchange_and_close() {
    use tokio::{
        task::JoinSet,
        time::{Duration, timeout},
    };
    let (a_tx, b_rx) = mpsc::channel(32);
    let (b_tx, a_rx) = mpsc::channel(32);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let peer = b.clone();
    let server = tokio::spawn(async move {
        let mut workers = JoinSet::new();
        for _ in 0..32 {
            let mut stream = peer.accept_stream().await.unwrap();
            workers.spawn(async move {
                let mut data = Vec::new();
                stream.read_to_end(&mut data).await.unwrap();
                stream.write_all(&data).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
        while let Some(result) = workers.join_next().await {
            result.unwrap();
        }
    });
    let mut clients = JoinSet::new();
    for id in 0u8..32 {
        let mut stream = a.open_stream().unwrap();
        clients.spawn(async move {
            let data = vec![id; 4096];
            stream.write_all(&data).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, data);
        });
    }
    timeout(Duration::from_secs(5), async {
        while let Some(result) = clients.join_next().await {
            result.unwrap();
        }
        server.await.unwrap();
    })
    .await
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cloned_readers_and_writers_all_wake() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut send = a.open_stream().unwrap();
    let recv = b.accept_stream().await.unwrap();
    let mut r1 = recv.clone();
    let mut r2 = recv.clone();
    let first = tokio::spawn(async move {
        let mut byte = [0];
        r1.read_exact(&mut byte).await.unwrap();
        byte[0]
    });
    let second = tokio::spawn(async move {
        let mut byte = [0];
        r2.read_exact(&mut byte).await.unwrap();
        byte[0]
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    send.write_all(b"ab").await.unwrap();
    let mut got = timeout(Duration::from_secs(2), async {
        [first.await.unwrap(), second.await.unwrap()]
    })
    .await
    .unwrap();
    got.sort();
    assert_eq!(&got, b"ab");

    send.write_all(&vec![0; STREAM_WINDOW as usize - 2])
        .await
        .unwrap();
    let mut w1 = send.clone();
    let mut w2 = send.clone();
    let first = tokio::spawn(async move { w1.write_all(b"x").await });
    let second = tokio::spawn(async move { w2.write_all(b"y").await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let mut recv = recv;
    let mut credit = vec![0; STREAM_WINDOW as usize / 8];
    recv.read_exact(&mut credit).await.unwrap();
    timeout(Duration::from_secs(2), async {
        first.await.unwrap().unwrap();
        second.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changing_deadline_wakes_all_cloned_readers() {
    use tokio::time::{Duration, Instant, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let control = a.open_stream().unwrap();
    let _peer = b.accept_stream().await.unwrap();
    let mut r1 = control.clone();
    let mut r2 = control.clone();
    let first = tokio::spawn(async move { r1.read(&mut [0]).await.unwrap_err().kind() });
    let second = tokio::spawn(async move { r2.read(&mut [0]).await.unwrap_err().kind() });
    tokio::time::sleep(Duration::from_millis(10)).await;
    control.set_read_deadline(Some(Instant::now()));
    let (x, y) = timeout(Duration::from_secs(2), async {
        (first.await.unwrap(), second.await.unwrap())
    })
    .await
    .unwrap();
    assert_eq!((x, y), (io::ErrorKind::TimedOut, io::ErrorKind::TimedOut));
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn record_is_handled_before_service_dispatch() {
    use keywire::mux::{Frame, encode_frame};
    use tokio::{
        sync::oneshot,
        time::{Duration, timeout},
    };
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config::default(),
    )
    .unwrap();
    let (tx, rx) = oneshot::channel();
    let tx = std::sync::Mutex::new(Some(tx));
    prepared
        .session()
        .register_service(1, move |stream| {
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(stream.failed());
            }
        })
        .unwrap();
    let session = prepared.start();
    let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
    record.extend(
        encode_frame(&Frame::Data {
            stream: 1,
            data: &[1],
        })
        .unwrap(),
    );
    record.extend(
        encode_frame(&Frame::Reset {
            stream: 1,
            code: 37,
        })
        .unwrap(),
    );
    incoming.send(record).await.unwrap();
    assert!(timeout(Duration::from_secs(2), rx).await.unwrap().unwrap());
    session.close();
}

#[tokio::test]
async fn refused_open_flood_closes_session() {
    use keywire::mux::{Frame, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(1);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            max_streams: 2,
            accept_backlog: 1,
            ..raw_config()
        },
    )
    .unwrap();
    let mut record = Vec::new();
    for stream in [1, 3, 5, 7] {
        record.extend(encode_frame(&Frame::Open { stream }).unwrap());
    }
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while session.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(session.error(), Some(SessionError::Protocol));
}

#[tokio::test]
async fn service_refusal_flood_closes_session() {
    use keywire::mux::{Frame, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(1);
    let (incoming, receive) = mpsc::channel(1);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            max_streams: 2,
            ..Config::default()
        },
    )
    .unwrap();
    let mut record = Vec::new();
    for stream in [1, 3, 5] {
        record.extend(encode_frame(&Frame::Open { stream }).unwrap());
        record.extend(encode_frame(&Frame::Data { stream, data: &[9] }).unwrap());
    }
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        while session.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(session.error(), Some(SessionError::Protocol));
}

#[tokio::test]
async fn pending_services_share_accept_backlog() {
    use keywire::mux::{Frame, RecordFrames, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            accept_backlog: 2,
            service_timeout: Duration::from_secs(2),
            ..Config::default()
        },
    )
    .unwrap();
    let mut record = Vec::new();
    for stream in [1, 3, 5] {
        record.extend(encode_frame(&Frame::Open { stream }).unwrap());
    }
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let record = sent.recv().await.unwrap();
            if RecordFrames::new(&record)
                .unwrap()
                .any(|frame| matches!(frame.unwrap(), Frame::Reset { stream: 5, code: 1 }))
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    incoming
        .send(
            encode_frame(&Frame::Data {
                stream: 1,
                data: &[0],
            })
            .unwrap(),
        )
        .await
        .unwrap();
    let accepted = timeout(Duration::from_secs(2), session.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.id(), 1);
    session.close();
}

#[tokio::test]
async fn reset_before_open_is_written_does_not_break_peer() {
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let mut dropped = prepared.session().open_stream().unwrap();
    dropped.reset(0).unwrap();
    let a = prepared.start();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let valid = a.open_stream().unwrap();
    let peer = timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(valid.id(), peer.id());
    assert_eq!(valid.id(), 3);
    a.close();
    b.close();
}

#[tokio::test]
async fn data_beyond_stream_and_connection_windows_is_refused() {
    use keywire::mux::{Frame, STREAM_WINDOW, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    for connection_limit in [false, true] {
        let (outgoing, _sent) = mpsc::channel(8);
        let (incoming, receive) = mpsc::channel(8);
        let session = Session::new(
            Arc::new(MemoryRecords {
                tx: outgoing,
                rx: Mutex::new(receive),
            }),
            Config {
                max_streams: 8,
                accept_backlog: 8,
                ..raw_config()
            },
        )
        .unwrap();
        let stream_count = if connection_limit { 5 } else { 1 };
        for index in 0..stream_count {
            incoming
                .send(
                    encode_frame(&Frame::Open {
                        stream: 1 + 2 * index,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
        }
        let chunk = vec![0; 16 * 1024];
        let fill_count = if connection_limit { 4 } else { 1 };
        for index in 0..fill_count {
            let frame = encode_frame(&Frame::Data {
                stream: 1 + 2 * index,
                data: &chunk,
            })
            .unwrap();
            for _ in 0..STREAM_WINDOW as usize / chunk.len() {
                incoming.send(frame.clone()).await.unwrap();
            }
        }
        let id = if connection_limit { 9 } else { 1 };
        incoming
            .send(
                encode_frame(&Frame::Data {
                    stream: id,
                    data: &[1],
                })
                .unwrap(),
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(2), async {
            while session.error().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(session.error(), Some(SessionError::Protocol));
    }
}

#[tokio::test]
async fn returned_reservation_never_causes_window_arithmetic_panic() {
    use keywire::mux::{
        CONN_WINDOW, Frame, MAX_CONN_WINDOW, MAX_STREAM_WINDOW, RecordFrames, STREAM_WINDOW,
        SessionError, encode_frame,
    };
    use tokio::time::{Duration, timeout};
    for connection in [false, true] {
        let (outgoing, mut sent) = mpsc::channel(16);
        let (incoming, receive) = mpsc::channel(8);
        let session = Session::new(
            Arc::new(MemoryRecords {
                tx: outgoing,
                rx: Mutex::new(receive),
            }),
            Config {
                dialer: true,
                ..raw_config()
            },
        )
        .unwrap();
        let mut stream = session.open_stream().unwrap();
        stream.reserve(1, false).await.unwrap();
        let id = if connection { 0 } else { stream.id() };
        let increment = if connection {
            MAX_CONN_WINDOW - CONN_WINDOW + 1
        } else {
            MAX_STREAM_WINDOW - STREAM_WINDOW + 1
        };
        let mut record = encode_frame(&Frame::Window {
            stream: id,
            increment,
        })
        .unwrap();
        record.extend(encode_frame(&Frame::Ping([42; 8])).unwrap());
        incoming.send(record).await.unwrap();
        timeout(Duration::from_secs(2), async {
            loop {
                let record = sent.recv().await.unwrap();
                if RecordFrames::new(&record).unwrap().any(|frame| {
                    matches!(
                        frame.unwrap(),
                        Frame::Pong([42, 42, 42, 42, 42, 42, 42, 42])
                    )
                }) {
                    break;
                }
            }
        })
        .await
        .unwrap();
        stream.write_reserved(&[], 1).unwrap();
        incoming
            .send(
                encode_frame(&Frame::Window {
                    stream: id,
                    increment: 1,
                })
                .unwrap(),
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(2), async {
            while session.error().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(session.error(), Some(SessionError::Protocol));
    }
}

#[tokio::test]
async fn end_waiters_complete_for_reset_and_session_close() {
    use keywire::mux::SessionError;
    use tokio::time::{Duration, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    let waiting_stream = stream.clone();
    let stream_wait = tokio::spawn(async move { waiting_stream.ended().await });
    let waiting_session = session.clone();
    let session_wait = tokio::spawn(async move { waiting_session.closed().await });
    tokio::task::yield_now().await;
    stream.reset(9).unwrap();
    timeout(Duration::from_secs(2), stream_wait)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), stream.ended())
        .await
        .unwrap();
    session.close();
    assert_eq!(
        timeout(Duration::from_secs(2), session_wait)
            .await
            .unwrap()
            .unwrap(),
        SessionError::Closed
    );
    assert_eq!(session.closed().await, SessionError::Closed);
}

#[tokio::test]
async fn split_encoding_is_awaited_and_unknown_encoding_fails() {
    use keywire::mux::{Frame, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    for encoding in [1, 2] {
        let (outgoing, _sent) = mpsc::channel(8);
        let (incoming, receive) = mpsc::channel(8);
        let session = Session::new(
            Arc::new(MemoryRecords {
                tx: outgoing,
                rx: Mutex::new(receive),
            }),
            Config {
                encodings: true,
                ..Config::default()
            },
        )
        .unwrap();
        let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
        record.extend(
            encode_frame(&Frame::Data {
                stream: 1,
                data: &[0],
            })
            .unwrap(),
        );
        incoming.send(record).await.unwrap();
        assert!(
            timeout(Duration::from_millis(10), session.accept_stream())
                .await
                .is_err()
        );
        incoming
            .send(
                encode_frame(&Frame::Data {
                    stream: 1,
                    data: &[encoding, 42],
                })
                .unwrap(),
            )
            .await
            .unwrap();
        if encoding == 1 {
            let mut stream = timeout(Duration::from_secs(2), session.accept_stream())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stream.encoding(), 1);
            let mut byte = [0];
            stream.read_exact(&mut byte).await.unwrap();
            assert_eq!(byte, [42]);
        } else {
            assert_eq!(
                timeout(Duration::from_secs(2), session.closed())
                    .await
                    .unwrap(),
                SessionError::Protocol
            );
        }
        session.close();
    }
}

#[tokio::test]
async fn refused_application_does_not_close_connection() {
    use keywire::mux::ResetError;
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            refuse_application: true,
            ..Config::default()
        },
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    b.register_service(1, move |stream| {
        let _ = tx.try_send(stream);
    })
    .unwrap();
    let mut refused = a.open_service_stream(0).await.unwrap();
    let error = refused.read(&mut [0]).await.unwrap_err();
    assert_eq!(
        error.get_ref().and_then(|e| e.downcast_ref::<ResetError>()),
        Some(&ResetError {
            code: 1,
            remote: true
        })
    );
    let _allowed = a.open_service_stream(1).await.unwrap();
    assert!(rx.recv().await.is_some());
    a.close();
    b.close();
}

#[tokio::test]
async fn zero_windows_use_initial_credit_and_zero_stream_limit_refuses_open() {
    use keywire::mux::SessionError;
    let a = Session::new(
        Arc::new(SilentRecords),
        Config {
            stream_window: 0,
            conn_window: 0,
            max_streams: 0,
            ..raw_config()
        },
    )
    .unwrap();
    assert!(matches!(a.open_stream(), Err(SessionError::TooManyStreams)));
    a.close();
    let b = Session::new(
        Arc::new(SilentRecords),
        Config {
            stream_window: 1,
            conn_window: 1,
            ..raw_config()
        },
    )
    .unwrap();
    let mut stream = b.open_stream().unwrap();
    assert_eq!(
        stream
            .reserve(keywire::mux::STREAM_WINDOW as usize, false)
            .await,
        Ok(false)
    );
    stream
        .write_reserved(&[], keywire::mux::STREAM_WINDOW as usize)
        .unwrap();
    b.close();
}

#[tokio::test]
async fn unrepresentable_timeout_is_rejected_before_peer_input() {
    use keywire::mux::SessionError;
    let result = Session::new(
        Arc::new(SilentRecords),
        Config {
            service_timeout: std::time::Duration::MAX,
            ..raw_config()
        },
    );
    assert!(matches!(result, Err(SessionError::InvalidConfig)));
}

#[tokio::test]
async fn service_reply_without_credit_refuses_without_blocking_reader() {
    use keywire::mux::{Frame, RecordFrames, STREAM_WINDOW, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(16);
    let (incoming, receive) = mpsc::channel(8);
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config::default(),
    )
    .unwrap();
    prepared
        .session()
        .register_service(2, |stream| {
            stream.reply_and_close(4).unwrap();
        })
        .unwrap();
    let data = vec![0; STREAM_WINDOW as usize];
    for _ in 0..4 {
        let mut stream = prepared.session().open_stream().unwrap();
        stream.write_all(&data).await.unwrap();
    }
    let session = prepared.start();
    let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
    record.extend(
        encode_frame(&Frame::Data {
            stream: 1,
            data: &[2],
        })
        .unwrap(),
    );
    record.extend(encode_frame(&Frame::Open { stream: 3 }).unwrap());
    record.extend(
        encode_frame(&Frame::Data {
            stream: 3,
            data: &[0],
        })
        .unwrap(),
    );
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let record = sent.recv().await.unwrap();
            if RecordFrames::new(&record)
                .unwrap()
                .any(|frame| matches!(frame.unwrap(), Frame::Reset { stream: 1, code: 1 }))
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    let accepted = timeout(Duration::from_secs(2), session.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.id(), 3);
    session.close();
}

#[tokio::test]
async fn closing_or_timing_out_between_service_and_encoding_refuses_stream() {
    use keywire::mux::{Frame, RecordFrames, encode_frame};
    use tokio::time::{Duration, timeout};
    for close in [false, true] {
        let (outgoing, mut sent) = mpsc::channel(8);
        let (incoming, receive) = mpsc::channel(8);
        let session = Session::new(
            Arc::new(MemoryRecords {
                tx: outgoing,
                rx: Mutex::new(receive),
            }),
            Config {
                encodings: true,
                service_timeout: Duration::from_millis(25),
                ..Config::default()
            },
        )
        .unwrap();
        let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
        record.extend(
            encode_frame(&Frame::Data {
                stream: 1,
                data: &[0],
            })
            .unwrap(),
        );
        if close {
            record.extend(encode_frame(&Frame::Close { stream: 1 }).unwrap());
        }
        incoming.send(record).await.unwrap();
        timeout(Duration::from_secs(2), async {
            loop {
                let record = sent.recv().await.unwrap();
                if RecordFrames::new(&record)
                    .unwrap()
                    .any(|frame| matches!(frame.unwrap(), Frame::Reset { stream: 1, code: 1 }))
                {
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(session.error(), None);
        session.close();
    }
}

#[tokio::test]
async fn unknown_encodings_on_application_and_extension_close_the_session() {
    use keywire::mux::{Frame, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    for prefix in [[0, 2], [16, 255]] {
        let (outgoing, _sent) = mpsc::channel(8);
        let (incoming, receive) = mpsc::channel(8);
        let session = Session::new(
            Arc::new(MemoryRecords {
                tx: outgoing,
                rx: Mutex::new(receive),
            }),
            Config {
                encodings: true,
                ..Config::default()
            },
        )
        .unwrap();
        let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
        record.extend(
            encode_frame(&Frame::Data {
                stream: 1,
                data: &prefix,
            })
            .unwrap(),
        );
        incoming.send(record).await.unwrap();
        assert_eq!(
            timeout(Duration::from_secs(2), session.closed())
                .await
                .unwrap(),
            SessionError::Protocol,
            "prefix {prefix:?}"
        );
    }
}

#[tokio::test]
async fn record_received_after_close_does_not_open_a_stream() {
    use keywire::mux::{Frame, encode_frame};
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        raw_config(),
    )
    .unwrap();
    session.close();
    incoming
        .send(encode_frame(&Frame::Open { stream: 1 }).unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(session.stream_count(), 0);
}

#[tokio::test]
async fn wider_stream_window_is_granted_with_first_batch() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            stream_window: 2 * STREAM_WINDOW,
            ..raw_config()
        },
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    outbound
        .write_all(&vec![1; STREAM_WINDOW as usize])
        .await
        .unwrap();
    let batch = STREAM_WINDOW as usize / 8;
    inbound.read_exact(&mut vec![0; batch]).await.unwrap();
    timeout(
        Duration::from_secs(2),
        outbound.write_all(&vec![2; STREAM_WINDOW as usize + batch]),
    )
    .await
    .unwrap()
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn patient_reservation_waits_past_deadline_until_reset() {
    use keywire::mux::{ReservationError, ResetError, STREAM_WINDOW};
    use tokio::time::{Duration, Instant, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    stream
        .write_all(&vec![0; STREAM_WINDOW as usize - 10])
        .await
        .unwrap();
    stream.set_write_deadline(Some(Instant::now() - Duration::from_secs(1)));
    let mut control = stream.clone();
    let reservation = tokio::spawn(async move { stream.reserve(11, true).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!reservation.is_finished());
    control.reset(1).unwrap();
    let result = timeout(Duration::from_secs(2), reservation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        result,
        Err(ReservationError::Reset(ResetError {
            code: 1,
            remote: false
        }))
    );
    session.close();
}

#[tokio::test(start_paused = true)]
async fn slow_readers_returning_credit_do_not_stall_session() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::{
        task::JoinSet,
        time::{Duration, sleep, timeout},
    };
    let (a_tx, b_rx) = mpsc::channel(32);
    let (b_tx, a_rx) = mpsc::channel(32);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            stall_timeout: Duration::from_millis(150),
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut writers = JoinSet::new();
    for _ in 0..6 {
        let mut stream = a.open_stream().unwrap();
        writers.spawn(async move { stream.write_all(&vec![0; STREAM_WINDOW as usize]).await });
    }
    let mut readers = JoinSet::new();
    for _ in 0..6 {
        let mut stream = b.accept_stream().await.unwrap();
        readers.spawn(async move {
            let mut data = vec![0; 16 * 1024];
            loop {
                sleep(Duration::from_millis(5)).await;
                match stream.read(&mut data).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
    }
    timeout(Duration::from_secs(5), async {
        while let Some(result) = writers.join_next().await {
            result.unwrap().unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(a.error(), None);
    a.close();
    b.close();
    timeout(Duration::from_secs(2), async {
        while let Some(result) = readers.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
}

#[derive(Debug)]
struct BrokenRecords;
impl RecordTransport for BrokenRecords {
    async fn send_record(&self, _record: &[u8]) -> io::Result<()> {
        std::future::pending().await
    }
    async fn receive_record(&self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "transport reset",
        ))
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn transport_error_is_preserved() {
    use keywire::mux::SessionError;
    let session = Session::new(Arc::new(BrokenRecords), raw_config()).unwrap();
    let SessionError::Transport(error) = session.closed().await else {
        panic!("expected transport error")
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(error.to_string(), "transport reset");
}

#[tokio::test]
async fn application_handler_and_write_error() {
    use keywire::mux::{ReservationError, SessionError};
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config::default(),
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    prepared.session().register_application(move |stream| {
        let _ = tx.try_send(stream);
    });
    assert_eq!(
        prepared.session().register_service(0, |_| {}),
        Err(SessionError::InvalidConfig)
    );
    let b = prepared.start();
    let stream = a.open_service_stream(0).await.unwrap();
    let _received = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.write_error(), None);
    stream.close_write().unwrap();
    assert_eq!(stream.write_error(), Some(ReservationError::WriteClosed));
    a.close();
    b.close();
}

#[tokio::test]
async fn writer_blocks_at_stream_window() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    stream
        .write_all(&vec![0; STREAM_WINDOW as usize])
        .await
        .unwrap();
    assert!(
        timeout(Duration::from_millis(20), stream.write_all(&[1]))
            .await
            .is_err()
    );
    session.close();
}

#[tokio::test]
async fn stream_limit_is_released_by_reset() {
    use keywire::mux::SessionError;
    let session = Session::new(
        Arc::new(SilentRecords),
        Config {
            max_streams: 1,
            ..raw_config()
        },
    )
    .unwrap();
    let mut first = session.open_stream().unwrap();
    assert!(matches!(
        session.open_stream(),
        Err(SessionError::TooManyStreams)
    ));
    first.reset(0).unwrap();
    assert!(session.open_stream().is_ok());
    session.close();
}

#[tokio::test]
async fn pending_service_counts_toward_stream_limit() {
    use keywire::mux::{Frame, RecordFrames, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            max_streams: 1,
            accept_backlog: 4,
            ..Config::default()
        },
    )
    .unwrap();
    let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
    record.extend(encode_frame(&Frame::Open { stream: 3 }).unwrap());
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let record = sent.recv().await.unwrap();
            if RecordFrames::new(&record)
                .unwrap()
                .any(|frame| matches!(frame.unwrap(), Frame::Reset { stream: 3, code: 1 }))
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(session.stream_count(), 1);
    session.close();
}

#[tokio::test]
async fn idle_goaway_drains_both_sessions() {
    use keywire::mux::SessionError;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    a.go_away();
    let (left, right) = timeout(Duration::from_secs(2), async {
        tokio::join!(a.closed(), b.closed())
    })
    .await
    .unwrap();
    assert_eq!(
        (left, right),
        (SessionError::Drained, SessionError::Drained)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn echo_exceeding_stream_window() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut outbound = a.open_stream().unwrap();
    let mut inbound = b.accept_stream().await.unwrap();
    let echo = tokio::spawn(async move {
        let mut data = Vec::new();
        inbound.read_to_end(&mut data).await.unwrap();
        inbound.write_all(&data).await.unwrap();
        inbound.shutdown().await.unwrap();
    });
    let data = vec![0x5a; STREAM_WINDOW as usize * 2];
    timeout(Duration::from_secs(5), async {
        outbound.write_all(&data).await.unwrap();
        outbound.shutdown().await.unwrap();
        let mut reply = Vec::new();
        outbound.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, data);
        echo.await.unwrap();
    })
    .await
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn output_buffers_remain_bounded_when_transport_stops_writing() {
    use tokio::time::{Duration, timeout};
    let records = Arc::new(BlockingRecords::default());
    let session = Session::new(
        records.clone(),
        Config {
            max_stream_buffer: 32 * 1024,
            max_conn_buffer: 64 * 1024,
            ..raw_config()
        },
    )
    .unwrap();
    timeout(Duration::from_secs(2), records.send_started.notified())
        .await
        .unwrap();
    let mut first = session.open_stream().unwrap();
    let mut second = session.open_stream().unwrap();
    let mut third = session.open_stream().unwrap();
    let data = vec![1; 32 * 1024];
    first.write_all(&data).await.unwrap();
    assert!(
        timeout(Duration::from_millis(10), first.write_all(&[1]))
            .await
            .is_err()
    );
    assert!(
        timeout(Duration::from_millis(10), first.reserve(1, false))
            .await
            .is_err()
    );
    second.write_all(&data).await.unwrap();
    assert!(
        timeout(Duration::from_millis(10), third.write_all(&[1]))
            .await
            .is_err()
    );
    first.reset(0).unwrap();
    timeout(Duration::from_secs(2), third.write_all(&[1]))
        .await
        .unwrap()
        .unwrap();
    session.close();
}

#[tokio::test]
async fn raw_accept_backlog_refuses_excess_stream() {
    use keywire::mux::{Frame, RecordFrames, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            accept_backlog: 1,
            ..raw_config()
        },
    )
    .unwrap();
    let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
    record.extend(encode_frame(&Frame::Open { stream: 3 }).unwrap());
    incoming.send(record).await.unwrap();
    timeout(Duration::from_secs(2), async {
        loop {
            let record = sent.recv().await.unwrap();
            if RecordFrames::new(&record)
                .unwrap()
                .any(|frame| matches!(frame.unwrap(), Frame::Reset { stream: 3, code: 1 }))
            {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(session.accept_stream().await.unwrap().id(), 1);
    session.close();
}

#[derive(Debug)]
struct OversizedRecords;
impl RecordTransport for OversizedRecords {
    async fn send_record(&self, _record: &[u8]) -> io::Result<()> {
        std::future::pending().await
    }
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        Ok(buffer.len() + 1)
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn oversized_record_is_rejected_without_slicing_it() {
    use keywire::mux::SessionError;
    let session = Session::new(Arc::new(OversizedRecords), raw_config()).unwrap();
    assert_eq!(session.closed().await, SessionError::Protocol);
}

#[tokio::test]
async fn data_beyond_granted_wider_stream_window_is_refused() {
    use keywire::mux::{Frame, STREAM_WINDOW, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(16);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            stream_window: 2 * STREAM_WINDOW,
            ..raw_config()
        },
    )
    .unwrap();
    incoming
        .send(encode_frame(&Frame::Open { stream: 1 }).unwrap())
        .await
        .unwrap();
    let mut stream = session.accept_stream().await.unwrap();
    let data = vec![0; 16 * 1024];
    let frame = encode_frame(&Frame::Data {
        stream: 1,
        data: &data,
    })
    .unwrap();
    for _ in 0..8 {
        incoming.send(frame.clone()).await.unwrap();
    }
    stream.read_exact(&mut vec![0; 128 * 1024]).await.unwrap();
    for _ in 0..(2 * STREAM_WINDOW as usize / data.len()) {
        incoming.send(frame.clone()).await.unwrap();
    }
    incoming
        .send(
            encode_frame(&Frame::Data {
                stream: 1,
                data: &[0],
            })
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), session.closed())
            .await
            .unwrap(),
        SessionError::Protocol
    );
}

#[tokio::test]
async fn extension_admission_and_stream_limit_are_enforced() {
    use keywire::mux::{ExtensionAdmission, ResetError};
    use tokio::time::{Duration, timeout};
    let policy = ExtensionAdmission::new(|service| service == 16);
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            max_extension_streams: 1,
            extension_admission: Some(policy.clone()),
            ..Config::default()
        },
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    let tx17 = tx.clone();
    b.register_extension(16, move |stream| {
        let _ = tx.try_send(stream);
    })
    .unwrap();
    b.register_extension(17, move |stream| {
        let _ = tx17.try_send(stream);
    })
    .unwrap();
    let _first = a.open_service_stream(16).await.unwrap();
    let mut accepted = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    for service in [16, 17] {
        let mut denied = a.open_service_stream(service).await.unwrap();
        let error = timeout(Duration::from_secs(2), denied.read(&mut [0]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error.get_ref().and_then(|e| e.downcast_ref::<ResetError>()),
            Some(&ResetError {
                code: 1,
                remote: true
            })
        );
    }
    accepted.reset(0).unwrap();
    policy.set_allowed(17, true).unwrap();
    let _next = a.open_service_stream(17).await.unwrap();
    assert!(
        timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .is_some()
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn configured_wider_window_is_not_granted_before_consumption() {
    use keywire::mux::{Frame, STREAM_WINDOW, SessionError, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(16);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config {
            stream_window: 2 * STREAM_WINDOW,
            ..raw_config()
        },
    )
    .unwrap();
    incoming
        .send(encode_frame(&Frame::Open { stream: 1 }).unwrap())
        .await
        .unwrap();
    let data = vec![0; 16 * 1024];
    let frame = encode_frame(&Frame::Data {
        stream: 1,
        data: &data,
    })
    .unwrap();
    for _ in 0..STREAM_WINDOW as usize / data.len() {
        incoming.send(frame.clone()).await.unwrap();
    }
    incoming
        .send(
            encode_frame(&Frame::Data {
                stream: 1,
                data: &[0],
            })
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), session.closed())
            .await
            .unwrap(),
        SessionError::Protocol
    );
}

#[tokio::test]
async fn wider_stream_and_connection_windows_follow_credit_batches() {
    use keywire::mux::{CONN_WINDOW, STREAM_WINDOW};
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(32);
    let (b_tx, a_rx) = mpsc::channel(32);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            stream_window: 4 * STREAM_WINDOW,
            conn_window: 2 * CONN_WINDOW,
            ..raw_config()
        },
    )
    .unwrap();
    let mut stream = a.open_stream().unwrap();
    let mut peer = b.accept_stream().await.unwrap();
    let first = CONN_WINDOW as usize / 8;
    stream.write_all(&vec![0; first]).await.unwrap();
    peer.read_exact(&mut vec![0; first]).await.unwrap();
    let wider = 4 * STREAM_WINDOW as usize;
    let batch = wider / 8;
    timeout(
        Duration::from_secs(2),
        stream.write_all(&vec![0; wider - batch]),
    )
    .await
    .unwrap()
    .unwrap();
    let pending = tokio::spawn(async move { stream.write_all(&vec![0; batch + 1]).await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!pending.is_finished());
    peer.read_exact(&mut vec![0; wider + 1]).await.unwrap();
    timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn silent_service_does_not_block_other_accepts() {
    use keywire::mux::{Frame, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config::default(),
    )
    .unwrap();
    let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
    record.extend(encode_frame(&Frame::Open { stream: 3 }).unwrap());
    record.extend(
        encode_frame(&Frame::Data {
            stream: 3,
            data: &[0],
        })
        .unwrap(),
    );
    incoming.send(record).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), session.accept_stream())
            .await
            .unwrap()
            .unwrap()
            .id(),
        3
    );
    session.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_session_unblocks_pending_read_and_write() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    stream
        .write_all(&vec![0; STREAM_WINDOW as usize])
        .await
        .unwrap();
    let mut reader = stream.clone();
    let reading = tokio::spawn(async move { reader.read(&mut [0]).await });
    let writing = tokio::spawn(async move { stream.write_all(&[1]).await });
    tokio::task::yield_now().await;
    session.close();
    let (read, write) = timeout(Duration::from_secs(2), async {
        (reading.await.unwrap(), writing.await.unwrap())
    })
    .await
    .unwrap();
    assert!(read.is_err());
    assert!(write.is_err());
}

#[tokio::test]
async fn session_closed_waits_and_also_resolves_after_close() {
    use keywire::mux::SessionError;
    use tokio::time::{Duration, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    assert!(
        timeout(Duration::from_millis(10), session.closed())
            .await
            .is_err()
    );
    session.close();
    assert_eq!(session.closed().await, SessionError::Closed);
    assert_eq!(session.closed().await, SessionError::Closed);
}

#[tokio::test]
async fn core_service_never_carries_encoding_byte() {
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            encodings: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config {
            encodings: true,
            ..Config::default()
        },
    )
    .unwrap();
    let (tx, mut rx) = mpsc::channel(1);
    b.register_service(1, move |stream| {
        let _ = tx.try_send(stream);
    })
    .unwrap();
    let mut outbound = a.open_encoded_stream(1, 1).await.unwrap();
    outbound.write_all(&[127]).await.unwrap();
    let mut inbound = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(inbound.encoding(), 0);
    let mut byte = [0];
    inbound.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [127]);
    a.close();
    b.close();
}

#[tokio::test]
async fn prepared_session_sends_heartbeat_before_reader_starts() {
    use keywire::mux::{Frame, RecordFrames};
    use tokio::time::{Duration, timeout};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (_incoming, receive) = mpsc::channel(8);
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        Config::default(),
    )
    .unwrap();
    let record = timeout(Duration::from_secs(2), sent.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        RecordFrames::new(&record)
            .unwrap()
            .any(|frame| matches!(frame.unwrap(), Frame::Ping(_)))
    );
    prepared.session().close();
}

#[tokio::test]
async fn graceful_close_delivers_queued_data() {
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut stream = a.open_stream().unwrap();
    let mut peer = b.accept_stream().await.unwrap();
    let payload = vec![7; 128 * 1024];
    stream.write_all(&payload).await.unwrap();
    stream.close().unwrap();
    let mut received = Vec::new();
    timeout(Duration::from_secs(2), peer.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
    a.close();
    b.close();
}

#[tokio::test]
async fn goaway_refusal_precedes_stream_limit_and_large_reset_is_refused() {
    use keywire::mux::{MAX_VARINT, SessionError};
    let session = Session::new(
        Arc::new(SilentRecords),
        Config {
            max_streams: 1,
            ..raw_config()
        },
    )
    .unwrap();
    let mut stream = session.open_stream().unwrap();
    assert_eq!(stream.reset(MAX_VARINT + 1), Err(SessionError::Protocol));
    assert!(!stream.failed());
    session.go_away();
    assert!(matches!(
        session.open_stream(),
        Err(SessionError::GoingAway)
    ));
    session.close();
}

#[tokio::test]
async fn close_discards_incoming_data_returns_credit_and_retires_streams() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let stream = a.open_stream().unwrap();
    let mut peer = b.accept_stream().await.unwrap();
    peer.write_all(&vec![7; STREAM_WINDOW as usize / 2])
        .await
        .unwrap();
    stream.close().unwrap();
    timeout(
        Duration::from_secs(5),
        peer.write_all(&vec![8; 4 * STREAM_WINDOW as usize]),
    )
    .await
    .unwrap()
    .unwrap();
    let mut received = Vec::new();
    timeout(Duration::from_secs(5), peer.read_to_end(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert!(received.is_empty());
    peer.close().unwrap();
    timeout(Duration::from_secs(5), async {
        while a.stream_count() != 0 || b.stream_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn close_ends_a_write_waiting_for_stream_credit() {
    use keywire::mux::STREAM_WINDOW;
    use tokio::time::{Duration, timeout};
    let session = Session::new(Arc::new(SilentRecords), raw_config()).unwrap();
    let mut stream = session.open_stream().unwrap();
    stream
        .write_all(&vec![0; STREAM_WINDOW as usize])
        .await
        .unwrap();
    let control = stream.clone();
    let blocked = tokio::spawn(async move { stream.write_all(&[1]).await });
    tokio::task::yield_now().await;
    assert!(!blocked.is_finished());
    control.close().unwrap();
    assert!(
        timeout(Duration::from_secs(2), blocked)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    session.close();
}

#[tokio::test]
async fn prepared_session_does_not_accept_before_start() {
    use keywire::mux::{Frame, encode_frame};
    use tokio::time::{Duration, timeout};
    let (outgoing, _sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let mut record = encode_frame(&Frame::Open { stream: 1 }).unwrap();
    record.extend(
        encode_frame(&Frame::Data {
            stream: 1,
            data: &[0],
        })
        .unwrap(),
    );
    incoming.send(record).await.unwrap();
    let prepared = Session::prepare(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        raw_config(),
    )
    .unwrap();
    assert!(
        timeout(
            Duration::from_millis(30),
            prepared.session().accept_stream()
        )
        .await
        .is_err()
    );
    let session = prepared.start();
    let stream = timeout(Duration::from_secs(2), session.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.id(), 1);
    session.close();
}

#[tokio::test]
async fn reserved_credit_times_out_returns_unused_bytes_and_resumes_after_read() {
    use keywire::mux::{ReservationError, STREAM_WINDOW};
    use tokio::time::{Duration, Instant, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..raw_config()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        raw_config(),
    )
    .unwrap();
    let mut stream = a.open_stream().unwrap();
    let mut peer = b.accept_stream().await.unwrap();
    let fill = vec![7; STREAM_WINDOW as usize - 10];
    stream.write_all(&fill).await.unwrap();
    stream.set_write_deadline(Some(Instant::now() + Duration::from_millis(30)));
    assert_eq!(
        stream.reserve(11, false).await,
        Err(ReservationError::Timeout)
    );
    stream.set_write_deadline(None);
    assert_eq!(stream.reserve(10, false).await, Ok(false));
    stream.write_reserved(b"abc", 10).unwrap();
    assert_eq!(stream.reserve(7, false).await, Ok(false));
    stream.write_reserved(&[], 7).unwrap();
    let send = tokio::spawn(async move {
        stream.reserve(70_000, false).await.unwrap();
        stream.write_reserved(&vec![9; 70_000], 70_000).unwrap();
    });
    let mut received = vec![0; fill.len() + 3 + 70_000];
    timeout(Duration::from_secs(5), peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    send.await.unwrap();
    assert_eq!(&received[..fill.len()], &fill);
    assert_eq!(&received[fill.len()..fill.len() + 3], b"abc");
    assert!(received[fill.len() + 3..].iter().all(|byte| *byte == 9));
    a.close();
    b.close();
}

#[tokio::test]
async fn unknown_services_are_reset_without_closing_application_connection() {
    use keywire::mux::ResetError;
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config::default(),
    )
    .unwrap();
    for service in [1, 2, 3, 9, 15, 16, 255] {
        let mut stream = a.open_service_stream(service).await.unwrap();
        let error = timeout(Duration::from_secs(2), stream.read(&mut [0]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<ResetError>()),
            Some(&ResetError {
                code: 1,
                remote: true
            }),
            "service {service}"
        );
    }
    let mut stream = a.open_service_stream(0).await.unwrap();
    let mut peer = timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    stream.write_all(b"payload").await.unwrap();
    let mut data = [0; 7];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"payload");
    a.close();
    b.close();
}

#[tokio::test]
async fn registered_core_services_dispatch_on_service_byte_alone() {
    use tokio::time::{Duration, timeout};
    let (a_tx, b_rx) = mpsc::channel(16);
    let (b_tx, a_rx) = mpsc::channel(16);
    let a = Session::new(
        Arc::new(MemoryRecords {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        Config {
            dialer: true,
            ..Config::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(MemoryRecords {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        Config::default(),
    )
    .unwrap();
    let (sender, mut incoming) = mpsc::channel(3);
    for service in [1, 2, 3] {
        let sender = sender.clone();
        b.register_service(service, move |stream| {
            let _ = sender.try_send(stream);
        })
        .unwrap();
        let stream = a.open_service_stream(service).await.unwrap();
        let mut peer = timeout(Duration::from_secs(2), incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.id(), stream.id());
        peer.reset(0).unwrap();
    }
    a.close();
    b.close();
}

#[tokio::test(start_paused = true)]
async fn rtt_ignores_mismatched_stale_and_duplicate_pongs() {
    use keywire::mux::{Frame, decode_frame, encode_frame};
    use tokio::time::{Duration, advance};
    let (outgoing, mut sent) = mpsc::channel(8);
    let (incoming, receive) = mpsc::channel(8);
    let session = Session::new(
        Arc::new(MemoryRecords {
            tx: outgoing,
            rx: Mutex::new(receive),
        }),
        raw_config(),
    )
    .unwrap();
    let first = sent.recv().await.unwrap();
    let Frame::Ping(first) = decode_frame(&first).unwrap().0 else {
        panic!("expected ping")
    };
    assert_eq!(session.rtt(), Duration::ZERO);
    advance(Duration::from_millis(80)).await;
    let mut wrong = first;
    wrong[0] ^= 1;
    incoming
        .send(encode_frame(&Frame::Pong(wrong)).unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(session.rtt(), Duration::ZERO);
    incoming
        .send(encode_frame(&Frame::Pong(first)).unwrap())
        .await
        .unwrap();
    for _ in 0..32 {
        if !session.rtt().is_zero() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(session.rtt(), Duration::from_millis(80));
    let probe = {
        let session = session.clone();
        tokio::spawn(async move { session.probe(Duration::from_secs(1)).await })
    };
    let second = sent.recv().await.unwrap();
    let Frame::Ping(second) = decode_frame(&second).unwrap().0 else {
        panic!("expected ping")
    };
    advance(Duration::from_millis(160)).await;
    incoming
        .send(encode_frame(&Frame::Pong(first)).unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(session.rtt(), Duration::from_millis(80));
    incoming
        .send(encode_frame(&Frame::Pong(second)).unwrap())
        .await
        .unwrap();
    probe.await.unwrap().unwrap();
    assert_eq!(session.rtt(), Duration::from_millis(90));
    incoming
        .send(encode_frame(&Frame::Pong(second)).unwrap())
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(session.rtt(), Duration::from_millis(90));
    session.close();
}
