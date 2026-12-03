use keywire::compress::{Budget, Encoder, MAX_BLOCK, ReservedWriter, Sink, max_encoded};
use std::{
    io,
    sync::{Arc, Mutex},
};

#[derive(Debug, Default)]
struct Log {
    reservations: Vec<(usize, bool)>,
    blocks: Vec<Vec<u8>>,
    releases: usize,
    fail_at: Option<usize>,
    waited: bool,
}
#[derive(Debug)]
struct Mock {
    log: Arc<Mutex<Log>>,
}
struct Permit {
    log: Arc<Mutex<Log>>,
    size: usize,
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.log.lock().unwrap().releases += 1;
    }
}
impl Sink for Mock {
    type Permit = Permit;
    async fn reserve(&mut self, size: usize, patient: bool) -> io::Result<(bool, Permit)> {
        let mut log = self.log.lock().unwrap();
        log.reservations.push((size, patient));
        if log.fail_at == Some(log.reservations.len()) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline"));
        }
        Ok((
            log.waited,
            Permit {
                log: Arc::clone(&self.log),
                size,
            },
        ))
    }
    async fn write_reserved(&mut self, permit: Permit, block: &[u8]) -> io::Result<()> {
        assert!(block.len() <= permit.size);
        self.log.lock().unwrap().blocks.push(block.to_vec());
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn mock() -> (Mock, Arc<Mutex<Log>>) {
    let log = Arc::new(Mutex::new(Log::default()));
    (
        Mock {
            log: Arc::clone(&log),
        },
        log,
    )
}

#[tokio::test]
async fn reserves_before_writing_and_reports_completed_prefix() {
    let (sink, log) = mock();
    log.lock().unwrap().fail_at = Some(3);
    let mut writer = ReservedWriter::new(sink);
    let failure = writer
        .write(&vec![7; 3 * MAX_BLOCK], false)
        .await
        .unwrap_err();
    assert_eq!(failure.written, 2 * MAX_BLOCK);
    let log = log.lock().unwrap();
    assert_eq!(
        log.reservations,
        vec![
            (max_encoded(MAX_BLOCK).unwrap(), false),
            (max_encoded(MAX_BLOCK).unwrap(), false),
            (max_encoded(MAX_BLOCK).unwrap(), false)
        ]
    );
    assert_eq!(log.blocks.len(), 2);
    assert_eq!(log.releases, 2);
    let mut decoder = keywire::compress::Decoder::new();
    for block in &log.blocks {
        assert_eq!(decoder.decode_block(block).unwrap().0, vec![7; MAX_BLOCK]);
    }
}

#[tokio::test]
async fn uses_fast_only_when_credit_was_immediate() {
    let data: Vec<u8> = (0..40000).map(|i| ((i / 7 + i % 13) % 251) as u8).collect();
    for waited in [false, true] {
        let (sink, log) = mock();
        log.lock().unwrap().waited = waited;
        let mut writer = ReservedWriter::new(sink);
        writer.write_block(&data, true).await.unwrap();
        let expected = if waited {
            Encoder::new().encode_block(&data)
        } else {
            Encoder::new().encode_block_fast(&data)
        }
        .unwrap();
        let log = log.lock().unwrap();
        assert_eq!(log.blocks[0], expected);
        assert_eq!(
            log.reservations[0],
            (max_encoded(data.len()).unwrap(), true)
        );
        assert_eq!(log.releases, 1);
    }
}

#[tokio::test]
async fn budget_refusal_and_disabled_compression_reserve_plain_bound() {
    let (sink, log) = mock();
    let mut writer = ReservedWriter::new_bounded(sink, Budget::new(0));
    writer.write_block(b"plain", false).await.unwrap();
    let log = log.lock().unwrap();
    assert_eq!(log.reservations[0], (8, false));
    assert_eq!(log.blocks[0][0] & 1, 1);
}

#[derive(Debug)]
struct GateSink {
    log: Arc<Mutex<Log>>,
    gate: Arc<tokio::sync::Semaphore>,
    count: usize,
}
impl Sink for GateSink {
    type Permit = Permit;
    async fn reserve(&mut self, size: usize, patient: bool) -> io::Result<(bool, Permit)> {
        self.count += 1;
        self.log.lock().unwrap().reservations.push((size, patient));
        if self.count > 1 {
            self.gate
                .acquire()
                .await
                .map_err(|_| io::Error::other("gate closed"))?
                .forget();
        }
        Ok((
            self.count > 1,
            Permit {
                log: Arc::clone(&self.log),
                size,
            },
        ))
    }
    async fn write_reserved(&mut self, permit: Permit, block: &[u8]) -> io::Result<()> {
        assert!(block.len() <= permit.size);
        self.log.lock().unwrap().blocks.push(block.to_vec());
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn queue_counts_burst_memory_and_drain_keeps_data() {
    use keywire::compress::{ENCODER_BYTES, QUEUE_BYTES, QueueError, ReservedQueue};
    use std::time::Duration;
    use tokio::time::Instant;
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let sink = GateSink {
        log: Arc::clone(&log),
        gate: Arc::clone(&gate),
        count: 0,
    };
    let budget = Budget::with_idle(2 * ENCODER_BYTES + QUEUE_BYTES, Duration::ZERO);
    let queue = ReservedQueue::new(ReservedWriter::new_bounded(sink, budget.clone()));
    queue.write(b"first").await.unwrap();
    queue.write(b"second").await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(budget.used(), ENCODER_BYTES + QUEUE_BYTES);
    queue.set_deadline(Some(Instant::now() + Duration::from_millis(10)));
    assert!(matches!(
        queue.drain().await,
        Err(QueueError::Deadline { .. })
    ));
    gate.add_permits(1);
    queue.set_deadline(None);
    queue.drain().await.unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES);
    queue.close_write().await.unwrap();
    queue.flush().await.unwrap();
    assert_eq!(budget.used(), 0);
    assert_eq!(log.lock().unwrap().blocks.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn queue_encodes_pairs_with_a_single_bounded_helper() {
    use keywire::compress::{Decoder, ENCODER_BYTES, HELPER_BYTES, QUEUE_BYTES, ReservedQueue};
    use std::time::Duration;
    let (sink, log) = mock();
    let budget = Budget::with_idle(
        2 * ENCODER_BYTES + QUEUE_BYTES + HELPER_BYTES,
        Duration::ZERO,
    );
    let q = ReservedQueue::new(ReservedWriter::new_bounded(sink, budget.clone()));
    q.write(b"start").await.unwrap();
    let data: Vec<u8> = (0..2 * MAX_BLOCK)
        .map(|i| ((i / 9 + i % 17) % 251) as u8)
        .collect();
    q.write(&data).await.unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES + QUEUE_BYTES + HELPER_BYTES);
    q.flush().await.unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES);
    let log = log.lock().unwrap();
    assert_eq!(log.blocks.len(), 3);
    let mut decoder = Decoder::new();
    assert_eq!(decoder.decode_block(&log.blocks[0]).unwrap().0, b"start");
    assert_eq!(
        decoder.decode_block(&log.blocks[1]).unwrap().0,
        &data[..MAX_BLOCK]
    );
    assert_eq!(
        decoder.decode_block(&log.blocks[2]).unwrap().0,
        &data[MAX_BLOCK..]
    );
    assert_eq!(
        log.reservations.iter().map(|r| r.1).collect::<Vec<_>>(),
        [false, true, true]
    );
}

#[derive(Debug)]
struct FirstBlocked {
    log: Arc<Mutex<Log>>,
    gate: Arc<tokio::sync::Semaphore>,
    entered: Arc<tokio::sync::Notify>,
    count: usize,
}
impl Sink for FirstBlocked {
    type Permit = Permit;
    async fn reserve(&mut self, size: usize, patient: bool) -> io::Result<(bool, Permit)> {
        self.count += 1;
        self.log.lock().unwrap().reservations.push((size, patient));
        if self.count == 1 {
            self.entered.notify_one();
            self.gate
                .acquire()
                .await
                .map_err(|_| io::Error::other("closed"))?
                .forget();
        }
        Ok((
            self.count == 1,
            Permit {
                log: Arc::clone(&self.log),
                size,
            },
        ))
    }
    async fn write_reserved(&mut self, permit: Permit, block: &[u8]) -> io::Result<()> {
        assert!(block.len() <= permit.size);
        self.log.lock().unwrap().blocks.push(block.to_vec());
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn concurrent_writes_queue_behind_a_quiet_blocked_write() {
    use keywire::compress::{Decoder, ReservedQueue};
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let sink = FirstBlocked {
        log: Arc::clone(&log),
        gate: Arc::clone(&gate),
        entered: Arc::clone(&entered),
        count: 0,
    };
    let queue = ReservedQueue::new(ReservedWriter::new(sink));
    let first = queue.clone();
    let task = tokio::spawn(async move { first.write(b"first").await });
    entered.notified().await;
    queue.set_compression(false);
    assert_eq!(queue.write(b"second").await.unwrap(), 6);
    queue.close_write().await.unwrap();
    gate.add_permits(1);
    assert_eq!(task.await.unwrap().unwrap(), 5);
    queue.flush().await.unwrap();
    let log = log.lock().unwrap();
    assert_eq!(log.blocks.len(), 2);
    let mut decoder = Decoder::new();
    assert_eq!(decoder.decode_block(&log.blocks[0]).unwrap().0, b"first");
    assert_eq!(decoder.decode_block(&log.blocks[1]).unwrap().0, b"second");
    assert_eq!(log.blocks[1][0] & 1, 1);
    assert!(!log.reservations[0].1);
    assert!(log.reservations[1].1);
}

#[derive(Debug)]
struct DeadlineSink {
    log: Arc<Mutex<Log>>,
    gate: Arc<tokio::sync::Semaphore>,
    entered: Arc<tokio::sync::Notify>,
}
impl Sink for DeadlineSink {
    type Permit = Permit;
    async fn reserve(&mut self, size: usize, patient: bool) -> io::Result<(bool, Permit)> {
        self.log.lock().unwrap().reservations.push((size, patient));
        self.entered.notify_one();
        self.gate
            .acquire()
            .await
            .map_err(|_| io::Error::other("closed"))?
            .forget();
        Ok((
            true,
            Permit {
                log: Arc::clone(&self.log),
                size,
            },
        ))
    }
    async fn write_reserved(&mut self, permit: Permit, block: &[u8]) -> io::Result<()> {
        assert!(block.len() <= permit.size);
        self.log.lock().unwrap().blocks.push(block.to_vec());
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn changing_deadline_interrupts_credit_wait_without_partial_block() {
    use keywire::compress::{QueueError, ReservedQueue};
    use tokio::time::{Duration, Instant};
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let q = ReservedQueue::new(ReservedWriter::new(DeadlineSink {
        log: Arc::clone(&log),
        gate: Arc::clone(&gate),
        entered: Arc::clone(&entered),
    }));
    let send = q.clone();
    let task = tokio::spawn(async move { send.write(b"first").await });
    entered.notified().await;
    q.set_deadline(Some(Instant::now() + Duration::from_millis(10)));
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(matches!(
        task.await.unwrap(),
        Err(QueueError::Deadline { written: 0 })
    ));
    assert!(log.lock().unwrap().blocks.is_empty());
    q.set_deadline(None);
    gate.add_permits(1);
    q.write(b"later").await.unwrap();
    q.drain().await.unwrap();
    assert_eq!(log.lock().unwrap().blocks.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn tight_budget_writes_in_caller_without_queue_reservation() {
    use keywire::compress::{ENCODER_BYTES, ReservedQueue};
    use std::time::Duration;
    let (sink, log) = mock();
    let budget = Budget::with_idle(ENCODER_BYTES, Duration::ZERO);
    let q = ReservedQueue::new(ReservedWriter::new_bounded(sink, budget.clone()));
    for _ in 0..30 {
        assert_eq!(q.write(b"hello").await.unwrap(), 5);
    }
    assert_eq!(budget.used(), ENCODER_BYTES);
    assert!(log.lock().unwrap().reservations.iter().all(|r| !r.1));
    let mut decoded = Vec::new();
    let mut decoder = keywire::compress::Decoder::new();
    for block in &log.lock().unwrap().blocks {
        decoded.extend(decoder.decode_block(block).unwrap().0);
    }
    assert_eq!(decoded, b"hello".repeat(30));
    q.close_write().await.unwrap();
    q.flush().await.unwrap();
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn in_flight_encoder_is_not_evicted_while_waiting_for_credit() {
    use keywire::compress::{CONTEXT_BYTES, ENCODER_BYTES};
    use std::time::Duration;
    let budget = Budget::with_idle(ENCODER_BYTES + CONTEXT_BYTES, Duration::ZERO);
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let sink = DeadlineSink {
        log,
        gate: Arc::clone(&gate),
        entered: Arc::clone(&entered),
    };
    let first = ReservedWriter::new_bounded(sink, budget.clone());
    let task = tokio::spawn(async move {
        let mut writer = first;
        writer.write_block(b"waiting", false).await.unwrap();
    });
    entered.notified().await;
    let (sink, other) = mock();
    let mut second = ReservedWriter::new_bounded(sink, budget.clone());
    second.write_block(b"fallback", false).await.unwrap();
    assert_eq!(other.lock().unwrap().blocks[0][0] & 1, 1);
    assert_eq!(budget.used(), ENCODER_BYTES);
    gate.add_permits(1);
    task.await.unwrap();
}

#[tokio::test]
async fn reader_reclaims_idle_writer_encoder_for_a_block() {
    use keywire::compress::{CONTEXT_BYTES, ENCODER_BYTES, Reader};
    use std::time::Duration;
    let budget = Budget::with_idle(ENCODER_BYTES + CONTEXT_BYTES, Duration::ZERO);
    let mut writer = keywire::compress::Writer::new_bounded(Vec::new(), budget.clone());
    writer
        .write_block(b"some history for a writer")
        .await
        .unwrap();
    let block = Encoder::new().encode_block(b"incoming data").unwrap();
    let mut reader = Reader::new_bounded(block.as_slice(), budget.clone());
    assert_eq!(
        reader.read_block().await.unwrap().unwrap(),
        b"incoming data"
    );
    assert_eq!(budget.used(), 2 * CONTEXT_BYTES);
    assert!(reader.read_block().await.unwrap().is_none());
    writer
        .write_block(b"some history for a writer")
        .await
        .unwrap();
    let wire = writer.into_inner();
    let mut check = Reader::new(wire.as_slice());
    assert_eq!(
        check.read_block().await.unwrap().unwrap(),
        b"some history for a writer"
    );
    assert_eq!(
        check.read_block().await.unwrap().unwrap(),
        b"some history for a writer"
    );
}

#[derive(Debug)]
struct BrokenSink;
impl Sink for BrokenSink {
    type Permit = ();
    async fn reserve(&mut self, _size: usize, _patient: bool) -> io::Result<(bool, ())> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection gone"))
    }
    async fn write_reserved(&mut self, _permit: (), _block: &[u8]) -> io::Result<()> {
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[tokio::test]
async fn queue_preserves_first_error_for_later_writes() {
    use keywire::compress::{QueueError, ReservedQueue};
    let q = ReservedQueue::new(ReservedWriter::new(BrokenSink));
    let first = match q.write(b"first").await {
        Err(QueueError::Write { source, .. }) => source,
        other => panic!("unexpected: {other:?}"),
    };
    let second = match q.write(b"next").await {
        Err(QueueError::Write { source, .. }) => source,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(Arc::ptr_eq(&first, &second));
    assert!(matches!(
        q.close_write().await,
        Err(QueueError::Write { .. })
    ));
}

#[derive(Debug)]
struct SendBlocked {
    log: Arc<Mutex<Log>>,
    entered: Arc<tokio::sync::Notify>,
}
impl Sink for SendBlocked {
    type Permit = Permit;
    async fn reserve(&mut self, size: usize, _patient: bool) -> io::Result<(bool, Permit)> {
        Ok((
            false,
            Permit {
                log: Arc::clone(&self.log),
                size,
            },
        ))
    }
    async fn write_reserved(&mut self, _permit: Permit, _block: &[u8]) -> io::Result<()> {
        self.entered.notify_one();
        std::future::pending().await
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[tokio::test]
async fn cancelling_a_partially_sent_block_fails_the_writer() {
    use keywire::compress::WriteError;
    let log = Arc::new(Mutex::new(Log::default()));
    let entered = Arc::new(tokio::sync::Notify::new());
    let mut writer = ReservedWriter::new(SendBlocked {
        log: Arc::clone(&log),
        entered: Arc::clone(&entered),
    });
    let mut send = Box::pin(writer.write_block(b"data", false));
    tokio::select! { result=&mut send=>panic!("unexpected: {result:?}"), _=entered.notified()=>{} }
    drop(send);
    assert_eq!(log.lock().unwrap().releases, 1);
    assert!(matches!(
        writer.write_block(b"more", false).await,
        Err(WriteError::Interrupted)
    ));
}

#[tokio::test(start_paused = true)]
async fn only_one_queue_holds_a_connection_helper() {
    use keywire::compress::{ENCODER_BYTES, HELPER_BYTES, QUEUE_BYTES, ReservedQueue};
    use std::time::Duration;
    let budget = Budget::with_idle(
        4 * ENCODER_BYTES + 2 * QUEUE_BYTES + HELPER_BYTES,
        Duration::ZERO,
    );
    let gate_a = Arc::new(tokio::sync::Semaphore::new(0));
    let gate_b = Arc::new(tokio::sync::Semaphore::new(0));
    let make = |gate: Arc<tokio::sync::Semaphore>| GateSink {
        log: Arc::new(Mutex::new(Log::default())),
        gate,
        count: 0,
    };
    let a = ReservedQueue::new(ReservedWriter::new_bounded(
        make(Arc::clone(&gate_a)),
        budget.clone(),
    ));
    let b = ReservedQueue::new(ReservedWriter::new_bounded(
        make(Arc::clone(&gate_b)),
        budget.clone(),
    ));
    a.write(b"first").await.unwrap();
    a.write(b"second").await.unwrap();
    tokio::task::yield_now().await;
    b.write(b"first").await.unwrap();
    b.write(b"second").await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(
        budget.used(),
        2 * ENCODER_BYTES + 2 * QUEUE_BYTES + HELPER_BYTES
    );
    gate_a.add_permits(1);
    gate_b.add_permits(1);
    a.flush().await.unwrap();
    b.flush().await.unwrap();
    assert_eq!(budget.used(), 2 * ENCODER_BYTES);
}

#[derive(Debug)]
struct FailSecondPlain {
    blocks: Vec<Vec<u8>>,
    attempts: usize,
}
impl Sink for FailSecondPlain {
    type Permit = ();
    async fn reserve(&mut self, _: usize, _: bool) -> io::Result<(bool, ())> {
        Ok((false, ()))
    }
    async fn write_reserved(&mut self, _: (), block: &[u8]) -> io::Result<()> {
        self.attempts += 1;
        if self.attempts == 2 {
            return Err(io::Error::other("not sent"));
        }
        self.blocks.push(block.to_vec());
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[tokio::test]
async fn skipped_plain_bytes_count_only_after_they_are_sent() {
    let mut random = vec![0; 16384];
    let mut x = 0xdeadbeefu32;
    for byte in &mut random {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *byte = x as u8;
    }
    let mut writer = ReservedWriter::new(FailSecondPlain {
        blocks: Vec::new(),
        attempts: 0,
    });
    writer.write_block(&random, false).await.unwrap();
    assert!(
        writer
            .write_block(&vec![b'x'; MAX_BLOCK], false)
            .await
            .is_err()
    );
    writer
        .write_block(&vec![b'x'; MAX_BLOCK], false)
        .await
        .unwrap();
    writer.write_block(b"probe", false).await.unwrap();
    let sink = writer.into_inner();
    assert_eq!(
        sink.blocks.iter().map(|b| b[0] & 1).collect::<Vec<_>>(),
        [0, 1, 0]
    );
}

#[tokio::test]
async fn closing_discards_waiting_data_and_releases_memory_after_inflight_block() {
    use keywire::compress::{QueueError, ReservedQueue};
    use std::time::Duration;
    let budget = Budget::with_idle(4 * 1024 * 1024, Duration::ZERO);
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let sink = FirstBlocked {
        log: Arc::clone(&log),
        gate: Arc::clone(&gate),
        entered: Arc::clone(&entered),
        count: 0,
    };
    let q = ReservedQueue::new(ReservedWriter::new_bounded(sink, budget.clone()));
    let sender = q.clone();
    let task = tokio::spawn(async move { sender.write(b"inflight").await });
    entered.notified().await;
    q.write(b"discarded").await.unwrap();
    let closer = q.clone();
    let close = tokio::spawn(async move { closer.close().await });
    tokio::task::yield_now().await;
    assert!(matches!(q.write(b"later").await, Err(QueueError::Closed)));
    gate.add_permits(1);
    assert_eq!(task.await.unwrap().unwrap(), 8);
    close.await.unwrap();
    q.flush().await.unwrap();
    assert_eq!(budget.used(), 0);
    assert_eq!(log.lock().unwrap().blocks.len(), 1);
}

#[tokio::test]
async fn failed_compression_probes_double_plain_runs_up_to_one_mebibyte() {
    let (sink, log) = mock();
    let mut writer = ReservedWriter::new(sink);
    let mut x = 0x12345678u32;
    let zeros = vec![0; MAX_BLOCK];
    let mut expected = Vec::new();
    for blocks in [1, 2, 4, 8, 16, 16] {
        let mut random = vec![0; 16384];
        for byte in &mut random {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *byte = x as u8;
        }
        writer.write_block(&random, false).await.unwrap();
        expected.push(0);
        for _ in 0..blocks {
            writer.write_block(&zeros, false).await.unwrap();
            expected.push(1);
        }
    }
    let flags: Vec<_> = log
        .lock()
        .unwrap()
        .blocks
        .iter()
        .map(|b| b[0] & 1)
        .collect();
    assert_eq!(flags, expected);
}

#[tokio::test(start_paused = true)]
async fn queued_write_deadline_keeps_its_accepted_prefix() {
    use keywire::compress::{Decoder, QueueError, ReservedQueue};
    use tokio::time::{Duration, Instant};
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let q = ReservedQueue::new(ReservedWriter::new(GateSink {
        log: Arc::clone(&log),
        gate: Arc::clone(&gate),
        count: 0,
    }));
    q.write(b"seed").await.unwrap();
    q.set_deadline(Some(Instant::now() + Duration::from_millis(30)));
    let data = vec![b'x'; 5 * MAX_BLOCK];
    let accepted = match q.write(&data).await {
        Err(QueueError::Deadline { written }) => written,
        other => panic!("unexpected: {other:?}"),
    };
    assert!(accepted > 0 && accepted < data.len());
    q.set_deadline(None);
    gate.add_permits(10);
    q.flush().await.unwrap();
    let log = log.lock().unwrap();
    let mut decoder = Decoder::new();
    let mut output = Vec::new();
    for block in &log.blocks {
        output.extend(decoder.decode_block(block).unwrap().0);
    }
    assert_eq!(&output[..4], b"seed");
    assert_eq!(&output[4..], &data[..accepted]);
}

#[tokio::test(start_paused = true)]
async fn empty_and_expired_writes_do_not_reserve_queue_memory() {
    use keywire::compress::{ENCODER_BYTES, HELPER_BYTES, QUEUE_BYTES, QueueError, ReservedQueue};
    use tokio::time::{Duration, Instant};
    let (sink, _) = mock();
    let budget = Budget::new(4 * 1024 * 1024);
    let q = ReservedQueue::new(ReservedWriter::new_bounded(sink, budget.clone()));
    assert_eq!(q.write(&[]).await.unwrap(), 0);
    assert_eq!(budget.used(), 0);
    q.set_deadline(Some(Instant::now() - Duration::from_secs(1)));
    assert!(matches!(
        q.write(b"late").await,
        Err(QueueError::Deadline { written: 0 })
    ));
    assert_eq!(budget.used(), 0);
    // A different queue can acquire the connection helper while this one is idle.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let other = ReservedQueue::new(ReservedWriter::new_bounded(
        GateSink {
            log: Arc::new(Mutex::new(Log::default())),
            gate: gate.clone(),
            count: 0,
        },
        budget.clone(),
    ));
    other.write(b"first").await.unwrap();
    other.write(b"second").await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(budget.used(), ENCODER_BYTES + QUEUE_BYTES + HELPER_BYTES);
    gate.add_permits(1);
    other.flush().await.unwrap();
    other.close_write().await.unwrap();
    other.flush().await.unwrap();
    assert_eq!(budget.used(), 0);
    q.set_deadline(None);
    q.close_write().await.unwrap();
    q.flush().await.unwrap();
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn idle_encoder_with_no_history_leaves_no_context_charge() {
    use keywire::compress::ENCODER_BYTES;
    use std::time::Duration;
    let (sink, log) = mock();
    log.lock().unwrap().fail_at = Some(1);
    let budget = Budget::with_idle(ENCODER_BYTES, Duration::from_millis(10));
    let mut writer = ReservedWriter::new_bounded(sink, budget.clone());
    assert!(writer.write_block(b"never sent", false).await.is_err());
    assert_eq!(budget.used(), ENCODER_BYTES);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(budget.used(), 0);
    log.lock().unwrap().fail_at = None;
    writer.write_block(&vec![b'a'; 400], false).await.unwrap();
    assert_eq!(log.lock().unwrap().blocks[0][0] & 1, 0);
    assert_eq!(budget.used(), ENCODER_BYTES);
    drop(writer);
    assert_eq!(budget.used(), 0);

    let budget = Budget::with_idle(ENCODER_BYTES, Duration::ZERO);
    let (sink1, log1) = mock();
    log1.lock().unwrap().fail_at = Some(1);
    let (sink2, log2) = mock();
    let mut first = ReservedWriter::new_bounded(sink1, budget.clone());
    let mut second = ReservedWriter::new_bounded(sink2, budget.clone());
    assert!(first.write_block(b"never sent", false).await.is_err());
    second.write_block(&vec![b'a'; 400], false).await.unwrap();
    assert_eq!(log2.lock().unwrap().blocks[0][0] & 1, 0);
    assert_eq!(budget.used(), ENCODER_BYTES);
}

#[derive(Debug)]
struct FailingClose;
impl Sink for FailingClose {
    type Permit = ();
    async fn reserve(&mut self, _: usize, _: bool) -> io::Result<(bool, ())> {
        Ok((false, ()))
    }
    async fn write_reserved(&mut self, _: (), _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    async fn shutdown(&mut self) -> io::Result<()> {
        Err(io::Error::other("shutdown failed"))
    }
}
#[tokio::test]
async fn idle_close_write_returns_shutdown_error_and_releases_encoder() {
    use keywire::compress::{ENCODER_BYTES, QueueError, ReservedQueue};
    let budget = Budget::new(ENCODER_BYTES);
    let q = ReservedQueue::new(ReservedWriter::new_bounded(FailingClose, budget.clone()));
    q.write(b"data").await.unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES);
    assert!(matches!(
        q.close_write().await,
        Err(QueueError::Write { .. })
    ));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn queued_compression_mode_changes_keep_plain_data_in_its_own_block() {
    use keywire::compress::{Decoder, ReservedQueue};
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let q = ReservedQueue::new(ReservedWriter::new(GateSink {
        log: log.clone(),
        gate: gate.clone(),
        count: 0,
    }));
    q.write(b"seed").await.unwrap();
    let before = b"compressed data ".repeat(40);
    let blocked_queue = q.clone();
    let blocked_before = before.clone();
    let blocked = tokio::spawn(async move { blocked_queue.write(&blocked_before).await.unwrap() });
    for _ in 0..32 {
        if log.lock().unwrap().reservations.len() >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(log.lock().unwrap().reservations.len(), 2);
    let task_queue = q.clone();
    let expected_before = before.clone();
    let task = tokio::spawn(async move {
        task_queue.set_compression(false);
        task_queue.write(b"secret").await.unwrap();
        task_queue.set_compression(true);
        task_queue.write(&expected_before).await.unwrap();
    });
    tokio::task::yield_now().await;
    gate.add_permits(10);
    blocked.await.unwrap();
    task.await.unwrap();
    q.flush().await.unwrap();
    let mut decoder = Decoder::new();
    let log = log.lock().unwrap();
    let mut decoded = Vec::new();
    let mut found_plain = false;
    for block in &log.blocks {
        let data = decoder.decode_block(block).unwrap().0;
        if data == b"secret" {
            assert_eq!(block[0] & 1, 1);
            found_plain = true;
        }
        decoded.extend(data);
    }
    assert!(found_plain);
    assert_eq!(
        decoded,
        [
            b"seed".as_slice(),
            before.as_slice(),
            b"secret",
            before.as_slice()
        ]
        .concat()
    );
}

#[tokio::test]
async fn burst_writes_coalesce_bounded_blocks_behind_a_stalled_write() {
    use keywire::compress::{Decoder, ReservedQueue};
    use tokio::time::{Duration, timeout};
    let log = Arc::new(Mutex::new(Log::default()));
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let q = ReservedQueue::new(ReservedWriter::new(GateSink {
        log: log.clone(),
        gate: gate.clone(),
        count: 0,
    }));
    q.write(b"first").await.unwrap();
    q.flush().await.unwrap();
    assert_eq!(log.lock().unwrap().blocks.len(), 1);
    let blocked_queue = q.clone();
    let blocked = tokio::spawn(async move { blocked_queue.write(b"blocked").await.unwrap() });
    for _ in 0..32 {
        if log.lock().unwrap().reservations.len() >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(log.lock().unwrap().reservations.len(), 2);
    let chunk = b"a record in a burst ".repeat(50);
    let count = 3 * MAX_BLOCK / chunk.len();
    let writer = q.clone();
    let expected_chunk = chunk.clone();
    let burst = tokio::spawn(async move {
        for _ in 0..count {
            writer.write(&chunk).await.unwrap();
        }
    });
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    gate.add_permits(32);
    timeout(Duration::from_secs(5), async {
        blocked.await.unwrap();
        burst.await.unwrap();
        q.flush().await.unwrap();
    })
    .await
    .unwrap();
    let log = log.lock().unwrap();
    assert!(
        log.blocks.len() <= 3 + (count * expected_chunk.len()) / MAX_BLOCK + 1,
        "{} blocks for {} bytes",
        log.blocks.len(),
        count * expected_chunk.len()
    );
    let mut decoder = Decoder::new();
    let mut decoded = Vec::new();
    for block in &log.blocks {
        let payload = decoder.decode_block(block).unwrap().0;
        assert!(payload.len() <= MAX_BLOCK);
        decoded.extend(payload);
    }
    let mut expected = b"firstblocked".to_vec();
    for _ in 0..count {
        expected.extend_from_slice(&expected_chunk);
    }
    assert_eq!(decoded, expected);
}

#[tokio::test]
async fn writer_blocks_match_encoder_across_a_shared_context() {
    let (sink, log) = mock();
    let mut writer = ReservedWriter::new(sink);
    let mut encoder = Encoder::new();
    let mut expected = Vec::new();
    for index in 0..80 {
        let data =
            format!("{{\"sequence\":{index},\"message\":\"repeated content repeated content\"}}");
        writer.write_block(data.as_bytes(), true).await.unwrap();
        expected.push(encoder.encode_block(data.as_bytes()).unwrap());
    }
    assert_eq!(log.lock().unwrap().blocks, expected);
}

#[tokio::test]
async fn incompressible_workloads_skip_deflate_and_compressible_workloads_recover() {
    use flate2::{Compression, write::DeflateEncoder};
    use keywire::compress::Decoder;
    use std::io::Write;
    fn random_bytes(seed: &mut u32, size: usize) -> Vec<u8> {
        (0..size)
            .map(|_| {
                *seed ^= *seed << 13;
                *seed ^= *seed >> 17;
                *seed ^= *seed << 5;
                *seed as u8
            })
            .collect()
    }
    async fn share(messages: &[Vec<u8>]) -> f64 {
        let (sink, log) = mock();
        let mut writer = ReservedWriter::new(sink);
        let mut raw = 0usize;
        let mut deflated = 0usize;
        let mut expected = Vec::new();
        for message in messages {
            let before = log.lock().unwrap().blocks.len();
            writer.write(message, false).await.unwrap();
            let log = log.lock().unwrap();
            if log.blocks[before][0] & 1 == 0 {
                deflated += message.len();
            }
            raw += message.len();
            expected.extend_from_slice(message);
        }
        let mut decoder = Decoder::new();
        let mut actual = Vec::new();
        for block in &log.lock().unwrap().blocks {
            actual.extend(decoder.decode_block(block).unwrap().0);
        }
        assert_eq!(actual, expected);
        deflated as f64 / raw as f64
    }
    let mut random = 0xa934_9876;
    let noise: Vec<_> = (0..64)
        .map(|_| random_bytes(&mut random, 16 * 1024))
        .collect();
    let video: Vec<_> = (0..240)
        .map(|index| {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            let size = if index % 30 == 0 {
                40_000
            } else {
                2000 + random as usize % 6000
            };
            let mut frame = vec![0x82, 0x49, 0x83, 0x42, 0, index as u8, 0, 1];
            frame.extend(random_bytes(&mut random, size));
            frame
        })
        .collect();
    let mut compressed = DeflateEncoder::new(Vec::new(), Compression::best());
    for index in 0..20_000 {
        let random_data = random_bytes(&mut random, 128);
        writeln!(
            compressed,
            "{{\"sequence\":{index},\"payload\":\"{}\"}}",
            hex::encode(random_data)
        )
        .unwrap();
    }
    let compressed = compressed.finish().unwrap();
    let compressed: Vec<_> = compressed.chunks(8192).map(<[u8]>::to_vec).collect();
    for (name, messages) in [
        ("noise", &noise),
        ("video", &video),
        ("compressed", &compressed),
    ] {
        let ratio = share(messages).await;
        assert!(ratio <= 0.15, "{name}: {ratio}");
    }
    let small: Vec<_> = (0..4000)
        .map(|index| {
            format!("{{\"sequence\":{index},\"message\":\"a repeated record\"}}\n").into_bytes()
        })
        .collect();
    let mut grouped = Vec::new();
    let joined = small.concat();
    for chunk in joined.chunks(4096) {
        grouped.push(chunk.to_vec());
    }
    let tiny: Vec<_> = (0..8000)
        .map(|index| {
            let mut record = vec![10, 16];
            record.extend((0..16).map(|byte| byte * 7));
            record.extend([16, (index % 127) as u8, 26, 18]);
            record.extend_from_slice(b"repeated data text");
            record
        })
        .collect();
    for (name, messages) in [("small", &small), ("grouped", &grouped), ("tiny", &tiny)] {
        assert_eq!(share(messages).await, 1.0, "{name}");
    }
    let (sink, log) = mock();
    let mut writer = ReservedWriter::new(sink);
    for data in &noise[..8] {
        writer.write(data, false).await.unwrap();
    }
    let mut last_plain = None;
    for (index, data) in small.iter().enumerate() {
        let before = log.lock().unwrap().blocks.len();
        writer.write(data, false).await.unwrap();
        if log.lock().unwrap().blocks[before][0] & 1 == 1 {
            last_plain = Some(index);
        }
    }
    assert!(last_plain.is_none_or(|index| index < 3000));
}
