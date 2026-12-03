use keywire::compress::{Decoder, Encoder, MAX_BLOCK, Reader, WINDOW, Writer, encode_plain};
use tokio::io::AsyncWriteExt;

#[test]
fn deflater_fuzz_seed_round_trips_both_block_modes() {
    let input = b"hello hello hello";
    for fast_first in [false, true] {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new();
        let mut decoded = Vec::with_capacity(input.len());
        for (block, fast) in [(&input[..3], fast_first), (&input[3..], !fast_first)] {
            let wire = if fast {
                encoder.encode_block_fast(block)
            } else {
                encoder.encode_block(block)
            }
            .unwrap();
            let (result, consumed) = decoder.decode_block(&wire).unwrap();
            assert_eq!(consumed, wire.len());
            decoded.extend(result);
        }
        assert_eq!(decoded, input);
    }
}

#[tokio::test]
async fn stream_round_trip_and_plain_context() {
    let (sink, source) = tokio::io::duplex(1024);
    let task = tokio::spawn(async move {
        let mut writer = Writer::new(sink);
        writer
            .write_block(b"repeated words repeated words")
            .await
            .unwrap();
        writer.set_compression(false);
        writer.write_block(b"private bytes").await.unwrap();
        writer.set_compression(true);
        writer
            .write_block(b"repeated words repeated words")
            .await
            .unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut reader = Reader::new(source);
    for expected in [
        b"repeated words repeated words".as_slice(),
        b"private bytes",
        b"repeated words repeated words",
    ] {
        assert_eq!(reader.read_block().await.unwrap().unwrap(), expected);
    }
    assert!(reader.read_block().await.unwrap().is_none());
    task.await.unwrap();
}

#[tokio::test]
async fn reader_refuses_truncation_and_invalid_lengths() {
    for wire in [&[0x80][..], &[5, 1][..], &[2, 0][..], &[0x82, 0][..]] {
        let (mut sink, source) = tokio::io::duplex(32);
        sink.write_all(wire).await.unwrap();
        sink.shutdown().await.unwrap();
        let mut reader = Reader::new(source);
        assert!(reader.read_block().await.is_err());
        assert!(reader.read_block().await.is_err());
    }
}

#[test]
fn encoder_round_trips_and_dictionary_reset() {
    let mut encoder = Encoder::new();
    let mut decoder = Decoder::new();
    let mut history = Vec::new();
    for i in 0..40 {
        let size = [1, 3, 257, 4096, WINDOW, MAX_BLOCK][i % 6];
        let data: Vec<u8> = (0..size)
            .map(|n| {
                if i % 3 == 0 {
                    (n % 7) as u8
                } else {
                    ((n * 37 + i * 13) % 256) as u8
                }
            })
            .collect();
        if i % 7 == 0 {
            encoder.reset(&history);
        }
        let block = if i % 2 == 0 {
            encoder.encode_block(&data)
        } else {
            encoder.encode_block_fast(&data)
        }
        .unwrap();
        let (out, n) = decoder.decode_block(&block).unwrap();
        assert_eq!(n, block.len());
        assert_eq!(out, data);
        history.extend_from_slice(&data);
    }
    assert!(encoder.encode_block(&[]).is_err());
    assert!(encode_plain(&vec![0; MAX_BLOCK + 1]).is_err());
}

#[tokio::test]
async fn queue_drain_deadline_preserves_queued_data() {
    use keywire::compress::{QueueError, StreamQueue as Queue};
    use tokio::time::{Duration, Instant};
    let (sink, source) = tokio::io::duplex(1);
    let mut queue = Queue::new(Writer::new(sink), || {});
    let data = vec![b'x'; 4096];
    assert_eq!(queue.write(&data).await.unwrap(), data.len());
    queue.set_deadline(Some(Instant::now() + Duration::from_millis(10)));
    assert!(matches!(
        queue.drain().await,
        Err(QueueError::Deadline { .. })
    ));
    let reader = tokio::spawn(async move {
        let mut reader = Reader::new(source);
        reader.read_block().await.unwrap().unwrap()
    });
    queue.set_deadline(None);
    queue.drain().await.unwrap();
    queue.close_write().await.unwrap();
    assert_eq!(reader.await.unwrap(), data);
    assert!(matches!(
        queue.write(b"later").await,
        Err(QueueError::Closed)
    ));
}

#[test]
fn features_and_stream_encoding() {
    use keywire::compress::negotiation::{
        Encoding, FEATURE_STREAM_ENCODING, Mode, choose_encoding, has_encoding_byte, negotiated,
    };
    assert_eq!(negotiated(0x83, 0x42), 2);
    for service in 0..=255 {
        assert!(!has_encoding_byte(0, service));
        assert_eq!(
            has_encoding_byte(FEATURE_STREAM_ENCODING, service),
            service == 0 || service >= 16
        );
    }
    assert_eq!(
        choose_encoding(1, 0, true, Mode::Auto, false),
        Some(Encoding::Deflate)
    );
    assert_eq!(
        choose_encoding(1, 0, true, Mode::Auto, true),
        Some(Encoding::Plain)
    );
    assert_eq!(
        choose_encoding(1, 0, true, Mode::Force, true),
        Some(Encoding::Deflate)
    );
    assert_eq!(
        choose_encoding(1, 0, true, Mode::Off, false),
        Some(Encoding::Plain)
    );
    assert_eq!(choose_encoding(1, 1, true, Mode::Force, false), None);
    assert_eq!(Encoding::try_from(0), Ok(Encoding::Plain));
    assert_eq!(Encoding::try_from(1), Ok(Encoding::Deflate));
    for n in 2..=255 {
        assert!(Encoding::try_from(n).is_err());
    }
}

#[tokio::test]
async fn queue_coalesces_and_keeps_modes_apart() {
    use keywire::compress::StreamQueue as Queue;
    let (sink, source) = tokio::io::duplex(1024);
    let mut q = Queue::new(Writer::new(sink), || {});
    q.write(b"one ").await.unwrap();
    q.write(b"two ").await.unwrap();
    q.set_compression(false);
    let reader = tokio::spawn(async move {
        let mut r = Reader::new(source);
        let mut all = Vec::new();
        while let Some(data) = r.read_block().await.unwrap() {
            all.extend(data);
        }
        all
    });
    q.write(b"secret ").await.unwrap();
    q.set_compression(true);
    q.write(b"three").await.unwrap();
    q.close_write().await.unwrap();
    q.flush().await.unwrap();
    assert_eq!(reader.await.unwrap(), b"one two secret three");
}

#[tokio::test]
async fn queue_reports_write_errors() {
    use keywire::compress::{QueueError, StreamQueue as Queue};
    let (sink, source) = tokio::io::duplex(8);
    drop(source);
    let mut q = Queue::new(Writer::new(sink), || {});
    q.write(b"some data").await.unwrap();
    assert!(matches!(q.flush().await, Err(QueueError::Writer(_))));
    assert!(matches!(q.write(b"more").await, Err(QueueError::Writer(_))));
}

#[tokio::test]
async fn budget_refuses_decoder_and_writer_falls_back_to_plain() {
    use keywire::compress::{Budget, CONTEXT_BYTES, DECODE_BLOCK_BYTES, ReadError};
    let budget = Budget::new(0);
    let (sink, source) = tokio::io::duplex(128);
    let mut writer = Writer::new_bounded(sink, budget.clone());
    writer.write_block(b"the fallback is plain").await.unwrap();
    writer.shutdown().await.unwrap();
    let mut reader = Reader::new_bounded(source, budget.clone());
    assert_eq!(
        reader.read_block().await.unwrap().unwrap(),
        b"the fallback is plain"
    );
    assert!(reader.read_block().await.unwrap().is_none());
    assert_eq!(budget.used(), 0);
    let block = Encoder::new().encode_block(b"compressed").unwrap();
    let (mut sink, source) = tokio::io::duplex(128);
    sink.write_all(&block).await.unwrap();
    sink.shutdown().await.unwrap();
    let mut reader = Reader::new_bounded(source, budget.clone());
    assert!(matches!(reader.read_block().await, Err(ReadError::Memory)));
    assert!(matches!(reader.read_block().await, Err(ReadError::Memory)));
    assert_eq!(budget.used(), 0);

    let budget = Budget::new(CONTEXT_BYTES + DECODE_BLOCK_BYTES);
    let (mut sink, source) = tokio::io::duplex(128);
    sink.write_all(&block).await.unwrap();
    sink.shutdown().await.unwrap();
    let mut reader = Reader::new_bounded(source, budget.clone());
    assert_eq!(reader.read_block().await.unwrap().unwrap(), b"compressed");
    assert_eq!(budget.used(), CONTEXT_BYTES);
    assert!(reader.read_block().await.unwrap().is_none());
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn reader_streams_plain_and_reports_truncation() {
    use keywire::compress::ReadError;
    let (mut sink, source) = tokio::io::duplex(16);
    sink.write_all(&[11, b'h', b'e']).await.unwrap();
    sink.shutdown().await.unwrap();
    let mut reader = Reader::new(source);
    let mut buf = [0; 8];
    assert_eq!(reader.read(&mut buf).await.unwrap(), 2);
    assert_eq!(&buf[..2], b"he");
    assert!(matches!(
        reader.read(&mut buf).await,
        Err(ReadError::Corrupt(_))
    ));
    assert!(matches!(
        reader.read(&mut buf).await,
        Err(ReadError::Corrupt(_))
    ));
}

#[tokio::test]
async fn reader_buffer_and_idle_end() {
    let block = Encoder::new().encode_block(b"abcdefgh").unwrap();
    let (mut sink, source) = tokio::io::duplex(128);
    sink.write_all(&block).await.unwrap();
    let mut reader = Reader::new(source);
    let mut first = [0; 3];
    assert_eq!(reader.read(&mut first).await.unwrap(), 3);
    assert_eq!(&first, b"abc");
    assert_eq!(reader.buffered(), 5);
    assert!(reader.end_if_idle());
    assert_eq!(reader.read_block().await.unwrap().unwrap(), b"defgh");
    assert!(reader.read_block().await.unwrap().is_none());
    reader.close();
    assert!(matches!(
        reader.read(&mut first).await,
        Err(keywire::compress::ReadError::Closed)
    ));
}

#[tokio::test]
async fn bounded_reader_releases_after_truncated_body() {
    use keywire::compress::{Budget, CONTEXT_BYTES, DECODE_BLOCK_BYTES, ReadError};
    let budget = Budget::new(CONTEXT_BYTES + DECODE_BLOCK_BYTES);
    let block = Encoder::new().encode_block(b"hello compression").unwrap();
    let truncated = &block[..block.len() - 1];
    let mut reader = Reader::new_bounded(truncated, budget.clone());
    assert!(matches!(
        reader.read_block().await,
        Err(ReadError::Corrupt(_))
    ));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn bounded_writer_releases_encoder_after_shutdown() {
    use keywire::compress::{Budget, ENCODER_BYTES};
    let budget = Budget::new(ENCODER_BYTES);
    let sink = tokio::io::sink();
    let mut writer = Writer::new_bounded(sink, budget.clone());
    writer.write_block(b"compress this").await.unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES);
    writer.shutdown().await.unwrap();
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn budget_handoffs_keep_context_and_decode() {
    use keywire::compress::{Budget, CONTEXT_BYTES, ENCODER_BYTES};
    use std::time::Duration;
    let budget = Budget::with_idle(ENCODER_BYTES + CONTEXT_BYTES, Duration::ZERO);
    let mut first = Writer::new_bounded(Vec::new(), budget.clone());
    let mut second = Writer::new_bounded(Vec::new(), budget.clone());
    let data = b"a repeated phrase a repeated phrase";
    first.write_block(data).await.unwrap();
    second.write_block(data).await.unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES + CONTEXT_BYTES);
    first.write_block(data).await.unwrap();
    assert!(budget.used() <= budget.limit());
    let wire = first.into_inner();
    let mut reader = Reader::new(wire.as_slice());
    assert_eq!(reader.read_block().await.unwrap().unwrap(), data);
    assert_eq!(reader.read_block().await.unwrap().unwrap(), data);
}

#[tokio::test]
async fn idle_encoder_returns_to_context_and_is_reused() {
    use keywire::compress::{Budget, CONTEXT_BYTES, ENCODER_BYTES};
    use std::time::Duration;
    let budget = Budget::with_idle(ENCODER_BYTES, Duration::from_millis(10));
    let mut writer = Writer::new_bounded(Vec::new(), budget.clone());
    writer
        .write_block(b"repeated string repeated string")
        .await
        .unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(budget.used(), CONTEXT_BYTES);
    writer
        .write_block(b"repeated string repeated string")
        .await
        .unwrap();
    assert_eq!(budget.used(), ENCODER_BYTES);
    let wire = writer.into_inner();
    assert_eq!(budget.used(), 0);
    let mut reader = Reader::new(wire.as_slice());
    assert_eq!(
        reader.read_block().await.unwrap().unwrap(),
        b"repeated string repeated string"
    );
    assert_eq!(
        reader.read_block().await.unwrap().unwrap(),
        b"repeated string repeated string"
    );
}

#[tokio::test]
async fn writer_skips_incompressible_data_and_probes_again() {
    let mut x = 0x12345678u32;
    let mut random = vec![0; 16384];
    for byte in &mut random {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *byte = x as u8;
    }
    let mut writer = Writer::new(Vec::new());
    writer.write_block(&random).await.unwrap();
    writer.write_block(&vec![b'x'; 32768]).await.unwrap();
    writer.write_block(&vec![b'x'; 32768]).await.unwrap();
    writer.write_block(b"probe").await.unwrap();
    let wire = writer.into_inner();
    let mut pos = 0;
    let mut flags = Vec::new();
    let mut decoder = Decoder::new();
    for _ in 0..4 {
        let head = wire[pos];
        flags.push(head & 1);
        let (_, n) = decoder.decode_block(&wire[pos..]).unwrap();
        pos += n;
    }
    assert_eq!(flags, [0, 1, 1, 0]);
}

#[tokio::test]
async fn queue_write_deadline_preserves_accepted_prefix() {
    use keywire::compress::{QueueError, StreamQueue as Queue};
    use tokio::time::{Duration, Instant};
    let (sink, source) = tokio::io::duplex(1);
    let mut queue = Queue::new(Writer::new(sink), || {});
    let data = vec![42; MAX_BLOCK * 3];
    queue.set_deadline(Some(Instant::now() + Duration::from_millis(10)));
    let accepted = match queue.write(&data).await {
        Err(QueueError::Deadline { written }) => written,
        other => panic!("unexpected result: {other:?}"),
    };
    assert!((MAX_BLOCK..MAX_BLOCK * 3).contains(&accepted));
    let receive = tokio::spawn(async move {
        let mut reader = Reader::new(source);
        let mut received = Vec::new();
        while let Some(bytes) = reader.read_block().await.unwrap() {
            received.extend(bytes);
        }
        received
    });
    queue.set_deadline(None);
    queue.drain().await.unwrap();
    queue.close_write().await.unwrap();
    assert_eq!(receive.await.unwrap(), data[..accepted]);
}

#[tokio::test]
async fn reader_accounts_only_context_and_unread_output_after_decode() {
    use keywire::compress::{Budget, CONTEXT_BYTES, DECODE_BLOCK_BYTES, OUT_BYTES};
    let budget = Budget::new(CONTEXT_BYTES + DECODE_BLOCK_BYTES);
    let block = Encoder::new().encode_block(b"buffered output").unwrap();
    let mut reader = Reader::new_bounded(block.as_slice(), budget.clone());
    let mut byte = [0];
    assert_eq!(reader.read(&mut byte).await.unwrap(), 1);
    assert_eq!(budget.used(), CONTEXT_BYTES + OUT_BYTES);
    assert!(reader.end_if_idle());
    assert_eq!(budget.used(), OUT_BYTES);
    let mut buf = [0; 32];
    assert_eq!(reader.read(&mut buf).await.unwrap(), 14);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn many_writers_stay_within_budget_and_keep_their_streams_decodable() {
    use keywire::compress::{Budget, CONTEXT_BYTES, ENCODER_BYTES};
    use std::time::Duration;
    let budget = Budget::with_idle(2 * ENCODER_BYTES + 3 * CONTEXT_BYTES, Duration::ZERO);
    let mut writers: Vec<_> = (0..8)
        .map(|_| Writer::new_bounded(Vec::new(), budget.clone()))
        .collect();
    let mut expected = vec![Vec::new(); 8];
    let mut random = 0x9e3779b9u32;
    for seq in 0..500 {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        let i = (random as usize) % 8;
        let data = format!(
            "record {seq} category {} repeated words repeated words",
            i % 3
        )
        .into_bytes();
        writers[i].write_block(&data).await.unwrap();
        expected[i].extend_from_slice(&data);
        assert!(budget.used() <= budget.limit());
    }
    for (writer, want) in writers.into_iter().zip(expected) {
        let wire = writer.into_inner();
        let mut reader = Reader::new(wire.as_slice());
        let mut actual = Vec::new();
        while let Some(block) = reader.read_block().await.unwrap() {
            actual.extend_from_slice(&block);
        }
        assert_eq!(actual, want);
    }
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn handing_off_encoders_preserves_compression_ratio() {
    use keywire::compress::{Budget, CONTEXT_BYTES, ENCODER_BYTES};
    use std::time::Duration;
    let budget = Budget::with_idle(ENCODER_BYTES + 2 * CONTEXT_BYTES, Duration::ZERO);
    let mut kept = Writer::new(Vec::new());
    let mut swapped = Writer::new_bounded(Vec::new(), budget.clone());
    let mut other = Writer::new_bounded(Vec::new(), budget);
    let mut expected = Vec::new();
    for seq in 0..350 {
        let msg = format!(
            "{{\"sequence\":{seq},\"kind\":\"record\",\"payload\":\"repeated common data repeated common data\"}}"
        );
        expected.extend_from_slice(msg.as_bytes());
        kept.write_block(msg.as_bytes()).await.unwrap();
        swapped.write_block(msg.as_bytes()).await.unwrap();
        other.write_block(msg.as_bytes()).await.unwrap();
    }
    let kept = kept.into_inner();
    let swapped = swapped.into_inner();
    assert!(
        swapped.len() <= kept.len() * 101 / 100,
        "{} vs {}",
        swapped.len(),
        kept.len()
    );
    let mut reader = Reader::new(swapped.as_slice());
    let mut actual = Vec::new();
    while let Some(block) = reader.read_block().await.unwrap() {
        actual.extend_from_slice(&block);
    }
    assert_eq!(actual, expected);
}

#[test]
fn handshake_feature_reply_rules() {
    use keywire::compress::negotiation::{
        accept_reply_features, responder_features, validate_ik_reply_payload,
    };
    assert_eq!(responder_features(3, 0), 0);
    assert_eq!(responder_features(3, 8), 3);
    assert_eq!(accept_reply_features(0, 0), Ok(0));
    assert!(accept_reply_features(0, 1).is_err());
    assert_eq!(accept_reply_features(3, 6), Ok(2));
    assert!(validate_ik_reply_payload(0, &[]).is_ok());
    assert!(validate_ik_reply_payload(0, &[1]).is_err());
    assert!(validate_ik_reply_payload(1, &[1]).is_ok());
}

#[tokio::test]
async fn varint_boundary_distinguishes_truncation_from_long_form() {
    use keywire::compress::{Error, ReadError};
    let mut truncated = Reader::new(&[0x80, 0x80, 0x80][..]);
    assert!(matches!(
        truncated.read_block().await,
        Err(ReadError::Corrupt(Error::Corrupt("truncated uvarint")))
    ));
    let mut long = Reader::new(&[0x80, 0x80, 0x80, 0][..]);
    assert!(matches!(
        long.read_block().await,
        Err(ReadError::Corrupt(Error::Corrupt("uvarint long")))
    ));
}

#[derive(Debug)]
struct InterruptedSource {
    data: Vec<u8>,
    pos: usize,
    fail_at: usize,
    failed: bool,
}
impl tokio::io::AsyncRead for InterruptedSource {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.failed && self.pos == self.fail_at {
            self.failed = true;
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "temporary",
            )));
        }
        let end = if self.failed {
            self.data.len()
        } else {
            self.fail_at.min(self.data.len())
        };
        let n = (end - self.pos).min(buf.remaining());
        buf.put_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        std::task::Poll::Ready(Ok(()))
    }
}
#[tokio::test]
async fn reader_resumes_after_temporary_source_errors_at_every_byte() {
    use keywire::compress::ReadError;
    let mut encoder = Encoder::new();
    let mut wire = encoder.encode_block(b"compressed first").unwrap();
    wire.extend(encode_plain(b"plain middle").unwrap());
    wire.extend(encoder.encode_block(b"compressed first again").unwrap());
    let expected = b"compressed firstplain middlecompressed first again";
    for fail_at in 0..wire.len() {
        let source = InterruptedSource {
            data: wire.clone(),
            pos: 0,
            fail_at,
            failed: false,
        };
        let mut reader = Reader::new(source);
        let mut output = Vec::new();
        let mut chunk = [0; 7];
        let mut errors = 0;
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => output.extend_from_slice(&chunk[..n]),
                Err(ReadError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => errors += 1,
                Err(e) => panic!("offset {fail_at}: {e}"),
            }
        }
        assert_eq!(errors, 1, "offset {fail_at}");
        assert_eq!(output, expected, "offset {fail_at}");
    }
}

#[test]
fn inflation_stops_when_output_exceeds_claimed_size() {
    let block = Encoder::new().encode_block(&vec![b'a'; MAX_BLOCK]).unwrap();
    fn varint(data: &[u8], pos: &mut usize) -> usize {
        let mut value = 0;
        let mut shift = 0;
        loop {
            let b = data[*pos];
            *pos += 1;
            value |= usize::from(b & 127) << shift;
            if b < 128 {
                return value;
            }
            shift += 7;
        }
    }
    fn put(out: &mut Vec<u8>, mut value: usize) {
        while value >= 128 {
            out.push((value as u8) | 128);
            value >>= 7;
        }
        out.push(value as u8);
    }
    let mut pos = 0;
    assert_eq!(varint(&block, &mut pos), MAX_BLOCK * 2);
    let len = varint(&block, &mut pos);
    assert!(len < 1000);
    let mut forged = Vec::new();
    put(&mut forged, 2000);
    put(&mut forged, len);
    forged.extend_from_slice(&block[pos..]);
    assert!(Decoder::new().decode_block(&forged).is_err());
    assert_eq!(
        Decoder::new().decode_block(&block).unwrap().0.len(),
        MAX_BLOCK
    );
}

#[test]
fn malformed_bodies_are_bounded_and_do_not_panic() {
    fn put(out: &mut Vec<u8>, mut value: usize) {
        while value >= 128 {
            out.push((value as u8) | 128);
            value >>= 7;
        }
        out.push(value as u8);
    }
    let mut x = 0x31415926u32;
    for _ in 0..5000 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let size = 1 + (x as usize % 512);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let length = 1 + (x as usize % 256);
        let mut wire = Vec::with_capacity(length + 6);
        put(&mut wire, size * 2);
        put(&mut wire, length);
        for _ in 0..length {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            wire.push(x as u8);
        }
        if let Ok((decoded, consumed)) = Decoder::new().decode_block(&wire) {
            assert_eq!(decoded.len(), size);
            assert_eq!(consumed, wire.len());
        }
    }
}

#[tokio::test]
async fn closing_reader_mid_body_releases_every_reservation() {
    use keywire::compress::{Budget, CONTEXT_BYTES, DECODE_BLOCK_BYTES, ReadError};
    use tokio::time::{Duration, timeout};
    let block = Encoder::new()
        .encode_block(b"some compressed content")
        .unwrap();
    let mut offset = 0;
    for _ in 0..2 {
        loop {
            let byte = block[offset];
            offset += 1;
            if byte < 128 {
                break;
            }
        }
    }
    let budget = Budget::new(CONTEXT_BYTES + DECODE_BLOCK_BYTES);
    let (mut sink, source) = tokio::io::duplex(128);
    sink.write_all(&block[..offset + 1]).await.unwrap();
    let mut reader = Reader::new_bounded(source, budget.clone());
    assert!(
        timeout(Duration::from_millis(5), reader.read_block())
            .await
            .is_err()
    );
    assert_eq!(budget.used(), CONTEXT_BYTES + DECODE_BLOCK_BYTES);
    reader.close();
    assert_eq!(budget.used(), 0);
    sink.write_all(&block[offset + 1..]).await.unwrap();
    for _ in 0..2 {
        assert!(matches!(reader.read_block().await, Err(ReadError::Closed)));
    }
}

#[tokio::test]
async fn cancelled_block_read_resumes_through_both_apis() {
    use tokio::time::{Duration, timeout};
    for wire in [
        encode_plain(b"abcdefgh").unwrap(),
        Encoder::new().encode_block(b"abcdefgh").unwrap(),
    ] {
        let split = if wire[0] & 1 == 1 { 4 } else { wire.len() - 1 };
        let (mut sink, source) = tokio::io::duplex(128);
        sink.write_all(&wire[..split]).await.unwrap();
        let mut reader = Reader::new(source);
        assert!(
            timeout(Duration::from_millis(5), reader.read_block())
                .await
                .is_err()
        );
        sink.write_all(&wire[split..]).await.unwrap();
        sink.shutdown().await.unwrap();
        let mut first = [0; 2];
        let n = reader.read(&mut first).await.unwrap();
        let mut all = first[..n].to_vec();
        while let Some(block) = reader.read_block().await.unwrap() {
            all.extend(block);
        }
        assert_eq!(all, b"abcdefgh");
    }
}

#[tokio::test]
async fn queue_close_and_drop_release_a_blocked_sink() {
    use keywire::compress::StreamQueue as Queue;
    use std::{
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };
    use tokio::io::AsyncWrite;
    #[derive(Debug)]
    struct Blocked {
        _marker: Arc<()>,
    }
    impl AsyncWrite for Blocked {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }
    for close in [true, false] {
        let marker = Arc::new(());
        let weak = Arc::downgrade(&marker);
        let resets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reset_count = Arc::clone(&resets);
        let mut queue = Queue::new(Writer::new(Blocked { _marker: marker }), move || {
            reset_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        queue.write(b"blocked block").await.unwrap();
        tokio::task::yield_now().await;
        if close {
            queue.close();
        } else {
            drop(queue);
        }
        assert_eq!(resets.load(std::sync::atomic::Ordering::SeqCst), 1);
        tokio::time::timeout(std::time::Duration::from_millis(100), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("blocked worker retained its sink");
    }
}

#[tokio::test]
async fn aborting_mux_queue_resets_stream_after_partial_block() {
    use keywire::{
        compress::StreamQueue,
        mux::{Config, RecordTransport, ResetError, Session},
    };
    use std::{io, sync::Arc};
    use tokio::{
        io::AsyncReadExt,
        sync::{Mutex, mpsc},
        time::{Duration, timeout},
    };
    #[derive(Debug)]
    struct Records {
        tx: mpsc::Sender<Vec<u8>>,
        rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    }
    impl RecordTransport for Records {
        async fn send_record(&self, data: &[u8]) -> io::Result<()> {
            self.tx
                .send(data.to_vec())
                .await
                .map_err(|_| io::Error::other("closed"))
        }
        async fn receive_record(&self, data: &mut [u8]) -> io::Result<usize> {
            let record = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| io::Error::other("closed"))?;
            if record.len() > data.len() {
                return Err(io::Error::other("record too large"));
            }
            data[..record.len()].copy_from_slice(&record);
            Ok(record.len())
        }
        async fn close(&self) -> io::Result<()> {
            Ok(())
        }
    }
    for explicit in [true, false] {
        let (a_tx, b_rx) = mpsc::channel(8);
        let (b_tx, a_rx) = mpsc::channel(8);
        let a = Session::new(
            Arc::new(Records {
                tx: a_tx,
                rx: Mutex::new(a_rx),
            }),
            Config {
                dialer: true,
                service_timeout: Duration::ZERO,
                max_stream_buffer: 32,
                ..Config::default()
            },
        )
        .unwrap();
        let b = Session::new(
            Arc::new(Records {
                tx: b_tx,
                rx: Mutex::new(b_rx),
            }),
            Config {
                service_timeout: Duration::ZERO,
                ..Config::default()
            },
        )
        .unwrap();
        let stream = a.open_stream().unwrap();
        let mut local = stream.clone();
        let mut queue = StreamQueue::new_mux(stream, None);
        let mut peer = b.accept_stream().await.unwrap();
        queue.set_compression(false);
        queue.write(&vec![42; MAX_BLOCK]).await.unwrap();
        let mut byte = [0];
        timeout(Duration::from_secs(2), peer.read_exact(&mut byte))
            .await
            .unwrap()
            .unwrap();
        if explicit {
            queue.close();
        } else {
            drop(queue);
        }
        assert!(local.write_all(b"later").await.is_err());
        let error = timeout(Duration::from_secs(2), async {
            let mut bytes = [0; 512];
            loop {
                match peer.read(&mut bytes).await {
                    Err(e) => break e,
                    Ok(0) => panic!("stream ended without reset"),
                    Ok(_) => {}
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(
            error.get_ref().and_then(|e| e.downcast_ref::<ResetError>()),
            Some(&ResetError {
                code: 0,
                remote: true
            })
        );
        a.close();
        b.close();
    }
}

#[tokio::test]
async fn graceful_queue_shutdown_does_not_abort_stream() {
    use keywire::compress::StreamQueue;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (sink, source) = tokio::io::duplex(128);
    let resets = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&resets);
    let mut queue = StreamQueue::new(Writer::new(sink), move || {
        count.fetch_add(1, Ordering::SeqCst);
    });
    queue.write(b"complete").await.unwrap();
    queue.close_write().await.unwrap();
    queue.flush().await.unwrap();
    drop(queue);
    assert_eq!(resets.load(Ordering::SeqCst), 0);
    let mut reader = Reader::new(source);
    assert_eq!(reader.read_block().await.unwrap().unwrap(), b"complete");
    assert!(reader.read_block().await.unwrap().is_none());
}

#[test]
fn mixed_deflater_blocks_round_trip_with_independent_inflater() {
    use flate2::{Decompress, FlushDecompress};
    fn varint(bytes: &[u8], at: &mut usize) -> usize {
        let mut value = 0;
        let mut shift = 0;
        loop {
            let byte = bytes[*at];
            *at += 1;
            value |= usize::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return value;
            }
            shift += 7;
        }
    }
    let mut random = 0x12345678u32;
    let mut next = || {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        random
    };
    for round in 0..30 {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new();
        let mut reference = Decompress::new(false);
        let count = 1 + next() as usize % 40;
        for block in 0..count {
            let size = match next() % 5 {
                0 => 1 + next() as usize % 20,
                1 => 1 + next() as usize % 3000,
                _ => 1 + next() as usize % MAX_BLOCK,
            };
            let kind = next() % 3;
            let fill = next() as u8;
            let data: Vec<u8> = (0..size)
                .map(|i| match kind {
                    0 => fill,
                    1 => b"shared repeated words "[i % 22],
                    _ => next() as u8,
                })
                .collect();
            let wire = if next() & 1 == 0 {
                encoder.encode_block(&data)
            } else {
                encoder.encode_block_fast(&data)
            }
            .unwrap();
            let (decoded, consumed) = decoder.decode_block(&wire).unwrap();
            assert_eq!(consumed, wire.len());
            assert_eq!(decoded, data, "round {round}, block {block}");
            let mut at = 0;
            assert_eq!(varint(&wire, &mut at), size * 2);
            let body_len = varint(&wire, &mut at);
            assert_eq!(wire.len() - at, body_len);
            let mut body = Vec::with_capacity(body_len + 4);
            body.extend_from_slice(&wire[at..]);
            body.extend_from_slice(&[0, 0, 0xff, 0xff]);
            let mut out = vec![0; size + 1];
            let before_in = reference.total_in();
            let before_out = reference.total_out();
            reference
                .decompress(&body, &mut out, FlushDecompress::Sync)
                .unwrap();
            assert_eq!(reference.total_in() - before_in, body.len() as u64);
            assert_eq!(reference.total_out() - before_out, size as u64);
            assert_eq!(
                &out[..size],
                data,
                "reference: round {round}, block {block}"
            );
        }
    }
}

#[tokio::test]
async fn mixed_plain_and_compressed_streams_round_trip_with_small_reads() {
    let mut random = 0x91e10da5u32;
    let mut next = || {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        random
    };
    for round in 0..20 {
        let count = if round == 0 {
            3
        } else {
            1 + next() as usize % 30
        };
        let mut expected = Vec::new();
        let mut writer = Writer::new(Vec::new());
        for _ in 0..count {
            let size = if round == 0 {
                1 + next() as usize % 2000
            } else {
                match next() % 4 {
                    0 => 1 + next() as usize % 20,
                    1 => 1 + next() as usize % 2000,
                    _ => 1 + next() as usize % (2 * MAX_BLOCK),
                }
            };
            let random_data = next() & 1 != 0;
            let data: Vec<u8> = (0..size)
                .map(|i| {
                    if random_data {
                        next() as u8
                    } else {
                        b"repeated words "[i % 15]
                    }
                })
                .collect();
            writer.set_compression(next() % 4 != 0);
            assert_eq!(writer.write(&data).await.unwrap(), data.len());
            expected.extend_from_slice(&data);
        }
        let wire = writer.into_inner();
        let mut reader = Reader::new(wire.as_slice());
        let mut actual = Vec::with_capacity(expected.len());
        let mut chunk = vec![
            0;
            if round == 0 {
                1
            } else {
                1 + next() as usize % 5000
            }
        ];
        loop {
            let len = reader.read(&mut chunk).await.unwrap();
            if len == 0 {
                break;
            }
            actual.extend_from_slice(&chunk[..len]);
        }
        assert_eq!(actual, expected, "round {round}");
    }
}

#[test]
fn ik_reply_feature_negotiation_refuses_unstated_and_malformed_payloads() {
    use keywire::noise::decode_ik_reply;
    assert!(decode_ik_reply(&[0x08, 0x01], 0, false).is_err());
    assert_eq!(
        decode_ik_reply(&[0x08, 0x03], 1, false).unwrap().features,
        3
    );
    assert!(decode_ik_reply(&[0x08, 0x00], 1, false).is_err());
    assert!(decode_ik_reply(&[0x08], 1, false).is_err());
    assert_eq!(
        decode_ik_reply(&[0x20, 0x01], 1, false).unwrap().features,
        0
    );
}
