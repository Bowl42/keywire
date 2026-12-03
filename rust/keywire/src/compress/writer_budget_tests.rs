//! Budget accounting remains exact while writers exchange encoders and contexts.
use super::Writer;
use crate::compress::{Budget, CONTEXT_BYTES, ENCODER_BYTES, Reader};
use std::time::Duration;

#[tokio::test]
async fn every_live_writer_is_counted_during_encoder_eviction() {
    let budget = Budget::with_idle(2 * ENCODER_BYTES + 3 * CONTEXT_BYTES, Duration::ZERO);
    let mut writers: Vec<_> = (0..8)
        .map(|_| Writer::new_bounded(Vec::new(), budget.clone()))
        .collect();
    let mut expected = vec![Vec::new(); writers.len()];
    let mut random = 0x938a_12bdu32;
    for sequence in 0..2000 {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        let index = if random & 3 == 0 {
            random as usize % 8
        } else {
            random as usize % 3
        };
        let payload = format!("record {sequence} from {index} repeated content repeated content")
            .into_bytes();
        writers[index].write_block(&payload).await.unwrap();
        expected[index].extend_from_slice(&payload);
        let mut counted = 0;
        for writer in &writers {
            let state = writer.state.lock().unwrap();
            if state.encoder.is_some() {
                assert!(state.encoder_lease.is_some());
                counted += ENCODER_BYTES;
            } else if !state.context.is_empty() {
                assert!(state.encoder_lease.is_none());
                assert!(state.context_lease.is_some());
                counted += CONTEXT_BYTES;
            } else {
                assert!(state.encoder_lease.is_none());
                assert!(state.context_lease.is_none());
            }
        }
        assert_eq!(budget.used(), counted);
        assert!(counted <= budget.limit());
    }
    for (writer, wanted) in writers.into_iter().zip(expected) {
        let wire = writer.into_inner();
        let mut reader = Reader::new(wire.as_slice());
        let mut actual = Vec::new();
        while let Some(block) = reader.read_block().await.unwrap() {
            actual.extend(block);
        }
        assert_eq!(actual, wanted);
    }
    assert_eq!(budget.used(), 0);
    let budget = Budget::new(ENCODER_BYTES - 1);
    let mut writer = Writer::new_bounded(Vec::new(), budget);
    writer.write_block(&vec![b'a'; 400]).await.unwrap();
    assert_eq!(writer.into_inner()[0] & 1, 1);
}

#[tokio::test]
async fn one_encoder_is_handed_between_streams_and_a_small_budget_uses_plain_blocks() {
    let limit = ENCODER_BYTES + 2 * CONTEXT_BYTES;
    let budget = Budget::with_idle(limit, Duration::ZERO);
    let mut writers: Vec<_> = (0..3)
        .map(|_| Writer::new_bounded(Vec::new(), budget.clone()))
        .collect();
    let data = b"abcdefgh".repeat(64);
    for _ in 0..3 {
        for writer in &mut writers {
            let offset = writer.sink.len();
            writer.write_block(&data).await.unwrap();
            assert_eq!(writer.sink[offset] & 1, 0);
            assert!(budget.used() <= limit);
        }
    }
    drop(writers);
    assert_eq!(budget.used(), 0);
    let small = Budget::new(1);
    let mut writer = Writer::new_bounded(Vec::new(), small.clone());
    writer.write_block(&data).await.unwrap();
    assert_eq!(writer.sink[0] & 1, 1);
    assert_eq!(small.used(), 0);
}
