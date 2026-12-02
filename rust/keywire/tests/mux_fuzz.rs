//! Bounded seed and mutation checks corresponding to the Go mux fuzz targets.
use keywire::mux::{
    Config, Frame, RecordFrames, RecordTransport, Session, decode_frame, encode_frame,
};
use std::{io, sync::Arc};
use tokio::{
    sync::{Mutex, mpsc},
    time::{Duration, timeout},
};

fn seeds() -> Vec<Vec<u8>> {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/mux/frames.json")).unwrap();
    ["valid", "malformed"]
        .into_iter()
        .flat_map(|group| {
            data[group]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| hex::decode(item["hex"].as_str().unwrap()).unwrap())
        })
        .collect()
}

fn check_canonical(input: &[u8]) {
    let mut rest = input;
    let mut encoded = Vec::with_capacity(input.len());
    while !rest.is_empty() {
        let Ok((frame, next)) = decode_frame(rest) else {
            return;
        };
        assert!(next.len() < rest.len());
        encoded.extend(encode_frame(&frame).unwrap());
        rest = next;
    }
    assert_eq!(encoded, input);
}

#[test]
fn frame_seed_mutations_are_canonical_or_refused() {
    for seed in seeds() {
        check_canonical(&seed);
        for index in 0..seed.len() {
            for bit in 0..8 {
                let mut mutated = seed.clone();
                mutated[index] ^= 1 << bit;
                check_canonical(&mutated);
            }
        }
    }
}

#[derive(Debug)]
struct Records {
    send: mpsc::Sender<Vec<u8>>,
    receive: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl RecordTransport for Records {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        self.send
            .send(record.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let record = self
            .receive
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if record.len() > buffer.len() {
            return Err(io::Error::other("oversized"));
        }
        buffer[..record.len()].copy_from_slice(&record);
        Ok(record.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn session_seed_records_answer_or_close() {
    let mut cases: Vec<Vec<Vec<u8>>> = seeds().into_iter().map(|seed| vec![seed]).collect();
    cases.push(vec![
        encode_frame(&Frame::Open { stream: 2 }).unwrap(),
        encode_frame(&Frame::Data {
            stream: 2,
            data: b"hello",
        })
        .unwrap(),
        encode_frame(&Frame::Close { stream: 2 }).unwrap(),
        encode_frame(&Frame::Window {
            stream: 0,
            increment: 1024,
        })
        .unwrap(),
    ]);
    for records in cases {
        let (output, mut sent) = mpsc::channel(4);
        let (incoming, receive) = mpsc::channel(4);
        let session = Session::new(
            Arc::new(Records {
                send: output,
                receive: Mutex::new(receive),
            }),
            Config {
                max_streams: 8,
                accept_backlog: 2,
                ..Config::default()
            },
        )
        .unwrap();
        let mut closed = false;
        for record in records {
            tokio::select! {
                result = incoming.send(record) => { if result.is_err() { closed = true; break; } }
                _ = session.closed() => { closed = true; break; }
            }
        }
        if closed {
            continue;
        }
        tokio::select! {
            result = incoming.send(encode_frame(&Frame::Ping(*b"fuzz end")).unwrap()) => { if result.is_err() { continue; } }
            _ = session.closed() => continue,
        }
        timeout(Duration::from_secs(2), async {
            loop {
                tokio::select! {
                    _ = session.closed() => break,
                    record = sent.recv() => {
                        let Some(record) = record else { break; };
                        if RecordFrames::new(&record).unwrap().any(|frame| matches!(frame.unwrap(), Frame::Pong(payload) if payload == *b"fuzz end")) { break; }
                    }
                }
            }
        }).await.unwrap();
        session.close();
    }
}
