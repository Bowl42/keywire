//! Interoperability peer utilities.
//!
//! Compression oracles and loopback interoperability servers.

use keywire::compress::{self, Encoder, ReadError, Reader};
use sha2::{Digest, Sha256};
use std::io::{self, BufReader, BufWriter, Read, Write};

const MAX_ORACLE_INPUT: usize = 1 << 20;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn header(input: &mut impl Read) -> io::Result<Option<u32>> {
    let mut bytes = [0; 4];
    match input.read(&mut bytes[..1])? {
        0 => return Ok(None),
        1 => (),
        _ => unreachable!(),
    }
    input.read_exact(&mut bytes[1..])?;
    Ok(Some(u32::from_be_bytes(bytes)))
}

async fn inflate(
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    while let Some(n) = header(input)? {
        let n = n as usize;
        if n > MAX_ORACLE_INPUT {
            return Err("oracle input too long".into());
        }
        let mut wire = vec![0; n];
        input.read_exact(&mut wire)?;
        let mut reader = Reader::new(wire.as_slice());
        let mut hash = Sha256::new();
        let mut len = 0usize;
        let mut buffer = [0; 8192];
        let why = loop {
            match reader.read(&mut buffer).await {
                Ok(0) => break None,
                Ok(n) => {
                    len += n;
                    hash.update(&buffer[..n]);
                }
                Err(ReadError::Corrupt(compress::Error::Corrupt(why))) => break Some(why),
                Err(error) => return Err(error.into()),
            }
        };
        let mut result = serde_json::json!({"refused": why.is_some(), "len": len, "sha256": hex(&hash.finalize())});
        if let Some(why) = why {
            result["why"] = why.into();
        }
        serde_json::to_writer(&mut *output, &result)?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}

fn deflate(
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut encoder = Encoder::new();
    let mut history = Vec::with_capacity(2 * compress::WINDOW + compress::MAX_BLOCK);
    while let Some(mut n) = header(input)? {
        if n & (1 << 31) != 0 {
            encoder.reset(&history);
            n &= !(1 << 31);
        }
        let fast = n & (1 << 30) != 0;
        n &= !(1 << 30);
        if n == 0 || n as usize > compress::MAX_BLOCK {
            return Err("oracle message of 1 to 65536 bytes".into());
        }
        let mut message = vec![0; n as usize];
        input.read_exact(&mut message)?;
        let block = if fast {
            encoder.encode_block_fast(&message)?
        } else {
            encoder.encode_block(&message)?
        };
        history.extend_from_slice(&message);
        if history.len() > 2 * compress::WINDOW {
            history.drain(..history.len() - compress::WINDOW);
        }
        writeln!(output, "{}", hex(&block))?;
        output.flush()?;
    }
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = BufWriter::new(io::stdout().lock());
    let options = match options(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(error) => {
            let mut stderr = io::stderr().lock();
            writeln!(stderr, "{error}")?;
            print_usage(&mut stderr, &std::env::args().next().unwrap_or_default())?;
            std::process::exit(2);
        }
    };
    if options.help {
        print_usage(
            &mut io::stderr().lock(),
            &std::env::args().next().unwrap_or_default(),
        )?;
        Ok(())
    } else if options.deflate_oracle {
        deflate(&mut input, &mut output)
    } else if options.inflate_oracle {
        inflate(&mut input, &mut output).await
    } else {
        serve(options).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oracles_round_trip_and_refuse_truncated_blocks() {
        let mut framed = Vec::new();
        framed.extend_from_slice(&5u32.to_be_bytes());
        framed.extend_from_slice(b"hello");
        let mut encoded = Vec::new();
        deflate(&mut framed.as_slice(), &mut encoded).unwrap();
        let line = std::str::from_utf8(&encoded).unwrap().trim();
        let block = hex::decode(line).unwrap();
        let mut inputs = Vec::new();
        inputs.extend_from_slice(&(block.len() as u32).to_be_bytes());
        inputs.extend_from_slice(&block);
        inputs.extend_from_slice(&1u32.to_be_bytes());
        inputs.push(0x80);
        let mut output = Vec::new();
        inflate(&mut inputs.as_slice(), &mut output).await.unwrap();
        let values: Vec<serde_json::Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(values[0]["len"], 5);
        assert_eq!(values[0]["sha256"], hex(&Sha256::digest(b"hello")));
        assert_eq!(values[0]["refused"], false);
        assert_eq!(values[1]["refused"], true);
        assert_eq!(values[1]["why"], "truncated uvarint");
    }

    #[test]
    fn oracle_reset_and_fast_blocks_match_go() {
        let mut input = Vec::new();
        for (header, data) in [
            (5u32, &b"hello"[..]),
            (0x8000_000a, &b"hellohello"[..]),
            (0x4000_0005, &b"hello"[..]),
        ] {
            input.extend_from_slice(&header.to_be_bytes());
            input.extend_from_slice(data);
        }
        let mut output = Vec::new();
        deflate(&mut input.as_slice(), &mut output).unwrap();
        assert_eq!(
            output,
            b"0a07ca48cdc9c90700\n1405ca80130000\n0a0402130000\n"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn echo_node_admits_client_and_serves_streams() {
        use keywire::{
            identity::{Domain, Keypair, Signer},
            roster::store::GrantKind,
        };
        let now = now_ms().unwrap();
        let signer = Signer::generate().unwrap();
        let owner_key = Keypair::generate().unwrap();
        let client_key = Keypair::generate().unwrap();
        let client_public = client_key.public;
        let id = Domain::default().network_id(&signer.public());
        let owner_roster = roster(id, &[], now).unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::OwnerAdd,
            owner_key.public,
            Some(signer.public()),
            "Echo",
            now,
        )
        .unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::Member,
            client_key.public,
            None,
            "Client",
            now,
        )
        .unwrap();
        let client_roster = roster(id, &owner_roster.snapshot().unwrap().records(), now).unwrap();
        let owner = network(
            owner_key.clone(),
            owner_roster.clone(),
            id,
            None,
            true,
            vec![
                state_extension().unwrap(),
                statement_extension(owner_roster.clone()).unwrap(),
            ],
        )
        .unwrap();
        let client = network(
            client_key,
            client_roster.clone(),
            id,
            None,
            false,
            vec![
                state_extension().unwrap(),
                statement_extension(client_roster.clone()).unwrap(),
            ],
        )
        .unwrap();
        let url = listen(&owner, None, false).await.unwrap();
        let conn = client.dial_endpoint(&url, owner_key.public).await.unwrap();
        let signed = keywire::statement::Statement::sign(
            &signer,
            &id,
            "interop.check",
            b"statement",
            "keywire",
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        let mut invalid = signed.clone();
        *invalid.last_mut().unwrap() ^= 1;
        let mut wrong_version = signed.clone();
        wrong_version[0] = 2;
        for (input, expected) in [
            (signed, format!("ok 2 {}", hex(&owner_key.public))),
            (invalid, "error signature".to_owned()),
            (wrong_version, "error version".to_owned()),
            (vec![0], "error size".to_owned()),
        ] {
            let stream = conn.open_extension_stream(18, false).await.unwrap();
            write_all(&stream, &input).await.unwrap();
            stream.close_write().await.unwrap();
            let mut answer = Vec::new();
            let mut buffer = [0; 128];
            loop {
                let count = stream.read(&mut buffer).await.unwrap();
                if count == 0 {
                    break;
                }
                answer.extend_from_slice(&buffer[..count]);
            }
            assert_eq!(answer, expected.as_bytes());
        }
        // The handler reads at most MaxStatementSize + 1 bytes and must
        // answer an oversized statement without waiting for end-of-stream.
        let oversized = conn.open_extension_stream(18, false).await.unwrap();
        write_all(&oversized, &vec![0; keywire::statement::MAX_SIZE + 1])
            .await
            .unwrap();
        let mut answer = [0; 32];
        let count = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            oversized.read(&mut answer),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&answer[..count], b"error size");

        // A peer that never finishes its statement is cancelled at the
        // handler deadline, matching the reference stream termination.
        let stalled_statement = conn.open_extension_stream(18, false).await.unwrap();
        let mut byte = [0; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            stalled_statement.read(&mut byte),
        )
        .await;
        let error = read
            .expect("statement deadline did not close the stream")
            .unwrap_err();
        assert!(error.to_string().contains("code 0"), "{error}");
        // Two attempts at the same upload share the in-progress buffer. Each
        // attempt may finish even after the other has committed it.
        {
            use keywire::proto::state::{self as wire_state, envelope::Body};
            use keywire::state::{async_wire, blobtree, wire::Counts};
            let chunk = 64 << 10;
            let (digest, hashes) = blobtree::hash_blob(&b"x"[..], 1, chunk).unwrap();
            let request = wire_state::Envelope {
                version: 1,
                body: Some(Body::WriteBlob(wire_state::WriteBlob {
                    prefix: "kept/".into(),
                    size: 1,
                    chunk_size: chunk,
                    digest: digest.to_vec().into(),
                })),
            };
            let counts = Counts {
                page_entries: 1024,
                max_collections: 64,
            };
            let first = conn.open_extension_stream(16, false).await.unwrap();
            let second = conn.open_extension_stream(16, false).await.unwrap();
            for stream in [&first, &second] {
                async_wire::write(stream, &request, 4096).await.unwrap();
                let (answer, _) = async_wire::read(stream, 4096, counts).await.unwrap();
                assert!(matches!(answer.body, Some(Body::BlobReady(ref ready)) if ready.held == 0));
            }
            let hash = wire_state::Envelope {
                version: 0,
                body: Some(Body::BlobHashes(wire_state::BlobHashes {
                    hashes: hashes[0].to_vec().into(),
                })),
            };
            let body = wire_state::Envelope {
                version: 0,
                body: Some(Body::Blob(wire_state::Blob {
                    data: b"x".to_vec().into(),
                })),
            };
            for stream in [&first, &second] {
                async_wire::write(stream, &hash, 4096).await.unwrap();
                async_wire::write(stream, &body, 4096).await.unwrap();
                stream.close_write().await.unwrap();
                let (answer, _) = async_wire::read(stream, 4096, counts).await.unwrap();
                assert!(
                    matches!(answer.body, Some(Body::BlobWritten(_))),
                    "{:?}",
                    answer.body
                );
            }
        }
        let later = Keypair::generate().unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::Member,
            later.public,
            None,
            "Later",
            now_ms().unwrap(),
        )
        .unwrap();
        client.sync_roster(owner_key.public).await.unwrap();
        assert!(
            client_roster
                .snapshot()
                .unwrap()
                .admit(&later.public, now_ms().unwrap())
                .is_some()
        );
        let state = std::sync::Arc::new(
            keywire::state::client::Client::new(
                conn.clone(),
                keywire::state::client::Options {
                    limits: keywire::state::limits::Limits {
                        chunk_size: 64 << 10,
                        max_blob: 4 << 20,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        for (id, command, payload) in [
            ([91; 16], "put", &b"coll-test\0\xff\0value"[..]),
            ([92; 16], "delete", &b"coll-test\0\xff"[..]),
        ] {
            let error = state.command(id, command, payload).await.unwrap_err();
            assert!(
                matches!(error, keywire::state::client::Error::Failure(ref refusal) if refusal.code == "internal"),
                "{error:?}"
            );
            assert_eq!(
                state.outcome(id).await.unwrap().outcome,
                keywire::state::client::Outcome::Unknown
            );
            state
                .command(id, "put", b"coll-test\0one\0value")
                .await
                .unwrap();
        }
        let error = state
            .command([95; 16], "put", b"coll-test\0only")
            .await
            .unwrap_err();
        assert!(
            matches!(error, keywire::state::client::Error::Rejected(ref refusal) if refusal.code == "bad_payload")
        );
        assert!(matches!(
            state.outcome([95; 16]).await.unwrap().outcome,
            keywire::state::client::Outcome::Rejected(..)
        ));
        state
            .command([93; 16], "append", b"\xff\0entry")
            .await
            .unwrap();
        let mut long_log = vec![b'x'; 257];
        long_log.extend_from_slice(b"\0entry");
        state.command([94; 16], "append", &long_log).await.unwrap();
        state
            .command([1; 16], "put", b"coll-test\0one\0value")
            .await
            .unwrap();
        let mut subscription = state.subscribe("coll-test", None).await.unwrap();
        let rows = subscription.next().await.unwrap();
        assert_eq!(rows.rows.len(), 1);
        assert_eq!(rows.rows[0].data, b"value");
        state
            .command([6; 16], "put", b"counters\0negative\0-5")
            .await
            .unwrap();
        let slow_state = state.clone();
        let started = std::time::Instant::now();
        let slow =
            tokio::spawn(
                async move { slow_state.command([7; 16], "slow-incr", b"negative").await },
            );
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let answer = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            state.query("upper", b"concurrent"),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(answer, b"CONCURRENT");
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
        slow.await.unwrap().unwrap();
        let mut counters = state.subscribe("counters", None).await.unwrap();
        let rows = counters.next().await.unwrap();
        assert_eq!(rows.rows[0].data, b"-4");
        counters.close().await.unwrap();
        if isize::BITS == 64 {
            state
                .command(
                    [98; 16],
                    "put",
                    b"counters\0malformed\09223372036854775808x",
                )
                .await
                .unwrap();
            state
                .command([99; 16], "slow-incr", b"malformed")
                .await
                .unwrap();
            let mut counters = state.subscribe("counters", None).await.unwrap();
            let rows = counters.next().await.unwrap();
            assert!(
                rows.rows
                    .iter()
                    .any(|row| row.id == "malformed" && row.data == b"1")
            );
            counters.close().await.unwrap();
        }
        state
            .command([5; 16], "append", b"events\0first\0second")
            .await
            .unwrap();
        let mut log = state
            .subscribe_log("events", Default::default())
            .await
            .unwrap();
        let batch = log.next().await.unwrap();
        assert_eq!(batch.entries, vec![b"first".to_vec(), b"second".to_vec()]);

        assert!(
            state
                .command([2; 16], "put", b"only-one-field")
                .await
                .is_err()
        );
        assert!(state.command([3; 16], "refuse", b"").await.is_err());
        state.command([4; 16], "admitted", b"abc").await.unwrap();
        subscription.close().await.unwrap();
        let mut blob = Vec::new();
        state
            .read_blob("blob/257", &mut blob, Default::default())
            .await
            .unwrap();
        assert_eq!(blob, (0..257).map(|n| n as u8).collect::<Vec<_>>());
        let mut leading_zero = Vec::new();
        state
            .read_blob("blob/0001", &mut leading_zero, Default::default())
            .await
            .unwrap();
        assert_eq!(leading_zero, [0]);
        for name in ["blob/+1", "blob/4194305", "blob/4294967296"] {
            assert!(
                state
                    .read_blob(name, &mut Vec::new(), Default::default())
                    .await
                    .is_err(),
                "unexpectedly served {name}"
            );
        }
        let mut empty_corrupt = Vec::new();
        state
            .read_blob("corrupt/0", &mut empty_corrupt, Default::default())
            .await
            .unwrap();
        assert!(empty_corrupt.is_empty());
        let mut corrupt = Vec::new();
        assert!(
            state
                .read_blob("corrupt/257", &mut corrupt, Default::default())
                .await
                .is_err()
        );
        for name in ["corrupt/257", "cut/66036-test"] {
            let mut variant = Vec::new();
            state
                .read_blob(
                    name,
                    &mut variant,
                    keywire::state::blob_client::BlobRead {
                        variant: b"abc".to_vec(),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(variant, b"cba");
        }
        let mut variant = Vec::new();
        state
            .read_blob(
                "blob/1",
                &mut variant,
                keywire::state::blob_client::BlobRead {
                    variant: b"abc".to_vec(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(variant, b"cba");
        let bytes: Vec<_> = (0..(PEER_BLOB_CHUNK + 500)).map(|n| n as u8).collect();
        let mut source = std::io::Cursor::new(bytes.clone());
        let name = state
            .write_blob("kept/", &mut source, bytes.len() as u64)
            .await
            .unwrap();
        let mut downloaded = Vec::new();
        state
            .read_blob(&name, &mut downloaded, Default::default())
            .await
            .unwrap();
        assert_eq!(downloaded, bytes);
        let mut source = std::io::Cursor::new(bytes.clone());
        assert!(
            state
                .write_blob("cut/", &mut source, bytes.len() as u64)
                .await
                .is_err()
        );
        let name = state
            .write_blob("cut/", &mut source, bytes.len() as u64)
            .await
            .unwrap();
        let mut resumed = Vec::new();
        state
            .read_blob(&name, &mut resumed, Default::default())
            .await
            .unwrap();
        assert_eq!(resumed, bytes);
        let mut partial = Vec::new();
        let error = state
            .read_blob("cut/66036-test", &mut partial, Default::default())
            .await
            .unwrap_err();
        assert_eq!(error.info.next, PEER_BLOB_CHUNK as u64);
        state
            .read_blob(
                "cut/66036-test",
                &mut partial,
                keywire::state::blob_client::BlobRead {
                    from: error.info,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(partial, bytes);

        use keywire::proto::state::{self as pb, envelope::Body};
        let shared = SharedReplica::new(
            keywire::state::limits::Limits::default()
                .with_defaults()
                .unwrap(),
        )
        .unwrap();
        let sync = conn.open_extension_stream(16, false).await.unwrap();
        let opener = pb::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(shared.summary(true))),
        };
        keywire::state::async_wire::write(&sync, &opener, shared.frame)
            .await
            .unwrap();
        let (answer, _) = keywire::state::async_wire::read(&sync, shared.frame, shared.counts())
            .await
            .unwrap();
        assert!(matches!(answer.body, Some(Body::SyncSummary(_))));
        let entry = pb::SharedEntry {
            id: "test-row".into(),
            value: b"shared value".to_vec().into(),
            deleted: false,
            time_ms: now_ms().unwrap() as u64,
            counter: 0,
            writer: client_public.to_vec().into(),
        };
        let forged = pb::SharedEntry {
            id: "forged".into(),
            value: b"forged".to_vec().into(),
            deleted: false,
            time_ms: now_ms().unwrap() as u64,
            counter: 0,
            writer: vec![8; 32].into(),
        };
        let batch = pb::Envelope {
            version: 0,
            body: Some(Body::SyncBatch(pb::SyncBatch {
                collection: "shared".into(),
                entries: vec![forged, entry],
            })),
        };
        keywire::state::async_wire::write(&sync, &batch, shared.frame)
            .await
            .unwrap();
        sync.close_write().await.unwrap();
        while keywire::state::async_wire::read(&sync, shared.frame, shared.counts())
            .await
            .is_ok()
        {}
        // The remote half-close marks the end of its batches; it does not
        // acknowledge that our independently sent batch has been applied.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if state.query("shared-get", b"test-row").await.unwrap() == b"live:shared value" {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            state.query("shared-get", b"forged").await.unwrap(),
            b"absent"
        );
        state
            .command([96; 16], "put", b"shared\0command-row\0command-value")
            .await
            .unwrap();
        assert_eq!(
            state.query("shared-get", b"command-row").await.unwrap(),
            b"live:command-value"
        );
        state
            .command([97; 16], "delete", b"shared\0command-row")
            .await
            .unwrap();
        assert_eq!(
            state.query("shared-get", b"command-row").await.unwrap(),
            b"absent"
        );
        let shared_entry = |id: &str| pb::SharedEntry {
            id: id.into(),
            value: b"v".to_vec().into(),
            deleted: false,
            time_ms: now_ms().unwrap() as u64,
            counter: 0,
            writer: client_public.to_vec().into(),
        };
        let mut deleted = shared_entry("deleted");
        deleted.deleted = true;
        let mut short_writer = shared_entry("short");
        short_writer.writer = vec![1; 31].into();
        let batch = |entries| {
            Body::SyncBatch(pb::SyncBatch {
                collection: "shared".into(),
                entries,
            })
        };
        let invalid_exchanges = [
            vec![batch(vec![])],
            vec![batch(vec![shared_entry("z"), shared_entry("a")])],
            vec![
                batch(vec![shared_entry("b")]),
                batch(vec![shared_entry("a")]),
            ],
            vec![Body::SyncSummary(shared.summary(true))],
            vec![batch(vec![deleted])],
            vec![batch(vec![short_writer])],
        ];
        for bodies in invalid_exchanges {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            keywire::state::async_wire::write(&stream, &opener, shared.frame)
                .await
                .unwrap();
            keywire::state::async_wire::read(&stream, shared.frame, shared.counts())
                .await
                .unwrap();
            for body in bodies {
                let message = pb::Envelope {
                    version: 0,
                    body: Some(body),
                };
                keywire::state::async_wire::write(&stream, &message, shared.frame)
                    .await
                    .unwrap();
            }
            tokio::time::timeout(std::time::Duration::from_secs(1), stream.ended())
                .await
                .unwrap();
            let mut buffer = [0; 1];
            let error =
                tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap_err();
            assert!(error.to_string().contains("code 0"), "{error}");
        }
        assert_eq!(state.query("shared-get", b"b").await.unwrap(), b"live:v");
        assert_eq!(state.query("upper", b"mixed").await.unwrap(), b"MIXED");
        assert_eq!(
            state.query("upper", "café".as_bytes()).await.unwrap(),
            "CAFÉ".as_bytes()
        );
        assert!(state.query("upper", b"").await.is_err());
        assert_eq!(state.query("admitted", b"abc").await.unwrap(), b"abc");
        assert!(state.query("admitted", &[0; 13]).await.is_err());
        assert_eq!(state.query("admissions", b"").await.unwrap(), b"2 2 0");
        let (_, greeting) =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.accept_stream())
                .await
                .unwrap()
                .unwrap();
        let mut buf = [0; 64];
        let n = greeting.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello from node");
        let stream = client.open_stream(owner_key.public, false).await.unwrap();
        write_all(&stream, b"hello").await.unwrap();
        stream.close_write().await.unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
        let stream = client.open_stream(owner_key.public, false).await.unwrap();
        write_all(&stream, b"keywire-drain\n12345").await.unwrap();
        stream.close_write().await.unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"5");
        // The one-byte concurrent upload and the larger resumed upload above
        // already occupy two names. Fill the remaining kept-blob slots.
        for value in 0u16..254 {
            let bytes = value.to_be_bytes();
            let mut source = std::io::Cursor::new(bytes);
            state.write_blob("kept/", &mut source, 2).await.unwrap();
        }
        let mut duplicate = std::io::Cursor::new([0u8, 0]);
        state.write_blob("kept/", &mut duplicate, 2).await.unwrap();
        let mut new_blob = std::io::Cursor::new([255u8, 255]);
        let error = state
            .write_blob("kept/", &mut new_blob, 2)
            .await
            .unwrap_err();
        assert!(
            matches!(error, keywire::state::client::Error::Failure(ref refusal)
            if refusal.code == "full" && refusal.message == "too many blobs kept"),
            "{error:?}"
        );

        // The refused commit retains one partial upload, so fifteen more
        // distinct attempts fill the sixteen available slots.
        // Aborted attempts retain their slots for resume. Once all sixteen
        // are occupied, a new upload is refused but an old one can resume.
        let counts = keywire::state::wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        };
        for digest_byte in 1..=16 {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let request = pb::Envelope {
                version: 1,
                body: Some(Body::WriteBlob(pb::WriteBlob {
                    prefix: "kept/".into(),
                    size: 1,
                    chunk_size: PEER_BLOB_CHUNK as u64,
                    digest: vec![digest_byte; 32].into(),
                })),
            };
            keywire::state::async_wire::write(&stream, &request, 4096)
                .await
                .unwrap();
            let (answer, _) = keywire::state::async_wire::read(&stream, 4096, counts)
                .await
                .unwrap();
            if digest_byte <= 15 {
                assert!(matches!(answer.body, Some(Body::BlobReady(ref ready)) if ready.held == 0));
            } else {
                assert!(
                    matches!(answer.body, Some(Body::Failure(ref refusal)) if refusal.code == "busy" && refusal.message == "too many uploads in progress"),
                    "{:?}",
                    answer.body
                );
            }
            stream.reset(1).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = pb::Envelope {
            version: 1,
            body: Some(Body::WriteBlob(pb::WriteBlob {
                prefix: "kept/".into(),
                size: 1,
                chunk_size: PEER_BLOB_CHUNK as u64,
                digest: vec![1; 32].into(),
            })),
        };
        keywire::state::async_wire::write(&stream, &request, 4096)
            .await
            .unwrap();
        let (answer, _) = keywire::state::async_wire::read(&stream, 4096, counts)
            .await
            .unwrap();
        assert!(matches!(answer.body, Some(Body::BlobReady(ref ready)) if ready.held == 0));
        stream.reset(1).await.unwrap();
        owner.close();
        client.close();
    }

    #[tokio::test]
    async fn member_stream_handles_fragmented_prefixes_and_short_echoes() {
        use keywire::{
            identity::{Domain, Keypair, Signer},
            roster::store::GrantKind,
        };
        let now = now_ms().unwrap();
        let signer = Signer::generate().unwrap();
        let owner_key = Keypair::generate().unwrap();
        let client_key = Keypair::generate().unwrap();
        let id = Domain::default().network_id(&signer.public());
        let owner_roster = roster(id, &[], now).unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::OwnerAdd,
            owner_key.public,
            Some(signer.public()),
            "Owner",
            now,
        )
        .unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::Member,
            client_key.public,
            None,
            "Client",
            now,
        )
        .unwrap();
        let client_roster = roster(id, &owner_roster.snapshot().unwrap().records(), now).unwrap();
        let owner = network(owner_key.clone(), owner_roster, id, None, false, vec![]).unwrap();
        let client = network(client_key, client_roster, id, None, false, vec![]).unwrap();
        let url = listen(&owner, None, true).await.unwrap();
        client.dial_endpoint(&url, owner_key.public).await.unwrap();

        for (input, expected) in [
            (b"".as_slice(), b"".as_slice()),
            (b"call bac", b"call bac"),
            (b"call bax!", b"call bax!"),
            (b"call bax! more", b"call bax! more"),
            (b"call back trailing", b"ok"),
        ] {
            let stream = client.open_stream(owner_key.public, false).await.unwrap();
            for fragment in input.chunks(2) {
                write_all(&stream, fragment).await.unwrap();
                tokio::task::yield_now().await;
            }
            stream.close_write().await.unwrap();
            let mut answer = Vec::new();
            let mut buffer = [0; 32];
            loop {
                let count = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.read(&mut buffer),
                )
                .await
                .unwrap()
                .unwrap();
                if count == 0 {
                    break;
                }
                answer.extend_from_slice(&buffer[..count]);
                assert!(answer.len() <= 32);
            }
            assert_eq!(answer, expected, "input {input:?}");
        }
        owner.close();
        client.close();
    }

    #[tokio::test]
    async fn member_echoes_partial_prefix_after_read_failure() {
        use keywire::{
            identity::{Domain, Keypair, Signer},
            roster::store::GrantKind,
        };
        let now = now_ms().unwrap();
        let signer = Signer::generate().unwrap();
        let owner_key = Keypair::generate().unwrap();
        let client_key = Keypair::generate().unwrap();
        let client_public = client_key.public;
        let id = Domain::default().network_id(&signer.public());
        let owner_roster = roster(id, &[], now).unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::OwnerAdd,
            owner_key.public,
            Some(signer.public()),
            "Owner",
            now,
        )
        .unwrap();
        grant(
            &owner_roster,
            &signer,
            GrantKind::Member,
            client_public,
            None,
            "Client",
            now,
        )
        .unwrap();
        let client_roster = roster(id, &owner_roster.snapshot().unwrap().records(), now).unwrap();
        let owner = network(owner_key.clone(), owner_roster, id, None, false, vec![]).unwrap();
        let client = network(client_key, client_roster, id, None, false, vec![]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let serving = owner.clone();
        tokio::spawn(async move {
            let _ = serving.listen(listener).await;
        });
        client.dial_endpoint(&url, owner_key.public).await.unwrap();
        let outbound = client.open_stream(owner_key.public, false).await.unwrap();
        write_all(&outbound, b"call").await.unwrap();
        let (_, inbound) = owner.accept_stream().await.unwrap();
        inbound.set_read_deadline(Some(
            tokio::time::Instant::now() + std::time::Duration::from_millis(100),
        ));
        let handler = tokio::spawn(member_stream(owner.clone(), client_public, inbound));
        let mut response = [0; 16];
        let count = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            outbound.read(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&response[..count], b"call");
        assert_eq!(outbound.read(&mut response).await.unwrap(), 0);
        handler.await.unwrap();
        owner.close();
        client.close();
    }

    #[tokio::test]
    async fn anonymous_guest_exchanges_extension_streams() {
        use keywire::identity::{Domain, Keypair, Signer};
        use keywire::roster::store::GrantKind;
        let now = now_ms().unwrap();
        let signer = Signer::generate().unwrap();
        let node_key = Keypair::generate().unwrap();
        let guest_key = Keypair::generate().unwrap();
        let id = Domain::default().network_id(&signer.public());
        let roster = roster(id, &[], now).unwrap();
        grant(
            &roster,
            &signer,
            GrantKind::OwnerAdd,
            node_key.public,
            Some(signer.public()),
            "Node",
            now,
        )
        .unwrap();
        let node_id = roster.snapshot().unwrap().owners()[0].node_id;
        let share = anonymous_share(
            id,
            node_id,
            node_key.public,
            guest_key.public,
            &signer,
            &roster,
            now,
        )
        .unwrap();
        let node = network(
            node_key.clone(),
            roster.clone(),
            id,
            None,
            false,
            vec![guest_echo_extension().unwrap()],
        )
        .unwrap();
        attach_guests(
            &node,
            guest_server(
                id,
                node_key.clone(),
                roster,
                std::sync::Arc::new(EchoAuthority),
                Default::default(),
            )
            .unwrap(),
        )
        .unwrap();
        let url = listen(&node, None, false).await.unwrap();
        let limits = keywire::Limits::default();
        let handshake = keywire::connection::HandshakeConfig {
            app: "interop".into(),
            network: id,
            keypair: guest_key,
            features: keywire::connection::FEATURE_ENCODINGS,
            timeout: limits.handshake_timeout,
            loopback: None,
        };
        let guest = keywire::guest_connection::dial_anonymous_endpoint(
            &url,
            keywire::guest_connection::AnonymousDial {
                handshake: &handshake,
                node: node_key.public,
                share: Some(&share),
                domain: &Domain::default(),
                now_ms: now,
                mux: Default::default(),
            },
        )
        .await
        .unwrap();
        let (service, incoming) =
            tokio::time::timeout(std::time::Duration::from_secs(5), guest.accept_extension())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(service, 17);
        let mut buf = [0; 64];
        let n = incoming.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello guest");
        let greeting = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            guest.connection().accept_stream(),
        )
        .await
        .unwrap()
        .unwrap();
        let n = greeting.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello from node");
        let application = guest.connection().open_stream().await.unwrap();
        write_all(&application, b"guest application").await.unwrap();
        application.close_write().await.unwrap();
        let n = application.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"guest application");
        let stream = guest.open_extension(17, false).await.unwrap();
        write_all(&stream, b"message").await.unwrap();
        stream.close_write().await.unwrap();
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo: message");
        node.close();
    }

    #[tokio::test]
    async fn revocation_node_redeems_an_invite() {
        use keywire::{
            guest_connection::{self, AnonymousDial},
            identity::{Domain, Keypair, Signer},
        };
        let fields = revocation_peer(None).await.unwrap();
        let network: [u8; 32] = hex::decode(fields["revocationNetwork"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let node: [u8; 32] = hex::decode(fields["revocationKey"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let invite = hex::decode(fields["revocationInvite"].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = hex::decode(fields["revocationInviteSeed"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let key = Keypair::generate().unwrap();
        let handshake = keywire::connection::HandshakeConfig {
            app: "interop".into(),
            network,
            keypair: key.clone(),
            features: 1,
            timeout: std::time::Duration::from_secs(10),
            loopback: None,
        };
        let domain = Domain::default();
        let now = now_ms().unwrap();
        let url = fields["revocationURL"].as_str().unwrap();
        let guest = guest_connection::dial_anonymous_endpoint(
            url,
            AnonymousDial {
                handshake: &handshake,
                node,
                share: None,
                domain: &domain,
                now_ms: now,
                mux: Default::default(),
            },
        )
        .await
        .unwrap();
        let share = guest
            .accept_invite(
                &invite,
                &Signer::from_seed(&seed),
                &[],
                &[],
                now,
                std::time::Duration::from_secs(5),
            )
            .await
            .unwrap();
        let token = keywire::guest::verify_token(&share, network, now, &domain).unwrap();
        assert_eq!(token.payload.grantee.as_ref(), key.public);
        assert_eq!(token.payload.share_id.as_ref(), ECHO_SHARE);
        let accepted = guest_connection::dial_anonymous_endpoint(
            url,
            AnonymousDial {
                handshake: &handshake,
                node,
                share: Some(&share),
                domain: &domain,
                now_ms: now,
                mux: Default::default(),
            },
        )
        .await
        .unwrap();
        assert!(accepted.shared());
        accepted.connection().close();
        guest.connection().close();
    }

    #[tokio::test]
    async fn revocation_network_does_not_automatically_dial_owners() {
        use keywire::{
            identity::{Domain, Keypair, Signer},
            roster::store::{Grant, GrantKind},
        };
        let now = now_ms().unwrap();
        let first = Signer::generate().unwrap();
        let second = Signer::generate().unwrap();
        let local = Keypair::generate().unwrap();
        let remote = Keypair::generate().unwrap();
        let id = Domain::default().network_id(&first.public());
        let roster = roster(id, &[], now).unwrap();
        grant(
            &roster,
            &first,
            GrantKind::OwnerAdd,
            local.public,
            Some(first.public()),
            "First",
            now,
        )
        .unwrap();
        grant(
            &roster,
            &first,
            GrantKind::OwnerAdd,
            remote.public,
            Some(second.public()),
            "Second",
            now,
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut record = Grant::new(GrantKind::Node);
        record.name = "Second".into();
        record.endpoints = vec![format!("ws://{}", listener.local_addr().unwrap())];
        roster.grant(&second, &record, now).unwrap();
        let node = revocation_network(local.clone(), roster.clone(), id, None).unwrap();
        node.start();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(250), listener.accept())
                .await
                .is_err()
        );
        node.close();
        let active = network(local, roster, id, None, false, vec![]).unwrap();
        active.start();
        tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        active.close();
    }

    #[tokio::test]
    async fn domain_peer_issues_tokens_bound_to_its_domain() {
        let client = keywire::identity::Keypair::generate().unwrap();
        let fields = domain_peer(client.public, None).await.unwrap();
        let id: [u8; 32] = hex::decode(fields["domainNetwork"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let invite = hex::decode(fields["domainInvite"].as_str().unwrap()).unwrap();
        let domain = keywire::identity::Domain::new("interop.example").unwrap();
        let verified =
            keywire::guest::verify_token(&invite, id, now_ms().unwrap(), &domain).unwrap();
        assert_eq!(verified.payload.kind, 1);
        assert!(
            keywire::guest::verify_token(&invite, id, now_ms().unwrap(), &Default::default())
                .is_err()
        );
    }

    #[tokio::test]
    async fn discovery_listing_can_be_looked_up() {
        use keywire::{
            identity::{Domain, Keypair, Signer},
            roster::store::GrantKind,
        };
        let now = now_ms().unwrap();
        let signer = Signer::generate().unwrap();
        let key = Keypair::generate().unwrap();
        let id = Domain::default().network_id(&signer.public());
        let roster = roster(id, &[], now).unwrap();
        grant(
            &roster,
            &signer,
            GrantKind::OwnerAdd,
            key.public,
            Some(signer.public()),
            "Echo",
            now,
        )
        .unwrap();
        let node = network(key.clone(), roster, id, None, false, vec![]).unwrap();
        let (url, code) = discovery_relay(&node, key.clone()).await.unwrap();
        let request = keywire::discovery::encode_reach_body(&code).unwrap();
        let body = discovery_http(&url, "/reach", Some(&request))
            .await
            .unwrap();
        let found = keywire::discovery::decode_node(&body).unwrap();
        assert_eq!(found.key, key.public);
        let body = discovery_http(&url, "/nearby", None).await.unwrap();
        let nearby = keywire::discovery::decode_nearby(&body).unwrap();
        assert_eq!(nearby.len(), 1);
        assert_eq!(nearby[0].info, b"interop");
        node.close();
    }

    #[tokio::test]
    async fn discovery_publisher_retries_busy_on_a_real_relay() {
        use keywire::{
            identity::{Domain, Keypair, Signer},
            relay::server::{Registration, Service},
            roster::store::GrantKind,
        };
        use std::{
            future::Future,
            pin::Pin,
            sync::{
                Arc,
                atomic::{AtomicUsize, Ordering},
            },
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        #[derive(Debug)]
        struct BusyOnce {
            directory: Arc<keywire::relay::discovery::Directory>,
            calls: AtomicUsize,
        }
        impl Service for BusyOnce {
            fn registered(&self, registration: Arc<Registration>) {
                self.directory.registered(registration);
            }
            fn ended(&self, registration: Arc<Registration>) {
                self.directory.ended(registration);
            }
            fn serve(
                &self,
                registration: Arc<Registration>,
                mut stream: keywire::mux::Stream,
            ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
                if self.calls.fetch_add(1, Ordering::SeqCst) != 0 {
                    return self.directory.serve(registration, stream);
                }
                Box::pin(async move {
                    let Ok(size) = stream.read_u32().await else {
                        return;
                    };
                    if size as usize > keywire::discovery::MAX_LISTING {
                        return;
                    }
                    let mut request = vec![0; size as usize];
                    if stream.read_exact(&mut request).await.is_err() {
                        return;
                    }
                    let Ok(result) =
                        keywire::discovery::encode_result(keywire::discovery::Status::Busy, "")
                    else {
                        return;
                    };
                    let Ok(frame) =
                        keywire::discovery::frame(&result, keywire::discovery::MAX_RESULT)
                    else {
                        return;
                    };
                    if stream.write_all(&frame).await.is_ok() {
                        let _ = stream.shutdown().await;
                    }
                })
            }
        }

        let directory = Arc::new(
            keywire::relay::discovery::Directory::new(keywire::relay::discovery::Config {
                reach_per_minute: 300,
                ..Default::default()
            })
            .unwrap(),
        );
        let service = Arc::new(BusyOnce {
            directory: directory.clone(),
            calls: AtomicUsize::new(0),
        });
        let mut config = keywire::relay::server::Config::new(Keypair::generate().unwrap());
        config.service = Some(service.clone());
        let relay = keywire::relay::server::Relay::new(config).unwrap();
        let host = keywire::relay::http::Host::new(
            relay,
            keywire::relay::http::Config {
                discovery: Some(directory.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let _ = host.serve(listener).await;
        });

        let now = now_ms().unwrap();
        let signer = Signer::generate().unwrap();
        let key = Keypair::generate().unwrap();
        let id = Domain::default().network_id(&signer.public());
        let roster = roster(id, &[], now).unwrap();
        grant(
            &roster,
            &signer,
            GrantKind::OwnerAdd,
            key.public,
            Some(signer.public()),
            "Echo",
            now,
        )
        .unwrap();
        let node = network(key.clone(), roster, id, None, false, vec![]).unwrap();
        let code = publish_listing(&node, key.clone(), &url, b"interop", vec![])
            .await
            .unwrap();
        let (found, _) = lookup_listing(
            &url,
            &code,
            std::time::Duration::from_secs(20),
            std::time::Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(
            found,
            Some(hex(&key.public)),
            "service calls: {}, directory: {:?}",
            service.calls.load(Ordering::SeqCst),
            directory.reach(&code)
        );
        assert!(service.calls.load(Ordering::SeqCst) >= 2);
        node.close();
        server.abort();
    }

    #[tokio::test]
    async fn discovery_lookup_retries_and_reports_nearby_refusal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let node = keywire::discovery::Node {
            network: [1; 32],
            node: [2; 16],
            key: [3; 32],
            name: "node".into(),
            network_name: "network".into(),
            info: Vec::new(),
        };
        let answer = keywire::discovery::encode_node(&node).unwrap();
        let server = tokio::spawn(async move {
            for attempt in 0..3 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0; 1024];
                let mut read = 0;
                let header_end = loop {
                    let count = socket.read(&mut request[read..]).await.unwrap();
                    assert!(count > 0, "incomplete request header");
                    read += count;
                    if let Some(end) = request[..read].windows(4).position(|b| b == b"\r\n\r\n") {
                        break end + 4;
                    }
                };
                let headers = std::str::from_utf8(&request[..header_end]).unwrap();
                let length: usize = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                assert!(header_end + length <= request.len());
                while read < header_end + length {
                    let count = socket.read(&mut request[read..]).await.unwrap();
                    assert!(count > 0, "incomplete request body");
                    read += count;
                }
                if attempt < 2 {
                    assert!(request[..read].starts_with(b"POST /reach "));
                } else {
                    assert!(request[..read].starts_with(b"GET /nearby "));
                }
                let (status, body) = if attempt == 1 {
                    ("200 OK", answer.as_slice())
                } else {
                    ("503 Unavailable", &b""[..])
                };
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                socket.write_all(header.as_bytes()).await.unwrap();
                socket.write_all(body).await.unwrap();
            }
        });
        let (found, nearby) = lookup_listing(
            &url,
            "ABCD-EFGH",
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(10),
        )
        .await
        .unwrap();
        assert_eq!(found, Some(hex(&node.key)));
        assert!(nearby.starts_with("error: "));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn discovery_lookup_stops_retrying_at_its_deadline() {
        let (found, nearby) = lookup_listing(
            "ws://127.0.0.1:0",
            "ABCD-EFGH",
            std::time::Duration::from_millis(30),
            std::time::Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert_eq!(found, None);
        assert!(nearby.starts_with("error: "));
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_listing_exchange_has_one_five_second_deadline() {
        let started = tokio::time::Instant::now();
        let result = bounded_listing(std::future::pending::<Result<(), ListingError>>()).await;
        assert!(result.is_err());
        assert_eq!(started.elapsed(), std::time::Duration::from_secs(5));
        assert_eq!(bounded_listing(async { Ok(42) }).await, Ok(42));
    }

    #[tokio::test]
    async fn failed_listing_exchange_resets_its_service_stream() {
        use keywire::mux::{self, RecordTransport, Session};
        use std::sync::Arc;
        use tokio::sync::{Mutex, mpsc};
        struct Records {
            tx: mpsc::Sender<Vec<u8>>,
            rx: Mutex<mpsc::Receiver<Vec<u8>>>,
        }
        impl RecordTransport for Records {
            async fn send_record(&self, record: &[u8]) -> io::Result<()> {
                self.tx
                    .send(record.to_vec())
                    .await
                    .map_err(io::Error::other)
            }
            async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
                let data = self
                    .rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("closed"))?;
                let out = buffer
                    .get_mut(..data.len())
                    .ok_or_else(|| io::Error::other("too large"))?;
                out.copy_from_slice(&data);
                Ok(data.len())
            }
            async fn close(&self) -> io::Result<()> {
                Ok(())
            }
        }
        let (a_tx, b_rx) = mpsc::channel(8);
        let (b_tx, a_rx) = mpsc::channel(8);
        let a = Session::new(
            Arc::new(Records {
                tx: a_tx,
                rx: Mutex::new(a_rx),
            }),
            mux::Config {
                dialer: true,
                ..Default::default()
            },
        )
        .unwrap();
        let b = Session::new(
            Arc::new(Records {
                tx: b_tx,
                rx: Mutex::new(b_rx),
            }),
            mux::Config::default(),
        )
        .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        b.register_service(6, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
        let stream = a.open_service_stream(6).await.unwrap();
        let mut other = rx.recv().await.unwrap();
        finish_listing_stream(stream, true);
        use tokio::io::AsyncReadExt;
        let error = other.read(&mut [0; 1]).await.unwrap_err();
        let reset = error
            .get_ref()
            .unwrap()
            .downcast_ref::<mux::ResetError>()
            .unwrap();
        assert_eq!((reset.code, reset.remote), (mux::CODE_CANCEL, true));
        a.close();
        b.close();
    }

    #[test]
    fn discovery_listing_retries_busy_and_limits_collisions() {
        use keywire::discovery::Status;
        let mut policy = ListingPolicy::default();
        assert_eq!(
            policy.result(Ok(Status::Busy), 1000),
            ListingAction::Retry(std::time::Duration::from_secs(10))
        );
        assert_eq!(
            policy.result(Err(ListingError::Retry), 1000),
            ListingAction::Retry(std::time::Duration::from_secs(20))
        );
        assert_eq!(policy.result(Ok(Status::Ok), 1000), ListingAction::Accepted);
        assert_eq!(
            policy.result(Ok(Status::Busy), 800),
            ListingAction::Retry(std::time::Duration::from_secs(8))
        );
        for _ in 0..3 {
            assert_eq!(
                policy.result(Ok(Status::Collision), 1000),
                ListingAction::Redraw
            );
        }
        assert_eq!(
            policy.result(Ok(Status::Collision), 1000),
            ListingAction::Stop
        );
        assert_eq!(
            policy.result(Ok(Status::Invalid), 1000),
            ListingAction::Stop
        );
        assert_eq!(
            policy.result(Err(ListingError::Refused), 1000),
            ListingAction::Stop
        );
        let reset = keywire::mux::ResetError {
            code: 1,
            remote: true,
        };
        assert_eq!(
            listing_io_error(std::io::Error::other(reset)),
            ListingError::Refused
        );
        let reset = keywire::mux::ResetError {
            code: 0,
            remote: true,
        };
        assert_eq!(
            listing_io_error(std::io::Error::other(reset)),
            ListingError::Retry
        );
    }

    #[test]
    fn discovery_listing_reconnect_preserves_reach_expiry() {
        let start = std::time::Instant::now();
        let expiry = start + std::time::Duration::from_secs(600);
        let listing = keywire::discovery::Listing {
            nearby: true,
            reach: "ABCDEFGH".into(),
            reach_ttl_ms: 600_000,
            info: b"info".to_vec(),
            name_records: vec![],
        };
        let renewed = listing_at(
            &listing,
            expiry,
            start + std::time::Duration::from_secs(300),
        );
        assert_eq!(renewed.reach, "ABCDEFGH");
        assert_eq!(renewed.reach_ttl_ms, 300_000);
        let expired = listing_at(&listing, expiry, expiry);
        assert!(expired.reach.is_empty());
        assert_eq!(expired.reach_ttl_ms, 0);
        assert!(expired.nearby);
        assert_eq!(expired.info, b"info");
    }

    #[test]
    fn discovery_http_response_checks_framing() {
        assert_eq!(
            discovery_response(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap(),
            b"ok"
        );
        assert_eq!(
            discovery_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
            )
            .unwrap(),
            b"ok"
        );
        assert!(discovery_response(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok").is_err());
        assert!(
            discovery_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok"
            )
            .is_err()
        );
        assert!(
            discovery_response(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n"
            )
            .is_err()
        );
        assert!(discovery_response(b"HTTP/1.1 503 Unavailable\r\n\r\n").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn slow_command_delay_finishes_or_stops_on_cancellation() {
        let (cancel, cancelled) = tokio::sync::oneshot::channel::<()>();
        let wait = tokio::spawn(wait_slow_command(async {
            let _ = cancelled.await;
        }));
        tokio::time::advance(std::time::Duration::from_millis(50)).await;
        cancel.send(()).unwrap();
        assert!(!wait.await.unwrap());
        assert!(wait_slow_command(std::future::pending()).await);
    }

    #[test]
    fn uppercase_matches_simple_unicode_and_invalid_utf8() {
        assert_eq!(upper("café ß ᾀ".as_bytes()), "CAFÉ ß ᾈ".as_bytes());
        assert_eq!(upper(&[0xf0, 0x9f]), "��".as_bytes());
    }

    #[test]
    fn uppercase_matches_go_for_every_unicode_scalar() {
        let mut input = String::with_capacity(4 * 0x110000);
        for code in 0..=0x10ffff {
            if let Some(character) = char::from_u32(code) {
                input.push(character);
            }
        }
        // Digest of bytes.ToUpper over the same scalar sequence in Go.
        assert_eq!(
            hex(&Sha256::digest(upper(input.as_bytes()))),
            "e4644f8eb1f22685ca0b00c9025534794ed129525d9fd0c84a590c342983f9c2"
        );
    }

    #[test]
    fn burst_matches_reference_records() {
        let mut records = BurstRecords::new();
        let mut data = Vec::new();
        while data.len() < 3000 {
            data.extend_from_slice(&records.next_record());
        }
        assert_eq!(data.len(), 3345);
        assert_eq!(
            hex(&Sha256::digest(&data)),
            "5a7e4dd194305d7ed10073e44b4a5f5aea7103619f38591314da19dcb4b01156"
        );
    }

    #[test]
    fn large_burst_matches_go_record_sequence() {
        let mut records = BurstRecords::new();
        let mut hash = Sha256::new();
        let mut total = 0;
        while total < 1 << 20 {
            let record = records.next_record();
            total += record.len();
            hash.update(record);
        }
        // Digest of burstRecords(1 << 20) in the Go peer.
        assert_eq!(
            hex(&hash.finalize()),
            "d62568153680a45fb4c644bb28259f5bc1038bf49173be83ec82534ef298e199"
        );
    }

    #[test]
    fn flags_accept_go_syntax_and_reject_bad_keys() {
        let key = "12".repeat(32);
        let opts = options([format!("-allow={key}"), "-invite".into(), key.clone()]).unwrap();
        assert_eq!(parse_flag_key(&opts.allow).unwrap(), [0x12; 32]);
        assert_eq!(parse_flag_key(&opts.invite).unwrap(), [0x12; 32]);
        assert_eq!(parse_flag_key(&"AB".repeat(32)).unwrap(), [0xab; 32]);
        assert!(parse_flag_key("ab").is_err());
        let opts = options([
            "--allow=invalid".into(),
            "--inflate-oracle".into(),
            "-deflate-oracle=true".into(),
            "-inflate-oracle=0".into(),
            "-rtc-loopback".into(),
        ])
        .unwrap();
        assert!(opts.deflate_oracle);
        assert!(!opts.inflate_oracle);
        assert!(opts.rtc_loopback);
        assert!(
            !options(["-rtc-loopback=false".into()])
                .unwrap()
                .rtc_loopback
        );
        assert!(options(["-rtc-loopback=invalid".into()]).is_err());
        assert!(options(["-inflate-oracle=invalid".into()]).is_err());
        assert!(options(["-unknown".into()]).is_err());
        assert!(options(["---inflate-oracle".into()]).is_err());
        for flag in ["-h", "--help", "-help=ignored"] {
            assert!(options([flag.into(), "-unknown".into()]).unwrap().help);
        }
        assert!(!options(["--".into(), "-help".into()]).unwrap().help);
        let mut usage = Vec::new();
        print_usage(&mut usage, "peer").unwrap();
        let usage = String::from_utf8(usage).unwrap();
        assert!(usage.starts_with("Usage of peer:\n"));
        assert!(usage.contains("  -allow string\n"));
        assert!(usage.contains("  -deflate-oracle\n"));
        assert!(usage.contains("  -rtc-loopback\n"));
    }

    #[test]
    fn pairing_approvals_stop_at_the_reference_capacity() {
        let codes: GreetingCodes = Default::default();
        for value in 0u16..255 {
            let mut key = [0; 32];
            key[..2].copy_from_slice(&value.to_be_bytes());
            assert!(approve_pairing(&codes, key, format!("code-{value}")).allow);
        }
        let existing = [0; 32];
        assert!(approve_pairing(&codes, existing, "updated".into()).allow);
        let mut last = [0; 32];
        last[..2].copy_from_slice(&255u16.to_be_bytes());
        assert!(approve_pairing(&codes, last, "last".into()).allow);
        let mut extra = [0; 32];
        extra[..2].copy_from_slice(&256u16.to_be_bytes());
        assert!(!approve_pairing(&codes, extra, "extra".into()).allow);
        assert!(!approve_pairing(&codes, existing, "refused".into()).allow);
        let codes = codes.lock().unwrap();
        assert_eq!(codes.len(), 256);
        assert_eq!(codes.get(&existing).map(String::as_str), Some("updated"));
    }

    #[test]
    fn counter_matches_go_integer_parsing_and_overflow() {
        assert_eq!(increment_counter(b"-5"), "-4");
        assert_eq!(increment_counter(b"+5"), "6");
        assert_eq!(increment_counter(b"invalid"), "1");
        if isize::BITS == 64 {
            assert_eq!(increment_counter(b"9223372036854775808x"), "1");
            assert_eq!(increment_counter(b"-9223372036854775809x"), "1");
            assert_eq!(increment_counter(b"18446744073709551615x"), "1");
            assert_eq!(
                increment_counter(b"18446744073709551616x"),
                isize::MIN.to_string()
            );
            assert_eq!(
                increment_counter(b"18446744073709551616\xff"),
                isize::MIN.to_string()
            );
        }
        assert_eq!(increment_counter(b"++1"), "1");
        assert_eq!(increment_counter(b"\xff"), "1");
        assert_eq!(
            increment_counter(isize::MAX.to_string().as_bytes()),
            isize::MIN.to_string()
        );
        assert_eq!(
            increment_counter(b"999999999999999999999999999999999999"),
            isize::MIN.to_string()
        );
        assert_eq!(
            increment_counter(b"-999999999999999999999999999999999999"),
            (isize::MIN + 1).to_string()
        );
    }

    #[test]
    fn pattern_sizes_match_go_unsigned_decimal() {
        assert_eq!(pattern_size("0001-suffix"), Some(1));
        assert_eq!(pattern_size("4194304"), Some(4 << 20));
        for value in ["", "+1", "-1", "1x", "4194305", "4294967296"] {
            assert_eq!(pattern_size(value), None, "{value}");
        }
    }

    #[tokio::test]
    async fn input_lengths_are_checked_before_reading_bodies() {
        assert!(
            inflate(
                &mut ((MAX_ORACLE_INPUT + 1) as u32).to_be_bytes().as_slice(),
                &mut Vec::new()
            )
            .await
            .is_err()
        );
        assert!(
            deflate(
                &mut ((compress::MAX_BLOCK + 1) as u32).to_be_bytes().as_slice(),
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(header(&mut [0u8, 0].as_slice()).is_err());
    }
}

#[derive(Default)]
struct Options {
    help: bool,
    allow: String,
    invite: String,
    relay: Option<String>,
    guest: String,
    loopback_secret: Option<String>,
    discovery_relay: Option<String>,
    rtc_loopback: bool,
    inflate_oracle: bool,
    deflate_oracle: bool,
}

fn options(args: impl IntoIterator<Item = String>) -> Result<Options, Box<dyn std::error::Error>> {
    let mut args = args.into_iter();
    let mut options = Options::default();
    while let Some(arg) = args.next() {
        if arg == "--" || !arg.starts_with('-') || arg == "-" {
            break;
        }
        let flag = &arg[1..];
        let flag = flag.strip_prefix('-').unwrap_or(flag);
        if flag.starts_with('-') || flag.starts_with('=') {
            return Err(format!("bad flag syntax: {arg}").into());
        }
        let (name, inline) = flag
            .split_once('=')
            .map_or((flag, None), |(n, v)| (n, Some(v)));
        if matches!(name, "h" | "help") {
            options.help = true;
            break;
        }
        if matches!(name, "inflate-oracle" | "deflate-oracle" | "rtc-loopback") {
            let value = match inline.unwrap_or("true") {
                "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
                "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
                value => {
                    return Err(format!(
                        "invalid boolean value {value:?} for -{name}: parse error"
                    )
                    .into());
                }
            };
            match name {
                "inflate-oracle" => options.inflate_oracle = value,
                "deflate-oracle" => options.deflate_oracle = value,
                _ => options.rtc_loopback = value,
            }
            continue;
        }
        if !matches!(
            name,
            "allow" | "invite" | "guest" | "relay" | "discovery-relay" | "loopback-secret"
        ) {
            return Err(format!("flag provided but not defined: -{name}").into());
        }
        let value = match inline {
            Some(value) => value.to_owned(),
            None => args
                .next()
                .ok_or_else(|| format!("flag needs an argument: -{name}"))?,
        };
        match name {
            "allow" => options.allow = value,
            "invite" => options.invite = value,
            "guest" => options.guest = value,
            "relay" => options.relay = (!value.is_empty()).then_some(value),
            "discovery-relay" => options.discovery_relay = (!value.is_empty()).then_some(value),
            "loopback-secret" => options.loopback_secret = (!value.is_empty()).then_some(value),
            _ => return Err(format!("flag provided but not defined: -{name}").into()),
        }
    }
    Ok(options)
}

fn print_usage(output: &mut impl Write, program: &str) -> io::Result<()> {
    writeln!(output, "Usage of {program}:")?;
    writeln!(
        output,
        "  -allow string\n    \thex X25519 public key of the admitted client"
    )?;
    writeln!(
        output,
        "  -deflate-oracle\n    \tencode messages from stdin as one compressed stream direction, for differential tests, and exit"
    )?;
    writeln!(
        output,
        "  -discovery-relay string\n    \ta relay serving discovery at which a Node of a Network of its own lists itself, looked up there with the Go client"
    )?;
    writeln!(
        output,
        "  -guest string\n    \thex X25519 public key of an anonymous guest the forward target signs a share for"
    )?;
    writeln!(
        output,
        "  -inflate-oracle\n    \tdecode compressed stream directions from stdin, for differential tests, and exit"
    )?;
    writeln!(output, "  -invite string\n    \thex pairing secret")?;
    writeln!(
        output,
        "  -loopback-secret string\n    \tabsolute path of the loopback secret file every Network of the peer uses (keywire's default if empty)"
    )?;
    writeln!(
        output,
        "  -rtc-loopback\n    \tinclude loopback candidates in the echo Node WebRTC path"
    )?;
    writeln!(
        output,
        "  -relay string\n    \tanother relay the forward target registers at"
    )
}

fn parse_flag_key(value: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if value.len() != 64 {
        return Err("expected a 32-byte hex key".into());
    }
    Ok(keywire::identity::parse_key_hex(
        &value.to_ascii_lowercase(),
    )?)
}

fn now_ms() -> Result<i64, Box<dyn std::error::Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn roster(
    network: [u8; 32],
    records: &[Vec<u8>],
    now: i64,
) -> Result<std::sync::Arc<keywire::roster::store::Roster>, Box<dyn std::error::Error>> {
    use keywire::roster::store::{MemoryStore, Roster};
    use std::sync::Arc;
    let (roster, _) = Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now)?;
    roster.apply(records, now)?;
    Ok(Arc::new(roster))
}

fn grant(
    roster: &keywire::roster::store::Roster,
    signer: &keywire::identity::Signer,
    kind: keywire::roster::store::GrantKind,
    noise: [u8; 32],
    signing: Option<[u8; 32]>,
    name: &str,
    now: i64,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut grant = keywire::roster::store::Grant::new(kind);
    grant.noise = Some(noise.into());
    grant.raw_signing = signing;
    grant.name = name.into();
    if kind == keywire::roster::store::GrantKind::Member {
        grant.expires_ms = (now + 30 * 24 * 60 * 60 * 1000) as u64;
    }
    roster.grant(signer, &grant, now)?;
    Ok(())
}

struct RosterBackend(std::sync::Arc<keywire::roster::store::Roster>);
impl keywire::roster_sync::Backend for RosterBackend {
    fn snapshot(&self) -> Result<keywire::roster::state::State, keywire::roster::store::Error> {
        self.0.snapshot()
    }
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), keywire::roster::store::Error> {
        self.0.apply(records, now_ms().unwrap_or(0))?;
        Ok(())
    }
}
fn bind_roster_sync(network: &keywire::Network) -> Result<(), Box<dyn std::error::Error>> {
    let roster = network.roster().clone();
    let coordinator = keywire::roster_sync_trigger::Coordinator::new(
        roster.clone(),
        std::sync::Arc::new(RosterBackend(roster)),
        network.local_key(),
        Default::default(),
        Default::default(),
    )?;
    coordinator.bind(network)?;
    Ok(())
}

fn network(
    keypair: keywire::identity::Keypair,
    roster: std::sync::Arc<keywire::roster::store::Roster>,
    network: [u8; 32],
    secret: Option<std::sync::Arc<keywire::hostsecret::HostSecret>>,
    widest: bool,
    extensions: Vec<keywire::network::extension::Extension>,
) -> Result<keywire::Network, Box<dyn std::error::Error>> {
    network_with_passive(keypair, roster, network, secret, widest, extensions, false)
}

fn revocation_network(
    keypair: keywire::identity::Keypair,
    roster: std::sync::Arc<keywire::roster::store::Roster>,
    network: [u8; 32],
    secret: Option<std::sync::Arc<keywire::hostsecret::HostSecret>>,
) -> Result<keywire::Network, Box<dyn std::error::Error>> {
    network_with_passive(keypair, roster, network, secret, false, vec![], true)
}

fn network_with_passive(
    keypair: keywire::identity::Keypair,
    roster: std::sync::Arc<keywire::roster::store::Roster>,
    network: [u8; 32],
    secret: Option<std::sync::Arc<keywire::hostsecret::HostSecret>>,
    widest: bool,
    extensions: Vec<keywire::network::extension::Extension>,
    passive: bool,
) -> Result<keywire::Network, Box<dyn std::error::Error>> {
    use keywire::{
        Limits,
        compress::negotiation::Mode,
        connection::{FEATURE_ENCODINGS, HandshakeConfig},
        network::Config,
    };
    let mut limits = Limits::default();
    if widest {
        limits.stream_window = 16 << 20;
        limits.conn_window = 64 << 20;
    }
    let node = keywire::Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "interop".into(),
            network,
            keypair,
            features: FEATURE_ENCODINGS,
            timeout: limits.handshake_timeout,
            loopback: None,
        },
        host_secret: secret,
        domain: Default::default(),
        roster,
        limits,
        compression: Mode::Auto,
        passive,
        extensions,
    })?;
    bind_roster_sync(&node)?;
    Ok(node)
}

async fn write_all(
    stream: &keywire::Stream,
    mut data: &[u8],
) -> Result<(), keywire::connection_stream::StreamError> {
    while !data.is_empty() {
        let n = stream.write(data).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "stream write returned zero",
            )
            .into());
        }
        data = &data[n..];
    }
    Ok(())
}

const BURST_WORDS: &str = "the a to of and in is it that for on with as this be are you function return error value file line test go type string int data stream message chunk buffer read write open close config limit default window session peer key node relay path frame record handler context result status request response json proto field index count size bytes";

struct BurstRecords {
    state: u128,
    words: Vec<&'static str>,
    sequence: usize,
    hxm: f64,
    hx0minus_hxm: f64,
    s: f64,
}
impl BurstRecords {
    fn h(x: f64) -> f64 {
        let one_minus_q = 1.0 - 1.2f64;
        (one_minus_q * (2.0 + x).ln()).exp() / one_minus_q
    }
    fn hinv(x: f64) -> f64 {
        let one_minus_q = 1.0 - 1.2f64;
        ((1.0 / one_minus_q * (one_minus_q * x).ln()).exp()) - 2.0
    }
    fn new() -> Self {
        let words: Vec<_> = BURST_WORDS.split_ascii_whitespace().collect();
        let hxm = Self::h((words.len() - 1) as f64 + 0.5);
        let hx0minus_hxm = Self::h(0.5) - (-1.2 * 2.0f64.ln()).exp() - hxm;
        let s = 1.0 - Self::hinv(Self::h(1.5) - (-1.2 * 3.0f64.ln()).exp());
        Self {
            state: (7u128 << 64) | 7,
            words,
            sequence: 0,
            hxm,
            hx0minus_hxm,
            s,
        }
    }
    fn random(&mut self) -> u64 {
        const MUL: u128 = (2549297995355413924u128 << 64) | 4865540595714422341;
        const INC: u128 = (6364136223846793005u128 << 64) | 1442695040888963407;
        self.state = self.state.wrapping_mul(MUL).wrapping_add(INC);
        let low = self.state as u64;
        let mut high = (self.state >> 64) as u64;
        high ^= high >> 32;
        high = high.wrapping_mul(0xda942042e4dd58b5);
        high ^= high >> 48;
        high.wrapping_mul(low | 1)
    }
    fn below(&mut self, n: u64) -> u64 {
        loop {
            let product = u128::from(self.random()) * u128::from(n);
            if product as u64 >= n.wrapping_neg() % n {
                return (product >> 64) as u64;
            }
        }
    }
    fn zipf(&mut self) -> usize {
        loop {
            let random = (self.random() & ((1u64 << 53) - 1)) as f64 / (1u64 << 53) as f64;
            let ur = self.hxm + random * self.hx0minus_hxm;
            let x = Self::hinv(ur);
            let k = (x + 0.5).floor();
            if k - x <= self.s || ur >= Self::h(k + 0.5) - (-1.2 * (k + 2.0).ln()).exp() {
                return k as usize;
            }
        }
    }
    fn next_record(&mut self) -> Vec<u8> {
        let target = 700 + self.below(500) as usize;
        let mut text = String::with_capacity(1208);
        while text.len() < target {
            let index = self.zipf();
            text.push_str(self.words[index]);
            text.push(' ');
        }
        let author = (self.random() >> 32) as u32 % 64;
        let body = format!(
            "{{\"seq\":{},\"ts\":{},\"kind\":\"entry\",\"author\":\"{author:08x}\",\"text\":\"{text}\"}}",
            self.sequence,
            1_700_000_000_000u64 + self.sequence as u64 * 37
        );
        self.sequence += 1;
        let mut record = Vec::with_capacity(body.len() + 4);
        record.extend_from_slice(&(body.len() as u32).to_be_bytes());
        record.extend_from_slice(body.as_bytes());
        record
    }
}

async fn echo(stream: keywire::Stream) {
    let mut buffer = [0u8; 32768];
    let Ok(mut n) = stream.read(&mut buffer).await else {
        return;
    };
    if let Some(rest) = buffer[..n].strip_prefix(b"keywire-burst ") {
        if let Ok(total) = std::str::from_utf8(rest)
            .unwrap_or("")
            .trim()
            .parse::<usize>()
            && total > 0
            && total <= 1 << 30
        {
            let mut records = BurstRecords::new();
            let mut sent = 0;
            while sent < total {
                let record = records.next_record();
                sent += record.len();
                if write_all(&stream, &record).await.is_err() {
                    return;
                }
            }
        }
    } else if let Some(rest) = buffer[..n].strip_prefix(b"keywire-drain\n") {
        let mut total = rest.len() as u64;
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) => {
                    let _ = write_all(&stream, total.to_string().as_bytes()).await;
                    break;
                }
                Ok(n) => total = total.saturating_add(n as u64),
                Err(_) => break,
            }
        }
    } else {
        while n > 0 {
            if write_all(&stream, &buffer[..n]).await.is_err() {
                return;
            }
            match stream.read(&mut buffer).await {
                Ok(read) => n = read,
                Err(_) => return,
            }
        }
    }
    let _ = stream.close_write().await;
}

#[derive(Default)]
struct PatternBlobs {
    cut: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

fn pattern_size(suffix: &str) -> Option<usize> {
    let n = suffix.split('-').next().unwrap_or("");
    if n.is_empty() || !n.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    n.parse::<usize>().ok().filter(|&size| size <= 4 << 20)
}

struct MemoryBlob {
    data: Vec<u8>,
    digest: [u8; 32],
    hashes: Vec<[u8; 32]>,
    fail_past: Option<usize>,
}
impl keywire::state::query_server::BlobReader for MemoryBlob {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }
    fn digest(&self) -> [u8; 32] {
        self.digest
    }
    fn hashes(&mut self) -> Result<Vec<[u8; 32]>, keywire::state::query_server::BlobError> {
        Ok(self.hashes.clone())
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let offset = usize::try_from(offset).map_err(|_| io::Error::other("offset too large"))?;
        if self.fail_past.is_some_and(|limit| offset >= limit) {
            return Err(io::Error::other("blob read cut off"));
        }
        let source = self
            .data
            .get(offset..)
            .ok_or_else(|| io::Error::other("offset too large"))?;
        let n = source.len().min(output.len());
        output[..n].copy_from_slice(&source[..n]);
        Ok(n)
    }
}
impl keywire::state::query_server::BlobSource for PatternBlobs {
    fn open_blob(
        &self,
        _: keywire::state::query_server::QueryContext,
        _: keywire::network::Peer,
        name: &str,
        variant: &[u8],
    ) -> Result<
        Option<Box<dyn keywire::state::query_server::BlobReader>>,
        keywire::state::query_server::BlobError,
    > {
        use keywire::state::query_server::BlobError;
        let (kind, suffix) = name.split_once('/').ok_or(BlobError::Internal)?;
        let Some(size) = pattern_size(suffix) else {
            return Ok(None);
        };
        let mut data: Vec<u8> = if variant.is_empty() {
            (0..size).map(|i| i as u8).collect()
        } else {
            variant.iter().rev().copied().collect()
        };
        let (digest, hashes) =
            keywire::state::blobtree::hash_blob(data.as_slice(), data.len() as u64, 64 << 10)
                .map_err(|_| BlobError::Internal)?;
        let mut fail_past = None;
        if variant.is_empty() && kind == "corrupt" && !data.is_empty() {
            let last = data.len() - 1;
            data[last] ^= 0xff;
        }
        if variant.is_empty() && kind == "cut" {
            let mut cut = self.cut.lock().map_err(|_| BlobError::Internal)?;
            if !cut.contains(name) {
                if cut.len() >= 4096 {
                    return Err(BlobError::Internal);
                }
                cut.insert(name.to_owned());
                fail_past = Some(64 << 10);
            }
        }
        Ok(Some(Box::new(MemoryBlob {
            data,
            digest,
            hashes,
            fail_past,
        })))
    }
}

const PEER_BLOB_LIMIT: u64 = 4 << 20;
const PEER_BLOB_CHUNK: usize = 64 << 10;
const MAX_PARTIAL_UPLOADS: usize = 16;
const MAX_KEPT_BLOBS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct UploadKey {
    peer: [u8; 32],
    prefix: String,
    size: u64,
    digest: [u8; 32],
}
struct PartialUpload {
    data: Vec<u8>,
    held: usize,
    cut_once: bool,
}
#[derive(Default)]
struct KeptData {
    blobs: std::collections::BTreeMap<String, std::sync::Arc<MemoryBlob>>,
    partial: std::collections::BTreeMap<UploadKey, std::sync::Arc<std::sync::Mutex<PartialUpload>>>,
}
#[derive(Default, Clone)]
struct KeptBlobs(std::sync::Arc<std::sync::Mutex<KeptData>>);
struct KeptUpload {
    kept: KeptBlobs,
    key: UploadKey,
    partial: std::sync::Arc<std::sync::Mutex<PartialUpload>>,
    cut: bool,
}
struct KeptReader(std::sync::Arc<MemoryBlob>);
impl keywire::state::query_server::BlobReader for KeptReader {
    fn size(&self) -> u64 {
        self.0.data.len() as u64
    }
    fn digest(&self) -> [u8; 32] {
        self.0.digest
    }
    fn hashes(&mut self) -> Result<Vec<[u8; 32]>, keywire::state::query_server::BlobError> {
        Ok(self.0.hashes.clone())
    }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
        let offset = usize::try_from(offset).map_err(|_| io::Error::other("offset too large"))?;
        let source = self
            .0
            .data
            .get(offset..)
            .ok_or_else(|| io::Error::other("offset too large"))?;
        let n = output.len().min(source.len());
        output[..n].copy_from_slice(&source[..n]);
        Ok(n)
    }
}
impl keywire::state::query_server::BlobSource for KeptBlobs {
    fn open_blob(
        &self,
        _: keywire::state::query_server::QueryContext,
        _: keywire::network::Peer,
        name: &str,
        _: &[u8],
    ) -> Result<
        Option<Box<dyn keywire::state::query_server::BlobReader>>,
        keywire::state::query_server::BlobError,
    > {
        let state = self
            .0
            .lock()
            .map_err(|_| keywire::state::query_server::BlobError::Internal)?;
        Ok(state.blobs.get(name).map(|blob| {
            Box::new(KeptReader(blob.clone())) as Box<dyn keywire::state::query_server::BlobReader>
        }))
    }
}
impl keywire::state::query_server::BlobSink for KeptBlobs {
    fn begin_blob(
        &self,
        _: keywire::state::query_server::QueryContext,
        peer: keywire::network::Peer,
        prefix: &str,
        size: u64,
        digest: [u8; 32],
    ) -> Result<
        Box<dyn keywire::state::query_server::BlobUpload>,
        keywire::state::query_server::BlobError,
    > {
        use keywire::state::query_server::BlobError;
        if size > PEER_BLOB_LIMIT {
            return Err(BlobError::Rejected {
                code: "too_large".into(),
                message: "kept/ takes at most 4 MiB".into(),
            });
        }
        let key = UploadKey {
            peer: peer.key,
            prefix: prefix.to_owned(),
            size,
            digest,
        };
        let mut state = self.0.lock().map_err(|_| BlobError::Internal)?;
        if !state.partial.contains_key(&key) {
            if state.partial.len() >= MAX_PARTIAL_UPLOADS {
                return Err(BlobError::Rejected {
                    code: "busy".into(),
                    message: "too many uploads in progress".into(),
                });
            }
            state.partial.insert(
                key.clone(),
                std::sync::Arc::new(std::sync::Mutex::new(PartialUpload {
                    data: vec![0; size as usize],
                    held: 0,
                    cut_once: false,
                })),
            );
        }
        let partial = state.partial.get(&key).ok_or(BlobError::Internal)?.clone();
        let cut = {
            let mut upload = partial.lock().map_err(|_| BlobError::Internal)?;
            let cut = prefix == "cut/" && !upload.cut_once;
            upload.cut_once = true;
            cut
        };
        Ok(Box::new(KeptUpload {
            kept: self.clone(),
            key,
            partial,
            cut,
        }))
    }
}
impl keywire::state::query_server::BlobUpload for KeptUpload {
    fn held(&self) -> u64 {
        self.partial.lock().map_or(0, |partial| partial.held as u64)
    }
    fn write_chunk(
        &mut self,
        _: keywire::state::query_server::QueryContext,
        index: u64,
        data: &[u8],
    ) -> Result<(), keywire::state::query_server::BlobError> {
        use keywire::state::query_server::BlobError;
        if self.cut && index > 0 {
            return Err(BlobError::Internal);
        }
        let offset = usize::try_from(index)
            .ok()
            .and_then(|i| i.checked_mul(PEER_BLOB_CHUNK))
            .ok_or(BlobError::Internal)?;
        let end = offset.checked_add(data.len()).ok_or(BlobError::Internal)?;
        let mut partial = self.partial.lock().map_err(|_| BlobError::Internal)?;
        let dst = partial
            .data
            .get_mut(offset..end)
            .ok_or(BlobError::Internal)?;
        dst.copy_from_slice(data);
        partial.held = end;
        Ok(())
    }
    fn commit(
        &mut self,
        _: keywire::state::query_server::QueryContext,
        hashes: &[[u8; 32]],
    ) -> Result<String, keywire::state::query_server::BlobError> {
        use keywire::state::query_server::BlobError;
        let name = format!("kept/{}", hex(&self.key.digest));
        let mut state = self.kept.0.lock().map_err(|_| BlobError::Internal)?;
        if !state.blobs.contains_key(&name) && state.blobs.len() >= MAX_KEPT_BLOBS {
            return Err(BlobError::Rejected {
                code: "full".into(),
                message: "too many blobs kept".into(),
            });
        }
        let partial = self.partial.lock().map_err(|_| BlobError::Internal)?;
        state.partial.remove(&self.key);
        state.blobs.insert(
            name.clone(),
            std::sync::Arc::new(MemoryBlob {
                data: partial.data.clone(),
                digest: self.key.digest,
                hashes: hashes.to_vec(),
                fail_past: None,
            }),
        );
        Ok(name)
    }
    fn abort(&mut self, _: keywire::state::query_server::QueryContext) {}
}

fn bad_payload(count: usize) -> keywire::state::owned::commands::HandlerError {
    keywire::state::owned::commands::HandlerError::Rejected {
        code: "bad_payload".into(),
        message: format!("want {count} fields"),
    }
}

fn increment_counter(value: &[u8]) -> String {
    // strconv.Atoi parses the unsigned magnitude before applying its sign.
    // In particular, syntax after a signed overflow is still checked until
    // the unsigned magnitude itself overflows.
    let (negative, digits) = match value.first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    let mut magnitude = 0usize;
    let mut overflow = false;
    let mut invalid = digits.is_empty();
    for &byte in digits {
        if !byte.is_ascii_digit() {
            invalid = true;
            break;
        }
        match magnitude
            .checked_mul(10)
            .and_then(|n| n.checked_add(usize::from(byte - b'0')))
        {
            Some(n) => magnitude = n,
            None => {
                overflow = true;
                break;
            }
        }
    }
    let number = if invalid {
        0
    } else if negative {
        let minimum_magnitude = (isize::MAX as usize) + 1;
        if overflow || magnitude >= minimum_magnitude {
            isize::MIN
        } else {
            -(magnitude as isize)
        }
    } else if overflow || magnitude > isize::MAX as usize {
        isize::MAX
    } else {
        magnitude as isize
    };
    number.wrapping_add(1).to_string()
}

async fn wait_slow_command(cancelled: impl std::future::Future<Output = ()>) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(std::time::Duration::from_millis(300)) => true,
        _ = cancelled => false,
    }
}
fn split_fields(
    payload: &[u8],
    count: usize,
) -> Result<Vec<&[u8]>, keywire::state::owned::commands::HandlerError> {
    let fields: Vec<_> = payload.splitn(count, |b| *b == 0).collect();
    if fields.len() != count {
        return Err(bad_payload(count));
    }
    Ok(fields)
}

// Go's simple uppercase mapping differs from Rust's full casing for these
// Greek characters. Both toolchains are pinned by the repository.
const SIMPLE_UPPER_OVERRIDES: &[(u32, u32)] = &[
    (0x1f80, 0x1f88),
    (0x1f81, 0x1f89),
    (0x1f82, 0x1f8a),
    (0x1f83, 0x1f8b),
    (0x1f84, 0x1f8c),
    (0x1f85, 0x1f8d),
    (0x1f86, 0x1f8e),
    (0x1f87, 0x1f8f),
    (0x1f90, 0x1f98),
    (0x1f91, 0x1f99),
    (0x1f92, 0x1f9a),
    (0x1f93, 0x1f9b),
    (0x1f94, 0x1f9c),
    (0x1f95, 0x1f9d),
    (0x1f96, 0x1f9e),
    (0x1f97, 0x1f9f),
    (0x1fa0, 0x1fa8),
    (0x1fa1, 0x1fa9),
    (0x1fa2, 0x1faa),
    (0x1fa3, 0x1fab),
    (0x1fa4, 0x1fac),
    (0x1fa5, 0x1fad),
    (0x1fa6, 0x1fae),
    (0x1fa7, 0x1faf),
    (0x1fb3, 0x1fbc),
    (0x1fc3, 0x1fcc),
    (0x1ff3, 0x1ffc),
];
fn upper(bytes: &[u8]) -> Vec<u8> {
    fn append(out: &mut String, text: &str) {
        for character in text.chars() {
            let code = character as u32;
            if let Ok(index) = SIMPLE_UPPER_OVERRIDES.binary_search_by_key(&code, |entry| entry.0)
                && let Some(mapped) = char::from_u32(SIMPLE_UPPER_OVERRIDES[index].1)
            {
                out.push(mapped);
                continue;
            }
            let mut uppercase = character.to_uppercase();
            if let Some(first) = uppercase.next() {
                if uppercase.next().is_none() {
                    out.push(first);
                } else {
                    out.push(character);
                }
            }
        }
    }
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(text) => {
                append(&mut out, text);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                if let Ok(text) = std::str::from_utf8(&remaining[..valid]) {
                    append(&mut out, text);
                }
                out.push(char::REPLACEMENT_CHARACTER);
                remaining = &remaining[valid + 1..];
            }
        }
    }
    out.into_bytes()
}

#[derive(Default)]
struct Admissions {
    admitted: usize,
    released: usize,
    held: usize,
}

fn admit(
    counts: std::sync::Arc<std::sync::Mutex<Admissions>>,
    size: usize,
) -> keywire::state::query_server::Admission {
    use keywire::state::query_server::{Admission, Rejection};
    if size == 13 {
        return Admission::rejected(
            Rejection {
                code: "over_quota".into(),
                message: "declared 13".into(),
            },
            None,
        );
    }
    {
        let mut c = counts.lock().unwrap_or_else(|e| e.into_inner());
        c.admitted += 1;
        c.held += size;
    }
    Admission::accepted(Some(Box::new(move || {
        let mut c = counts.lock().unwrap_or_else(|e| e.into_inner());
        c.released += 1;
        c.held -= size;
    })))
}

#[cfg(test)]
struct SharedReplica {
    index: keywire::state::shared::Index,
    limits: keywire::state::limits::Limits,
    frame: usize,
}
#[cfg(test)]
impl SharedReplica {
    fn new(limits: keywire::state::limits::Limits) -> Result<Self, Box<dyn std::error::Error>> {
        let shared = keywire::state::limits::SharedLimits {
            max_value: 256 << 10,
            max_bytes: 4 << 20,
            ..Default::default()
        }
        .with_defaults(limits)?;
        Ok(Self {
            index: keywire::state::shared::Index::with_state_limits(
                "shared".into(),
                shared,
                limits,
            )?,
            limits,
            frame: keywire::state::limits::frame_bound(limits, &[shared])?,
        })
    }
    fn summary(&self, include: bool) -> keywire::proto::state::SyncSummary {
        let collections = if include {
            vec![keywire::proto::state::CollectionDigests {
                collection: "shared".into(),
                buckets: self
                    .index
                    .digests()
                    .iter()
                    .map(|digest| digest.to_vec().into())
                    .collect(),
            }]
        } else {
            Vec::new()
        };
        keywire::proto::state::SyncSummary { collections }
    }
    fn counts(&self) -> keywire::state::wire::Counts {
        keywire::state::wire::Counts {
            page_entries: self.limits.page_entries as usize,
            max_collections: self.limits.max_collections as usize,
        }
    }
}

fn state_extension() -> Result<keywire::network::extension::Extension, Box<dyn std::error::Error>> {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelHandlerError, ChannelRoutes, QueryServer, Rejection},
    };
    use std::sync::{Arc, Mutex};
    let limits = Limits {
        chunk_size: 64 << 10,
        max_blob: 4 << 20,
        ..Default::default()
    }
    .with_defaults()?;
    let timeouts = Timeouts {
        debounce: std::time::Duration::from_millis(10),
        ..Default::default()
    };
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        owned::{
            OwnedState,
            commands::{Commands, HandlerError},
        },
        query_server::CommandRoutes,
        store::{MemLimits, MemStore},
    };
    let access = Access::MEMBERS | Access::NODES;
    let mut coll = Collection::owned("coll-", access);
    coll.prefix = true;
    let mut multi = Collection::owned("multi-", access);
    multi.prefix = true;
    let mut shared = Collection::shared("shared");
    shared.participants = Participants::Admitted;
    shared.shared = keywire::state::limits::SharedLimits {
        max_value: 256 << 10,
        max_bytes: 4 << 20,
        ..Default::default()
    };
    let declarations = Declarations::new(
        vec![coll, multi, Collection::owned("counters", access), shared],
        limits,
        4,
    )?;
    let owned = Arc::new(OwnedState::open(
        Arc::new(MemStore::new(MemLimits::default())?),
        declarations,
        limits,
    )?);
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(owned.clone())?),
        std::time::Duration::ZERO,
        8,
    )?;
    commands.handle(
        "put",
        access,
        RequestOptions::default(),
        |_, _, _, payload, tx| {
            let fields = split_fields(payload, 3)?;
            let collection = std::str::from_utf8(fields[0])
                .map_err(|_| HandlerError::Failed(keywire::state::owned::Error::Invalid))?;
            let id = std::str::from_utf8(fields[1])
                .map_err(|_| HandlerError::Failed(keywire::state::owned::Error::Invalid))?;
            tx.put(collection, id, fields[2])?;
            Ok(())
        },
    )?;
    commands.handle(
        "delete",
        access,
        RequestOptions::default(),
        |_, _, _, payload, tx| {
            let fields = split_fields(payload, 2)?;
            let collection = std::str::from_utf8(fields[0])
                .map_err(|_| HandlerError::Failed(keywire::state::owned::Error::Invalid))?;
            let id = std::str::from_utf8(fields[1])
                .map_err(|_| HandlerError::Failed(keywire::state::owned::Error::Invalid))?;
            tx.delete(collection, id)?;
            Ok(())
        },
    )?;
    commands.handle(
        "slow-incr",
        access,
        RequestOptions::default(),
        |mut ctx, _, _, payload, tx| {
            let finished = tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(wait_slow_command(ctx.cancelled()))
            });
            if !finished || ctx.is_cancelled() {
                return Err(HandlerError::Failed(keywire::state::owned::Error::Stopped));
            }
            let id = std::str::from_utf8(payload)
                .map_err(|_| HandlerError::Failed(keywire::state::owned::Error::Invalid))?;
            let current = tx.get("counters", id)?.unwrap_or_default();
            tx.put("counters", id, increment_counter(&current).as_bytes())?;
            Ok(())
        },
    )?;
    commands.handle(
        "refuse",
        access,
        RequestOptions::default(),
        |_, _, _, _, _| {
            Err(HandlerError::Rejected {
                code: "refused".into(),
                message: "always".into(),
            })
        },
    )?;
    commands.handle(
        "fail",
        access,
        RequestOptions::default(),
        |_, _, _, _, _| Err(HandlerError::Failed(keywire::state::owned::Error::Stopped)),
    )?;
    let counts = Arc::new(Mutex::new(Admissions::default()));
    let c = counts.clone();
    let opts = RequestOptions {
        max_payload: Some(16),
        ..Default::default()
    };
    commands.handle_with_admission(
        "admitted",
        access,
        opts,
        |_, _, _, _, _| Ok(()),
        move |_, _, _, size| {
            let counts = c.clone();
            async move { admit(counts, size) }
        },
    )?;
    let log_routes = keywire::state::query_server::LogRoutes::new(limits, 1)?;
    let wake = Arc::downgrade(&log_routes);
    let logs = Arc::new(keywire::state::logs::MemLogs::new(
        keywire::state::logs::MemLogsLimits {
            logs: 4096,
            entries: 1 << 16,
            bytes: 64 << 20,
            // An unreachable wire name is stored as a NUL and its hex bytes.
            // Command payloads are bounded before reaching this handler.
            name_bytes: 1 + 2 * limits.max_payload as usize,
        },
        move |name| {
            if let Some(routes) = wake.upgrade() {
                routes.notify(name);
            }
        },
    )?);
    log_routes.register("", access, false, logs.clone())?;
    commands.handle(
        "append",
        access,
        RequestOptions::default(),
        move |_, _, _, payload, _| {
            let mut parts = payload.split(|byte| *byte == 0);
            let raw_name = parts.next().unwrap_or_default();
            let encoded;
            let name = match std::str::from_utf8(raw_name) {
                Ok(name) if keywire::state::shared::valid_name(name, limits.max_name as usize) => {
                    name
                }
                _ => {
                    encoded = format!("\0{}", hex(raw_name));
                    &encoded
                }
            };
            // The payload limit fixes the upper bound on the number of fields.
            let entries: Vec<&[u8]> = parts.collect();
            logs.append(name, &entries)
                .map_err(|_| HandlerError::Failed(keywire::state::owned::Error::Full))?;
            Ok(())
        },
    )?;
    let server = QueryServer::new_with_commands_and_logs(
        16, limits, timeouts, 8, commands, log_routes, None,
    )?;
    server.serve_collections(owned.clone())?;
    server.handle(
        "shared-get",
        access,
        RequestOptions::default(),
        move |_, args| {
            let owned = owned.clone();
            async move {
                let Ok(id) = std::str::from_utf8(&args) else {
                    return Ok(b"absent".to_vec());
                };
                match owned.get("shared", id) {
                    Ok(Some(row)) => {
                        let mut result = b"live:".to_vec();
                        result.extend_from_slice(&row.data);
                        Ok(result)
                    }
                    Ok(None) => Ok(b"absent".to_vec()),
                    Err(_) => Err(Rejection {
                        code: "internal".into(),
                        message: "the request failed".into(),
                    }),
                }
            }
        },
    )?;
    server.handle(
        "upper",
        access,
        RequestOptions::default(),
        |_, args| async move {
            if args.is_empty() {
                return Err(Rejection {
                    code: "invalid".into(),
                    message: "nothing to answer".into(),
                });
            }
            Ok(upper(&args))
        },
    )?;
    let c = counts.clone();
    server.handle(
        "admissions",
        access,
        RequestOptions::default(),
        move |_, _| {
            let counts = c.clone();
            async move {
                let c = counts.lock().unwrap_or_else(|e| e.into_inner());
                Ok(format!("{} {} {}", c.admitted, c.released, c.held).into_bytes())
            }
        },
    )?;
    let c = counts.clone();
    server.handle_with_admission(
        "admitted",
        access,
        opts,
        |_, args| async move { Ok(args) },
        move |_, _, size| {
            let counts = c.clone();
            async move { admit(counts, size) }
        },
    )?;
    let channels = ChannelRoutes::new(limits, timeouts.with_defaults()?.request, 2)?;
    channels.handle(
        "echo",
        access,
        RequestOptions::default(),
        |_, _, payload, channel| async move {
            if payload == b"refuse" {
                return Err(ChannelHandlerError::Rejected {
                    code: "refused".into(),
                    message: "refused".into(),
                });
            }
            channel
                .send(&payload)
                .await
                .map_err(|_| ChannelHandlerError::Internal)?;
            while let Some(message) = channel
                .recv()
                .await
                .map_err(|_| ChannelHandlerError::Internal)?
            {
                let upper = upper(&message);
                channel
                    .send(&upper)
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)?;
            }
            Ok(())
        },
    )?;
    let c = counts.clone();
    channels.handle_with_admission(
        "admitted",
        access,
        opts,
        |_, _, payload, channel| async move {
            channel
                .send(&payload)
                .await
                .map_err(|_| ChannelHandlerError::Internal)
        },
        move |_, _, _, size| {
            let counts = c.clone();
            async move { admit(counts, size) }
        },
    )?;
    server.serve_channels(channels)?;
    let blob_routes = keywire::state::query_server::BlobRoutes::new(limits, timeouts, 4)?;
    let pattern = Arc::new(PatternBlobs::default());
    for prefix in ["blob/", "corrupt/", "cut/"] {
        blob_routes.source(prefix, access, false, pattern.clone())?;
    }
    let kept = Arc::new(KeptBlobs::default());
    blob_routes.source("kept/", access, false, kept.clone())?;
    blob_routes.sink("kept/", access, kept.clone())?;
    blob_routes.sink("cut/", access, kept)?;
    server.serve_blobs(blob_routes)?;
    Ok(server.extension()?)
}

fn check_statement(roster: &keywire::roster::store::Roster, data: &[u8]) -> String {
    let result = keywire::statement::Statement::parse(data).and_then(|statement| {
        let state = roster
            .snapshot()
            .map_err(|_| keywire::statement::Error::Proof)?;
        state.verify_statement(&statement, "interop.check", now_ms().unwrap_or(0))
    });
    match result {
        Ok(who) => {
            let role = match who.role {
                keywire::roster::state::Role::Member => 1,
                keywire::roster::state::Role::Owner => 2,
                keywire::roster::state::Role::Guest => 3,
            };
            format!("ok {role} {}", hex(&who.noise))
        }
        Err(error) => format!(
            "error {}",
            error
                .to_string()
                .strip_prefix("statement: ")
                .unwrap_or("proof")
        ),
    }
}

fn statement_extension(
    roster: std::sync::Arc<keywire::roster::store::Roster>,
) -> Result<keywire::network::extension::Extension, Box<dyn std::error::Error>> {
    Ok(keywire::network::extension::Extension::new(
        18,
        move |_, stream| {
            let roster = roster.clone();
            async move {
                let operation = async {
                    let mut data = Vec::with_capacity(keywire::statement::MAX_SIZE + 1);
                    let mut buffer = [0; 512];
                    while data.len() <= keywire::statement::MAX_SIZE {
                        let remaining = keywire::statement::MAX_SIZE + 1 - data.len();
                        let n = match stream.read(&mut buffer[..remaining.min(512)]).await {
                            Ok(n) => n,
                            Err(_) => return false,
                        };
                        if n == 0 {
                            break;
                        }
                        data.extend_from_slice(&buffer[..n]);
                    }
                    let answer = check_statement(&roster, &data);
                    let _ = write_all(&stream, answer.as_bytes()).await;
                    let _ = stream.close().await;
                    true
                };
                if !matches!(
                    tokio::time::timeout(std::time::Duration::from_secs(10), operation).await,
                    Ok(true)
                ) {
                    let _ = stream.reset(keywire::mux::CODE_CANCEL).await;
                }
            }
        },
    )?)
}

const ECHO_SHARE: [u8; 16] = [b'e', b'c', b'h', b'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

#[derive(Debug)]
struct EchoAuthority;
impl keywire::guest_server::Authority for EchoAuthority {
    fn admit(
        &self,
        token: &keywire::guest::Token,
        _: keywire::guest::Grantee,
    ) -> keywire::guest::rosters::ShareDecision {
        keywire::guest::rosters::ShareDecision {
            honored: token.payload.share_id.as_ref() == ECHO_SHARE,
            value: keywire::guest::rosters::ShareGrant {
                grant: b"echo".to_vec(),
                expires_ms: 0,
            },
        }
    }
    fn accept(
        &self,
        _: keywire::guest_invite_runtime::AcceptRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Vec<u8>, keywire::guest_invite_runtime::AcceptError>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async { Err(keywire::guest_invite_runtime::AcceptError::Refused) })
    }
}

fn guest_echo_extension()
-> Result<keywire::network::extension::Extension, keywire::network::extension::InvalidService> {
    Ok(
        keywire::network::extension::Extension::new(17, |conn, stream| async move {
            let Some(guest) = conn.guest_peer() else {
                let _ = stream.reset(keywire::mux::CODE_CANCEL).await;
                return;
            };
            let mut response = guest.grant.clone().unwrap_or_default();
            response.extend_from_slice(b": ");
            let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                let mut buffer = [0u8; 4096];
                let mut received = 0usize;
                while received < 1 << 16 {
                    let bound = (1 << 16) - received;
                    let count = stream.read(&mut buffer[..bound.min(4096)]).await?;
                    if count == 0 {
                        break;
                    }
                    response.extend_from_slice(&buffer[..count]);
                    received += count;
                }
                write_all(&stream, &response).await?;
                stream.close().await
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                let _ = stream.reset(keywire::mux::CODE_CANCEL).await;
            }
        })?
        .serve_guests(true)
        .on_connected(|conn, _| {
            if conn.guest_peer().is_none() {
                return;
            }
            tokio::spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    if let Ok(stream) = conn.open_extension_stream(17, false).await {
                        let _ = write_all(&stream, b"hello guest").await;
                        let _ = stream.close().await;
                    }
                })
                .await;
            });
        }),
    )
}

fn guest_server(
    network: [u8; 32],
    keypair: keywire::identity::Keypair,
    roster: std::sync::Arc<keywire::roster::store::Roster>,
    authority: std::sync::Arc<dyn keywire::guest_server::Authority>,
    domain: keywire::identity::Domain,
) -> Result<keywire::guest_server::GuestServer, Box<dyn std::error::Error>> {
    let limits = keywire::Limits::default();
    Ok(keywire::guest_server::GuestServer::new(
        keywire::guest_server::Config {
            handshake: keywire::connection::HandshakeConfig {
                app: "interop".into(),
                network,
                keypair,
                features: keywire::connection::FEATURE_ENCODINGS,
                timeout: limits.handshake_timeout,
                loopback: None,
            },
            roster,
            domain,
            authority,
            guest_rosters: Some(std::sync::Arc::new(
                keywire::guest::MemoryGuestRosterStore::new(limits.max_guest_networks)?,
            )),
            anonymous_only: false,
            limits,
            compression: keywire::compress::negotiation::Mode::Auto,
            invite_timeout: std::time::Duration::ZERO,
            revocation_timeout: std::time::Duration::ZERO,
            on_roster_error: None,
        },
    )?)
}

fn attach_guests(
    network: &keywire::Network,
    server: keywire::guest_server::GuestServer,
) -> Result<(), keywire::network::Error> {
    network.attach_guest_server(server.clone())?;
    let network = network.clone();
    tokio::spawn(async move {
        let mut changes = network.watch();
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let guests = server.guests();
            seen.retain(|key| guests.iter().any(|(_, conn)| conn.handshake_hash() == *key));
            for (guest, conn) in guests {
                if guest.share.is_some() && seen.insert(conn.handshake_hash()) {
                    tokio::spawn(async move {
                        if let Ok(stream) = conn.open_stream_with_compression(true).await {
                            let _ = write_all(&stream, b"hello from node").await;
                            let _ = stream.close_write().await;
                        }
                    });
                }
            }
            if changes.changed().await.is_err() {
                break;
            }
        }
    });
    Ok(())
}

fn anonymous_share(
    network: [u8; 32],
    node: [u8; 16],
    node_key: [u8; 32],
    guest: [u8; 32],
    signer: &keywire::identity::Signer,
    roster: &keywire::roster::store::Roster,
    now: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let payload = keywire::proto::v1::TokenPayload {
        kind: 2,
        node_id: node.to_vec().into(),
        share_id: ECHO_SHARE.to_vec().into(),
        grantee: guest.to_vec().into(),
        grant: b"echo".to_vec().into(),
        anonymous: true,
        ..Default::default()
    };
    let records = roster.snapshot()?.credentials(&node_key, now);
    Ok(keywire::guest::sign_token(
        &payload,
        network,
        now,
        &Default::default(),
        signer,
        &records,
        node_key,
    )?)
}

#[derive(Debug)]
struct InviteAuthority {
    network: [u8; 32],
    node: [u8; 16],
    node_key: [u8; 32],
    signer: keywire::identity::Signer,
    roster: std::sync::Arc<keywire::roster::store::Roster>,
    domain: keywire::identity::Domain,
    honor_name: bool,
}
impl keywire::guest_server::Authority for InviteAuthority {
    fn admit(
        &self,
        token: &keywire::guest::Token,
        _: keywire::guest::Grantee,
    ) -> keywire::guest::rosters::ShareDecision {
        keywire::guest::rosters::ShareDecision {
            honored: token.payload.share_id.as_ref() == ECHO_SHARE,
            value: keywire::guest::rosters::ShareGrant {
                grant: b"echo".to_vec(),
                expires_ms: 0,
            },
        }
    }
    fn accept(
        &self,
        request: keywire::guest_invite_runtime::AcceptRequest,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<Vec<u8>, keywire::guest_invite_runtime::AcceptError>,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            use keywire::guest_invite_runtime::AcceptError;
            let grant = if self.honor_name {
                request
                    .network_name
                    .as_ref()
                    .filter(|name| !name.is_empty())
                    .map(|name| format!("named:{name}").into_bytes())
                    .unwrap_or(request.grant)
            } else {
                request.grant
            };
            let payload = keywire::proto::v1::TokenPayload {
                kind: 2,
                node_id: self.node.to_vec().into(),
                share_id: request.share.to_vec().into(),
                grantee: request.grantee.id.to_vec().into(),
                anonymous: request.grantee.anonymous,
                grant: grant.into(),
                ..Default::default()
            };
            let now = now_ms().map_err(|_| AcceptError::Refused)?;
            let roster = self.roster.snapshot().map_err(|_| AcceptError::Refused)?;
            let chain = roster.credentials(&self.node_key, now);
            keywire::guest::sign_token(
                &payload,
                self.network,
                now,
                &self.domain,
                &self.signer,
                &chain,
                self.node_key,
            )
            .map_err(|_| AcceptError::Refused)
        })
    }
}

type HostSecret = Option<std::sync::Arc<keywire::hostsecret::HostSecret>>;

async fn revocation_peer(
    host_secret: HostSecret,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use keywire::{
        identity::{Domain, Keypair, Signer},
        roster::store::GrantKind,
    };
    use std::sync::Arc;
    let mut signer_seed = [0; 32];
    signer_seed[0] = 45;
    let signer = Signer::from_seed(&signer_seed);
    let mut invite_seed = [0; 32];
    invite_seed[0] = 46;
    let invite_signer = Signer::from_seed(&invite_seed);
    let now = now_ms()?;
    let key = Keypair::generate()?;
    let id = Domain::default().network_id(&signer.public());
    let roster = roster(id, &[], now)?;
    grant(
        &roster,
        &signer,
        GrantKind::OwnerAdd,
        key.public,
        Some(signer.public()),
        "Revocation Node",
        now,
    )?;
    let mut node_record = keywire::roster::store::Grant::new(GrantKind::Node);
    node_record.name = "Revocation Node".into();
    roster.grant(&signer, &node_record, now)?;
    let node_id = roster
        .snapshot()?
        .owners()
        .first()
        .ok_or("missing owner")?
        .node_id;
    let authority = Arc::new(InviteAuthority {
        network: id,
        node: node_id,
        node_key: key.public,
        signer: signer.clone(),
        roster: roster.clone(),
        domain: Default::default(),
        honor_name: true,
    });
    let node = revocation_network(key.clone(), roster.clone(), id, host_secret)?;
    attach_guests(
        &node,
        guest_server(
            id,
            key.clone(),
            roster.clone(),
            authority,
            Domain::default(),
        )?,
    )?;
    let url = listen(&node, None, false).await?;
    let payload = keywire::proto::v1::TokenPayload {
        kind: 1,
        node_id: node_id.to_vec().into(),
        expires_ms: now + 3_600_000,
        invite_key: invite_signer.public().to_vec().into(),
        share_id: ECHO_SHARE.to_vec().into(),
        grant: b"echo".to_vec().into(),
        ..Default::default()
    };
    let chain = roster.snapshot()?.credentials(&key.public, now);
    let invite = keywire::guest::sign_token(
        &payload,
        id,
        now,
        &Domain::default(),
        &signer,
        &chain,
        key.public,
    )?;
    Ok(
        serde_json::json!({"revocationURL": url, "revocationKey": hex(&key.public), "revocationNetwork": hex(&id), "revocationInvite": hex(&invite), "revocationInviteSeed": hex(&invite_seed)}),
    )
}

async fn domain_peer(
    client: [u8; 32],
    host_secret: HostSecret,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use keywire::{
        identity::{Domain, Keypair, Signer},
        roster::store::{Grant, GrantKind, MemoryStore, Roster},
    };
    use std::sync::Arc;
    let domain = Domain::new("interop.example")?;
    let mut seed = [0; 32];
    seed[0] = 37;
    let signer = Signer::from_seed(&seed);
    let mut invite_seed = [0; 32];
    invite_seed[0] = 38;
    let invite_signer = Signer::from_seed(&invite_seed);
    let key = Keypair::generate()?;
    let now = now_ms()?;
    let id = domain.network_id(&signer.public());
    let (roster, _) = Roster::open(id, domain.as_str(), Arc::new(MemoryStore::default()), now)?;
    let roster = Arc::new(roster);
    grant(
        &roster,
        &signer,
        GrantKind::OwnerAdd,
        key.public,
        Some(signer.public()),
        "Domain owner",
        now,
    )?;
    let mut g = Grant::new(GrantKind::Node);
    g.name = "Domain owner".into();
    roster.grant(&signer, &g, now)?;
    let mut g = Grant::new(GrantKind::Member);
    g.name = "Client".into();
    g.noise = Some(client.into());
    g.expires_ms = (now + 3_600_000) as u64;
    roster.grant(&signer, &g, now)?;
    let node_id = roster
        .snapshot()?
        .owners()
        .first()
        .ok_or("missing domain owner")?
        .node_id;
    let limits = keywire::Limits::default();
    let handshake = keywire::connection::HandshakeConfig {
        app: "interop".into(),
        network: id,
        keypair: key.clone(),
        features: keywire::connection::FEATURE_ENCODINGS,
        timeout: limits.handshake_timeout,
        loopback: None,
    };
    let node = keywire::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake,
        host_secret,
        domain: domain.clone(),
        roster: roster.clone(),
        limits,
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })?;
    let authority = Arc::new(InviteAuthority {
        network: id,
        node: node_id,
        node_key: key.public,
        signer: signer.clone(),
        roster: roster.clone(),
        domain: domain.clone(),
        honor_name: true,
    });
    attach_guests(
        &node,
        guest_server(id, key.clone(), roster.clone(), authority, domain.clone())?,
    )?;
    let url = listen(&node, None, false).await?;
    let payload = keywire::proto::v1::TokenPayload {
        kind: 1,
        node_id: node_id.to_vec().into(),
        expires_ms: now + 3_600_000,
        invite_key: invite_signer.public().to_vec().into(),
        share_id: ECHO_SHARE.to_vec().into(),
        grant: b"echo".to_vec().into(),
        ..Default::default()
    };
    let snapshot = roster.snapshot()?;
    let invite = keywire::guest::sign_token(
        &payload,
        id,
        now,
        &domain,
        &signer,
        &snapshot.credentials(&key.public, now),
        key.public,
    )?;
    let credentials = snapshot
        .credentials(&client, now)
        .iter()
        .map(|record| hex(record))
        .collect::<Vec<_>>()
        .join(",");
    Ok(
        serde_json::json!({"domain": domain.as_str(), "domainURL": url, "domainNetwork": hex(&id), "domainKey": hex(&key.public), "domainGenesisKey": hex(&signer.public()), "domainCredentials": credentials, "domainInvite": hex(&invite), "domainInviteSeed": hex(&invite_seed)}),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListingError {
    Retry,
    Refused,
}

fn listing_io_error(error: std::io::Error) -> ListingError {
    if error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<keywire::mux::ResetError>())
        .is_some_and(|reset| reset.remote && reset.code == 1)
    {
        ListingError::Refused
    } else {
        ListingError::Retry
    }
}

async fn bounded_listing<T>(
    work: impl std::future::Future<Output = Result<T, ListingError>>,
) -> Result<T, ListingError> {
    tokio::time::timeout(std::time::Duration::from_secs(5), work)
        .await
        .map_err(|_| ListingError::Retry)?
}

async fn send_listing(
    client: &keywire::relay::network::Client,
    relay_url: &str,
    listing: &keywire::discovery::Listing,
) -> Result<keywire::discovery::Status, ListingError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut opened = None;
    let result = bounded_listing(async {
        let lease = client
            .manager()
            .acquire(relay_url, std::time::Duration::from_secs(5))
            .await
            .map_err(|_| ListingError::Retry)?;
        let mut stream = lease
            .session()
            .open_service_stream(6)
            .await
            .map_err(|_| ListingError::Retry)?;
        opened = Some(stream.clone());
        let frame = keywire::discovery::frame(
            &listing.encode().map_err(|_| ListingError::Retry)?,
            keywire::discovery::MAX_LISTING,
        )
        .map_err(|_| ListingError::Retry)?;
        stream.write_all(&frame).await.map_err(listing_io_error)?;
        stream.shutdown().await.map_err(listing_io_error)?;
        let size = stream.read_u32().await.map_err(listing_io_error)? as usize;
        if size > keywire::discovery::MAX_RESULT {
            return Err(ListingError::Retry);
        }
        let mut response = vec![0; size];
        stream
            .read_exact(&mut response)
            .await
            .map_err(listing_io_error)?;
        Ok(keywire::discovery::decode_result(&response)
            .map_err(|_| ListingError::Retry)?
            .0)
    })
    .await;
    if let Some(stream) = opened {
        finish_listing_stream(stream, result.is_err());
    }
    result
}

fn finish_listing_stream(mut stream: keywire::mux::Stream, failed: bool) {
    if failed {
        let _ = stream.reset(keywire::mux::CODE_CANCEL);
    } else {
        let _ = stream.close();
    }
}

#[derive(Default)]
struct ListingPolicy {
    redraws: u8,
    delay_seconds: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum ListingAction {
    Accepted,
    Retry(std::time::Duration),
    Redraw,
    Stop,
}

impl ListingPolicy {
    fn result(
        &mut self,
        result: Result<keywire::discovery::Status, ListingError>,
        jitter: u64,
    ) -> ListingAction {
        use keywire::discovery::Status;
        match result {
            Ok(Status::Ok) => {
                self.delay_seconds = 0;
                ListingAction::Accepted
            }
            Ok(Status::Collision) if self.redraws < 3 => {
                self.redraws += 1;
                ListingAction::Redraw
            }
            Ok(Status::Collision | Status::Invalid) | Err(ListingError::Refused) => {
                ListingAction::Stop
            }
            Ok(Status::Busy) | Err(ListingError::Retry) => {
                self.delay_seconds = (self.delay_seconds * 2).clamp(10, 300);
                ListingAction::Retry(std::time::Duration::from_millis(
                    self.delay_seconds * jitter.clamp(800, 1200),
                ))
            }
        }
    }
}

fn listing_at(
    listing: &keywire::discovery::Listing,
    expiry: std::time::Instant,
    now: std::time::Instant,
) -> keywire::discovery::Listing {
    let mut listing = listing.clone();
    let left = expiry.saturating_duration_since(now).as_millis();
    if left == 0 || listing.reach.is_empty() {
        listing.reach.clear();
        listing.reach_ttl_ms = 0;
    } else {
        listing.reach_ttl_ms = left.min(u128::from(listing.reach_ttl_ms)) as u32;
    }
    listing
}

async fn publish_listing(
    network: &keywire::Network,
    key: keywire::identity::Keypair,
    relay_url: &str,
    info: &[u8],
    records: Vec<Vec<u8>>,
) -> Result<String, Box<dyn std::error::Error>> {
    let client = keywire::relay::network::Client::new(
        network.clone(),
        key,
        vec![relay_url.to_owned()],
        Default::default(),
    )?;
    let expiry = std::time::Instant::now()
        + std::time::Duration::from_millis(u64::from(keywire::discovery::MAX_REACH_TTL_MS));
    let code = keywire::discovery::generate_reach()?;
    let mut listing = keywire::discovery::Listing {
        nearby: true,
        reach: code.clone(),
        reach_ttl_ms: keywire::discovery::MAX_REACH_TTL_MS,
        info: info.to_vec(),
        name_records: records,
    };
    let relay_url = relay_url.to_owned();
    tokio::spawn(async move {
        let mut policy = ListingPolicy::default();
        'publishing: loop {
            if !client
                .manager()
                .status()
                .iter()
                .any(|status| status.url == relay_url)
            {
                break;
            }
            let result = send_listing(
                &client,
                &relay_url,
                &listing_at(&listing, expiry, std::time::Instant::now()),
            )
            .await;
            let mut randomness = [0; 2];
            let jitter = if keywire::identity::random_fill(&mut randomness).is_ok() {
                800 + u64::from(u16::from_be_bytes(randomness)) % 400
            } else {
                1000
            };
            match policy.result(result, jitter) {
                ListingAction::Retry(delay) => tokio::time::sleep(delay).await,
                ListingAction::Redraw => match keywire::discovery::generate_reach() {
                    Ok(code) => listing.reach = code,
                    Err(_) => break,
                },
                ListingAction::Stop => loop {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    if !client
                        .manager()
                        .status()
                        .iter()
                        .any(|status| status.url == relay_url)
                    {
                        break 'publishing;
                    }
                },
                ListingAction::Accepted => {
                    let last = client
                        .manager()
                        .status()
                        .into_iter()
                        .find(|status| status.url == relay_url && status.connected)
                        .and_then(|status| status.since);
                    let mut disconnected = false;
                    loop {
                        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                        let current = client
                            .manager()
                            .status()
                            .into_iter()
                            .find(|status| status.url == relay_url);
                        if let Some(status) = current {
                            if !status.connected {
                                disconnected = true;
                            } else if disconnected || status.since != last {
                                break;
                            }
                        } else {
                            break 'publishing;
                        }
                    }
                }
            }
        }
    });
    Ok(code)
}

async fn discovery_relay(
    fresh: &keywire::Network,
    key: keywire::identity::Keypair,
) -> Result<(String, String), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    let directory = Arc::new(keywire::relay::discovery::Directory::new(
        Default::default(),
    )?);
    let mut config = keywire::relay::server::Config::new(keywire::identity::Keypair::generate()?);
    config.service = Some(directory.clone());
    let relay = keywire::relay::server::Relay::new(config)?;
    let host = keywire::relay::http::Host::new(
        relay,
        keywire::relay::http::Config {
            discovery: Some(directory),
            ..Default::default()
        },
    )?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("ws://{}", listener.local_addr()?);
    tokio::spawn(async move {
        let _ = host.serve(listener).await;
    });
    let code = publish_listing(fresh, key, &url, b"interop", vec![]).await?;
    let request = keywire::discovery::encode_reach_body(&code)?;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if discovery_http(&url, "/reach", Some(&request)).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| "discovery listing never reached the relay")?;
    Ok((url, code))
}

trait HttpStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> HttpStream for T {}

async fn discovery_http(
    relay: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let url = url::Url::parse(relay)?;
    if !matches!(url.scheme(), "ws" | "wss") {
        return Err("discovery relay must use ws or wss".into());
    }
    let (host, authority) = match url.host().ok_or("discovery host missing")? {
        url::Host::Domain(host) => (host.to_owned(), host.to_owned()),
        url::Host::Ipv4(host) => (host.to_string(), host.to_string()),
        url::Host::Ipv6(host) => (host.to_string(), format!("[{host}]")),
    };
    let port = url
        .port_or_known_default()
        .ok_or("discovery port missing")?;
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await??;
    let mut socket: Box<dyn HttpStream> = if url.scheme() == "wss" {
        let roots = tokio_rustls::rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );
        let config = tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())?;
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        Box::new(
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                connector.connect(server_name, tcp),
            )
            .await??,
        )
    } else {
        Box::new(tcp)
    };
    let method = if body.is_some() { "POST" } else { "GET" };
    let body = body.unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}:{port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    socket.write_all(request.as_bytes()).await?;
    socket.write_all(body).await?;
    const MAX_RESPONSE: u64 = 32 << 10;
    let mut bytes = Vec::with_capacity(MAX_RESPONSE as usize + 1);
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        socket.take(MAX_RESPONSE + 1).read_to_end(&mut bytes),
    )
    .await??;
    if bytes.len() > MAX_RESPONSE as usize {
        return Err("discovery HTTP response too large".into());
    }
    discovery_response(&bytes)
}

fn discovery_response(bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let split = bytes
        .windows(4)
        .position(|s| s == b"\r\n\r\n")
        .ok_or("invalid HTTP response")?;
    let headers = std::str::from_utf8(&bytes[..split])?;
    let mut lines = headers.split("\r\n");
    let mut status = lines.next().ok_or("invalid HTTP response")?.splitn(3, ' ');
    if !matches!(status.next(), Some("HTTP/1.0" | "HTTP/1.1")) || status.next() != Some("200") {
        return Err("discovery HTTP request refused".into());
    }
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or("invalid HTTP header")?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err("invalid HTTP content length".into());
            }
            let next = value.parse::<usize>()?;
            if length.is_some_and(|length| length != next) {
                return Err("conflicting HTTP content lengths".into());
            }
            length = Some(next);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err("unsupported HTTP transfer encoding".into());
            }
            chunked = true;
        }
    }
    let body = &bytes[split + 4..];
    if !chunked {
        let length = length.unwrap_or(body.len());
        if length > keywire::discovery::MAX_ANSWER || body.len() < length {
            return Err("invalid HTTP content length".into());
        }
        return Ok(body[..length].to_vec());
    }
    let mut output = Vec::with_capacity(keywire::discovery::MAX_ANSWER);
    let mut remaining = body;
    loop {
        let line = remaining
            .windows(2)
            .position(|s| s == b"\r\n")
            .ok_or("invalid HTTP chunk")?;
        let len = usize::from_str_radix(
            std::str::from_utf8(&remaining[..line])?
                .split(';')
                .next()
                .ok_or("invalid HTTP chunk")?,
            16,
        )?;
        remaining = &remaining[line + 2..];
        if len == 0 {
            if !remaining.starts_with(b"\r\n")
                && !remaining.windows(4).any(|bytes| bytes == b"\r\n\r\n")
            {
                return Err("invalid HTTP chunk trailer".into());
            }
            break;
        }
        if len > keywire::discovery::MAX_ANSWER
            || output.len() + len > keywire::discovery::MAX_ANSWER
            || remaining.len() < len + 2
            || &remaining[len..len + 2] != b"\r\n"
        {
            return Err("invalid HTTP chunk".into());
        }
        output.extend_from_slice(&remaining[..len]);
        remaining = &remaining[len + 2..];
    }
    Ok(output)
}

async fn listed_at(
    url: &str,
    host_secret: HostSecret,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use keywire::{
        identity::{Domain, Keypair, Signer},
        roster::store::{Grant, GrantKind},
    };
    let now = now_ms()?;
    let signer = Signer::generate()?;
    let key = Keypair::generate()?;
    let id = Domain::default().network_id(&signer.public());
    let roster = roster(id, &[], now)?;
    grant(
        &roster,
        &signer,
        GrantKind::OwnerAdd,
        key.public,
        Some(signer.public()),
        "Interop listing",
        now,
    )?;
    let mut grant = Grant::new(GrantKind::Network);
    grant.name = "Interop home".into();
    roster.grant(&signer, &grant, now)?;
    let proof =
        roster
            .snapshot()?
            .name_proof(&key.public, now, keywire::discovery::MAX_NAME_RECORDS);
    let network = network(key.clone(), roster, id, host_secret, false, vec![])?;
    let code = publish_listing(&network, key.clone(), url, b"listed", proof).await?;
    let (found, nearby) = lookup_listing(
        url,
        &code,
        std::time::Duration::from_secs(15),
        std::time::Duration::from_millis(100),
    )
    .await?;
    let mut result = serde_json::json!({"listedKey": hex(&key.public), "listedNetwork": hex(&id), "listedCode": code, "listedNearby": nearby});
    if let Some(found) = found {
        result["listedReach"] = found.into();
    }
    Ok(result)
}

async fn lookup_listing(
    url: &str,
    code: &str,
    timeout: std::time::Duration,
    retry: std::time::Duration,
) -> Result<(Option<String>, String), Box<dyn std::error::Error>> {
    let normalized = keywire::discovery::normalize_reach(&code.to_ascii_lowercase())
        .ok_or("invalid discovery reach code")?;
    let request = keywire::discovery::encode_reach_body(&normalized)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut found = None;
    loop {
        match tokio::time::timeout_at(deadline, discovery_http(url, "/reach", Some(&request))).await
        {
            Ok(Ok(body)) => {
                if let Ok(node) = keywire::discovery::decode_node(&body) {
                    found = Some(hex(&node.key));
                    break;
                }
            }
            Err(_) => break,
            _ => (),
        }
        if tokio::time::timeout_at(deadline, tokio::time::sleep(retry))
            .await
            .is_err()
        {
            break;
        }
    }
    let nearby = match tokio::time::timeout_at(deadline, discovery_http(url, "/nearby", None)).await
    {
        Ok(Ok(body)) => match keywire::discovery::decode_nearby(&body) {
            Ok(nodes) => nodes
                .iter()
                .map(|node| {
                    format!(
                        "{}/{}/{}",
                        hex(&node.key),
                        node.network_name,
                        String::from_utf8_lossy(&node.info)
                    )
                })
                .collect::<Vec<_>>()
                .join(","),
            Err(error) => format!("error: {error}"),
        },
        Ok(Err(error)) => format!("error: {error}"),
        Err(_) => "error: deadline exceeded".into(),
    };
    Ok((found, nearby))
}

async fn member_stream(network: keywire::Network, peer: [u8; 32], stream: keywire::Stream) {
    let mut head = [0; 9];
    let mut used = 0;
    let mut read_failed = false;
    while used < head.len() {
        match stream.read(&mut head[used..]).await {
            Ok(0) => {
                read_failed = true;
                break;
            }
            Ok(n) => used += n,
            Err(_) => {
                read_failed = true;
                break;
            }
        }
    }
    if &head[..used] == b"call back" {
        let _ = write_all(&stream, b"ok").await;
        let _ = stream.close_write().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while network.connected(peer) {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            if let Ok(stream) = network.open_stream(peer, false).await {
                let _ = write_all(&stream, b"hello from member").await;
                let _ = stream.close_write().await;
            }
        })
        .await;
        return;
    }
    let _ = write_all(&stream, &head[..used]).await;
    let mut buffer = [0; 32768];
    if !read_failed {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) => break,
                Ok(n) => {
                    if write_all(&stream, &buffer[..n]).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    let _ = stream.close_write().await;
}

type GreetingCodes = std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<[u8; 32], String>>>;

fn approve_pairing(
    codes: &GreetingCodes,
    key: [u8; 32],
    code: String,
) -> keywire::pair_connection::Approval {
    let mut codes = codes.lock().unwrap_or_else(|error| error.into_inner());
    if codes.len() >= 256 {
        return keywire::pair_connection::Approval::default();
    }
    codes.insert(key, code);
    keywire::pair_connection::Approval {
        allow: true,
        ..Default::default()
    }
}

async fn listen(
    network: &keywire::Network,
    greeting_codes: Option<GreetingCodes>,
    member: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("ws://{}", listener.local_addr()?);
    let n = network.clone();
    tokio::spawn(async move {
        let _ = n.listen(listener).await;
    });
    let n = network.clone();
    tokio::spawn(async move {
        while let Ok((peer, stream)) = n.accept_stream_with_guests().await {
            match (member, peer) {
                (true, keywire::network::AcceptedPeer::Member(peer)) => {
                    tokio::spawn(member_stream(n.clone(), peer.key, stream));
                }
                _ => {
                    tokio::spawn(echo(stream));
                }
            }
        }
    });
    if member {
        return Ok(url);
    }
    let n = network.clone();
    tokio::spawn(async move {
        let mut updates = n.watch();
        let mut seen = std::collections::BTreeMap::new();
        loop {
            for peer in n.peers() {
                if seen.get(&peer.peer.key) == Some(&peer.since) {
                    continue;
                }
                seen.insert(peer.peer.key, peer.since);
                // The watch map cannot outgrow the network's bounded live peer set.
                seen.retain(|key, _| n.connected(*key));
                let n = n.clone();
                let codes = greeting_codes.clone();
                tokio::spawn(async move {
                    let greeting = codes
                        .and_then(|codes| codes.lock().ok()?.get(&peer.peer.key).cloned())
                        .unwrap_or_else(|| "hello from node".into());
                    if let Ok(stream) = n.open_stream(peer.peer.key, true).await {
                        let _ = write_all(&stream, greeting.as_bytes()).await;
                        let _ = stream.close_write().await;
                    }
                });
            }
            if updates.changed().await.is_err() {
                break;
            }
        }
    });
    Ok(url)
}

async fn serve(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    use keywire::{
        identity::{Domain, Keypair, Signer},
        network::pair::Service,
        pairing::Invite,
        roster::store::GrantKind,
    };
    use std::sync::{Arc, Mutex};
    let allow = parse_flag_key(&options.allow).map_err(|_| "-allow must be a 32-byte hex key")?;
    let secret =
        parse_flag_key(&options.invite).map_err(|_| "-invite must be a 32-byte hex secret")?;
    let now = now_ms()?;
    let signer = Arc::new(Signer::generate()?);
    let kp = Keypair::generate()?;
    let id = Domain::default().network_id(&signer.public());
    let source = roster(id, &[], now)?;
    grant(
        &source,
        &signer,
        GrantKind::OwnerAdd,
        kp.public,
        Some(signer.public()),
        "Echo",
        now,
    )?;
    grant(
        &source,
        &signer,
        GrantKind::Member,
        allow,
        None,
        "Client",
        now,
    )?;
    let host_secret = match options.loopback_secret {
        Some(path) => Some(Arc::new(keywire::hostsecret::HostSecret::new(
            path,
            &hostname::get()?.to_string_lossy(),
        )?)),
        None => None,
    };
    let member_key = Keypair::generate()?;
    grant(
        &source,
        &signer,
        GrantKind::Member,
        member_key.public,
        None,
        "Go member",
        now,
    )?;
    let fresh_roster = roster(id, &source.snapshot()?.records(), now)?;
    let plain_roster = roster(id, &source.snapshot()?.records(), now)?;
    let forward_key = Keypair::generate()?;
    let forward_signer = Signer::generate()?;
    grant(
        &source,
        &signer,
        GrantKind::OwnerAdd,
        forward_key.public,
        Some(forward_signer.public()),
        "Forward target",
        now,
    )?;
    let forward_node = source
        .snapshot()?
        .owners()
        .iter()
        .find(|owner| owner.noise_key == forward_key.public)
        .ok_or("forward owner missing")?
        .node_id;
    let forward_roster = roster(id, &source.snapshot()?.records(), now)?;
    let member_roster = roster(id, &source.snapshot()?.records(), now)?;
    let courier = roster(id, &source.snapshot()?.records(), now)?;
    let mut courier_key = [0; 32];
    courier_key[0] = 73;
    let mut courier_grant = keywire::roster::store::Grant::new(GrantKind::Member);
    courier_grant.noise = Some(courier_key.into());
    courier_grant.name = "Courier record".into();
    courier_grant.expires_ms = (now + 3_600_000) as u64;
    courier.grant(&signer, &courier_grant, now)?;
    let known = source.snapshot()?.records();
    let courier_record = courier
        .snapshot()?
        .records()
        .into_iter()
        .find(|record| !known.contains(record))
        .ok_or("courier record missing")?;
    let statement_service = statement_extension(source.clone())?;
    let echo = network(
        kp.clone(),
        source.clone(),
        id,
        host_secret.clone(),
        true,
        vec![statement_service, state_extension()?],
    )?;
    if options.rtc_loopback {
        echo.configure_rtc(keywire::rtc::Config {
            local_candidates: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            port_mapper: None,
            ..Default::default()
        })?;
    }
    let fresh = network(
        kp.clone(),
        fresh_roster,
        id,
        host_secret.clone(),
        false,
        vec![],
    )?;
    let plain_limits = keywire::Limits::default();
    let plain = keywire::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: keywire::connection::HandshakeConfig {
            app: "interop".into(),
            network: id,
            keypair: kp.clone(),
            features: 0,
            timeout: plain_limits.handshake_timeout,
            loopback: None,
        },
        host_secret: host_secret.clone(),
        domain: Default::default(),
        roster: plain_roster,
        limits: plain_limits,
        compression: keywire::compress::negotiation::Mode::Off,
        passive: false,
        extensions: vec![],
    })?;
    bind_roster_sync(&plain)?;
    let forward = network(
        forward_key.clone(),
        forward_roster.clone(),
        id,
        host_secret.clone(),
        false,
        vec![state_extension()?, guest_echo_extension()?],
    )?;
    attach_guests(
        &forward,
        guest_server(
            id,
            forward_key.clone(),
            forward_roster.clone(),
            Arc::new(EchoAuthority),
            Domain::default(),
        )?,
    )?;
    let member = network(
        member_key.clone(),
        member_roster,
        id,
        host_secret.clone(),
        false,
        vec![],
    )?;
    let codes = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let approval_codes = codes.clone();
    let mut invite_id = [0u8; 16];
    invite_id[0] = 1;
    echo.set_pairing(Some(Service {
        signer: signer.clone(),
        invites: Arc::new(move || {
            vec![Invite {
                id: invite_id,
                secret,
            }]
        }),
        approve: Arc::new(move |pairing| {
            let codes = approval_codes.clone();
            Box::pin(async move { approve_pairing(&codes, pairing.key, pairing.code) })
        }),
        knocks: false,
    }));
    let url = listen(&echo, Some(codes), false).await?;
    let fresh_url = listen(&fresh, None, false).await?;
    let plain_url = listen(&plain, None, false).await?;
    let (discovery_url, reach_code) = discovery_relay(&fresh, kp.clone()).await?;
    let forward_url = listen(&forward, None, false).await?;
    echo.dial_endpoint(&forward_url, forward_key.public).await?;
    let member_url = listen(&member, None, true).await?;
    member.dial_endpoint(&url, kp.public).await?;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !echo.connected(member_key.public) || !member.connected(kp.public) {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await?;
    let mut endpoint = keywire::roster::store::Grant::new(GrantKind::Node);
    endpoint.name = "Echo".into();
    endpoint.endpoints = vec![url.clone()];
    source.grant(&signer, &endpoint, now_ms()?)?;
    let mut relay_config = keywire::relay::server::Config::new(Keypair::generate()?);
    relay_config.sessions.pairings_per_node = 64;
    relay_config.sessions.pairings_per_node_minute = 64;
    let relay = keywire::relay::server::Relay::new(relay_config)?;
    let host = keywire::relay::http::Host::new(relay, Default::default())?;
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let relay_url = format!("ws://{}", relay_listener.local_addr()?);
    tokio::spawn(async move {
        let _ = host.serve(relay_listener).await;
    });
    let mut relays = vec![relay_url.clone()];
    if let Some(extra) = options.relay {
        relays.push(extra);
    }
    let mut forward_record = keywire::roster::store::Grant::new(GrantKind::Node);
    forward_record.name = "Forward target".into();
    forward_record.relays = relays.clone();
    forward_roster.grant(&forward_signer, &forward_record, now_ms()?)?;
    forward.sync_roster(kp.public).await?;
    let limits = keywire::Limits::default();
    let responder = keywire::relay::pair::responder::Config {
        app: "interop".into(),
        network: id,
        keypair: forward_key.clone(),
        signer: forward_signer.clone(),
        domain: Domain::default(),
        roster: forward_roster.clone(),
        invites: Arc::new(std::sync::RwLock::new(vec![Invite {
            id: invite_id,
            secret,
        }])),
        knocks: true,
        features: keywire::connection::FEATURE_ENCODINGS,
        handshake_timeout: limits.handshake_timeout,
        pair_timeout: limits.pair_timeout,
        idle_timeout: limits.pair_idle,
    };
    let pairing = keywire::relay::network::PairingService {
        responder,
        approve: Arc::new(|request| {
            Box::pin(async move {
                keywire::relay::pair::responder::Approval {
                    allow: !request.knock
                        || request.request.data.is_empty()
                        || request.request.data.as_ref() == b"interop data",
                    ..Default::default()
                }
            })
        }),
    };
    let mut relay_options = keywire::relay::network::ClientConfig::default();
    relay_options.incoming.knocks = true;
    relay_options.incoming.pairings = 64;
    relay_options.pairing = Some(Arc::new(pairing));
    let relay_client = keywire::relay::network::Client::new(
        forward.clone(),
        forward_key.clone(),
        relays,
        relay_options,
    )?;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let status = relay_client.manager().status();
            if !status.is_empty() && status.iter().all(|status| status.connected) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await?;
    let credentials = source
        .snapshot()?
        .credentials(&allow, now)
        .iter()
        .map(|r| hex(r))
        .collect::<Vec<_>>()
        .join(",");
    let statement = keywire::statement::Statement::sign(
        &signer,
        &id,
        "interop.check",
        b"signed in Go",
        "keywire",
    )?
    .to_bytes()?;
    let proof = source
        .snapshot()?
        .signer_proof(&signer.public(), now)
        .iter()
        .map(|record| hex(record))
        .collect::<Vec<_>>()
        .join(",");
    let mut output = serde_json::json!({"url":url,"freshURL":fresh_url,"key":hex(&kp.public),"network":hex(&id),"clientCredentials":credentials,"forwardKey":hex(&forward_key.public),"forwardNode":hex(&forward_node),"courierRecord":hex(&courier_record),"memberKey":hex(&member_key.public),"memberURL":member_url,"relayURL":relay_url,"ownerStatement":hex(&statement),"ownerProof":proof,"discoveryURL":discovery_url,"reachCode":reach_code,"plainURL":plain_url});
    if !options.guest.is_empty() {
        let guest =
            parse_flag_key(&options.guest).map_err(|_| "-guest must be a 32-byte hex key")?;
        output["guestShare"] = hex(&anonymous_share(
            id,
            forward_node,
            forward_key.public,
            guest,
            &forward_signer,
            &forward_roster,
            now,
        )?)
        .into();
    }
    if let Some(url) = options.discovery_relay
        && let Some(fields) = listed_at(&url, host_secret.clone()).await?.as_object()
    {
        for (key, value) in fields {
            output[key] = value.clone();
        }
    }
    if let Some(fields) = domain_peer(allow, host_secret.clone()).await?.as_object() {
        for (key, value) in fields {
            output[key] = value.clone();
        }
    }
    if let Some(fields) = revocation_peer(host_secret).await?.as_object() {
        for (key, value) in fields {
            output[key] = value.clone();
        }
    }
    println!("{output}");
    std::future::pending::<()>().await;
    Ok(())
}
