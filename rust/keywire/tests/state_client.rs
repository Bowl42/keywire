use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits as NetworkLimits,
    network::{Config, Network, extension::Extension},
    path::FramedStream,
    proto::{
        state::{self, envelope::Body},
        v1::RecordPayload,
    },
    roster::{
        network_id, record,
        store::{MemoryStore, Roster},
    },
    state::{
        async_wire,
        client::{Client, Error, Options, Outcome},
        wire,
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn networks(server: Extension) -> (Network, Network, [u8; 32]) {
    let client_ext = Extension::new(16, |_, _| async {}).unwrap();
    networks_with_extensions(client_ext, server)
}
fn networks_with_extensions(
    client_ext: Extension,
    server: Extension,
) -> (Network, Network, [u8; 32]) {
    networks_with_compression(client_ext, server, Mode::Auto, 1)
}
fn networks_with_compression(
    client_ext: Extension,
    server: Extension,
    compression: Mode,
    features: u64,
) -> (Network, Network, [u8; 32]) {
    networks_with_limits(
        client_ext,
        server,
        compression,
        features,
        NetworkLimits::default(),
    )
}
fn networks_with_limits(
    client_ext: Extension,
    server: Extension,
    compression: Mode,
    features: u64,
    network_limits: NetworkLimits,
) -> (Network, Network, [u8; 32]) {
    let signer = Signer::from_seed(&[9; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([1; 32]);
    let member = Keypair::from_private([2; 32]);
    let owner_key = owner.public;
    let member_key = member.public;
    let owner_record = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_key.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member_record = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 1,
            seq: now() as u64,
            subject_noise_key: member_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let roster = || {
        let (r, _) = Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
        r.apply(&[owner_record.clone(), member_record.clone()], now())
            .unwrap();
        Arc::new(r)
    };
    let path = std::env::temp_dir().join(format!(
        "keywire-state-client-{}/loopback",
        std::process::id()
    ));
    let host_secret = Arc::new(keywire::hostsecret::HostSecret::new(path, "test-host").unwrap());
    let cfg = |keypair, extensions| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: id,
            keypair,
            features,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster(),
        domain: Default::default(),
        host_secret: Some(host_secret.clone()),
        limits: network_limits.clone(),
        compression,
        passive: true,
        extensions,
    };
    (
        Network::new(cfg(member, vec![client_ext])).unwrap(),
        Network::new(cfg(owner, vec![server])).unwrap(),
        owner_key,
    )
}

#[tokio::test]
async fn one_shot_requests_over_extension_streams() {
    let server = Extension::new(16, |_, stream| async move {
        let counts = wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        };
        let (request, _) = async_wire::read(&stream, 8 << 20, counts).await.unwrap();
        assert_eq!(request.version, wire::VERSION);
        let answer = match request.body.unwrap() {
            Body::Query(q) if q.name == "echo" => {
                Body::QueryResult(state::QueryResult { data: q.args })
            }
            Body::Query(_) => Body::Failure(state::Failure {
                code: "forbidden".into(),
                message: "denied".into(),
                supported: vec![],
            }),
            Body::Command(c) if c.name == "accept" => Body::CommandResult(state::CommandResult {
                outcome: Some(state::command_result::Outcome::Accepted(state::Accepted {})),
            }),
            Body::Command(c) if c.name == "reject" => Body::CommandResult(state::CommandResult {
                outcome: Some(state::command_result::Outcome::Rejected(state::Rejected {
                    code: "conflict".into(),
                    message: "no".into(),
                })),
            }),
            Body::Command(_) => Body::QueryResult(state::QueryResult {
                data: Default::default(),
            }),
            Body::ReadBlob(req) => {
                use sha2::{Digest, Sha256};
                let data = b"blob";
                let hash: [u8; 32] = Sha256::digest(data).into();
                let digest = keywire::state::blobtree::digest(&[hash]);
                let head = Body::BlobHead(state::BlobHead {
                    size: data.len() as u64,
                    digest: digest.to_vec().into(),
                });
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 1,
                        body: Some(head),
                    },
                    8 << 20,
                )
                .await
                .unwrap();
                let hashes = Body::BlobHashes(state::BlobHashes {
                    hashes: hash.to_vec().into(),
                });
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 0,
                        body: Some(hashes),
                    },
                    8 << 20,
                )
                .await
                .unwrap();
                if req.from == 0 {
                    let bytes = if req.name == "corrupt" {
                        b"bad!".as_slice()
                    } else {
                        data.as_slice()
                    };
                    let blob = Body::Blob(state::Blob {
                        data: bytes.to_vec().into(),
                    });
                    async_wire::write(
                        &stream,
                        &state::Envelope {
                            version: 0,
                            body: Some(blob),
                        },
                        8 << 20,
                    )
                    .await
                    .unwrap();
                }
                stream.close_write().await.unwrap();
                return;
            }
            Body::WriteBlob(req) => {
                assert_eq!(req.size, 4);
                let ready = Body::BlobReady(state::BlobReady {
                    held: if req.prefix == "resume" { 4 } else { 0 },
                });
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 1,
                        body: Some(ready),
                    },
                    8 << 20,
                )
                .await
                .unwrap();
                let (hashes, _) = async_wire::read(&stream, 8 << 20, counts).await.unwrap();
                assert!(matches!(hashes.body, Some(Body::BlobHashes(_))));
                if req.prefix != "resume" {
                    let (data, _) = async_wire::read(&stream, 8 << 20, counts).await.unwrap();
                    assert!(matches!(data.body, Some(Body::Blob(b)) if b.data.as_ref() == b"blob"));
                }
                assert!(matches!(
                    async_wire::read(&stream, 8 << 20, counts).await,
                    Err(wire::Error::Eof)
                ));
                let written = Body::BlobWritten(state::BlobWritten {
                    name: "stored".into(),
                });
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 0,
                        body: Some(written),
                    },
                    8 << 20,
                )
                .await
                .unwrap();
                stream.close_write().await.unwrap();
                return;
            }
            Body::OpenChannel(_) => {
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 1,
                        body: Some(Body::ChannelOpened(state::ChannelOpened {})),
                    },
                    8 << 20,
                )
                .await
                .unwrap();
                let (message, _) = async_wire::read(&stream, 8 << 20, counts).await.unwrap();
                let Some(Body::ChannelMessage(message)) = message.body else {
                    panic!("expected message")
                };
                assert_eq!(message.data.as_ref(), b"ping");
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 0,
                        body: Some(Body::ChannelMessage(message)),
                    },
                    8 << 20,
                )
                .await
                .unwrap();
                stream.close_write().await.unwrap();
                return;
            }
            Body::ReadLog(_) => {
                for (version, offset, data) in [(1, 2, b"c".as_slice()), (0, 1, b"b".as_slice())] {
                    let answer = state::Envelope {
                        version,
                        body: Some(Body::Log(state::LogBatch {
                            epoch: vec![1; 16].into(),
                            offset,
                            entries: vec![data.to_vec().into()],
                            ..Default::default()
                        })),
                    };
                    async_wire::write(&stream, &answer, 8 << 20).await.unwrap();
                }
                stream.close_write().await.unwrap();
                return;
            }
            Body::SubscribeLog(_) => Body::Log(state::LogBatch {
                reset: true,
                synced: true,
                epoch: vec![1; 16].into(),
                offset: 2,
                entries: vec![b"c".to_vec().into()],
            }),
            Body::Subscribe(_) => Body::Rows(state::RowBatch {
                reset: true,
                synced: true,
                more: false,
                cursor: Some(state::Cursor {
                    epoch: vec![1; 16].into(),
                    seq: 7,
                }),
                rows: vec![state::Row {
                    id: "a".into(),
                    version: 7,
                    data: b"value".to_vec().into(),
                    deleted: false,
                }],
            }),
            Body::ReadOutcome(_) => Body::OutcomeResult(state::OutcomeResult {
                outcome_epoch: vec![1; 16].into(),
                digest: vec![2; 32].into(),
                outcome: Some(state::outcome_result::Outcome::Accepted(state::Accepted {})),
            }),
            _ => panic!("unexpected request"),
        };
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(answer),
            },
            8 << 20,
        )
        .await
        .unwrap();
        stream.close_write().await.unwrap();
    })
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let client = Client::new(conn, Options::default()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(client.query("echo", b"hello").await.unwrap(), b"hello");
        assert!(matches!(client.query("other", b"").await, Err(Error::Failure(r)) if r.code == "forbidden"));
        client.command([1;16], "accept", b"data").await.unwrap();
        assert!(matches!(client.command([2;16], "reject", b"").await, Err(Error::Rejected(r)) if r.code == "conflict"));
        assert!(matches!(client.command([3;16], "invalid", b"").await, Err(Error::OutcomeUnknown(_))));
        let mut subscription = client.subscribe("items", None).await.unwrap();
        let batch = subscription.next().await.unwrap();
        assert!(batch.reset && batch.synced);
        assert_eq!(batch.cursor.seq, 7);
        assert_eq!(batch.rows[0].data, b"value");
        subscription.close().await.unwrap();
        let mut data = Vec::new();
        let info = client.read_blob("blob", &mut data, Default::default()).await.unwrap();
        assert_eq!(data, b"blob");
        assert_eq!((info.size, info.next), (4, 4));
        let mut resumed = Vec::new();
        let result = client.read_blob("blob", &mut resumed, keywire::state::blob_client::BlobRead { from: info, ..Default::default() }).await.unwrap();
        assert_eq!(result, info);
        assert!(resumed.is_empty());
        let mut bad = Vec::new();
        let err = client.read_blob("corrupt", &mut bad, Default::default()).await.unwrap_err();
        assert_eq!(err.info.next, 0);
        assert!(matches!(*err.error, Error::Failure(ref f) if f.code == "corrupt"));
        assert!(bad.is_empty());
        let mut source = std::io::Cursor::new(b"blob".to_vec());
        assert_eq!(client.write_blob("", &mut source, 4).await.unwrap(), "stored");
        assert_eq!(client.write_blob("resume", &mut source, 4).await.unwrap(), "stored");
        let channel = client.open_channel("echo", b"open").await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(20), channel.recv()).await.is_err());
        channel.send(b"ping").await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), Some(b"ping".to_vec()));
        assert_eq!(channel.recv().await.unwrap(), None);
        assert!(matches!(channel.send(b"late").await, Err(Error::ChannelEnded)));
        channel.close().await.unwrap();
        let mut log = client.subscribe_log("log", Default::default()).await.unwrap();
        let batch = log.next().await.unwrap();
        assert!(batch.reset && batch.synced);
        assert_eq!(batch.entries, vec![b"c".to_vec()]);
        log.close().await.unwrap();
        let history = client.read_log("log", [1;16], 3, 2, 2).await.unwrap();
        assert_eq!(history.offset, 1);
        assert_eq!(history.entries, vec![b"b".to_vec(), b"c".to_vec()]);
        assert!(matches!(client.read_log("log", [1;16], 3, 2, 1).await, Err(Error::TooLarge)));
        let result = client.outcome([1;16]).await.unwrap();
        assert_eq!(result.epoch, [1;16]);
        assert_eq!(result.outcome, Outcome::Accepted([2;32]));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_server_enforces_routes_limits_and_timeout() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer, RefusalReason, Rejection},
    };
    let timeouts = Timeouts {
        query: Duration::from_millis(10),
        ..Default::default()
    };
    let server = QueryServer::new(16, Limits::default(), timeouts, 4).unwrap();
    server
        .handle(
            "echo",
            Access::MEMBERS,
            RequestOptions {
                max_payload: Some(3),
                ..Default::default()
            },
            |_, args| async move { Ok(args) },
        )
        .unwrap();
    server
        .handle(
            "owner",
            Access::NODES,
            RequestOptions::default(),
            |_, _| async move { Ok(vec![]) },
        )
        .unwrap();
    server
        .handle(
            "reject",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async move {
                Err(Rejection {
                    code: "conflict".into(),
                    message: "no".into(),
                })
            },
        )
        .unwrap();
    server
        .handle_with_context(
            "slow",
            Access::MEMBERS,
            RequestOptions::default(),
            |mut ctx, _, _| async move {
                ctx.cancelled().await;
                Err(Rejection {
                    code: "timeout".into(),
                    message: "the query took too long".into(),
                })
            },
            |_, _, _, _| async move { Admission::accepted(None) },
        )
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |_, name, _, reason| {
                observed
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let extension = server.extension().unwrap();
    assert!(
        server
            .handle(
                "later",
                Access::MEMBERS,
                RequestOptions::default(),
                |_, _| async move { Ok(vec![]) }
            )
            .is_err()
    );
    let (client_net, server_net, owner_key) = networks(extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "echo".into(), args: b"abcd".to_vec().into() })) };
        let mut framed = Vec::new();
        wire::write(&mut framed, &request, 4096).unwrap();
        let head = &framed[..framed.len() - 4];
        let mut sent = 0;
        while sent < head.len() { sent += stream.write(&head[sent..]).await.unwrap(); }
        let (reply, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(reply.body, Some(Body::Failure(f)) if f.code == "too_large"));
        let _ = stream.close().await;
        assert_eq!(client.query("echo", b"abc").await.unwrap(), b"abc");
        assert!(matches!(client.query("echo", b"abcd").await, Err(Error::Failure(f)) if f.code == "too_large"));
        assert!(matches!(client.query("owner", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.query("unknown", b"").await, Err(Error::Failure(f)) if f.code == "not_found"));
        assert!(matches!(client.query("reject", b"").await, Err(Error::Failure(f)) if f.code == "conflict"));
        assert!(matches!(client.query("slow", b"").await, Err(Error::Failure(f)) if f.code == "timeout"));
        let observed = observed.lock().unwrap();
        assert!(observed.iter().any(|(name, reason)| name == "reject" && matches!(reason, RefusalReason::Failure { code, message } if code == "conflict" && message == "no")));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_admission_precedes_payload_and_releases_after_handler() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer, RefusalReason, Rejection},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let releases = Arc::new(AtomicUsize::new(0));
    let called = Arc::new(AtomicUsize::new(0));
    let slow_release = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(tokio::sync::Notify::new());
    let entered = Arc::new(tokio::sync::Notify::new());
    let cancelled_release = Arc::new(AtomicUsize::new(0));
    let handler_entered = Arc::new(tokio::sync::Notify::new());
    let handler_release = Arc::new(AtomicUsize::new(0));
    let server = QueryServer::new(
        16,
        Limits::default(),
        Timeouts {
            query: Duration::from_millis(20),
            ..Default::default()
        },
        5,
    )
    .unwrap();
    let r = releases.clone();
    let c = called.clone();
    server
        .handle_with_admission(
            "admit",
            Access::MEMBERS,
            RequestOptions {
                max_payload: Some(3),
                ..Default::default()
            },
            |_, args| async move { Ok(args) },
            move |_, name, len| {
                let r = r.clone();
                let c = c.clone();
                async move {
                    assert_eq!(name, "admit");
                    assert_eq!(len, 3);
                    c.fetch_add(1, Ordering::SeqCst);
                    Admission::accepted(Some(Box::new(move || {
                        r.fetch_add(1, Ordering::SeqCst);
                    })))
                }
            },
        )
        .unwrap();
    let r = releases.clone();
    server
        .handle_with_admission(
            "deny",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async move { panic!("refused handler ran") },
            move |_, _, _| {
                let r = r.clone();
                async move {
                    Admission::rejected(
                        Rejection {
                            code: "busy".into(),
                            message: "no".into(),
                        },
                        Some(Box::new(move || {
                            r.fetch_add(1, Ordering::SeqCst);
                        })),
                    )
                }
            },
        )
        .unwrap();
    let r = slow_release.clone();
    let signal = done.clone();
    server
        .handle_with_admission(
            "held",
            Access::MEMBERS,
            RequestOptions::default(),
            move |_, _| {
                let signal = signal.clone();
                async move {
                    signal.notified().await;
                    Err(Rejection {
                        code: "timeout".into(),
                        message: "the query took too long".into(),
                    })
                }
            },
            move |_, _, _| {
                let r = r.clone();
                async move {
                    Admission::accepted(Some(Box::new(move || {
                        r.fetch_add(1, Ordering::SeqCst);
                    })))
                }
            },
        )
        .unwrap();
    let entered_hook = entered.clone();
    let cancelled_hook = cancelled_release.clone();
    server
        .handle_with_context(
            "wait_admit",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _| async move { Ok(vec![]) },
            move |mut ctx, _, _, _| {
                let entered = entered_hook.clone();
                let released = cancelled_hook.clone();
                async move {
                    entered.notify_one();
                    ctx.cancelled().await;
                    Admission::accepted(Some(Box::new(move || {
                        released.fetch_add(1, Ordering::SeqCst);
                    })))
                }
            },
        )
        .unwrap();
    let handler_signal = handler_entered.clone();
    let release_handler = handler_release.clone();
    server
        .handle_with_context(
            "wait_handler",
            Access::MEMBERS,
            RequestOptions::default(),
            move |mut ctx, _, _| {
                let signal = handler_signal.clone();
                async move {
                    signal.notify_one();
                    ctx.cancelled().await;
                    Ok(vec![])
                }
            },
            move |_, _, _, _| {
                let released = release_handler.clone();
                async move {
                    Admission::accepted(Some(Box::new(move || {
                        released.fetch_add(1, Ordering::SeqCst);
                    })))
                }
            },
        )
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |_, name, _, reason| {
                observed
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let abandoned_handler = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "wait_handler".into(), args: Default::default() })) };
        async_wire::write(&abandoned_handler, &request, 4096).await.unwrap();
        handler_entered.notified().await;
        abandoned_handler.reset(0).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async { while handler_release.load(Ordering::SeqCst) != 1 { tokio::task::yield_now().await; } }).await.unwrap();
        let abandoned = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "wait_admit".into(), args: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let head = &framed[..framed.len() - 7]; let mut at = 0;
        while at < head.len() { at += abandoned.write(&head[at..]).await.unwrap(); }
        entered.notified().await;
        abandoned.reset(0).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async { while cancelled_release.load(Ordering::SeqCst) != 1 { tokio::task::yield_now().await; } }).await.unwrap();
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "deny".into(), args: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let header = &framed[..framed.len() - 7];
        let mut at = 0; while at < header.len() { at += stream.write(&header[at..]).await.unwrap(); }
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "busy"));
        assert!(observed.lock().unwrap().iter().any(|(name, reason)| name == "deny" && matches!(reason, RefusalReason::Application(rejection) if rejection.code == "busy" && rejection.message == "no")));
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        assert!(matches!(client.query("admit", b"abcd").await, Err(Error::Failure(f)) if f.code == "too_large"));
        assert_eq!(called.load(Ordering::SeqCst), 0);
        assert_eq!(client.query("admit", b"abc").await.unwrap(), b"abc");
        tokio::time::timeout(Duration::from_secs(1), async { while releases.load(Ordering::SeqCst) != 2 { tokio::task::yield_now().await; } }).await.unwrap();
        let held = client.query("held", b"");
        tokio::pin!(held);
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut held).await.is_err());
        assert_eq!(slow_release.load(Ordering::SeqCst), 0);
        done.notify_one();
        assert!(matches!(held.await, Err(Error::Failure(f)) if f.code == "timeout"));
        tokio::time::timeout(Duration::from_secs(1), async { while slow_release.load(Ordering::SeqCst) != 1 { tokio::task::yield_now().await; } }).await.unwrap();
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_authorization_precedes_admission_and_payload() {
    use keywire::state::{
        authorization::{Authorizer, Kind},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let checks = Arc::new(AtomicUsize::new(0));
    let admissions = Arc::new(AtomicUsize::new(0));
    let check_count = checks.clone();
    let authorizer = Arc::new(
        Authorizer::new(
            Limits::default(),
            Duration::from_secs(1),
            move |_, request| {
                let check_count = check_count.clone();
                async move {
                    assert_eq!(request.kind, Kind::Query);
                    check_count.fetch_add(1, Ordering::SeqCst);
                    request.name != "private"
                }
            },
        )
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 2, authorizer)
            .unwrap();
    for name in ["private", "public"] {
        let admissions = admissions.clone();
        server
            .handle_with_admission(
                name,
                Access::MEMBERS,
                RequestOptions {
                    max_payload: Some(2),
                    ..Default::default()
                },
                |_, args| async move { Ok(args) },
                move |_, _, _| {
                    let admissions = admissions.clone();
                    async move {
                        admissions.fetch_add(1, Ordering::SeqCst);
                        Admission::accepted(None)
                    }
                },
            )
            .unwrap();
    }
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "private".into(), args: b"not sent".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let head = &framed[..framed.len() - 8]; let mut at = 0;
        while at < head.len() { at += stream.write(&head[at..]).await.unwrap(); }
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "forbidden"));
        assert_eq!(checks.load(Ordering::SeqCst), 1);
        assert_eq!(admissions.load(Ordering::SeqCst), 0);
        assert!(matches!(client.query("public", b"big").await, Err(Error::Failure(f)) if f.code == "too_large"));
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        assert_eq!(admissions.load(Ordering::SeqCst), 0);
        assert_eq!(client.query("public", b"ok").await.unwrap(), b"ok");
        assert_eq!(checks.load(Ordering::SeqCst), 3);
        assert_eq!(admissions.load(Ordering::SeqCst), 1);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn reauthorization_cancels_an_active_query() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let allow = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(Limits::default(), Duration::from_secs(1), {
            let allow = allow.clone();
            let checks = checks.clone();
            move |_, _| {
                let allow = allow.clone();
                let checks = checks.clone();
                async move {
                    checks.fetch_add(1, Ordering::SeqCst);
                    allow.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 1, authorizer)
            .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(tokio::sync::Notify::new());
    server
        .handle_with_context(
            "pending",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let entered = entered.clone();
                let cancelled = cancelled.clone();
                move |mut context, _, _| {
                    let entered = entered.clone();
                    let cancelled = cancelled.clone();
                    async move {
                        entered.notify_one();
                        context.cancelled().await;
                        cancelled.notify_one();
                        Ok(Vec::new())
                    }
                }
            },
            |_, _, _, _| async { Admission::accepted(None) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let request = client.query("pending", b"");
        tokio::pin!(request);
        tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("query ended early: {result:?}") }
        allow.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        assert!(matches!(request.await, Err(Error::Failure(f)) if f.code == "forbidden"));
        cancelled.notified().await;
        assert!(checks.load(Ordering::SeqCst) >= 2);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_response_waits_for_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(Limits::default(), Duration::from_secs(2), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 1, authorizer)
            .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    server
        .handle("pending", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let finish = finish.clone();
            move |_, _| {
                let entered = entered.clone();
                let finish = finish.clone();
                async move {
                    entered.notify_one();
                    finish.notified().await;
                    Ok(b"answer".to_vec())
                }
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let request = client.query("pending", b"");
        tokio::pin!(request);
        tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("query ended early: {result:?}") }
        let recheck = server.reauthorize();
        tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        finish.notify_one();
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut request).await.is_err());
        allow.notify_one();
        recheck.await.unwrap();
        assert_eq!(request.await.unwrap(), b"answer");
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn command_server_replays_rejects_and_admits_before_payload() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{
            OwnedState,
            commands::{Command, Commands, HandlerError},
        },
        query_server::{Admission, CommandRoutes, QueryServer, RefusalReason},
        store::{CommandKey, MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
    let commands = Arc::new(Commands::open(state.clone()).unwrap());
    commands
        .execute(
            Command {
                key: CommandKey {
                    peer: [42; 32],
                    id: [8; 16],
                },
                name: "put",
                payload: b"one",
                deadline: None,
            },
            |_| Ok(()),
        )
        .unwrap();
    let routes = CommandRoutes::new(commands, Duration::ZERO, 4).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let admits = Arc::new(AtomicUsize::new(0));
    let releases = Arc::new(AtomicUsize::new(0));
    routes
        .handle_with_admission(
            "put",
            Access::MEMBERS,
            RequestOptions {
                max_payload: Some(3),
                ..Default::default()
            },
            {
                let calls = calls.clone();
                move |_, peer, id, payload, tx| {
                    assert_eq!(peer.key, Keypair::from_private([2; 32]).public);
                    assert_eq!(id, [1; 16]);
                    assert_eq!(payload, b"one");
                    calls.fetch_add(1, Ordering::SeqCst);
                    tx.put("items", "a", payload)?;
                    Ok(())
                }
            },
            {
                let admits = admits.clone();
                let releases = releases.clone();
                move |_, _, _, _| {
                    let admits = admits.clone();
                    let releases = releases.clone();
                    async move {
                        admits.fetch_add(1, Ordering::SeqCst);
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    routes
        .handle(
            "refuse",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, tx| {
                tx.put("items", "a", b"discard")?;
                Err(HandlerError::Rejected {
                    code: "no".into(),
                    message: "refused".into(),
                })
            },
        )
        .unwrap();
    routes
        .handle(
            "owner",
            Access::NODES,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    let flaky_calls = Arc::new(AtomicUsize::new(0));
    routes
        .handle("flaky", Access::MEMBERS, RequestOptions::default(), {
            let flaky_calls = flaky_calls.clone();
            move |_, _, _, _, _| {
                if flaky_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Err(HandlerError::Failed(keywire::state::owned::Error::Store(
                        keywire::state::store::StoreError::Backend("private disk failure".into()),
                    )))
                } else {
                    Ok(())
                }
            }
        })
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    server
        .handle(
            "echo",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, p| async move { Ok(p) },
        )
        .unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, name, code, reason| {
                refused
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(client.query("echo", b"yes").await.unwrap(), b"yes");
        let info = client.info().await.unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.limits.max_payload, Limits::defaults().max_payload);
        assert_eq!(info.outcome_epoch, client.outcome([1;16]).await.unwrap().epoch);
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Unknown));
        assert!(matches!(client.outcome([8;16]).await.unwrap().outcome, Outcome::Unknown));
        client.command([1; 16], "put", b"one").await.unwrap();
        let accepted = client.outcome([1; 16]).await.unwrap();
        assert_eq!(accepted.epoch, info.outcome_epoch);
        assert_eq!(accepted.outcome, Outcome::Accepted(wire::command_digest("put", b"one").unwrap()));
        client.command([1; 16], "put", b"one").await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(admits.load(Ordering::SeqCst), 2);
        assert_eq!(releases.load(Ordering::SeqCst), 2);
        assert!(matches!(client.command([1;16], "put", b"two").await, Err(Error::Failure(f)) if f.code == "conflict"));
        assert!(matches!(client.command([2;16], "put", b"long").await, Err(Error::Failure(f)) if f.code == "too_large"));
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: vec![10;16].into(), name: "put".into(), payload: b"long".to_vec().into() })) };
        let mut frame = Vec::new(); wire::write(&mut frame, &request, 4096).unwrap();
        let head = &frame[..frame.len()-4]; let mut at = 0;
        while at < head.len() { at += stream.write(&head[at..]).await.unwrap(); }
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "too_large"));
        assert_eq!(admits.load(Ordering::SeqCst), 3);
        assert!(matches!(client.command([2;16], "owner", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.command([2;16], "missing", b"").await, Err(Error::Rejected(f)) if f.code == "unknown_command"));
        assert_eq!(client.outcome([2;16]).await.unwrap().outcome, Outcome::Unknown);
        assert!(matches!(client.command([1;16], "refuse", b"").await, Err(Error::Failure(f)) if f.code == "conflict"));
        assert!(matches!(client.command([3;16], "refuse", b"").await, Err(Error::Rejected(f)) if f.code == "no"));
        assert!(matches!(client.command([3;16], "refuse", b"").await, Err(Error::Rejected(f)) if f.code == "no"));
        assert!(matches!(client.command([3;16], "put", b"one").await, Err(Error::Failure(f)) if f.code == "conflict"));
        assert!(matches!(client.outcome([3;16]).await.unwrap().outcome, Outcome::Rejected(digest, f)
            if digest == wire::command_digest("refuse", b"").unwrap() && f.code == "no" && f.message == "refused"));
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"one");
        assert!(matches!(client.command([4;16], "flaky", b"").await, Err(Error::Failure(f)) if f.code == "internal" && !f.message.contains("private disk failure")));
        assert_eq!(client.outcome([4;16]).await.unwrap().outcome, Outcome::Unknown);
        client.command([4;16], "flaky", b"").await.unwrap();
        assert_eq!(flaky_calls.load(Ordering::SeqCst), 2);
        let invalid = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(&invalid, &state::Envelope { version: 1, body: Some(Body::ReadOutcome(state::ReadOutcome { id: vec![1].into() })) }, 4096).await.unwrap();
        let error = invalid.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(error) = error else { panic!("unexpected stream failure") };
        assert_eq!(error.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 0, remote: true }));
        let observations = refused.lock().unwrap();
        assert_eq!(observations.iter().filter(|(name, code, reason)| name == "refuse" && code == "no" && matches!(reason, RefusalReason::Application(rejection) if rejection.message == "refused")).count(), 2);
        assert!(observations.iter().any(|(name, code, _)| name == "put" && code == "conflict"));
        assert!(observations.iter().any(|(name, code, _)| name == "owner" && code == "forbidden"));
        assert!(observations.iter().any(|(name, code, _)| name == "missing" && code == "unknown_command"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn command_deadline_distinguishes_committed_and_uncommitted() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{
            OwnedState,
            commands::{Commands, HandlerError},
        },
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        3,
    )
    .unwrap();
    let options = RequestOptions {
        deadline: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    routes
        .handle("commit", Access::MEMBERS, options, |_, _, _, _, tx| {
            std::thread::sleep(Duration::from_millis(1100));
            tx.put("items", "a", b"committed")?;
            Ok(())
        })
        .unwrap();
    routes
        .handle("fail", Access::MEMBERS, options, |_, _, _, _, tx| {
            tx.put("items", "late", b"discard")?;
            std::thread::sleep(Duration::from_millis(1100));
            Err(HandlerError::Failed(keywire::state::owned::Error::Invalid))
        })
        .unwrap();
    routes
        .handle("quick", Access::MEMBERS, options, |_, _, _, _, tx| {
            std::thread::sleep(Duration::from_millis(700));
            tx.put("items", "soon", b"committed")?;
            Ok(())
        })
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(6), async {
        assert!(matches!(client.command([1;16], "commit", b"").await, Err(Error::OutcomeUnknown(_))));
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
        assert!(matches!(client.command([2;16], "fail", b"").await, Err(Error::Failure(f)) if f.code == "timeout"));
        assert!(state.get("items", "late").unwrap().is_none());
        assert_eq!(client.outcome([2;16]).await.unwrap().outcome, Outcome::Unknown);
        client.command([4;16], "quick", b"").await.unwrap();
        assert_eq!(state.get("items", "soon").unwrap().unwrap().data, b"committed");
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: vec![3;16].into(), name: "commit".into(), payload: Vec::new().into() })) };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let err = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else { panic!("unexpected stream failure") };
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 1, remote: true }));
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: vec![1].into(), name: "commit".into(), payload: Vec::new().into() })) };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let err = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else { panic!("unexpected stream failure") };
        assert_eq!(err.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 0, remote: true }));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn command_outcome_pending_and_reauthorization_during_handler() {
    command_outcome_reauthorization_case(false).await;
    command_outcome_reauthorization_case(true).await;
}

async fn command_outcome_reauthorization_case(keep_authorized: bool) {
    use keywire::state::{
        authorization::{Authorizer, Kind},
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let runs = Arc::new(AtomicUsize::new(0));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    routes
        .handle("pending", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let release_rx = release_rx.clone();
            let runs = runs.clone();
            move |_, _, _, _, tx| {
                runs.fetch_add(1, Ordering::SeqCst);
                entered.notify_one();
                release_rx.lock().unwrap().recv().unwrap();
                tx.put("items", "a", b"committed")?;
                Ok(())
            }
        })
        .unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let allow_outcome = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let finish_check = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            let allow_outcome = allow_outcome.clone();
            let checks = checks.clone();
            let checking = checking.clone();
            let finish_check = finish_check.clone();
            move |_, request| {
                let allow = allow.clone();
                let allow_outcome = allow_outcome.clone();
                let checks = checks.clone();
                let checking = checking.clone();
                let finish_check = finish_check.clone();
                async move {
                    match request.kind {
                        Kind::Command => {
                            if checks.fetch_add(1, Ordering::SeqCst) == 1 {
                                checking.notify_one();
                                finish_check.notified().await;
                            }
                            allow.load(Ordering::SeqCst)
                        }
                        Kind::ReadOutcome => allow_outcome.load(Ordering::SeqCst),
                        _ => true,
                    }
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let command = client.command([1;16], "pending", b"");
        tokio::pin!(command);
        tokio::select! { _ = entered.notified() => {}, result = &mut command => panic!("command ended early: {result:?}") }
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Pending));
        allow.store(keep_authorized, Ordering::SeqCst);
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        if keep_authorized {
            release_tx.send(()).unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut command).await.is_err());
            finish_check.notify_one();
            recheck.await.unwrap();
            command.await.unwrap();
        } else {
            finish_check.notify_one();
            recheck.await.unwrap();
            release_tx.send(()).unwrap();
            assert!(matches!(command.await, Err(Error::Failure(f)) if f.code == "forbidden"));
        }
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Accepted(_)));
        if !keep_authorized {
            assert!(matches!(client.command([1;16], "pending", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
            assert_eq!(runs.load(Ordering::SeqCst), 1);
        }
        allow.store(true, Ordering::SeqCst);
        client.command([1;16], "pending", b"").await.unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        allow_outcome.store(false, Ordering::SeqCst);
        assert!(matches!(client.outcome([1;16]).await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.outcome([9;16]).await, Err(Error::Failure(f)) if f.code == "forbidden"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn duplicate_command_waits_with_one_command_slot() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits {
        commanding: 1,
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes =
        CommandRoutes::new(Arc::new(Commands::open(state).unwrap()), Duration::ZERO, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let calls = Arc::new(AtomicUsize::new(0));
    routes
        .handle("run", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let release_rx = release_rx.clone();
            let calls = calls.clone();
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                entered.notify_one();
                release_rx.lock().unwrap().recv().unwrap();
                Ok(())
            }
        })
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let first = client.command([1;16], "run", b""); tokio::pin!(first);
        tokio::select! { _ = entered.notified() => {}, result = &mut first => panic!("first command ended early: {result:?}") }
        assert!(matches!(client.command([2;16], "run", b"").await, Err(Error::Failure(f)) if f.code == "busy"));
        assert!(matches!(client.command([1;16], "run", b"other").await, Err(Error::Failure(f)) if f.code == "conflict"));
        let second = client.command([1;16], "run", b""); tokio::pin!(second);
        assert!(tokio::time::timeout(Duration::from_millis(30), &mut second).await.is_err());
        release_tx.send(()).unwrap();
        first.await.unwrap(); second.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn duplicate_deadline_resets_when_original_may_commit() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits {
        commanding: 1,
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let releases = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    routes
        .handle_with_admission(
            "slow",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let entered = entered.clone();
                let runs = runs.clone();
                move |_, _, _, _, tx| {
                    runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    entered.notify_one();
                    std::thread::sleep(Duration::from_millis(1250));
                    tx.put("items", "a", b"committed")?;
                    Ok(())
                }
            },
            {
                let releases = releases.clone();
                move |_, _, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |_, name, code, _| {
                observed
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let first = client.command([1;16], "slow", b""); tokio::pin!(first);
        tokio::select! { _ = entered.notified() => {}, result = &mut first => panic!("command ended early: {result:?}") }
        let started = std::time::Instant::now();
        assert!(matches!(client.command([1;16], "slow", b"").await, Err(Error::OutcomeUnknown(_))));
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(matches!(first.await, Err(Error::OutcomeUnknown(_))));
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Accepted(_)));
        while releases.load(std::sync::atomic::Ordering::SeqCst) < 2 { tokio::task::yield_now().await; }
        assert_eq!(releases.load(std::sync::atomic::Ordering::SeqCst), 2);
        client.command([1;16], "slow", b"").await.unwrap();
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        let observed = observed.lock().unwrap();
        assert_eq!(observed.iter().filter(|(name, code)| name == "slow" && code == "timeout").count(), 2);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn committed_command_deadline_resets_while_reauthorization_waits() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    routes
        .handle_with_admission(
            "run",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let entered = entered.clone();
                let release_rx = release_rx.clone();
                move |_, _, _, _, tx| {
                    entered.notify_one();
                    release_rx.lock().unwrap().recv().unwrap();
                    tx.put("items", "a", b"committed")?;
                    Ok(())
                }
            },
            {
                let released = released.clone();
                move |_, _, _, _| {
                    let released = released.clone();
                    async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) }
                }
            },
        )
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(3), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let started = std::time::Instant::now();
        let request = client.command([1;16], "run", b""); tokio::pin!(request);
        tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("command ended early: {result:?}") }
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), released.notified()).await.expect("admission remained held after deadline");
        assert!(started.elapsed() >= Duration::from_millis(800));
        assert!(matches!(request.await, Err(Error::OutcomeUnknown(_))));
        allow.notify_one(); recheck.await.unwrap();
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_server_tail_resume_trim_and_history() {
    use keywire::state::{
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::{MemLogs, MemLogsLimits},
        query_server::{LogRoutes, QueryServer},
    };
    let limits = Limits {
        page_entries: 2,
        page_bytes: 1024,
        ..Default::default()
    };
    let routes = LogRoutes::new(limits, 2).unwrap();
    let weak = Arc::downgrade(&routes);
    let logs = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 4,
                entries: 3,
                bytes: 1024,
                name_bytes: 64,
            },
            move |name| {
                if let Some(routes) = weak.upgrade() {
                    routes.notify(name);
                }
            },
        )
        .unwrap(),
    );
    logs.append("events", &[b"a", b"b", b"c"]).unwrap();
    routes
        .register("", Access::MEMBERS, false, logs.clone())
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_subscribed({
            let observed = observed.clone();
            move |peer, name| observed.lock().unwrap().push((peer.key, name.to_owned()))
        })
        .unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, name, code, _| {
                refused
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned()))
            }
        })
        .unwrap();
    let extension = server.extension().unwrap();
    assert!(server.on_subscribed(|_, _| {}).is_err());
    let (client_net, server_net, owner_key) = networks(extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client.subscribe_log("events", LogFrom { tail: 2, ..Default::default() }).await.unwrap();
        let first = sub.next().await.unwrap();
        assert!(first.reset && first.synced);
        assert_eq!(first.offset, 1); assert_eq!(first.entries, vec![b"b".to_vec(), b"c".to_vec()]);
        logs.append("events", &[b"d"]).unwrap();
        let second = sub.next().await.unwrap();
        assert!(!second.reset && second.synced); assert_eq!(second.offset, 3); assert_eq!(second.entries, vec![b"d".to_vec()]);
        let back = client.read_log("events", first.epoch, 4, 2, 1024).await.unwrap();
        assert_eq!(back.offset, 2); assert_eq!(back.entries, vec![b"c".to_vec(), b"d".to_vec()]);
        assert!(matches!(client.read_log("events", [0;16], 4, 2, 1024).await, Err(Error::Failure(f)) if f.code == "stale"));
        let mut resumed = client.subscribe_log("events", LogFrom { epoch: Some(first.epoch), offset: 0, tail: 0 }).await.unwrap();
        let reset = resumed.next().await.unwrap();
        assert!(reset.reset); assert_eq!(reset.offset, 1); assert_eq!(reset.entries, vec![b"b".to_vec(), b"c".to_vec()]);
        let last = resumed.next().await.unwrap(); assert!(last.synced); assert_eq!(last.entries, vec![b"d".to_vec()]);
        sub.close().await.unwrap(); resumed.close().await.unwrap();
        logs.append("events", &[b"e"]).unwrap();
        assert!(matches!(client.read_log("events", first.epoch, 1, 1, 1024).await, Err(Error::Failure(f)) if f.code == "stale"));
        assert!(matches!(client.read_log("events", first.epoch, 6, 1, 1024).await, Err(Error::Failure(f)) if f.code == "stale"));
        { let refused = refused.lock().unwrap(); assert_eq!(refused.len(), 3); assert!(refused.iter().all(|(name, code)| name == "events" && code == "stale")); }
        let mut from_head = client.subscribe_log("events", LogFrom { epoch: Some(first.epoch), offset: 4, tail: 0 }).await.unwrap();
        let batch = from_head.next().await.unwrap();
        assert!(!batch.reset && batch.synced);
        assert_eq!(batch.offset, 4); assert_eq!(batch.entries, vec![b"e".to_vec()]);
        from_head.close().await.unwrap();
        let observations = observed.lock().unwrap();
        assert_eq!(observations.len(), 3);
        assert!(observations.iter().all(|(key, name)| *key == Keypair::from_private([2; 32]).public && name == "events"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_server_rechecks_active_subscriptions() {
    use keywire::state::{
        authorization::{Authorizer, Kind},
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::{MemLogs, MemLogsLimits},
        query_server::{LogRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    let limits = Limits::default();
    let routes = LogRoutes::new(limits, 1).unwrap();
    let logs = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 1,
                entries: 4,
                bytes: 100,
                name_bytes: 20,
            },
            |_| {},
        )
        .unwrap(),
    );
    routes
        .register("events", Access::MEMBERS, false, logs)
        .unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            move |_, request| {
                let allow = allow.clone();
                async move { request.kind != Kind::SubscribeLog || allow.load(Ordering::SeqCst) }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, Some(authorizer))
            .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        assert!(sub.next().await.unwrap().reset);
        allow.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        assert!(matches!(sub.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_history_pages_latest_first_and_rejects_bad_sources() {
    use keywire::network::Peer;
    use keywire::state::{
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::{LogPage, MemLogs, MemLogsLimits},
        query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
    };
    struct Bad;
    impl LogSource for Bad {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            Ok(LogPage {
                epoch: [1; 16],
                start: 2,
                head: 1,
                entries: vec![],
            })
        }
    }
    let limits = Limits {
        page_entries: 3,
        page_bytes: 1024,
        ..Default::default()
    };
    let routes = LogRoutes::new(limits, 2).unwrap();
    let logs = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 2,
                entries: 10,
                bytes: 10000,
                name_bytes: 30,
            },
            |_| {},
        )
        .unwrap(),
    );
    let a = vec![1; 600];
    let b = vec![2; 600];
    let c = vec![3; 600];
    logs.append("ok", &[&a, &b, &c]).unwrap();
    routes
        .register("", Access::MEMBERS, false, logs.clone())
        .unwrap();
    routes
        .register("bad", Access::MEMBERS, false, Arc::new(Bad))
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(
        conn.clone(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client.subscribe_log("ok", LogFrom::default()).await.unwrap();
        let first = sub.next().await.unwrap(); assert!(first.reset && !first.synced); assert_eq!(first.entries, vec![a.clone()]);
        let epoch = first.epoch;
        let second = sub.next().await.unwrap(); assert!(!second.synced); assert_eq!(second.entries, vec![b.clone()]);
        let third = sub.next().await.unwrap(); assert!(third.synced); assert_eq!(third.entries, vec![c.clone()]);
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let req = state::Envelope { version: 1, body: Some(Body::ReadLog(state::ReadLog { log: "ok".into(), epoch: epoch.to_vec().into(), before: 3, limit: 3 })) };
        async_wire::write(&stream, &req, 4096).await.unwrap();
        for expected in [2, 1, 0] {
            let (reply, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 3, max_collections: 64 }).await.unwrap();
            let Some(Body::Log(page)) = reply.body else { panic!("expected log page") };
            assert_eq!(page.offset, expected);
            assert_eq!(page.entries.len(), 1);
            assert_eq!(page.entries[0][0], expected as u8 + 1);
        }
        assert!(matches!(async_wire::read(&stream, 4096, wire::Counts { page_entries: 3, max_collections: 64 }).await, Err(wire::Error::Eof)));
        let page = client.read_log("ok", epoch, 3, 3, 2000).await.unwrap();
        assert_eq!(page.offset, 0); assert_eq!(page.entries, vec![a,b,c]);
        let mut bad = client.subscribe_log("bad", LogFrom::default()).await.unwrap();
        assert!(matches!(bad.next().await, Err(Error::Failure(f)) if f.code == "internal"));
        assert!(matches!(client.read_log("bad", [1;16], 1, 1, 1024).await, Err(Error::Failure(f)) if f.code == "internal"));
        sub.close().await.unwrap();
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_batch_is_reread_after_a_policy_revision() {
    use keywire::network::Peer;
    use keywire::state::{
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::LogPage,
        query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Changing {
        calls: AtomicUsize,
        entered: Arc<tokio::sync::Notify>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl LogSource for Changing {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            from: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.entered.notify_one();
                self.release.lock().unwrap().recv().unwrap();
            }
            Ok(LogPage {
                epoch: [7; 16],
                start: 0,
                head: 1,
                entries: if from == 0 {
                    vec![if n == 0 {
                        b"old".to_vec()
                    } else {
                        b"new".to_vec()
                    }]
                } else {
                    vec![]
                },
            })
        }
    }
    let limits = Limits::default();
    let routes = LogRoutes::new(limits, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let source = Arc::new(Changing {
        calls: AtomicUsize::new(0),
        entered: entered.clone(),
        release: std::sync::Mutex::new(release_rx),
    });
    routes
        .register("events", Access::MEMBERS, false, source.clone())
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result=tokio::time::timeout(Duration::from_secs(5),async {
        let mut sub=client.subscribe_log("events",LogFrom { epoch: Some([7;16]), offset: 0, tail: 0 }).await.unwrap();
        let next=sub.next(); tokio::pin!(next);
        tokio::select! { _ = entered.notified() => {}, result = &mut next => panic!("batch ended early: {result:?}") }
        server.reauthorize().await.unwrap(); release_tx.send(()).unwrap();
        let batch=next.await.unwrap(); assert!(!batch.reset); assert_eq!(batch.entries,vec![b"new".to_vec()]);
        assert!(source.calls.load(Ordering::SeqCst)>=2);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_server_refuses_invalid_requests_and_extra_frames() {
    use keywire::state::{
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::{MemLogs, MemLogsLimits},
        query_server::{LogRoutes, QueryServer},
    };
    let limits = Limits::default();
    let routes = LogRoutes::new(limits, 1).unwrap();
    let source = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 2,
                entries: 4,
                bytes: 100,
                name_bytes: 20,
            },
            |_| {},
        )
        .unwrap(),
    );
    routes
        .register("visible", Access::MEMBERS, false, source)
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut missing = client
            .subscribe_log("missing", LogFrom::default())
            .await
            .unwrap();
        assert!(matches!(missing.next().await,Err(Error::Failure(f)) if f.code == "not_found"));
        let mut empty = client.subscribe_log("", LogFrom::default()).await.unwrap();
        assert!(matches!(empty.next().await,Err(Error::Failure(f)) if f.code == "bad_request"));
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::ReadLog(state::ReadLog {
                log: "visible".into(),
                epoch: vec![1].into(),
                before: 1,
                limit: 1,
            })),
        };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let err = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else {
            panic!("unexpected stream failure")
        };
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 0,
                remote: true
            })
        );
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::SubscribeLog(state::SubscribeLog {
                log: "visible".into(),
                epoch: Vec::new().into(),
                offset: 0,
                tail: 0,
            })),
        };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let (batch, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert!(matches!(batch.body, Some(Body::Log(_))));
        let extra = state::Envelope {
            version: 0,
            body: Some(Body::Info(state::InfoRequest {})),
        };
        async_wire::write(&stream, &extra, 4096).await.unwrap();
        let err = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else {
            panic!("unexpected stream failure")
        };
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 0,
                remote: true
            })
        );
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_notifications_wake_only_the_named_log() {
    use keywire::network::Peer;
    use keywire::state::{
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::LogPage,
        query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counter(AtomicUsize);
    impl LogSource for Counter {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(LogPage {
                epoch: [1; 16],
                start: 0,
                head: 0,
                entries: vec![],
            })
        }
    }
    let limits = Limits::default();
    let routes = LogRoutes::new(limits, 1).unwrap();
    let source = Arc::new(Counter(AtomicUsize::new(0)));
    routes
        .register("", Access::MEMBERS, false, source.clone())
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes.clone(), None)
            .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client
            .subscribe_log("first", LogFrom::default())
            .await
            .unwrap();
        assert!(sub.next().await.unwrap().reset);
        let before = source.0.load(Ordering::SeqCst);
        routes.notify("other");
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(source.0.load(Ordering::SeqCst), before);
        routes.notify("first");
        tokio::time::timeout(Duration::from_secs(1), async {
            while source.0.load(Ordering::SeqCst) == before {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        sub.close().await.unwrap();
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn owned_subscription_snapshots_resumes_and_follows_transactions() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits {
        page_entries: 2,
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    state
        .update(|tx| {
            tx.put("items", "a", b"one")?;
            tx.put("items", "b", b"two")?;
            tx.put("items", "c", b"three")?;
            Ok(())
        })
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_subscribed({
            let observed = observed.clone();
            move |peer, name| observed.lock().unwrap().push((peer.key, name.to_owned()))
        })
        .unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, name, code, _| {
                refused
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut missing = client.subscribe("missing", None).await.unwrap();
        assert!(matches!(missing.next().await, Err(Error::Failure(f)) if f.code == "not_found"));
        assert_eq!(
            refused.lock().unwrap().as_slice(),
            &[("missing".to_owned(), "not_found".to_owned())]
        );
        let mut sub = client.subscribe("items", None).await.unwrap();
        let first = sub.next().await.unwrap();
        assert!(first.reset && first.more && !first.synced);
        assert_eq!(
            first.rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        let second = sub.next().await.unwrap();
        assert!(!second.reset && !second.more && second.synced);
        assert_eq!(second.rows[0].id, "c");
        state
            .update(|tx| {
                tx.put("items", "b", b"new")?;
                tx.delete("items", "a")?;
                Ok(())
            })
            .unwrap();
        let update = sub.next().await.unwrap();
        assert!(!update.reset && update.synced);
        assert_eq!(
            update
                .rows
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["b", "a"]
        );
        assert!(update.rows[1].deleted);
        let mut resumed = client
            .subscribe("items", Some(second.cursor))
            .await
            .unwrap();
        let batch = resumed.next().await.unwrap();
        assert!(!batch.reset && batch.synced);
        assert_eq!(batch.rows.len(), 2);
        assert_eq!(batch.rows[0].data, b"new");
        sub.close().await.unwrap();
        resumed.close().await.unwrap();
        let observations = observed.lock().unwrap();
        assert_eq!(observations.len(), 2);
        assert!(observations.iter().all(|(key, name)| *key
                == Keypair::from_private([2; 32]).public
                && name == "items"));
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn owned_view_is_reread_after_authorization_revision() {
    use keywire::{
        network::Peer,
        state::{
            collections::{Collection, Declarations, RowView, ViewError},
            config::{Access, Timeouts},
            limits::Limits,
            owned::OwnedState,
            query_server::QueryServer,
            store::{MemLimits, MemStore, Page, Row},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Changing {
        calls: AtomicUsize,
        entered: Arc<tokio::sync::Notify>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl RowView for Changing {
        fn view_rows(
            &self,
            _: &Peer,
            _: &str,
            after: u64,
            _: usize,
            _: usize,
        ) -> Result<Page, ViewError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.entered.notify_one();
                self.release.lock().unwrap().recv().unwrap();
            }
            Ok(Page {
                epoch: [7; 16],
                floor: 0,
                head: 1,
                rows: if after == 0 {
                    vec![Row {
                        id: "row".into(),
                        version: 1,
                        data: if n == 0 {
                            b"old".to_vec()
                        } else {
                            b"new".to_vec()
                        },
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
                more: false,
            })
        }
    }
    let limits = Limits::default();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let view = Arc::new(Changing {
        calls: AtomicUsize::new(0),
        entered: entered.clone(),
        release: std::sync::Mutex::new(release_rx),
    });
    let mut declaration = Collection::owned("items", Access::MEMBERS);
    declaration.view = Some(view.clone());
    let declarations = Declarations::new(vec![declaration], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result=tokio::time::timeout(Duration::from_secs(5),async {
        let mut sub=client.subscribe("items",None).await.unwrap();let next=sub.next();tokio::pin!(next);
        tokio::select! { _ = entered.notified() => {}, result = &mut next => panic!("batch ended early: {result:?}") }
        server.reauthorize().await.unwrap();release_tx.send(()).unwrap();
        let batch=next.await.unwrap();assert!(batch.reset && batch.synced);assert_eq!(batch.rows[0].data,b"new");assert!(view.calls.load(Ordering::SeqCst)>=2);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn owned_subscription_resets_after_compaction_and_ignores_rollback() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::{Error as StateError, OwnedState},
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let mut declaration = Collection::owned("items", Access::MEMBERS);
    declaration.tombstones = 1;
    let declarations = Declarations::new(vec![declaration], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    state
        .update(|tx| {
            tx.put("items", "a", b"a")?;
            tx.put("items", "b", b"b")?;
            Ok(())
        })
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client.subscribe("items", None).await.unwrap();
        let first = sub.next().await.unwrap();
        assert!(first.reset && first.synced);
        let err = state.update(|tx| {
            tx.put("items", "a", b"changed")?;
            Err::<(), _>(StateError::Invalid)
        });
        assert!(err.is_err());
        let next = sub.next();
        tokio::pin!(next);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut next)
                .await
                .is_err()
        );
        state
            .update(|tx| {
                tx.delete("items", "a")?;
                tx.delete("items", "b")?;
                Ok(())
            })
            .unwrap();
        let batch = next.await.unwrap();
        assert!(batch.reset && batch.synced);
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].id, "b");
        assert!(batch.rows[0].deleted);
        let mut resumed = client.subscribe("items", Some(first.cursor)).await.unwrap();
        let batch = resumed.next().await.unwrap();
        assert!(batch.reset && batch.synced);
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn commands_notify_owned_subscribers_after_commit() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    routes
        .handle(
            "put",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, payload, tx| {
                tx.put("items", "a", payload)?;
                Ok(())
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    server.serve_collections(state).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client.subscribe("items", None).await.unwrap();
        let empty = sub.next().await.unwrap();
        assert!(empty.reset && empty.synced && empty.rows.is_empty());
        client.command([1; 16], "put", b"value").await.unwrap();
        let batch = sub.next().await.unwrap();
        assert!(!batch.reset && batch.synced);
        assert_eq!(batch.rows[0].data, b"value");
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_server_round_trip_half_close_and_refusal() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    let limits = Limits {
        max_channel_message: 3,
        ..Default::default()
    };
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 2).unwrap();
    routes
        .handle(
            "echo",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, payload, channel| async move {
                channel
                    .send(&payload)
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)?;
                while let Some(message) = channel
                    .recv()
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)?
                {
                    channel
                        .send(&message)
                        .await
                        .map_err(|_| ChannelHandlerError::Internal)?;
                }
                Ok(())
            },
        )
        .unwrap();
    routes
        .handle(
            "refuse",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _| async move {
                Err(ChannelHandlerError::Rejected {
                    code: "no".into(),
                    message: "refused".into(),
                })
            },
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result=tokio::time::timeout(Duration::from_secs(5),async {
        let ch=client.open_channel("echo",b"one").await.unwrap(); assert_eq!(ch.recv().await.unwrap(),Some(b"one".to_vec()));
        for message in [b"two".as_slice(), b"", b"one"] {
            ch.send(message).await.unwrap();
            assert_eq!(ch.recv().await.unwrap(), Some(message.to_vec()));
        }
        assert!(matches!(ch.send(b"long").await,Err(Error::TooLarge)));
        ch.close().await.unwrap(); ch.close().await.unwrap();
        assert_eq!(ch.recv().await.unwrap(),None);
        assert!(ch.send(b"late").await.is_err());
        let refused=client.open_channel("refuse",b"").await.unwrap();
        assert!(matches!(refused.recv().await,Err(Error::Failure(f)) if f.code == "no"));
        assert!(matches!(client.open_channel("missing",b"").await,Err(Error::Failure(f)) if f.code == "not_found"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_server_enforces_per_connection_limit_and_reauthorization() {
    use keywire::state::{
        authorization::{Authorizer, Kind},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    let limits = Limits {
        channels_per_conn: 1,
        ..Default::default()
    };
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    routes
        .handle("wait", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            move |mut ctx, _, _, _| {
                let entered = entered.clone();
                async move {
                    entered.notify_one();
                    ctx.cancelled().await;
                    Ok(())
                }
            }
        })
        .unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            move |_, req| {
                let allow = allow.clone();
                async move { req.kind != Kind::OpenChannel || allow.load(Ordering::SeqCst) }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result=tokio::time::timeout(Duration::from_secs(5),async {
        let ch=client.open_channel("wait",b"").await.unwrap();entered.notified().await;
        assert!(matches!(client.open_channel("wait",b"").await,Err(Error::Failure(f)) if f.code == "busy"));
        ch.close().await.unwrap();
        let replacement = loop {
            match client.open_channel("wait", b"").await {
                Ok(channel) => break channel,
                Err(Error::Failure(f)) if f.code == "busy" => tokio::task::yield_now().await,
                Err(error) => panic!("unexpected channel refusal: {error}"),
            }
        };
        allow.store(false,Ordering::SeqCst);server.reauthorize().await.unwrap();
        assert!(matches!(replacement.recv().await,Err(Error::Failure(f)) if f.code == "forbidden"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_deadline_ends_handler_with_timeout() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    let limits = Limits::default();
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let returned = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let released = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let early = Arc::new(std::sync::atomic::AtomicBool::new(false));
    routes
        .handle_with_admission(
            "deadline",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let returned = returned.clone();
                move |mut ctx, _, _, channel| {
                    let returned = returned.clone();
                    async move {
                        channel
                            .send(b"hello")
                            .await
                            .map_err(|_| ChannelHandlerError::Internal)?;
                        ctx.cancelled().await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        returned.store(true, std::sync::atomic::Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let (returned, released, early) =
                    (returned.clone(), released.clone(), early.clone());
                move |_, _, _, _| {
                    let (returned, released, early) =
                        (returned.clone(), released.clone(), early.clone());
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            if !returned.load(std::sync::atomic::Ordering::SeqCst) {
                                early.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            released.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let started = std::time::Instant::now();
        let ch = client.open_channel("deadline", b"").await.unwrap();
        assert_eq!(ch.recv().await.unwrap(), Some(b"hello".to_vec()));
        assert!(matches!(ch.recv().await,Err(Error::Failure(f)) if f.code == "timeout"));
        assert!(started.elapsed() >= Duration::from_millis(900));
        while released.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(released.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!early.load(std::sync::atomic::Ordering::SeqCst));
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_holds_received_messages_during_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    routes
        .handle(
            "echo",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, channel| async move {
                if let Some(data) = channel
                    .recv()
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)?
                {
                    channel
                        .send(&data)
                        .await
                        .map_err(|_| ChannelHandlerError::Internal)?;
                }
                Ok(())
            },
        )
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result=tokio::time::timeout(Duration::from_secs(5),async {
        let ch=client.open_channel("echo",b"").await.unwrap();
        let recheck=server.reauthorize();tokio::pin!(recheck);
        tokio::select! { _=checking.notified()=>{}, result=&mut recheck=>panic!("reauthorization ended early: {result:?}") }
        ch.send(b"held").await.unwrap();
        let recv=ch.recv();tokio::pin!(recv);
        assert!(tokio::time::timeout(Duration::from_millis(50),&mut recv).await.is_err());
        allow.notify_one();recheck.await.unwrap();assert_eq!(recv.await.unwrap(),Some(b"held".to_vec()));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_server_resets_on_invalid_or_oversized_messages() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelRoutes, QueryServer},
    };
    let limits = Limits {
        max_channel_message: 3,
        ..Default::default()
    };
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    routes
        .handle(
            "wait",
            Access::MEMBERS,
            RequestOptions::default(),
            |mut ctx, _, _, _| async move {
                ctx.cancelled().await;
                Ok(())
            },
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        for (version, data) in [(0, b"long".as_slice()), (1, b"ok".as_slice())] {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let open = state::Envelope {
                version: 1,
                body: Some(Body::OpenChannel(state::OpenChannel {
                    name: "wait".into(),
                    payload: Vec::new().into(),
                })),
            };
            async_wire::write(&stream, &open, 4096).await.unwrap();
            let (response, _) = async_wire::read(
                &stream,
                4096,
                wire::Counts {
                    page_entries: 1024,
                    max_collections: 64,
                },
            )
            .await
            .unwrap();
            assert!(matches!(response.body, Some(Body::ChannelOpened(_))));
            let msg = state::Envelope {
                version,
                body: Some(Body::ChannelMessage(state::ChannelMessage {
                    data: data.to_vec().into(),
                })),
            };
            async_wire::write(&stream, &msg, 4096).await.unwrap();
            let err = stream.read(&mut [0; 1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(err) = err else {
                panic!("unexpected stream failure")
            };
            assert_eq!(
                err.get_ref()
                    .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                Some(&keywire::mux::ResetError {
                    code: 0,
                    remote: true
                })
            );
        }
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn blob_server_reads_resumes_writes_and_aborts_invalid_uploads() {
    use keywire::{
        network::Peer,
        state::{
            blob_client::{BlobInfo, BlobRead},
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSink, BlobSource, BlobUpload, QueryContext,
                QueryServer,
            },
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Recording {
        bytes: Vec<u8>,
        writes: Vec<usize>,
    }
    impl tokio::io::AsyncWrite for Recording {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            assert!(self.writes.len() < 2);
            assert!(data.len() <= self.bytes.capacity() - self.bytes.len());
            self.writes.push(data.len());
            self.bytes.extend_from_slice(data);
            std::task::Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
    struct Source {
        bytes: Arc<Vec<u8>>,
        closed: Arc<AtomicUsize>,
        hashes_called: Arc<AtomicUsize>,
        opened: Arc<AtomicUsize>,
        oversized: bool,
    }
    struct Reader {
        bytes: Arc<Vec<u8>>,
        closed: Arc<AtomicUsize>,
        hashes_called: Arc<AtomicUsize>,
        oversized: bool,
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            if self.oversized {
                131_073
            } else {
                self.bytes.len() as u64
            }
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.bytes.as_slice(), self.bytes.len() as u64, 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            self.hashes_called.fetch_add(1, Ordering::SeqCst);
            Ok(
                blobtree::hash_blob(self.bytes.as_slice(), self.bytes.len() as u64, 65_536)
                    .unwrap()
                    .1,
            )
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> std::io::Result<usize> {
            let start = offset as usize;
            let n = output.len().min(self.bytes.len().saturating_sub(start));
            output[..n].copy_from_slice(&self.bytes[start..start + n]);
            Ok(n)
        }
        fn close(&mut self) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            name: &str,
            variant: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            if name == "blob/missing" {
                return Ok(None);
            };
            if variant != b"" && variant != b"raw" && variant != [0xff; 64] {
                return Err(BlobError::Rejected {
                    code: "variant".into(),
                    message: "unknown variant".into(),
                });
            }
            let bytes = if variant.is_empty() {
                self.bytes.clone()
            } else {
                let mut bytes = Vec::with_capacity(self.bytes.len() + variant.len());
                bytes.extend_from_slice(&self.bytes);
                bytes.extend_from_slice(variant);
                Arc::new(bytes)
            };
            Ok(Some(Box::new(Reader {
                bytes,
                closed: self.closed.clone(),
                hashes_called: self.hashes_called.clone(),
                oversized: self.oversized,
            })))
        }
    }
    struct Sink {
        begins: Arc<AtomicUsize>,
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        aborts: Arc<AtomicUsize>,
        commits: Arc<AtomicUsize>,
        held: usize,
    }
    struct Upload {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        aborts: Arc<AtomicUsize>,
        commits: Arc<AtomicUsize>,
        held: usize,
    }
    impl BlobUpload for Upload {
        fn held(&self) -> u64 {
            self.held as u64
        }
        fn write_chunk(
            &mut self,
            _: QueryContext,
            index: u64,
            data: &[u8],
        ) -> Result<(), BlobError> {
            let mut bytes = self.bytes.lock().unwrap();
            if bytes.len() != index as usize * 65_536 {
                return Err(BlobError::Internal);
            }
            bytes.extend_from_slice(data);
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            peer: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            assert_eq!(peer.key, Keypair::from_private([2; 32]).public);
            self.begins.fetch_add(1, Ordering::SeqCst);
            if self.held == 0 {
                self.bytes.lock().unwrap().clear();
            }
            Ok(Box::new(Upload {
                bytes: self.bytes.clone(),
                aborts: self.aborts.clone(),
                commits: self.commits.clone(),
                held: self.held,
            }))
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        max_blob: 131_072,
        page_bytes: 1024,
        ..Default::default()
    };
    let timeouts = Timeouts {
        blob_idle: Duration::from_secs(1),
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, timeouts, 5).unwrap();
    let bytes = Arc::new((0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let closed = Arc::new(AtomicUsize::new(0));
    let hashes_called = Arc::new(AtomicUsize::new(0));
    let opened = Arc::new(AtomicUsize::new(0));
    routes
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                bytes: bytes.clone(),
                closed: closed.clone(),
                hashes_called: hashes_called.clone(),
                opened: opened.clone(),
                oversized: false,
            }),
        )
        .unwrap();
    routes
        .source(
            "large/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                bytes: bytes.clone(),
                closed: closed.clone(),
                hashes_called: hashes_called.clone(),
                opened: opened.clone(),
                oversized: true,
            }),
        )
        .unwrap();
    let uploaded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let begins = Arc::new(AtomicUsize::new(0));
    let aborts = Arc::new(AtomicUsize::new(0));
    let commits = Arc::new(AtomicUsize::new(0));
    routes
        .sink(
            "upload/",
            Access::MEMBERS,
            Arc::new(Sink {
                begins: begins.clone(),
                bytes: uploaded.clone(),
                aborts: aborts.clone(),
                commits: commits.clone(),
                held: 0,
            }),
        )
        .unwrap();
    let resumed_upload = Arc::new(std::sync::Mutex::new(bytes[..65_536].to_vec()));
    routes
        .sink(
            "resume/",
            Access::MEMBERS,
            Arc::new(Sink {
                begins: begins.clone(),
                bytes: resumed_upload.clone(),
                aborts: aborts.clone(),
                commits: commits.clone(),
                held: 65_536,
            }),
        )
        .unwrap();
    routes
        .sink(
            "invalid/",
            Access::MEMBERS,
            Arc::new(Sink {
                begins: begins.clone(),
                bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
                aborts: aborts.clone(),
                commits: commits.clone(),
                held: 1,
            }),
        )
        .unwrap();
    routes
        .sink(
            "past-end/",
            Access::MEMBERS,
            Arc::new(Sink {
                begins: begins.clone(),
                bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
                aborts: aborts.clone(),
                commits: commits.clone(),
                held: 196_608,
            }),
        )
        .unwrap();
    let empty_uploaded = Arc::new(std::sync::Mutex::new(Vec::new()));
    routes
        .sink(
            "empty-upload/",
            Access::MEMBERS,
            Arc::new(Sink {
                begins: begins.clone(),
                bytes: empty_uploaded.clone(),
                aborts: aborts.clone(),
                commits: commits.clone(),
                held: 0,
            }),
        )
        .unwrap();
    routes
        .source(
            "empty/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                bytes: Arc::new(Vec::new()),
                closed: closed.clone(),
                hashes_called: hashes_called.clone(),
                opened: opened.clone(),
                oversized: false,
            }),
        )
        .unwrap();
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(
        conn.clone(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        let wrong_limits = Limits { chunk_size: 131_072, ..limits };
        let wrong = Client::new(conn.clone(), Options { limits: wrong_limits, ..Default::default() }).unwrap();
        let before_begins = begins.load(Ordering::SeqCst);
        let mut mismatch = Vec::new();
        let error = wrong.read_blob("blob/x", &mut mismatch, BlobRead::default()).await.unwrap_err();
        assert!(matches!(*error.error, Error::Failure(ref failure) if failure.code == "chunk_size"));
        assert!(mismatch.is_empty());
        assert!(matches!(wrong.write_blob("upload/", &mut std::io::Cursor::new(b"abc"), 3).await, Err(Error::Failure(f)) if f.code == "chunk_size"));
        assert_eq!(begins.load(Ordering::SeqCst), before_begins);
        let mut out = Vec::new();
        let info = client
            .read_blob(
                "blob/x",
                &mut out,
                BlobRead::default(),
            )
            .await
            .unwrap();
        assert_eq!(out, bytes.as_slice());
        assert_eq!(info.next, bytes.len() as u64);
        let mut recorded = Recording { bytes: Vec::with_capacity(bytes.len()), writes: Vec::with_capacity(2) };
        let recorded_info = client.read_blob("blob/x", &mut recorded, BlobRead::default()).await.unwrap();
        assert_eq!(recorded.bytes, *bytes);
        assert_eq!(recorded.writes, [65_536, bytes.len() - 65_536]);
        assert_eq!(recorded_info.digest, info.digest);
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let read = state::Envelope { version: 1, body: Some(Body::ReadBlob(state::ReadBlob { name: "blob/x".into(), chunk_size: 65_536, ..Default::default() })) };
        async_wire::write(&stream, &read, 4096).await.unwrap();
        let counts = wire::Counts { page_entries: 1024, max_collections: 64 };
        let (head, _) = async_wire::read(&stream, 4096, counts).await.unwrap();
        assert!(matches!(head.body, Some(Body::BlobHead(ref head)) if head.size == bytes.len() as u64 && head.digest.as_ref() == info.digest));
        let (hashes, _) = async_wire::read(&stream, 4096, counts).await.unwrap();
        let expected_hashes = blobtree::hash_blob(bytes.as_slice(), bytes.len() as u64, 65_536).unwrap().1;
        assert!(matches!(hashes.body, Some(Body::BlobHashes(ref page)) if page.hashes.as_ref() == expected_hashes.concat()));
        let mut received = Vec::with_capacity(bytes.len());
        loop {
            match async_wire::read(&stream, 4096, counts).await {
                Ok((envelope, _)) => {
                    let Some(Body::Blob(page)) = envelope.body else { panic!("expected blob page") };
                    assert!(!page.data.is_empty() && page.data.len() <= 1024);
                    assert_eq!(received.len() / 65_536, (received.len() + page.data.len() - 1) / 65_536);
                    assert!(page.data.len() <= bytes.len() - received.len());
                    received.extend_from_slice(&page.data);
                }
                Err(wire::Error::Eof) => break,
                Err(error) => panic!("blob page: {error}"),
            }
        }
        assert_eq!(received, *bytes);
        let mut refused = Vec::new();
        let too_large = client.read_blob("blob/x", &mut refused, BlobRead { max_size: 100, ..Default::default() }).await.unwrap_err();
        assert!(matches!(*too_large.error, Error::Failure(f) if f.code == "too_large"));
        assert!(refused.is_empty());
        assert!(client.read_blob("blob/x", &mut refused, BlobRead { max_size: limits.max_blob + 1, ..Default::default() }).await.is_err());
        let mut resumed = Vec::new();
        let start = BlobInfo {
            next: 65_536,
            ..info
        };
        let end = client
            .read_blob(
                "blob/x",
                &mut resumed,
                BlobRead {
                    from: start,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(end.next, info.size);
        assert_eq!(resumed, &bytes[65_536..]);
        let mut beyond_end = Vec::new();
        let complete = client.read_blob("blob/x", &mut beyond_end, BlobRead { from: end, ..Default::default() }).await.unwrap();
        assert_eq!(complete.next, complete.size);
        assert!(beyond_end.is_empty());
        let mut changed = Vec::new();
        let err = client.read_blob("blob/x", &mut changed, BlobRead { from: BlobInfo { digest: [9; 32], ..start }, ..Default::default() }).await.unwrap_err();
        assert!(matches!(*err.error, Error::Failure(f) if f.code == "changed"));
        assert!(changed.is_empty());
        let mut out = Vec::new();
        let err = client
            .read_blob(
                "blob/x",
                &mut out,
                BlobRead {
                    from: BlobInfo {
                        digest: [9; 32],
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(*err.error,Error::Failure(f) if f.code == "changed"));
        let before = hashes_called.load(Ordering::SeqCst);
        let mut out = Vec::new();
        let err = client
            .read_blob("large/x", &mut out, BlobRead::default())
            .await
            .unwrap_err();
        assert!(matches!(*err.error,Error::Failure(f) if f.code == "too_large"));
        assert_eq!(hashes_called.load(Ordering::SeqCst), before);
        let mut input = std::io::Cursor::new(bytes.as_ref().clone());
        assert_eq!(
            client
                .write_blob("upload/", &mut input, bytes.len() as u64)
                .await
                .unwrap(),
            "stored"
        );
        assert_eq!(*uploaded.lock().unwrap(), *bytes);
        let mut repeat = std::io::Cursor::new(bytes.as_ref().clone());
        assert_eq!(client.write_blob("upload/", &mut repeat, bytes.len() as u64).await.unwrap(), "stored");
        assert_eq!(*uploaded.lock().unwrap(), *bytes);
        let mut input = std::io::Cursor::new(bytes.as_ref().clone());
        assert_eq!(client.write_blob("resume/", &mut input, bytes.len() as u64).await.unwrap(), "stored");
        assert_eq!(*resumed_upload.lock().unwrap(), *bytes);
        let mut input = std::io::Cursor::new(Vec::new());
        let before_commits = commits.load(Ordering::SeqCst);
        let before_aborts = aborts.load(Ordering::SeqCst);
        assert_eq!(client.write_blob("empty-upload/", &mut input, 0).await.unwrap(), "stored");
        assert_eq!(commits.load(Ordering::SeqCst), before_commits + 1);
        assert_eq!(aborts.load(Ordering::SeqCst), before_aborts);
        assert!(empty_uploaded.lock().unwrap().is_empty());
        let mut input = std::io::Cursor::new(bytes.as_ref().clone());
        assert!(matches!(client.write_blob("invalid/", &mut input, bytes.len() as u64).await, Err(Error::Failure(f)) if f.code == "internal"));
        let before_abort = aborts.load(Ordering::SeqCst);
        let mut input = std::io::Cursor::new(bytes.as_ref().clone());
        assert!(matches!(client.write_blob("past-end/", &mut input, bytes.len() as u64).await, Err(Error::Failure(f)) if f.code == "internal"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while aborts.load(Ordering::SeqCst) <= before_abort { tokio::task::yield_now().await; }
        }).await.unwrap();
        let mut empty = Vec::new();
        let empty_info = client.read_blob("empty/x", &mut empty, BlobRead::default()).await.unwrap();
        assert_eq!(empty_info.size, 0);
        assert_eq!(empty_info.digest, keywire::state::blobtree::digest(&[]));
        assert!(empty.is_empty());
        let empty_stream = conn.open_extension_stream(16, false).await.unwrap();
        let read = state::Envelope { version: 1, body: Some(Body::ReadBlob(state::ReadBlob { name: "empty/x".into(), chunk_size: 65_536, ..Default::default() })) };
        async_wire::write(&empty_stream, &read, 4096).await.unwrap();
        let counts = wire::Counts { page_entries: 1024, max_collections: 64 };
        let (head, _) = async_wire::read(&empty_stream, 4096, counts).await.unwrap();
        assert!(matches!(head.body, Some(Body::BlobHead(ref head)) if head.size == 0 && head.digest.as_ref() == keywire::state::blobtree::digest(&[])));
        assert!(matches!(async_wire::read(&empty_stream, 4096, counts).await, Err(wire::Error::Eof)));
        let mut out = Vec::new();
        let missing_route = client.read_blob("missing/x", &mut out, BlobRead::default()).await.unwrap_err();
        assert!(matches!(*missing_route.error, Error::Failure(ref f) if f.code == "not_found"));
        let valid_digest = info.digest.to_vec();
        let invalid_reads = [
            state::ReadBlob { name: "".into(), chunk_size: 65_536, ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: 0, ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: 98_304, ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: keywire::state::blobtree::MAX_CHUNK_SIZE * 2, ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: 65_536, from: 65_536, ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: 65_536, digest: vec![0;31].into(), ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: 65_536, digest: valid_digest.clone().into(), from: 131_072, ..Default::default() },
            state::ReadBlob { name: "blob/x".into(), chunk_size: 65_536, digest: valid_digest.into(), from: 1, ..Default::default() },
        ];
        for read in invalid_reads {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            async_wire::write(&stream, &state::Envelope { version: 1, body: Some(Body::ReadBlob(read)) }, 4096).await.unwrap();
            let error = stream.read(&mut [0;1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(error) = error else { panic!("unexpected stream error") };
            assert_eq!(error.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 0, remote: true }));
        }
        let mut out = Vec::new();
        let err = client.read_blob("blob/missing", &mut out, BlobRead::default()).await.unwrap_err();
        assert!(matches!(*err.error, Error::Failure(f) if f.code == "not_found"));
        let mut out = Vec::new();
        let err = client.read_blob("blob/x", &mut out, BlobRead { variant: b"bad".to_vec(), ..Default::default() }).await.unwrap_err();
        assert!(matches!(*err.error, Error::Failure(f) if f.code == "variant"));
        let mut out = Vec::new();
        client.read_blob("blob/x", &mut out, BlobRead { variant: b"raw".to_vec(), ..Default::default() }).await.unwrap();
        assert_eq!(&out[..bytes.len()], bytes.as_slice());
        assert_eq!(&out[bytes.len()..], b"raw");
        let mut out = Vec::new();
        client.read_blob("blob/x", &mut out, BlobRead { variant: vec![0xff; 64], ..Default::default() }).await.unwrap();
        assert_eq!(&out[..bytes.len()], bytes.as_slice());
        assert_eq!(&out[bytes.len()..], &[0xff; 64]);
        let before_hash = hashes_called.load(Ordering::SeqCst);
        let before_open = opened.load(Ordering::SeqCst);
        let mut out = Vec::new();
        let err = client.read_blob("blob/x", &mut out, BlobRead { variant: vec![0xff; 65], ..Default::default() }).await.unwrap_err();
        assert!(matches!(*err.error, Error::InvalidExchange));
        assert_eq!(hashes_called.load(Ordering::SeqCst), before_hash);
        assert_eq!(opened.load(Ordering::SeqCst), before_open);
        let oversized_variant = conn.open_extension_stream(16, false).await.unwrap();
        let read = state::Envelope { version: 1, body: Some(Body::ReadBlob(state::ReadBlob { name: "blob/x".into(), variant: vec![0xff; 65].into(), chunk_size: 65_536, ..Default::default() })) };
        async_wire::write(&oversized_variant, &read, 4096).await.unwrap();
        let error = oversized_variant.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(error) = error else { panic!("unexpected stream failure") };
        assert_eq!(error.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 0, remote: true }));
        assert_eq!(hashes_called.load(Ordering::SeqCst), before_hash);
        assert_eq!(opened.load(Ordering::SeqCst), before_open);
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::WriteBlob(state::WriteBlob {
                prefix: "upload/".into(),
                size: 1,
                chunk_size: 65_536,
                digest: vec![8; 32].into(),
            })),
        };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let (ready, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert!(matches!(ready.body, Some(Body::BlobReady(_))));
        let hashes = state::Envelope {
            version: 0,
            body: Some(Body::BlobHashes(state::BlobHashes {
                hashes: vec![0; 32].into(),
            })),
        };
        async_wire::write(&stream, &hashes, 4096).await.unwrap();
        let (answer, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert!(matches!(answer.body,Some(Body::Failure(f)) if f.code == "digest"));
        let before_abort = aborts.load(Ordering::SeqCst);
        let stalled = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(&stalled, &request, 4096).await.unwrap();
        let (ready, _) = async_wire::read(&stalled, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(ready.body, Some(Body::BlobReady(_))));
        let (answer, _) = async_wire::read(&stalled, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "timeout"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while aborts.load(Ordering::SeqCst) <= before_abort { tokio::task::yield_now().await; }
        }).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while aborts.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(closed.load(Ordering::SeqCst) >= 3);
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_deadline_releases_admission_while_reauthorization_waits() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer, Rejection},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(Limits::default(), Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 1, authorizer)
            .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    server.handle_with_admission("deadline_guard", Access::MEMBERS, RequestOptions { deadline: Some(Duration::from_secs(1)), ..Default::default() }, {
        let entered = entered.clone(); let finish = finish.clone();
        move |_, args| { let entered = entered.clone(); let finish = finish.clone(); async move { entered.notify_one(); finish.notified().await; if args.is_empty() { Ok(b"answer".to_vec()) } else { Err(Rejection { code: "rejected".into(), message: "no".into() }) } } }
    }, {
        let released = released.clone();
        move |_, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
    }).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        for args in [b"".as_slice(), b"reject".as_slice()] {
        checks.store(0, Ordering::SeqCst);
        let started = std::time::Instant::now();
        let request = client.query("deadline_guard", args);
        tokio::pin!(request);
        tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("query ended early: {result:?}") }
        let recheck = server.reauthorize();
        tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        finish.notify_one();
        let timely = tokio::time::timeout(Duration::from_secs(3), released.notified()).await.is_ok();
        allow.notify_one();
        recheck.await.unwrap();
        let answer = request.await;
        assert!(timely, "admission was held beyond the deadline");
        assert!(started.elapsed() >= Duration::from_millis(800));
        assert!(matches!(answer, Err(Error::Failure(f)) if f.code == "timeout"));
        }
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_deadline_releases_admission_while_reauthorization_waits() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(Limits::default(), Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let routes = ChannelRoutes::new(Limits::default(), Duration::ZERO, 1).unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));
    routes
        .handle_with_admission(
            "deadline_guard",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let calls = calls.clone();
                move |_, _, _, _| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 1, authorizer)
            .unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let started = std::time::Instant::now();
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::OpenChannel(state::OpenChannel { name: "deadline_guard".into(), payload: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7;
        let mut at = 0; while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
        admitted.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        let mut at = split; while at < framed.len() { at += stream.write(&framed[at..]).await.unwrap(); }
        let timely = tokio::time::timeout(Duration::from_secs(3), released.notified()).await.is_ok();
        allow.notify_one(); recheck.await.unwrap();
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(timely, "admission was held beyond the deadline");
        assert!(started.elapsed() >= Duration::from_millis(800));
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "timeout"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn admitted_command_runs_while_reauthorization_waits() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let handled = Arc::new(tokio::sync::Notify::new());
    routes
        .handle_with_admission(
            "deadline_guard",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let handled = handled.clone();
                move |_, _, _, payload, tx| {
                    tx.put("items", "row", payload)?;
                    handled.notify_one();
                    Ok(())
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: vec![1; 16].into(), name: "deadline_guard".into(), payload: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7;
        let mut at = 0; while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
        admitted.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        let mut at = split; while at < framed.len() { at += stream.write(&framed[at..]).await.unwrap(); }
        let ran = tokio::time::timeout(Duration::from_millis(750), handled.notified()).await.is_ok();
        let timely = tokio::time::timeout(Duration::from_secs(2), released.notified()).await.is_ok();
        allow.notify_one(); recheck.await.unwrap();
        assert!(ran, "command did not run while the recheck was pending");
        assert!(timely, "admission was held beyond the deadline");
        assert_eq!(state.get("items", "row").unwrap().unwrap().data, b"payload");
        assert!(async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.is_err());
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_payload_deadline_releases_admission_during_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(Limits::default(), Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 1, authorizer)
            .unwrap();
    server
        .handle_with_admission(
            "deadline_read",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            |_, _| async move { panic!("incomplete query reached the handler") },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "deadline_read".into(), args: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7; let mut at = 0;
        while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
        admitted.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        let timely = tokio::time::timeout(Duration::from_secs(3), released.notified()).await.is_ok();
        allow.notify_one(); recheck.await.unwrap();
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(timely, "admission was held beyond the deadline");
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "timeout"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn failed_command_deadline_releases_admission_during_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let handled = Arc::new(tokio::sync::Notify::new());
    routes
        .handle_with_admission(
            "deadline_guard",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let handled = handled.clone();
                move |_, _, _, payload, tx| {
                    tx.put("items", "row", payload)?;
                    handled.notify_one();
                    Err(keywire::state::owned::commands::HandlerError::Failed(
                        keywire::state::owned::Error::Invalid,
                    ))
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: vec![1; 16].into(), name: "deadline_guard".into(), payload: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7;
        let mut at = 0; while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
        admitted.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        let mut at = split; while at < framed.len() { at += stream.write(&framed[at..]).await.unwrap(); }
        let ran = tokio::time::timeout(Duration::from_millis(750), handled.notified()).await.is_ok();
        let timely = tokio::time::timeout(Duration::from_secs(2), released.notified()).await.is_ok();
        allow.notify_one(); recheck.await.unwrap();
        assert!(ran, "command did not run while the recheck was pending");
        assert!(timely, "admission was held beyond the deadline");
        assert!(state.get("items", "row").unwrap().is_none());
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "timeout"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn busy_query_deadline_releases_admission_during_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits {
        querying: 1,
        ..Default::default()
    };
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, request| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if request.name == "busy" && checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 2, authorizer).unwrap();
    let first_entered = Arc::new(tokio::sync::Notify::new());
    let finish_first = Arc::new(tokio::sync::Notify::new());
    server
        .handle("hold", Access::MEMBERS, RequestOptions::default(), {
            let first_entered = first_entered.clone();
            let finish_first = finish_first.clone();
            move |_, _| {
                let first_entered = first_entered.clone();
                let finish_first = finish_first.clone();
                async move {
                    first_entered.notify_one();
                    finish_first.notified().await;
                    Ok(Vec::new())
                }
            }
        })
        .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    server
        .handle_with_admission(
            "busy",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            |_, _| async move { panic!("busy query ran") },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let first = client.query("hold", b""); tokio::pin!(first);
        tokio::select! { _ = first_entered.notified() => {}, result = &mut first => panic!("first query ended early: {result:?}") }
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "busy".into(), args: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7; let mut at = 0; while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
        admitted.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        let mut at = split; while at < framed.len() { at += stream.write(&framed[at..]).await.unwrap(); }
        let timely = tokio::time::timeout(Duration::from_secs(3), released.notified()).await.is_ok();
        allow.notify_one(); recheck.await.unwrap();
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        finish_first.notify_one(); first.await.unwrap();
        assert!(timely, "admission was held beyond the deadline");
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "timeout"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_failure_deadline_releases_admission_during_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    routes.handle_with_admission("held_failure", Access::MEMBERS, RequestOptions { deadline: Some(Duration::from_secs(1)), ..Default::default() }, {
        let entered = entered.clone(); let finish = finish.clone();
        move |_, _, _, _| { let entered = entered.clone(); let finish = finish.clone(); async move { entered.notify_one(); finish.notified().await; Err(ChannelHandlerError::Rejected { code: "early".into(), message: "before deadline".into() }) } }
    }, {
        let released = released.clone(); move |_, _, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
    }).unwrap();
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let channel = client.open_channel("held_failure", b"").await.unwrap();
        entered.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        finish.notify_one();
        let timely = tokio::time::timeout(Duration::from_millis(750), released.notified()).await.is_ok();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        allow.notify_one(); recheck.await.unwrap();
        assert!(timely, "admission was held after the handler returned");
        assert!(matches!(channel.recv().await, Err(Error::Failure(f)) if f.code == "timeout"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn compressed_query_deadline_drains_before_releasing_admission() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    let limits = Limits {
        max_query_result: 2 << 20,
        ..Default::default()
    };
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    let released = Arc::new(tokio::sync::Notify::new());
    server.handle_with_admission("large", Access::MEMBERS, RequestOptions { compressed: true, deadline: Some(Duration::from_secs(1)), ..Default::default() }, |_, _| async move {
        let mut seed = 1u64;
        let mut bytes = Vec::with_capacity((1 << 20) + (80 << 10));
        for _ in 0..bytes.capacity() {
            seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
            bytes.push(seed as u8);
        }
        Ok(bytes)
    }, {
        let released = released.clone(); move |_, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
    }).unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, name, code, _| {
                refused
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::Query(state::Query {
                name: "large".into(),
                args: Vec::new().into(),
            })),
        };
        let started = std::time::Instant::now();
        async_wire::write(&stream, &request, 4096).await.unwrap();
        released.notified().await;
        assert!(
            started.elapsed() >= Duration::from_millis(850),
            "compressed output was released before the deadline"
        );
        assert_eq!(
            refused.lock().unwrap().as_slice(),
            &[("large".to_owned(), "timeout".to_owned())]
        );
        assert!(
            async_wire::read(
                &stream,
                2 << 20,
                wire::Counts {
                    page_entries: 1024,
                    max_collections: 64
                }
            )
            .await
            .is_err()
        );
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn default_read_timeout_is_the_configured_request_timeout() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let server = QueryServer::new(
        16,
        Limits::default(),
        Timeouts {
            request: Duration::from_secs(2),
            ..Default::default()
        },
        1,
    )
    .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let handled = Arc::new(AtomicUsize::new(0));
    let releases = Arc::new(AtomicUsize::new(0));
    server
        .handle_with_admission(
            "slow_default",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let handled = handled.clone();
                move |_, payload| {
                    let handled = handled.clone();
                    async move {
                        handled.fetch_add(1, Ordering::SeqCst);
                        Ok(payload)
                    }
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                let releases = releases.clone();
                move |_, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    let releases = releases.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let mut framed = Vec::new();
        wire::write(&mut framed, &state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "slow_default".into(), args: b"payload".to_vec().into() })) }, 4096).unwrap();
        let split = framed.len() - 7;
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let mut offset = 0;
        while offset < split { offset += stream.write(&framed[offset..split]).await.unwrap(); }
        admitted.notified().await;
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        while offset < framed.len() { offset += stream.write(&framed[offset..]).await.unwrap(); }
        let (reply, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(reply.body, Some(Body::QueryResult(result)) if result.data.as_ref() == b"payload"));
        released.notified().await;
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let mut offset = 0;
        while offset < split { offset += stream.write(&framed[offset..split]).await.unwrap(); }
        admitted.notified().await;
        let start = std::time::Instant::now();
        released.notified().await;
        assert!(start.elapsed() >= Duration::from_millis(1_800));
        stream.ended().await;
        let error = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(error) = error else { panic!("unexpected stream failure") };
        assert_eq!(error.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 0, remote: true }));
        assert_eq!(handled.load(Ordering::SeqCst), 1);
        assert_eq!(releases.load(Ordering::SeqCst), 2);
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_read_timeout_releases_admission_and_resets_incomplete_payload() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 1).unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let count = Arc::new(AtomicUsize::new(0));
    server
        .handle_with_admission(
            "read_timeout",
            Access::MEMBERS,
            RequestOptions {
                read_timeout: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            |_, _| async move { panic!("incomplete query reached the handler") },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                let count = count.clone();
                move |_, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    let count = count.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || {
                            count.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::Query(state::Query {
                name: "read_timeout".into(),
                args: b"payload".to_vec().into(),
            })),
        };
        let mut framed = Vec::new();
        wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7;
        let mut at = 0;
        while at < split {
            at += stream.write(&framed[at..split]).await.unwrap();
        }
        admitted.notified().await;
        let started = std::time::Instant::now();
        for byte in &framed[split..split + 6] {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(stream.write(std::slice::from_ref(byte)).await.unwrap(), 1);
        }
        tokio::time::timeout(Duration::from_millis(800), released.notified())
            .await
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(850));
        assert!(
            async_wire::read(
                &stream,
                4096,
                wire::Counts {
                    page_entries: 1024,
                    max_collections: 64
                }
            )
            .await
            .is_err()
        );
        assert_eq!(count.load(Ordering::SeqCst), 1);
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_reauthorization_interrupts_payload_read_and_releases_admission() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer, RefusalReason},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Debug, thiserror::Error)]
    #[error("policy changed")]
    struct PolicyChanged;
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new_with_reason(Limits::default(), Duration::from_secs(2), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move {
                    if allowed.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        Err(PolicyChanged)
                    }
                }
            }
        })
        .unwrap(),
    );
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let server =
        QueryServer::new_with_authorizer(16, Limits::default(), Timeouts::default(), 1, authorizer)
            .unwrap();
    server
        .handle_with_admission(
            "read_cancel",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async move { panic!("incomplete query reached the handler") },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |_, name, code, reason| {
                observed
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        for late in [false, true] {
            allowed.store(true, Ordering::SeqCst);
            server.reauthorize().await.unwrap();
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let request = state::Envelope {
                version: 1,
                body: Some(Body::Query(state::Query {
                    name: "read_cancel".into(),
                    args: b"payload".to_vec().into(),
                })),
            };
            let mut framed = Vec::new();
            wire::write(&mut framed, &request, 4096).unwrap();
            let split = framed.len() - 4;
            let mut at = 0;
            while at < split {
                at += stream.write(&framed[at..split]).await.unwrap();
            }
            admitted.notified().await;
            allowed.store(false, Ordering::SeqCst);
            server.reauthorize().await.unwrap();
            tokio::time::timeout(Duration::from_secs(1), released.notified())
                .await
                .unwrap();
            if late {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let _ = stream.write(&framed[split..]).await;
            }
            let (answer, _) = async_wire::read(
                &stream,
                4096,
                wire::Counts {
                    page_entries: 1024,
                    max_collections: 64,
                },
            )
            .await
            .unwrap();
            assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "forbidden"));
        }
        let observations = observed.lock().unwrap();
        assert_eq!(observations.len(), 2);
        for (name, code, reason) in observations.iter() {
            assert_eq!((name.as_str(), code.as_str()), ("read_cancel", "forbidden"));
            let RefusalReason::Authorization(reason) = reason else {
                panic!("missing authorization reason")
            };
            assert!(
                reason
                    .reason()
                    .is_some_and(|reason| reason.is::<PolicyChanged>())
            );
        }
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn local_shared_transactions_attach_and_publish_atomically() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Timeouts,
        limits::{Limits, SharedLimits},
        owned::{Error as StateError, OwnedState},
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let mut shared = Collection::shared("shared");
    shared.shared = SharedLimits {
        max_entries: 2,
        ..Default::default()
    };
    shared.allow = Some(Arc::new(|_, id| id != "refused"));
    let declarations = Declarations::new(vec![shared], limits, 1).unwrap();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
    assert!(matches!(
        state.get("shared", "a"),
        Err(StateError::NotReady)
    ));
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client, owner, owner_key) = networks(server.extension().unwrap());
    let watch = state.watch("shared", None).unwrap();
    assert!(watch.next().await.unwrap().synced);
    state
        .update(|tx| {
            tx.put("shared", "a", b"first")?;
            assert_eq!(tx.get("shared", "a")?, Some(b"first".to_vec()));
            tx.put("shared", "b", b"second")?;
            Ok(())
        })
        .unwrap();
    let row = state.get("shared", "a").unwrap().unwrap();
    assert_eq!(row.data, b"first");
    assert_eq!(row.stamp.writer, owner_key);
    let batch = watch.next().await.unwrap();
    assert_eq!(batch.rows.len(), 2);
    assert!(matches!(
        state.update(|tx| tx.put("shared", "refused", b"x")),
        Err(StateError::Forbidden)
    ));
    assert!(matches!(
        state.update(|tx| tx.put("shared", "c", b"x")),
        Err(StateError::Full)
    ));
    let result = state.update(|tx| {
        tx.put("shared", "a", b"rollback")?;
        Err::<(), _>(StateError::Invalid)
    });
    assert!(matches!(result, Err(StateError::Invalid)));
    assert_eq!(state.get("shared", "a").unwrap().unwrap().data, b"first");
    state.update(|tx| tx.delete("shared", "a")).unwrap();
    assert!(state.get("shared", "a").unwrap().is_none());
    assert!(
        state
            .read("shared", 0, 10, 1024)
            .unwrap()
            .rows
            .iter()
            .any(|row| row.id == "a" && row.deleted)
    );
    watch.close();
    client.close();
    owner.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn shared_replicas_exchange_and_follow_changes() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let state = || {
        let mut collection = Collection::shared("shared");
        collection.participants = Participants::Admitted;
        let declarations = Declarations::new(vec![collection], limits, 1).unwrap();
        Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
            )
            .unwrap(),
        )
    };
    let member_state = state();
    let owner_state = state();
    let server = |state: &Arc<OwnedState>| {
        let server = QueryServer::new(20, limits, Timeouts::default(), 1).unwrap();
        server.serve_collections(state.clone()).unwrap();
        server.extension().unwrap()
    };
    let (member, owner, owner_key) =
        networks_with_extensions(server(&member_state), server(&owner_state));
    member_state
        .update(|tx| tx.put("shared", "member", b"from member"))
        .unwrap();
    owner_state
        .update(|tx| tx.put("shared", "owner", b"from owner"))
        .unwrap();
    let owner_watch = owner_state.watch("shared", None).unwrap();
    loop {
        if owner_watch.next().await.unwrap().synced {
            break;
        }
    }
    let watch = member_state.watch("shared", None).unwrap();
    let initial = watch.next().await.unwrap();
    assert!(!initial.synced);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let _conn = dial.unwrap();
    let _other = accept.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let member_has_owner = member_state.get("shared", "owner").unwrap().is_some();
            let owner_has_member = owner_state.get("shared", "member").unwrap().is_some();
            if member_has_owner && owner_has_member {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            owner_state
                .get("shared", "member")
                .unwrap()
                .unwrap()
                .stamp
                .writer,
            Keypair::from_private([2; 32]).public
        );
        loop {
            if watch.next().await.unwrap().synced {
                break;
            }
        }
        member_state
            .update(|tx| tx.put("shared", "later", b"new"))
            .unwrap();
        loop {
            if owner_state.get("shared", "later").unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        owner_state
            .update(|tx| tx.delete("shared", "later"))
            .unwrap();
        loop {
            if member_state.get("shared", "later").unwrap().is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    member.close();
    owner.close();
    member_state.close_async().await.unwrap();
    owner_state.close_async().await.unwrap();
}

#[tokio::test]
async fn shared_sync_member_cannot_relay_another_writer() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let mut shared = Collection::shared("shared");
    shared.participants = Participants::Admitted;
    let declarations =
        Declarations::new(vec![Collection::shared("owners"), shared], limits, 2).unwrap();
    let local = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(
        16,
        limits,
        Timeouts {
            sync: Duration::from_secs(1),
            ..Default::default()
        },
        1,
    )
    .unwrap();
    server.serve_collections(local.clone()).unwrap();
    let (member, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _other = accept.unwrap();
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    let summary = state::SyncSummary {
        collections: ["owners", "shared"]
            .into_iter()
            .map(|name| state::CollectionDigests {
                collection: name.into(),
                buckets: vec![vec![0; 32].into(); 16],
            })
            .collect(),
    };
    let frame = keywire::state::limits::frame_bound(limits, &[]).unwrap();
    let counts = wire::Counts {
        page_entries: 1024,
        max_collections: 64,
    };
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(summary)),
        },
        frame,
    )
    .await
    .unwrap();
    let (answer, _) = async_wire::read(&stream, frame, counts).await.unwrap();
    assert!(
        matches!(answer.body, Some(Body::SyncSummary(ref summary)) if summary.collections.len() == 1 && summary.collections[0].collection == "shared")
    );
    let member_key = Keypair::from_private([2; 32]).public;
    let stamp = now() as u64;
    let entries = vec![
        state::SharedEntry {
            id: "accepted".into(),
            value: b"yes".to_vec().into(),
            time_ms: stamp,
            writer: member_key.to_vec().into(),
            ..Default::default()
        },
        state::SharedEntry {
            id: "forged".into(),
            value: b"no".to_vec().into(),
            time_ms: stamp,
            writer: owner_key.to_vec().into(),
            ..Default::default()
        },
    ];
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 0,
            body: Some(Body::SyncBatch(state::SyncBatch {
                collection: "shared".into(),
                entries,
            })),
        },
        frame,
    )
    .await
    .unwrap();
    stream.close_write().await.unwrap();
    assert!(matches!(
        async_wire::read(&stream, frame, counts).await,
        Err(wire::Error::Eof)
    ));
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(row) = local.get("shared", "accepted").unwrap() {
                assert_eq!(row.data, b"yes");
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(local.get("shared", "forged").unwrap().is_none());
    let forbidden = conn.open_extension_stream(16, false).await.unwrap();
    let offer = state::SyncSummary {
        collections: ["owners", "shared"]
            .into_iter()
            .map(|name| state::CollectionDigests {
                collection: name.into(),
                buckets: vec![vec![0; 32].into(); 16],
            })
            .collect(),
    };
    async_wire::write(
        &forbidden,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(offer)),
        },
        frame,
    )
    .await
    .unwrap();
    let (answer, _) = async_wire::read(&forbidden, frame, counts).await.unwrap();
    assert!(
        matches!(answer.body, Some(Body::SyncSummary(ref summary)) if summary.collections.len() == 1 && summary.collections[0].collection == "shared")
    );
    async_wire::write(
        &forbidden,
        &state::Envelope {
            version: 0,
            body: Some(Body::SyncBatch(state::SyncBatch {
                collection: "owners".into(),
                entries: vec![state::SharedEntry {
                    id: "secret".into(),
                    value: b"bad".to_vec().into(),
                    time_ms: stamp,
                    writer: member_key.to_vec().into(),
                    ..Default::default()
                }],
            })),
        },
        frame,
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), forbidden.ended())
        .await
        .unwrap();
    let err = forbidden.read(&mut [0; 1]).await.unwrap_err();
    let keywire::connection_stream::StreamError::Io(err) = err else {
        panic!("unexpected stream failure")
    };
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: 0,
            remote: true
        })
    );
    assert!(local.get("owners", "secret").unwrap().is_none());
    let malformed = conn.open_extension_stream(16, false).await.unwrap();
    let digest = state::CollectionDigests {
        collection: "shared".into(),
        buckets: vec![vec![0; 32].into(); 16],
    };
    async_wire::write(
        &malformed,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(state::SyncSummary {
                collections: vec![digest.clone(), digest],
            })),
        },
        frame,
    )
    .await
    .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), malformed.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    let keywire::connection_stream::StreamError::Io(err) = err else {
        panic!("unexpected stream failure")
    };
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: 0,
            remote: true
        })
    );
    let timed = conn.open_extension_stream(16, false).await.unwrap();
    async_wire::write(
        &timed,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(state::SyncSummary {
                collections: vec![],
            })),
        },
        frame,
    )
    .await
    .unwrap();
    assert!(async_wire::read(&timed, frame, counts).await.is_ok());
    tokio::time::timeout(Duration::from_secs(3), timed.ended())
        .await
        .unwrap();
    let err = timed.read(&mut [0; 1]).await.unwrap_err();
    let keywire::connection_stream::StreamError::Io(err) = err else {
        panic!("unexpected stream failure")
    };
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: 1,
            remote: true
        })
    );
    let pending = conn.open_extension_stream(16, false).await.unwrap();
    async_wire::write(
        &pending,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(state::SyncSummary {
                collections: vec![],
            })),
        },
        frame,
    )
    .await
    .unwrap();
    assert!(async_wire::read(&pending, frame, counts).await.is_ok());
    local.close_async().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), pending.ended())
        .await
        .unwrap();
    member.close();
    owner.close();
}

#[tokio::test]
async fn shared_intersection_and_asymmetric_limits() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::{Limits, SharedLimits},
        owned::{Error as StateError, OwnedState},
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let collection = |name: &str, max_value: u64| {
        let mut c = Collection::shared(name);
        c.participants = Participants::Admitted;
        c.shared = SharedLimits {
            max_value,
            max_bytes: 1 << 20,
            ..Default::default()
        };
        c
    };
    let make = |collections| {
        let declarations = Declarations::new(collections, limits, 4).unwrap();
        Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
            )
            .unwrap(),
        )
    };
    let member_state = make(vec![
        collection("bounded", 8),
        collection("large", 512 << 10),
        collection("member", 8),
        Collection::shared("secret"),
    ]);
    let owner_state = make(vec![
        collection("bounded", 1024),
        collection("large", 512 << 10),
        collection("owner", 8),
        Collection::shared("secret"),
    ]);
    let extension = |state: &Arc<OwnedState>| {
        let server = QueryServer::new(
            16,
            limits,
            Timeouts {
                debounce: Duration::from_millis(1),
                ..Default::default()
            },
            1,
        )
        .unwrap();
        server.serve_collections(state.clone()).unwrap();
        server.extension().unwrap()
    };
    let (member, owner, owner_key) =
        networks_with_extensions(extension(&member_state), extension(&owner_state));
    let large = vec![42; 512 << 10];
    owner_state
        .update(|tx| {
            tx.put("bounded", "big", &vec![3; 1000])?;
            tx.put("bounded", "small", b"ok")?;
            tx.put("large", "huge", &large)?;
            tx.put("owner", "private", b"owner")?;
            tx.put("secret", "key", b"secret")?;
            Ok(())
        })
        .unwrap();
    member_state
        .update(|tx| {
            tx.put("bounded", "member", b"one")?;
            tx.put("member", "private", b"member")
        })
        .unwrap();
    assert!(matches!(
        member_state.get("secret", "key"),
        Err(StateError::Forbidden)
    ));
    let (left, right) = tokio::io::duplex(2 << 20);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let _conn = dial.unwrap();
    let _other = accept.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let large_received = member_state
                .get("large", "huge")
                .unwrap()
                .is_some_and(|r| r.data == large);
            let small_received = member_state.get("bounded", "small").unwrap().is_some();
            let member_received = owner_state.get("bounded", "member").unwrap().is_some();
            if large_received && small_received && member_received {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(member_state.get("bounded", "big").unwrap().is_none());
    assert_eq!(
        member_state.get("member", "private").unwrap().unwrap().data,
        b"member"
    );
    assert_eq!(
        owner_state.get("owner", "private").unwrap().unwrap().data,
        b"owner"
    );
    assert!(matches!(
        member_state.get("owner", "private"),
        Err(StateError::NotFound)
    ));
    assert!(matches!(
        owner_state.get("member", "private"),
        Err(StateError::NotFound)
    ));
    member.close();
    owner.close();
    member_state.close_async().await.unwrap();
    owner_state.close_async().await.unwrap();
}

#[tokio::test]
async fn shared_sync_rejects_malformed_batches_and_preserves_prior_batches() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let mut collection = Collection::shared("shared");
    collection.participants = Participants::Admitted;
    let local = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![collection], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(local.clone()).unwrap();
    let (member, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _accepted = accept.unwrap();
    let frame = keywire::state::limits::frame_bound(limits, &[]).unwrap();
    let counts = wire::Counts {
        page_entries: 1024,
        max_collections: 64,
    };
    let summary = || state::SyncSummary {
        collections: vec![state::CollectionDigests {
            collection: "shared".into(),
            buckets: vec![vec![0; 32].into(); 16],
        }],
    };
    let entry = |id: &str| state::SharedEntry {
        id: id.into(),
        value: b"value".to_vec().into(),
        time_ms: now() as u64,
        writer: Keypair::from_private([2; 32]).public.to_vec().into(),
        ..Default::default()
    };
    let batch = |collection: &str, entries| {
        Body::SyncBatch(state::SyncBatch {
            collection: collection.into(),
            entries,
        })
    };
    let mut deleted_with_value = entry("deleted");
    deleted_with_value.deleted = true;
    let mut short_writer = entry("short");
    short_writer.writer = vec![0; 31].into();
    let cases = vec![
        vec![batch("shared", vec![entry("b"), entry("a")])],
        vec![
            batch("shared", vec![entry("b")]),
            batch("shared", vec![entry("a")]),
        ],
        vec![Body::SyncSummary(summary())],
        vec![batch("shared", vec![])],
        vec![batch("shared", vec![deleted_with_value])],
        vec![batch("shared", vec![short_writer])],
        vec![batch("unoffered", vec![entry("x")])],
    ];
    for bodies in cases {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::SyncOpen(summary())),
            },
            frame,
        )
        .await
        .unwrap();
        let (reply, _) = async_wire::read(&stream, frame, counts).await.unwrap();
        assert!(matches!(reply.body, Some(Body::SyncSummary(_))));
        for body in bodies {
            let _ = async_wire::write(
                &stream,
                &state::Envelope {
                    version: 0,
                    body: Some(body),
                },
                frame,
            )
            .await;
        }
        tokio::time::timeout(Duration::from_secs(2), stream.ended())
            .await
            .unwrap();
        let err = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else {
            panic!("unexpected stream failure")
        };
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 0,
                remote: true
            })
        );
    }
    assert!(local.get("shared", "b").unwrap().is_some());
    assert!(local.get("shared", "a").unwrap().is_none());

    // A responder refuses an unordered opening summary without sending a reply.
    let unordered = state::SyncSummary {
        collections: ["shared", "other"]
            .into_iter()
            .map(|name| state::CollectionDigests {
                collection: name.into(),
                buckets: vec![vec![0; 32].into(); 16],
            })
            .collect(),
    };
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(unordered)),
        },
        frame,
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.ended())
        .await
        .unwrap();
    let err = stream.read(&mut [0; 1]).await.unwrap_err();
    let keywire::connection_stream::StreamError::Io(err) = err else {
        panic!("unexpected stream failure")
    };
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: 0,
            remote: true
        })
    );

    // No common collections produces an empty summary and no batches.
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    let empty = state::SyncSummary {
        collections: vec![state::CollectionDigests {
            collection: "other".into(),
            buckets: vec![vec![0; 32].into(); 16],
        }],
    };
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(empty)),
        },
        frame,
    )
    .await
    .unwrap();
    let (reply, _) = async_wire::read(&stream, frame, counts).await.unwrap();
    assert!(
        matches!(reply.body, Some(Body::SyncSummary(ref summary)) if summary.collections.is_empty())
    );
    stream.close_write().await.unwrap();
    assert!(matches!(
        async_wire::read(&stream, frame, counts).await,
        Err(wire::Error::Eof)
    ));
    member.close();
    owner.close();
    local.close_async().await.unwrap();
}

#[tokio::test]
async fn shared_sync_opener_refuses_batch_before_summary() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let frame = keywire::state::limits::frame_bound(limits, &[]).unwrap();
    let counts = wire::Counts {
        page_entries: 1024,
        max_collections: 64,
    };
    let (sent, received) = tokio::sync::oneshot::channel();
    let sent = Arc::new(std::sync::Mutex::new(Some(sent)));
    let responder = Extension::new(16, move |_, stream| {
        let sent = sent.clone();
        async move {
            let Ok((open, _)) = async_wire::read(&stream, frame, counts).await else {
                return;
            };
            if !matches!(open.body, Some(Body::SyncOpen(_))) {
                return;
            }
            let batch = state::SyncBatch {
                collection: "shared".into(),
                entries: vec![state::SharedEntry {
                    id: "unexpected".into(),
                    value: b"value".to_vec().into(),
                    time_ms: now() as u64,
                    writer: Keypair::from_private([1; 32]).public.to_vec().into(),
                    ..Default::default()
                }],
            };
            if async_wire::write(
                &stream,
                &state::Envelope {
                    version: 1,
                    body: Some(Body::SyncBatch(batch)),
                },
                frame,
            )
            .await
            .is_err()
            {
                return;
            }
            stream.ended().await;
            let code = match stream.read(&mut [0; 1]).await {
                Err(keywire::connection_stream::StreamError::Io(error)) => error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>())
                    .copied(),
                _ => None,
            };
            if let Some(sent) = sent.lock().unwrap().take() {
                let _ = sent.send(code);
            }
        }
    })
    .unwrap();
    let mut collection = Collection::shared("shared");
    collection.participants = Participants::Admitted;
    let local = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![collection], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(local.clone()).unwrap();
    let (member, owner, owner_key) =
        networks_with_extensions(server.extension().unwrap(), responder);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    dial.unwrap();
    accept.unwrap();
    let code = tokio::time::timeout(Duration::from_secs(5), received)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        code,
        Some(keywire::mux::ResetError {
            code: 0,
            remote: true
        })
    );
    assert!(local.get("shared", "unexpected").unwrap().is_none());
    member.close();
    owner.close();
    local.close_async().await.unwrap();
}

#[tokio::test]
async fn shared_sync_sends_summary_before_sorted_batches() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let mut collection = Collection::shared("shared");
    collection.participants = Participants::Admitted;
    let local = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![collection], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(local.clone()).unwrap();
    let (member, owner, owner_key) = networks(server.extension().unwrap());
    local
        .update(|tx| {
            for id in ["b", "é", "z", "a"] {
                tx.put("shared", id, id.as_bytes())?;
            }
            Ok(())
        })
        .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _accepted = accept.unwrap();
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    let frame = keywire::state::limits::frame_bound(limits, &[]).unwrap();
    let counts = wire::Counts {
        page_entries: 1024,
        max_collections: 64,
    };
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 1,
            body: Some(Body::SyncOpen(state::SyncSummary {
                collections: vec![state::CollectionDigests {
                    collection: "shared".into(),
                    buckets: vec![vec![0; 32].into(); 16],
                }],
            })),
        },
        frame,
    )
    .await
    .unwrap();
    stream.close_write().await.unwrap();
    let (first, _) = async_wire::read(&stream, frame, counts).await.unwrap();
    assert!(matches!(first.body, Some(Body::SyncSummary(_))));
    let mut ids = Vec::new();
    loop {
        match async_wire::read(&stream, frame, counts).await {
            Ok((message, _)) => match message.body {
                Some(Body::SyncBatch(batch)) => {
                    ids.extend(batch.entries.into_iter().map(|entry| entry.id))
                }
                other => panic!("unexpected sync message: {other:?}"),
            },
            Err(wire::Error::Eof) => break,
            Err(error) => panic!("unexpected sync error: {error:?}"),
        }
    }
    assert_eq!(ids, ["a", "b", "z", "é"]);
    member.close();
    owner.close();
    local.close_async().await.unwrap();
}

#[tokio::test]
async fn command_and_channel_read_timeouts_release_admission_and_reset() {
    command_and_channel_read_timeout_cases(false).await;
    command_and_channel_read_timeout_cases(true).await;
}

async fn command_and_channel_read_timeout_cases(default_timeout: bool) {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        if default_timeout {
            Duration::from_secs(2)
        } else {
            Duration::ZERO
        },
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(
        limits,
        if default_timeout {
            Duration::from_secs(2)
        } else {
            Duration::ZERO
        },
        1,
    )
    .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    let handled = Arc::new(AtomicUsize::new(0));
    let options = RequestOptions {
        read_timeout: (!default_timeout).then_some(Duration::from_secs(1)),
        ..Default::default()
    };
    commands
        .handle_with_admission(
            "slow",
            Access::MEMBERS,
            options,
            {
                let handled = handled.clone();
                move |_, _, _, _, _| {
                    handled.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                let releases = releases.clone();
                move |_, _, _, size| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    let releases = releases.clone();
                    async move {
                        assert_eq!(size, 7);
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "slow",
            Access::MEMBERS,
            options,
            {
                let handled = handled.clone();
                move |_, _, _, _| {
                    let handled = handled.clone();
                    async move {
                        handled.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                let releases = releases.clone();
                move |_, _, _, size| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    let releases = releases.clone();
                    async move {
                        assert_eq!(size, 7);
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move { allowed.load(Ordering::SeqCst) }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts {
            request: if default_timeout {
                Duration::from_secs(2)
            } else {
                Duration::ZERO
            },
            ..Default::default()
        },
        1,
        commands,
        Some(authorizer),
    )
    .unwrap();
    server.serve_channels(channels).unwrap();
    let (client, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _accepted = accept.unwrap();
    for (index, body) in [
        Body::Command(state::Command {
            id: vec![1; 16].into(),
            name: "slow".into(),
            payload: b"payload".to_vec().into(),
        }),
        Body::OpenChannel(state::OpenChannel {
            name: "slow".into(),
            payload: b"payload".to_vec().into(),
        }),
    ]
    .into_iter()
    .enumerate()
    {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let mut framed = Vec::new();
        wire::write(
            &mut framed,
            &state::Envelope {
                version: 1,
                body: Some(body),
            },
            4096,
        )
        .unwrap();
        let split = framed.len() - 7;
        let mut written = 0;
        while written < split {
            written += stream.write(&framed[written..split]).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), admitted.notified())
            .await
            .unwrap();
        let started = std::time::Instant::now();
        for byte in &framed[split..split + 6] {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(stream.write(std::slice::from_ref(byte)).await.unwrap(), 1);
        }
        let remaining = if default_timeout { 1_800 } else { 800 };
        tokio::time::timeout(Duration::from_millis(remaining), released.notified())
            .await
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(850));
        tokio::time::timeout(Duration::from_secs(2), stream.ended())
            .await
            .unwrap();
        let err = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else {
            panic!("unexpected stream failure")
        };
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 0,
                remote: true
            })
        );
        assert_eq!(releases.load(Ordering::SeqCst), index + 1);
        assert_eq!(handled.load(Ordering::SeqCst), 0);
    }
    for (index, body) in [
        Body::Command(state::Command {
            id: vec![2; 16].into(),
            name: "slow".into(),
            payload: b"payload".to_vec().into(),
        }),
        Body::OpenChannel(state::OpenChannel {
            name: "slow".into(),
            payload: b"payload".to_vec().into(),
        }),
        Body::Command(state::Command {
            id: vec![4; 16].into(),
            name: "slow".into(),
            payload: b"payload".to_vec().into(),
        }),
        Body::OpenChannel(state::OpenChannel {
            name: "slow".into(),
            payload: b"payload".to_vec().into(),
        }),
    ]
    .into_iter()
    .enumerate()
    {
        allowed.store(true, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let mut framed = Vec::new();
        wire::write(
            &mut framed,
            &state::Envelope {
                version: 1,
                body: Some(body),
            },
            4096,
        )
        .unwrap();
        let split = framed.len() - 7;
        let mut written = 0;
        while written < split {
            written += stream.write(&framed[written..split]).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), admitted.notified())
            .await
            .unwrap();
        allowed.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), server.reauthorize())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), released.notified())
            .await
            .unwrap();
        if index >= 2 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = stream.write(&framed[split..]).await;
        }
        let (answer, _) = tokio::time::timeout(
            Duration::from_secs(1),
            async_wire::read(
                &stream,
                4096,
                wire::Counts {
                    page_entries: 1024,
                    max_collections: 64,
                },
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "forbidden"));
        assert_eq!(releases.load(Ordering::SeqCst), index + 3);
        assert_eq!(handled.load(Ordering::SeqCst), 0);
    }
    allowed.store(true, Ordering::SeqCst);
    server.reauthorize().await.unwrap();
    let outcomes = Client::new(conn.clone(), Options::default()).unwrap();
    assert_eq!(
        outcomes.outcome([2; 16]).await.unwrap().outcome,
        Outcome::Unknown
    );
    assert_eq!(
        outcomes.outcome([4; 16]).await.unwrap().outcome,
        Outcome::Unknown
    );
    assert!(state.get("items", "committed").unwrap().is_none());
    if default_timeout {
        allowed.store(true, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        for (index, body) in [
            Body::Command(state::Command {
                id: vec![3; 16].into(),
                name: "slow".into(),
                payload: b"payload".to_vec().into(),
            }),
            Body::OpenChannel(state::OpenChannel {
                name: "slow".into(),
                payload: b"payload".to_vec().into(),
            }),
        ]
        .into_iter()
        .enumerate()
        {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let mut framed = Vec::new();
            wire::write(
                &mut framed,
                &state::Envelope {
                    version: 1,
                    body: Some(body),
                },
                4096,
            )
            .unwrap();
            let split = framed.len() - 7;
            let mut written = 0;
            while written < split {
                written += stream.write(&framed[written..split]).await.unwrap();
            }
            tokio::time::timeout(Duration::from_secs(2), admitted.notified())
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(1_100)).await;
            while written < framed.len() {
                written += stream.write(&framed[written..]).await.unwrap();
            }
            let (reply, _) = tokio::time::timeout(
                Duration::from_secs(2),
                async_wire::read(
                    &stream,
                    4096,
                    wire::Counts {
                        page_entries: 1024,
                        max_collections: 64,
                    },
                ),
            )
            .await
            .unwrap()
            .unwrap();
            if index == 0 {
                assert!(matches!(reply.body, Some(Body::CommandResult(_))));
            } else {
                assert!(matches!(reply.body, Some(Body::ChannelOpened(_))));
            }
            tokio::time::timeout(Duration::from_secs(2), released.notified())
                .await
                .unwrap();
            assert_eq!(handled.load(Ordering::SeqCst), index + 1);
            assert_eq!(releases.load(Ordering::SeqCst), index + 7);
        }
    }
    client.close();
    owner.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn authorization_reason_is_not_disclosed_to_the_peer() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{QueryServer, RefusalReason},
    };
    #[derive(Debug, thiserror::Error)]
    #[error("private policy explanation")]
    struct PolicyRefusal;
    let limits = Limits::default();
    let authorizer = Arc::new(
        Authorizer::new_with_reason(limits, Duration::from_secs(1), |_, _| async {
            Err::<(), _>(PolicyRefusal)
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 2, authorizer).unwrap();
    server
        .handle(
            "private",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { Ok(Vec::new()) },
        )
        .unwrap();
    server
        .handle(
            "nodes",
            Access::NODES,
            RequestOptions::default(),
            |_, _| async { Ok(Vec::new()) },
        )
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |peer, name, code, reason| {
                observed.lock().unwrap().push((
                    peer.key,
                    name.to_owned(),
                    code.to_owned(),
                    reason.clone(),
                ))
            }
        })
        .unwrap();
    let extension = server.extension().unwrap();
    assert!(server.on_refused(|_, _, _, _| {}).is_err());
    let (client_net, server_net, owner_key) = networks(extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    let _accepted = accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), client.query("private", b""))
        .await
        .unwrap();
    let Err(Error::Failure(failure)) = result else {
        panic!("expected refusal")
    };
    assert_eq!(failure.code, "forbidden");
    assert!(!failure.message.contains("private policy explanation"));
    assert!(
        matches!(client.query("nodes", b"").await, Err(Error::Failure(f)) if f.code == "forbidden")
    );
    let observations = observed.lock().unwrap();
    assert_eq!(observations.len(), 2);
    assert_eq!(observations[0].0, Keypair::from_private([2; 32]).public);
    assert_eq!(
        (&*observations[0].1, &*observations[0].2),
        ("private", "forbidden")
    );
    let RefusalReason::Authorization(error) = &observations[0].3 else {
        panic!("missing authorization reason")
    };
    assert!(
        error
            .reason()
            .is_some_and(|reason| reason.is::<PolicyRefusal>())
    );
    assert_eq!(
        (&*observations[1].1, &*observations[1].2),
        ("nodes", "forbidden")
    );
    assert!(
        matches!(&observations[1].3, RefusalReason::Failure { code, .. } if code == "forbidden")
    );
    drop(observations);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn refusal_observer_reports_version_but_not_invalid_frames() {
    use keywire::state::{
        config::Timeouts,
        limits::Limits,
        query_server::{QueryServer, RefusalReason},
    };
    let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 1).unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |peer, name, code, reason| {
                observed.lock().unwrap().push((
                    peer.key,
                    name.to_owned(),
                    code.to_owned(),
                    reason.clone(),
                ))
            }
        })
        .unwrap();
    let (client, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _accepted = accept.unwrap();
    for version in [2, 3] {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version,
            body: Some(Body::Info(state::InfoRequest {})),
        };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let (answer, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert_eq!(answer.version, 1);
        assert!(
            matches!(answer.body, Some(Body::Failure(f)) if f.code == "version" && f.supported.as_ref() == [1])
        );
    }
    for body in [
        Body::ReadBlob(state::ReadBlob {
            name: "b/x".into(),
            ..Default::default()
        }),
        Body::WriteBlob(state::WriteBlob {
            prefix: "u/".into(),
            size: 5,
            ..Default::default()
        }),
        Body::SyncOpen(state::SyncSummary::default()),
        Body::Blob(state::Blob {
            data: b"hello".to_vec().into(),
        }),
    ] {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 2,
                body: Some(body),
            },
            4096,
        )
        .await
        .unwrap();
        let (answer, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(answer.body, Some(Body::Failure(f)) if f.code == "version" && f.supported.as_ref() == [1])
        );
    }
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    let request = state::Envelope {
        version: 0,
        body: Some(Body::Query(state::Query {
            name: "invalid".into(),
            args: Vec::new().into(),
        })),
    };
    async_wire::write(&stream, &request, 4096).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), stream.ended())
        .await
        .unwrap();
    let error = stream.read(&mut [0; 1]).await.unwrap_err();
    let keywire::connection_stream::StreamError::Io(error) = error else {
        panic!("unexpected stream failure");
    };
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: 0,
            remote: true
        })
    );
    {
        let observations = observed.lock().unwrap();
        assert_eq!(observations.len(), 6);
        assert_eq!(observations[0].0, Keypair::from_private([2; 32]).public);
        assert_eq!((&*observations[0].1, &*observations[0].2), ("", "version"));
        assert!(matches!(
            observations[0].3,
            RefusalReason::Version { version: 2 }
        ));
        assert!(matches!(
            observations[1].3,
            RefusalReason::Version { version: 3 }
        ));
    }
    client.close();
    owner.close();
    let responder = Extension::new(16, |_, stream| async move {
        let _ = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await;
        let answer = state::Envelope {
            version: 2,
            body: Some(Body::Failure(state::Failure {
                code: "version".into(),
                message: "version two".into(),
                supported: vec![2],
            })),
        };
        async_wire::write(&stream, &answer, 4096).await.unwrap();
        stream.close_write().await.unwrap();
    })
    .unwrap();
    let (client_net, owner, key) = networks(responder);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    assert!(
        matches!(client.info().await, Err(Error::Failure(f)) if f.code == "version" && f.supported == [2])
    );
    let error = client
        .read_blob("b/x", &mut Vec::new(), Default::default())
        .await
        .unwrap_err();
    assert!(matches!(*error.error, Error::Failure(f) if f.code == "version" && f.supported == [2]));
    client_net.close();
    owner.close();
}

#[tokio::test]
async fn admission_failures_preserve_private_reasons_and_release_resources() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{
            Admission, ChannelRoutes, CommandRoutes, QueryServer, RefusalReason, Rejection,
        },
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Debug, thiserror::Error)]
    #[error("private quota detail")]
    struct QuotaError;
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let releases = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));
    commands
        .handle_with_admission(
            "c",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let handler_calls = handler_calls.clone();
                move |_, _, _, _, _| {
                    handler_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            {
                let releases = releases.clone();
                move |_, _, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::failed(
                            QuotaError,
                            Some(Box::new(move || {
                                releases.fetch_add(1, Ordering::SeqCst);
                            })),
                        )
                    }
                }
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "h",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let handler_calls = handler_calls.clone();
                move |_, _, _, _| {
                    let handler_calls = handler_calls.clone();
                    async move {
                        handler_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let releases = releases.clone();
                move |_, _, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::failed(
                            QuotaError,
                            Some(Box::new(move || {
                                releases.fetch_add(1, Ordering::SeqCst);
                            })),
                        )
                    }
                }
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 2, commands, None).unwrap();
    server.serve_channels(channels).unwrap();
    server
        .handle_with_admission(
            "q",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let handler_calls = handler_calls.clone();
                move |_, _| {
                    let handler_calls = handler_calls.clone();
                    async move {
                        handler_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Vec::new())
                    }
                }
            },
            {
                let releases = releases.clone();
                move |_, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::failed(
                            QuotaError,
                            Some(Box::new(move || {
                                releases.fetch_add(1, Ordering::SeqCst);
                            })),
                        )
                    }
                }
            },
        )
        .unwrap();
    server
        .handle_with_admission(
            "bad",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { panic!("refused handler ran") },
            {
                let releases = releases.clone();
                move |_, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::rejected(
                            Rejection {
                                code: "BAD".into(),
                                message: "private rejection".into(),
                            },
                            Some(Box::new(move || {
                                releases.fetch_add(1, Ordering::SeqCst);
                            })),
                        )
                    }
                }
            },
        )
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |_, name, code, reason| {
                observed
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    let _accepted = accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let query = client.query("q", b"payload").await;
        assert!(matches!(query, Err(Error::Failure(f)) if f.code == "internal" && !f.message.contains("private quota detail")));
        let command = client.command([1; 16], "c", b"payload").await;
        assert!(matches!(command, Err(Error::Failure(f)) if f.code == "internal" && !f.message.contains("private quota detail")));
        let channel = client.open_channel("h", b"payload").await;
        assert!(matches!(channel, Err(Error::Failure(f)) if f.code == "internal" && !f.message.contains("private quota detail")));
        let bad = client.query("bad", b"payload").await;
        assert!(matches!(bad, Err(Error::Failure(f)) if f.code == "internal" && !f.message.contains("private rejection")));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
    assert_eq!(releases.load(Ordering::SeqCst), 4);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
    {
        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), 4);
        for ((name, code, reason), expected) in observed.iter().zip(["q", "c", "h"]) {
            assert_eq!(name, expected);
            assert_eq!(code, "internal");
            let RefusalReason::Admission(error) = reason else {
                panic!("missing admission cause")
            };
            assert!(error.is::<QuotaError>());
        }
        let (name, code, reason) = &observed[3];
        assert_eq!((name.as_str(), code.as_str()), ("bad", "internal"));
        let RefusalReason::Admission(error) = reason else {
            panic!("missing invalid rejection cause")
        };
        assert_eq!(error.downcast_ref::<Rejection>().unwrap().code, "BAD");
    }
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn reauthorization_withholds_application_forbidden_and_preserves_admission() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer, RefusalReason, Rejection},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    #[derive(Debug, thiserror::Error)]
    #[error("policy revoked")]
    struct Revoked;
    let limits = Limits::default();
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new_with_reason(limits, Duration::from_secs(1), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move {
                    if allowed.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        Err(Revoked)
                    }
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    server
        .handle_with_admission(
            "leak",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let entered = entered.clone();
                let finish = finish.clone();
                move |_, _| {
                    let entered = entered.clone();
                    let finish = finish.clone();
                    async move {
                        entered.notify_one();
                        finish.notified().await;
                        Err(Rejection {
                            code: "forbidden".into(),
                            message: "private handler detail".into(),
                        })
                    }
                }
            },
            {
                let released = released.clone();
                let releases = releases.clone();
                move |_, _, _| {
                    let released = released.clone();
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let observed = observed.clone();
            move |_, name, code, reason| {
                observed
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    let _accepted = accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let query = client.query("leak", b""); tokio::pin!(query);
        tokio::select! { _ = entered.notified() => {}, result = &mut query => panic!("query ended early: {result:?}") }
        allowed.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        assert_eq!(releases.load(Ordering::SeqCst), 0);
        finish.notify_one();
        let Err(Error::Failure(failure)) = query.await else { panic!("expected authorization failure") };
        assert_eq!(failure.code, "forbidden");
        assert!(!failure.message.contains("private handler detail"));
        tokio::time::timeout(Duration::from_secs(1), released.notified()).await.unwrap();
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        let observed = observed.lock().unwrap();
        assert_eq!(observed.len(), 1);
        assert_eq!((&*observed[0].0, &*observed[0].1), ("leak", "forbidden"));
        let RefusalReason::Authorization(reason) = &observed[0].2 else { panic!("missing policy cause") };
        assert!(reason.reason().is_some_and(|reason| reason.is::<Revoked>()));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn compressed_channel_deadline_reports_blocked_write_and_releases_admission() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits {
        max_channel_message: 2 << 20,
        ..Default::default()
    };
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let released = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    routes
        .handle_with_admission(
            "large",
            Access::MEMBERS,
            RequestOptions {
                compressed: true,
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            |_, _, _, channel| async move {
                let mut seed = 1u64;
                let mut bytes = Vec::with_capacity((1 << 20) + (80 << 10));
                for _ in 0..bytes.capacity() {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    bytes.push(seed as u8);
                }
                channel
                    .send(&bytes)
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)
            },
            {
                let released = released.clone();
                let releases = releases.clone();
                move |_, _, _, _| {
                    let released = released.clone();
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, name, code, _| {
                refused
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned()))
            }
        })
        .unwrap();
    let (client, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _accepted = accept.unwrap();
    let stream = conn.open_extension_stream(16, true).await.unwrap();
    let request = state::Envelope {
        version: 1,
        body: Some(Body::OpenChannel(state::OpenChannel {
            name: "large".into(),
            payload: Vec::new().into(),
        })),
    };
    let started = std::time::Instant::now();
    async_wire::write(&stream, &request, 4096).await.unwrap();
    let (opened, _) = async_wire::read(
        &stream,
        4096,
        wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        },
    )
    .await
    .unwrap();
    assert!(matches!(opened.body, Some(Body::ChannelOpened(_))));
    tokio::time::timeout(Duration::from_secs(4), released.notified())
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(850));
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    tokio::time::timeout(Duration::from_secs(1), async {
        while refused.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        refused.lock().unwrap().as_slice(),
        &[("large".to_owned(), "timeout".to_owned())]
    );
    tokio::time::timeout(Duration::from_secs(2), stream.ended())
        .await
        .unwrap();
    client.close();
    owner.close();
}

#[tokio::test]
async fn reauthorization_interrupts_blocked_channel_write_and_reports_reason() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer, RefusalReason},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    #[derive(Debug, thiserror::Error)]
    #[error("channel policy revoked")]
    struct Revoked;
    let limits = Limits {
        max_channel_message: 2 << 20,
        ..Default::default()
    };
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new_with_reason(limits, Duration::from_secs(1), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move {
                    if allowed.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        Err(Revoked)
                    }
                }
            }
        })
        .unwrap(),
    );
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    routes
        .handle_with_admission(
            "large",
            Access::MEMBERS,
            RequestOptions {
                compressed: true,
                deadline: Some(Duration::from_secs(5)),
                ..Default::default()
            },
            {
                let entered = entered.clone();
                move |_, _, _, channel| {
                    let entered = entered.clone();
                    async move {
                        let mut seed = 1u64;
                        let mut bytes = Vec::with_capacity((1 << 20) + (80 << 10));
                        for _ in 0..bytes.capacity() {
                            seed ^= seed << 13;
                            seed ^= seed >> 7;
                            seed ^= seed << 17;
                            bytes.push(seed as u8);
                        }
                        entered.notify_one();
                        channel
                            .send(&bytes)
                            .await
                            .map_err(|_| ChannelHandlerError::Internal)
                    }
                }
            },
            {
                let released = released.clone();
                let releases = releases.clone();
                move |_, _, _, _| {
                    let released = released.clone();
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                            released.notify_one();
                        })))
                    }
                }
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_channels(routes).unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, name, code, reason| {
                refused
                    .lock()
                    .unwrap()
                    .push((name.to_owned(), code.to_owned(), reason.clone()))
            }
        })
        .unwrap();
    let (client, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let _accepted = accept.unwrap();
    let stream = conn.open_extension_stream(16, true).await.unwrap();
    let request = state::Envelope {
        version: 1,
        body: Some(Body::OpenChannel(state::OpenChannel {
            name: "large".into(),
            payload: Vec::new().into(),
        })),
    };
    async_wire::write(&stream, &request, 4096).await.unwrap();
    let (opened, _) = async_wire::read(
        &stream,
        4096,
        wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        },
    )
    .await
    .unwrap();
    assert!(matches!(opened.body, Some(Body::ChannelOpened(_))));
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    allowed.store(false, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), server.reauthorize())
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), released.notified())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while refused.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    let refused = refused.lock().unwrap();
    assert_eq!(refused.len(), 1);
    assert_eq!((&*refused[0].0, &*refused[0].1), ("large", "forbidden"));
    let RefusalReason::Authorization(reason) = &refused[0].2 else {
        panic!("missing authorization cause")
    };
    assert!(reason.reason().is_some_and(|error| error.is::<Revoked>()));
    drop(refused);
    client.close();
    owner.close();
}

#[tokio::test]
async fn blob_sink_work_obeys_idle_deadline_before_commit() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Sink {
        cooperate: bool,
        commits: Arc<AtomicUsize>,
        aborts: Arc<AtomicUsize>,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Self {
                cooperate: self.cooperate,
                commits: self.commits.clone(),
                aborts: self.aborts.clone(),
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(
            &mut self,
            context: QueryContext,
            _: u64,
            _: &[u8],
        ) -> Result<(), BlobError> {
            if self.cooperate {
                while !context.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(BlobError::Internal)
            } else {
                std::thread::sleep(Duration::from_millis(1200));
                Ok(())
            }
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let timeouts = Timeouts {
        blob_idle: Duration::from_secs(1),
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, timeouts, 2).unwrap();
    let commits = Arc::new(AtomicUsize::new(0));
    let aborts = Arc::new(AtomicUsize::new(0));
    for (prefix, cooperate) in [("cooperative/", true), ("ignoring/", false)] {
        routes
            .sink(
                prefix,
                Access::MEMBERS,
                Arc::new(Sink {
                    cooperate,
                    commits: commits.clone(),
                    aborts: aborts.clone(),
                }),
            )
            .unwrap();
    }
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    for prefix in ["cooperative/", "ignoring/"] {
        let mut input = std::io::Cursor::new(vec![7; 1024]);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.write_blob(prefix, &mut input, 1024),
        )
        .await
        .unwrap();
        assert!(
            matches!(result, Err(Error::Failure(ref failure)) if failure.code == "timeout"),
            "{prefix}: {result:?}"
        );
    }
    tokio::time::timeout(Duration::from_secs(2), async {
        while aborts.load(Ordering::SeqCst) != 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(commits.load(Ordering::SeqCst), 0);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn blob_resume_at_zero_refuses_a_changed_source() {
    use keywire::{
        network::Peer,
        state::{
            blob_client::BlobRead,
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        io,
        pin::Pin,
        sync::Mutex,
        task::{Context, Poll},
    };
    use tokio::io::AsyncWrite;

    struct Source(Arc<Mutex<Vec<u8>>>);
    struct Reader(Vec<u8>);
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            Ok(Some(Box::new(Reader(self.0.lock().unwrap().clone()))))
        }
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.0.as_slice(), self.size(), 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(blobtree::hash_blob(self.0.as_slice(), self.size(), 65_536)
                .unwrap()
                .1)
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
            let offset = offset as usize;
            let size = output.len().min(self.0.len().saturating_sub(offset));
            output[..size].copy_from_slice(&self.0[offset..offset + size]);
            Ok(size)
        }
    }
    struct RefuseWrite;
    impl AsyncWrite for RefuseWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::other("stopped")))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let timeouts = Timeouts::default();
    let data = Arc::new(Mutex::new(vec![42; 65_537]));
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    routes
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Source(data.clone())),
        )
        .unwrap();
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let first = client
        .read_blob("blob/x", &mut RefuseWrite, BlobRead::default())
        .await
        .unwrap_err();
    assert_eq!(first.info.next, 0);
    assert_ne!(first.info.digest, [0; 32]);
    data.lock().unwrap().push(1);
    let mut bytes = Vec::new();
    let resumed = client
        .read_blob(
            "blob/x",
            &mut bytes,
            BlobRead {
                from: first.info,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(*resumed.error, Error::Failure(ref failure) if failure.code == "changed"));
    assert!(bytes.is_empty());
    let mut bytes = Vec::new();
    let resumed = client
        .read_blob(
            "blob/x",
            &mut bytes,
            BlobRead {
                from: keywire::state::blob_client::BlobInfo {
                    next: 65_536,
                    ..first.info
                },
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(*resumed.error, Error::Failure(ref failure) if failure.code == "changed"));
    assert!(bytes.is_empty());
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn blob_reader_and_writer_slots_refuse_concurrent_attempts() {
    use keywire::{
        network::Peer,
        state::{
            blob_client::BlobRead,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSink, BlobSource, BlobUpload, QueryContext,
                QueryServer,
            },
        },
    };
    use std::sync::{
        Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    struct Gate {
        entered: AtomicUsize,
        open: Mutex<bool>,
        signal: Condvar,
    }
    impl Gate {
        fn wait(&self) {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let open = self.open.lock().unwrap();
            drop(
                self.signal
                    .wait_timeout_while(open, Duration::from_secs(5), |open| !*open)
                    .unwrap(),
            );
        }
        fn release(&self) {
            *self.open.lock().unwrap() = true;
            self.signal.notify_all();
        }
    }
    struct Blocked(Arc<Gate>);
    impl BlobSource for Blocked {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            self.0.wait();
            Ok(None)
        }
    }
    impl BlobSink for Blocked {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            self.0.wait();
            Err(BlobError::Internal)
        }
    }
    let gate = || {
        Arc::new(Gate {
            entered: AtomicUsize::new(0),
            open: Mutex::new(false),
            signal: Condvar::new(),
        })
    };
    let readers = gate();
    let writers = gate();
    let limits = Limits {
        chunk_size: 65_536,
        reading: 1,
        writing: 1,
        ..Default::default()
    };
    let timeouts = Timeouts::default();
    let routes = BlobRoutes::new(limits, timeouts, 2).unwrap();
    routes
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Blocked(readers.clone())),
        )
        .unwrap();
    routes
        .sink(
            "upload/",
            Access::MEMBERS,
            Arc::new(Blocked(writers.clone())),
        )
        .unwrap();
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Arc::new(
        Client::new(
            dial.unwrap(),
            Options {
                limits,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    accept.unwrap();
    let first_client = client.clone();
    let read = tokio::spawn(async move {
        first_client
            .read_blob("blob/x", &mut Vec::new(), BlobRead::default())
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while readers.entered.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let refused = client
        .read_blob("blob/y", &mut Vec::new(), BlobRead::default())
        .await
        .unwrap_err();
    assert!(matches!(*refused.error, Error::Failure(ref failure) if failure.code == "busy"));
    let first_client = client.clone();
    let write = tokio::spawn(async move {
        first_client
            .write_blob("upload/", &mut std::io::Cursor::new(vec![1]), 1)
            .await
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while writers.entered.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let refused = client
        .write_blob("upload/", &mut std::io::Cursor::new(vec![2]), 1)
        .await
        .unwrap_err();
    assert!(matches!(refused, Error::Failure(ref failure) if failure.code == "busy"));
    readers.release();
    writers.release();
    let first_read = tokio::time::timeout(Duration::from_secs(3), read)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(*first_read.error, Error::Failure(ref failure) if failure.code == "not_found")
    );
    let first_write = tokio::time::timeout(Duration::from_secs(3), write)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(first_write, Error::Failure(ref failure) if failure.code == "internal"));
    assert_eq!(readers.entered.load(Ordering::SeqCst), 1);
    assert_eq!(writers.entered.load(Ordering::SeqCst), 1);
    let read_again = client
        .read_blob("blob/z", &mut Vec::new(), BlobRead::default())
        .await
        .unwrap_err();
    assert!(
        matches!(*read_again.error, Error::Failure(ref failure) if failure.code == "not_found")
    );
    let write_again = client
        .write_blob("upload/", &mut std::io::Cursor::new(vec![3]), 1)
        .await
        .unwrap_err();
    assert!(matches!(write_again, Error::Failure(ref failure) if failure.code == "internal"));
    assert_eq!(readers.entered.load(Ordering::SeqCst), 2);
    assert_eq!(writers.entered.load(Ordering::SeqCst), 2);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn reauthorization_aborts_an_active_blob_upload() {
    reauthorization_blob_upload_case(false).await;
    reauthorization_blob_upload_case(true).await;
}

async fn reauthorization_blob_upload_case(keep_authorized: bool) {
    use keywire::{
        network::Peer,
        state::{
            authorization::Authorizer,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct Sink {
        entered: Arc<tokio::sync::Notify>,
        aborted: Arc<AtomicUsize>,
        committed: Arc<AtomicUsize>,
        release: Arc<AtomicBool>,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Sink {
                entered: self.entered.clone(),
                aborted: self.aborted.clone(),
                committed: self.committed.clone(),
                release: self.release.clone(),
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(
            &mut self,
            context: QueryContext,
            _: u64,
            _: &[u8],
        ) -> Result<(), BlobError> {
            self.entered.notify_one();
            while !context.is_cancelled() && !self.release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            if context.is_cancelled() {
                Err(BlobError::Internal)
            } else {
                Ok(())
            }
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            self.committed.fetch_add(1, Ordering::SeqCst);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborted.fetch_add(1, Ordering::SeqCst);
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let timeouts = Timeouts::default();
    let allow = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let finish_check = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            let checks = checks.clone();
            let checking = checking.clone();
            let finish_check = finish_check.clone();
            move |_, _| {
                let allow = allow.clone();
                let checks = checks.clone();
                let checking = checking.clone();
                let finish_check = finish_check.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        finish_check.notified().await;
                    }
                    allow.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_authorizer(16, limits, timeouts, 1, authorizer).unwrap();
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let aborted = Arc::new(AtomicUsize::new(0));
    let committed = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(AtomicBool::new(false));
    routes
        .sink(
            "upload/",
            Access::MEMBERS,
            Arc::new(Sink {
                entered: entered.clone(),
                aborted: aborted.clone(),
                committed: committed.clone(),
                release: release.clone(),
            }),
        )
        .unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut source = std::io::Cursor::new(vec![7; 1024]);
        let request = client.write_blob("upload/", &mut source, 1024);
        tokio::pin!(request);
        tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("upload ended early: {result:?}") }
        allow.store(keep_authorized, Ordering::SeqCst);
        let recheck = server.reauthorize();
        tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        if keep_authorized {
            release.store(true, Ordering::SeqCst);
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut request).await.is_err());
            assert_eq!(committed.load(Ordering::SeqCst), 0);
            finish_check.notify_one();
            recheck.await.unwrap();
            assert_eq!(request.await.unwrap(), "stored");
            assert_eq!(committed.load(Ordering::SeqCst), 1);
            assert_eq!(aborted.load(Ordering::SeqCst), 0);
        } else {
            finish_check.notify_one();
            recheck.await.unwrap();
            assert!(matches!(request.await, Err(Error::Failure(ref failure)) if failure.code == "forbidden"));
            while aborted.load(Ordering::SeqCst) == 0 { tokio::time::sleep(Duration::from_millis(5)).await; }
            assert_eq!(aborted.load(Ordering::SeqCst), 1);
            assert_eq!(committed.load(Ordering::SeqCst), 0);
        }
    }).await.unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn fully_resumed_blob_hashes_with_a_small_buffer() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        io,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
    const SIZE: usize = 1024 * 1024 + 1;
    struct Tracked {
        cursor: std::io::Cursor<Vec<u8>>,
        largest: Arc<AtomicUsize>,
    }
    impl AsyncRead for Tracked {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.largest.fetch_max(buffer.remaining(), Ordering::SeqCst);
            Pin::new(&mut self.cursor).poll_read(context, buffer)
        }
    }
    impl AsyncSeek for Tracked {
        fn start_seek(mut self: Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
            Pin::new(&mut self.cursor).start_seek(position)
        }
        fn poll_complete(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<u64>> {
            Pin::new(&mut self.cursor).poll_complete(context)
        }
    }
    struct Held;
    impl BlobSink for Held {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            size: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            assert_eq!(size, SIZE as u64);
            Ok(Box::new(Held))
        }
    }
    impl BlobUpload for Held {
        fn held(&self) -> u64 {
            SIZE as u64
        }
        fn write_chunk(&mut self, _: QueryContext, _: u64, _: &[u8]) -> Result<(), BlobError> {
            panic!("a fully resumed upload must not send chunks")
        }
        fn commit(&mut self, _: QueryContext, hashes: &[[u8; 32]]) -> Result<String, BlobError> {
            assert_eq!(hashes.len(), 2);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {}
    }
    let limits = Limits::default();
    let timeouts = Timeouts::default();
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    routes
        .sink("upload/", Access::MEMBERS, Arc::new(Held))
        .unwrap();
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let largest = Arc::new(AtomicUsize::new(0));
    let mut source = Tracked {
        cursor: std::io::Cursor::new(vec![3; SIZE]),
        largest: largest.clone(),
    };
    assert_eq!(
        client
            .write_blob("upload/", &mut source, SIZE as u64)
            .await
            .unwrap(),
        "stored"
    );
    assert_eq!(largest.load(Ordering::SeqCst), 65_536);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn reauthorization_stops_a_blob_read_between_chunks() {
    reauthorization_blob_read_case(false).await;
    reauthorization_blob_read_case(true).await;
}

async fn reauthorization_blob_read_case(keep_authorized: bool) {
    use keywire::{
        network::Peer,
        state::{
            authorization::Authorizer,
            blob_client::BlobRead,
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        io,
        sync::{
            Condvar, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
    };
    struct Gate {
        entered: tokio::sync::Notify,
        released: Mutex<bool>,
        release: Condvar,
    }
    struct Source {
        gate: Arc<Gate>,
        closed: Arc<AtomicUsize>,
    }
    struct Reader {
        gate: Arc<Gate>,
        closed: Arc<AtomicUsize>,
        bytes: Vec<u8>,
    }
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            Ok(Some(Box::new(Reader {
                gate: self.gate.clone(),
                closed: self.closed.clone(),
                bytes: vec![19; 3 * 65_536],
            })))
        }
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            self.bytes.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.bytes.as_slice(), self.size(), 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(
                blobtree::hash_blob(self.bytes.as_slice(), self.size(), 65_536)
                    .unwrap()
                    .1,
            )
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
            if offset >= 65_536 {
                self.gate.entered.notify_one();
                let released = self.gate.released.lock().unwrap();
                drop(
                    self.gate
                        .release
                        .wait_timeout_while(released, Duration::from_secs(5), |released| !*released)
                        .unwrap(),
                );
            }
            let offset = offset as usize;
            let n = output.len().min(self.bytes.len().saturating_sub(offset));
            output[..n].copy_from_slice(&self.bytes[offset..offset + n]);
            Ok(n)
        }
        fn close(&mut self) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let timeouts = Timeouts::default();
    let allow = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let finish_check = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            let checks = checks.clone();
            let checking = checking.clone();
            let finish_check = finish_check.clone();
            move |_, _| {
                let allow = allow.clone();
                let checks = checks.clone();
                let checking = checking.clone();
                let finish_check = finish_check.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        finish_check.notified().await;
                    }
                    allow.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_authorizer(16, limits, timeouts, 1, authorizer).unwrap();
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    let gate = Arc::new(Gate {
        entered: tokio::sync::Notify::new(),
        released: Mutex::new(false),
        release: Condvar::new(),
    });
    let closed = Arc::new(AtomicUsize::new(0));
    routes
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                gate: gate.clone(),
                closed: closed.clone(),
            }),
        )
        .unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut bytes = Vec::new();
        let outcome = {
            let read = client.read_blob("blob/x", &mut bytes, BlobRead::default());
            tokio::pin!(read);
            tokio::select! { _ = gate.entered.notified() => {}, result = &mut read => panic!("read ended early: {result:?}") }
            allow.store(keep_authorized, Ordering::SeqCst);
            let recheck = server.reauthorize();
            tokio::pin!(recheck);
            tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
            if keep_authorized {
                *gate.released.lock().unwrap() = true;
                gate.release.notify_all();
                assert!(tokio::time::timeout(Duration::from_millis(50), &mut read).await.is_err());
                finish_check.notify_one();
                recheck.await.unwrap();
            } else {
                finish_check.notify_one();
                recheck.await.unwrap();
                *gate.released.lock().unwrap() = true;
                gate.release.notify_all();
            }
            read.await
        };
        if keep_authorized {
            assert_eq!(outcome.unwrap().next, 3 * 65_536);
            assert_eq!(bytes, vec![19; 3 * 65_536]);
        } else {
            let err = outcome.unwrap_err();
            assert!(matches!(*err.error, Error::Failure(ref failure) if failure.code == "forbidden"));
            assert!(err.info.next <= 65_536);
        }
        while closed.load(Ordering::SeqCst) == 0 { tokio::time::sleep(Duration::from_millis(5)).await; }
        assert_eq!(closed.load(Ordering::SeqCst), 1);
    }).await.unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn log_history_reads_only_a_bounded_multiple_of_delivered_entries() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Source(Arc<AtomicUsize>);
    impl LogSource for Source {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            from: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(LogPage {
                epoch: [7; 16],
                start: 0,
                head: 1000,
                entries: if from < 1000 {
                    vec![vec![42; 16 * 1024]]
                } else {
                    vec![]
                },
            })
        }
    }
    let limits = Limits::default();
    let routes = LogRoutes::new(limits, 1).unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    routes
        .register(
            "big",
            Access::MEMBERS,
            false,
            Arc::new(Source(reads.clone())),
        )
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let page = tokio::time::timeout(
        Duration::from_secs(30),
        client.read_log("big", [7; 16], 1000, 1000, 1000 * 16 * 1024),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(page.offset, 0);
    assert_eq!(page.entries.len(), 1000);
    assert!(
        page.entries
            .iter()
            .all(|entry| entry.len() == 16 * 1024 && entry.iter().all(|&byte| byte == 42))
    );
    assert!(reads.load(Ordering::SeqCst) <= 3000);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn log_source_refusals_are_checked_for_tail_and_history() {
    use keywire::{
        network::Peer,
        state::{
            client::LogFrom,
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
        },
    };
    struct Refusing;
    impl LogSource for Refusing {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            name: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            Err(LogError::Rejected {
                code: if name == "valid" {
                    "denied"
                } else {
                    "bad code"
                }
                .into(),
                message: "source refused".into(),
            })
        }
    }
    let limits = Limits::default();
    let routes = LogRoutes::new(limits, 1).unwrap();
    routes
        .register("", Access::MEMBERS, false, Arc::new(Refusing))
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    for (name, expected) in [("valid", "denied"), ("invalid", "internal")] {
        let mut subscription = client
            .subscribe_log(name, LogFrom::default())
            .await
            .unwrap();
        assert!(
            matches!(subscription.next().await, Err(Error::Failure(ref failure)) if failure.code == expected)
        );
        assert!(
            matches!(client.read_log(name, [7; 16], 1, 1, 1024).await, Err(Error::Failure(ref failure)) if failure.code == expected)
        );
    }
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn admission_rejection_after_revocation_never_reaches_peer() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer, Rejection},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    async fn admit(
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        releases: Arc<AtomicUsize>,
    ) -> Admission {
        entered.notify_one();
        release.notified().await;
        Admission::rejected(
            Rejection {
                code: "private".into(),
                message: "private reason".into(),
            },
            Some(Box::new(move || {
                releases.fetch_add(1, Ordering::SeqCst);
            })),
        )
    }
    let limits = Limits::default();
    let allow = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            move |_, _| {
                let allow = allow.clone();
                async move { allow.load(Ordering::SeqCst) }
            }
        })
        .unwrap(),
    );
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let calls = calls.clone();
                move |_, _, _, _, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            {
                let (entered, release, releases) =
                    (entered.clone(), release.clone(), releases.clone());
                move |_, _, _, _| admit(entered.clone(), release.clone(), releases.clone())
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let calls = calls.clone();
                move |_, _, _, _| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let (entered, release, releases) =
                    (entered.clone(), release.clone(), releases.clone());
                move |_, _, _, _| admit(entered.clone(), release.clone(), releases.clone())
            },
        )
        .unwrap();
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        commands,
        Some(authorizer),
    )
    .unwrap();
    server.serve_channels(channels).unwrap();
    server
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let calls = calls.clone();
                move |_, _| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(Vec::new())
                    }
                }
            },
            {
                let (entered, release, releases) =
                    (entered.clone(), release.clone(), releases.clone());
                move |_, _, _| admit(entered.clone(), release.clone(), releases.clone())
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        for kind in 0..3 {
            allow.store(true, Ordering::SeqCst);
            server.reauthorize().await.unwrap();
            let request = async {
                match kind {
                    0 => client.query("r", b"payload").await.map(|_| ()),
                    1 => client.command([1; 16], "r", b"payload").await.map(|_| ()),
                    _ => client.open_channel("r", b"payload").await.map(|_| ()),
                }
            };
            tokio::pin!(request);
            tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("request ended before admission: {result:?}") }
            allow.store(false, Ordering::SeqCst);
            server.reauthorize().await.unwrap();
            release.notify_one();
            assert!(matches!(request.await, Err(Error::Failure(ref failure)) if failure.code == "forbidden" && !failure.message.contains("private")));
            while releases.load(Ordering::SeqCst) < kind + 1 { tokio::task::yield_now().await; }
        }
    }).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(releases.load(Ordering::SeqCst), 3);
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn admission_quota_remains_bounded_under_concurrent_queries() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer, Rejection},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    const CAP: usize = 4096;
    const PAYLOAD: usize = 512;
    let limits = Limits {
        querying: 32,
        ..Default::default()
    };
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    let held = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let denied = Arc::new(AtomicUsize::new(0));
    server
        .handle_with_admission(
            "quota",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                Ok(Vec::new())
            },
            {
                let (held, peak, denied) = (held.clone(), peak.clone(), denied.clone());
                move |_, _, size| {
                    let (held, peak, denied) = (held.clone(), peak.clone(), denied.clone());
                    async move {
                        let mut current = held.load(Ordering::SeqCst);
                        let acquired = loop {
                            let Some(next) = current.checked_add(size).filter(|&next| next <= CAP)
                            else {
                                break Err(());
                            };
                            match held.compare_exchange_weak(
                                current,
                                next,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            ) {
                                Ok(previous) => break Ok(previous),
                                Err(observed) => current = observed,
                            }
                        };
                        match acquired {
                            Ok(previous) => {
                                peak.fetch_max(previous + size, Ordering::SeqCst);
                                Admission::accepted(Some(Box::new(move || {
                                    held.fetch_sub(size, Ordering::SeqCst);
                                })))
                            }
                            Err(_) => {
                                denied.fetch_add(1, Ordering::SeqCst);
                                Admission::rejected(
                                    Rejection {
                                        code: "busy".into(),
                                        message: "quota full".into(),
                                    },
                                    None,
                                )
                            }
                        }
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Arc::new(
        Client::new(
            dial.unwrap(),
            Options {
                limits,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let client = client.clone();
            tasks.spawn(async move { client.query("quota", &[7; PAYLOAD]).await });
        }
        let mut completed = 0;
        while let Some(result) = tasks.join_next().await {
            match result.unwrap() {
                Ok(_) => completed += 1,
                Err(Error::Failure(failure)) if failure.code == "busy" => {}
                other => panic!("unexpected quota result: {other:?}"),
            }
        }
        assert!(completed > 0);
        assert!(denied.load(Ordering::SeqCst) > 0);
        assert!(peak.load(Ordering::SeqCst) <= CAP);
        while held.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn admission_releases_after_query_and_channel_handler_panics() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let releases = Arc::new(AtomicUsize::new(0));
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    routes
        .handle_with_admission(
            "panic",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _| async { panic!("test handler failed") },
            {
                let releases = releases.clone();
                move |_, _, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    server
        .handle_with_admission(
            "panic",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { panic!("test handler failed") },
            {
                let releases = releases.clone();
                move |_, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        assert!(client.query("panic", b"x").await.is_err());
        let channel = client.open_channel("panic", b"x").await.unwrap();
        assert!(channel.recv().await.is_err());
        while releases.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        assert_eq!(releases.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn cancelled_reauthorization_keeps_subscription_invalidated() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let checks = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let checks = checks.clone();
            let entered = entered.clone();
            let release = release.clone();
            move |_, _| {
                let checks = checks.clone();
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        entered.notify_one();
                        release.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut subscription = client.subscribe("items", None).await.unwrap();
        assert!(subscription.next().await.unwrap().synced);
        assert!(tokio::time::timeout(Duration::from_millis(30), server.reauthorize()).await.is_err());
        entered.notified().await;
        state.update(|tx| tx.put("items", "a", b"one")).unwrap();
        let next = subscription.next();
        tokio::pin!(next);
        tokio::select! {
            result = &mut next => panic!("subscription advanced during a pending check: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        release.notify_one();
        let batch = next.await.unwrap();
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].id, "a");
        assert_eq!(batch.rows[0].data, b"one");
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn newer_reauthorization_discards_an_older_check_result() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let allow = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allow = allow.clone();
            let checks = checks.clone();
            let entered = entered.clone();
            let release = release.clone();
            move |_, _| {
                let allow = allow.clone();
                let checks = checks.clone();
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    let result = allow.load(Ordering::SeqCst);
                    if checks.fetch_add(1, Ordering::SeqCst) == 1 {
                        entered.notify_one();
                        release.notified().await;
                    }
                    result
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut subscription = client.subscribe("items", None).await.unwrap();
        assert!(subscription.next().await.unwrap().synced);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), server.reauthorize())
                .await
                .is_err()
        );
        entered.notified().await;
        state.update(|tx| tx.put("items", "a", b"private")).unwrap();
        allow.store(false, Ordering::SeqCst);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), server.reauthorize())
                .await
                .is_err()
        );
        release.notify_one();
        assert!(
            matches!(subscription.next().await, Err(Error::Failure(f)) if f.code == "forbidden")
        );
        assert!(checks.load(Ordering::SeqCst) >= 3);
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn info_and_unknown_commands_work_without_registered_command_routes() {
    use keywire::state::{config::Timeouts, limits::Limits, query_server::QueryServer};

    let limits = Limits::default();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let first = client.info().await.unwrap();
        let second = client.info().await.unwrap();
        assert_eq!(first.version, 1);
        assert_eq!(first.outcome_epoch, second.outcome_epoch);
        assert_ne!(first.outcome_epoch, [0; 16]);
        assert_eq!(first.limits.max_outcomes, limits.with_defaults().unwrap().max_outcomes);
        assert!(matches!(client.command([1; 16], "missing", b"").await, Err(Error::Rejected(r)) if r.code == "unknown_command"));
        assert!(matches!(client.outcome([1; 16]).await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut rows = client.subscribe("missing", None).await.unwrap();
        assert!(matches!(rows.next().await, Err(Error::Failure(f)) if f.code == "not_found"));
        let mut log = client.subscribe_log("missing", Default::default()).await.unwrap();
        assert!(matches!(log.next().await, Err(Error::Failure(f)) if f.code == "not_found"));
        assert!(matches!(client.open_channel("missing", b"").await, Err(Error::Failure(f)) if f.code == "not_found"));
        let blob = client.read_blob("missing", &mut Vec::new(), Default::default()).await.unwrap_err();
        assert!(matches!(*blob.error, Error::Failure(f) if f.code == "not_found"));
        assert!(matches!(client.write_blob("missing", &mut std::io::Cursor::new(b"x"), 1).await, Err(Error::Failure(f)) if f.code == "not_found"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn info_advertises_the_frame_bound_including_shared_collections() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::Timeouts,
        limits::{Limits, SharedLimits, frame_bound},
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore, OutcomeMeta, Store},
    };
    let limits = Limits {
        max_name: 16,
        max_value: 1,
        max_payload: 1,
        page_entries: 1,
        page_bytes: 1024,
        max_query_args: 1,
        max_query_result: 1,
        max_channel_message: 1,
        ..Default::default()
    };
    let declarations = Declarations::new(vec![Collection::shared("shared")], limits, 1).unwrap();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    store
        .update(&mut |tx| {
            tx.set_outcome_meta(OutcomeMeta {
                epoch: [4; 16],
                store_epoch: state.epoch(),
                clock: 0,
                age_ms: limits.with_defaults().unwrap().outcome_age.as_millis() as u64,
            })
        })
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let info = client.info().await.unwrap();
        let without_shared = frame_bound(limits, &[]).unwrap();
        let with_shared = frame_bound(limits, &[SharedLimits::default()]).unwrap();
        assert!(with_shared > without_shared);
        assert_eq!(info.frame_bound, with_shared as u64);
        assert_eq!(info.outcome_epoch, [4; 16]);
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_subscription_marks_only_head_synced_and_applies_tail_to_resume() {
    use keywire::state::{
        client::LogFrom,
        config::{Access, Timeouts},
        limits::Limits,
        logs::{MemLogs, MemLogsLimits},
        query_server::{LogRoutes, QueryServer},
    };
    let limits = Limits {
        page_entries: 4,
        ..Default::default()
    };
    let routes = LogRoutes::new(limits, 1).unwrap();
    let weak = Arc::downgrade(&routes);
    let logs = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 2,
                entries: 32,
                bytes: 1024,
                name_bytes: 32,
            },
            move |name| {
                if let Some(routes) = weak.upgrade() {
                    routes.notify(name);
                }
            },
        )
        .unwrap(),
    );
    routes
        .register("", Access::MEMBERS, false, logs.clone())
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(
        conn.clone(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut empty = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        let first = empty.next().await.unwrap();
        assert!(first.reset && first.synced && first.entries.is_empty());
        for n in 0..10u8 {
            logs.append("events", &[&[n]]).unwrap();
        }
        let mut all = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        let mut epoch = [0; 16];
        for (offset, size, synced) in [(0, 4, false), (4, 4, false), (8, 2, true)] {
            let batch = all.next().await.unwrap();
            assert_eq!(
                (batch.offset, batch.entries.len(), batch.synced),
                (offset, size, synced)
            );
            epoch = batch.epoch;
        }
        for (before, limit, offset, expected) in [
            (7, 3, 4, vec![vec![4], vec![5], vec![6]]),
            (2, 4, 0, vec![vec![0], vec![1]]),
            (0, 4, 0, Vec::new()),
        ] {
            let page = client
                .read_log("events", epoch, before, limit, 1024)
                .await
                .unwrap();
            assert!(!page.reset);
            assert_eq!(page.offset, offset);
            assert_eq!(page.entries, expected);
        }
        let page = client.read_log("events", epoch, 10, 4, 1024).await.unwrap();
        assert_eq!(page.offset, 6);
        assert_eq!(page.entries, vec![vec![6], vec![7], vec![8], vec![9]]);
        for limit in [0, 5] {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let req = state::Envelope {
                version: 1,
                body: Some(Body::ReadLog(state::ReadLog {
                    log: "events".into(),
                    epoch: epoch.to_vec().into(),
                    before: 10,
                    limit,
                })),
            };
            async_wire::write(&stream, &req, 4096).await.unwrap();
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(error) = error else {
                panic!("unexpected stream error")
            };
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                Some(&keywire::mux::ResetError {
                    code: 0,
                    remote: true
                })
            );
        }
        let mut at_head = client
            .subscribe_log(
                "events",
                LogFrom {
                    epoch: Some(epoch),
                    offset: 10,
                    tail: 0,
                },
            )
            .await
            .unwrap();
        let batch = at_head.next().await.unwrap();
        assert!(!batch.reset && batch.synced && batch.entries.is_empty());
        assert_eq!(batch.offset, 10);
        let mut far = client
            .subscribe_log(
                "events",
                LogFrom {
                    epoch: Some(epoch),
                    offset: 1,
                    tail: 5,
                },
            )
            .await
            .unwrap();
        let first = far.next().await.unwrap();
        assert!(first.reset && !first.synced);
        assert_eq!((first.offset, first.entries.len()), (5, 4));
        let last = far.next().await.unwrap();
        assert!(last.synced && !last.reset);
        assert_eq!((last.offset, last.entries.len()), (9, 1));
        let mut near = client
            .subscribe_log(
                "events",
                LogFrom {
                    epoch: Some(epoch),
                    offset: 6,
                    tail: 5,
                },
            )
            .await
            .unwrap();
        let batch = near.next().await.unwrap();
        assert!(!batch.reset && batch.synced);
        assert_eq!((batch.offset, batch.entries.len()), (6, 4));
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn log_subscription_resets_when_source_rewrites_its_epoch() {
    use keywire::{
        network::Peer,
        state::{
            client::LogFrom,
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
        },
    };
    struct Rewritten(std::sync::Mutex<(u8, Vec<Vec<u8>>)>);
    impl LogSource for Rewritten {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            from: u64,
            limit: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            let source = self.0.lock().map_err(|_| LogError::Internal)?;
            Ok(LogPage {
                epoch: [source.0; 16],
                start: 0,
                head: source.1.len() as u64,
                entries: source
                    .1
                    .iter()
                    .skip(from as usize)
                    .take(limit)
                    .cloned()
                    .collect(),
            })
        }
    }
    let limits = Limits::default();
    let source = Arc::new(Rewritten(std::sync::Mutex::new((
        1,
        vec![b"a".to_vec(), b"b".to_vec()],
    ))));
    let routes = LogRoutes::new(limits, 1).unwrap();
    routes
        .register("events", Access::MEMBERS, false, source.clone())
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes.clone(), None)
            .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        let first = sub.next().await.unwrap();
        assert!(first.reset && first.synced);
        assert_eq!(first.epoch, [1; 16]);
        *source.0.lock().unwrap() = (2, vec![b"x".to_vec(), b"y".to_vec(), b"z".to_vec()]);
        routes.notify("events");
        let next = sub.next().await.unwrap();
        assert!(next.reset && next.synced);
        assert_eq!(next.epoch, [2; 16]);
        assert_eq!(next.offset, 0);
        assert_eq!(
            next.entries,
            vec![b"x".to_vec(), b"y".to_vec(), b"z".to_vec()]
        );
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn closing_state_ends_an_active_query_and_cancels_its_context() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::{Admission, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    server
        .handle_with_context(
            "pending",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let entered = entered.clone();
                let cancelled = cancelled.clone();
                let release = release.clone();
                move |mut context, _, _| {
                    let entered = entered.clone();
                    let cancelled = cancelled.clone();
                    let release = release.clone();
                    async move {
                        entered.notify_one();
                        context.cancelled().await;
                        cancelled.notify_one();
                        release.acquire().await.unwrap().forget();
                        Ok(Vec::new())
                    }
                }
            },
            |_, _, _, _| async { Admission::accepted(None) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let query = client.query("pending", b"");
        tokio::pin!(query);
        tokio::select! { _ = entered.notified() => {}, result = &mut query => panic!("query ended early: {result:?}") }
        let closing = tokio::spawn(async move { state.close_async().await });
        assert!(query.await.is_err());
        cancelled.notified().await;
        assert!(!closing.is_finished(), "close returned before the handler finished");
        release.add_permits(1);
        closing.await.unwrap().unwrap();
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn closing_state_resets_a_started_command_but_waits_for_commit() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore, Store},
    };
    let limits = Limits::default();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let state = Arc::new(
        OwnedState::open(
            store.clone(),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = Arc::new(Commands::open(state.clone()).unwrap());
    let routes = CommandRoutes::new(commands, Duration::ZERO, 1).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let cancelled = Arc::new(tokio::sync::Notify::new());
    let handler_cancelled = cancelled.clone();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    routes
        .handle(
            "write",
            Access::MEMBERS,
            RequestOptions::default(),
            move |context, _, _, payload, tx| {
                tx.put("items", "row", payload)?;
                entered_tx.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while !context.is_cancelled() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "command context was not cancelled"
                    );
                    std::thread::yield_now();
                }
                handler_cancelled.notify_one();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Ok(())
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    server.serve_collections(state.clone()).unwrap();
    server
        .handle(
            "probe",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { Ok(Vec::new()) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let command = client.command([9; 16], "write", b"value");
        tokio::pin!(command);
        tokio::select! {
            entered = tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5))) => entered.unwrap().unwrap(),
            result = &mut command => panic!("command ended early: {result:?}"),
        }
        let closing = tokio::task::spawn_blocking(move || state.close());
        loop {
            if client.query("probe", b"").await.is_err() { break; }
            tokio::task::yield_now().await;
        }
        cancelled.notified().await;
        assert!(matches!(command.await, Err(Error::OutcomeUnknown(_))));
        assert!(!closing.is_finished(), "close returned before the command committed");
        release_tx.send(()).unwrap();
        closing.await.unwrap().unwrap();
        assert_eq!(store.read_rows("items", 0, 10, 1024).unwrap().rows[0].data, b"value");
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn request_deadlines_reach_each_handler_and_query_timeout_takes_precedence() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        2,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 2).unwrap();
    let timeouts = Timeouts {
        query: Duration::from_secs(2),
        ..Default::default()
    };
    let server =
        QueryServer::new_with_commands(16, limits, timeouts, 3, commands.clone(), None).unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let (seen, received) = std::sync::mpsc::sync_channel(8);
    for (name, deadline) in [("bounded", Some(Duration::from_secs(1))), ("none", None)] {
        let options = RequestOptions {
            deadline,
            ..Default::default()
        };
        let sender = seen.clone();
        server
            .handle_with_context(
                name,
                Access::MEMBERS,
                options,
                move |context, _, _| {
                    let sender = sender.clone();
                    async move {
                        sender
                            .send(context.deadline().map(|due| {
                                due.saturating_duration_since(tokio::time::Instant::now())
                            }))
                            .unwrap();
                        Ok(Vec::new())
                    }
                },
                |_, _, _, _| async { Admission::accepted(None) },
            )
            .unwrap();
        let sender = seen.clone();
        channels
            .handle(name, Access::MEMBERS, options, move |context, _, _, _| {
                let sender = sender.clone();
                async move {
                    sender
                        .send(
                            context.deadline().map(|due| {
                                due.saturating_duration_since(tokio::time::Instant::now())
                            }),
                        )
                        .unwrap();
                    Ok(())
                }
            })
            .unwrap();
        let sender = seen.clone();
        commands
            .handle(
                name,
                Access::MEMBERS,
                options,
                move |context, _, _, _, _| {
                    sender
                        .send(
                            context.deadline().map(|due| {
                                due.saturating_duration_since(tokio::time::Instant::now())
                            }),
                        )
                        .unwrap();
                    Ok(())
                },
            )
            .unwrap();
    }
    let sender = seen.clone();
    server
        .handle_with_context(
            "long",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(5)),
                ..Default::default()
            },
            move |context, _, _| {
                let sender = sender.clone();
                async move {
                    sender
                        .send(
                            context.deadline().map(|due| {
                                due.saturating_duration_since(tokio::time::Instant::now())
                            }),
                        )
                        .unwrap();
                    Ok(Vec::new())
                }
            },
            |_, _, _, _| async { Admission::accepted(None) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), async {
        for (index, name) in ["bounded", "none"].into_iter().enumerate() {
            client.query(name, b"").await.unwrap();
            let due = received.try_recv().unwrap().unwrap();
            let expected = if index == 0 { 1 } else { 2 };
            assert!(
                due > Duration::from_millis(expected * 1000 - 500)
                    && due <= Duration::from_secs(expected)
            );
            let channel = client.open_channel(name, b"").await.unwrap();
            assert_eq!(channel.recv().await.unwrap(), None);
            let due = received.try_recv().unwrap();
            if index == 0 {
                assert!(due.unwrap() > Duration::from_millis(500));
            } else {
                assert!(due.is_none());
            }
            client
                .command([index as u8 + 1; 16], name, b"")
                .await
                .unwrap();
            let due = received.try_recv().unwrap();
            if index == 0 {
                assert!(due.unwrap() > Duration::from_millis(500));
            } else {
                assert!(due.is_none());
            }
        }
        client.query("long", b"").await.unwrap();
        let due = received.try_recv().unwrap().unwrap();
        assert!(due > Duration::from_millis(1500) && due <= Duration::from_secs(2));
    })
    .await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn closing_state_resets_a_command_with_an_incomplete_payload() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(AtomicUsize::new(0));
    let handled = Arc::new(AtomicUsize::new(0));
    routes
        .handle_with_admission(
            "slow",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let handled = handled.clone();
                move |_, _, _, _, _| {
                    handled.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _, size| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        assert_eq!(size, 1000);
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || {
                            released.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let mut framed = Vec::new();
        wire::write(
            &mut framed,
            &state::Envelope {
                version: 1,
                body: Some(Body::Command(state::Command {
                    id: vec![8; 16].into(),
                    name: "slow".into(),
                    payload: vec![0; 1000].into(),
                })),
            },
            4096,
        )
        .unwrap();
        let split = framed.len() - 990;
        let mut written = 0;
        while written < split {
            written += stream.write(&framed[written..split]).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), admitted.notified())
            .await
            .expect("admission");
        tokio::time::timeout(Duration::from_secs(2), state.close_async())
            .await
            .expect("close")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), stream.ended())
            .await
            .expect("reset");
        assert!(stream.read(&mut [0; 1]).await.is_err());
        assert_eq!(released.load(Ordering::SeqCst), 1);
        assert_eq!(handled.load(Ordering::SeqCst), 0);
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn state_extension_leaves_the_connection_available_for_later_requests() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
    };
    let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 1).unwrap();
    server
        .handle(
            "echo",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, args| async move { Ok(args) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let result = tokio::time::timeout(Duration::from_secs(5), client.query("echo", b"late")).await;
    client_net.close();
    server_net.close();
    assert_eq!(result.unwrap().unwrap(), b"late");
}

#[tokio::test]
async fn peer_opener_redials_and_refuses_undeclared_services() {
    use keywire::state::{
        client::PeerOpener,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
    };
    let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 1).unwrap();
    server
        .handle(
            "echo",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, args| async move { Ok(args) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let signer = Signer::from_seed(&[9; 32]);
    let id = network_id(&signer.public(), "keywire").unwrap();
    let endpoint = record::sign(
        &signer,
        &id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    client_net.roster().apply(&[endpoint], now() + 2).unwrap();
    let serving = {
        let server_net = server_net.clone();
        tokio::spawn(async move { server_net.listen(listener).await })
    };
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let first = dial.unwrap();
    accept.unwrap();
    let opener = PeerOpener::new(client_net.clone(), owner_key);
    let client = Client::new(opener.clone(), Options::default()).unwrap();
    let undeclared = Client::new(
        opener,
        Options {
            service: 200,
            ..Default::default()
        },
    )
    .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(client.query("echo", b"first").await.unwrap(), b"first");
        assert!(matches!(
            undeclared.query("echo", b"x").await,
            Err(Error::Open(keywire::network::Error::NotExtension))
        ));
        first.close();
        first.closed().await;
        assert_eq!(client.query("echo", b"second").await.unwrap(), b"second");
    })
    .await;
    client_net.close();
    server_net.close();
    serving.abort();
    result.unwrap();
}

#[tokio::test]
async fn a_member_never_serves_owned_queries_to_a_node() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 1).unwrap();
    server
        .handle("echo", Access::NODES, RequestOptions::default(), {
            let calls = calls.clone();
            move |_, args| {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(args)
                }
            }
        })
        .unwrap();
    let node_extension = Extension::new(16, |_, _| async {}).unwrap();
    let (member, node, node_key) =
        networks_with_extensions(server.extension().unwrap(), node_extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), node_key),
        node.accept_path(FramedStream::new(right))
    );
    dial.unwrap();
    let client = Client::new(accept.unwrap(), Options::default()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), client.query("echo", b"data")).await;
    member.close();
    node.close();
    assert!(matches!(result.unwrap(), Err(Error::Failure(failure)) if failure.code == "forbidden"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn incomplete_first_frame_is_reset_at_the_request_timeout() {
    use keywire::state::{config::Timeouts, limits::Limits, query_server::QueryServer};
    let timeouts = Timeouts {
        request: Duration::from_secs(1),
        ..Default::default()
    };
    let server = QueryServer::new(16, Limits::default(), timeouts, 1).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        assert_eq!(stream.write(&[0, 0]).await.unwrap(), 2);
        let started = std::time::Instant::now();
        stream.ended().await;
        assert!(started.elapsed() >= Duration::from_millis(850));
        let error = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(error) = error else {
            panic!("unexpected stream failure")
        };
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 0,
                remote: true
            })
        );
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn view_and_log_sources_are_rechecked_on_all_relevant_notifications() {
    use keywire::{
        network::Peer,
        state::{
            client::LogFrom,
            collections::{Collection, Declarations, RowView, ViewError},
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            owned::OwnedState,
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
            store::{MemLimits, MemStore, Page},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct View(Arc<AtomicUsize>);
    impl RowView for View {
        fn view_rows(
            &self,
            _: &Peer,
            _: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<Page, ViewError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Page {
                epoch: [7; 16],
                floor: 0,
                head: 0,
                rows: vec![],
                more: false,
            })
        }
    }
    struct Log(Arc<AtomicUsize>);
    impl LogSource for Log {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(LogPage {
                epoch: [8; 16],
                start: 0,
                head: 0,
                entries: vec![],
            })
        }
    }
    let limits = Limits::default();
    let views = Arc::new(AtomicUsize::new(0));
    let logs = Arc::new(AtomicUsize::new(0));
    let mut view = Collection::owned("view", Access::MEMBERS);
    view.view = Some(Arc::new(View(views.clone())));
    let declarations = Declarations::new(
        vec![view, Collection::owned("items", Access::MEMBERS)],
        limits,
        2,
    )
    .unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = LogRoutes::new(limits, 1).unwrap();
    routes
        .register("", Access::MEMBERS, false, Arc::new(Log(logs.clone())))
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes.clone(), None)
            .unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut rows = client.subscribe("view", None).await.unwrap();
        let mut log = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        assert!(rows.next().await.unwrap().synced);
        assert!(log.next().await.unwrap().synced);
        let before = views.load(Ordering::SeqCst);
        state.update(|tx| tx.put("items", "a", b"value")).unwrap();
        while views.load(Ordering::SeqCst) == before {
            tokio::task::yield_now().await;
        }
        let before = views.load(Ordering::SeqCst);
        routes.notify("other");
        while views.load(Ordering::SeqCst) == before {
            tokio::task::yield_now().await;
        }
        let before_views = views.load(Ordering::SeqCst);
        let before_logs = logs.load(Ordering::SeqCst);
        state.views_changed();
        while views.load(Ordering::SeqCst) == before_views
            || logs.load(Ordering::SeqCst) == before_logs
        {
            tokio::task::yield_now().await;
        }
        rows.close().await.unwrap();
        log.close().await.unwrap();
    })
    .await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn views_changed_wakes_logs_with_commands_without_collection_routes() {
    use keywire::{
        network::Peer,
        state::{
            client::LogFrom,
            collections::Declarations,
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            owned::{OwnedState, commands::Commands},
            query_server::{
                CommandRoutes, LogError, LogRoutes, LogSource, QueryContext, QueryServer,
            },
            store::{MemLimits, MemStore},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Log(Arc<AtomicUsize>);
    impl LogSource for Log {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(LogPage {
                epoch: [8; 16],
                start: 0,
                head: 0,
                entries: vec![],
            })
        }
    }
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let logs = LogRoutes::new(limits, 1).unwrap();
    logs.register("", Access::MEMBERS, false, Arc::new(Log(reads.clone())))
        .unwrap();
    let server = QueryServer::new_with_commands_and_logs(
        16,
        limits,
        Timeouts::default(),
        1,
        commands,
        logs,
        None,
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut log = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        assert!(log.next().await.unwrap().synced);
        let before = reads.load(Ordering::SeqCst);
        state.views_changed();
        while reads.load(Ordering::SeqCst) == before {
            tokio::task::yield_now().await;
        }
        log.close().await.unwrap();
    })
    .await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn reauthorization_stops_log_history_between_source_pages() {
    reauthorization_log_history_case(false).await;
    reauthorization_log_history_case(true).await;
}

async fn reauthorization_log_history_case(keep_authorized: bool) {
    use keywire::{
        network::Peer,
        state::{
            authorization::{Authorizer, Kind},
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
        },
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Source {
        entered: Arc<tokio::sync::Notify>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        reads: AtomicUsize,
        gated: AtomicBool,
    }
    impl LogSource for Source {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            from: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if from == 1 && !self.gated.swap(true, Ordering::SeqCst) {
                self.entered.notify_one();
                let _ = self.release.lock().unwrap().recv();
            }
            Ok(LogPage {
                epoch: [7; 16],
                start: 0,
                head: 3,
                entries: if from < 3 {
                    vec![vec![42; 700]]
                } else {
                    vec![]
                },
            })
        }
    }
    let limits = Limits {
        page_entries: 3,
        page_bytes: 1024,
        ..Default::default()
    };
    let allow = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let finish_check = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            let checks = checks.clone();
            let checking = checking.clone();
            let finish_check = finish_check.clone();
            move |_, request| {
                let allow = allow.clone();
                let checks = checks.clone();
                let checking = checking.clone();
                let finish_check = finish_check.clone();
                async move {
                    if request.kind == Kind::ReadLog && checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        finish_check.notified().await;
                    }
                    request.kind != Kind::ReadLog || allow.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let source = Arc::new(Source {
        entered: entered.clone(),
        release: std::sync::Mutex::new(release_rx),
        reads: AtomicUsize::new(0),
        gated: AtomicBool::new(false),
    });
    let routes = LogRoutes::new(limits, 1).unwrap();
    routes
        .register("events", Access::MEMBERS, false, source.clone())
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, Some(authorizer))
            .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let read = client.read_log("events", [7; 16], 3, 3, 3000);
        tokio::pin!(read);
        tokio::select! { _ = entered.notified() => {}, result = &mut read => panic!("log history ended early: {result:?}") }
        assert_eq!(source.reads.load(Ordering::SeqCst), 2);
        allow.store(keep_authorized, Ordering::SeqCst);
        let recheck = server.reauthorize();
        tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        if keep_authorized {
            release_tx.send(()).unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut read).await.is_err());
            finish_check.notify_one();
            recheck.await.unwrap();
            let batch = read.await.unwrap();
            assert_eq!(batch.entries, vec![vec![42; 700]; 3]);
        } else {
            finish_check.notify_one();
            recheck.await.unwrap();
            release_tx.send(()).unwrap();
            assert!(matches!(read.await, Err(Error::Failure(f)) if f.code == "forbidden"));
            assert_eq!(source.reads.load(Ordering::SeqCst), 2);
        }
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn reauthorization_rechecks_an_inflight_outcome_authorization() {
    reauthorization_outcome_case(false).await;
    reauthorization_outcome_case(true).await;
}

async fn reauthorization_outcome_case(keep_authorized: bool) {
    use keywire::state::{
        authorization::{Authorizer, Kind},
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    routes
        .handle(
            "put",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, payload, tx| {
                tx.put("items", "row", payload)?;
                Ok(())
            },
        )
        .unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allow = allow.clone();
            let checks = checks.clone();
            let entered = entered.clone();
            let release = release.clone();
            move |_, request| {
                let allow = allow.clone();
                let checks = checks.clone();
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    if request.kind == Kind::ReadOutcome {
                        let permitted = allow.load(Ordering::SeqCst);
                        if checks.fetch_add(1, Ordering::SeqCst) == 0 {
                            entered.notify_one();
                            release.notified().await;
                        }
                        permitted
                    } else {
                        true
                    }
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        client.command([9; 16], "put", b"value").await.unwrap();
        let outcome = client.outcome([9; 16]);
        tokio::pin!(outcome);
        tokio::select! { _ = entered.notified() => {}, result = &mut outcome => panic!("outcome ended early: {result:?}") }
        allow.store(keep_authorized, Ordering::SeqCst);
        let recheck = server.reauthorize();
        tokio::pin!(recheck);
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut recheck).await.is_err());
        release.notify_one();
        recheck.await.unwrap();
        if keep_authorized {
            assert!(matches!(outcome.await.unwrap().outcome, Outcome::Accepted(_)));
        } else {
            assert!(matches!(outcome.await, Err(Error::Failure(f)) if f.code == "forbidden"));
        }
        assert!(checks.load(Ordering::SeqCst) >= 2);
        assert_eq!(state.get("items", "row").unwrap().unwrap().data, b"value");
    }).await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn deadlines_replace_late_query_and_channel_rejections() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer, Rejection},
    };

    let limits = Limits::default();
    let options = RequestOptions {
        deadline: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server
        .handle_with_context(
            "late",
            Access::MEMBERS,
            options,
            |mut context, _, _| async move {
                context.cancelled().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                Err(Rejection {
                    code: "late".into(),
                    message: "after the deadline".into(),
                })
            },
            |_, _, _, _| async { Admission::accepted(None) },
        )
        .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    channels
        .handle(
            "late",
            Access::MEMBERS,
            options,
            |mut context, _, _, _| async move {
                context.cancelled().await;
                tokio::time::sleep(Duration::from_millis(100)).await;
                Err(ChannelHandlerError::Rejected {
                    code: "late".into(),
                    message: "after the deadline".into(),
                })
            },
        )
        .unwrap();
    server.serve_channels(channels).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let query = client.query("late", b"");
        let channel = async {
            let ch = client.open_channel("late", b"").await.unwrap();
            ch.recv().await
        };
        let (query, channel) = tokio::join!(query, channel);
        assert!(matches!(query, Err(Error::Failure(f)) if f.code == "timeout"));
        assert!(matches!(channel, Err(Error::Failure(f)) if f.code == "timeout"));
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn invalid_exchange_state_and_short_row_cursor_reset_streams() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    async fn assert_invalid(stream: &keywire::connection_stream::Stream) {
        let error = stream.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(error) = error else {
            panic!("unexpected stream failure");
        };
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 0,
                remote: true
            })
        );
    }
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::QueryResult(state::QueryResult {
                    data: Vec::new().into(),
                })),
            },
            4096,
        )
        .await
        .unwrap();
        assert_invalid(&stream).await;
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::Subscribe(state::Subscribe {
                    collection: "items".into(),
                    cursor: Some(state::Cursor {
                        epoch: vec![1].into(),
                        seq: 0,
                    }),
                })),
            },
            4096,
        )
        .await
        .unwrap();
        assert_invalid(&stream).await;
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::Subscribe(state::Subscribe {
                    collection: "items".into(),
                    cursor: None,
                })),
            },
            4096,
        )
        .await
        .unwrap();
        let (batch, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert!(matches!(batch.body, Some(Body::Rows(_))));
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 0,
                body: Some(Body::Info(state::InfoRequest {})),
            },
            4096,
        )
        .await
        .unwrap();
        assert_invalid(&stream).await;
    })
    .await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn an_indeterminate_command_commit_reports_unknown_outcome() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer, Rejection},
        store::{
            CommandKey, MemLimits, MemStore, Outcome as StoredOutcome, Page, Store, StoreError,
            StoreTx,
        },
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Uncertain {
        inner: MemStore,
        armed: AtomicBool,
    }
    impl Store for Uncertain {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.inner.update(f)?;
            if self.armed.load(Ordering::SeqCst) {
                Err(StoreError::Indeterminate("commit".into()))
            } else {
                Ok(())
            }
        }
        fn read_rows(
            &self,
            name: &str,
            after: u64,
            limit: usize,
            max_bytes: usize,
        ) -> Result<Page, StoreError> {
            self.inner.read_rows(name, after, limit, max_bytes)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<StoredOutcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let limits = Limits::default();
    let store = Arc::new(Uncertain {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        armed: AtomicBool::new(false),
    });
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    routes
        .handle(
            "put",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, payload, tx| {
                tx.put("items", "row", payload)?;
                Ok(())
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    server
        .handle_with_context(
            "waiting",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let entered = entered.clone();
                move |mut context, _, _| {
                    let entered = entered.clone();
                    async move {
                        entered.notify_one();
                        context.cancelled().await;
                        Err(Rejection {
                            code: "cancelled".into(),
                            message: "cancelled".into(),
                        })
                    }
                }
            },
            |_, _, _, _| async { Admission::accepted(None) },
        )
        .unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let waiting = client.query("waiting", b"");
        tokio::pin!(waiting);
        tokio::select! { _ = entered.notified() => {}, result = &mut waiting => panic!("query ended early: {result:?}") }
        store.armed.store(true, Ordering::SeqCst);
        let result = client.command([7; 16], "put", b"value").await;
        assert!(waiting.await.is_err());
        result
    }).await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    assert!(
        matches!(result.unwrap(), Err(Error::OutcomeUnknown(err)) if matches!(&*err, Error::Failure(f) if f.code == "indeterminate"))
    );
}

#[tokio::test]
async fn explicit_close_interrupts_a_held_indeterminate_response() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations, Storage},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{Error as StateError, OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{
            CommandKey, MemLimits, MemStore, Outcome as StoredOutcome, Page, Store, StoreError,
            StoreTx,
        },
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct Uncertain {
        inner: MemStore,
        armed: AtomicBool,
    }
    impl Store for Uncertain {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            self.inner.update(f)?;
            if self.armed.load(Ordering::SeqCst) {
                Err(StoreError::Indeterminate("commit".into()))
            } else {
                Ok(())
            }
        }
        fn read_rows(
            &self,
            name: &str,
            after: u64,
            limit: usize,
            max_bytes: usize,
        ) -> Result<Page, StoreError> {
            self.inner.read_rows(name, after, limit, max_bytes)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<StoredOutcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let limits = Limits::default();
    let store = Arc::new(Uncertain {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        armed: AtomicBool::new(false),
    });
    let mut live = Collection::owned("live", Access::MEMBERS);
    live.storage = Storage::Live;
    let declarations = Declarations::new(
        vec![Collection::owned("items", Access::MEMBERS), live],
        limits,
        2,
    )
    .unwrap();
    let state = Arc::new(OwnedState::open(store.clone(), declarations, limits).unwrap());
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (finish, waiting) = std::sync::mpsc::channel();
    let waiting = Arc::new(std::sync::Mutex::new(waiting));
    routes
        .handle("put", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let waiting = waiting.clone();
            move |_, _, _, payload, tx| {
                entered.notify_one();
                let _ = waiting.lock().unwrap().recv();
                tx.put("items", "row", payload)?;
                Ok(())
            }
        })
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let release = release.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let release = release.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        release.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let command = client.command([7; 16], "put", b"value");
        tokio::pin!(command);
        tokio::select! { _ = entered.notified() => {}, result = &mut command => panic!("command ended early: {result:?}") }
        let recheck = server.reauthorize();
        tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        store.armed.store(true, Ordering::SeqCst);
        finish.send(()).unwrap();
        while !matches!(state.get("live", "row"), Err(StateError::Stopped)) { tokio::task::yield_now().await; }
        state.close_async().await.unwrap();
        assert!(matches!(command.await, Err(Error::OutcomeUnknown(_))));
        release.notify_one();
        recheck.await.unwrap();
    }).await;
    client_net.close();
    server_net.close();
    release.notify_waiters();
    result.unwrap();
}

#[tokio::test]
async fn shared_sync_timeout_cancels_a_store_wait_without_blocking_the_executor() {
    shared_sync_store_cancellation(false).await;
}

#[tokio::test]
async fn shared_sync_disconnect_cancels_a_store_wait() {
    shared_sync_store_cancellation(true).await;
}

async fn shared_sync_store_cancellation(disconnect: bool) {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{
            Cancellation, CommandKey, MemLimits, MemStore, Outcome as StoredOutcome, Page, Store,
            StoreError, StoreTx,
        },
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct GatedStore {
        inner: MemStore,
        armed: AtomicBool,
        entered: Arc<tokio::sync::Notify>,
        finished: Arc<tokio::sync::Notify>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        cancellation: std::sync::Mutex<Option<Cancellation>>,
    }
    impl Store for GatedStore {
        fn open(&self) -> Result<[u8; 16], StoreError> {
            self.inner.open()
        }
        fn update(
            &self,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            let held = self.armed.swap(false, Ordering::SeqCst);
            if held {
                self.entered.notify_one();
                let _ = self.release.lock().unwrap().recv();
            }
            let result = self.inner.update(f);
            if held {
                self.finished.notify_one();
            }
            result
        }
        fn update_cancellable(
            &self,
            cancellation: &Cancellation,
            f: &mut dyn FnMut(&mut dyn StoreTx) -> Result<(), StoreError>,
        ) -> Result<(), StoreError> {
            *self.cancellation.lock().unwrap() = Some(cancellation.clone());
            self.update(&mut |tx| {
                cancellation.check()?;
                f(tx)
            })
        }
        fn read_rows(
            &self,
            name: &str,
            after: u64,
            limit: usize,
            max_bytes: usize,
        ) -> Result<Page, StoreError> {
            self.inner.read_rows(name, after, limit, max_bytes)
        }
        fn outcome(&self, key: CommandKey) -> Result<Option<StoredOutcome>, StoreError> {
            self.inner.outcome(key)
        }
        fn close(&self) -> Result<(), StoreError> {
            self.inner.close()
        }
    }
    let entered = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(tokio::sync::Notify::new());
    let (release, waiting) = std::sync::mpsc::channel();
    let store = Arc::new(GatedStore {
        inner: MemStore::new(MemLimits::default()).unwrap(),
        armed: AtomicBool::new(false),
        entered: entered.clone(),
        finished: finished.clone(),
        release: std::sync::Mutex::new(waiting),
        cancellation: std::sync::Mutex::new(None),
    });
    let limits = Limits::default();
    let mut collection = Collection::shared("shared");
    collection.participants = Participants::Admitted;
    let state = Arc::new(
        OwnedState::open(
            store.clone(),
            Declarations::new(vec![collection], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(
        16,
        limits,
        Timeouts {
            sync: Duration::from_secs(if disconnect { 10 } else { 1 }),
            ..Default::default()
        },
        1,
    )
    .unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (member, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let frame = keywire::state::limits::frame_bound(limits, &[]).unwrap();
        let counts = wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        };
        let summary = state::SyncSummary {
            collections: vec![state::CollectionDigests {
                collection: "shared".into(),
                buckets: vec![vec![0; 32].into(); 16],
            }],
        };
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::SyncOpen(summary)),
            },
            frame,
        )
        .await
        .unwrap();
        let (answer, _) = async_wire::read(&stream, frame, counts).await.unwrap();
        assert!(matches!(answer.body, Some(Body::SyncSummary(_))));
        store.armed.store(true, Ordering::SeqCst);
        let entry = state::SharedEntry {
            id: "queued".into(),
            value: b"value".to_vec().into(),
            time_ms: now() as u64,
            writer: Keypair::from_private([2; 32]).public.to_vec().into(),
            ..Default::default()
        };
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 0,
                body: Some(Body::SyncBatch(state::SyncBatch {
                    collection: "shared".into(),
                    entries: vec![entry],
                })),
            },
            frame,
        )
        .await
        .unwrap();
        entered.notified().await;
        if disconnect {
            member.close();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if store
                        .cancellation
                        .lock()
                        .unwrap()
                        .as_ref()
                        .is_some_and(Cancellation::is_cancelled)
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        } else {
            stream.ended().await;
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(error) = error else {
                panic!("unexpected stream failure")
            };
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                Some(&keywire::mux::ResetError {
                    code: 1,
                    remote: true
                })
            );
        }
        let close = state.close_async();
        tokio::pin!(close);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut close)
                .await
                .is_err()
        );
        release.send(()).unwrap();
        finished.notified().await;
        close.await.unwrap();
        assert!(
            store
                .read_rows("shared", 0, 10, 1024)
                .unwrap()
                .rows
                .is_empty()
        );
    })
    .await;
    member.close();
    owner.close();
    drop(release);
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn subscription_opened_during_reauthorization_checks_current_revision() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations = Declarations::new(
        vec![
            Collection::owned("other", Access::MEMBERS),
            Collection::owned("items", Access::MEMBERS),
        ],
        limits,
        2,
    )
    .unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let other_checks = Arc::new(AtomicUsize::new(0));
    let other_entered = Arc::new(tokio::sync::Notify::new());
    let other_release = Arc::new(tokio::sync::Notify::new());
    let items_entered = Arc::new(tokio::sync::Notify::new());
    let items_release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let other_checks = other_checks.clone();
            let other_entered = other_entered.clone();
            let other_release = other_release.clone();
            let items_entered = items_entered.clone();
            let items_release = items_release.clone();
            move |_, request| {
                let other_checks = other_checks.clone();
                let other_entered = other_entered.clone();
                let other_release = other_release.clone();
                let items_entered = items_entered.clone();
                let items_release = items_release.clone();
                async move {
                    if request.name == "other" && other_checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        other_entered.notify_one();
                        other_release.notified().await;
                    } else if request.name == "items" {
                        items_entered.notify_one();
                        items_release.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut first = client.subscribe("other", None).await.unwrap();
        assert!(first.next().await.unwrap().synced);
        assert!(tokio::time::timeout(Duration::from_millis(30), server.reauthorize()).await.is_err());
        other_entered.notified().await;
        state.update(|tx| tx.put("items", "a", b"one")).unwrap();
        let mut second = client.subscribe("items", None).await.unwrap();
        items_entered.notified().await;
        let next = second.next();
        tokio::pin!(next);
        tokio::select! {
            result = &mut next => panic!("new subscription advanced before authorization: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        items_release.notify_one();
        let batch = next.await.unwrap();
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].id, "a");
        assert_eq!(batch.rows[0].data, b"one");
        other_release.notify_one();
    })
    .await;
    other_release.notify_one();
    items_release.notify_one();
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn repeated_reauthorization_coalesces_during_a_slow_check() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let checks = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let checks = checks.clone();
            let entered = entered.clone();
            let release = release.clone();
            move |_, _| {
                let checks = checks.clone();
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) == 1 {
                        entered.notify_one();
                        release.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut subscription = client.subscribe("items", None).await.unwrap();
        assert!(subscription.next().await.unwrap().synced);
        for _ in 0..5 {
            assert!(
                tokio::time::timeout(Duration::from_millis(10), server.reauthorize())
                    .await
                    .is_err()
            );
        }
        entered.notified().await;
        assert_eq!(checks.load(Ordering::SeqCst), 2);
        release.notify_one();
        server.reauthorize().await.unwrap();
        assert!(checks.load(Ordering::SeqCst) <= 4);
    })
    .await;
    release.notify_one();
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn reauthorization_waits_until_each_subscription_is_checked_or_closed() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations = Declarations::new(
        vec![
            Collection::owned("items", Access::MEMBERS),
            Collection::owned("other", Access::MEMBERS),
        ],
        limits,
        2,
    )
    .unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let items_checks = Arc::new(AtomicUsize::new(0));
    let other_checks = Arc::new(AtomicUsize::new(0));
    let other_entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(3), {
            let items_checks = items_checks.clone();
            let other_checks = other_checks.clone();
            let other_entered = other_entered.clone();
            let release = release.clone();
            move |_, request| {
                let items_checks = items_checks.clone();
                let other_checks = other_checks.clone();
                let other_entered = other_entered.clone();
                let release = release.clone();
                async move {
                    if request.name == "items" {
                        items_checks.fetch_add(1, Ordering::SeqCst);
                    } else if other_checks.fetch_add(1, Ordering::SeqCst) == 1 {
                        other_entered.notify_one();
                        release.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut first = client.subscribe("items", None).await.unwrap();
        let mut second = client.subscribe("other", None).await.unwrap();
        assert!(first.next().await.unwrap().synced);
        assert!(second.next().await.unwrap().synced);
        let check = server.reauthorize();
        tokio::pin!(check);
        tokio::select! {
            result = &mut check => panic!("reauthorization returned before the held check: {result:?}"),
            _ = other_entered.notified() => {}
        }
        while items_checks.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut check).await.is_err());
        second.close().await.unwrap();
        check.await.unwrap();
    })
    .await;
    release.notify_one();
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_send_waits_for_reauthorization_and_reports_refusal() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    for permitted in [true, false] {
        let limits = Limits::default();
        let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
        let start_send = Arc::new(tokio::sync::Notify::new());
        let (sent, mut result_rx) = tokio::sync::mpsc::channel(1);
        routes
            .handle("talk", Access::MEMBERS, RequestOptions::default(), {
                let start_send = start_send.clone();
                move |_, _, _, channel| {
                    let start_send = start_send.clone();
                    let sent = sent.clone();
                    async move {
                        start_send.notified().await;
                        let result = channel.send(b"one").await;
                        let _ = sent.send(result).await;
                        Ok(())
                    }
                }
            })
            .unwrap();
        let checks = Arc::new(AtomicUsize::new(0));
        let allowed = Arc::new(AtomicBool::new(true));
        let checking = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let authorizer = Arc::new(
            Authorizer::new(limits, Duration::from_secs(2), {
                let checks = checks.clone();
                let allowed = allowed.clone();
                let checking = checking.clone();
                let release = release.clone();
                move |_, _| {
                    let checks = checks.clone();
                    let allowed = allowed.clone();
                    let checking = checking.clone();
                    let release = release.clone();
                    async move {
                        if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                            checking.notify_one();
                            release.notified().await;
                        }
                        allowed.load(Ordering::SeqCst)
                    }
                }
            })
            .unwrap(),
        );
        let server =
            QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer)
                .unwrap();
        server.serve_channels(routes).unwrap();
        let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), owner_key),
            server_net.accept_path(FramedStream::new(right))
        );
        let client = Client::new(dial.unwrap(), Options::default()).unwrap();
        accept.unwrap();
        let test = tokio::time::timeout(Duration::from_secs(5), async {
            let channel = client.open_channel("talk", b"").await.unwrap();
            allowed.store(permitted, Ordering::SeqCst);
            let check = server.reauthorize();
            tokio::pin!(check);
            tokio::select! {
                _ = checking.notified() => {},
                result = &mut check => panic!("reauthorization returned early: {result:?}"),
            }
            start_send.notify_one();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), result_rx.recv())
                    .await
                    .is_err()
            );
            release.notify_one();
            check.await.unwrap();
            let result = result_rx.recv().await.unwrap();
            if permitted {
                result.unwrap();
                assert_eq!(channel.recv().await.unwrap(), Some(b"one".to_vec()));
            } else {
                assert!(matches!(result, Err(ChannelError::Forbidden)), "{result:?}");
                assert!(
                    matches!(channel.recv().await, Err(Error::Failure(f)) if f.code == "forbidden")
                );
            }
        })
        .await;
        start_send.notify_one();
        release.notify_one();
        client_net.close();
        server_net.close();
        test.unwrap();
    }
}

#[tokio::test]
async fn reauthorization_interrupts_a_flow_controlled_subscription() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let allowed = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allowed = allowed.clone();
            let checks = checks.clone();
            move |_, _| {
                let allowed = allowed.clone();
                let checks = checks.clone();
                async move {
                    checks.fetch_add(1, Ordering::SeqCst);
                    allowed.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(8), async {
        let mut subscription = client.subscribe("items", None).await.unwrap();
        assert!(subscription.next().await.unwrap().synced);
        let value = vec![37; 200 << 10];
        for i in 0..20 {
            state
                .update(|tx| tx.put("items", &format!("row-{i:02}"), &value))
                .unwrap();
        }
        // Fill the stream window without reading its subsequent batches.
        tokio::time::sleep(Duration::from_millis(200)).await;
        server.reauthorize().await.unwrap();
        assert!(checks.load(Ordering::SeqCst) >= 2);
        allowed.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        assert!(checks.load(Ordering::SeqCst) >= 3);
        let mut ended = false;
        for _ in 0..=20 {
            if subscription.next().await.is_err() {
                ended = true;
                break;
            }
        }
        assert!(ended, "revoked subscription continued after queued batches");
    })
    .await;
    client_net.close();
    server_net.close();
    test.unwrap();
}

#[tokio::test]
async fn query_authorizer_and_handler_observe_current_peer_role() {
    use keywire::{
        roster::state::Role,
        state::{
            authorization::{Authorizer, Kind},
            collections::Declarations,
            config::{Access, RequestOptions, Timeouts},
            limits::Limits,
            owned::{
                OwnedState,
                commands::{Commands, HandlerError},
            },
            query_server::{CommandRoutes, QueryServer},
            store::{MemLimits, MemStore},
        },
    };
    let limits = Limits::default();
    let authorized = Arc::new(std::sync::Mutex::new(Vec::new()));
    let handled = Arc::new(std::sync::Mutex::new(Vec::new()));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let authorized = authorized.clone();
            move |_, request| {
                let authorized = authorized.clone();
                async move {
                    assert_eq!(request.peer.key, Keypair::from_private([2; 32]).public);
                    if request.kind == Kind::Query {
                        assert_eq!(request.name, "who");
                        authorized.lock().unwrap().push(request.peer.role);
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    commands
        .handle("members", Access::MEMBERS, RequestOptions::default(), {
            let runs = runs.clone();
            move |_, _, _, _, _| {
                runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Err(HandlerError::Rejected {
                    code: "no".into(),
                    message: "refused".into(),
                })
            }
        })
        .unwrap();
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        commands,
        Some(authorizer),
    )
    .unwrap();
    server
        .handle(
            "who",
            Access::MEMBERS | Access::NODES,
            RequestOptions::default(),
            {
                let handled = handled.clone();
                move |peer, _| {
                    let handled = handled.clone();
                    async move {
                        handled.lock().unwrap().push(peer.role);
                        Ok(b"ok".to_vec())
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    let server_conn = accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(client.query("who", b"").await.unwrap(), b"ok");
        assert!(matches!(client.command([1;16], "members", b"").await, Err(Error::Rejected(r)) if r.code == "no"));
        let root = Signer::from_seed(&[9; 32]);
        let promoted = Signer::from_seed(&[77; 32]);
        let network = network_id(&root.public(), "keywire").unwrap();
        let time = now() + 1;
        let grant = record::sign(
            &root,
            &network,
            &RecordPayload {
                kind: 3,
                seq: time as u64,
                subject_noise_key: Keypair::from_private([2; 32]).public.to_vec().into(),
                subject_signing_key: promoted.public().to_vec().into(),
                name: "promoted".into(),
                node_id: vec![77; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        server_net.roster().apply(&[grant], time).unwrap();
        while !matches!(server_conn.admitted(), Some((Role::Owner, Role::Owner))) {
            tokio::task::yield_now().await;
        }
        assert_eq!(client.query("who", b"").await.unwrap(), b"ok");
        assert!(matches!(client.command([1;16], "members", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(*authorized.lock().unwrap(), [Role::Member, Role::Owner]);
        assert_eq!(*handled.lock().unwrap(), [Role::Member, Role::Owner]);
    })
    .await;
    client_net.close();
    server_net.close();
    test.unwrap();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn roster_admission_change_rechecks_existing_subscription() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let allowed = Arc::new(AtomicBool::new(true));
    let checks = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allowed = allowed.clone();
            let checks = checks.clone();
            move |_, _| {
                let allowed = allowed.clone();
                let checks = checks.clone();
                async move {
                    checks.fetch_add(1, Ordering::SeqCst);
                    allowed.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_collections(state).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(5), async {
        let mut subscription = client.subscribe("items", None).await.unwrap();
        assert!(subscription.next().await.unwrap().synced);
        allowed.store(false, Ordering::SeqCst);
        let root = Signer::from_seed(&[9; 32]);
        let network = network_id(&root.public(), "keywire").unwrap();
        let time = now() + 1;
        let grant = record::sign(
            &root,
            &network,
            &RecordPayload {
                kind: 1,
                seq: time as u64,
                subject_noise_key: Keypair::from_private([71; 32]).public.to_vec().into(),
                expires_ms: (time + 3_600_000) as u64,
                name: "another member".into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        server_net.roster().apply(&[grant], time).unwrap();
        assert!(
            matches!(subscription.next().await, Err(Error::Failure(f)) if f.code == "forbidden")
        );
        assert!(checks.load(Ordering::SeqCst) >= 2);
    })
    .await;
    client_net.close();
    server_net.close();
    test.unwrap();
}

#[tokio::test]
async fn concurrent_query_and_command_authorization_is_bounded_and_can_read_state() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let limits = Limits {
        authorizing: 2,
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let running = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let state = state.clone();
            let running = running.clone();
            let most = most.clone();
            move |_, _| {
                let state = state.clone();
                let running = running.clone();
                let most = most.clone();
                async move {
                    let count = running.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(count, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let ok = state.get("items", "x").is_ok();
                    running.fetch_sub(1, Ordering::SeqCst);
                    ok
                }
            }
        })
        .unwrap(),
    );
    let commands = Arc::new(Commands::open(state.clone()).unwrap());
    let routes = CommandRoutes::new(commands, Duration::ZERO, 4).unwrap();
    routes
        .handle(
            "put",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, tx| {
                tx.put("items", "x", b"value")?;
                Ok(())
            },
        )
        .unwrap();
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    server
        .handle(
            "query",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { Ok(b"ok".to_vec()) },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Arc::new(Client::new(dial.unwrap(), Options::default()).unwrap());
    accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        for i in 0..8 {
            let client = client.clone();
            tasks.spawn(async move {
                if i % 2 == 0 {
                    assert_eq!(client.query("query", b"").await.unwrap(), b"ok");
                } else {
                    client.command([i; 16], "put", b"").await.unwrap();
                }
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        assert!((1..=2).contains(&most.load(Ordering::SeqCst)));
        assert_eq!(running.load(Ordering::SeqCst), 0);
    })
    .await;
    client_net.close();
    server_net.close();
    test.unwrap();
}

#[test]
fn payload_read_timeout_registration_checks_each_request_route() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let timeout = Duration::from_secs(20);
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands =
        CommandRoutes::new(Arc::new(Commands::open(state).unwrap()), timeout, 8).unwrap();
    let channels = ChannelRoutes::new(limits, timeout, 8).unwrap();
    let server = QueryServer::new(
        16,
        limits,
        Timeouts {
            request: timeout,
            ..Default::default()
        },
        8,
    )
    .unwrap();
    for read_timeout in [
        Duration::ZERO,
        Duration::from_millis(999),
        timeout + Duration::from_nanos(1),
    ] {
        let options = RequestOptions {
            read_timeout: Some(read_timeout),
            ..Default::default()
        };
        assert!(
            server
                .handle("query", Access::MEMBERS, options, |_, _| async {
                    Ok(vec![])
                })
                .is_err()
        );
        assert!(
            commands
                .handle("command", Access::MEMBERS, options, |_, _, _, _, _| Ok(()))
                .is_err()
        );
        assert!(
            channels
                .handle("channel", Access::MEMBERS, options, |_, _, _, _| async {
                    Ok(())
                })
                .is_err()
        );
    }
    for (i, read_timeout) in [Duration::from_secs(1), timeout].into_iter().enumerate() {
        let options = RequestOptions {
            read_timeout: Some(read_timeout),
            ..Default::default()
        };
        server
            .handle(
                &format!("query{i}"),
                Access::MEMBERS,
                options,
                |_, _| async { Ok(vec![]) },
            )
            .unwrap();
        commands
            .handle(
                &format!("command{i}"),
                Access::MEMBERS,
                options,
                |_, _, _, _, _| Ok(()),
            )
            .unwrap();
        channels
            .handle(
                &format!("channel{i}"),
                Access::MEMBERS,
                options,
                |_, _, _, _| async { Ok(()) },
            )
            .unwrap();
    }
    for deadline in [
        Duration::ZERO,
        Duration::from_millis(999),
        Duration::from_secs(86_401),
    ] {
        let options = RequestOptions {
            deadline: Some(deadline),
            ..Default::default()
        };
        assert!(
            server
                .handle("deadline-query", Access::MEMBERS, options, |_, _| async {
                    Ok(vec![])
                })
                .is_err()
        );
        assert!(
            commands
                .handle(
                    "deadline-command",
                    Access::MEMBERS,
                    options,
                    |_, _, _, _, _| Ok(())
                )
                .is_err()
        );
        assert!(
            channels
                .handle(
                    "deadline-channel",
                    Access::MEMBERS,
                    options,
                    |_, _, _, _| async { Ok(()) }
                )
                .is_err()
        );
    }
    for (i, deadline) in [Duration::from_secs(1), Duration::from_secs(86_400)]
        .into_iter()
        .enumerate()
    {
        let options = RequestOptions {
            deadline: Some(deadline),
            ..Default::default()
        };
        server
            .handle(
                &format!("deadline-query{i}"),
                Access::MEMBERS,
                options,
                |_, _| async { Ok(vec![]) },
            )
            .unwrap();
        commands
            .handle(
                &format!("deadline-command{i}"),
                Access::MEMBERS,
                options,
                |_, _, _, _, _| Ok(()),
            )
            .unwrap();
        channels
            .handle(
                &format!("deadline-channel{i}"),
                Access::MEMBERS,
                options,
                |_, _, _, _| async { Ok(()) },
            )
            .unwrap();
    }
    let effective = limits.with_defaults().unwrap();
    for size in [0, effective.max_query_args as usize + 1] {
        let options = RequestOptions {
            max_payload: Some(size),
            ..Default::default()
        };
        assert!(
            server
                .handle("too-large-query", Access::MEMBERS, options, |_, _| async {
                    Ok(vec![])
                })
                .is_err()
        );
    }
    for size in [0, effective.max_payload as usize + 1] {
        let options = RequestOptions {
            max_payload: Some(size),
            ..Default::default()
        };
        assert!(
            commands
                .handle(
                    "too-large-command",
                    Access::MEMBERS,
                    options,
                    |_, _, _, _, _| Ok(())
                )
                .is_err()
        );
        assert!(
            channels
                .handle(
                    "too-large-channel",
                    Access::MEMBERS,
                    options,
                    |_, _, _, _| async { Ok(()) }
                )
                .is_err()
        );
    }
    for (index, size) in [1, effective.max_query_args as usize]
        .into_iter()
        .enumerate()
    {
        let options = RequestOptions {
            max_payload: Some(size),
            compressed: true,
            ..Default::default()
        };
        server
            .handle(
                &format!("payload-query{index}"),
                Access::MEMBERS,
                options,
                |_, _| async { Ok(vec![]) },
            )
            .unwrap();
    }
    for (index, size) in [1, effective.max_payload as usize].into_iter().enumerate() {
        let options = RequestOptions {
            max_payload: Some(size),
            ..Default::default()
        };
        commands
            .handle(
                &format!("payload-command{index}"),
                Access::MEMBERS,
                options,
                |_, _, _, _, _| Ok(()),
            )
            .unwrap();
        channels
            .handle(
                &format!("payload-channel{index}"),
                Access::MEMBERS,
                options,
                |_, _, _, _| async { Ok(()) },
            )
            .unwrap();
    }
    assert!(
        commands
            .handle(
                "compressed-command",
                Access::MEMBERS,
                RequestOptions {
                    compressed: true,
                    ..Default::default()
                },
                |_, _, _, _, _| Ok(())
            )
            .is_err()
    );
}

#[tokio::test]
async fn authorization_error_and_timeout_refuse_and_report_local_causes() {
    use keywire::state::{
        authorization::{Authorizer, Error as AuthorizationError},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{QueryServer, RefusalReason},
    };
    #[derive(Debug, thiserror::Error)]
    #[error("private authorization reason")]
    struct Denied;
    let limits = Limits::default();
    let authorizer = Arc::new(
        Authorizer::new_with_reason(limits, Duration::from_millis(50), |_, request| async move {
            if request.name == "slow" {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(())
            } else {
                Err(Denied)
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 2, authorizer).unwrap();
    for name in ["denied", "slow"] {
        server
            .handle(
                name,
                Access::MEMBERS,
                RequestOptions::default(),
                |_, _| async { panic!("refused query reached its handler") },
            )
            .unwrap();
    }
    let reasons = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let reasons = reasons.clone();
            move |_, _, _, reason| reasons.lock().unwrap().push(reason.clone())
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(5), async {
        for name in ["denied", "slow"] {
            let Err(Error::Failure(failure)) = client.query(name, b"").await else {
                panic!("expected forbidden response");
            };
            assert_eq!(failure.code, "forbidden");
            assert!(!failure.message.contains("private authorization reason"));
        }
        let reasons = reasons.lock().unwrap();
        assert_eq!(reasons.len(), 2);
        assert!(matches!(&reasons[0], RefusalReason::Authorization(error) if error.reason().is_some_and(|cause| cause.is::<Denied>())));
        assert!(matches!(&reasons[1], RefusalReason::Authorization(AuthorizationError::Timeout)));
    })
    .await;
    client_net.close();
    server_net.close();
    test.unwrap();
}

#[tokio::test]
async fn stalled_authorizers_bound_running_and_queued_peer_requests() {
    use keywire::state::{
        authorization::{Authorizer, Error as AuthorizationError},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{QueryServer, RefusalReason},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let limits = Limits {
        authorizing: 2,
        authorize_queue: 2,
        querying: 64,
        ..Default::default()
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_millis(200), {
            let calls = calls.clone();
            let release = release.clone();
            move |_, _| {
                let calls = calls.clone();
                let release = release.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let _permit = release.acquire().await.unwrap();
                    true
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server
        .handle(
            "query",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { panic!("unauthorized request reached the handler") },
        )
        .unwrap();
    let reasons = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let reasons = reasons.clone();
            move |_, _, _, reason| reasons.lock().unwrap().push(reason.clone())
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Arc::new(Client::new(dial.unwrap(), Options::default()).unwrap());
    accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let client = client.clone();
            tasks.spawn(async move {
                assert!(matches!(client.query("query", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        {
            let reasons = reasons.lock().unwrap();
            let full = reasons.iter().filter(|r| matches!(r, RefusalReason::Authorization(AuthorizationError::QueueFull))).count();
            let timed_out = reasons.iter().filter(|r| matches!(r, RefusalReason::Authorization(AuthorizationError::Timeout))).count();
            assert_eq!(full + timed_out, 8);
            assert!(timed_out >= 4);
        }
        assert!(matches!(client.query("query", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    })
    .await;
    release.add_permits(2);
    client_net.close();
    server_net.close();
    test.unwrap();
}

#[tokio::test]
async fn info_reports_configured_limits_and_rejects_a_smaller_client_bound() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::{Limits, frame_bound},
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits {
        page_entries: 100,
        outcome_age: Duration::from_secs(2 * 60 * 60),
        ..Default::default()
    };
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let commands = Arc::new(Commands::open(state).unwrap());
    let epoch = commands.epoch();
    let routes = CommandRoutes::new(commands, Duration::ZERO, 1).unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    let smaller = Client::new(
        conn,
        Options {
            limits: Limits {
                max_value: 1,
                max_payload: 1,
                max_query_result: 1,
                max_channel_message: 1,
                page_bytes: 1024,
                max_query_args: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let test = tokio::time::timeout(Duration::from_secs(5), async {
        let info = client.info().await.unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.limits.chunk_size, 1 << 20);
        assert_eq!(info.limits.max_blob, 4 << 30);
        assert_eq!(info.frame_bound, frame_bound(limits, &[]).unwrap() as u64);
        assert_eq!(info.outcome_epoch, epoch);
        assert_eq!(info.limits.page_entries, 100);
        assert_eq!(info.limits.outcome_age, Duration::from_secs(2 * 60 * 60));
        assert!(matches!(smaller.info().await, Err(Error::InvalidExchange)));
    })
    .await;
    client_net.close();
    server_net.close();
    test.unwrap();
}

#[tokio::test]
async fn local_only_collection_can_be_watched_but_refuses_remote_members() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let declarations = Declarations::new(
        vec![Collection::owned("local", Access::NO_PEERS)],
        limits,
        1,
    )
    .unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    state.update(|tx| tx.put("local", "a", b"one")).unwrap();
    let local = state.watch("local", None).unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut remote = client.subscribe("local", None).await.unwrap();
        assert!(matches!(remote.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let batch = local.next().await.unwrap();
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].id, "a");
        assert_eq!(batch.rows[0].data, b"one");
    })
    .await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn owner_peer_only_accesses_routes_shared_with_nodes() {
    use keywire::{
        network::Peer,
        roster::state::Role,
        state::{
            blob_client::BlobRead,
            client::LogFrom,
            collections::{Collection, Declarations},
            config::{Access, RequestOptions, Timeouts},
            limits::Limits,
            logs::{MemLogs, MemLogsLimits},
            owned::{
                OwnedState,
                commands::{Commands, HandlerError},
            },
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, CommandRoutes, LogRoutes,
                QueryContext, QueryServer,
            },
            store::{MemLimits, MemStore},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct PrivateBlob;
    impl BlobSource for PrivateBlob {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            panic!("private blob reached its source")
        }
    }
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("rows", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        4,
    )
    .unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    commands
        .handle("deliver", Access::NODES, RequestOptions::default(), {
            let runs = runs.clone();
            move |_, peer, _, payload, _| {
                assert_eq!(peer.role, Role::Owner);
                runs.fetch_add(1, Ordering::SeqCst);
                if payload == b"no" {
                    Err(HandlerError::Rejected {
                        code: "invalid".into(),
                        message: "refused".into(),
                    })
                } else {
                    Ok(())
                }
            }
        })
        .unwrap();
    commands
        .handle(
            "approve",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| panic!("private command ran"),
        )
        .unwrap();
    commands
        .handle(
            "guest-only",
            Access::GUESTS,
            RequestOptions::default(),
            |_, _, _, _, _| panic!("guest-only command ran for an owner"),
        )
        .unwrap();
    commands
        .handle(
            "members-and-nodes",
            Access::MEMBERS | Access::NODES,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    let logs = LogRoutes::new(limits, 2).unwrap();
    let memory = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 4,
                entries: 10,
                bytes: 100,
                name_bytes: 64,
            },
            |_| {},
        )
        .unwrap(),
    );
    memory.append("shared/a", &[b"1", b"2", b"3"]).unwrap();
    memory.append("private/a", &[b"x"]).unwrap();
    logs.register("shared/", Access::NODES, false, memory.clone())
        .unwrap();
    logs.register("private/", Access::MEMBERS, false, memory)
        .unwrap();
    let server = QueryServer::new_with_commands_and_logs(
        16,
        limits,
        Timeouts::default(),
        2,
        commands,
        logs,
        None,
    )
    .unwrap();
    server.serve_collections(state.clone()).unwrap();
    server
        .handle(
            "shared",
            Access::NODES,
            RequestOptions::default(),
            |peer, args| async move {
                assert_eq!(peer.role, Role::Owner);
                assert_eq!(peer.key, Keypair::from_private([2; 32]).public);
                Ok(args)
            },
        )
        .unwrap();
    server
        .handle(
            "private",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { panic!("private query ran") },
        )
        .unwrap();
    let blobs = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    blobs
        .source("private/", Access::MEMBERS, false, Arc::new(PrivateBlob))
        .unwrap();
    server.serve_blobs(blobs).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let root = Signer::from_seed(&[9; 32]);
    let promoted = Signer::from_seed(&[77; 32]);
    let network = network_id(&root.public(), "keywire").unwrap();
    let time = now() + 1;
    let grant = record::sign(
        &root,
        &network,
        &RecordPayload {
            kind: 3,
            seq: time as u64,
            subject_noise_key: Keypair::from_private([2; 32]).public.to_vec().into(),
            subject_signing_key: promoted.public().to_vec().into(),
            name: "second owner".into(),
            node_id: vec![77; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    client_net
        .roster()
        .apply(std::slice::from_ref(&grant), time)
        .unwrap();
    server_net.roster().apply(&[grant], time).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        assert!(matches!(client.command([11; 16], "guest-only", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        client.command([12; 16], "members-and-nodes", b"").await.unwrap();
        assert_eq!(client.query("shared", b"hi").await.unwrap(), b"hi");
        for _ in 0..2 { client.command([1; 16], "deliver", b"ok").await.unwrap(); }
        assert!(matches!(client.command([2; 16], "deliver", b"no").await, Err(Error::Rejected(r)) if r.code == "invalid"));
        let mut log = client.subscribe_log("shared/a", LogFrom { tail: 2, ..Default::default() }).await.unwrap();
        let tail = log.next().await.unwrap();
        assert_eq!(tail.offset, 1);
        assert_eq!(tail.entries, [b"2".to_vec(), b"3".to_vec()]);
        let previous = client.read_log("shared/a", tail.epoch, tail.offset, 5, 1024).await.unwrap();
        assert_eq!(previous.offset, 0);
        assert_eq!(previous.entries, [b"1".to_vec()]);
        assert!(matches!(client.query("private", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.command([3; 16], "approve", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut private_log = client.subscribe_log("private/a", LogFrom::default()).await.unwrap();
        assert!(matches!(private_log.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.read_log("private/a", tail.epoch, 1, 1, 1024).await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut rows = client.subscribe("rows", None).await.unwrap();
        assert!(matches!(rows.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let error = client.read_blob("private/x", &mut Vec::new(), BlobRead::default()).await.unwrap_err();
        assert!(matches!(*error.error, Error::Failure(f) if f.code == "forbidden"));
        assert_eq!(runs.load(Ordering::SeqCst), 2);
    }).await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn open_row_and_log_subscriptions_read_for_the_current_peer_role() {
    use keywire::{
        network::Peer,
        roster::state::Role,
        state::{
            authorization::Authorizer,
            client::LogFrom,
            collections::{Collection, Declarations, RowView, ViewError},
            config::{Access, Timeouts},
            limits::Limits,
            logs::LogPage,
            owned::OwnedState,
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
            store::{MemLimits, MemStore, Page, Row},
        },
    };
    use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
    struct Source {
        rows: AtomicU8,
        logs: AtomicU8,
        reads: AtomicU64,
    }
    fn role_code(role: Role) -> u8 {
        match role {
            Role::Member => 1,
            Role::Owner => 2,
            Role::Guest => 3,
        }
    }
    impl RowView for Source {
        fn view_rows(
            &self,
            peer: &Peer,
            _: &str,
            after: u64,
            _: usize,
            _: usize,
        ) -> Result<Page, ViewError> {
            self.rows.store(role_code(peer.role), Ordering::SeqCst);
            let head = self.reads.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Page {
                epoch: [1; 16],
                floor: 0,
                head,
                rows: if after < head {
                    vec![Row {
                        id: "row".into(),
                        version: head,
                        data: b"x".to_vec(),
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
                more: false,
            })
        }
    }
    impl LogSource for Source {
        fn read_log(
            &self,
            _: QueryContext,
            peer: Peer,
            _: &str,
            _: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            self.logs.store(role_code(peer.role), Ordering::SeqCst);
            Ok(LogPage {
                epoch: [1; 16],
                start: 0,
                head: 0,
                entries: vec![],
            })
        }
    }
    let limits = Limits::default();
    let source = Arc::new(Source {
        rows: AtomicU8::new(0),
        logs: AtomicU8::new(0),
        reads: AtomicU64::new(0),
    });
    let mut view = Collection::owned("view", Access::MEMBERS | Access::NODES);
    view.view = Some(source.clone());
    let declarations = Declarations::new(vec![view], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let authorized = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let authorized = authorized.clone();
            move |_, request| {
                let authorized = authorized.clone();
                async move {
                    if request.peer.role == Role::Owner {
                        authorized.fetch_add(1, Ordering::SeqCst);
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let logs = LogRoutes::new(limits, 1).unwrap();
    logs.register(
        "events",
        Access::MEMBERS | Access::NODES,
        false,
        source.clone(),
    )
    .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, logs, Some(authorizer))
            .unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    let server_conn = accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut rows = client.subscribe("view", None).await.unwrap();
        rows.next().await.unwrap();
        let mut log = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        log.next().await.unwrap();
        assert_eq!(source.rows.load(Ordering::SeqCst), role_code(Role::Member));
        assert_eq!(source.logs.load(Ordering::SeqCst), role_code(Role::Member));
        let root = Signer::from_seed(&[9; 32]);
        let promoted = Signer::from_seed(&[78; 32]);
        let network = network_id(&root.public(), "keywire").unwrap();
        let time = now() + 1;
        let grant = record::sign(
            &root,
            &network,
            &RecordPayload {
                kind: 3,
                seq: time as u64,
                subject_noise_key: Keypair::from_private([2; 32]).public.to_vec().into(),
                subject_signing_key: promoted.public().to_vec().into(),
                name: "promoted".into(),
                node_id: vec![78; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        server_net.roster().apply(&[grant], time).unwrap();
        while !matches!(server_conn.admitted(), Some((Role::Owner, Role::Owner)))
            || authorized.load(Ordering::SeqCst) < 2
        {
            tokio::task::yield_now().await;
        }
        loop {
            state.views_changed();
            let row_role = source.rows.load(Ordering::SeqCst);
            let log_role = source.logs.load(Ordering::SeqCst);
            if row_role == role_code(Role::Owner) && log_role == role_code(Role::Owner) {
                break;
            }
            tokio::task::yield_now().await;
        }
        rows.close().await.unwrap();
        log.close().await.unwrap();
    })
    .await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn full_channel_window_bounds_the_forbidden_response() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use prost::Message;
    use std::sync::atomic::{AtomicBool, Ordering};
    fn frame_size(env: &state::Envelope) -> usize {
        4 + env.encoded_len()
    }
    fn message(size: usize) -> state::Envelope {
        state::Envelope {
            version: 0,
            body: Some(Body::ChannelMessage(state::ChannelMessage {
                data: vec![0; size].into(),
            })),
        }
    }
    let opened = state::Envelope {
        version: 1,
        body: Some(Body::ChannelOpened(state::ChannelOpened {})),
    };
    let mut left = keywire::mux::STREAM_WINDOW as usize - frame_size(&opened) - 8;
    let mut sizes = Vec::with_capacity(4);
    while left >= 16 {
        let mut size = (left - 16).min(400 << 10);
        while frame_size(&message(size)) > left {
            size -= 1;
        }
        while size < 400 << 10 && frame_size(&message(size + 1)) <= left {
            size += 1;
        }
        sizes.push(size);
        left -= frame_size(&message(size));
    }
    assert_eq!(left, 0);
    let limits = Limits::default();
    let timeouts = Timeouts {
        request: Duration::from_secs(1),
        ..Default::default()
    };
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move { allowed.load(Ordering::SeqCst) }
            }
        })
        .unwrap(),
    );
    let sent = Arc::new(tokio::sync::Notify::new());
    let routes = ChannelRoutes::new(limits, timeouts.request, 1).unwrap();
    routes
        .handle("fill", Access::MEMBERS, RequestOptions::default(), {
            let sent = sent.clone();
            move |_, _, _, channel| {
                let sent = sent.clone();
                let sizes = sizes.clone();
                async move {
                    for size in sizes {
                        channel
                            .send(&vec![0; size])
                            .await
                            .map_err(|_| ChannelHandlerError::Internal)?;
                    }
                    sent.notify_one();
                    let _ = channel.recv().await;
                    Ok(())
                }
            }
        })
        .unwrap();
    let server = QueryServer::new_with_authorizer(16, limits, timeouts, 1, authorizer).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 1,
                body: Some(Body::OpenChannel(state::OpenChannel {
                    name: "fill".into(),
                    payload: Vec::new().into(),
                })),
            },
            4096,
        )
        .await
        .unwrap();
        sent.notified().await;
        let started = std::time::Instant::now();
        allowed.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        stream.ended().await;
        assert!(started.elapsed() >= Duration::from_millis(500));
        while let Ok((env, _)) = async_wire::read(
            &stream,
            1 << 20,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        {
            assert!(!matches!(env.body, Some(Body::Failure(_))));
        }
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn reauthorization_refuses_only_matching_active_streams() {
    use keywire::state::{
        authorization::Authorizer,
        client::LogFrom,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        logs::{MemLogs, MemLogsLimits},
        owned::OwnedState,
        query_server::{ChannelHandlerError, ChannelRoutes, LogRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    for denied in ["rows", "events", "echo"] {
        let limits = Limits::default();
        let declarations =
            Declarations::new(vec![Collection::owned("rows", Access::MEMBERS)], limits, 1).unwrap();
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
            )
            .unwrap(),
        );
        let deny = Arc::new(std::sync::Mutex::new(None::<String>));
        let authorizer = Arc::new(
            Authorizer::new(limits, Duration::from_secs(2), {
                let deny = deny.clone();
                move |_, request| {
                    let deny = deny.clone();
                    async move { deny.lock().unwrap().as_deref() != Some(&request.name) }
                }
            })
            .unwrap(),
        );
        let logs = LogRoutes::new(limits, 1).unwrap();
        let memory = Arc::new(
            MemLogs::new(
                MemLogsLimits {
                    logs: 4,
                    entries: 8,
                    bytes: 1024,
                    name_bytes: 64,
                },
                {
                    let logs = logs.clone();
                    move |name| logs.notify(name)
                },
            )
            .unwrap(),
        );
        logs.register("events", Access::MEMBERS, false, memory.clone())
            .unwrap();
        let server =
            QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, logs, Some(authorizer))
                .unwrap();
        server.serve_collections(state.clone()).unwrap();
        let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
        channels
            .handle(
                "echo",
                Access::MEMBERS,
                RequestOptions::default(),
                |_, _, payload, channel| async move {
                    channel
                        .send(&payload)
                        .await
                        .map_err(|_| ChannelHandlerError::Internal)?;
                    while let Some(value) = channel
                        .recv()
                        .await
                        .map_err(|_| ChannelHandlerError::Internal)?
                    {
                        channel
                            .send(&value)
                            .await
                            .map_err(|_| ChannelHandlerError::Internal)?;
                    }
                    Ok(())
                },
            )
            .unwrap();
        server.serve_channels(channels).unwrap();
        let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), owner_key),
            server_net.accept_path(FramedStream::new(right))
        );
        let client = Client::new(dial.unwrap(), Options::default()).unwrap();
        accept.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), async {
            let mut rows = client.subscribe("rows", None).await.unwrap();
            assert!(rows.next().await.unwrap().synced);
            let mut log = client
                .subscribe_log("events", LogFrom::default())
                .await
                .unwrap();
            assert!(log.next().await.unwrap().synced);
            let channel = client.open_channel("echo", b"hi").await.unwrap();
            assert_eq!(channel.recv().await.unwrap(), Some(b"hi".to_vec()));
            *deny.lock().unwrap() = Some(denied.to_owned());
            server.reauthorize().await.unwrap();
            state.update(|tx| tx.put("rows", "a", b"one")).unwrap();
            memory.append("events", &[b"event"]).unwrap();
            let row_result = rows.next().await;
            if denied == "rows" {
                assert!(matches!(row_result, Err(Error::Failure(f)) if f.code == "forbidden"));
            } else {
                assert_eq!(row_result.unwrap().rows[0].data, b"one");
            }
            let log_result = log.next().await;
            if denied == "events" {
                assert!(matches!(log_result, Err(Error::Failure(f)) if f.code == "forbidden"));
            } else {
                assert_eq!(log_result.unwrap().entries, [b"event".to_vec()]);
            }
            let _ = channel.send(b"ping").await;
            let channel_result = channel.recv().await;
            if denied == "echo" {
                assert!(matches!(channel_result, Err(Error::Failure(f)) if f.code == "forbidden"));
            } else {
                assert_eq!(channel_result.unwrap(), Some(b"ping".to_vec()));
            }
        })
        .await;
        client_net.close();
        server_net.close();
        state.close_async().await.unwrap();
        result.unwrap();
    }
}

#[tokio::test]
async fn authorization_refuses_before_command_query_blob_and_subscription_sources() {
    use keywire::{
        network::Peer,
        state::{
            authorization::Authorizer,
            blob_client::BlobRead,
            collections::{Collection, Declarations},
            config::{Access, RequestOptions, Timeouts},
            limits::Limits,
            owned::{OwnedState, commands::Commands},
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, CommandRoutes, QueryContext,
                QueryServer,
            },
            store::{MemLimits, MemStore},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Source(Arc<AtomicUsize>);
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
    }
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("rows", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    state.update(|tx| tx.put("rows", "a", b"one")).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    routes
        .handle("command", Access::MEMBERS, RequestOptions::default(), {
            let calls = calls.clone();
            move |_, _, _, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        })
        .unwrap();
    let authorizer =
        Arc::new(Authorizer::new(limits, Duration::from_secs(1), |_, _| async { false }).unwrap());
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    server.serve_collections(state.clone()).unwrap();
    server
        .handle("query", Access::MEMBERS, RequestOptions::default(), {
            let calls = calls.clone();
            move |_, _| {
                let calls = calls.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![])
                }
            }
        })
        .unwrap();
    let blobs = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    blobs
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Source(calls.clone())),
        )
        .unwrap();
    server.serve_blobs(blobs).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        assert!(matches!(client.command([1; 16], "command", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.query("query", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let error = client.read_blob("blob/x", &mut Vec::new(), BlobRead::default()).await.unwrap_err();
        assert!(matches!(*error.error, Error::Failure(f) if f.code == "forbidden"));
        let mut rows = client.subscribe("rows", None).await.unwrap();
        assert!(matches!(rows.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }).await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn query_reports_application_internal_size_and_missing_errors() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryHandlerError, QueryServer, RefusalReason, Rejection},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[derive(Debug, thiserror::Error)]
    #[error("private handler failure")]
    struct HandlerFailure;
    let limits = Limits {
        max_query_args: 4,
        max_query_result: 4,
        ..Default::default()
    };
    let server = QueryServer::new(16, limits, Timeouts::default(), 3).unwrap();
    server
        .handle_fallible(
            "echo",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, mut args| async move {
                match args.as_slice() {
                    b"no" => Err(QueryHandlerError::Rejected(Rejection {
                        code: "invalid".into(),
                        message: "not that".into(),
                    })),
                    b"fail" => Err(QueryHandlerError::internal(HandlerFailure)),
                    b"big" => Ok(vec![0; 5]),
                    _ => {
                        args.reverse();
                        Ok(args)
                    }
                }
            },
        )
        .unwrap();
    let releases = Arc::new(AtomicUsize::new(0));
    server
        .handle_fallible_with_admission(
            "admitted",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { Err(QueryHandlerError::internal(HandlerFailure)) },
            {
                let releases = releases.clone();
                move |_, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    server
        .handle_fallible_with_context(
            "context",
            Access::MEMBERS,
            RequestOptions::default(),
            |ctx, _, _| async move {
                assert!(ctx.deadline().is_some());
                Err(QueryHandlerError::internal(HandlerFailure))
            },
            {
                let releases = releases.clone();
                move |_, _, _, _| {
                    let releases = releases.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            releases.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let causes = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let causes = causes.clone();
            move |_, _, _, reason| causes.lock().unwrap().push(reason.clone())
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(client.query("echo", b"abc").await.unwrap(), b"cba");
        for (name, args, code) in [
            ("none", b"x".as_slice(), "not_found"),
            ("echo", b"no".as_slice(), "invalid"),
            ("echo", b"fail".as_slice(), "internal"),
            ("echo", b"big".as_slice(), "internal"),
            ("echo", b"12345".as_slice(), "too_large"),
        ] {
            assert!(
                matches!(client.query(name, args).await, Err(Error::Failure(f)) if f.code == code)
            );
        }
        for name in ["admitted", "context"] {
            let Err(Error::Failure(failure)) = client.query(name, b"").await else {
                panic!("expected internal failure")
            };
            assert_eq!(failure.code, "internal");
            assert!(!failure.message.contains("private handler failure"));
        }
        while releases.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
        let causes = causes.lock().unwrap();
        assert!(causes.iter().any(
            |cause| matches!(cause, RefusalReason::Handler(error) if error.is::<HandlerFailure>())
        ));
    })
    .await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_concurrency_returns_busy_until_a_slot_is_released() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits {
        querying: 8,
        ..Default::default()
    };
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    let entered = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    server
        .handle("echo", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let release = release.clone();
            move |_, mut args| {
                let entered = entered.clone();
                let release = release.clone();
                async move {
                    entered.fetch_add(1, Ordering::SeqCst);
                    release.acquire().await.unwrap().forget();
                    args.reverse();
                    Ok(args)
                }
            }
        })
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Arc::new(Client::new(dial.unwrap(), Options::default()).unwrap());
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let client = client.clone();
            tasks.spawn(async move {
                assert_eq!(client.query("echo", b"wait").await.unwrap(), b"tiaw");
            });
        }
        while entered.load(Ordering::SeqCst) != 8 {
            tokio::task::yield_now().await;
        }
        assert!(
            matches!(client.query("echo", b"x").await, Err(Error::Failure(f)) if f.code == "busy")
        );
        release.add_permits(8);
        while let Some(task) = tasks.join_next().await {
            task.unwrap();
        }
    })
    .await;
    release.add_permits(8);
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn query_deadline_cancels_handler_before_releasing_admission() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 1).unwrap();
    let returned = Arc::new(AtomicBool::new(false));
    let releases = Arc::new(AtomicUsize::new(0));
    let early = Arc::new(AtomicBool::new(false));
    server
        .handle_with_context(
            "deadline_cancel",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let returned = returned.clone();
                move |mut context, _, _| {
                    let returned = returned.clone();
                    async move {
                        context.cancelled().await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        returned.store(true, Ordering::SeqCst);
                        Ok(Vec::new())
                    }
                }
            },
            {
                let (returned, releases, early) =
                    (returned.clone(), releases.clone(), early.clone());
                move |_, _, _, _| {
                    let (returned, releases, early) =
                        (returned.clone(), releases.clone(), early.clone());
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            if !returned.load(Ordering::SeqCst) {
                                early.store(true, Ordering::SeqCst);
                            }
                            releases.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let start = std::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(5), client.query("deadline_cancel", b""))
        .await
        .unwrap();
    assert!(matches!(result, Err(Error::Failure(f)) if f.code == "timeout"));
    assert!(start.elapsed() >= Duration::from_millis(900));
    tokio::time::timeout(Duration::from_secs(2), async {
        while releases.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(releases.load(Ordering::SeqCst), 1);
    assert!(returned.load(Ordering::SeqCst));
    assert!(!early.load(Ordering::SeqCst));
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn payload_caps_apply_before_admission_for_every_request_route() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, commands.clone(), None)
            .unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let options = RequestOptions {
        max_payload: Some(8),
        ..Default::default()
    };
    let admits = Arc::new(AtomicUsize::new(0));
    let releases = Arc::new(AtomicUsize::new(0));
    let empty = Arc::new(AtomicUsize::new(0));
    let admission = |size: usize,
                     admits: Arc<AtomicUsize>,
                     releases: Arc<AtomicUsize>,
                     empty: Arc<AtomicUsize>| async move {
        assert!(size == 8 || size == 0);
        admits.fetch_add(1, Ordering::SeqCst);
        if size == 0 {
            empty.fetch_add(1, Ordering::SeqCst);
        }
        Admission::accepted(Some(Box::new(move || {
            releases.fetch_add(1, Ordering::SeqCst);
        })))
    };
    server
        .handle_with_admission(
            "cap",
            Access::MEMBERS,
            options,
            |_, payload| async move { Ok(payload) },
            {
                let (admits, releases, empty) = (admits.clone(), releases.clone(), empty.clone());
                move |_, _, size| admission(size, admits.clone(), releases.clone(), empty.clone())
            },
        )
        .unwrap();
    commands
        .handle_with_admission("cap", Access::MEMBERS, options, |_, _, _, _, _| Ok(()), {
            let (admits, releases, empty) = (admits.clone(), releases.clone(), empty.clone());
            move |_, _, _, size| admission(size, admits.clone(), releases.clone(), empty.clone())
        })
        .unwrap();
    channels
        .handle_with_admission(
            "cap",
            Access::MEMBERS,
            options,
            |_, _, payload, channel| async move {
                channel
                    .send(&payload)
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)
            },
            {
                let (admits, releases, empty) = (admits.clone(), releases.clone(), empty.clone());
                move |_, _, _, size| {
                    admission(size, admits.clone(), releases.clone(), empty.clone())
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let raw = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(&raw, &state::Envelope { version: 1, body: Some(Body::Query(state::Query { name: "cap".into(), args: vec![0; 9].into() })) }, 4096).await.unwrap();
        let counts = wire::Counts { page_entries: 16, max_collections: 16 };
        let (reply, _) = async_wire::read(&raw, 4096, counts).await.unwrap();
        assert!(matches!(reply.body, Some(Body::Failure(f)) if f.code == "too_large"));
        assert!(matches!(async_wire::read(&raw, 4096, counts).await, Err(wire::Error::Eof)));
        const DECLARED: usize = 32 * 1024;
        let bodies = [
            Body::Query(state::Query { name: "cap".into(), args: vec![0; DECLARED].into() }),
            Body::Command(state::Command { id: vec![5;16].into(), name: "cap".into(), payload: vec![0; DECLARED].into() }),
            Body::OpenChannel(state::OpenChannel { name: "cap".into(), payload: vec![0; DECLARED].into() }),
        ];
        for body in bodies {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let mut frame = Vec::new();
            wire::write(&mut frame, &state::Envelope { version: 1, body: Some(body) }, 65536).unwrap();
            let head = &frame[..frame.len() - DECLARED];
            let mut written = 0;
            while written < head.len() { written += stream.write(&head[written..]).await.unwrap(); }
            let (reply, _) = async_wire::read(&stream, 4096, counts).await.unwrap();
            assert!(matches!(reply.body, Some(Body::Failure(f)) if f.code == "too_large"));
        }
        assert_eq!(admits.load(Ordering::SeqCst), 0);
        let at = b"12345678";
        let past = b"123456789";
        assert_eq!(client.query("cap", at).await.unwrap(), at);
        assert!(matches!(client.query("cap", past).await, Err(Error::Failure(f)) if f.code == "too_large"));
        let channel = client.open_channel("cap", at).await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), Some(at.to_vec()));
        assert!(matches!(client.open_channel("cap", past).await, Err(Error::Failure(f)) if f.code == "too_large"));
        client.command([1; 16], "cap", at).await.unwrap();
        assert!(matches!(client.command([2; 16], "cap", past).await, Err(Error::Failure(f)) if f.code == "too_large"));
        client.command([3; 16], "cap", b"").await.unwrap();
        while releases.load(Ordering::SeqCst) < 4 { tokio::task::yield_now().await; }
        assert_eq!(admits.load(Ordering::SeqCst), 4);
        assert_eq!(releases.load(Ordering::SeqCst), 4);
        assert_eq!(empty.load(Ordering::SeqCst), 1);
    }).await.unwrap();
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn outcome_authorization_checks_the_recorded_name_and_hides_status_on_denial() {
    use keywire::state::{
        authorization::{Authorizer, Kind},
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        3,
    )
    .unwrap();
    routes
        .handle(
            "quick",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    routes
        .handle(
            "other",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    routes
        .handle("slow", Access::MEMBERS, RequestOptions::default(), {
            let (entered, release_rx) = (entered.clone(), release_rx.clone());
            move |_, _, _, _, _| {
                entered.notify_one();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Ok(())
            }
        })
        .unwrap();
    let deny_all = Arc::new(AtomicBool::new(false));
    let deny_quick = Arc::new(AtomicBool::new(false));
    let names = Arc::new(AtomicU8::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let (deny_all, deny_quick, names) =
                (deny_all.clone(), deny_quick.clone(), names.clone());
            move |_, request| {
                let (deny_all, deny_quick, names) =
                    (deny_all.clone(), deny_quick.clone(), names.clone());
                async move {
                    if request.kind != Kind::ReadOutcome {
                        return true;
                    }
                    let bit = match request.name.as_str() {
                        "" => 1,
                        "quick" => 2,
                        "slow" => 4,
                        "other" => 8,
                        _ => 16,
                    };
                    names.fetch_or(bit, Ordering::SeqCst);
                    !deny_all.load(Ordering::SeqCst)
                        && !(request.name == "quick" && deny_quick.load(Ordering::SeqCst))
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        client.command([1; 16], "quick", b"").await.unwrap();
        client.command([3; 16], "other", b"").await.unwrap();
        assert_eq!(client.outcome([9; 16]).await.unwrap().outcome, Outcome::Unknown);
        assert!(names.load(Ordering::SeqCst) & 1 != 0, "unknown outcomes must use an empty name");
        assert!(matches!(client.outcome([1; 16]).await.unwrap().outcome, Outcome::Accepted(_)));
        assert!(names.load(Ordering::SeqCst) & 2 != 0);
        deny_quick.store(true, Ordering::SeqCst);
        assert!(matches!(client.outcome([1; 16]).await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.outcome([3; 16]).await.unwrap().outcome, Outcome::Accepted(_)));
        assert!(names.load(Ordering::SeqCst) & 8 != 0);
        deny_quick.store(false, Ordering::SeqCst);
        let slow = client.command([2; 16], "slow", b"");
        tokio::pin!(slow);
        tokio::select! { _ = entered.notified() => {}, result = &mut slow => panic!("command ended early: {result:?}") }
        assert_eq!(client.outcome([2; 16]).await.unwrap().outcome, Outcome::Pending);
        deny_all.store(true, Ordering::SeqCst);
        let mut denied = Vec::with_capacity(3);
        for id in [[1; 16], [2; 16], [9; 16]] {
            match client.outcome(id).await {
                Err(Error::Failure(f)) => { assert_eq!(f.code, "forbidden"); denied.push((f.code, f.message)); }
                result => panic!("outcome authorization failed: {result:?}"),
            }
        }
        assert_eq!(denied[0], denied[1]);
        assert_eq!(denied[1], denied[2]);
        release_tx.send(()).unwrap();
        slow.await.unwrap();
        deny_all.store(false, Ordering::SeqCst);
        assert!(matches!(client.outcome([2; 16]).await.unwrap().outcome, Outcome::Accepted(_)));
        assert_eq!(names.load(Ordering::SeqCst) & 7, 7);
        assert_eq!(names.load(Ordering::SeqCst) & 16, 0);
    }).await;
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn outcome_is_forbidden_when_only_owner_commands_are_registered() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    routes
        .handle(
            "owner",
            Access::NODES,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    assert!(
        matches!(client.outcome([1; 16]).await, Err(Error::Failure(f)) if f.code == "forbidden")
    );
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn response_text_bounds_apply_to_failures_rejections_and_outcomes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn fields(index: usize) -> (String, String) {
        match index {
            0 => ("a".into(), "".into()),
            1 => ("z".repeat(64), "m".repeat(256)),
            2 => ("no_room_9".into(), "é".repeat(128)),
            3 => ("".into(), "m".into()),
            4 => ("A".into(), "m".into()),
            5 => ("a-b".into(), "m".into()),
            6 => ("z".repeat(65), "m".into()),
            7 => ("no".into(), "m".repeat(257)),
            8 => ("no".into(), "é".repeat(129)),
            _ => ("no".into(), "😀".repeat(65)),
        }
    }
    let selected = Arc::new(AtomicUsize::new(0));
    let extension = Extension::new(16, {
        let selected = selected.clone();
        move |_, stream| {
            let selected = selected.clone();
            async move {
                let (request, _) = async_wire::read(
                    &stream,
                    4096,
                    wire::Counts {
                        page_entries: 16,
                        max_collections: 16,
                    },
                )
                .await
                .unwrap();
                let (code, message) = fields(selected.load(Ordering::SeqCst));
                let body = match request.body.unwrap() {
                    Body::Command(command) if command.name == "reject" => {
                        Body::CommandResult(state::CommandResult {
                            outcome: Some(state::command_result::Outcome::Rejected(
                                state::Rejected { code, message },
                            )),
                        })
                    }
                    Body::ReadOutcome(_) => Body::OutcomeResult(state::OutcomeResult {
                        outcome_epoch: vec![7; 16].into(),
                        digest: vec![9; 32].into(),
                        outcome: Some(state::outcome_result::Outcome::Rejected(state::Rejected {
                            code,
                            message,
                        })),
                    }),
                    _ => Body::Failure(state::Failure {
                        code,
                        message,
                        supported: vec![],
                    }),
                };
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 1,
                        body: Some(body),
                    },
                    4096,
                )
                .await
                .unwrap();
                stream.close_write().await.unwrap();
            }
        }
    })
    .unwrap();
    let (client_net, server_net, owner_key) = networks(extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        for index in 0..10 {
            selected.store(index, Ordering::SeqCst);
            let (code, message) = fields(index);
            let valid = index < 3;
            let rejected = client.command([1;16], "reject", b"").await;
            if valid { assert!(matches!(rejected, Err(Error::Rejected(r)) if r.code == code && r.message == message)); }
            else { assert!(matches!(rejected, Err(Error::OutcomeUnknown(error)) if matches!(*error, Error::InvalidExchange))); }
            let failure = client.command([2;16], "failure", b"").await;
            if valid { assert!(matches!(failure, Err(Error::Failure(f)) if f.code == code && f.message == message)); }
            else { assert!(matches!(failure, Err(Error::OutcomeUnknown(error)) if matches!(*error, Error::InvalidExchange))); }
            let query = client.query("q", b"").await;
            if valid { assert!(matches!(query, Err(Error::Failure(f)) if f.code == code && f.message == message)); }
            else { assert!(matches!(query, Err(Error::InvalidExchange))); }
            let outcome = client.outcome([3;16]).await;
            if valid { assert!(matches!(outcome, Ok(status) if matches!(status.outcome, Outcome::Rejected(digest, ref r) if digest == [9; 32] && r.code == code && r.message == message))); }
            else { assert!(matches!(outcome, Err(Error::InvalidExchange))); }
        }
    }).await.unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn outcome_read_uses_committed_snapshot_during_another_update() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    routes
        .handle(
            "quick",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, tx| tx.put("items", "q", b"").map_err(Into::into),
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    client.command([1; 16], "quick", b"").await.unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let update = {
        let (state, entered) = (state.clone(), entered.clone());
        tokio::task::spawn_blocking(move || {
            state.update(|tx| {
                entered.notify_one();
                release_rx
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| keywire::state::owned::Error::Stopped)?;
                tx.put("items", "u", b"")
            })
        })
    };
    entered.notified().await;
    let result = tokio::time::timeout(Duration::from_secs(2), client.outcome([1; 16])).await;
    release_tx.send(()).unwrap();
    update.await.unwrap().unwrap();
    assert!(matches!(
        result.unwrap().unwrap().outcome,
        Outcome::Accepted(_)
    ));
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn admission_refuses_all_routes_before_payload_is_read() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer, Rejection},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, commands.clone(), None)
            .unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let internal = Arc::new(AtomicBool::new(false));
    let decision = |name: String,
                    size: usize,
                    asked: Arc<AtomicUsize>,
                    internal: Arc<AtomicBool>| async move {
        assert_eq!(name, "r");
        assert!(size == 1000 || size == 1);
        asked.fetch_add(1, Ordering::SeqCst);
        if internal.load(Ordering::SeqCst) {
            Admission::internal(None)
        } else {
            Admission::rejected(
                Rejection {
                    code: "over_quota".into(),
                    message: "try later".into(),
                },
                None,
            )
        }
    };
    server
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { panic!("query ran") },
            {
                let (asked, internal) = (asked.clone(), internal.clone());
                move |_, name, size| {
                    decision(name.to_owned(), size, asked.clone(), internal.clone())
                }
            },
        )
        .unwrap();
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| panic!("command ran"),
            {
                let (asked, internal) = (asked.clone(), internal.clone());
                move |_, _, name, size| {
                    decision(name.to_owned(), size, asked.clone(), internal.clone())
                }
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _| async { panic!("channel ran") },
            {
                let (asked, internal) = (asked.clone(), internal.clone());
                move |_, _, name, size| {
                    decision(name.to_owned(), size, asked.clone(), internal.clone())
                }
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let bodies = [
            Body::Query(state::Query { name: "r".into(), args: vec![0; 1000].into() }),
            Body::Command(state::Command { id: vec![8;16].into(), name: "r".into(), payload: vec![0; 1000].into() }),
            Body::OpenChannel(state::OpenChannel { name: "r".into(), payload: vec![0; 1000].into() }),
        ];
        for body in bodies {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let mut frame = Vec::new(); wire::write(&mut frame, &state::Envelope { version: 1, body: Some(body) }, 4096).unwrap();
            let head = &frame[..frame.len() - 1000]; let mut written = 0;
            while written < head.len() { written += stream.write(&head[written..]).await.unwrap(); }
            let (reply, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 16, max_collections: 16 }).await.unwrap();
            assert!(matches!(reply.body, Some(Body::Failure(f)) if f.code == "over_quota" && f.message == "try later"));
        }
        assert!(matches!(client.query("r", b"x").await, Err(Error::Failure(f)) if f.code == "over_quota" && f.message == "try later"));
        assert!(matches!(client.command([9;16], "r", b"x").await, Err(Error::Failure(f)) if f.code == "over_quota"));
        assert!(matches!(client.open_channel("r", b"x").await, Err(Error::Failure(f)) if f.code == "over_quota"));
        internal.store(true, Ordering::SeqCst);
        assert!(matches!(client.query("r", b"x").await, Err(Error::Failure(f)) if f.code == "internal"));
        assert_eq!(asked.load(Ordering::SeqCst), 7);
    }).await.unwrap();
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn unauthorized_requests_never_reach_admission_or_payload_checks() {
    use keywire::state::{
        authorization::Authorizer,
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        2,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 2).unwrap();
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), |_, request| async move {
            request.name != "r"
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        2,
        commands.clone(),
        Some(authorizer),
    )
    .unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let options = RequestOptions {
        max_payload: Some(8),
        ..Default::default()
    };
    for (name, access) in [("r", Access::MEMBERS), ("nodes", Access::NODES)] {
        server
            .handle_with_admission(
                name,
                access,
                options,
                |_, _| async { panic!("unauthorized query ran") },
                {
                    let asked = asked.clone();
                    move |_, _, _| {
                        let asked = asked.clone();
                        async move {
                            asked.fetch_add(1, Ordering::SeqCst);
                            Admission::accepted(None)
                        }
                    }
                },
            )
            .unwrap();
        commands
            .handle_with_admission(
                name,
                access,
                options,
                |_, _, _, _, _| panic!("unauthorized command ran"),
                {
                    let asked = asked.clone();
                    move |_, _, _, _| {
                        let asked = asked.clone();
                        async move {
                            asked.fetch_add(1, Ordering::SeqCst);
                            Admission::accepted(None)
                        }
                    }
                },
            )
            .unwrap();
        channels
            .handle_with_admission(
                name,
                access,
                options,
                |_, _, _, _| async { panic!("unauthorized channel ran") },
                {
                    let asked = asked.clone();
                    move |_, _, _, _| {
                        let asked = asked.clone();
                        async move {
                            asked.fetch_add(1, Ordering::SeqCst);
                            Admission::accepted(None)
                        }
                    }
                },
            )
            .unwrap();
    }
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        for name in ["r", "nodes"] {
            assert!(matches!(client.query(name, b"x").await, Err(Error::Failure(f)) if f.code == "forbidden"));
            assert!(matches!(client.command([1;16], name, b"x").await, Err(Error::Failure(f)) if f.code == "forbidden"));
            assert!(matches!(client.open_channel(name, b"x").await, Err(Error::Failure(f)) if f.code == "forbidden"));
            assert!(matches!(client.query(name, b"123456789").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        }
        assert_eq!(asked.load(Ordering::SeqCst), 0);
    }).await.unwrap();
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn cut_payloads_and_lost_connections_release_admission_once() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, commands.clone(), None)
            .unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(AtomicUsize::new(0));
    let decision = |size: usize, admitted: Arc<tokio::sync::Notify>, released: Arc<AtomicUsize>| async move {
        assert_eq!(size, 1000);
        admitted.notify_one();
        Admission::accepted(Some(Box::new(move || {
            released.fetch_add(1, Ordering::SeqCst);
        })))
    };
    server
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { panic!("query ran") },
            {
                let (admitted, released) = (admitted.clone(), released.clone());
                move |_, _, size| decision(size, admitted.clone(), released.clone())
            },
        )
        .unwrap();
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| panic!("command ran"),
            {
                let (admitted, released) = (admitted.clone(), released.clone());
                move |_, _, _, size| decision(size, admitted.clone(), released.clone())
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _| async { panic!("channel ran") },
            {
                let (admitted, released) = (admitted.clone(), released.clone());
                move |_, _, _, size| decision(size, admitted.clone(), released.clone())
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        let bodies = [
            Body::Query(state::Query {
                name: "r".into(),
                args: vec![0; 1000].into(),
            }),
            Body::OpenChannel(state::OpenChannel {
                name: "r".into(),
                payload: vec![0; 1000].into(),
            }),
            Body::Command(state::Command {
                id: vec![1; 16].into(),
                name: "r".into(),
                payload: vec![0; 1000].into(),
            }),
            Body::Command(state::Command {
                id: vec![2; 16].into(),
                name: "r".into(),
                payload: vec![0; 1000].into(),
            }),
        ];
        for (index, body) in bodies.into_iter().enumerate() {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let mut frame = Vec::new();
            wire::write(
                &mut frame,
                &state::Envelope {
                    version: 1,
                    body: Some(body),
                },
                4096,
            )
            .unwrap();
            let prefix = &frame[..frame.len() - 500];
            let mut written = 0;
            while written < prefix.len() {
                written += stream.write(&prefix[written..]).await.unwrap();
            }
            admitted.notified().await;
            if index == 3 {
                client_net.close();
            } else {
                stream.close_write().await.unwrap();
                let error = stream.read(&mut [0; 1]).await.unwrap_err();
                let keywire::connection_stream::StreamError::Io(error) = error else {
                    panic!("unexpected stream error")
                };
                assert_eq!(
                    error
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                    Some(&keywire::mux::ResetError {
                        code: 0,
                        remote: true
                    })
                );
            }
            while released.load(Ordering::SeqCst) < index + 1 {
                tokio::task::yield_now().await;
            }
            assert_eq!(released.load(Ordering::SeqCst), index + 1);
        }
    })
    .await
    .unwrap();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn admission_release_waits_for_cancelled_handlers_to_return() {
    use keywire::state::{
        authorization::Authorizer,
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{
            OwnedState,
            commands::{Commands, HandlerError},
        },
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move { allowed.load(Ordering::SeqCst) }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        commands.clone(),
        Some(authorizer),
    )
    .unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let started = Arc::new(AtomicUsize::new(0));
    let returned = Arc::new(AtomicUsize::new(0));
    let releases = Arc::new(AtomicUsize::new(0));
    let early = Arc::new(AtomicBool::new(false));
    let admit = |returned: Arc<AtomicUsize>, releases: Arc<AtomicUsize>, early: Arc<AtomicBool>| async move {
        Admission::accepted(Some(Box::new(move || {
            let count = releases.fetch_add(1, Ordering::SeqCst) + 1;
            if returned.load(Ordering::SeqCst) < count {
                early.store(true, Ordering::SeqCst);
            }
        })))
    };
    server
        .handle_with_context(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let (started, returned) = (started.clone(), returned.clone());
                move |mut context, _, _| {
                    let (started, returned) = (started.clone(), returned.clone());
                    async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        context.cancelled().await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        returned.fetch_add(1, Ordering::SeqCst);
                        Ok(Vec::new())
                    }
                }
            },
            {
                let (returned, releases, early) =
                    (returned.clone(), releases.clone(), early.clone());
                move |_, _, _, _| admit(returned.clone(), releases.clone(), early.clone())
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let (started, returned) = (started.clone(), returned.clone());
                move |mut context, _, _, _| {
                    let (started, returned) = (started.clone(), returned.clone());
                    async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        context.cancelled().await;
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        returned.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let (returned, releases, early) =
                    (returned.clone(), releases.clone(), early.clone());
                move |_, _, _, _| admit(returned.clone(), releases.clone(), early.clone())
            },
        )
        .unwrap();
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let (started, returned) = (started.clone(), returned.clone());
                move |context, _, _, _, _| {
                    started.fetch_add(1, Ordering::SeqCst);
                    while !context.is_cancelled() {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                    returned.fetch_add(1, Ordering::SeqCst);
                    Err(HandlerError::Failed(keywire::state::owned::Error::Stopped))
                }
            },
            {
                let (returned, releases, early) =
                    (returned.clone(), releases.clone(), early.clone());
                move |_, _, _, _| admit(returned.clone(), releases.clone(), early.clone())
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    let client = Client::new(conn.clone(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        let channel = conn.open_extension_stream(16, false).await.unwrap();
        async_wire::write(&channel, &state::Envelope { version: 1, body: Some(Body::OpenChannel(state::OpenChannel { name: "r".into(), payload: vec![].into() })) }, 4096).await.unwrap();
        let (opened, _) = async_wire::read(&channel, 4096, wire::Counts { page_entries: 16, max_collections: 16 }).await.unwrap();
        assert!(matches!(opened.body, Some(Body::ChannelOpened(_))));
        while started.load(Ordering::SeqCst) < 1 { tokio::task::yield_now().await; }
        channel.reset(0).await.unwrap();
        while releases.load(Ordering::SeqCst) < 1 { tokio::task::yield_now().await; }
        let query = client.query("r", b""); tokio::pin!(query);
        loop { tokio::select! { result = &mut query => panic!("query ended early: {result:?}"), _ = tokio::task::yield_now() => {} } if started.load(Ordering::SeqCst) >= 2 { break; } }
        allowed.store(false, Ordering::SeqCst); server.reauthorize().await.unwrap();
        assert!(matches!(query.await, Err(Error::Failure(f)) if f.code == "forbidden"));
        while releases.load(Ordering::SeqCst) < 2 { tokio::task::yield_now().await; }
        allowed.store(true, Ordering::SeqCst); server.reauthorize().await.unwrap();
        let query = client.query("r", b""); let command = client.command([1;16], "r", b""); tokio::pin!(query); tokio::pin!(command);
        loop { tokio::select! { result = &mut query => panic!("query ended early: {result:?}"), result = &mut command => panic!("command ended early: {result:?}"), _ = tokio::task::yield_now() => {} } if started.load(Ordering::SeqCst) >= 4 { break; } }
        client_net.close();
        let _ = tokio::join!(query, command);
        while releases.load(Ordering::SeqCst) < 4 { tokio::task::yield_now().await; }
        assert_eq!(returned.load(Ordering::SeqCst), 4);
        assert_eq!(releases.load(Ordering::SeqCst), 4);
        assert!(!early.load(Ordering::SeqCst));
    }).await.unwrap();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn log_routes_choose_longest_prefix_and_history_handles_mid_read_trim() {
    use keywire::{
        network::Peer,
        state::{
            client::LogFrom,
            config::{Access, Timeouts},
            limits::Limits,
            logs::{LogPage, MemLogs, MemLogsLimits},
            query_server::{LogError, LogRoutes, LogSource, QueryContext, QueryServer},
        },
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Trimming {
        logs: Arc<MemLogs>,
        armed: AtomicBool,
    }
    impl LogSource for Trimming {
        fn read_log(
            &self,
            _: QueryContext,
            _: Peer,
            name: &str,
            from: u64,
            count: usize,
            bytes: usize,
        ) -> Result<LogPage, LogError> {
            if from < 8 && self.armed.swap(false, Ordering::SeqCst) {
                for _ in 0..6 {
                    self.logs
                        .append(name, &[&[255]])
                        .map_err(|_| LogError::Internal)?;
                }
            }
            self.logs
                .read(name, from, count, bytes)
                .map_err(|_| LogError::Internal)
        }
    }
    let limits = Limits {
        page_bytes: 1024,
        ..Default::default()
    };
    let routes = LogRoutes::new(limits, 3).unwrap();
    let make = |entries| {
        Arc::new(
            MemLogs::new(
                MemLogsLimits {
                    logs: 2,
                    entries,
                    bytes: 1 << 20,
                    name_bytes: 64,
                },
                |_| {},
            )
            .unwrap(),
        )
    };
    let outer = make(10);
    let inner = make(10);
    let trim_log = make(10);
    outer.append("tx/a", &[b"outer"]).unwrap();
    inner.append("tx/a", &[b"inner"]).unwrap();
    for n in 0..10u8 {
        trim_log.append("trim", &[&[n; 400]]).unwrap();
    }
    let epoch = trim_log.read("trim", 0, 1, 1024).unwrap().epoch;
    let trim = Arc::new(Trimming {
        logs: trim_log,
        armed: AtomicBool::new(true),
    });
    routes.register("", Access::MEMBERS, false, outer).unwrap();
    routes
        .register("tx/", Access::MEMBERS, false, inner)
        .unwrap();
    routes
        .register("trim", Access::MEMBERS, false, trim)
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, routes, None).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut sub = client
            .subscribe_log("tx/a", LogFrom::default())
            .await
            .unwrap();
        let batch = sub.next().await.unwrap();
        assert_eq!(batch.entries, vec![b"inner".to_vec()]);
        sub.close().await.unwrap();
        let batch = client.read_log("trim", epoch, 10, 10, 4096).await.unwrap();
        assert_eq!(batch.offset, 6);
        assert_eq!(
            batch
                .entries
                .iter()
                .map(|entry| entry[0])
                .collect::<Vec<_>>(),
            [6, 7, 8, 9]
        );
    })
    .await
    .unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn payload_read_deadline_covers_query_command_and_channel() {
    use keywire::state::{
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::from_secs(30),
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::from_secs(30), 1).unwrap();
    let timeouts = Timeouts {
        request: Duration::from_secs(30),
        ..Default::default()
    };
    let server =
        QueryServer::new_with_commands(16, limits, timeouts, 1, commands.clone(), None).unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let options = RequestOptions {
        read_timeout: Some(Duration::from_secs(10)),
        deadline: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(AtomicUsize::new(0));
    let decision = |size: usize, admitted: Arc<tokio::sync::Notify>, released: Arc<AtomicUsize>| async move {
        assert_eq!(size, 1000);
        admitted.notify_one();
        Admission::accepted(Some(Box::new(move || {
            released.fetch_add(1, Ordering::SeqCst);
        })))
    };
    server
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            options,
            |_, _| async { panic!("incomplete query ran") },
            {
                let (admitted, released) = (admitted.clone(), released.clone());
                move |_, _, size| decision(size, admitted.clone(), released.clone())
            },
        )
        .unwrap();
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            options,
            |_, _, _, _, _| panic!("incomplete command ran"),
            {
                let (admitted, released) = (admitted.clone(), released.clone());
                move |_, _, _, size| decision(size, admitted.clone(), released.clone())
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            options,
            |_, _, _, _| async { panic!("incomplete channel ran") },
            {
                let (admitted, released) = (admitted.clone(), released.clone());
                move |_, _, _, size| decision(size, admitted.clone(), released.clone())
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        let bodies = [
            Body::Query(state::Query {
                name: "r".into(),
                args: vec![0; 1000].into(),
            }),
            Body::Command(state::Command {
                id: vec![1; 16].into(),
                name: "r".into(),
                payload: vec![0; 1000].into(),
            }),
            Body::OpenChannel(state::OpenChannel {
                name: "r".into(),
                payload: vec![0; 1000].into(),
            }),
        ];
        for (index, body) in bodies.into_iter().enumerate() {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let mut frame = Vec::new();
            wire::write(
                &mut frame,
                &state::Envelope {
                    version: 1,
                    body: Some(body),
                },
                4096,
            )
            .unwrap();
            let head = &frame[..frame.len() - 1000];
            let mut written = 0;
            while written < head.len() {
                written += stream.write(&head[written..]).await.unwrap();
            }
            admitted.notified().await;
            let started = std::time::Instant::now();
            for _ in 0..5 {
                stream.write(&[0]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if index == 1 {
                let error = stream.read(&mut [0; 1]).await.unwrap_err();
                let keywire::connection_stream::StreamError::Io(error) = error else {
                    panic!("unexpected stream error")
                };
                assert_eq!(
                    error
                        .get_ref()
                        .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                    Some(&keywire::mux::ResetError {
                        code: 1,
                        remote: true
                    })
                );
            } else {
                let (reply, _) = async_wire::read(
                    &stream,
                    4096,
                    wire::Counts {
                        page_entries: 16,
                        max_collections: 16,
                    },
                )
                .await
                .unwrap();
                assert!(matches!(reply.body, Some(Body::Failure(f)) if f.code == "timeout"));
            }
            assert!(started.elapsed() >= Duration::from_millis(800));
            while released.load(Ordering::SeqCst) < index + 1 {
                tokio::task::yield_now().await;
            }
            assert_eq!(released.load(Ordering::SeqCst), index + 1);
        }
    })
    .await
    .unwrap();
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn blob_client_rejects_forged_hashes_corrupt_chunks_and_short_or_crossing_pages() {
    use keywire::state::{blob_client::BlobRead, blobtree, limits::Limits};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let selected = Arc::new(AtomicUsize::new(0));
    let data = Arc::new((0..131_072).map(|n| (n % 251) as u8).collect::<Vec<_>>());
    let (digest, hashes) = blobtree::hash_blob(data.as_slice(), data.len() as u64, 65_536).unwrap();
    let extension = Extension::new(16, {
        let (selected, data) = (selected.clone(), data.clone());
        move |_, stream| {
            let (selected, data, hashes) = (selected.clone(), data.clone(), hashes.clone());
            async move {
                let _ = async_wire::read(
                    &stream,
                    4096,
                    wire::Counts {
                        page_entries: 16,
                        max_collections: 16,
                    },
                )
                .await
                .unwrap();
                let versioned = |version, body| state::Envelope {
                    version,
                    body: Some(body),
                };
                if async_wire::write(
                    &stream,
                    &versioned(
                        1,
                        Body::BlobHead(state::BlobHead {
                            size: data.len() as u64,
                            digest: digest.to_vec().into(),
                        }),
                    ),
                    262_144,
                )
                .await
                .is_err()
                {
                    return;
                }
                let mode = selected.load(Ordering::SeqCst);
                let mut list = hashes.concat();
                if mode == 0 {
                    list[32] ^= 1;
                }
                if async_wire::write(
                    &stream,
                    &versioned(
                        0,
                        Body::BlobHashes(state::BlobHashes {
                            hashes: list.into(),
                        }),
                    ),
                    262_144,
                )
                .await
                .is_err()
                {
                    return;
                }
                let mut page = data[..if mode == 2 { 65_537 } else { 65_536 }].to_vec();
                if mode == 1 {
                    page[5] ^= 1;
                }
                let _ = async_wire::write(
                    &stream,
                    &versioned(0, Body::Blob(state::Blob { data: page.into() })),
                    262_144,
                )
                .await;
                let _ = stream.close_write().await;
            }
        }
    })
    .unwrap();
    let (client_net, server_net, owner_key) = networks(extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits: Limits {
                chunk_size: 65_536,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        for mode in 0..4 {
            selected.store(mode, Ordering::SeqCst);
            let mut output = Vec::with_capacity(data.len());
            let failure = client
                .read_blob("blob/x", &mut output, BlobRead::default())
                .await
                .unwrap_err();
            match mode {
                0 => assert!(matches!(*failure.error, Error::Failure(f) if f.code == "digest")),
                1 => assert!(matches!(*failure.error, Error::Failure(f) if f.code == "corrupt")),
                2 => assert!(matches!(*failure.error, Error::InvalidExchange)),
                _ => assert!(matches!(*failure.error, Error::Failure(f) if f.code == "short")),
            }
            if mode == 3 {
                assert_eq!(output, data[..65_536]);
            } else {
                assert!(output.is_empty());
            }
        }
    })
    .await
    .unwrap();
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn blob_upload_refuses_a_source_changed_after_hashing() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        io::{self, Seek, SeekFrom},
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
    struct Changing {
        inner: std::io::Cursor<Vec<u8>>,
        hashed: bool,
    }
    impl AsyncRead for Changing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let position = self.inner.position() as usize;
            let n = output
                .remaining()
                .min(self.inner.get_ref().len().saturating_sub(position));
            if n != 0 {
                output.put_slice(&self.inner.get_ref()[position..position + n]);
                if self.hashed && position >= 2 * 65_536 {
                    let start = output.filled().len() - n;
                    output.filled_mut()[start] ^= 1;
                }
                self.inner.set_position((position + n) as u64);
                if position + n == self.inner.get_ref().len() {
                    self.hashed = true;
                }
            }
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncSeek for Changing {
        fn start_seek(mut self: Pin<&mut Self>, position: SeekFrom) -> io::Result<()> {
            self.inner.seek(position).map(|_| ())
        }
        fn poll_complete(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<u64>> {
            Poll::Ready(Ok(self.inner.position()))
        }
    }
    struct Sink {
        written: Arc<AtomicUsize>,
        aborts: Arc<AtomicUsize>,
        commits: Arc<AtomicUsize>,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Self {
                written: self.written.clone(),
                aborts: self.aborts.clone(),
                commits: self.commits.clone(),
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(&mut self, _: QueryContext, _: u64, _: &[u8]) -> Result<(), BlobError> {
            self.written.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    let written = Arc::new(AtomicUsize::new(0));
    let aborts = Arc::new(AtomicUsize::new(0));
    let commits = Arc::new(AtomicUsize::new(0));
    routes
        .sink(
            "upload/",
            Access::MEMBERS,
            Arc::new(Sink {
                written: written.clone(),
                aborts: aborts.clone(),
                commits: commits.clone(),
            }),
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let mut source = Changing {
        inner: std::io::Cursor::new(vec![7; 3 * 65_536]),
        hashed: false,
    };
    assert!(
        matches!(client.write_blob("upload/", &mut source, 3 * 65_536).await, Err(Error::Failure(f)) if f.code == "changed")
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while aborts.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    assert!(written.load(Ordering::SeqCst) <= 2);
    assert_eq!(commits.load(Ordering::SeqCst), 0);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn resumed_blob_upload_is_reauthorized_before_sink_reopens() {
    use keywire::{
        network::Peer,
        state::{
            authorization::{Authorizer, Kind},
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    struct Sink {
        begins: Arc<AtomicUsize>,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            self.begins.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(Self {
                begins: self.begins.clone(),
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(&mut self, _: QueryContext, index: u64, _: &[u8]) -> Result<(), BlobError> {
            if index == 1 {
                Err(BlobError::Internal)
            } else {
                Ok(())
            }
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            panic!("failed upload committed")
        }
        fn abort(&mut self, _: QueryContext) {}
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    let begins = Arc::new(AtomicUsize::new(0));
    routes
        .sink(
            "upload/",
            Access::MEMBERS,
            Arc::new(Sink {
                begins: begins.clone(),
            }),
        )
        .unwrap();
    let denied = Arc::new(AtomicBool::new(false));
    let checks = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(2), {
            let (denied, checks) = (denied.clone(), checks.clone());
            move |_, request| {
                let (denied, checks) = (denied.clone(), checks.clone());
                async move {
                    assert_eq!(request.kind, Kind::WriteBlob);
                    checks.fetch_add(1, Ordering::SeqCst);
                    !denied.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let data = vec![7; 3 * 65_536];
    assert!(
        matches!(client.write_blob("upload/", &mut std::io::Cursor::new(&data), data.len() as u64).await, Err(Error::Failure(f)) if f.code == "internal")
    );
    denied.store(true, Ordering::SeqCst);
    assert!(
        matches!(client.write_blob("upload/", &mut std::io::Cursor::new(&data), data.len() as u64).await, Err(Error::Failure(f)) if f.code == "forbidden")
    );
    assert_eq!(begins.load(Ordering::SeqCst), 1);
    assert_eq!(checks.load(Ordering::SeqCst), 2);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn requests_without_deadlines_wait_for_held_reauthorization() {
    use keywire::state::{
        authorization::Authorizer,
        collections::Declarations,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, ChannelRoutes, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![], limits, 1).unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::from_secs(30),
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::from_secs(30), 1).unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(30), {
            let (checks, checking, allow) = (checks.clone(), checking.clone(), allow.clone());
            move |_, _| {
                let (checks, checking, allow) = (checks.clone(), checking.clone(), allow.clone());
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                    }
                    true
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts {
            request: Duration::from_secs(30),
            ..Default::default()
        },
        1,
        commands.clone(),
        Some(authorizer),
    )
    .unwrap();
    server.serve_channels(channels.clone()).unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let decision = |size: usize, admitted: Arc<tokio::sync::Notify>, releases: Arc<AtomicUsize>| async move {
        assert_eq!(size, 10);
        admitted.notify_one();
        Admission::accepted(Some(Box::new(move || {
            releases.fetch_add(1, Ordering::SeqCst);
        })))
    };
    server
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let calls = calls.clone();
                move |_, payload| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(payload)
                    }
                }
            },
            {
                let (admitted, releases) = (admitted.clone(), releases.clone());
                move |_, _, size| decision(size, admitted.clone(), releases.clone())
            },
        )
        .unwrap();
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let calls = calls.clone();
                move |_, _, _, _, _| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            },
            {
                let (admitted, releases) = (admitted.clone(), releases.clone());
                move |_, _, _, size| decision(size, admitted.clone(), releases.clone())
            },
        )
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            {
                let calls = calls.clone();
                move |_, _, _, _| {
                    let calls = calls.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    }
                }
            },
            {
                let (admitted, releases) = (admitted.clone(), releases.clone());
                move |_, _, _, size| decision(size, admitted.clone(), releases.clone())
            },
        )
        .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let bodies = [
            Body::Query(state::Query { name: "r".into(), args: vec![1;10].into() }),
            Body::Command(state::Command { id: vec![1;16].into(), name: "r".into(), payload: vec![1;10].into() }),
            Body::OpenChannel(state::OpenChannel { name: "r".into(), payload: vec![1;10].into() }),
        ];
        for (index, body) in bodies.into_iter().enumerate() {
            checks.store(0, Ordering::SeqCst);
            let stream = conn.open_extension_stream(16, false).await.unwrap(); let mut frame = Vec::new();
            wire::write(&mut frame, &state::Envelope { version: 1, body: Some(body) }, 4096).unwrap();
            let split = frame.len() - 10; let mut sent = 0; while sent < split { sent += stream.write(&frame[sent..split]).await.unwrap(); }
            admitted.notified().await;
            let recheck = server.reauthorize(); tokio::pin!(recheck);
            tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
            let mut sent = split; while sent < frame.len() { sent += stream.write(&frame[sent..]).await.unwrap(); }
            assert!(tokio::time::timeout(Duration::from_millis(1500), async { while releases.load(Ordering::SeqCst) == index { tokio::task::yield_now().await; } }).await.is_err());
            allow.notify_one(); recheck.await.unwrap();
            let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 16, max_collections: 16 }).await.unwrap();
            assert!(!matches!(answer.body, Some(Body::Failure(_))));
            if index == 2 { let _ = stream.reset(0).await; }
            while releases.load(Ordering::SeqCst) < index + 1 { tokio::task::yield_now().await; }
            assert_eq!(calls.load(Ordering::SeqCst), index + 1);
        }
    }).await.unwrap();
    client_net.close();
    server_net.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn explicit_command_cancellation_distinguishes_unsent_and_unknown_outcomes() {
    use keywire::state::{client::CancellationReason, limits::Limits};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mode = Arc::new(AtomicUsize::new(0));
    let entered = Arc::new(tokio::sync::Notify::new());
    let ended = Arc::new(tokio::sync::Notify::new());
    let extension = Extension::new(16, {
        let (mode, entered, ended) = (mode.clone(), entered.clone(), ended.clone());
        move |_, stream| {
            let (mode, entered, ended) = (mode.clone(), entered.clone(), ended.clone());
            async move {
                let current = mode.load(Ordering::SeqCst);
                if current == 0 || current == 2 {
                    let (request, _) = async_wire::read(
                        &stream,
                        4 << 20,
                        wire::Counts {
                            page_entries: 16,
                            max_collections: 16,
                        },
                    )
                    .await
                    .unwrap();
                    let Some(Body::Command(command)) = request.body else {
                        panic!("expected command")
                    };
                    if current == 2 {
                        let outcome = if command.name == "reject" {
                            state::command_result::Outcome::Rejected(state::Rejected {
                                code: "no".into(),
                                message: "refused".into(),
                            })
                        } else {
                            state::command_result::Outcome::Accepted(state::Accepted {})
                        };
                        async_wire::write(
                            &stream,
                            &state::Envelope {
                                version: 1,
                                body: Some(Body::CommandResult(state::CommandResult {
                                    outcome: Some(outcome),
                                })),
                            },
                            4096,
                        )
                        .await
                        .unwrap();
                        let _ = stream.close_write().await;
                        return;
                    }
                }
                entered.notify_one();
                stream.ended().await;
                ended.notify_one();
            }
        }
    })
    .unwrap();
    let (client_net, server_net, owner_key) = networks(extension);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits: Limits {
                max_payload: 4 << 20,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    assert!(matches!(
        client
            .command_with_cancellation(
                [1; 16],
                "run",
                b"",
                std::future::ready(CancellationReason::Cancelled)
            )
            .await,
        Err(Error::Cancelled)
    ));
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let request =
        client.command_with_cancellation([2; 16], "run", b"", async { cancel_rx.await.unwrap() });
    tokio::pin!(request);
    tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("command ended early: {result:?}") }
    cancel_tx.send(CancellationReason::Cancelled).unwrap();
    assert!(
        matches!(request.await, Err(Error::OutcomeUnknown(reason)) if matches!(*reason, Error::Cancelled))
    );
    tokio::time::timeout(Duration::from_secs(2), ended.notified())
        .await
        .unwrap();
    mode.store(1, Ordering::SeqCst);
    let payload = vec![7; 3 << 20];
    let request = client.command_with_cancellation([3; 16], "run", &payload, async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        CancellationReason::DeadlineExceeded
    });
    tokio::pin!(request);
    let result = tokio::time::timeout(Duration::from_secs(5), &mut request)
        .await
        .unwrap();
    assert!(
        matches!(result, Err(Error::OutcomeUnknown(reason)) if matches!(*reason, Error::DeadlineExceeded))
    );
    mode.store(2, Ordering::SeqCst);
    client
        .command_with_cancellation([4; 16], "accept", b"", std::future::pending())
        .await
        .unwrap();
    assert!(
        matches!(client.command_with_cancellation([5;16], "reject", b"", std::future::pending()).await, Err(Error::Rejected(r)) if r.code == "no" && r.message == "refused")
    );
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn reauthorization_finishes_while_a_blob_response_is_flow_controlled() {
    use keywire::{
        network::Peer,
        state::{
            authorization::Authorizer,
            blob_client::BlobRead,
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };
    struct Source {
        data: Arc<Vec<u8>>,
        reads: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
    }
    struct Reader {
        data: Arc<Vec<u8>>,
        reads: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
    }
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            Ok(Some(Box::new(Reader {
                data: self.data.clone(),
                reads: self.reads.clone(),
                closed: self.closed.clone(),
            })))
        }
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            self.data.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.data.as_slice(), self.size(), 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(
                blobtree::hash_blob(self.data.as_slice(), self.size(), 65_536)
                    .unwrap()
                    .1,
            )
        }
        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let offset = offset as usize;
            let n = out.len().min(self.data.len().saturating_sub(offset));
            out[..n].copy_from_slice(&self.data[offset..offset + n]);
            Ok(n)
        }
        fn close(&mut self) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct Blocked(Arc<tokio::sync::Notify>);
    impl tokio::io::AsyncWrite for Blocked {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.notify_one();
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let checks = Arc::new(AtomicUsize::new(0));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            move |_, _| {
                let checks = checks.clone();
                async move {
                    checks.fetch_add(1, Ordering::SeqCst);
                    true
                }
            }
        })
        .unwrap(),
    );
    let timeouts = Timeouts {
        blob_idle: Duration::from_secs(1),
        ..Default::default()
    };
    let server = QueryServer::new_with_authorizer(16, limits, timeouts, 1, authorizer).unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, _, code, _| refused.lock().unwrap().push(code.to_owned())
        })
        .unwrap();
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    let closed = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    routes
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                data: Arc::new(vec![42; 4 << 20]),
                reads: reads.clone(),
                closed: closed.clone(),
            }),
        )
        .unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let mut writer = Blocked(entered.clone());
    let read = client.read_blob("blob/x", &mut writer, BlobRead::default());
    tokio::pin!(read);
    tokio::select! { _ = entered.notified() => {}, result = &mut read => panic!("read ended before flow control: {result:?}") }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let count = reads.load(Ordering::SeqCst);
    assert!(
        count > 0 && count < 64,
        "server did not block before the end of the blob: {count}"
    );
    tokio::time::timeout(Duration::from_secs(2), server.reauthorize())
        .await
        .unwrap()
        .unwrap();
    assert!(checks.load(Ordering::SeqCst) >= 2);
    tokio::time::timeout(Duration::from_secs(4), async {
        while closed.load(Ordering::SeqCst) != 1 || refused.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*refused.lock().unwrap(), ["timeout"]);
    client_net.close();
    server_net.close();
}

#[tokio::test]
async fn query_compression_depends_on_declaration_and_negotiated_feature() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    for features in [0, 1] {
        let server = QueryServer::new(16, Limits::default(), Timeouts::default(), 2).unwrap();
        for (name, compressed) in [("plain", false), ("zipped", true)] {
            server
                .handle(
                    name,
                    Access::MEMBERS,
                    RequestOptions {
                        compressed,
                        ..Default::default()
                    },
                    |_, _| async { Ok(vec![b'x'; 48_000]) },
                )
                .unwrap();
        }
        let ext = Extension::new(16, |_, _| async {}).unwrap();
        let (client_net, server_net, owner_key) =
            networks_with_compression(ext, server.extension().unwrap(), Mode::Force, features);
        let (left, right) = tokio::io::duplex(131_080);
        let written = Arc::new(AtomicUsize::new(0));
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), owner_key),
            server_net.accept_path(FramedStream::new(Counted {
                inner: right,
                written: written.clone()
            }))
        );
        let client = Client::new(dial.unwrap(), Options::default()).unwrap();
        accept.unwrap();
        let mut sizes = [0; 2];
        for (i, name) in ["plain", "zipped"].iter().enumerate() {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let before = written.load(Ordering::SeqCst);
            assert_eq!(client.query(name, b"").await.unwrap(), vec![b'x'; 48_000]);
            tokio::time::sleep(Duration::from_millis(30)).await;
            sizes[i] = written.load(Ordering::SeqCst) - before;
        }
        if features == 1 {
            assert!(sizes[1] * 3 < sizes[0], "{sizes:?}");
        } else {
            assert!(sizes[1] * 10 >= sizes[0] * 9, "{sizes:?}");
        }
        client_net.close();
        server_net.close();
    }
}

struct Counted {
    inner: tokio::io::DuplexStream,
    written: Arc<std::sync::atomic::AtomicUsize>,
}
impl tokio::io::AsyncRead for Counted {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl tokio::io::AsyncWrite for Counted {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            std::task::Poll::Ready(Ok(n)) => {
                self.written
                    .fetch_add(n, std::sync::atomic::Ordering::SeqCst);
                std::task::Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn shared_sync_compresses_only_declared_collections() {
    use keywire::state::{
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    async fn exchange(compressed: bool) -> usize {
        let limits = Limits::default();
        let state = || {
            let mut plain = Collection::shared("plain");
            plain.participants = Participants::Admitted;
            let mut selected = Collection::shared("selected");
            selected.participants = Participants::Admitted;
            selected.compress = compressed;
            Arc::new(
                OwnedState::open(
                    Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                    Declarations::new(vec![plain, selected], limits, 2).unwrap(),
                    limits,
                )
                .unwrap(),
            )
        };
        let receiver = state();
        let sender = state();
        let extension = |state: &Arc<OwnedState>| {
            let server = QueryServer::new(20, limits, Timeouts::default(), 1).unwrap();
            server.serve_collections(state.clone()).unwrap();
            server.extension().unwrap()
        };
        let (member, owner, owner_key) =
            networks_with_compression(extension(&receiver), extension(&sender), Mode::Force, 1);
        for i in 0..400 {
            let name = format!("{i:04}");
            let data = format!("record {i:04}: {}", "repeated ordinary content ".repeat(8));
            sender
                .update(|tx| {
                    tx.put("plain", &name, data.as_bytes())?;
                    tx.put("selected", &name, data.as_bytes())
                })
                .unwrap();
        }
        let (left, right) = tokio::io::duplex(131_080);
        let written = Arc::new(AtomicUsize::new(0));
        let (dial, accept) = tokio::join!(
            member.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(Counted {
                inner: right,
                written: written.clone()
            }))
        );
        let _dial = dial.unwrap();
        let _accept = accept.unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if receiver.get("plain", "0399").unwrap().is_some()
                    && receiver.get("selected", "0399").unwrap().is_some()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let count = written.load(Ordering::SeqCst);
        member.close();
        owner.close();
        receiver.close_async().await.unwrap();
        sender.close_async().await.unwrap();
        count
    }
    let plain = exchange(false).await;
    let compressed = exchange(true).await;
    assert!(
        compressed * 10 >= plain * 4,
        "plain={plain}, compressed={compressed}"
    );
    assert!(
        compressed * 10 <= plain * 7,
        "plain={plain}, compressed={compressed}"
    );
}

#[tokio::test]
async fn revocation_ends_compressed_channel_drain_before_or_after_handler_returns() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    for revoke_before_return in [true, false] {
        let limits = Limits::default();
        let allowed = Arc::new(AtomicBool::new(true));
        let authorizer = Arc::new(
            Authorizer::new(limits, Duration::from_secs(5), {
                let allowed = allowed.clone();
                move |_, _| {
                    let allowed = allowed.clone();
                    async move { allowed.load(Ordering::SeqCst) }
                }
            })
            .unwrap(),
        );
        let server =
            QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer)
                .unwrap();
        let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
        let sent = Arc::new(tokio::sync::Notify::new());
        let finish = Arc::new(tokio::sync::Notify::new());
        let released = Arc::new(tokio::sync::Notify::new());
        let releases = Arc::new(AtomicUsize::new(0));
        routes
            .handle_with_admission(
                "burst",
                Access::MEMBERS,
                RequestOptions {
                    compressed: true,
                    deadline: Some(Duration::from_secs(20)),
                    ..Default::default()
                },
                {
                    let sent = sent.clone();
                    let finish = finish.clone();
                    move |_, _, _, channel| {
                        let sent = sent.clone();
                        let finish = finish.clone();
                        async move {
                            let mut seed = 1u64;
                            let burst = (0..270)
                                .map(|_| {
                                    let mut bytes = vec![0; 4096];
                                    for byte in &mut bytes {
                                        seed ^= seed << 13;
                                        seed ^= seed >> 7;
                                        seed ^= seed << 17;
                                        *byte = seed as u8;
                                    }
                                    bytes
                                })
                                .collect::<Vec<_>>();
                            for bytes in &burst {
                                channel
                                    .send(bytes)
                                    .await
                                    .map_err(|_| ChannelHandlerError::Internal)?;
                            }
                            sent.notify_one();
                            finish.notified().await;
                            Ok(())
                        }
                    }
                },
                {
                    let released = released.clone();
                    let releases = releases.clone();
                    move |_, _, _, _| {
                        let released = released.clone();
                        let releases = releases.clone();
                        async move {
                            Admission::accepted(Some(Box::new(move || {
                                releases.fetch_add(1, Ordering::SeqCst);
                                released.notify_one();
                            })))
                        }
                    }
                },
            )
            .unwrap();
        server.serve_channels(routes).unwrap();
        let ext = Extension::new(16, |_, _| async {}).unwrap();
        let (client, owner, owner_key) =
            networks_with_compression(ext, server.extension().unwrap(), Mode::Force, 1);
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right))
        );
        let conn = dial.unwrap();
        let _accepted = accept.unwrap();
        let stream = conn.open_extension_stream(16, true).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::OpenChannel(state::OpenChannel {
                name: "burst".into(),
                payload: Vec::new().into(),
            })),
        };
        async_wire::write(&stream, &request, 4096).await.unwrap();
        let (opened, _) = async_wire::read(
            &stream,
            4096,
            wire::Counts {
                page_entries: 1024,
                max_collections: 64,
            },
        )
        .await
        .unwrap();
        assert!(matches!(opened.body, Some(Body::ChannelOpened(_))));
        tokio::time::timeout(Duration::from_secs(10), sent.notified())
            .await
            .unwrap();
        if !revoke_before_return {
            finish.notify_one();
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(releases.load(Ordering::SeqCst), 0);
        }
        allowed.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(3), server.reauthorize())
            .await
            .unwrap()
            .unwrap();
        if revoke_before_return {
            finish.notify_one();
        }
        tokio::time::timeout(Duration::from_secs(3), released.notified())
            .await
            .unwrap();
        assert_eq!(releases.load(Ordering::SeqCst), 1);
        {
            tokio::time::timeout(Duration::from_secs(3), stream.ended())
                .await
                .unwrap();
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(error) = error else {
                panic!("unexpected stream failure")
            };
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                Some(&keywire::mux::ResetError {
                    code: 1,
                    remote: true
                })
            );
        }
        client.close();
        owner.close();
    }
}

#[tokio::test]
async fn channel_peer_reset_cancels_handler_and_refusal_is_returned_on_later_send() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    let limits = Limits::default();
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 2).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(tokio::sync::Notify::new());
    routes
        .handle("wait", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let cancelled = cancelled.clone();
            move |mut context, _, _, _| {
                let entered = entered.clone();
                let cancelled = cancelled.clone();
                async move {
                    entered.notify_one();
                    context.cancelled().await;
                    cancelled.notify_one();
                    Ok(())
                }
            }
        })
        .unwrap();
    routes
        .handle(
            "refuse",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, channel| async move {
                channel
                    .recv()
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)?;
                Err(ChannelHandlerError::Rejected {
                    code: "invalid".into(),
                    message: "refused".into(),
                })
            },
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, owner, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 1,
            body: Some(Body::OpenChannel(state::OpenChannel {
                name: "wait".into(),
                payload: Vec::new().into(),
            })),
        },
        4096,
    )
    .await
    .unwrap();
    let (reply, _) = async_wire::read(
        &stream,
        4096,
        wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        },
    )
    .await
    .unwrap();
    assert!(matches!(reply.body, Some(Body::ChannelOpened(_))));
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    stream.reset(2).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), cancelled.notified())
        .await
        .unwrap();
    let client = Client::new(conn, Options::default()).unwrap();
    let channel = client.open_channel("refuse", b"").await.unwrap();
    channel.send(b"no").await.unwrap();
    assert!(matches!(channel.recv().await, Err(Error::Failure(f)) if f.code == "invalid"));
    assert!(matches!(channel.send(b"late").await, Err(Error::Failure(f)) if f.code == "invalid"));
    client_net.close();
    owner.close();
}

#[tokio::test]
async fn corrupt_blob_source_reports_internal_and_client_keeps_verified_chunks() {
    use keywire::{
        network::Peer,
        state::{
            blob_client::BlobRead,
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, QueryContext, QueryServer,
            },
        },
    };
    struct Source(Arc<Vec<u8>>);
    struct Reader(Arc<Vec<u8>>);
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            Ok(Some(Box::new(Reader(self.0.clone()))))
        }
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.0.as_slice(), self.size(), 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(blobtree::hash_blob(self.0.as_slice(), self.size(), 65_536)
                .unwrap()
                .1)
        }
        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            let start = offset as usize;
            let n = out.len().min(self.0.len() - start);
            out[..n].copy_from_slice(&self.0[start..start + n]);
            if start >= 3 * 65_536 && n > 0 {
                out[0] ^= 1;
            }
            Ok(n)
        }
        fn close(&mut self) {}
    }
    let data = Arc::new(
        (0..3 * 65_536 + 1)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    routes
        .source("b/", Access::MEMBERS, false, Arc::new(Source(data.clone())))
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |_, _, code, _| refused.lock().unwrap().push(code.to_owned())
        })
        .unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let mut output = Vec::with_capacity(data.len());
    let error = client
        .read_blob("b/x", &mut output, BlobRead::default())
        .await
        .unwrap_err();
    assert!(matches!(*error.error, Error::Failure(f) if f.code == "corrupt"));
    assert_eq!(error.info.next, 3 * 65_536);
    assert_eq!(output, data[..3 * 65_536]);
    tokio::time::timeout(Duration::from_secs(2), async {
        while refused.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(*refused.lock().unwrap(), ["internal"]);
    client_net.close();
    owner.close();
}

#[test]
fn command_and_log_registration_validate_and_freeze_with_extension() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        logs::{MemLogs, MemLogsLimits},
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, LogRoutes, QueryServer},
        registration,
    };
    let limits = Limits::default();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(keywire::state::store::MemStore::new(Default::default()).unwrap()),
            Declarations::new(vec![Collection::owned("owned", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let commands =
        CommandRoutes::new(Arc::new(Commands::open(state).unwrap()), Duration::ZERO, 2).unwrap();
    commands
        .handle(
            "a",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    assert!(
        commands
            .handle(
                "a",
                Access::MEMBERS,
                RequestOptions::default(),
                |_, _, _, _, _| Ok(())
            )
            .is_err()
    );
    let logs = LogRoutes::new(limits, 1).unwrap();
    let source = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 1,
                entries: 1,
                bytes: 1024,
                name_bytes: 64,
            },
            |_| {},
        )
        .unwrap(),
    );
    assert!(
        logs.register("x", Access::default(), false, source)
            .is_err()
    );
    let server = QueryServer::new_with_commands_and_logs(
        16,
        limits,
        Timeouts::default(),
        1,
        commands.clone(),
        logs,
        None,
    )
    .unwrap();
    server.extension().unwrap();
    assert!(matches!(
        commands.handle(
            "b",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(())
        ),
        Err(keywire::state::query_server::Error::Registration(
            registration::Error::Frozen
        ))
    ));
}

#[tokio::test]
async fn blob_upload_reports_sink_size_missing_route_and_commit_refusals() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    struct Sink;
    struct Upload(Vec<u8>);
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            size: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            if size > 10 {
                return Err(BlobError::Rejected {
                    code: "too_large".into(),
                    message: "sink capacity".into(),
                });
            }
            Ok(Box::new(Upload(Vec::with_capacity(10))))
        }
    }
    impl BlobUpload for Upload {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(&mut self, _: QueryContext, _: u64, data: &[u8]) -> Result<(), BlobError> {
            assert!(data.len() <= 10 - self.0.len());
            self.0.extend_from_slice(data);
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            if self.0 == b"nope" {
                return Err(BlobError::Rejected {
                    code: "unsupported".into(),
                    message: "cannot commit".into(),
                });
            }
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {}
    }
    let limits = Limits::default();
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    routes.sink("u/", Access::MEMBERS, Arc::new(Sink)).unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    for (prefix, data, code) in [
        ("u/", b"12345678901".as_slice(), "too_large"),
        ("v/", b"x".as_slice(), "not_found"),
        ("u/", b"nope".as_slice(), "unsupported"),
    ] {
        let mut source = std::io::Cursor::new(data.to_vec());
        assert!(
            matches!(client.write_blob(prefix, &mut source, data.len() as u64).await, Err(Error::Failure(f)) if f.code == code)
        );
    }
    let mut source = std::io::Cursor::new(vec![1]);
    assert_eq!(
        client.write_blob("u/", &mut source, 1).await.unwrap(),
        "stored"
    );
    let mut source = std::io::Cursor::new(Vec::<u8>::new());
    assert!(
        matches!(client.write_blob("u/", &mut source, 1u64 << 40).await, Err(Error::Failure(f)) if f.code == "too_large")
    );
    client_net.close();
    owner.close();
}

#[tokio::test]
async fn row_log_and_blob_compression_follow_declaration_and_feature() {
    use keywire::{
        network::Peer,
        state::{
            blobtree,
            collections::{Collection, Declarations},
            config::{Access, Timeouts},
            limits::Limits,
            logs::{MemLogs, MemLogsLimits},
            owned::OwnedState,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, LogRoutes, QueryContext, QueryServer,
            },
            store::{MemLimits, MemStore},
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Source(Arc<Vec<u8>>);
    struct Reader(Arc<Vec<u8>>);
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            Ok(Some(Box::new(Reader(self.0.clone()))))
        }
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.0.as_slice(), self.size(), 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(blobtree::hash_blob(self.0.as_slice(), self.size(), 65_536)
                .unwrap()
                .1)
        }
        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
            let i = offset as usize;
            let n = out.len().min(self.0.len().saturating_sub(i));
            out[..n].copy_from_slice(&self.0[i..i + n]);
            Ok(n)
        }
        fn close(&mut self) {}
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    for features in [0, 1] {
        let mut zipped = Collection::owned("zipped", Access::MEMBERS);
        zipped.compress = true;
        let declarations = Declarations::new(
            vec![Collection::owned("plain", Access::MEMBERS), zipped],
            limits,
            2,
        )
        .unwrap();
        let owned = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
            )
            .unwrap(),
        );
        let log_routes = LogRoutes::new(limits, 2).unwrap();
        let logs = Arc::new(
            MemLogs::new(
                MemLogsLimits {
                    logs: 2,
                    entries: 1024,
                    bytes: 1 << 20,
                    name_bytes: 64,
                },
                |_| {},
            )
            .unwrap(),
        );
        log_routes
            .register("plain/", Access::MEMBERS, false, logs.clone())
            .unwrap();
        log_routes
            .register("zipped/", Access::MEMBERS, true, logs.clone())
            .unwrap();
        let server =
            QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, log_routes, None)
                .unwrap();
        server.serve_collections(owned.clone()).unwrap();
        let blobs = BlobRoutes::new(limits, Timeouts::default(), 2).unwrap();
        let data = Arc::new(vec![b'a'; 100_000]);
        blobs
            .source(
                "plain/",
                Access::MEMBERS,
                false,
                Arc::new(Source(data.clone())),
            )
            .unwrap();
        blobs
            .source(
                "zipped/",
                Access::MEMBERS,
                true,
                Arc::new(Source(data.clone())),
            )
            .unwrap();
        server.serve_blobs(blobs).unwrap();
        let record = vec![b'a'; 240];
        for name in ["plain", "zipped"] {
            owned
                .update(|tx| {
                    for i in 0..200 {
                        tx.put(name, &format!("{i:04}"), &record)?;
                    }
                    Ok(())
                })
                .unwrap();
            let refs = vec![record.as_slice(); 200];
            logs.append(&format!("{name}/log"), &refs).unwrap();
        }
        let ext = Extension::new(16, |_, _| async {}).unwrap();
        let (client_net, owner, key) =
            networks_with_compression(ext, server.extension().unwrap(), Mode::Force, features);
        let (left, right) = tokio::io::duplex(131_080);
        let written = Arc::new(AtomicUsize::new(0));
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), key),
            owner.accept_path(FramedStream::new(Counted {
                inner: right,
                written: written.clone()
            }))
        );
        let client = Client::new(
            dial.unwrap(),
            Options {
                limits,
                ..Default::default()
            },
        )
        .unwrap();
        accept.unwrap();
        let mut sizes = [[0usize; 3]; 2];
        for (which, name) in ["plain", "zipped"].iter().enumerate() {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let before = written.load(Ordering::SeqCst);
            let mut rows = client.subscribe(name, None).await.unwrap();
            let mut n = 0;
            while n < 200 {
                n += rows.next().await.unwrap().rows.len();
            }
            rows.close().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            sizes[which][0] = written.load(Ordering::SeqCst) - before;
            let before = written.load(Ordering::SeqCst);
            let mut sub = client
                .subscribe_log(
                    &format!("{name}/log"),
                    keywire::state::client::LogFrom {
                        tail: 200,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            let mut n = 0;
            while n < 200 {
                n += sub.next().await.unwrap().entries.len();
            }
            sub.close().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            sizes[which][1] = written.load(Ordering::SeqCst) - before;
            let before = written.load(Ordering::SeqCst);
            let mut output = Vec::with_capacity(data.len());
            client
                .read_blob(&format!("{name}/blob"), &mut output, Default::default())
                .await
                .unwrap();
            assert_eq!(output, *data);
            tokio::time::sleep(Duration::from_millis(30)).await;
            sizes[which][2] = written.load(Ordering::SeqCst) - before;
        }
        for kind in 0..3 {
            if features == 1 {
                assert!(sizes[1][kind] * 3 < sizes[0][kind], "{sizes:?}");
            } else {
                assert!(sizes[1][kind] * 10 >= sizes[0][kind] * 9, "{sizes:?}");
            }
        }
        client_net.close();
        owner.close();
        owned.close_async().await.unwrap();
    }
}

#[tokio::test]
async fn malformed_blob_uploads_abort_without_committing() {
    use keywire::{
        network::Peer,
        state::{
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Sink {
        aborts: Arc<AtomicUsize>,
        commits: Arc<AtomicUsize>,
        writes: Arc<AtomicUsize>,
        fail_second: bool,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Sink {
                aborts: self.aborts.clone(),
                commits: self.commits.clone(),
                writes: self.writes.clone(),
                fail_second: self.fail_second,
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(&mut self, _: QueryContext, index: u64, _: &[u8]) -> Result<(), BlobError> {
            if index == 1 && self.fail_second {
                return Err(BlobError::Internal);
            }
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }
    let data = (0..2 * 65_536 + 10)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let (digest, hashes) = blobtree::hash_blob(data.as_slice(), data.len() as u64, 65_536).unwrap();
    for mode in 0..13 {
        let limits = Limits {
            chunk_size: 65_536,
            page_bytes: if mode == 7 { 32_768 } else { 65_536 },
            ..Default::default()
        };
        let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
        let aborts = Arc::new(AtomicUsize::new(0));
        let commits = Arc::new(AtomicUsize::new(0));
        let writes = Arc::new(AtomicUsize::new(0));
        routes
            .sink(
                "u/",
                Access::MEMBERS,
                Arc::new(Sink {
                    aborts: aborts.clone(),
                    commits: commits.clone(),
                    writes: writes.clone(),
                    fail_second: mode == 9,
                }),
            )
            .unwrap();
        let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
        server.serve_blobs(routes).unwrap();
        let (client, owner, key) = networks(server.extension().unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client.dial_path(FramedStream::new(left), key),
            owner.accept_path(FramedStream::new(right))
        );
        let conn = dial.unwrap();
        accept.unwrap();
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope {
            version: 1,
            body: Some(Body::WriteBlob(state::WriteBlob {
                prefix: "u/".into(),
                size: if mode == 11 { 0 } else { data.len() as u64 },
                chunk_size: 65_536,
                digest: if mode == 11 {
                    vec![9; 32].into()
                } else {
                    digest.to_vec().into()
                },
            })),
        };
        async_wire::write(&stream, &request, 262_144).await.unwrap();
        let counts = wire::Counts {
            page_entries: 1024,
            max_collections: 64,
        };
        let (ready, _) = async_wire::read(&stream, 262_144, counts).await.unwrap();
        assert!(matches!(ready.body, Some(Body::BlobReady(_))));
        let mut bodies = Vec::new();
        let mut hash_bytes = hashes.concat();
        if mode == 12 {
            hash_bytes.extend_from_slice(&[0; 32]);
        }
        if mode == 10 {
            let last = hash_bytes.len() - 1;
            hash_bytes[last] ^= 1;
        }
        if mode != 1 && mode != 5 && mode != 11 {
            bodies.push(Body::BlobHashes(state::BlobHashes {
                hashes: hash_bytes.into(),
            }));
        }
        let page = |bytes: &[u8]| {
            Body::Blob(state::Blob {
                data: bytes.to_vec().into(),
            })
        };
        match mode {
            0 | 7 => bodies.push(page(&data[..65_536])),
            1 | 10 | 11 | 12 => {}
            2 => bodies.push(page(&data[..65_537])),
            3 | 4 => {
                bodies.push(page(&data[..65_536]));
                bodies.push(page(&data[65_536..131_072]));
                let mut last = data[131_072..].to_vec();
                if mode == 3 {
                    last.push(1);
                }
                bodies.push(page(&last));
                if mode == 4 {
                    bodies.push(page(&[1]));
                }
            }
            5 => bodies.push(page(&data[..65_536])),
            6 => bodies.push(page(&[])),
            8 => {
                let mut bad = data[..65_536].to_vec();
                bad[0] ^= 1;
                bodies.push(page(&bad));
            }
            9 => {
                bodies.push(page(&data[..65_536]));
                bodies.push(page(&data[65_536..131_072]));
            }
            _ => unreachable!(),
        }
        for body in bodies {
            if async_wire::write(
                &stream,
                &state::Envelope {
                    version: 0,
                    body: Some(body),
                },
                262_144,
            )
            .await
            .is_err()
            {
                break;
            }
        }
        if mode <= 1 || mode == 11 {
            let _ = stream.close_write().await;
        }
        if matches!(mode, 0 | 1 | 8 | 9 | 10 | 11) {
            let (reply, _) = tokio::time::timeout(
                Duration::from_secs(3),
                async_wire::read(&stream, 262_144, counts),
            )
            .await
            .unwrap()
            .unwrap();
            let code = match mode {
                0 | 1 => "short",
                8 => "corrupt",
                9 => "internal",
                10 | 11 => "digest",
                _ => unreachable!(),
            };
            assert!(
                matches!(reply.body, Some(Body::Failure(f)) if f.code == code),
                "case {mode}"
            );
        } else {
            tokio::time::timeout(Duration::from_secs(3), stream.ended())
                .await
                .unwrap();
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(error) = error else {
                panic!("unexpected failure in case {mode}")
            };
            assert_eq!(
                error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
                Some(&keywire::mux::ResetError {
                    code: 0,
                    remote: true
                }),
                "case {mode}"
            );
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while aborts.load(Ordering::SeqCst) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(commits.load(Ordering::SeqCst), 0, "case {mode}");
        if mode == 8 || mode == 10 || mode == 11 || mode == 12 {
            assert_eq!(writes.load(Ordering::SeqCst), 0);
        }
        client.close();
        owner.close();
    }
}

#[tokio::test]
async fn remote_slow_subscriber_coalesces_large_updates_and_closed_subscriptions_end() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    let declarations = Declarations::new(
        vec![
            Collection::owned("full", Access::MEMBERS),
            Collection::owned("empty", Access::MEMBERS),
        ],
        limits,
        2,
    )
    .unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    state
        .update(|tx| tx.put("full", "big", &vec![b'x'; 512 << 10]))
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let mut slow = client.subscribe("full", None).await.unwrap();
    let changing = state.clone();
    tokio::task::spawn_blocking(move || {
        for i in 0..200 {
            let value = vec![b'a' + (i % 26) as u8; 512 << 10];
            changing.update(|tx| tx.put("full", "big", &value)).unwrap();
        }
    })
    .await
    .unwrap();
    let expected = vec![b'a' + (199 % 26) as u8; 512 << 10];
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut batches = 0;
        loop {
            let batch = slow.next().await.unwrap();
            batches += 1;
            if batch
                .rows
                .iter()
                .any(|row| row.id == "big" && row.data == expected)
            {
                break;
            }
            assert!(batches <= 10, "too many intermediate batches");
        }
        assert!(batches <= 10);
    })
    .await
    .unwrap();
    slow.close().await.unwrap();
    for _ in 0..5 {
        let mut idle = client.subscribe("empty", None).await.unwrap();
        assert!(idle.next().await.unwrap().synced);
        let full = client.subscribe("full", None).await.unwrap();
        state
            .update(|tx| tx.put("full", "big", &vec![b'y'; 512 << 10]))
            .unwrap();
        state
            .update(|tx| tx.put("full", "big", &vec![b'z'; 512 << 10]))
            .unwrap();
        idle.close().await.unwrap();
        full.close().await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(5), state.close_async())
        .await
        .unwrap()
        .unwrap();
    client_net.close();
    owner.close();
}

#[tokio::test]
async fn interrupted_blob_upload_resumes_from_verified_sink_boundary() {
    use keywire::{
        network::Peer,
        state::{
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    struct Sink {
        saved: Arc<Mutex<Vec<u8>>>,
        indices: Arc<Mutex<Vec<u64>>>,
        fail: Arc<AtomicBool>,
        aborts: Arc<AtomicUsize>,
        commits: Arc<AtomicUsize>,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Sink {
                saved: self.saved.clone(),
                indices: self.indices.clone(),
                fail: self.fail.clone(),
                aborts: self.aborts.clone(),
                commits: self.commits.clone(),
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            self.saved.lock().unwrap().len() as u64
        }
        fn write_chunk(
            &mut self,
            _: QueryContext,
            index: u64,
            data: &[u8],
        ) -> Result<(), BlobError> {
            if index == 3 && self.fail.swap(false, Ordering::SeqCst) {
                return Err(BlobError::Internal);
            }
            let mut saved = self.saved.lock().unwrap();
            assert!(data.len() <= (6 * 65_536) - saved.len());
            saved.extend_from_slice(data);
            self.indices.lock().unwrap().push(index);
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, hashes: &[[u8; 32]]) -> Result<String, BlobError> {
            assert_eq!(hashes.len(), 6);
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
        }
    }
    let data = (0..5 * 65_536 + 9)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    for cut_by_client in [false, true] {
        let limits = Limits {
            chunk_size: 65_536,
            ..Default::default()
        };
        let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
        let saved = Arc::new(Mutex::new(Vec::with_capacity(data.len())));
        let indices = Arc::new(Mutex::new(Vec::with_capacity(6)));
        let aborts = Arc::new(AtomicUsize::new(0));
        let commits = Arc::new(AtomicUsize::new(0));
        routes
            .sink(
                "u/",
                Access::MEMBERS,
                Arc::new(Sink {
                    saved: saved.clone(),
                    indices: indices.clone(),
                    fail: Arc::new(AtomicBool::new(!cut_by_client)),
                    aborts: aborts.clone(),
                    commits: commits.clone(),
                }),
            )
            .unwrap();
        let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
        server.serve_blobs(routes).unwrap();
        let (client_net, owner, key) = networks(server.extension().unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), key),
            owner.accept_path(FramedStream::new(right))
        );
        let conn = dial.unwrap();
        accept.unwrap();
        let client = Client::new(
            conn.clone(),
            Options {
                limits,
                ..Default::default()
            },
        )
        .unwrap();
        if cut_by_client {
            let (digest, hashes) =
                blobtree::hash_blob(data.as_slice(), data.len() as u64, 65_536).unwrap();
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            async_wire::write(
                &stream,
                &state::Envelope {
                    version: 1,
                    body: Some(Body::WriteBlob(state::WriteBlob {
                        prefix: "u/".into(),
                        size: data.len() as u64,
                        chunk_size: 65_536,
                        digest: digest.to_vec().into(),
                    })),
                },
                262_144,
            )
            .await
            .unwrap();
            let (ready, _) = async_wire::read(
                &stream,
                262_144,
                wire::Counts {
                    page_entries: 1024,
                    max_collections: 64,
                },
            )
            .await
            .unwrap();
            assert!(matches!(ready.body, Some(Body::BlobReady(_))));
            async_wire::write(
                &stream,
                &state::Envelope {
                    version: 0,
                    body: Some(Body::BlobHashes(state::BlobHashes {
                        hashes: hashes.concat().into(),
                    })),
                },
                262_144,
            )
            .await
            .unwrap();
            for page in data[..2 * 65_536].chunks(65_536) {
                async_wire::write(
                    &stream,
                    &state::Envelope {
                        version: 0,
                        body: Some(Body::Blob(state::Blob {
                            data: page.to_vec().into(),
                        })),
                    },
                    262_144,
                )
                .await
                .unwrap();
            }
            tokio::time::timeout(Duration::from_secs(3), async {
                while indices.lock().unwrap().len() != 2 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            stream.reset(2).await.unwrap();
        } else {
            let mut input = std::io::Cursor::new(data.clone());
            assert!(
                matches!(client.write_blob("u/", &mut input, data.len() as u64).await, Err(Error::Failure(f)) if f.code == "internal")
            );
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while aborts.load(Ordering::SeqCst) != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let before = indices.lock().unwrap().clone();
        assert_eq!(
            before,
            if cut_by_client {
                vec![0, 1]
            } else {
                vec![0, 1, 2]
            }
        );
        let mut input = std::io::Cursor::new(data.clone());
        assert_eq!(
            client
                .write_blob("u/", &mut input, data.len() as u64)
                .await
                .unwrap(),
            "stored"
        );
        assert_eq!(*indices.lock().unwrap(), [0, 1, 2, 3, 4, 5]);
        assert_eq!(*saved.lock().unwrap(), data);
        assert_eq!(commits.load(Ordering::SeqCst), 1);
        assert_eq!(aborts.load(Ordering::SeqCst), 1);
        client_net.close();
        owner.close();
    }
}

#[tokio::test]
async fn slow_blob_upload_renews_idle_deadline_after_each_chunk() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        future::Future,
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
    struct Slow {
        cursor: std::io::Cursor<Vec<u8>>,
        seeks: usize,
        delayed: Option<u64>,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    }
    impl AsyncRead for Slow {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let pos = self.cursor.position();
            if self.seeks >= 2 && self.delayed != Some(pos) {
                if self.sleep.is_none() {
                    self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(300))));
                }
                if self.sleep.as_mut().unwrap().as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                self.sleep = None;
                self.delayed = Some(pos);
            }
            Pin::new(&mut self.cursor).poll_read(cx, buf)
        }
    }
    impl AsyncSeek for Slow {
        fn start_seek(mut self: Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
            self.seeks += 1;
            Pin::new(&mut self.cursor).start_seek(position)
        }
        fn poll_complete(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
            Pin::new(&mut self.cursor).poll_complete(cx)
        }
    }
    struct Sink;
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Sink))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(&mut self, _: QueryContext, _: u64, _: &[u8]) -> Result<(), BlobError> {
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {
            panic!("the slow upload should commit")
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let timeouts = Timeouts {
        blob_idle: Duration::from_secs(1),
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    routes.sink("u/", Access::MEMBERS, Arc::new(Sink)).unwrap();
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let mut source = Slow {
        cursor: std::io::Cursor::new(vec![7; 4 * 65_536]),
        seeks: 0,
        delayed: None,
        sleep: None,
    };
    let start = std::time::Instant::now();
    assert_eq!(
        client
            .write_blob("u/", &mut source, 4 * 65_536)
            .await
            .unwrap(),
        "stored"
    );
    assert!(start.elapsed() >= Duration::from_secs(1));
    client_net.close();
    owner.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_quota_is_shared_across_concurrent_route_kinds() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{
            Admission, ChannelHandlerError, ChannelRoutes, CommandRoutes, QueryServer, Rejection,
        },
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Quota {
        held: AtomicUsize,
        peak: AtomicUsize,
        denied: AtomicUsize,
    }
    impl Quota {
        fn admit(self: &Arc<Self>, size: usize) -> Admission {
            let mut current = self.held.load(Ordering::SeqCst);
            loop {
                let Some(next) = current.checked_add(size).filter(|&n| n <= 4096) else {
                    self.denied.fetch_add(1, Ordering::SeqCst);
                    return Admission::rejected(
                        Rejection {
                            code: "over_quota".into(),
                            message: "quota full".into(),
                        },
                        None,
                    );
                };
                match self.held.compare_exchange_weak(
                    current,
                    next,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => {
                        self.peak.fetch_max(next, Ordering::SeqCst);
                        let quota = self.clone();
                        return Admission::accepted(Some(Box::new(move || {
                            quota.held.fetch_sub(size, Ordering::SeqCst);
                        })));
                    }
                    Err(observed) => current = observed,
                }
            }
        }
    }
    let limits = Limits {
        querying: 32,
        channels_per_conn: 32,
        ..Default::default()
    };
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let quota = Arc::new(Quota {
        held: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        denied: AtomicUsize::new(0),
    });
    let commands = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    commands
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| {
                std::thread::sleep(Duration::from_millis(10));
                Ok(())
            },
            {
                let q = quota.clone();
                move |_, _, _, size| {
                    let q = q.clone();
                    async move { q.admit(size) }
                }
            },
        )
        .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, payload, channel| async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                channel
                    .send(&payload)
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)
            },
            {
                let q = quota.clone();
                move |_, _, _, size| {
                    let q = q.clone();
                    async move { q.admit(size) }
                }
            },
        )
        .unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, commands, None).unwrap();
    server.serve_channels(channels).unwrap();
    server
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, payload| async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok(payload)
            },
            {
                let q = quota.clone();
                move |_, _, size| {
                    let q = q.clone();
                    async move { q.admit(size) }
                }
            },
        )
        .unwrap();
    let client_ext = Extension::new(16, |_, _| async {}).unwrap();
    let (client_net, owner, key) = networks_with_limits(
        client_ext,
        server.extension().unwrap(),
        Mode::Auto,
        1,
        NetworkLimits {
            accept_backlog: 128,
            extension_streams: 128,
            ..Default::default()
        },
    );
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Arc::new(
        Client::new(
            dial.unwrap(),
            Options {
                limits,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    accept.unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0u8..48 {
        let client = client.clone();
        tasks.spawn(async move {
            let mut successes = 0;
            for j in 0u8..4 {
                let payload = vec![i; 100 + (i as usize * 37 + j as usize * 101) % 1900];
                let result = match (i + j) % 3 {
                    0 => client.query("r", &payload).await.map(|_| ()),
                    1 => match client.open_channel("r", &payload).await {
                        Ok(ch) => ch.recv().await.map(|_| ()),
                        Err(e) => Err(e),
                    },
                    _ => {
                        let mut id = [0; 16];
                        id[0] = i;
                        id[1] = j;
                        client.command(id, "r", &payload).await
                    }
                };
                match result {
                    Ok(()) => successes += 1,
                    Err(Error::Failure(f)) if f.code == "busy" || f.code == "over_quota" => {}
                    other => panic!("unexpected quota result: {other:?}"),
                }
            }
            successes
        });
    }
    let successes = tokio::time::timeout(Duration::from_secs(15), async {
        let mut n = 0;
        while let Some(result) = tasks.join_next().await {
            n += result.unwrap();
        }
        n
    })
    .await
    .unwrap();
    assert!(successes > 0);
    assert!(quota.peak.load(Ordering::SeqCst) > 0 && quota.peak.load(Ordering::SeqCst) <= 4096);
    assert!(quota.denied.load(Ordering::SeqCst) > 0);
    tokio::time::timeout(Duration::from_secs(2), async {
        while quota.held.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client_net.close();
    owner.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn blob_reader_is_closed_on_success_refusal_corruption_cancellation_and_read_error() {
    use keywire::{
        network::Peer,
        state::{
            blob_client::BlobRead,
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSource, QueryContext, QueryServer,
            },
        },
    };
    use std::{
        io,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };
    use tokio::{io::AsyncWrite, sync::Notify};

    struct Source {
        bytes: Arc<Vec<u8>>,
        opened: Arc<AtomicUsize>,
        closed: Arc<AtomicUsize>,
    }
    struct Reader {
        bytes: Arc<Vec<u8>>,
        closed: Arc<AtomicUsize>,
        name: String,
    }
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            name: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            self.opened.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Box::new(Reader {
                bytes: self.bytes.clone(),
                closed: self.closed.clone(),
                name: name.to_owned(),
            })))
        }
    }
    impl BlobReader for Reader {
        fn size(&self) -> u64 {
            self.bytes.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.bytes.as_slice(), self.size(), 65_536)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(
                blobtree::hash_blob(self.bytes.as_slice(), self.size(), 65_536)
                    .unwrap()
                    .1,
            )
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
            let start = offset as usize;
            if self.name == "b/fail" && start >= 65_536 {
                return Err(io::Error::other("source failed"));
            }
            let n = output.len().min(self.bytes.len().saturating_sub(start));
            output[..n].copy_from_slice(&self.bytes[start..start + n]);
            if self.name == "b/lie" && start >= 2 * 65_536 && n > 0 {
                output[0] ^= 1;
            }
            Ok(n)
        }
        fn close(&mut self) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct HoldAfterChunk {
        notify: Arc<Notify>,
        wrote: bool,
    }
    impl AsyncWrite for HoldAfterChunk {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.wrote {
                return Poll::Pending;
            }
            self.wrote = true;
            self.notify.notify_one();
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let data = Arc::new((0..3 * 65_536).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let opened = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    routes
        .source(
            "b/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                bytes: data.clone(),
                opened: opened.clone(),
                closed: closed.clone(),
            }),
        )
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let mut out = Vec::new();
    client
        .read_blob("b/x", &mut out, BlobRead::default())
        .await
        .unwrap();
    assert_eq!(out, *data);
    let err = client
        .read_blob(
            "b/x",
            &mut Vec::new(),
            BlobRead {
                max_size: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(*err.error, Error::Failure(f) if f.code == "too_large"));
    let err = client
        .read_blob("b/lie", &mut Vec::new(), BlobRead::default())
        .await
        .unwrap_err();
    assert!(matches!(*err.error, Error::Failure(f) if f.code == "corrupt"));
    let notify = Arc::new(Notify::new());
    let mut writer = HoldAfterChunk {
        notify: notify.clone(),
        wrote: false,
    };
    {
        let read = client.read_blob("b/x", &mut writer, BlobRead::default());
        tokio::pin!(read);
        tokio::select! { result = &mut read => panic!("read finished before cancellation: {result:?}"), _ = notify.notified() => {} }
    }
    let err = client
        .read_blob("b/fail", &mut Vec::new(), BlobRead::default())
        .await
        .unwrap_err();
    assert!(matches!(*err.error, Error::Failure(f) if f.code == "internal"));
    tokio::time::timeout(Duration::from_secs(5), async {
        while closed.load(Ordering::SeqCst) != 5 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(opened.load(Ordering::SeqCst), 5);
    client_net.close();
    owner.close();
}

#[tokio::test]
async fn query_failure_held_by_reauthorization_obeys_deadline_and_denial() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, QueryHandlerError, QueryServer, Rejection},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    for deny in [false, true] {
        let limits = Limits::default();
        let checks = Arc::new(AtomicUsize::new(0));
        let checking = Arc::new(tokio::sync::Notify::new());
        let allow = Arc::new(tokio::sync::Notify::new());
        let authorizer = Arc::new(
            Authorizer::new(limits, Duration::from_secs(5), {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                move |_, _| {
                    let checks = checks.clone();
                    let checking = checking.clone();
                    let allow = allow.clone();
                    async move {
                        if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                            checking.notify_one();
                            allow.notified().await;
                            !deny
                        } else {
                            true
                        }
                    }
                }
            })
            .unwrap(),
        );
        let server =
            QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer)
                .unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let finish = Arc::new(tokio::sync::Notify::new());
        let released = Arc::new(tokio::sync::Notify::new());
        server.handle_fallible_with_admission("held_failure", Access::MEMBERS, RequestOptions { deadline: Some(Duration::from_secs(1)), ..Default::default() }, {
            let entered = entered.clone(); let finish = finish.clone();
            move |_, _| { let entered = entered.clone(); let finish = finish.clone(); async move { entered.notify_one(); finish.notified().await; Err(QueryHandlerError::Rejected(Rejection { code: "early".into(), message: "before deadline".into() })) } }
        }, {
            let released = released.clone(); move |_, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
        }).unwrap();
        let (client_net, owner, key) = networks(server.extension().unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), key),
            owner.accept_path(FramedStream::new(right))
        );
        let client = Client::new(dial.unwrap(), Options::default()).unwrap();
        accept.unwrap();
        tokio::time::timeout(Duration::from_secs(8), async {
            let request = client.query("held_failure", b""); tokio::pin!(request);
            tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("query ended early: {result:?}") }
            let recheck = server.reauthorize(); tokio::pin!(recheck);
            tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
            finish.notify_one();
            tokio::time::timeout(Duration::from_secs(2), released.notified()).await.expect("admission remained held after deadline");
            tokio::time::sleep(Duration::from_millis(250)).await;
            allow.notify_one(); recheck.await.unwrap();
            let result = request.await;
            assert!(matches!(result, Err(Error::Failure(f)) if f.code == if deny { "forbidden" } else { "timeout" }));
        }).await.unwrap();
        client_net.close();
        owner.close();
    }
}

#[tokio::test]
async fn failed_command_deadline_releases_admission_during_reauthorization_denied() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let handled = Arc::new(tokio::sync::Notify::new());
    routes
        .handle_with_admission(
            "deadline_guard",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let handled = handled.clone();
                move |_, _, _, payload, tx| {
                    tx.put("items", "row", payload)?;
                    handled.notify_one();
                    Err(keywire::state::owned::commands::HandlerError::Failed(
                        keywire::state::owned::Error::Invalid,
                    ))
                }
            },
            {
                let admitted = admitted.clone();
                let released = released.clone();
                move |_, _, _, _| {
                    let admitted = admitted.clone();
                    let released = released.clone();
                    async move {
                        admitted.notify_one();
                        Admission::accepted(Some(Box::new(move || released.notify_one())))
                    }
                }
            },
        )
        .unwrap();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                        false
                    } else {
                        true
                    }
                }
            }
        })
        .unwrap(),
    );
    let server = QueryServer::new_with_commands(
        16,
        limits,
        Timeouts::default(),
        1,
        routes,
        Some(authorizer),
    )
    .unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let stream = conn.open_extension_stream(16, false).await.unwrap();
        let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: vec![1; 16].into(), name: "deadline_guard".into(), payload: b"payload".to_vec().into() })) };
        let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
        let split = framed.len() - 7;
        let mut at = 0; while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
        admitted.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        let mut at = split; while at < framed.len() { at += stream.write(&framed[at..]).await.unwrap(); }
        let ran = tokio::time::timeout(Duration::from_millis(750), handled.notified()).await.is_ok();
        let timely = tokio::time::timeout(Duration::from_secs(2), released.notified()).await.is_ok();
        allow.notify_one(); recheck.await.unwrap();
        assert!(ran, "command did not run while the recheck was pending");
        assert!(timely, "admission was held beyond the deadline");
        assert!(state.get("items", "row").unwrap().is_none());
        let (answer, _) = async_wire::read(&stream, 4096, wire::Counts { page_entries: 1024, max_collections: 64 }).await.unwrap();
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "forbidden"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn channel_failure_deadline_releases_admission_during_reauthorization_denied() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let checks = Arc::new(AtomicUsize::new(0));
    let checking = Arc::new(tokio::sync::Notify::new());
    let allow = Arc::new(tokio::sync::Notify::new());
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(5), {
            let checks = checks.clone();
            let checking = checking.clone();
            let allow = allow.clone();
            move |_, _| {
                let checks = checks.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                async move {
                    if checks.fetch_add(1, Ordering::SeqCst) > 0 {
                        checking.notify_one();
                        allow.notified().await;
                        false
                    } else {
                        true
                    }
                }
            }
        })
        .unwrap(),
    );
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let finish = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    routes.handle_with_admission("held_failure", Access::MEMBERS, RequestOptions { deadline: Some(Duration::from_secs(1)), ..Default::default() }, {
        let entered = entered.clone(); let finish = finish.clone();
        move |_, _, _, _| { let entered = entered.clone(); let finish = finish.clone(); async move { entered.notify_one(); finish.notified().await; Err(ChannelHandlerError::Rejected { code: "early".into(), message: "before deadline".into() }) } }
    }, {
        let released = released.clone(); move |_, _, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
    }).unwrap();
    let server =
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server.serve_channels(routes).unwrap();
    let (client_net, server_net, owner_key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), owner_key),
        server_net.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        let channel = client.open_channel("held_failure", b"").await.unwrap();
        entered.notified().await;
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        finish.notify_one();
        let timely = tokio::time::timeout(Duration::from_millis(750), released.notified()).await.is_ok();
        tokio::time::sleep(Duration::from_millis(1100)).await;
        allow.notify_one(); recheck.await.unwrap();
        assert!(timely, "admission was held after the handler returned");
        assert!(matches!(channel.recv().await, Err(Error::Failure(f)) if f.code == "forbidden"));
    }).await;
    client_net.close();
    server_net.close();
    result.unwrap();
}

#[tokio::test]
async fn closed_remote_subscriptions_release_all_wake_capacity() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, Timeouts},
        limits::Limits,
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    };
    let limits = Limits {
        commanding: 1,
        querying: 1,
        reading: 1,
        authorize_queue: 1,
        ..Default::default()
    };
    let mut collection = Collection::owned("p/", Access::MEMBERS);
    collection.prefix = true;
    let declarations = Declarations::new(vec![collection], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        for index in 0..50 {
            let mut sub = client.subscribe(&format!("p/{index}"), None).await.unwrap();
            assert!(sub.next().await.unwrap().synced);
            sub.close().await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut active = Vec::new();
        for index in 0..4 {
            let mut sub = client
                .subscribe(&format!("p/active{index}"), None)
                .await
                .unwrap();
            assert!(sub.next().await.unwrap().synced);
            active.push(sub);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        for (index, mut sub) in active.into_iter().enumerate() {
            state
                .update(|tx| tx.put(&format!("p/active{index}"), "row", b"value"))
                .unwrap();
            let batch = tokio::time::timeout(Duration::from_secs(2), sub.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(batch.rows.len(), 1);
            assert_eq!(batch.rows[0].data, b"value");
            sub.close().await.unwrap();
        }
    })
    .await
    .unwrap();
    client_net.close();
    owner.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn compressed_query_and_channel_finish_within_deadline_when_replies_fit() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let released = Arc::new(AtomicUsize::new(0));
    let mut seed = 1u64;
    let bytes = Arc::new(
        (0..65_536)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect::<Vec<_>>(),
    );
    let options = RequestOptions {
        compressed: true,
        deadline: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server
        .handle_with_admission(
            "small",
            Access::MEMBERS,
            options,
            {
                let bytes = bytes.clone();
                move |_, _| {
                    let bytes = bytes.clone();
                    async move { Ok(bytes.as_ref().clone()) }
                }
            },
            {
                let released = released.clone();
                move |_, _, _| {
                    let released = released.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            released.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    channels
        .handle_with_admission(
            "small",
            Access::MEMBERS,
            options,
            {
                let bytes = bytes.clone();
                move |_, _, _, channel| {
                    let bytes = bytes.clone();
                    async move {
                        for chunk in bytes.chunks(4096) {
                            channel
                                .send(chunk)
                                .await
                                .map_err(|_| ChannelHandlerError::Internal)?;
                        }
                        Ok(())
                    }
                }
            },
            {
                let released = released.clone();
                move |_, _, _, _| {
                    let released = released.clone();
                    async move {
                        Admission::accepted(Some(Box::new(move || {
                            released.fetch_add(1, Ordering::SeqCst);
                        })))
                    }
                }
            },
        )
        .unwrap();
    server.serve_channels(channels).unwrap();
    let ext = Extension::new(16, |_, _| async {}).unwrap();
    let (client_net, owner, key) =
        networks_with_compression(ext, server.extension().unwrap(), Mode::Force, 1);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(client.query("small", b"").await.unwrap(), *bytes);
        let channel = client.open_channel("small", b"").await.unwrap();
        for chunk in bytes.chunks(4096) {
            assert_eq!(channel.recv().await.unwrap().as_deref(), Some(chunk));
        }
        assert_eq!(channel.recv().await.unwrap(), None);
        while released.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    client_net.close();
    owner.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_and_conflicting_commands_held_by_reauthorization_reset_with_unknown_outcome() {
    use keywire::state::{
        authorization::Authorizer,
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    for busy in [true, false] {
        let limits = Limits {
            commanding: if busy { 1 } else { 2 },
            ..Default::default()
        };
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                    .unwrap(),
                limits,
            )
            .unwrap(),
        );
        let routes = CommandRoutes::new(
            Arc::new(Commands::open(state.clone()).unwrap()),
            Duration::ZERO,
            1,
        )
        .unwrap();
        let entered = Arc::new(tokio::sync::Notify::new());
        let admitted = Arc::new(AtomicUsize::new(0));
        let admitted_notify = Arc::new(tokio::sync::Notify::new());
        let runs = Arc::new(AtomicUsize::new(0));
        let (send_gate, recv_gate) = std::sync::mpsc::channel();
        let recv_gate = Arc::new(std::sync::Mutex::new(recv_gate));
        routes
            .handle_with_admission(
                "run",
                Access::MEMBERS,
                RequestOptions {
                    deadline: Some(Duration::from_secs(1)),
                    ..Default::default()
                },
                {
                    let entered = entered.clone();
                    let runs = runs.clone();
                    let recv_gate = recv_gate.clone();
                    move |_, _, _, payload, tx| {
                        if payload == b"hold" {
                            runs.fetch_add(1, Ordering::SeqCst);
                            entered.notify_one();
                            recv_gate.lock().unwrap().recv().unwrap();
                        }
                        tx.put("items", std::str::from_utf8(payload).unwrap(), payload)?;
                        Ok(())
                    }
                },
                {
                    let admitted = admitted.clone();
                    let admitted_notify = admitted_notify.clone();
                    move |_, _, _, _| {
                        let admitted = admitted.clone();
                        let admitted_notify = admitted_notify.clone();
                        async move {
                            admitted.fetch_add(1, Ordering::SeqCst);
                            admitted_notify.notify_one();
                            Admission::accepted(None)
                        }
                    }
                },
            )
            .unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let checking = Arc::new(tokio::sync::Notify::new());
        let (allow, _) = tokio::sync::watch::channel(false);
        let authorizer = Arc::new(
            Authorizer::new(limits, Duration::from_secs(5), {
                let armed = armed.clone();
                let checking = checking.clone();
                let allow = allow.clone();
                move |_, _| {
                    let armed = armed.clone();
                    let checking = checking.clone();
                    let mut allowed = allow.subscribe();
                    async move {
                        if armed.load(Ordering::SeqCst) {
                            checking.notify_one();
                            while !*allowed.borrow() {
                                if allowed.changed().await.is_err() {
                                    break;
                                }
                            }
                        }
                        true
                    }
                }
            })
            .unwrap(),
        );
        let server = QueryServer::new_with_commands(
            16,
            limits,
            Timeouts::default(),
            1,
            routes,
            Some(authorizer),
        )
        .unwrap();
        let (client_net, owner, key) = networks(server.extension().unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (dial, accept) = tokio::join!(
            client_net.dial_path(FramedStream::new(left), key),
            owner.accept_path(FramedStream::new(right))
        );
        let conn = dial.unwrap();
        accept.unwrap();
        let client = Arc::new(
            Client::new(
                conn.clone(),
                Options {
                    limits,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            let x = [1; 16];
            if busy { client.command(x, "run", b"v").await.unwrap(); }
            let held = { let client = client.clone(); tokio::spawn(async move { client.command(if busy { [2; 16] } else { x }, "run", b"hold").await }) };
            entered.notified().await;
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            let payload = if busy { b"v".as_slice() } else { b"w".as_slice() };
            let request = state::Envelope { version: 1, body: Some(Body::Command(state::Command { id: x.to_vec().into(), name: "run".into(), payload: payload.to_vec().into() })) };
            let mut framed = Vec::new(); wire::write(&mut framed, &request, 4096).unwrap();
            let split = framed.len() - payload.len();
            let mut at = 0; while at < split { at += stream.write(&framed[at..split]).await.unwrap(); }
            let expected = if busy { 3 } else { 2 };
            while admitted.load(Ordering::SeqCst) < expected { admitted_notify.notified().await; }
            armed.store(true, Ordering::SeqCst);
            let recheck = server.reauthorize(); tokio::pin!(recheck);
            tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization finished early: {result:?}") }
            let mut at = split; while at < framed.len() { at += stream.write(&framed[at..]).await.unwrap(); }
            tokio::time::sleep(Duration::from_millis(1300)).await;
            allow.send_replace(true); recheck.await.unwrap();
            let error = stream.read(&mut [0; 1]).await.unwrap_err();
            let keywire::connection_stream::StreamError::Io(error) = error else { panic!("unexpected stream error") };
            assert_eq!(error.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()), Some(&keywire::mux::ResetError { code: 1, remote: true }));
            send_gate.send(()).unwrap();
            let _ = held.await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async { while state.get("items", "hold").unwrap().is_none() { tokio::task::yield_now().await; } }).await.unwrap();
            assert!(client.command(x, "run", if busy { b"v" } else { b"hold" }).await.is_ok());
            assert_eq!(runs.load(Ordering::SeqCst), 1);
        }).await.unwrap();
        client_net.close();
        owner.close();
        state.close_async().await.unwrap();
    }
}

#[tokio::test]
async fn oversized_blob_write_is_refused_before_opening_sink() {
    use keywire::{
        network::Peer,
        state::{
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobRoutes, BlobSink, BlobUpload, QueryContext, QueryServer,
            },
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Sink(Arc<AtomicUsize>);
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(BlobError::Internal)
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        max_blob: 100 * 65_536,
        ..Default::default()
    };
    let begun = Arc::new(AtomicUsize::new(0));
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    routes
        .sink("u/", Access::MEMBERS, Arc::new(Sink(begun.clone())))
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    let request = state::Envelope {
        version: 1,
        body: Some(Body::WriteBlob(state::WriteBlob {
            prefix: "u/".into(),
            size: limits.max_blob + 1,
            chunk_size: limits.chunk_size,
            digest: vec![0; 32].into(),
        })),
    };
    async_wire::write(&stream, &request, 4096).await.unwrap();
    let (answer, _) = async_wire::read(
        &stream,
        4096,
        wire::Counts {
            page_entries: 16,
            max_collections: 16,
        },
    )
    .await
    .unwrap();
    assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "too_large"));
    assert_eq!(begun.load(Ordering::SeqCst), 0);
    client.close();
    owner.close();
}

#[tokio::test]
async fn compressed_channel_burst_drains_by_its_deadline() {
    use keywire::state::{
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::{Admission, ChannelHandlerError, ChannelRoutes, QueryServer},
    };
    let mut seed = 1u64;
    let burst = Arc::new(
        (0..270)
            .map(|_| {
                let mut bytes = vec![0; 4096];
                for byte in &mut bytes {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    *byte = seed as u8;
                }
                bytes
            })
            .collect::<Vec<_>>(),
    );
    let limits = Limits::default();
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let sent = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    routes.handle_with_admission("burst", Access::MEMBERS, RequestOptions { compressed: true, deadline: Some(Duration::from_secs(1)), ..Default::default() }, {
        let burst = burst.clone(); let sent = sent.clone(); move |_, _, _, channel| { let burst = burst.clone(); let sent = sent.clone(); async move {
            for bytes in burst.iter() { channel.send(bytes).await.map_err(|_| ChannelHandlerError::Internal)?; }
            sent.notify_one(); Ok(())
        }}
    }, {
        let released = released.clone(); move |_, _, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
    }).unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_channels(routes).unwrap();
    let ext = Extension::new(16, |_, _| async {}).unwrap();
    let (client, owner, key) =
        networks_with_compression(ext, server.extension().unwrap(), Mode::Force, 1);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let stream = conn.open_extension_stream(16, true).await.unwrap();
    let started = std::time::Instant::now();
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 1,
            body: Some(Body::OpenChannel(state::OpenChannel {
                name: "burst".into(),
                payload: b"a".to_vec().into(),
            })),
        },
        4096,
    )
    .await
    .unwrap();
    let (opened, _) = async_wire::read(
        &stream,
        4096,
        wire::Counts {
            page_entries: 16,
            max_collections: 16,
        },
    )
    .await
    .unwrap();
    assert!(matches!(opened.body, Some(Body::ChannelOpened(_))));
    tokio::time::timeout(Duration::from_secs(2), sent.notified())
        .await
        .expect("handler did not queue the burst");
    tokio::time::timeout(Duration::from_secs(3), released.notified())
        .await
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(800));
    tokio::time::timeout(Duration::from_secs(3), stream.ended())
        .await
        .unwrap();
    let error = stream.read(&mut [0; 1]).await.unwrap_err();
    let keywire::connection_stream::StreamError::Io(error) = error else {
        panic!("unexpected stream error")
    };
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: 1,
            remote: true
        })
    );
    client.close();
    owner.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn command_deadline_resets_blocked_answer_and_replay_finds_commit() {
    use keywire::state::{
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits {
        max_query_result: 2 << 20,
        ..Default::default()
    };
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1)
                .unwrap(),
            limits,
        )
        .unwrap(),
    );
    let routes = CommandRoutes::new(
        Arc::new(Commands::open(state.clone()).unwrap()),
        Duration::ZERO,
        1,
    )
    .unwrap();
    let runs = Arc::new(AtomicUsize::new(0));
    let released = Arc::new(tokio::sync::Notify::new());
    routes.handle_with_admission("run", Access::MEMBERS, RequestOptions { deadline: Some(Duration::from_secs(1)), ..Default::default() }, {
        let runs = runs.clone(); move |_, _, _, payload, tx| { runs.fetch_add(1, Ordering::SeqCst); tx.put("items", "row", payload)?; Ok(()) }
    }, {
        let released = released.clone(); move |_, _, _, _| { let released = released.clone(); async move { Admission::accepted(Some(Box::new(move || released.notify_one()))) } }
    }).unwrap();
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 2, routes, None).unwrap();
    let querying = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(tokio::sync::Notify::new());
    server
        .handle("big", Access::MEMBERS, RequestOptions::default(), {
            let querying = querying.clone();
            let started = started.clone();
            move |_, _| {
                let querying = querying.clone();
                let started = started.clone();
                async move {
                    querying.fetch_add(1, Ordering::SeqCst);
                    started.notify_one();
                    Ok(vec![0; 2 << 20])
                }
            }
        })
        .unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let client = Client::new(
        conn.clone(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut fill = Vec::new();
        for _ in 0..5 {
            let stream = conn.open_extension_stream(16, false).await.unwrap();
            async_wire::write(
                &stream,
                &state::Envelope {
                    version: 1,
                    body: Some(Body::Query(state::Query {
                        name: "big".into(),
                        args: b"x".to_vec().into(),
                    })),
                },
                4096,
            )
            .await
            .unwrap();
            fill.push(stream);
        }
        while querying.load(Ordering::SeqCst) < 5 {
            started.notified().await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let command = conn.open_extension_stream(16, false).await.unwrap();
        let started_at = std::time::Instant::now();
        async_wire::write(
            &command,
            &state::Envelope {
                version: 1,
                body: Some(Body::Command(state::Command {
                    id: vec![1; 16].into(),
                    name: "run".into(),
                    payload: b"a".to_vec().into(),
                })),
            },
            4096,
        )
        .await
        .unwrap();
        tokio::time::timeout(Duration::from_secs(3), released.notified())
            .await
            .unwrap();
        assert!(started_at.elapsed() >= Duration::from_millis(800));
        let err = command.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(err) = err else {
            panic!("unexpected stream error")
        };
        assert_eq!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: 1,
                remote: true
            })
        );
        assert_eq!(state.get("items", "row").unwrap().unwrap().data, b"a");
        for stream in fill {
            let _ = stream.reset(1).await;
        }
        client.command([1; 16], "run", b"a").await.unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    })
    .await
    .unwrap();
    client_net.close();
    owner.close();
    state.close_async().await.unwrap();
}

#[tokio::test]
async fn reauthorization_refuses_after_state_closes() {
    use keywire::state::{
        collections::Declarations,
        config::Timeouts,
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, Error as ServerError, QueryServer},
        store::{MemLimits, MemStore},
    };
    let limits = Limits::default();
    for with_collections in [true, false] {
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let server = if with_collections {
            let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
            server.serve_collections(state.clone()).unwrap();
            server
        } else {
            let commands = CommandRoutes::new(
                Arc::new(Commands::open(state.clone()).unwrap()),
                Duration::ZERO,
                1,
            )
            .unwrap();
            QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, commands, None)
                .unwrap()
        };
        server.reauthorize().await.unwrap();
        state.close_async().await.unwrap();
        assert!(matches!(
            server.reauthorize().await,
            Err(ServerError::Stopped)
        ));
    }
}
