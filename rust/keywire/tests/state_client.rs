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
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: id,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster(),
        domain: Default::default(),
        host_secret: Some(host_secret.clone()),
        limits: NetworkLimits::default(),
        compression: Mode::Auto,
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
        query_server::{Admission, QueryServer, Rejection},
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
        query_server::{Admission, QueryServer, Rejection},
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
            commands::{Commands, HandlerError},
        },
        query_server::{Admission, CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let limits = Limits::default();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    let declarations =
        Declarations::new(vec![Collection::owned("items", Access::MEMBERS)], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
    let commands = Arc::new(Commands::open(state.clone()).unwrap());
    let routes = CommandRoutes::new(commands, Duration::ZERO, 3).unwrap();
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
                move |_, _, _, payload, tx| {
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
        client.command([1; 16], "put", b"one").await.unwrap();
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Accepted(_)));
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
        assert!(matches!(client.command([3;16], "refuse", b"").await, Err(Error::Rejected(f)) if f.code == "no"));
        assert!(matches!(client.outcome([3;16]).await.unwrap().outcome, Outcome::Rejected(_, f) if f.code == "no"));
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"one");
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
        2,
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
        .handle("fail", Access::MEMBERS, options, |_, _, _, _, _| {
            std::thread::sleep(Duration::from_millis(1100));
            Err(HandlerError::Failed(keywire::state::owned::Error::Invalid))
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
    use keywire::state::{
        authorization::{Authorizer, Kind},
        collections::{Collection, Declarations},
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        owned::{OwnedState, commands::Commands},
        query_server::{CommandRoutes, QueryServer},
        store::{MemLimits, MemStore},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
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
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    routes
        .handle("pending", Access::MEMBERS, RequestOptions::default(), {
            let entered = entered.clone();
            let release_rx = release_rx.clone();
            move |_, _, _, _, tx| {
                entered.notify_one();
                release_rx.lock().unwrap().recv().unwrap();
                tx.put("items", "a", b"committed")?;
                Ok(())
            }
        })
        .unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let allow_outcome = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allow = allow.clone();
            let allow_outcome = allow_outcome.clone();
            move |_, request| {
                let allow = allow.clone();
                let allow_outcome = allow_outcome.clone();
                async move {
                    match request.kind {
                        Kind::Command => allow.load(Ordering::SeqCst),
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
        allow.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        release_tx.send(()).unwrap();
        assert!(matches!(command.await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Accepted(_)));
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
        query_server::{CommandRoutes, QueryServer},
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
    routes
        .handle(
            "slow",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
            {
                let entered = entered.clone();
                move |_, _, _, _, tx| {
                    entered.notify_one();
                    std::thread::sleep(Duration::from_millis(1250));
                    tx.put("items", "a", b"committed")?;
                    Ok(())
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
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let first = client.command([1;16], "slow", b""); tokio::pin!(first);
        tokio::select! { _ = entered.notified() => {}, result = &mut first => panic!("command ended early: {result:?}") }
        assert!(matches!(client.command([1;16], "slow", b"").await, Err(Error::OutcomeUnknown(_))));
        assert!(matches!(first.await, Err(Error::OutcomeUnknown(_))));
        assert_eq!(state.get("items", "a").unwrap().unwrap().data, b"committed");
        assert!(matches!(client.outcome([1;16]).await.unwrap().outcome, Outcome::Accepted(_)));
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
        query_server::{CommandRoutes, QueryServer},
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
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    routes
        .handle(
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
        let request = client.command([1;16], "run", b""); tokio::pin!(request);
        tokio::select! { _ = entered.notified() => {}, result = &mut request => panic!("command ended early: {result:?}") }
        let recheck = server.reauthorize(); tokio::pin!(recheck);
        tokio::select! { _ = checking.notified() => {}, result = &mut recheck => panic!("reauthorization ended early: {result:?}") }
        release_tx.send(()).unwrap();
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
        let observations = observed.lock().unwrap();
        assert_eq!(observations.len(), 2);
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
        let mut sub = client.subscribe_log("ok", LogFrom::default()).await.unwrap();
        let first = sub.next().await.unwrap(); assert!(first.reset && !first.synced); assert_eq!(first.entries, vec![a.clone()]);
        let epoch = first.epoch;
        let second = sub.next().await.unwrap(); assert!(!second.synced); assert_eq!(second.entries, vec![b.clone()]);
        let third = sub.next().await.unwrap(); assert!(third.synced); assert_eq!(third.entries, vec![c.clone()]);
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
        ch.send(b"two").await.unwrap();assert_eq!(ch.recv().await.unwrap(),Some(b"two".to_vec()));
        assert!(matches!(ch.send(b"long").await,Err(Error::TooLarge)));
        ch.close().await.unwrap();assert_eq!(ch.recv().await.unwrap(),None);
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
        allow.store(false,Ordering::SeqCst);server.reauthorize().await.unwrap();
        assert!(matches!(ch.recv().await,Err(Error::Failure(f)) if f.code == "forbidden"));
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
        query_server::{ChannelRoutes, QueryServer},
    };
    let limits = Limits::default();
    let routes = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    routes
        .handle(
            "deadline",
            Access::MEMBERS,
            RequestOptions {
                deadline: Some(Duration::from_secs(1)),
                ..Default::default()
            },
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
    let client = Client::new(dial.unwrap(), Options::default()).unwrap();
    accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let ch = client.open_channel("deadline", b"").await.unwrap();
        assert!(matches!(ch.recv().await,Err(Error::Failure(f)) if f.code == "timeout"));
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
    struct Source {
        bytes: Arc<Vec<u8>>,
        closed: Arc<AtomicUsize>,
        hashes_called: Arc<AtomicUsize>,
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
            if name == "blob/missing" {
                return Ok(None);
            };
            if variant != b"" && variant != b"raw" {
                return Err(BlobError::Rejected {
                    code: "variant".into(),
                    message: "unknown variant".into(),
                });
            }
            Ok(Some(Box::new(Reader {
                bytes: self.bytes.clone(),
                closed: self.closed.clone(),
                hashes_called: self.hashes_called.clone(),
                oversized: self.oversized,
            })))
        }
    }
    struct Sink {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        aborts: Arc<AtomicUsize>,
        held: usize,
    }
    struct Upload {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        aborts: Arc<AtomicUsize>,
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
            _: Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            Ok(Box::new(Upload {
                bytes: self.bytes.clone(),
                aborts: self.aborts.clone(),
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
    let routes = BlobRoutes::new(limits, timeouts, 4).unwrap();
    let bytes = Arc::new((0..70_000).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let closed = Arc::new(AtomicUsize::new(0));
    let hashes_called = Arc::new(AtomicUsize::new(0));
    routes
        .source(
            "blob/",
            Access::MEMBERS,
            false,
            Arc::new(Source {
                bytes: bytes.clone(),
                closed: closed.clone(),
                hashes_called: hashes_called.clone(),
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
                oversized: true,
            }),
        )
        .unwrap();
    let uploaded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let aborts = Arc::new(AtomicUsize::new(0));
    routes
        .sink(
            "upload/",
            Access::MEMBERS,
            Arc::new(Sink {
                bytes: uploaded.clone(),
                aborts: aborts.clone(),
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
                bytes: resumed_upload.clone(),
                aborts: aborts.clone(),
                held: 65_536,
            }),
        )
        .unwrap();
    routes
        .sink(
            "invalid/",
            Access::MEMBERS,
            Arc::new(Sink {
                bytes: Arc::new(std::sync::Mutex::new(Vec::new())),
                aborts: aborts.clone(),
                held: 1,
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
        let mut out = Vec::new();
        let info = client
            .read_blob(
                "blob/x",
                &mut out,
                BlobRead {
                    variant: b"raw".to_vec(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(out, bytes.as_slice());
        assert_eq!(info.next, bytes.len() as u64);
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
        let mut input = std::io::Cursor::new(bytes.as_ref().clone());
        assert_eq!(client.write_blob("resume/", &mut input, bytes.len() as u64).await.unwrap(), "stored");
        assert_eq!(*resumed_upload.lock().unwrap(), *bytes);
        let mut input = std::io::Cursor::new(bytes.as_ref().clone());
        assert!(matches!(client.write_blob("invalid/", &mut input, bytes.len() as u64).await, Err(Error::Failure(f)) if f.code == "internal"));
        let mut empty = Vec::new();
        let empty_info = client.read_blob("empty/x", &mut empty, BlobRead::default()).await.unwrap();
        assert_eq!(empty_info.size, 0);
        assert!(empty.is_empty());
        let mut out = Vec::new();
        let err = client.read_blob("blob/missing", &mut out, BlobRead::default()).await.unwrap_err();
        assert!(matches!(*err.error, Error::Failure(f) if f.code == "not_found"));
        let mut out = Vec::new();
        let err = client.read_blob("blob/x", &mut out, BlobRead { variant: b"bad".to_vec(), ..Default::default() }).await.unwrap_err();
        assert!(matches!(*err.error, Error::Failure(f) if f.code == "variant"));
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
        released.notified().await;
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
        query_server::{Admission, QueryServer},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    let allowed = Arc::new(AtomicBool::new(true));
    let authorizer = Arc::new(
        Authorizer::new(Limits::default(), Duration::from_secs(2), {
            let allowed = allowed.clone();
            move |_, _| {
                let allowed = allowed.clone();
                async move { allowed.load(Ordering::SeqCst) }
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
                name: "read_cancel".into(),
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
        allowed.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), released.notified())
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
        assert!(matches!(answer.body, Some(Body::Failure(f)) if f.code == "forbidden"));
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
    state.close().unwrap();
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
        let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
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
    member_state.close().unwrap();
    owner_state.close().unwrap();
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
    let declarations = Declarations::new(vec![shared], limits, 1).unwrap();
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
        collections: vec![state::CollectionDigests {
            collection: "shared".into(),
            buckets: vec![vec![0; 32].into(); 16],
        }],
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
    assert!(matches!(answer.body, Some(Body::SyncSummary(_))));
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
    local.close().unwrap();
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
    member_state.close().unwrap();
    owner_state.close().unwrap();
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
    member.close();
    owner.close();
    local.close().unwrap();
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
    local.close().unwrap();
}

#[tokio::test]
async fn command_and_channel_read_timeouts_release_admission_and_reset() {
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
        Duration::ZERO,
        1,
    )
    .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    let admitted = Arc::new(tokio::sync::Notify::new());
    let released = Arc::new(tokio::sync::Notify::new());
    let releases = Arc::new(AtomicUsize::new(0));
    let handled = Arc::new(AtomicUsize::new(0));
    let options = RequestOptions {
        read_timeout: Some(Duration::from_secs(1)),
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
        Timeouts::default(),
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
        tokio::time::timeout(Duration::from_secs(3), released.notified())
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
    client.close();
    owner.close();
    state.close().unwrap();
}

#[tokio::test]
async fn authorization_reason_is_not_disclosed_to_the_peer() {
    use keywire::state::{
        authorization::Authorizer,
        config::{Access, RequestOptions, Timeouts},
        limits::Limits,
        query_server::QueryServer,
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
        QueryServer::new_with_authorizer(16, limits, Timeouts::default(), 1, authorizer).unwrap();
    server
        .handle(
            "private",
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
    let _accepted = accept.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), client.query("private", b""))
        .await
        .unwrap();
    let Err(Error::Failure(failure)) = result else {
        panic!("expected refusal")
    };
    assert_eq!(failure.code, "forbidden");
    assert!(!failure.message.contains("private policy explanation"));
    client_net.close();
    server_net.close();
}
