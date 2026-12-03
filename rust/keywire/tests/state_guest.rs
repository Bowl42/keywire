use keywire::{
    connection::HandshakeConfig,
    guest::{
        self, Grantee, Token,
        rosters::{ShareDecision, ShareGrant},
    },
    guest_connection,
    guest_invite_runtime::{AcceptError, AcceptRequest},
    guest_server::{self, Authority, GuestServer},
    identity::{Domain, Keypair, Signer},
    limits::Limits,
    mux,
    path::FramedStream,
    proto::{
        self,
        v1::{GuestHello, RecordPayload, TokenPayload},
    },
    roster::{
        network_id, record,
        store::{MemoryStore, Roster},
    },
};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug)]
struct AuthorityImpl {
    honors: bool,
}
impl Authority for AuthorityImpl {
    fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
        ShareDecision {
            honored: self.honors,
            value: ShareGrant {
                grant: b"grant".to_vec(),
                expires_ms: 0,
            },
        }
    }
    fn accept(
        &self,
        _: AcceptRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>> {
        Box::pin(async { Err(AcceptError::Refused) })
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
fn fixtures(honors: bool, max: usize) -> (GuestServer, HandshakeConfig, GuestHello, Arc<Roster>) {
    fixtures_with_limits(
        honors,
        Limits {
            guest_conns: max,
            ..Limits::default()
        },
    )
}
fn fixtures_with_limits(
    honors: bool,
    limits: Limits,
) -> (GuestServer, HandshakeConfig, GuestHello, Arc<Roster>) {
    fixtures_with_authority(Arc::new(AuthorityImpl { honors }), limits)
}
fn fixtures_with_authority(
    authority: Arc<dyn Authority>,
    limits: Limits,
) -> (GuestServer, HandshakeConfig, GuestHello, Arc<Roster>) {
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let node = Keypair::from_private([1; 32]);
    let guest = Keypair::from_private([2; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: node.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    roster.apply(std::slice::from_ref(&genesis), now()).unwrap();
    let payload = TokenPayload {
        kind: 2,
        node_id: vec![1; 16].into(),
        share_id: vec![3; 16].into(),
        grantee: guest.public.to_vec().into(),
        grant: b"grant".to_vec().into(),
        anonymous: true,
        ..Default::default()
    };
    let encoded = guest::sign_token(
        &payload,
        network,
        now(),
        &Domain::default(),
        &signer,
        &[genesis],
        node.public,
    )
    .unwrap();
    let share = proto::decode(&encoded).unwrap();
    let handshake = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair,
        features: 0,
        timeout: Duration::from_secs(3),
        loopback: None,
    };
    let roster = Arc::new(roster);
    let server = GuestServer::new(guest_server::Config {
        handshake: handshake(node.clone()),
        roster: roster.clone(),
        domain: Domain::default(),
        authority,
        guest_rosters: None,
        anonymous_only: true,
        limits,
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: None,
    })
    .unwrap();
    (
        server,
        handshake(guest),
        GuestHello {
            share: Some(share),
            ..Default::default()
        },
        roster,
    )
}

#[tokio::test]
async fn guest_queries_subscriptions_and_reauthorization() {
    use keywire::{
        compress::negotiation::Mode,
        network::{self, Network},
        roster::state::Role,
        state::{
            authorization::Authorizer,
            blob_client::BlobRead,
            blobtree,
            client::{Client, Error, LogFrom, Options},
            collections::{Collection, Declarations},
            config::{Access, RequestOptions, Timeouts},
            limits::Limits as StateLimits,
            logs::{MemLogs, MemLogsLimits},
            owned::{OwnedState, commands::Commands},
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSink, BlobSource, BlobUpload,
                ChannelHandlerError, ChannelRoutes, CommandRoutes, LogRoutes, QueryContext,
                QueryServer,
            },
            store::{MemLimits, MemStore},
        },
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct GuestBlob;
    impl BlobSource for GuestBlob {
        fn open_blob(
            &self,
            _: QueryContext,
            peer: keywire::network::Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            assert_eq!(peer.role, Role::Guest);
            assert!(peer.guest.is_some());
            Ok(Some(Box::new(GuestBlob)))
        }
    }
    impl BlobReader for GuestBlob {
        fn size(&self) -> u64 {
            4
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(&b"blob"[..], 4, 1_048_576).unwrap().0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(blobtree::hash_blob(&b"blob"[..], 4, 1_048_576).unwrap().1)
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> std::io::Result<usize> {
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(4);
            let count = output.len().min(4 - start);
            output[..count].copy_from_slice(&b"blob"[start..start + count]);
            Ok(count)
        }
    }
    struct GuestSink;
    struct Upload(Vec<u8>);
    impl BlobSink for GuestSink {
        fn begin_blob(
            &self,
            _: QueryContext,
            peer: keywire::network::Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            assert_eq!(peer.role, Role::Guest);
            assert!(peer.guest.is_some());
            Ok(Box::new(Upload(Vec::new())))
        }
    }
    impl BlobUpload for Upload {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(&mut self, _: QueryContext, _: u64, data: &[u8]) -> Result<(), BlobError> {
            self.0.extend_from_slice(data);
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, _: &[[u8; 32]]) -> Result<String, BlobError> {
            assert_eq!(self.0, b"blob");
            Ok("stored".into())
        }
        fn abort(&mut self, _: QueryContext) {}
    }

    let (guest_server, cfg, hello, roster) = fixtures(true, 4);
    let limits = StateLimits::default();
    let declarations = Declarations::new(
        vec![
            Collection::owned("items", Access::GUESTS),
            Collection::shared("shared"),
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
    state.update(|tx| tx.put("items", "row", b"value")).unwrap();
    let allowed = Arc::new(AtomicBool::new(true));
    let auth = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allowed = allowed.clone();
            move |_, request| {
                let allowed = allowed.clone();
                async move {
                    assert_eq!(request.peer.role, Role::Guest);
                    assert_eq!(
                        request.peer.guest.as_ref().unwrap().grant.as_deref(),
                        Some(b"grant".as_slice())
                    );
                    allowed.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let commands = Arc::new(Commands::open(state.clone()).unwrap());
    let routes = CommandRoutes::new(commands, Duration::ZERO, 2).unwrap();
    routes
        .handle(
            "write",
            Access::GUESTS,
            RequestOptions::default(),
            |_, peer, _, payload, tx| {
                assert_eq!(peer.role, Role::Guest);
                tx.put("items", "command", payload)?;
                Ok(())
            },
        )
        .unwrap();
    let logs = LogRoutes::new(limits, 2).unwrap();
    let memory_logs = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 4,
                entries: 8,
                bytes: 1024,
                name_bytes: 64,
            },
            |_| {},
        )
        .unwrap(),
    );
    memory_logs.append("public/events", &[b"event"]).unwrap();
    logs.register("public/", Access::GUESTS, false, memory_logs.clone())
        .unwrap();
    logs.register("private/", Access::MEMBERS, false, memory_logs)
        .unwrap();
    let server = QueryServer::new_with_commands_and_logs(
        16,
        limits,
        Timeouts::default(),
        4,
        routes,
        logs,
        Some(auth),
    )
    .unwrap();
    server.serve_collections(state).unwrap();
    let blobs = BlobRoutes::new(limits, Timeouts::default(), 2).unwrap();
    blobs
        .source("public/", Access::GUESTS, false, Arc::new(GuestBlob))
        .unwrap();
    blobs
        .source("private/", Access::MEMBERS, false, Arc::new(GuestBlob))
        .unwrap();
    blobs
        .sink("upload/", Access::GUESTS, Arc::new(GuestSink))
        .unwrap();
    blobs
        .sink("private/", Access::MEMBERS, Arc::new(GuestSink))
        .unwrap();
    server.serve_blobs(blobs).unwrap();
    let refused = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_refused({
            let refused = refused.clone();
            move |peer, name, code, _| {
                refused
                    .lock()
                    .unwrap()
                    .push((peer, name.to_owned(), code.to_owned()))
            }
        })
        .unwrap();
    let subscribed = Arc::new(std::sync::Mutex::new(Vec::new()));
    server
        .on_subscribed({
            let subscribed = subscribed.clone();
            move |peer, name| subscribed.lock().unwrap().push((peer, name.to_owned()))
        })
        .unwrap();
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
    channels
        .handle(
            "echo",
            Access::GUESTS,
            RequestOptions::default(),
            |_, peer, payload, channel| async move {
                assert_eq!(peer.role, Role::Guest);
                channel
                    .send(&payload)
                    .await
                    .map_err(|_| ChannelHandlerError::Internal)?;
                Ok(())
            },
        )
        .unwrap();
    server.serve_channels(channels).unwrap();
    server
        .handle(
            "guest",
            Access::GUESTS,
            RequestOptions::default(),
            |peer, bytes| async move {
                assert_eq!(peer.role, Role::Guest);
                assert!(peer.guest.unwrap().grantee.anonymous);
                Ok(bytes)
            },
        )
        .unwrap();
    server
        .handle(
            "member",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _| async { Ok(Vec::new()) },
        )
        .unwrap();
    let network = Network::new(network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg.clone()
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![server.extension().unwrap()],
    })
    .unwrap();
    network.attach_guest_server(guest_server.clone()).unwrap();
    let (a, b) = tokio::io::duplex(131072);
    let node = Keypair::from_private([1; 32]).public;
    let domain = Domain::default();
    let (client, accepted) = tokio::join!(
        guest_connection::dial_path(
            FramedStream::new(a),
            &cfg,
            node,
            &hello,
            &domain,
            now(),
            mux::Config::default()
        ),
        network.accept_path(FramedStream::new(b))
    );
    let guest = client.unwrap();
    let client = Client::new(guest.clone(), Options::default()).unwrap();
    accepted.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let sync = guest.open_extension(16, false).await.unwrap();
        keywire::state::async_wire::write(&sync, &keywire::proto::state::Envelope {
            version: 1,
            body: Some(keywire::proto::state::envelope::Body::SyncOpen(Default::default())),
        }, 65536).await.unwrap();
        let error = sync.read(&mut [0; 1]).await.unwrap_err();
        let keywire::connection_stream::StreamError::Io(error) = error else { panic!("unexpected sync failure") };
        assert_eq!(error.get_ref().and_then(|e| e.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError { code: 1, remote: true }));
        assert_eq!(client.query("guest", b"hello").await.unwrap(), b"hello");
        assert!(matches!(client.query("member", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.query("missing", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        client.command([4; 16], "write", b"saved").await.unwrap();
        client.command([4; 16], "write", b"saved").await.unwrap();
        assert!(matches!(client.command([5; 16], "missing", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let channel = client.open_channel("echo", b"message").await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), Some(b"message".to_vec()));
        assert!(matches!(client.open_channel("missing", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut log = client.subscribe_log("public/events", LogFrom::default()).await.unwrap();
        let log_batch = log.next().await.unwrap();
        assert_eq!(log_batch.entries, vec![b"event".to_vec()]);
        let mut private_log = client.subscribe_log("private/events", LogFrom::default()).await.unwrap();
        assert!(matches!(private_log.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut missing_log = client.subscribe_log("missing", LogFrom::default()).await.unwrap();
        assert!(matches!(missing_log.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut blob = Vec::new();
        client.read_blob("public/blob", &mut blob, BlobRead::default()).await.unwrap();
        assert_eq!(blob, b"blob");
        let refused_blob = client.read_blob("private/blob", &mut Vec::new(), BlobRead::default()).await.unwrap_err();
        assert!(matches!(*refused_blob.error, Error::Failure(f) if f.code == "forbidden"));
        let missing_blob = client.read_blob("missing", &mut Vec::new(), BlobRead::default()).await.unwrap_err();
        assert!(matches!(*missing_blob.error, Error::Failure(f) if f.code == "forbidden"));
        assert_eq!(client.write_blob("upload/", &mut std::io::Cursor::new(b"blob"), 4).await.unwrap(), "stored");
        assert!(matches!(client.write_blob("private/", &mut std::io::Cursor::new(b"blob"), 4).await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.write_blob("missing/", &mut std::io::Cursor::new(b"blob"), 4).await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut watch = client.subscribe("items", None).await.unwrap();
        let batch = watch.next().await.unwrap();
        assert_eq!(batch.rows[0].data, b"value");
        allowed.store(false, Ordering::SeqCst);
        server.reauthorize().await.unwrap();
        assert!(matches!(watch.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.query("guest", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(refused.lock().unwrap().iter().any(|(peer, name, code)| peer.role == Role::Guest && peer.guest.is_some() && name == "member" && code == "forbidden"));
        assert!(subscribed.lock().unwrap().iter().any(|(peer, name)| peer.role == Role::Guest && peer.guest.is_some() && name == "items"));
        guest_server.close_guests([3; 16]);
        assert!(client.query("guest", b"").await.is_err());
    }).await;
    network.close();
    guest_server.close();
    result.unwrap();
}

#[test]
fn failed_shared_attachment_preserves_the_state_error() {
    use keywire::{
        compress::negotiation::Mode,
        network::{self, Network},
        state::{
            collections::{Collection, Declarations},
            config::Timeouts,
            limits::{Limits as StateLimits, SharedLimits},
            owned::{Error as StateError, OwnedState},
            query_server::QueryServer,
            shared::LoadError,
            store::{MemLimits, MemStore, Row, Stamp, Store},
        },
    };
    use std::error::Error as _;

    let (guest_server, cfg, _, roster) = fixtures(true, 4);
    let limits = StateLimits::default();
    let store = Arc::new(MemStore::new(MemLimits::default()).unwrap());
    store
        .update(&mut |tx| {
            for id in ["a", "b"] {
                tx.put(
                    "shared",
                    Row {
                        id: id.into(),
                        stamp: Stamp {
                            time_ms: 1,
                            writer: [7; 32],
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                )?;
            }
            Ok(())
        })
        .unwrap();
    let mut shared = Collection::shared("shared");
    shared.shared = SharedLimits {
        max_entries: 1,
        ..Default::default()
    };
    let declarations = Declarations::new(vec![shared], limits, 1).unwrap();
    let state = Arc::new(OwnedState::open(store, declarations, limits).unwrap());
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_collections(state.clone()).unwrap();
    let result = Network::new(network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![server.extension().unwrap()],
    });
    let Err(network::Error::Attach(error)) = result else {
        panic!("shared attachment unexpectedly succeeded");
    };
    assert!(matches!(
        error
            .source()
            .and_then(|cause| cause.downcast_ref::<StateError>()),
        Some(StateError::SharedLoad(LoadError::Full))
    ));
    assert!(matches!(state.update(|_| Ok(())), Err(StateError::Stopped)));
    guest_server.close();
}
