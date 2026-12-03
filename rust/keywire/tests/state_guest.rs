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
            authorization::{Authorizer, Kind},
            blob_client::BlobRead,
            blobtree,
            client::{Client, Error, LogFrom, Options},
            collections::{Collection, Declarations, Participants, RowView, ViewError},
            config::{Access, RequestOptions, Timeouts},
            limits::Limits as StateLimits,
            logs::{LogPage, MemLogs, MemLogsLimits},
            owned::{
                OwnedState,
                commands::{Commands, HandlerError},
            },
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSink, BlobSource, BlobUpload,
                ChannelHandlerError, ChannelRoutes, CommandRoutes, LogError, LogRoutes, LogSource,
                QueryContext, QueryServer,
            },
            store::{MemLimits, MemStore, Page, Row},
        },
    };
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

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

    struct PeerSource {
        allow: AtomicBool,
        peers: AtomicU8,
    }
    impl PeerSource {
        fn value(&self, peer: &keywire::network::Peer) -> Option<Vec<u8>> {
            self.peers.fetch_or(
                if peer.role == Role::Guest { 1 } else { 2 },
                Ordering::SeqCst,
            );
            if peer.role == Role::Guest {
                assert_eq!(peer.guest.as_ref().unwrap().share, Some([3; 16]));
            }
            if !self.allow.load(Ordering::SeqCst) {
                return None;
            }
            Some(match peer.role {
                Role::Guest => b"guest".to_vec(),
                Role::Member => b"member".to_vec(),
                _ => panic!("unexpected source role"),
            })
        }
    }
    impl RowView for PeerSource {
        fn view_rows(
            &self,
            peer: &keywire::network::Peer,
            _: &str,
            after: u64,
            _: usize,
            _: usize,
        ) -> Result<Page, ViewError> {
            let data = self.value(peer).ok_or_else(|| ViewError::Rejected {
                code: "forbidden".into(),
                message: "refused".into(),
            })?;
            Ok(Page {
                epoch: [3; 16],
                floor: 0,
                head: 1,
                rows: if after == 0 {
                    vec![Row {
                        id: "row".into(),
                        version: 1,
                        data,
                        ..Default::default()
                    }]
                } else {
                    vec![]
                },
                more: false,
            })
        }
    }
    impl LogSource for PeerSource {
        fn read_log(
            &self,
            _: QueryContext,
            peer: keywire::network::Peer,
            _: &str,
            from: u64,
            _: usize,
            _: usize,
        ) -> Result<LogPage, LogError> {
            let data = self.value(&peer).ok_or_else(|| LogError::Rejected {
                code: "forbidden".into(),
                message: "refused".into(),
            })?;
            Ok(LogPage {
                epoch: [4; 16],
                start: 0,
                head: 1,
                entries: if from == 0 { vec![data] } else { vec![] },
            })
        }
    }
    struct PeerBlob(Vec<u8>);
    impl BlobReader for PeerBlob {
        fn size(&self) -> u64 {
            self.0.len() as u64
        }
        fn digest(&self) -> [u8; 32] {
            blobtree::hash_blob(self.0.as_slice(), self.size(), 1_048_576)
                .unwrap()
                .0
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(
                blobtree::hash_blob(self.0.as_slice(), self.size(), 1_048_576)
                    .unwrap()
                    .1,
            )
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> std::io::Result<usize> {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(self.0.len());
            let n = output.len().min(self.0.len() - start);
            output[..n].copy_from_slice(&self.0[start..start + n]);
            Ok(n)
        }
    }
    impl BlobSource for PeerSource {
        fn open_blob(
            &self,
            _: QueryContext,
            peer: keywire::network::Peer,
            _: &str,
            variant: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            let mut data = self.value(&peer).ok_or_else(|| BlobError::Rejected {
                code: "forbidden".into(),
                message: "refused".into(),
            })?;
            data.extend_from_slice(variant);
            Ok(Some(Box::new(PeerBlob(data))))
        }
    }
    impl BlobSink for PeerSource {
        fn begin_blob(
            &self,
            _: QueryContext,
            peer: keywire::network::Peer,
            _: &str,
            _: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            self.value(&peer).ok_or_else(|| BlobError::Rejected {
                code: "forbidden".into(),
                message: "refused".into(),
            })?;
            Ok(Box::new(Upload(Vec::new())))
        }
    }
    let source = Arc::new(PeerSource {
        allow: AtomicBool::new(true),
        peers: AtomicU8::new(0),
    });
    let (guest_server, cfg, hello, roster) = fixtures(true, 4);
    let limits = StateLimits::default();
    let mut view = Collection::owned("per/", Access::MEMBERS | Access::GUESTS);
    view.prefix = true;
    view.view = Some(source.clone());
    let mut shared = Collection::shared("shared");
    shared.participants = Participants::Admitted;
    let declarations = Declarations::new(
        vec![
            Collection::owned("items", Access::GUESTS),
            Collection::owned("private-rows", Access::MEMBERS),
            shared,
            view,
        ],
        limits,
        4,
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
    let seen = Arc::new(AtomicU8::new(0));
    let guest_blob_seen = Arc::new(AtomicBool::new(false));
    let auth = Arc::new(
        Authorizer::new(limits, Duration::from_secs(1), {
            let allowed = allowed.clone();
            let seen = seen.clone();
            let guest_blob_seen = guest_blob_seen.clone();
            move |_, request| {
                let allowed = allowed.clone();
                let seen = seen.clone();
                let guest_blob_seen = guest_blob_seen.clone();
                async move {
                    if request.peer.role == Role::Guest {
                        if request.kind == Kind::ReadBlob && request.name == "public/blob" {
                            guest_blob_seen.store(true, Ordering::SeqCst);
                        }
                        assert_eq!(
                            request.peer.guest.as_ref().unwrap().grant.as_deref(),
                            Some(b"grant".as_slice())
                        );
                    } else {
                        assert_eq!(request.peer.role, Role::Member);
                        assert_eq!(request.peer.key, Keypair::from_private([55; 32]).public);
                        let bit = match (request.kind, request.name.as_str()) {
                            (Kind::Subscribe, "per/one") => 1,
                            (Kind::SubscribeLog, "per/one") => 2,
                            (Kind::ReadLog, "per/one") => 4,
                            (Kind::Command, "shared-command") => 8,
                            (Kind::Query, "both-query") => 16,
                            (Kind::ReadBlob, "per/one") => 32,
                            (Kind::WriteBlob, "per/") => 64,
                            (Kind::OpenChannel, "both-channel") => 128,
                            _ => 0,
                        };
                        seen.fetch_or(bit, Ordering::SeqCst);
                    }
                    allowed.load(Ordering::SeqCst)
                }
            }
        })
        .unwrap(),
    );
    let commands = Arc::new(Commands::open(state.clone()).unwrap());
    let routes = CommandRoutes::new(commands, Duration::ZERO, 7).unwrap();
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
    routes
        .handle(
            "private-command",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _, _| Ok(()),
        )
        .unwrap();
    routes
        .handle(
            "reject",
            Access::GUESTS,
            RequestOptions::default(),
            |_, _, _, payload, _| {
                if payload == b"no" {
                    Err(HandlerError::Rejected {
                        code: "refused".into(),
                        message: "refused".into(),
                    })
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
    routes
        .handle(
            "shared-command",
            Access::MEMBERS | Access::GUESTS,
            RequestOptions::default(),
            |_, peer, _, _, tx| {
                let name = if peer.role == Role::Guest {
                    assert!(peer.guest.is_some());
                    "guest"
                } else {
                    assert_eq!(peer.role, Role::Member);
                    "member"
                };
                tx.put("items", name, name.as_bytes())?;
                Ok(())
            },
        )
        .unwrap();
    for (name, access) in [
        ("guest-only", Access::GUESTS),
        ("nodes-only", Access::NODES),
        ("members-and-nodes", Access::MEMBERS | Access::NODES),
    ] {
        routes
            .handle(name, access, RequestOptions::default(), |_, _, _, _, _| {
                Ok(())
            })
            .unwrap();
    }
    let logs = LogRoutes::new(limits, 3).unwrap();
    logs.register(
        "per/",
        Access::MEMBERS | Access::GUESTS,
        false,
        source.clone(),
    )
    .unwrap();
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
    server.serve_collections(state.clone()).unwrap();
    let blobs = BlobRoutes::new(limits, Timeouts::default(), 3).unwrap();
    blobs
        .source(
            "per/",
            Access::MEMBERS | Access::GUESTS,
            false,
            source.clone(),
        )
        .unwrap();
    blobs
        .sink("per/", Access::MEMBERS | Access::GUESTS, source.clone())
        .unwrap();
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
    let channels = ChannelRoutes::new(limits, Duration::ZERO, 3).unwrap();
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
    channels
        .handle(
            "private-channel",
            Access::MEMBERS,
            RequestOptions::default(),
            |_, _, _, _| async { Ok(()) },
        )
        .unwrap();
    channels
        .handle(
            "both-channel",
            Access::MEMBERS | Access::GUESTS,
            RequestOptions::default(),
            |_, _, payload, channel| async move {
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
    server
        .handle(
            "both-query",
            Access::MEMBERS | Access::GUESTS,
            RequestOptions::default(),
            |_, data| async move { Ok(data) },
        )
        .unwrap();
    let root = Signer::from_seed(&[9; 32]);
    let member_key = Keypair::from_private([55; 32]);
    let time = now();
    let grant = record::sign(
        &root,
        &cfg.network,
        &RecordPayload {
            kind: 1,
            seq: time as u64,
            subject_noise_key: member_key.public.to_vec().into(),
            expires_ms: (time + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], time).unwrap();
    let member_net = Network::new(network::Config {
        handshake: HandshakeConfig {
            keypair: member_key,
            ..cfg.clone()
        },
        host_secret: None,
        domain: Domain::default(),
        roster: roster.clone(),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        stun: Vec::new(),
        extensions: vec![network::extension::Extension::new(16, |_, _| async {}).unwrap()],
    })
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
    let (left, right) = tokio::io::duplex(131072);
    let (member_dial, member_accept) = tokio::join!(
        member_net.dial_path(FramedStream::new(left), node),
        network.accept_path(FramedStream::new(right))
    );
    let member = Client::new(member_dial.unwrap(), Options::default()).unwrap();
    member_accept.unwrap();
    async fn check_peer_source<O: keywire::state::client::Opener>(
        peer: &Client<O>,
        expected: &[u8],
        source: &PeerSource,
    ) {
        for permits in [true, false] {
            source.allow.store(permits, Ordering::SeqCst);
            let mut rows = peer.subscribe("per/one", None).await.unwrap();
            let row_result = rows.next().await;
            let mut log = peer
                .subscribe_log("per/one", LogFrom::default())
                .await
                .unwrap();
            let log_result = log.next().await;
            let mut data = Vec::new();
            let blob_result = peer
                .read_blob(
                    "per/one",
                    &mut data,
                    BlobRead {
                        variant: b"+v".to_vec(),
                        ..Default::default()
                    },
                )
                .await;
            let write_result = peer
                .write_blob("per/", &mut std::io::Cursor::new(b"blob"), 4)
                .await;
            if permits {
                assert_eq!(row_result.unwrap().rows[0].data, expected);
                let batch = log_result.unwrap();
                assert_eq!(batch.entries[0], expected);
                let earlier = peer
                    .read_log("per/one", batch.epoch, 1, 1, 1024)
                    .await
                    .unwrap();
                assert_eq!(earlier.entries[0], expected);
                blob_result.unwrap();
                assert_eq!(data, [expected, b"+v"].concat());
                assert_eq!(write_result.unwrap(), "stored");
            } else {
                assert!(matches!(row_result, Err(Error::Failure(f)) if f.code == "forbidden"));
                assert!(matches!(log_result, Err(Error::Failure(f)) if f.code == "forbidden"));
                assert!(
                    matches!(blob_result, Err(e) if matches!(&*e.error, Error::Failure(f) if f.code == "forbidden"))
                );
                assert!(matches!(write_result, Err(Error::Failure(f)) if f.code == "forbidden"));
            }
        }
    }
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
        client.command([11; 16], "guest-only", b"").await.unwrap();
        assert!(matches!(client.command([12; 16], "nodes-only", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.command([13; 16], "members-and-nodes", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(member.command([11; 16], "guest-only", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(member.command([12; 16], "nodes-only", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        member.command([13; 16], "members-and-nodes", b"").await.unwrap();
        assert_eq!(member.query("both-query", b"ok").await.unwrap(), b"ok");
        let both_channel = member.open_channel("both-channel", b"hello").await.unwrap();
        assert_eq!(both_channel.recv().await.unwrap(), Some(b"hello".to_vec()));
        client.command([9; 16], "shared-command", b"").await.unwrap();
        member.command([10; 16], "shared-command", b"").await.unwrap();
        assert_eq!(state.get("items", "guest").unwrap().unwrap().data, b"guest");
        assert_eq!(state.get("items", "member").unwrap().unwrap().data, b"member");
        client.command([4; 16], "write", b"saved").await.unwrap();
        client.command([4; 16], "write", b"saved").await.unwrap();
        assert!(matches!(client.command([6; 16], "private-command", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        client.command([7; 16], "reject", b"").await.unwrap();
        assert!(matches!(client.command([8; 16], "reject", b"no").await, Err(Error::Rejected(f)) if f.code == "refused"));
        assert!(matches!(client.command([5; 16], "missing", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let channel = client.open_channel("echo", b"message").await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), Some(b"message".to_vec()));
        assert!(matches!(client.open_channel("missing", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.open_channel("private-channel", b"").await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut log = client.subscribe_log("public/events", LogFrom::default()).await.unwrap();
        let log_batch = log.next().await.unwrap();
        assert_eq!(log_batch.entries, vec![b"event".to_vec()]);
        let mut private_log = client.subscribe_log("private/events", LogFrom::default()).await.unwrap();
        assert!(matches!(private_log.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(client.read_log("private/events", [1; 16], 1, 1, 1024).await, Err(Error::Failure(f)) if f.code == "forbidden"));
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
        check_peer_source(&client, b"guest", &source).await;
        check_peer_source(&member, b"member", &source).await;
        assert_eq!(seen.load(Ordering::SeqCst), u8::MAX);
        assert!(guest_blob_seen.load(Ordering::SeqCst));
        assert_eq!(source.peers.load(Ordering::SeqCst), 3);
        for role in [Role::Guest, Role::Member] {
            assert_eq!(subscribed.lock().unwrap().iter().filter(|(peer, name)| peer.role == role && name == "per/one").count(), 2);
            assert!(refused.lock().unwrap().iter().filter(|(peer, name, code)| peer.role == role && (name == "per/one" || name == "per/") && code == "forbidden").count() >= 4);
        }
        let mut private_rows = client.subscribe("private-rows", None).await.unwrap();
        assert!(matches!(private_rows.next().await, Err(Error::Failure(f)) if f.code == "forbidden"));
        let mut shared_rows = client.subscribe("shared", None).await.unwrap();
        assert!(matches!(shared_rows.next().await, Err(Error::Failure(f)) if f.code == "not_found"));
        assert_eq!(refused.lock().unwrap().iter().filter(|(_, name, code)| name == "reject" && code == "refused").count(), 1);
        assert_eq!(refused.lock().unwrap().iter().filter(|(_, name, _)| name == "write").count(), 0);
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
    member_net.close();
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
