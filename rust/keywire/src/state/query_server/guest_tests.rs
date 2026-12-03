use super::*;
use crate::state::{
    collections::{Collection, Declarations},
    logs::{MemLogs, MemLogsLimits},
    owned::OwnedState,
    store::{MemLimits, MemStore},
};
use std::time::Duration;

struct EmptyBlob;
impl BlobSource for EmptyBlob {
    fn open_blob(
        &self,
        _: QueryContext,
        _: Peer,
        _: &str,
        _: &[u8],
    ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
        Ok(None)
    }
}
impl BlobSink for EmptyBlob {
    fn begin_blob(
        &self,
        _: QueryContext,
        _: Peer,
        _: &str,
        _: u64,
        _: [u8; 32],
    ) -> Result<Box<dyn BlobUpload>, BlobError> {
        Err(BlobError::Internal)
    }
}

#[test]
fn extension_advertises_guests_only_for_guest_accessible_routes() {
    let limits = Limits::default();
    let timeouts = Timeouts::default();
    for (kind, access, expected) in [
        ("log", Access::MEMBERS, false),
        ("log", Access::GUESTS, true),
        ("blob", Access::MEMBERS | Access::GUESTS, true),
        ("sink", Access::GUESTS, true),
        ("collection", Access::GUESTS, true),
    ] {
        let server = if kind == "log" {
            let routes = LogRoutes::new(limits, 1).unwrap();
            let logs = MemLogs::new(
                MemLogsLimits {
                    logs: 2,
                    entries: 2,
                    bytes: 1024,
                    name_bytes: 64,
                },
                |_| {},
            )
            .unwrap();
            routes
                .register("log/", access, false, Arc::new(logs))
                .unwrap();
            QueryServer::new_with_logs(16, limits, timeouts, 1, routes, None).unwrap()
        } else {
            QueryServer::new(16, limits, timeouts, 1).unwrap()
        };
        if kind == "blob" || kind == "sink" {
            let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
            if kind == "blob" {
                routes
                    .source("blob/", access, false, Arc::new(EmptyBlob))
                    .unwrap();
            } else {
                routes.sink("blob/", access, Arc::new(EmptyBlob)).unwrap();
            }
            server.serve_blobs(routes).unwrap();
        } else if kind == "collection" {
            let declarations =
                Declarations::new(vec![Collection::owned("rows", access)], limits, 1).unwrap();
            let state = OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                declarations,
                limits,
            )
            .unwrap();
            server.serve_collections(Arc::new(state)).unwrap();
        }
        assert_eq!(server.extension().unwrap().guests, expected, "{kind}");
    }
}

#[test]
fn registration_rejects_zero_invalid_and_local_only_access() {
    use crate::state::{config::RequestOptions, owned::commands::Commands};
    let limits = Limits::default();
    for access in [
        Access::from_bits(0),
        Access::NO_PEERS,
        Access::from_bits(1 << 5),
    ] {
        assert!(
            Declarations::new(vec![Collection::owned("rows", access)], limits, 1).is_err()
                || access == Access::NO_PEERS
        );
        let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
        assert!(
            server
                .handle("query", access, RequestOptions::default(), |_, _| async {
                    Ok(vec![])
                })
                .is_err()
        );
        let channels = ChannelRoutes::new(limits, Duration::ZERO, 1).unwrap();
        assert!(
            channels
                .handle(
                    "channel",
                    access,
                    RequestOptions::default(),
                    |_, _, _, _| async { Ok(()) }
                )
                .is_err()
        );
        let logs = LogRoutes::new(limits, 1).unwrap();
        let source = Arc::new(
            MemLogs::new(
                MemLogsLimits {
                    logs: 2,
                    entries: 2,
                    bytes: 1024,
                    name_bytes: 64,
                },
                |_| {},
            )
            .unwrap(),
        );
        assert!(logs.register("log/", access, false, source).is_err());
        let blobs = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
        assert!(
            blobs
                .source("blob/", access, false, Arc::new(EmptyBlob))
                .is_err()
        );
        assert!(blobs.sink("upload/", access, Arc::new(EmptyBlob)).is_err());
        let state = Arc::new(
            OwnedState::open(
                Arc::new(MemStore::new(MemLimits::default()).unwrap()),
                Declarations::new(vec![], limits, 1).unwrap(),
                limits,
            )
            .unwrap(),
        );
        let commands =
            CommandRoutes::new(Arc::new(Commands::open(state).unwrap()), Duration::ZERO, 1)
                .unwrap();
        assert!(
            commands
                .handle(
                    "command",
                    access,
                    RequestOptions::default(),
                    |_, _, _, _, _| Ok(())
                )
                .is_err()
        );
    }
    assert!(
        Declarations::new(
            vec![Collection::owned(
                "rows",
                Access::NO_PEERS | Access::MEMBERS
            )],
            limits,
            1
        )
        .is_err()
    );
    let mut shared = Collection::shared("shared");
    shared.access = Access::MEMBERS;
    assert!(Declarations::new(vec![shared], limits, 1).is_err());
}

#[tokio::test]
async fn local_demotion_ends_row_log_and_channel_streams() {
    use crate::{
        compress::negotiation::Mode,
        connection::HandshakeConfig,
        identity::{Domain, Keypair, Signer},
        network::{Config, Network, extension::Extension},
        path::FramedStream,
        proto::v1::RecordPayload,
        roster::{
            network_id, record,
            state::Role,
            store::{MemoryStore, Roster},
        },
        state::{
            client::{Client, Error as ClientError, LogFrom, Options},
            config::RequestOptions,
        },
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let signer = Signer::from_seed(&[9; 32]);
    let network_id = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([1; 32]);
    let member = Keypair::from_private([2; 32]);
    let owner_key = owner.public;
    let owner_record = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner.public.to_vec().into(),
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
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: member.public.to_vec().into(),
            expires_ms: (now + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let roster = || {
        let (roster, _) =
            Roster::open(network_id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster
            .apply(&[owner_record.clone(), member_record.clone()], now)
            .unwrap();
        Arc::new(roster)
    };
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
    let logs = LogRoutes::new(limits, 1).unwrap();
    let source = Arc::new(
        MemLogs::new(
            MemLogsLimits {
                logs: 2,
                entries: 4,
                bytes: 1024,
                name_bytes: 64,
            },
            |_| {},
        )
        .unwrap(),
    );
    source.append("events", &[b"event"]).unwrap();
    logs.register("events", Access::MEMBERS, false, source)
        .unwrap();
    let server =
        QueryServer::new_with_logs(16, limits, Timeouts::default(), 1, logs, None).unwrap();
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
                let _ = channel.recv().await;
                Ok(())
            },
        )
        .unwrap();
    server.serve_channels(channels).unwrap();
    let role_feed = Arc::new(std::sync::Mutex::new(None));
    let mut extension = server.extension().unwrap();
    let attach = extension.attach.take().unwrap();
    extension.attach = Some(Arc::new({
        let role_feed = role_feed.clone();
        move |attachment| {
            *role_feed.lock().unwrap() = Some(attachment.role.clone());
            attach(attachment)
        }
    }));
    let config = |keypair, extensions| Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster(),
        domain: Domain::default(),
        host_secret: None,
        limits: crate::limits::Limits::default(),
        compression: Mode::Auto,
        passive: true,
        stun: Vec::new(),
        extensions,
    };
    let owner_net = Network::new(config(owner, vec![extension])).unwrap();
    let member_net = Network::new(config(
        member,
        vec![Extension::new(16, |_, _| async {}).unwrap()],
    ))
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member_net.dial_path(FramedStream::new(left), owner_key),
        owner_net.accept_path(FramedStream::new(right))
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
        assert_eq!(log.next().await.unwrap().entries, [b"event".to_vec()]);
        let channel = client.open_channel("echo", b"hi").await.unwrap();
        assert_eq!(channel.recv().await.unwrap(), Some(b"hi".to_vec()));
        role_feed
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .set(Some(Role::Member), false);
        assert!(matches!(rows.next().await, Err(ClientError::Failure(f)) if f.code == "forbidden"));
        assert!(matches!(log.next().await, Err(ClientError::Failure(f)) if f.code == "forbidden"));
        assert!(
            matches!(channel.recv().await, Err(ClientError::Failure(f)) if f.code == "forbidden")
        );
    })
    .await;
    member_net.close();
    owner_net.close();
    state.close_async().await.unwrap();
    result.unwrap();
}
