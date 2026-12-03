//! State operations against the Go peer.
mod support;
use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::Keypair,
    limits::Limits as NetworkLimits,
    network::{Config, Network},
    roster::store::{MemoryStore, Roster},
    state::{
        blob_client::BlobRead,
        client::{Client, LogFrom, Options},
        collections::{Collection, Declarations, Participants},
        config::Timeouts,
        limits::{Limits, SharedLimits},
        owned::OwnedState,
        query_server::QueryServer,
        store::{MemLimits, MemStore},
    },
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[tokio::test]
async fn go_state_operations_and_shared_replication() {
    let keypair = Keypair::from_private([2; 32]);
    let allow = hex::encode(keypair.public);
    let invite = "1a".repeat(32);
    let mut peer = support::Process::start(
        support::peer_binary(),
        &["-allow", &allow, "-invite", &invite],
    );
    let peer: serde_json::Value = peer.json();
    let field = |name: &str| peer[name].as_str().unwrap();
    let network_id = hex::decode(field("network")).unwrap().try_into().unwrap();
    let owner = hex::decode(field("key")).unwrap().try_into().unwrap();
    let records: Vec<Vec<u8>> = field("clientCredentials")
        .split(',')
        .map(|r| hex::decode(r).unwrap())
        .collect();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (roster, _) =
        Roster::open(network_id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
    roster.apply(&records, now).unwrap();
    let limits = Limits {
        chunk_size: 64 << 10,
        max_blob: 4 << 20,
        ..Default::default()
    };
    let mut shared = Collection::shared("shared");
    shared.participants = Participants::Admitted;
    shared.shared = SharedLimits {
        max_value: 256 << 10,
        max_bytes: 4 << 20,
        ..Default::default()
    };
    let declarations = Declarations::new(vec![shared], limits, 1).unwrap();
    let state = Arc::new(
        OwnedState::open(
            Arc::new(MemStore::new(MemLimits::default()).unwrap()),
            declarations,
            limits,
        )
        .unwrap(),
    );
    let routes = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    routes.serve_collections(state.clone()).unwrap();
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "interop".into(),
            network: network_id,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: Arc::new(roster),
        domain: Default::default(),
        host_secret: None,
        limits: NetworkLimits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![routes.extension().unwrap()],
    })
    .unwrap();
    let conn = network.dial_endpoint(field("url"), owner).await.unwrap();
    let client = Client::new(
        conn,
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        assert_eq!(client.query("upper", b"hello").await.unwrap(), b"HELLO");
        assert_eq!(client.query("admitted", b"hello").await.unwrap(), b"hello");
        assert!(client.query("admitted", b"1234567890123").await.is_err());
        let mut rows = client.subscribe("coll-test", None).await.unwrap();
        assert!(rows.next().await.unwrap().reset);
        client
            .command([1; 16], "put", b"coll-test\0item\0value")
            .await
            .unwrap();
        let batch = rows.next().await.unwrap();
        assert_eq!(batch.rows[0].data, b"value");
        let mut log = client
            .subscribe_log("events", LogFrom::default())
            .await
            .unwrap();
        assert!(log.next().await.unwrap().reset);
        client
            .command([2; 16], "append", b"events\0one\0two")
            .await
            .unwrap();
        assert_eq!(
            log.next().await.unwrap().entries,
            vec![b"one".to_vec(), b"two".to_vec()]
        );
        let channel = client.open_channel("echo", b"first").await.unwrap();
        assert_eq!(channel.recv().await.unwrap().unwrap(), b"first");
        channel.send(b"hello").await.unwrap();
        assert_eq!(channel.recv().await.unwrap().unwrap(), b"HELLO");
        channel.close().await.unwrap();
        let mut blob = Vec::new();
        client
            .read_blob("blob/1000", &mut blob, BlobRead::default())
            .await
            .unwrap();
        assert_eq!(blob, (0..1000).map(|n| n as u8).collect::<Vec<_>>());
        assert!(
            client
                .read_blob("corrupt/1000", &mut Vec::new(), BlobRead::default())
                .await
                .is_err()
        );
        let mut cut = Vec::new();
        let error = client
            .read_blob("cut/131072-case", &mut cut, BlobRead::default())
            .await
            .unwrap_err();
        assert_eq!(error.info.next, 65536);
        client
            .read_blob(
                "cut/131072-case",
                &mut cut,
                BlobRead {
                    from: error.info,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(cut, (0..131072).map(|n| n as u8).collect::<Vec<_>>());
        let mut upload = std::io::Cursor::new(vec![7u8; 131072]);
        let stored = client
            .write_blob("kept/", &mut upload, 131072)
            .await
            .unwrap();
        let mut downloaded = Vec::new();
        client
            .read_blob(&stored, &mut downloaded, BlobRead::default())
            .await
            .unwrap();
        assert_eq!(downloaded, upload.into_inner());
        let mut resumed_upload = std::io::Cursor::new(vec![9u8; 131072]);
        assert!(
            client
                .write_blob("cut/", &mut resumed_upload, 131072)
                .await
                .is_err()
        );
        let stored = client
            .write_blob("cut/", &mut resumed_upload, 131072)
            .await
            .unwrap();
        let mut downloaded = Vec::new();
        client
            .read_blob(&stored, &mut downloaded, BlobRead::default())
            .await
            .unwrap();
        assert_eq!(downloaded, resumed_upload.into_inner());
        state
            .update(|tx| tx.put("shared", "rust", b"value"))
            .unwrap();
        loop {
            if client.query("shared-get", b"rust").await.unwrap() == b"live:value" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        client
            .command([3; 16], "put", b"shared\0go\0peer")
            .await
            .unwrap();
        loop {
            if state
                .get("shared", "go")
                .unwrap()
                .is_some_and(|r| r.data == b"peer")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        rows.close().await.unwrap();
        log.close().await.unwrap();
    })
    .await
    .unwrap();
    network.close();
    state.close_async().await.unwrap();
}
