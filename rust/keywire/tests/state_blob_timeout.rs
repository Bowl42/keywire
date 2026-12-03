//! End-to-end State blob timeout and resume.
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
    state::{async_wire, wire},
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

use keywire::state::client::{Client, Options};

#[tokio::test]
async fn blob_attempt_timeout_preserves_verified_chunks_for_resume() {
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
        atomic::{AtomicUsize, Ordering},
    };
    struct Sink {
        bytes: Arc<Mutex<Vec<u8>>>,
        writes: Arc<AtomicUsize>,
        aborts: Arc<AtomicUsize>,
        commits: Arc<AtomicUsize>,
        changed: Arc<tokio::sync::Notify>,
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
                bytes: self.bytes.clone(),
                writes: self.writes.clone(),
                aborts: self.aborts.clone(),
                commits: self.commits.clone(),
                changed: self.changed.clone(),
            }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            self.bytes.lock().unwrap().len() as u64
        }
        fn write_chunk(
            &mut self,
            _: QueryContext,
            index: u64,
            bytes: &[u8],
        ) -> Result<(), BlobError> {
            let mut held = self.bytes.lock().unwrap();
            assert_eq!(held.len(), index as usize * 65_536);
            held.extend_from_slice(bytes);
            self.writes.fetch_add(1, Ordering::SeqCst);
            self.changed.notify_one();
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, hashes: &[[u8; 32]]) -> Result<String, BlobError> {
            assert_eq!(hashes.len(), 8);
            self.commits.fetch_add(1, Ordering::SeqCst);
            Ok("saved".into())
        }
        fn abort(&mut self, _: QueryContext) {
            self.aborts.fetch_add(1, Ordering::SeqCst);
            self.changed.notify_one();
        }
    }
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let timeouts = Timeouts {
        blob: Duration::from_secs(60),
        blob_idle: Duration::from_secs(10),
        ..Default::default()
    };
    let data = (0..8 * 65_536).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let (digest, hashes) =
        blobtree::hash_blob(data.as_slice(), data.len() as u64, limits.chunk_size).unwrap();
    let bytes = Arc::new(Mutex::new(Vec::with_capacity(data.len())));
    let writes = Arc::new(AtomicUsize::new(0));
    let aborts = Arc::new(AtomicUsize::new(0));
    let commits = Arc::new(AtomicUsize::new(0));
    let changed = Arc::new(tokio::sync::Notify::new());
    let routes = BlobRoutes::new(limits, timeouts, 1).unwrap();
    routes
        .sink(
            "u/",
            Access::MEMBERS,
            Arc::new(Sink {
                bytes: bytes.clone(),
                writes: writes.clone(),
                aborts: aborts.clone(),
                commits: commits.clone(),
                changed: changed.clone(),
            }),
        )
        .unwrap();
    let server = QueryServer::new(16, limits, timeouts, 1).unwrap();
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
    let stream = conn.open_extension_stream(16, false).await.unwrap();
    let counts = wire::Counts {
        page_entries: 1024,
        max_collections: 64,
    };
    let frame = 262_144;
    let request = state::Envelope {
        version: 1,
        body: Some(Body::WriteBlob(state::WriteBlob {
            prefix: "u/".into(),
            size: data.len() as u64,
            chunk_size: 65_536,
            digest: digest.to_vec().into(),
        })),
    };
    async_wire::write(&stream, &request, frame).await.unwrap();
    let (ready, _) = async_wire::read(&stream, frame, counts).await.unwrap();
    assert!(matches!(ready.body, Some(Body::BlobReady(_))));
    tokio::time::pause();
    async_wire::write(
        &stream,
        &state::Envelope {
            version: 0,
            body: Some(Body::BlobHashes(state::BlobHashes {
                hashes: hashes.concat().into(),
            })),
        },
        frame,
    )
    .await
    .unwrap();
    for index in 0..7 {
        let body = Body::Blob(state::Blob {
            data: data[index * 65_536..(index + 1) * 65_536].to_vec().into(),
        });
        async_wire::write(
            &stream,
            &state::Envelope {
                version: 0,
                body: Some(body),
            },
            frame,
        )
        .await
        .unwrap();
        while writes.load(Ordering::SeqCst) <= index {
            changed.notified().await;
        }
        if index < 6 {
            tokio::time::advance(Duration::from_secs(9)).await;
        }
    }
    tokio::time::advance(Duration::from_secs(7)).await;
    let (failure, _) = async_wire::read(&stream, frame, counts).await.unwrap();
    assert!(matches!(failure.body, Some(Body::Failure(f)) if f.code == "timeout"));
    while aborts.load(Ordering::SeqCst) == 0 {
        changed.notified().await;
    }
    assert_eq!(writes.load(Ordering::SeqCst), 7);
    assert_eq!(
        client
            .write_blob(
                "u/",
                &mut std::io::Cursor::new(data.clone()),
                data.len() as u64
            )
            .await
            .unwrap(),
        "saved"
    );
    assert_eq!(*bytes.lock().unwrap(), data);
    assert_eq!(writes.load(Ordering::SeqCst), 8);
    assert_eq!(commits.load(Ordering::SeqCst), 1);
    assert_eq!(aborts.load(Ordering::SeqCst), 1);
    tokio::time::resume();
    client_net.close();
    owner.close();
}
