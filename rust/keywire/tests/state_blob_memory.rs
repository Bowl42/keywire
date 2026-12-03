//! Bounded-memory regression for concurrent blob transfers.
use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits as NetworkLimits,
    network::{Config, Network, extension::Extension},
    path::FramedStream,
    proto::v1::RecordPayload,
    roster::{
        network_id, record,
        store::{MemoryStore, Roster},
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

use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};
use std::alloc::System;
#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_large_blob_transfers_keep_memory_bounded() {
    use keywire::{
        network::Peer,
        state::{
            blobtree,
            config::{Access, Timeouts},
            limits::Limits,
            query_server::{
                BlobError, BlobReader, BlobRoutes, BlobSink, BlobSource, BlobUpload, QueryContext,
                QueryServer,
            },
        },
    };
    use sha2::{Digest, Sha256};
    use std::{
        io,
        pin::Pin,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
    const CHUNK: usize = 1 << 20;
    const SIZE: usize = 256 << 20;
    struct Source {
        hashes: Arc<Vec<[u8; 32]>>,
        digest: [u8; 32],
    }
    impl BlobSource for Source {
        fn open_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            _: &[u8],
        ) -> Result<Option<Box<dyn BlobReader>>, BlobError> {
            Ok(Some(Box::new(Source {
                hashes: self.hashes.clone(),
                digest: self.digest,
            })))
        }
    }
    impl BlobReader for Source {
        fn size(&self) -> u64 {
            SIZE as u64
        }
        fn digest(&self) -> [u8; 32] {
            self.digest
        }
        fn hashes(&mut self) -> Result<Vec<[u8; 32]>, BlobError> {
            Ok(self.hashes.as_ref().clone())
        }
        fn read_at(&mut self, offset: u64, output: &mut [u8]) -> io::Result<usize> {
            let n = output.len().min(SIZE.saturating_sub(offset as usize));
            output[..n].fill(0);
            Ok(n)
        }
    }
    struct Sink {
        received: usize,
    }
    impl BlobSink for Sink {
        fn begin_blob(
            &self,
            _: QueryContext,
            _: Peer,
            _: &str,
            size: u64,
            _: [u8; 32],
        ) -> Result<Box<dyn BlobUpload>, BlobError> {
            assert_eq!(size, SIZE as u64);
            Ok(Box::new(Sink { received: 0 }))
        }
    }
    impl BlobUpload for Sink {
        fn held(&self) -> u64 {
            0
        }
        fn write_chunk(
            &mut self,
            _: QueryContext,
            index: u64,
            bytes: &[u8],
        ) -> Result<(), BlobError> {
            assert_eq!(index as usize * CHUNK, self.received);
            assert_eq!(bytes.len(), CHUNK);
            assert!(bytes.iter().all(|&b| b == 0));
            self.received += bytes.len();
            Ok(())
        }
        fn commit(&mut self, _: QueryContext, hashes: &[[u8; 32]]) -> Result<String, BlobError> {
            assert_eq!(self.received, SIZE);
            assert_eq!(hashes.len(), SIZE / CHUNK);
            Ok("saved".into())
        }
        fn abort(&mut self, _: QueryContext) {
            panic!("transfer aborted");
        }
    }
    struct Generated {
        position: u64,
    }
    impl AsyncRead for Generated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = out
                .remaining()
                .min(SIZE.saturating_sub(self.position as usize));
            out.initialize_unfilled_to(n).fill(0);
            out.advance(n);
            self.position += n as u64;
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncSeek for Generated {
        fn start_seek(mut self: Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
            let pos = match position {
                io::SeekFrom::Start(v) => i128::from(v),
                io::SeekFrom::End(v) => SIZE as i128 + i128::from(v),
                io::SeekFrom::Current(v) => i128::from(self.position) + i128::from(v),
            };
            self.position = u64::try_from(pos).map_err(|_| io::Error::other("invalid seek"))?;
            Ok(())
        }
        fn poll_complete(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<u64>> {
            Poll::Ready(Ok(self.position))
        }
    }
    let hash: [u8; 32] = Sha256::digest(vec![0; CHUNK]).into();
    let hashes = Arc::new(vec![hash; SIZE / CHUNK]);
    let digest = blobtree::digest(&hashes);
    let limits = Limits {
        chunk_size: CHUNK as u64,
        reading: 2,
        writing: 2,
        ..Default::default()
    };
    let routes = BlobRoutes::new(limits, Timeouts::default(), 1).unwrap();
    routes
        .source(
            "g/",
            Access::MEMBERS,
            false,
            Arc::new(Source { hashes, digest }),
        )
        .unwrap();
    routes
        .sink("u/", Access::MEMBERS, Arc::new(Sink { received: 0 }))
        .unwrap();
    let server = QueryServer::new(16, limits, Timeouts::default(), 1).unwrap();
    server.serve_blobs(routes).unwrap();
    let (client_net, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = keywire::state::client::Client::new(
        dial.unwrap(),
        keywire::state::client::Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    let used = || {
        let s = ALLOCATOR.stats();
        s.bytes_allocated
            .saturating_add_signed(s.bytes_reallocated)
            .saturating_sub(s.bytes_deallocated)
    };
    let base = used();
    let peak = Arc::new(AtomicUsize::new(base));
    let done = Arc::new(AtomicBool::new(false));
    let sampler = {
        let peak = peak.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                peak.fetch_max(used(), Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
            }
            peak.fetch_max(used(), Ordering::SeqCst);
        })
    };
    let (read, write) = tokio::time::timeout(Duration::from_secs(180), async {
        let mut destination = tokio::io::sink();
        let mut source = Generated { position: 0 };
        tokio::join!(
            client.read_blob("g/x", &mut destination, Default::default()),
            client.write_blob("u/", &mut source, SIZE as u64)
        )
    })
    .await
    .unwrap();
    done.store(true, Ordering::SeqCst);
    sampler.join().unwrap();
    assert_eq!(read.unwrap().next, SIZE as u64);
    assert_eq!(write.unwrap(), "saved");
    let growth = peak.load(Ordering::SeqCst).saturating_sub(base);
    let bound = 4 * (2 * CHUNK + 32 * blobtree::MAX_BLOB_CHUNKS as usize) + (48 << 20);
    assert!(growth <= bound, "peak grew {growth} bytes; bound {bound}");
    client_net.close();
    owner.close();
}
