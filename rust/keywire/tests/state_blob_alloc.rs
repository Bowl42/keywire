//! Allocation regression for peer-supplied blob hash lists.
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

use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;
#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[tokio::test]
async fn blob_heads_and_hash_pages_are_bounded_before_allocation() {
    use keywire::state::{
        blob_client::BlobRead,
        client::{Client, Error, Options},
        limits::Limits,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mode = Arc::new(AtomicUsize::new(0));
    let ext = Extension::new(16, {
        let mode = mode.clone();
        move |_, stream| {
            let mode = mode.clone();
            async move {
                let counts = wire::Counts {
                    page_entries: 1024,
                    max_collections: 64,
                };
                let _ = async_wire::read(&stream, 4096, counts).await.unwrap();
                let selected = mode.load(Ordering::SeqCst);
                let size = match selected {
                    0 => 1 << 40,
                    1 => 10 * 65_536,
                    3 => 2000 * 65_536,
                    _ => 65_536,
                };
                let head = state::Envelope {
                    version: 1,
                    body: Some(Body::BlobHead(state::BlobHead {
                        size,
                        digest: vec![0; 32].into(),
                    })),
                };
                if async_wire::write(&stream, &head, 262_144).await.is_err() {
                    return;
                }
                let size = match selected {
                    2 => 64,
                    3 => 1025 * 32,
                    4 => 33,
                    _ => return,
                };
                let page = state::Envelope {
                    version: 0,
                    body: Some(Body::BlobHashes(state::BlobHashes {
                        hashes: vec![0; size].into(),
                    })),
                };
                let _ = async_wire::write(&stream, &page, 262_144).await;
            }
        }
    })
    .unwrap();
    let (client_net, owner, key) = networks(ext);
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client_net.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let limits = Limits {
        chunk_size: 65_536,
        ..Default::default()
    };
    let client = Client::new(
        dial.unwrap(),
        Options {
            limits,
            ..Default::default()
        },
    )
    .unwrap();
    accept.unwrap();
    mode.store(1, Ordering::SeqCst);
    let _ = client
        .read_blob(
            "b/x",
            &mut Vec::new(),
            BlobRead {
                max_size: 65_536,
                ..Default::default()
            },
        )
        .await;
    let mut baseline = 0;
    for selected in [4, 0, 1, 2, 3] {
        mode.store(selected, Ordering::SeqCst);
        let read = BlobRead {
            max_size: if selected == 1 { 65_536 } else { 0 },
            ..Default::default()
        };
        let region = Region::new(ALLOCATOR);
        let error = client
            .read_blob("b/x", &mut Vec::new(), read)
            .await
            .unwrap_err();
        let allocated = region.change();
        if selected < 2 {
            assert!(matches!(*error.error, Error::Failure(f) if f.code == "too_large"));
        } else {
            assert!(matches!(*error.error, Error::InvalidExchange));
        }
        let bytes = allocated.bytes_allocated + allocated.bytes_reallocated.max(0) as usize;
        if selected == 4 {
            baseline = bytes;
        } else {
            assert!(
                bytes <= baseline + (1 << 20),
                "case {selected} allocated {bytes} bytes; baseline {baseline}"
            );
        }
    }
    client_net.close();
    owner.close();
}
