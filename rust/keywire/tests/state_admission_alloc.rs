//! Allocation regression for payload admission.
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
async fn refused_declared_payloads_are_not_allocated() {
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
    let options = RequestOptions {
        max_payload: Some(8),
        ..Default::default()
    };
    let asked = Arc::new(AtomicUsize::new(0));
    commands
        .handle_with_admission("r", Access::MEMBERS, options, |_, _, _, _, _| Ok(()), {
            let asked = asked.clone();
            move |_, _, _, _| {
                let asked = asked.clone();
                async move {
                    asked.fetch_add(1, Ordering::SeqCst);
                    Admission::accepted(None)
                }
            }
        })
        .unwrap();
    channels
        .handle_with_admission(
            "r",
            Access::MEMBERS,
            options,
            |_, _, _, _| async move { Ok(()) },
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
    let server =
        QueryServer::new_with_commands(16, limits, Timeouts::default(), 1, commands, None).unwrap();
    server.serve_channels(channels).unwrap();
    let (client, owner, key) = networks(server.extension().unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        client.dial_path(FramedStream::new(left), key),
        owner.accept_path(FramedStream::new(right))
    );
    let conn = dial.unwrap();
    accept.unwrap();
    let counts = wire::Counts {
        page_entries: 16,
        max_collections: 16,
    };
    let heads = |size: usize| {
        let bodies = [
            Body::Command(state::Command {
                id: vec![1; 16].into(),
                name: "r".into(),
                payload: vec![0; size].into(),
            }),
            Body::OpenChannel(state::OpenChannel {
                name: "r".into(),
                payload: vec![0; size].into(),
            }),
        ];
        bodies
            .into_iter()
            .map(|body| {
                let mut frame = Vec::new();
                wire::write(
                    &mut frame,
                    &state::Envelope {
                        version: 1,
                        body: Some(body),
                    },
                    1 << 20,
                )
                .unwrap();
                frame.truncate(frame.len() - size);
                frame
            })
            .collect::<Vec<_>>()
    };
    let small = heads(9);
    let large = heads(500 << 10);
    let measured = |heads: Vec<Vec<u8>>| {
        let conn = conn.clone();
        async move {
            let region = Region::new(ALLOCATOR);
            for _ in 0..16 {
                for head in &heads {
                    let stream = conn.open_extension_stream(16, false).await.unwrap();
                    let mut pos = 0;
                    while pos < head.len() {
                        pos += stream.write(&head[pos..]).await.unwrap();
                    }
                    let (reply, _) = async_wire::read(&stream, 4096, counts).await.unwrap();
                    assert!(matches!(reply.body, Some(Body::Failure(f)) if f.code == "too_large"));
                }
            }
            let stats = region.change();
            stats.bytes_allocated + stats.bytes_reallocated.max(0) as usize
        }
    };
    let baseline = measured(small).await;
    let enlarged = measured(large).await;
    assert!(
        enlarged <= baseline + (2 << 20),
        "large {enlarged}, small {baseline}"
    );
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    client.close();
    owner.close();
    state.close_async().await.unwrap();
}
