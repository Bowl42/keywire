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

struct GatedReply {
    inner: FramedStream<tokio::io::DuplexStream>,
    first: std::sync::atomic::AtomicBool,
    after_send: bool,
    started: Arc<tokio::sync::Notify>,
    resume: Arc<tokio::sync::Notify>,
}
impl keywire::path::Path for GatedReply {
    async fn send(&self, message: &[u8]) -> std::io::Result<()> {
        let first = !self.first.swap(true, std::sync::atomic::Ordering::AcqRel);
        if first && !self.after_send {
            self.started.notify_one();
            self.resume.notified().await;
        }
        self.inner.send(message).await?;
        if first && self.after_send {
            self.started.notify_one();
            self.resume.notified().await;
        }
        Ok(())
    }
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.receive(buffer).await
    }
    async fn close(&self) -> std::io::Result<()> {
        self.inner.close().await
    }
}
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
#[derive(Debug)]
struct CountingAuthority(Arc<std::sync::atomic::AtomicUsize>);
impl Authority for CountingAuthority {
    fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ShareDecision {
            honored: true,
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
#[derive(Debug)]
struct FaultGuestStore {
    inner: keywire::guest::MemoryGuestRosterStore,
    fail_save: std::sync::atomic::AtomicBool,
    fail_load: std::sync::atomic::AtomicBool,
    fail_delete: std::sync::atomic::AtomicBool,
    saves: std::sync::atomic::AtomicUsize,
    block_save: std::sync::atomic::AtomicBool,
    entered: tokio::sync::Notify,
    release: (std::sync::Mutex<bool>, std::sync::Condvar),
}
impl keywire::guest::GuestRosterStore for FaultGuestStore {
    fn networks(&self) -> Result<Vec<[u8; 32]>, keywire::guest::StoreError> {
        self.inner.networks()
    }
    fn load(&self, network: [u8; 32]) -> Result<Vec<Vec<u8>>, keywire::guest::StoreError> {
        if self.fail_load.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(keywire::guest::StoreError::Failure("load failed".into()));
        }
        self.inner.load(network)
    }
    fn save(
        &self,
        network: [u8; 32],
        records: &[Vec<u8>],
    ) -> Result<(), keywire::guest::StoreError> {
        if self.fail_save.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(keywire::guest::StoreError::Failure("save failed".into()));
        }
        if self.block_save.load(std::sync::atomic::Ordering::SeqCst) {
            self.entered.notify_one();
            let mut released = self.release.0.lock().unwrap();
            while !*released {
                released = self.release.1.wait(released).unwrap();
            }
        }
        self.saves.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.save(network, records)
    }
    fn delete(&self, network: [u8; 32]) -> Result<(), keywire::guest::StoreError> {
        if self.fail_delete.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(keywire::guest::StoreError::Failure("delete failed".into()));
        }
        self.inner.delete(network)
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
async fn connect(
    server: &GuestServer,
    cfg: &HandshakeConfig,
    hello: &GuestHello,
) -> (
    Result<guest_connection::GuestConn, guest_connection::Error>,
    Result<(guest_server::GuestPeer, keywire::Conn), guest_server::Error>,
) {
    let (a, b) = tokio::io::duplex(131072);
    let node = Keypair::from_private([1; 32]).public;
    let domain = Domain::default();
    tokio::join!(
        guest_connection::dial_path(
            FramedStream::new(a),
            cfg,
            node,
            hello,
            &domain,
            now(),
            mux::Config::default()
        ),
        server.accept_path(FramedStream::new(b))
    )
}

#[tokio::test]
async fn anonymous_share_application_stream_and_close() {
    let (server, cfg, hello, _) = fixtures(true, 4);
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (peer, conn) = accepted.unwrap();
    assert_eq!(peer.grantee.id, cfg.keypair.public);
    assert!(peer.grantee.anonymous);
    assert_eq!(peer.grant.as_deref(), Some(b"grant".as_slice()));
    assert!(server.guest_networks().is_empty());
    let statement = keywire::statement::Statement::sign(
        &Signer::from_seed(&[8; 32]),
        &[8; 32],
        "test",
        b"data",
        "keywire",
    )
    .unwrap();
    assert!(
        server
            .verify_guest_statement([8; 32], &statement, "test", &[], now())
            .is_err()
    );
    let (out, incoming) = tokio::join!(client.connection().open_stream(), server.accept_stream());
    let (out, (_, incoming)) = (out.unwrap(), incoming.unwrap());
    out.write(b"hello").await.unwrap();
    let mut bytes = [0; 5];
    incoming.read(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"hello");
    server.close_guests([3; 16]);
    tokio::time::timeout(Duration::from_secs(1), conn.closed())
        .await
        .unwrap();
}

#[tokio::test]
async fn anonymous_admission_binds_the_static_key_and_hides_ended_shares() {
    use tokio::io::AsyncReadExt;
    let (server, cfg, hello, _) = fixtures(true, 4);
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (peer, accepted) = accepted.unwrap();
    assert!(peer.grantee.anonymous);
    assert_eq!(peer.grantee.id, cfg.keypair.public);
    let wrong = HandshakeConfig {
        keypair: Keypair::from_private([81; 32]),
        ..cfg.clone()
    };
    let (dial, accepted_wrong) = connect(&server, &wrong, &hello).await;
    assert!(dial.is_err() && accepted_wrong.is_err());
    let mut invalid_records = hello.clone();
    invalid_records.records.push(vec![0; 98].into());
    let (dial, accepted_wrong) = connect(&server, &cfg, &invalid_records).await;
    assert!(dial.is_err() && accepted_wrong.is_err());
    let (invite_only, accepted_invite) = connect(&server, &wrong, &GuestHello::default()).await;
    let invite_only = invite_only.unwrap();
    let (peer, accepted_invite) = accepted_invite.unwrap();
    assert!(peer.grantee.anonymous);
    assert_eq!(peer.grantee.id, wrong.keypair.public);
    for service in [0, 1, 2, 3] {
        let mut stream = invite_only
            .connection()
            .session()
            .open_service_stream(service)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0]))
                .await
                .unwrap()
                .is_err()
        );
    }
    client.connection().close();
    accepted.close();
    invite_only.connection().close();
    accepted_invite.close();
    server.close();

    let (server, cfg, hello, _) = fixtures(false, 4);
    let (ended, _) = connect(&server, &cfg, &hello).await;
    assert!(matches!(
        ended,
        Err(guest_connection::Error::Handshake(
            keywire::guest_runtime::Error::ShareEnded
        ))
    ));
    let wrong = HandshakeConfig {
        keypair: Keypair::from_private([81; 32]),
        ..cfg
    };
    let (other, _) = connect(&server, &wrong, &hello).await;
    assert!(other.is_err());
    assert!(!matches!(
        other,
        Err(guest_connection::Error::Handshake(
            keywire::guest_runtime::Error::ShareEnded
        ))
    ));
    server.close();
}

#[tokio::test]
async fn guest_limit_and_share_ended_are_enforced() {
    let (server, cfg, hello, _) = fixtures(true, 1);
    let (client, first) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (_, first) = first.unwrap();
    let (_, second) = connect(&server, &cfg, &hello).await;
    assert!(matches!(second, Err(guest_server::Error::Busy)));
    let other = HandshakeConfig {
        keypair: Keypair::from_private([3; 32]),
        ..cfg.clone()
    };
    let (_, different_guest) = connect(&server, &other, &GuestHello::default()).await;
    assert!(matches!(different_guest, Err(guest_server::Error::Busy)));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), first.closed())
            .await
            .is_err()
    );
    first.close();
    tokio::time::timeout(Duration::from_secs(2), client.connection().closed())
        .await
        .unwrap();
    let (replacement, accepted) = connect(&server, &cfg, &hello).await;
    let replacement = replacement.unwrap();
    let (_, accepted) = accepted.unwrap();
    replacement.connection().close();
    accepted.close();
    server.close();
    let (server, cfg, hello, _) = fixtures(false, 1);
    let (client, result) = connect(&server, &cfg, &hello).await;
    assert!(matches!(
        client,
        Err(guest_connection::Error::Handshake(
            keywire::guest_runtime::Error::ShareEnded
        ))
    ));
    assert!(matches!(
        result,
        Err(guest_server::Error::Handshake(
            keywire::guest_runtime::Error::ShareEnded
        ))
    ));
}

#[tokio::test]
async fn invalid_application_grants_are_refused_without_changing_the_roster() {
    #[derive(Debug)]
    struct InvalidGrant(bool);
    impl Authority for InvalidGrant {
        fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
            ShareDecision {
                honored: true,
                value: ShareGrant {
                    grant: if self.0 {
                        vec![1; 4097]
                    } else {
                        b"grant".to_vec()
                    },
                    expires_ms: if self.0 { 0 } else { now() - 60_000 },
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
    for oversized in [false, true] {
        let (server, cfg, hello, roster) =
            fixtures_with_authority(Arc::new(InvalidGrant(oversized)), Limits::default());
        let before = roster.snapshot().unwrap().records();
        let (client, accepted) = connect(&server, &cfg, &hello).await;
        assert!(client.is_err());
        assert!(accepted.is_err());
        if oversized {
            assert!(!matches!(
                client,
                Err(guest_connection::Error::Handshake(
                    keywire::guest_runtime::Error::ShareEnded
                ))
            ));
        } else {
            assert!(matches!(
                client,
                Err(guest_connection::Error::Handshake(
                    keywire::guest_runtime::Error::ShareEnded
                ))
            ));
        }
        assert_eq!(roster.snapshot().unwrap().records(), before);
        server.close();
    }
    let (server, cfg, hello, roster) = fixtures(true, 4);
    let node = Keypair::from_private([1; 32]);
    let network = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: node.clone(),
            ..cfg.clone()
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_072);
    let domain = Domain::default();
    let (dial, accept) = tokio::join!(
        guest_connection::dial_path(
            FramedStream::new(left),
            &cfg,
            node.public,
            &hello,
            &domain,
            now(),
            mux::Config::default()
        ),
        network.accept_path(FramedStream::new(right))
    );
    assert!(dial.is_err() && accept.is_err());
    network.close();
    server.close();
}

#[tokio::test]
async fn network_dispatches_guest_handshakes_and_closes_them() {
    use keywire::{
        compress::negotiation::Mode,
        network::{self, Network},
    };
    let (server, cfg, hello, roster) = fixtures(true, 4);
    let feed_slot = Arc::new(std::sync::Mutex::new(None));
    let attach_slot = feed_slot.clone();
    let extension = network::extension::Extension::new(17, |conn, stream| async move {
        assert!(conn.guest_peer().unwrap().grantee.anonymous);
        assert!(stream.guest_peer().unwrap().grantee.anonymous);
        let mut value = [0; 3];
        stream.read(&mut value).await.unwrap();
        stream.write(&value).await.unwrap();
    })
    .unwrap()
    .serve_guests(true)
    .on_attach(move |attachment| {
        *attach_slot.lock().unwrap() = Some(attachment.role);
        Ok(())
    });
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
        extensions: vec![extension],
    })
    .unwrap();
    network.attach_guest_server(server.clone()).unwrap();
    let feed = feed_slot.lock().unwrap().clone().unwrap();
    let before = feed.state().roster;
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
    let client = client.unwrap();
    let conn = accepted.unwrap();
    assert_eq!(server.guests().len(), 1);
    assert!(feed.state().roster > before);
    assert!(conn.guest_peer().unwrap().grantee.anonymous);
    let ext = client.open_extension(17, false).await.unwrap();
    ext.write(b"hey").await.unwrap();
    let mut echoed = [0; 3];
    ext.read(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hey");
    let (out_ext, in_ext) = tokio::join!(
        conn.open_extension_stream(17, false),
        client.accept_extension()
    );
    assert!(out_ext.is_ok());
    assert_eq!(in_ext.unwrap().0, 17);
    let (outgoing, incoming) = tokio::join!(
        client.connection().open_stream(),
        network.accept_stream_with_guests()
    );
    let outgoing = outgoing.unwrap();
    let (peer, incoming) = incoming.unwrap();
    let keywire::network::AcceptedPeer::Guest(peer) = peer else {
        panic!("expected guest")
    };
    assert_eq!(peer.key, cfg.keypair.public);
    assert!(incoming.guest_peer().unwrap().grantee.anonymous);
    outgoing.write(b"guest").await.unwrap();
    let mut message = [0; 5];
    incoming.read(&mut message).await.unwrap();
    assert_eq!(&message, b"guest");
    network.close();
    tokio::time::timeout(Duration::from_secs(1), conn.closed())
        .await
        .unwrap();
    client.connection().close();
}

#[tokio::test]
async fn anonymous_guest_reaches_node_through_relay() {
    use keywire::{
        guest_relay,
        noise::{self, Handshake, NoisePattern},
        path::{NoiseTransport, Path},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (server, cfg, hello, _) = fixtures(true, 4);
    let (a, b) = tokio::io::duplex(131072);
    let relay_path = FramedStream::new(b);
    let network = cfg.network;
    let server_copy = server.clone();
    let relay = tokio::spawn(async move {
        let mut buf = vec![0; noise::MAX_MESSAGE + 34];
        let n = relay_path.receive(&mut buf).await.unwrap();
        let (header_network, first) = noise::parse_relay_header(&buf[..n]).unwrap();
        assert_eq!(header_network, network);
        let mut hs = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: false,
            static_key: Keypair::from_private([5; 32]),
            prologue: noise::relay_prologue(&network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        assert!(hs.read_message(first).unwrap().is_empty());
        relay_path
            .send(&hs.write_message(&[]).unwrap())
            .await
            .unwrap();
        let n = relay_path.receive(&mut buf).await.unwrap();
        let third = hs.read_message(&buf[..n]).unwrap();
        let hello = noise::decode_relay_hello(&third).unwrap();
        assert!(hello.guest.as_ref().unwrap().share.is_some());
        // Relay admission uses the transcript after message two, before message three.
        // The proof binding is not needed by a share token.
        let guest = guest_relay::admit_guest(
            &hello,
            network,
            hs.remote_static().unwrap(),
            &[0; 32],
            now(),
            &Domain::default(),
        )
        .unwrap();
        assert_eq!(guest.node, [1; 16]);
        let (send, recv) = hs.ciphers().unwrap();
        let transport = Arc::new(NoiseTransport::new(relay_path, send.clone(), recv.clone()));
        let prepared = mux::Session::prepare(transport, mux::Config::default()).unwrap();
        prepared
            .session()
            .register_service(2, move |mut stream| {
                let server = server_copy.clone();
                tokio::spawn(async move {
                    let mut node = [0; 16];
                    stream.read_exact(&mut node).await.unwrap();
                    assert_eq!(node, [1; 16]);
                    stream.write_all(&[1]).await.unwrap();
                    let (_, conn) = server
                        .accept_path(FramedStream::from_mux(stream))
                        .await
                        .unwrap();
                    let (_, incoming) = server.accept_stream().await.unwrap();
                    let mut data = [0; 5];
                    incoming.read(&mut data).await.unwrap();
                    incoming.write(&data).await.unwrap();
                    let _ = conn.closed().await;
                });
            })
            .unwrap();
        let session = prepared.start();
        session.closed().await;
    });
    let token = hello.share.as_ref().unwrap();
    let domain = Domain::default();
    let guest_hello = GuestHello::default();
    use prost::Message;
    let token = token.encode_to_vec();
    let conn = guest_relay::dial_path(
        FramedStream::new(a),
        guest_relay::Dial {
            handshake: &cfg,
            node: Keypair::from_private([1; 32]).public,
            hello: &guest_hello,
            token: &token,
            invite_key: None,
            domain: &domain,
            now_ms: now(),
            mux: mux::Config::default(),
        },
    )
    .await
    .unwrap();
    assert!(conn.relayed());
    let stream = conn.connection().open_stream().await.unwrap();
    stream.write(b"hello").await.unwrap();
    let mut data = [0; 5];
    stream.read(&mut data).await.unwrap();
    assert_eq!(&data, b"hello");
    conn.connection().close();
    tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_guest_revocation_disconnects_and_is_persisted() {
    use keywire::{
        guest::{GuestRosterStore, MemoryGuestRosterStore},
        guest_revocation_runtime,
    };
    let stamp = now();
    let owner = Signer::from_seed(&[9; 32]);
    let serving = network_id(&owner.public(), "keywire").unwrap();
    let serving_key = Keypair::from_private([1; 32]);
    let genesis = record::sign(
        &owner,
        &serving,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: serving_key.public.to_vec().into(),
            subject_signing_key: owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (roster, _) =
        Roster::open(serving, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
    roster.apply(std::slice::from_ref(&genesis), stamp).unwrap();
    let guest_owner = Signer::from_seed(&[21; 32]);
    let guest_network = network_id(&guest_owner.public(), "keywire").unwrap();
    let guest_key = Keypair::from_private([2; 32]);
    let guest_signer = Signer::from_seed(&[23; 32]);
    let guest_genesis = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 10) as u64,
            subject_noise_key: Keypair::from_private([22; 32]).public.to_vec().into(),
            subject_signing_key: guest_owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 9) as u64,
            subject_noise_key: guest_key.public.to_vec().into(),
            subject_signing_key: guest_signer.public().to_vec().into(),
            name: "member".into(),
            expires_ms: (stamp + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let revoke = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 2,
            seq: (stamp - 8) as u64,
            subject_noise_key: guest_key.public.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let payload = TokenPayload {
        kind: 2,
        node_id: vec![1; 16].into(),
        share_id: vec![3; 16].into(),
        grantee: guest_network.to_vec().into(),
        grant: b"grant".to_vec().into(),
        ..Default::default()
    };
    let token = guest::sign_token(
        &payload,
        serving,
        stamp,
        &Domain::default(),
        &owner,
        std::slice::from_ref(&genesis),
        serving_key.public,
    )
    .unwrap();
    let hello = GuestHello {
        network: guest_network.to_vec().into(),
        records: vec![member.clone().into(), guest_genesis.clone().into()],
        share: Some(proto::decode(&token).unwrap()),
        features: 0,
    };
    let server_handshake = HandshakeConfig {
        app: "example.test".into(),
        network: serving,
        keypair: serving_key,
        features: 0,
        timeout: Duration::from_secs(3),
        loopback: None,
    };
    let cfg = HandshakeConfig {
        keypair: guest_key,
        ..server_handshake.clone()
    };
    let store = Arc::new(FaultGuestStore {
        inner: MemoryGuestRosterStore::new(4).unwrap(),
        fail_save: std::sync::atomic::AtomicBool::new(false),
        fail_load: std::sync::atomic::AtomicBool::new(false),
        fail_delete: std::sync::atomic::AtomicBool::new(false),
        saves: std::sync::atomic::AtomicUsize::new(0),
        block_save: std::sync::atomic::AtomicBool::new(false),
        entered: tokio::sync::Notify::new(),
        release: (std::sync::Mutex::new(false), std::sync::Condvar::new()),
    });
    let admit_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let errors = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observed = errors.clone();
    let server_slot: Arc<std::sync::Mutex<Option<GuestServer>>> =
        Arc::new(std::sync::Mutex::new(None));
    let hook_server = server_slot.clone();
    let server_config = guest_server::Config {
        handshake: server_handshake,
        roster: Arc::new(roster),
        domain: Domain::default(),
        authority: Arc::new(CountingAuthority(admit_count.clone())),
        guest_rosters: Some(store.clone()),
        anonymous_only: false,
        limits: Limits {
            max_guest_networks: 1,
            ..Limits::default()
        },
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: Some(Arc::new(move |network, code, error| {
            if code == "full" {
                assert!(matches!(error, guest::rosters::RosterError::Full));
            }
            assert_eq!(
                hook_server
                    .lock()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .guest_networks(),
                vec![guest_network]
            );
            observed.lock().unwrap().push((network, code));
        })),
    };
    // Total and per-network limits treat a different guest network differently,
    // and closing a connection releases its slot.
    let other_owner = Signer::from_seed(&[31; 32]);
    let other_network = network_id(&other_owner.public(), "keywire").unwrap();
    let other_key = Keypair::from_private([32; 32]);
    let other_genesis = record::sign(
        &other_owner,
        &other_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 10) as u64,
            subject_noise_key: Keypair::from_private([33; 32]).public.to_vec().into(),
            subject_signing_key: other_owner.public().to_vec().into(),
            name: "other owner".into(),
            node_id: vec![4; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let other_member = record::sign(
        &other_owner,
        &other_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 9) as u64,
            subject_noise_key: other_key.public.to_vec().into(),
            name: "other member".into(),
            expires_ms: (stamp + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let other_token = guest::sign_token(
        &TokenPayload {
            grantee: other_network.to_vec().into(),
            ..payload.clone()
        },
        serving,
        stamp,
        &Domain::default(),
        &owner,
        std::slice::from_ref(&genesis),
        server_config.handshake.keypair.public,
    )
    .unwrap();
    let other_hello = GuestHello {
        network: other_network.to_vec().into(),
        records: vec![other_member.into(), other_genesis.into()],
        share: Some(proto::decode(&other_token).unwrap()),
        features: 0,
    };
    let other_cfg = HandshakeConfig {
        keypair: other_key,
        ..cfg.clone()
    };
    for total_limit in [false, true] {
        let mut bounded = server_config.clone();
        bounded.guest_rosters = Some(Arc::new(MemoryGuestRosterStore::new(4).unwrap()));
        bounded.on_roster_error = None;
        bounded.limits.max_guest_networks = 4;
        bounded.limits.guest_conns = if total_limit { 1 } else { 4 };
        bounded.limits.guest_conns_per_network = 1;
        let bounded = GuestServer::new(bounded).unwrap();
        let (first_client, first_server) = connect(&bounded, &cfg, &hello).await;
        let first_client = first_client.unwrap();
        let (_, first_server) = first_server.unwrap();
        let (_, duplicate) = connect(&bounded, &cfg, &hello).await;
        assert!(matches!(duplicate, Err(guest_server::Error::Busy)));
        let (other_client, other_server) = connect(&bounded, &other_cfg, &other_hello).await;
        if total_limit {
            assert!(
                matches!(other_server, Err(guest_server::Error::Busy)),
                "{other_server:?}"
            );
        } else {
            let (_, other_server) = other_server.unwrap();
            let other_client = other_client.unwrap();
            other_client.connection().close();
            other_server.close();
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(20), first_server.closed())
                .await
                .is_err()
        );
        first_server.close();
        tokio::time::timeout(Duration::from_secs(2), first_client.connection().closed())
            .await
            .unwrap();
        let (replacement, accepted) = connect(&bounded, &cfg, &hello).await;
        replacement.unwrap().connection().close();
        accepted.unwrap().1.close();
        bounded.close();
    }
    // A guest network member's expiry independently bounds its connection.
    let expires = now() + 1_000;
    let short_member = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 9) as u64,
            subject_noise_key: cfg.keypair.public.to_vec().into(),
            subject_signing_key: guest_signer.public().to_vec().into(),
            name: "short lived".into(),
            expires_ms: expires as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut short_hello = hello.clone();
    short_hello.records = vec![short_member.into(), guest_genesis.clone().into()];
    let mut expiry_config = server_config.clone();
    expiry_config.guest_rosters = Some(Arc::new(MemoryGuestRosterStore::new(4).unwrap()));
    expiry_config.on_roster_error = None;
    let expiry_server = GuestServer::new(expiry_config).unwrap();
    let (short_client, short_server) = connect(&expiry_server, &cfg, &short_hello).await;
    let short_client = short_client.unwrap();
    let (short_peer, short_server) = short_server.unwrap();
    assert_eq!(short_peer.expires_ms, expires);
    tokio::time::timeout(Duration::from_secs(4), async {
        tokio::join!(short_client.connection().closed(), short_server.closed());
    })
    .await
    .unwrap();
    expiry_server.close();
    let server = GuestServer::new(server_config.clone()).unwrap();
    *server_slot.lock().unwrap() = Some(server.clone());
    let mut invite_only = hello.clone();
    invite_only.share = None;
    let (untracked_client, untracked_server) = connect(&server, &cfg, &invite_only).await;
    let untracked_client = untracked_client.unwrap();
    let (_, untracked_server) = untracked_server.unwrap();
    assert!(server.guest_networks().is_empty());
    untracked_client.connection().close();
    untracked_server.close();
    let other_key = Keypair::from_private([25; 32]);
    let other_member = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 7) as u64,
            subject_noise_key: other_key.public.to_vec().into(),
            name: "other member".into(),
            expires_ms: (stamp + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let survivor_cfg = HandshakeConfig {
        keypair: other_key,
        ..cfg.clone()
    };
    let mut survivor_hello = hello.clone();
    survivor_hello.records = vec![other_member.into(), guest_genesis.clone().into()];
    // Hold an invite-only handshake after judgment while another connection
    // tracks the network and pushes the held guest's revocation.
    let (a, b) = tokio::io::duplex(131072);
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    let gated = GatedReply {
        inner: FramedStream::new(b),
        first: std::sync::atomic::AtomicBool::new(false),
        after_send: true,
        started: started.clone(),
        resume: resume.clone(),
    };
    let held_server = server.clone();
    let held = tokio::spawn(async move { held_server.accept_path(gated).await });
    let held_cfg = cfg.clone();
    let mut held_hello = hello.clone();
    held_hello.share = None;
    let held_client = tokio::spawn(async move {
        let domain = Domain::default();
        guest_connection::dial_path(
            FramedStream::new(a),
            &held_cfg,
            Keypair::from_private([1; 32]).public,
            &held_hello,
            &domain,
            now(),
            mux::Config::default(),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    assert!(server.guest_networks().is_empty());
    let held_client = tokio::time::timeout(Duration::from_secs(2), held_client)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (pushing, accepted) = connect(&server, &survivor_cfg, &survivor_hello).await;
    let pushing = pushing.unwrap();
    let (_, accepted) = accepted.unwrap();
    let (live, live_server) = connect(&server, &cfg, &hello).await;
    let live = live.unwrap();
    let (_, live_server) = live_server.unwrap();
    let mut forged = revoke.clone();
    forged[40] ^= 1;
    assert!(
        guest_revocation_runtime::push(
            pushing.connection().session(),
            &[guest_genesis.clone(), forged],
            Duration::from_secs(2),
        )
        .await
        .is_err()
    );
    assert!(store.load(guest_network).unwrap().is_empty());
    assert_eq!(
        errors.lock().unwrap().last(),
        Some(&(guest_network, "signature"))
    );
    assert!(accepted.error().is_none());
    assert!(live_server.error().is_none());
    guest_revocation_runtime::push(
        pushing.connection().session(),
        &[guest_genesis.clone(), revoke.clone()],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), live_server.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), live.connection().closed())
        .await
        .unwrap();
    assert!(accepted.error().is_none());
    let (_, refused) = connect(&server, &cfg, &hello).await;
    assert!(refused.is_err());
    pushing.connection().close();
    accepted.close();
    resume.notify_one();
    assert!(matches!(
        held.await.unwrap(),
        Err(guest_server::Error::Refused)
    ));
    tokio::time::timeout(Duration::from_secs(2), held_client.connection().closed())
        .await
        .unwrap();
    server.forget_guest_network(guest_network).unwrap();
    admit_count.store(0, std::sync::atomic::Ordering::SeqCst);
    errors.lock().unwrap().clear();
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (guest_peer, conn) = accepted.unwrap();
    assert_eq!(guest_peer.name, "member");
    assert_eq!(server.guest_networks(), vec![guest_network]);
    assert!(store.load(guest_network).unwrap().is_empty());
    assert!(conn.error().is_none());
    guest_revocation_runtime::push(
        client.connection().session(),
        std::slice::from_ref(&guest_genesis),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(
        store.load(guest_network).unwrap(),
        vec![guest_genesis.clone()]
    );
    let saves = store.saves.load(std::sync::atomic::Ordering::SeqCst);
    guest_revocation_runtime::push(
        client.connection().session(),
        std::slice::from_ref(&guest_genesis),
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    assert_eq!(store.saves.load(std::sync::atomic::Ordering::SeqCst), saves);
    assert!(errors.lock().unwrap().is_empty());
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    let other_owner = Signer::from_seed(&[24; 32]);
    let other_network = network_id(&other_owner.public(), "keywire").unwrap();
    let other_genesis = record::sign(
        &other_owner,
        &other_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 10) as u64,
            subject_noise_key: Keypair::from_private([25; 32]).public.to_vec().into(),
            subject_signing_key: other_owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![4; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let other_member = record::sign(
        &other_owner,
        &other_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 9) as u64,
            subject_noise_key: cfg.keypair.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (stamp + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut other_payload = payload.clone();
    other_payload.grantee = other_network.to_vec().into();
    let other_share = guest::sign_token(
        &other_payload,
        serving,
        stamp,
        &Domain::default(),
        &owner,
        &[genesis],
        Keypair::from_private([1; 32]).public,
    )
    .unwrap();
    let other_hello = GuestHello {
        network: other_network.to_vec().into(),
        records: vec![other_member.into(), other_genesis.into()],
        share: Some(proto::decode(&other_share).unwrap()),
        features: 0,
    };
    let (_, refused) = connect(&server, &cfg, &other_hello).await;
    assert!(refused.is_err());
    assert_eq!(
        errors.lock().unwrap().as_slice(),
        &[(other_network, "full")]
    );
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 1);
    let (same_network, accepted) = connect(&server, &cfg, &hello).await;
    let same_network = same_network.unwrap();
    let (_, accepted) = accepted.unwrap();
    assert_eq!(server.guest_networks(), vec![guest_network]);
    same_network.connection().close();
    accepted.close();
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 2);
    let statement = keywire::statement::Statement::sign(
        &guest_signer,
        &guest_network,
        "test",
        b"data",
        "keywire",
    )
    .unwrap();
    let proof = vec![member.clone(), guest_genesis.clone()];
    assert!(
        server
            .verify_guest_statement(guest_network, &statement, "test", &proof, stamp)
            .is_ok()
    );
    store.delete(guest_network).unwrap();
    let (_, refused) = connect(&server, &cfg, &hello).await;
    assert!(refused.is_err());
    assert_eq!(
        errors.lock().unwrap().as_slice(),
        &[(other_network, "full"), (guest_network, "load")]
    );
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 2);
    store.save(guest_network, &[]).unwrap();
    store
        .fail_load
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, refused) = connect(&server, &cfg, &hello).await;
    assert!(refused.is_err());
    assert_eq!(
        errors.lock().unwrap().last(),
        Some(&(guest_network, "load"))
    );
    store
        .fail_load
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (recovered, accepted) = connect(&server, &cfg, &hello).await;
    let recovered = recovered.unwrap();
    let (_, accepted) = accepted.unwrap();
    recovered.connection().close();
    accepted.close();
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 3);
    store
        .fail_save
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(
        server
            .apply_revocations(
                guest_network,
                &[guest_genesis.clone(), revoke.clone()],
                stamp
            )
            .is_err()
    );
    assert!(store.load(guest_network).unwrap().is_empty());
    assert!(conn.error().is_none());
    assert!(
        server
            .verify_guest_statement(guest_network, &statement, "test", &proof, stamp)
            .is_ok()
    );
    assert_eq!(
        errors.lock().unwrap().last(),
        Some(&(guest_network, "save"))
    );
    let (readmitted, accepted) = connect(&server, &cfg, &hello).await;
    let readmitted = readmitted.unwrap();
    let (_, accepted) = accepted.unwrap();
    readmitted.connection().close();
    accepted.close();
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 4);
    store
        .fail_save
        .store(false, std::sync::atomic::Ordering::SeqCst);
    store
        .block_save
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let session = client.connection().session().clone();
    let records = vec![guest_genesis.clone(), revoke.clone()];
    let push = tokio::spawn(async move {
        guest_revocation_runtime::push(&session, &records, Duration::from_secs(2)).await
    });
    tokio::time::timeout(Duration::from_secs(2), store.entered.notified())
        .await
        .unwrap();
    use tokio::io::AsyncReadExt;
    let mut second = client
        .connection()
        .session()
        .open_service_stream(8)
        .await
        .unwrap();
    let mut byte = [0];
    let error = tokio::time::timeout(Duration::from_secs(1), second.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<mux::ResetError>())
            .unwrap()
            .code,
        mux::CODE_REFUSED
    );
    conn.close();
    *store.release.0.lock().unwrap() = true;
    store.release.1.notify_all();
    let _ = tokio::time::timeout(Duration::from_secs(2), push)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !store.load(guest_network).unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    store
        .block_save
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let save_count = store.saves.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        !server
            .apply_revocations(
                guest_network,
                &[guest_genesis.clone(), revoke.clone()],
                stamp
            )
            .unwrap()
    );
    assert_eq!(
        store.saves.load(std::sync::atomic::Ordering::SeqCst),
        save_count
    );
    assert!(
        server
            .verify_guest_statement(guest_network, &statement, "test", &proof, stamp)
            .is_err()
    );
    assert!(
        keywire::roster::state::verify_statement_proof(
            guest_network,
            "keywire",
            &statement,
            "test",
            &proof,
            stamp
        )
        .is_ok()
    );
    let (_, refused) = connect(&server, &cfg, &hello).await;
    assert!(refused.is_err());
    let (_, refused_invite) = connect(&server, &cfg, &invite_only).await;
    assert!(refused_invite.is_err());
    assert_eq!(admit_count.load(std::sync::atomic::Ordering::SeqCst), 4);
    let restarted = GuestServer::new(server_config).unwrap();
    assert_eq!(restarted.guest_networks(), vec![guest_network]);
    let (_, refused) = connect(&restarted, &cfg, &hello).await;
    assert!(refused.is_err());
    let (other_guest, other_accepted) = connect(&restarted, &survivor_cfg, &survivor_hello).await;
    let (_, other_accepted) = other_accepted.unwrap();
    let other_guest = other_guest.unwrap();
    assert_eq!(restarted.guest_networks(), vec![guest_network]);
    other_guest.connection().close();
    other_accepted.close();
    restarted.close();
    let (survivor, accepted) = connect(&server, &survivor_cfg, &survivor_hello).await;
    let survivor = survivor.unwrap();
    let (_, accepted) = accepted.unwrap();
    store
        .fail_delete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(server.forget_guest_network(guest_network).is_err());
    assert_eq!(
        errors.lock().unwrap().last(),
        Some(&(guest_network, "delete"))
    );
    assert_eq!(server.guest_networks(), vec![guest_network]);
    assert!(accepted.error().is_none());
    let (_, refused) = connect(&server, &cfg, &hello).await;
    assert!(refused.is_err());
    store
        .fail_delete
        .store(false, std::sync::atomic::Ordering::SeqCst);
    server.forget_guest_network(guest_network).unwrap();
    tokio::time::timeout(Duration::from_secs(2), accepted.closed())
        .await
        .unwrap();
    survivor.connection().close();
    assert!(store.load(guest_network).is_err());
    assert!(server.guest_networks().is_empty());
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (_, accepted) = accepted.unwrap();
    assert_eq!(server.guest_networks(), vec![guest_network]);
    let (survivor, survivor_accepted) = connect(&server, &survivor_cfg, &survivor_hello).await;
    let survivor = survivor.unwrap();
    let (_, survivor_accepted) = survivor_accepted.unwrap();
    guest_revocation_runtime::push(
        survivor.connection().session(),
        &[guest_genesis.clone(), revoke.clone()],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), accepted.closed())
        .await
        .unwrap();
    client.connection().close();
    survivor.connection().close();
    survivor_accepted.close();
    server.forget_guest_network(guest_network).unwrap();

    let (guest_roster, _) = Roster::open(
        guest_network,
        "keywire",
        Arc::new(MemoryStore::default()),
        stamp,
    )
    .unwrap();
    guest_roster.apply(&[guest_genesis, member], stamp).unwrap();
    let guest_roster = Arc::new(guest_roster);
    let mut guest_handshake = cfg.clone();
    guest_handshake.network = guest_network;
    let network = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: guest_handshake,
        host_secret: None,
        domain: Domain::default(),
        roster: guest_roster.clone(),
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (a, b) = tokio::io::duplex(131072);
    let (guest, accepted) = tokio::join!(
        network.dial_guest_path(
            FramedStream::new(a),
            serving,
            Keypair::from_private([1; 32]).public,
            Some(&token)
        ),
        server.accept_path(FramedStream::new(b))
    );
    let guest = guest.unwrap();
    let (_, conn) = accepted.unwrap();
    guest_roster.apply(&[revoke], stamp).unwrap();
    tokio::time::timeout(Duration::from_secs(3), conn.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), guest.connection().closed())
        .await
        .unwrap();
    network.close();
    *server_slot.lock().unwrap() = None;
}

#[tokio::test]
async fn guest_extensions_work_both_directions_and_require_share() {
    let (server, cfg, hello, _) = fixtures(true, 4);
    let connected = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ended = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let on_connected = connected.clone();
    let on_ended = ended.clone();
    server
        .register_extension(
            guest_server::Extension::new(16, |peer, _conn, stream| async move {
                assert!(peer.grantee.anonymous);
                assert_eq!(peer.grant.as_deref(), Some(&b"grant"[..]));
                assert_eq!(stream.guest_peer(), Some(&peer));
                let mut data = [0; 5];
                stream.read(&mut data).await.unwrap();
                stream.write(&data).await.unwrap();
            })
            .unwrap()
            .on_connected(move |_, _| {
                on_connected.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            })
            .on_ended(move |_, _| {
                on_ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        )
        .unwrap();
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (_, conn) = accepted.unwrap();
    assert!(conn.admitted().is_none());
    assert!(client.connection().admitted().is_none());
    let outgoing = client.open_extension(16, false).await.unwrap();
    outgoing.write(b"hello").await.unwrap();
    let mut data = [0; 5];
    outgoing.read(&mut data).await.unwrap();
    assert_eq!(&data, b"hello");
    let (node_stream, guest_stream) = tokio::join!(
        server.open_extension(&conn, 16, false),
        client.accept_extension()
    );
    let node_stream = node_stream.unwrap();
    let (service, guest_stream) = guest_stream.unwrap();
    assert_eq!(service, 16);
    assert_eq!(
        guest_stream.peer_key(),
        Keypair::from_private([1; 32]).public
    );
    node_stream.write(b"other").await.unwrap();
    guest_stream.read(&mut data).await.unwrap();
    assert_eq!(&data, b"other");
    guest_stream.write(b"pong").await.unwrap();
    let mut response = [0; 4];
    assert_eq!(
        node_stream.read(&mut response).await.unwrap(),
        response.len()
    );
    assert_eq!(&response, b"pong");
    assert!(server.open_extension(&conn, 17, false).await.is_err());
    for service in [17, 18, u8::MAX] {
        let rejected = client.open_extension(service, false).await.unwrap();
        let error = rejected.read(&mut [0]).await.unwrap_err();
        assert!(
            matches!(error, keywire::connection_stream::StreamError::Io(ref e) if e.get_ref().and_then(|source| source.downcast_ref::<mux::ResetError>()) == Some(&mux::ResetError { code: mux::CODE_REFUSED, remote: true }))
        );
    }
    assert_eq!(connected.load(std::sync::atomic::Ordering::SeqCst), 1);
    conn.close();
    tokio::time::timeout(Duration::from_secs(1), async {
        while ended.load(std::sync::atomic::Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(ended.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(client.accept_extension().await.is_err());
    let invite_only = GuestHello::default();
    let (client, accepted) = connect(&server, &cfg, &invite_only).await;
    let client = client.unwrap();
    let (_, conn) = accepted.unwrap();
    assert!(client.open_extension(16, false).await.is_err());
    assert!(client.accept_extension().await.is_err());
    assert!(server.open_extension(&conn, 16, false).await.is_err());
    for service in [16, 17] {
        let mut raw = client
            .connection()
            .session()
            .open_service_stream(service)
            .await
            .unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut raw, &mut [0]),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|e| e.downcast_ref::<mux::ResetError>()),
            Some(&mux::ResetError {
                code: mux::CODE_REFUSED,
                remote: true
            })
        );
    }
    let mut raw = conn.session().open_service_stream(16).await.unwrap();
    let error = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut raw, &mut [0]),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_REFUSED,
            remote: true
        })
    );
    assert_eq!(connected.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(ended.load(std::sync::atomic::Ordering::SeqCst), 1);
    conn.close();
}

#[tokio::test]
async fn guest_extension_limit_tracks_handler_lifetime_across_resets() {
    use keywire::connection_stream::StreamError;
    let limits = Limits {
        extension_streams: 1,
        ..Limits::default()
    };
    let (server, cfg, hello, _) = fixtures_with_limits(true, limits);
    let (events, mut received) = tokio::sync::mpsc::channel(8);
    let (kept, mut kept_streams) = tokio::sync::mpsc::channel(2);
    let release = Arc::new(tokio::sync::Notify::new());
    let handler_release = release.clone();
    let handler_events = events.clone();
    server
        .register_extension(
            guest_server::Extension::new(16, move |_, _, stream| {
                let release = handler_release.clone();
                let events = handler_events.clone();
                async move {
                    events.send("started").await.unwrap();
                    stream.ended().await;
                    events.send("reset").await.unwrap();
                    release.notified().await;
                    events.send("finished").await.unwrap();
                }
            })
            .unwrap(),
        )
        .unwrap();
    server
        .register_extension(
            guest_server::Extension::new(17, move |_, _, stream| {
                let events = events.clone();
                let kept = kept.clone();
                async move {
                    kept.send(stream).await.unwrap();
                    events.send("served").await.unwrap();
                }
            })
            .unwrap(),
        )
        .unwrap();
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (_, conn) = accepted.unwrap();
    let first = client.open_extension(16, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("started")
    );
    first.reset(mux::CODE_CANCEL).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("reset")
    );
    let refused = client.open_extension(17, false).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), refused.read(&mut [0]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, StreamError::Io(ref source) if source.get_ref().and_then(|e| e.downcast_ref::<mux::ResetError>()) == Some(&mux::ResetError { code: mux::CODE_REFUSED, remote: true }))
    );
    release.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("finished")
    );
    tokio::task::yield_now().await;
    let _second = client.open_extension(17, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("served")
    );
    let held = kept_streams.recv().await.unwrap();
    tokio::task::yield_now().await;
    let _third = client.open_extension(17, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("served")
    );
    drop(held);
    conn.close();
    server.close();
}

#[tokio::test]
async fn guest_extension_limit_rejects_unsupported_semaphore_capacity() {
    let (existing, mut handshake, _, roster) = fixtures(true, 4);
    handshake.keypair = Keypair::from_private([1; 32]);
    let result = GuestServer::new(guest_server::Config {
        handshake,
        roster,
        domain: Domain::default(),
        authority: Arc::new(AuthorityImpl { honors: true }),
        guest_rosters: None,
        anonymous_only: true,
        limits: Limits {
            extension_streams: tokio::sync::Semaphore::MAX_PERMITS + 1,
            ..Limits::default()
        },
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: None,
    });
    assert!(matches!(result, Err(guest_server::Error::Configuration)));
    existing.close();
}

#[derive(Debug)]
struct RedeemAuthority {
    share: Vec<u8>,
}

#[derive(Debug)]
struct RelayRedeemer {
    roster: Arc<Roster>,
    network: [u8; 32],
    node: [u8; 32],
}
impl Authority for RelayRedeemer {
    fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
        ShareDecision {
            honored: true,
            value: ShareGrant {
                grant: b"grant".to_vec(),
                expires_ms: 0,
            },
        }
    }
    fn accept(
        &self,
        request: AcceptRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>> {
        Box::pin(async move {
            let stamp = now();
            let chain = self
                .roster
                .snapshot()
                .map_err(|_| AcceptError::Refused)?
                .credentials(&self.node, stamp);
            guest::sign_token(
                &TokenPayload {
                    kind: 2,
                    node_id: vec![1; 16].into(),
                    share_id: request.share.to_vec().into(),
                    grantee: request.grantee.id.to_vec().into(),
                    anonymous: request.grantee.anonymous,
                    grant: request.grant.into(),
                    ..Default::default()
                },
                self.network,
                stamp,
                &Domain::default(),
                &Signer::from_seed(&[9; 32]),
                &chain,
                self.node,
            )
            .map_err(|_| AcceptError::Refused)
        })
    }
}
impl Authority for RedeemAuthority {
    fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
        ShareDecision {
            honored: true,
            value: ShareGrant {
                grant: vec![],
                expires_ms: 0,
            },
        }
    }
    fn accept(
        &self,
        request: AcceptRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>> {
        assert_eq!(request.data.len(), guest::MAX_INVITE_DATA);
        assert!(request.data.iter().all(|byte| *byte == 7));
        Box::pin(async { Ok(self.share.clone()) })
    }
}

#[tokio::test]
async fn anonymous_invite_redeems_once_for_verified_share() {
    let stamp = now();
    let owner = Signer::from_seed(&[9; 32]);
    let invite_key = Signer::from_seed(&[42; 32]);
    let network = network_id(&owner.public(), "keywire").unwrap();
    let node_key = Keypair::from_private([1; 32]);
    let guest_key = Keypair::from_private([2; 32]);
    let genesis = record::sign(
        &owner,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: node_key.public.to_vec().into(),
            subject_signing_key: owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
    roster.apply(std::slice::from_ref(&genesis), stamp).unwrap();
    let invite_payload = TokenPayload {
        kind: 1,
        node_id: vec![1; 16].into(),
        expires_ms: stamp + 60_000,
        invite_key: invite_key.public().to_vec().into(),
        share_id: vec![3; 16].into(),
        grant: b"grant".to_vec().into(),
        ..Default::default()
    };
    let invite = guest::sign_token(
        &invite_payload,
        network,
        stamp,
        &Domain::default(),
        &owner,
        std::slice::from_ref(&genesis),
        node_key.public,
    )
    .unwrap();
    let mut share_payload = invite_payload.clone();
    share_payload.kind = 2;
    share_payload.expires_ms = 0;
    share_payload.invite_key = Default::default();
    share_payload.grantee = guest_key.public.to_vec().into();
    share_payload.anonymous = true;
    let share = guest::sign_token(
        &share_payload,
        network,
        stamp,
        &Domain::default(),
        &owner,
        &[genesis],
        node_key.public,
    )
    .unwrap();
    let handshake = HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair: node_key,
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    let client_cfg = HandshakeConfig {
        keypair: guest_key,
        ..handshake.clone()
    };
    let roster = Arc::new(roster);
    let server_handshake = handshake.clone();
    let server = GuestServer::new(guest_server::Config {
        handshake,
        roster: roster.clone(),
        domain: Domain::default(),
        authority: Arc::new(RedeemAuthority {
            share: share.clone(),
        }),
        guest_rosters: None,
        anonymous_only: true,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: None,
    })
    .unwrap();
    let (client, accepted) = connect(&server, &client_cfg, &GuestHello::default()).await;
    let client = client.unwrap();
    let (_, server_conn) = accepted.unwrap();
    for proof in [
        vec![vec![1; 98]],
        vec![vec![1; 98]; guest::MAX_NAME_RECORDS + 1],
    ] {
        assert!(matches!(
            client
                .accept_invite(
                    &invite,
                    &invite_key,
                    b"hello",
                    &proof,
                    stamp,
                    Duration::from_secs(2),
                )
                .await,
            Err(guest_connection::Error::Refused)
        ));
    }
    let data = vec![7; guest::MAX_INVITE_DATA];
    let returned = client
        .accept_invite(
            &invite,
            &invite_key,
            &data,
            &[],
            stamp,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(returned, share);
    assert!(matches!(
        client
            .accept_invite(
                &invite,
                &invite_key,
                b"hello",
                &[],
                stamp,
                Duration::from_secs(2)
            )
            .await,
        Err(guest_connection::Error::AlreadyAttempted)
    ));
    server_conn.close();
    if let Some(binary) = std::env::var_os("KEYWIRE_GUEST_GO_BIN") {
        use std::io::{BufRead, BufReader, Read};
        struct Process(std::process::Child);
        impl Drop for Process {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut peer = Process(
            std::process::Command::new(binary)
                .arg("-loopback-secret")
                .arg(format!(
                    "/private/tmp/keywire-guest-invite-{}",
                    std::process::id()
                ))
                .arg("-allow")
                .arg(hex::encode([42; 32]))
                .arg("-invite")
                .arg(hex::encode([7; 32]))
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let mut reader = BufReader::new(peer.0.stdout.take().unwrap()).take(65536);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let info: serde_json::Value = serde_json::from_str(&line).unwrap();
        let relay_url = info["relayURL"].as_str().unwrap();
        let node = keywire::network::Network::new(keywire::network::Config {
            stun: Vec::new(),
            handshake: server_handshake,
            host_secret: None,
            domain: Domain::default(),
            roster,
            limits: Limits::default(),
            compression: keywire::compress::negotiation::Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        node.attach_guest_server(server.clone()).unwrap();
        let carrier = node.register_guest_relay_endpoint(relay_url).await.unwrap();
        let hello = GuestHello::default();
        let domain = Domain::default();
        let mut connected = None;
        for _ in 0..20 {
            let options = keywire::guest_relay::Dial {
                handshake: &client_cfg,
                node: Keypair::from_private([1; 32]).public,
                hello: &hello,
                token: &invite,
                invite_key: Some(&invite_key),
                domain: &domain,
                now_ms: now(),
                mux: mux::Config::default(),
            };
            match keywire::guest_relay::dial_endpoint(relay_url, options).await {
                Ok(guest) => {
                    connected = Some(guest);
                    break;
                }
                Err(keywire::guest_relay::Error::Forward(3)) => {
                    tokio::time::sleep(Duration::from_millis(25)).await
                }
                Err(error) => panic!("invite relay: {error}"),
            }
        }
        let guest = connected.expect("relay registration did not become ready");
        assert_eq!(
            guest
                .accept_invite(
                    &invite,
                    &invite_key,
                    b"hello",
                    &[],
                    now(),
                    Duration::from_secs(2)
                )
                .await
                .unwrap(),
            share
        );
        guest.connection().close();
        carrier.close();
        node.close();
    }
}

#[tokio::test]
async fn closing_server_interrupts_pending_handshake() {
    let (server, _, _, _) = fixtures(true, 4);
    let (_client, server_path) = tokio::io::duplex(128);
    let copy = server.clone();
    let pending =
        tokio::spawn(async move { copy.accept_path(FramedStream::new(server_path)).await });
    tokio::task::yield_now().await;
    server.close();
    let result = tokio::time::timeout(Duration::from_secs(1), pending)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(guest_server::Error::Closed)));
}

/// Set KEYWIRE_GO_GUEST_CLIENT to the built support/guest_interop.go helper.
#[tokio::test(flavor = "multi_thread")]
async fn go_anonymous_client_connects_to_rust_guest_server() {
    use prost::Message;
    let Some(binary) = std::env::var_os("KEYWIRE_GO_GUEST_CLIENT") else {
        return;
    };
    let (server, cfg, hello, roster) = fixtures(true, 4);
    let network = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg.clone()
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![
            keywire::network::extension::Extension::new(17, |conn, stream| async move {
                assert!(conn.guest_peer().unwrap().grantee.anonymous);
                let mut bytes = [0; 5];
                stream.read(&mut bytes).await.unwrap();
                stream.write(&bytes).await.unwrap();
                stream.close_write().await.unwrap();
            })
            .unwrap()
            .serve_guests(true),
        ],
    })
    .unwrap();
    network.attach_guest_server(server).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}", listener.local_addr().unwrap());
    let listener_network = network.clone();
    let listener_task = tokio::spawn(async move { listener_network.listen(listener).await });
    let share = hello.share.unwrap().encode_to_vec();
    let node = Keypair::from_private([1; 32]).public;
    let task = tokio::task::spawn_blocking(move || {
        std::process::Command::new(binary)
            .arg(endpoint)
            .arg(hex::encode(cfg.network))
            .arg(hex::encode(node))
            .arg(hex::encode(share))
            .output()
            .unwrap()
    });
    let (peer, stream) =
        tokio::time::timeout(Duration::from_secs(10), network.accept_guest_stream())
            .await
            .unwrap()
            .unwrap();
    assert!(peer.grantee.anonymous);
    let mut bytes = [0; 5];
    stream.read(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"hello");
    stream.write(&bytes).await.unwrap();
    stream.close_write().await.unwrap();
    let output = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"ok\n");
    network.close();
    listener_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn anonymous_invite_only_guests_share_a_connection_limit() {
    let limits = Limits {
        guest_conns: 4,
        guest_conns_per_network: 1,
        ..Limits::default()
    };
    let (server, cfg, _, _) = fixtures_with_limits(true, limits);
    let hello = GuestHello::default();
    let (first, accepted) = connect(&server, &cfg, &hello).await;
    let first = first.unwrap();
    let (_, accepted) = accepted.unwrap();
    let other_cfg = HandshakeConfig {
        keypair: Keypair::from_private([3; 32]),
        ..cfg.clone()
    };
    let (_, refused) = connect(&server, &other_cfg, &hello).await;
    assert!(matches!(refused, Err(guest_server::Error::Busy)));
    first.connection().close();
    accepted.close();
}

#[tokio::test]
async fn anonymous_share_connections_are_limited_per_key_and_close_by_share() {
    let limits = Limits {
        guest_conns: 4,
        guest_conns_per_network: 1,
        ..Limits::default()
    };
    let (server, cfg, hello, roster) = fixtures_with_limits(true, limits);
    let (first, accepted) = connect(&server, &cfg, &hello).await;
    let first = first.unwrap();
    let (_, accepted) = accepted.unwrap();
    let (_, duplicate) = connect(&server, &cfg, &hello).await;
    assert!(matches!(duplicate, Err(guest_server::Error::Busy)));
    let second_cfg = HandshakeConfig {
        keypair: Keypair::from_private([3; 32]),
        ..cfg.clone()
    };
    let node = Keypair::from_private([1; 32]).public;
    let stamp = now();
    let token = guest::sign_token(
        &TokenPayload {
            kind: 2,
            node_id: vec![1; 16].into(),
            share_id: vec![3; 16].into(),
            grantee: second_cfg.keypair.public.to_vec().into(),
            anonymous: true,
            grant: b"grant".to_vec().into(),
            ..Default::default()
        },
        cfg.network,
        stamp,
        &Domain::default(),
        &Signer::from_seed(&[9; 32]),
        &roster.snapshot().unwrap().credentials(&node, stamp),
        node,
    )
    .unwrap();
    let second_hello = GuestHello {
        share: Some(proto::decode(&token).unwrap()),
        ..Default::default()
    };
    let (second, second_accepted) = connect(&server, &second_cfg, &second_hello).await;
    let second = second.unwrap();
    let (_, second_accepted) = second_accepted.unwrap();
    server.close_guests([3; 16]);
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            first.connection().closed(),
            accepted.closed(),
            second.connection().closed(),
            second_accepted.closed()
        );
    })
    .await
    .unwrap();
    server.close();
}

#[tokio::test]
async fn guest_handshake_capacity_refuses_excess_work() {
    let limits = Limits {
        guest_handshakes: 1,
        ..Limits::default()
    };
    let (server, _, _, _) = fixtures_with_limits(true, limits);
    let (_a, b) = tokio::io::duplex(128);
    let pending_server = server.clone();
    let first = tokio::spawn(async move { pending_server.accept_path(FramedStream::new(b)).await });
    tokio::task::yield_now().await;
    let (_c, d) = tokio::io::duplex(128);
    assert!(matches!(
        server.accept_path(FramedStream::new(d)).await,
        Err(guest_server::Error::Busy)
    ));
    server.close();
    assert!(matches!(
        first.await.unwrap(),
        Err(guest_server::Error::Closed)
    ));
}

#[tokio::test]
async fn guest_handshake_moves_from_member_to_guest_capacity() {
    use keywire::{
        compress::negotiation::Mode,
        network::{self, Network, PathKind},
    };

    for mode in 0..4 {
        let limits = Limits {
            pending_handshakes: 1,
            guest_handshakes: 1,
            ..Limits::default()
        };
        let (server, cfg, hello, roster) = fixtures_with_limits(true, limits.clone());
        let network = Network::new(network::Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                keypair: Keypair::from_private([1; 32]),
                ..cfg.clone()
            },
            host_secret: None,
            domain: Domain::default(),
            roster,
            limits,
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        network.attach_guest_server(server.clone()).unwrap();
        let (client_path, server_path) = tokio::io::duplex(131_072);
        let started = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        let gated = GatedReply {
            inner: FramedStream::new(server_path),
            first: std::sync::atomic::AtomicBool::new(false),
            after_send: false,
            started: started.clone(),
            resume: resume.clone(),
        };
        let client = tokio::spawn(async move {
            guest_connection::dial_path(
                FramedStream::new(client_path),
                &cfg,
                Keypair::from_private([1; 32]).public,
                &hello,
                &Domain::default(),
                now(),
                mux::Config::default(),
            )
            .await
        });
        let permit = network.try_accept().unwrap();
        assert!(matches!(network.try_accept(), Err(network::Error::Busy)));
        let accept = tokio::spawn(async move {
            match mode {
                0 => permit.accept_path(gated).await,
                1 => {
                    permit
                        .accept_carried(gated, PathKind::Relayed, "ws://relay.test")
                        .await
                }
                _ => {
                    let first = keywire::connection::read_first(&gated, Duration::from_secs(2))
                        .await
                        .unwrap();
                    if mode == 2 {
                        permit.accept_first(gated, &first).await
                    } else {
                        permit
                            .accept_first_carried(
                                gated,
                                &first,
                                PathKind::Relayed,
                                "ws://relay.test",
                            )
                            .await
                    }
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        let spare = network.try_accept().expect("guest holds an ordinary slot");
        let (_unused, second) = tokio::io::duplex(128);
        assert!(matches!(
            server.accept_path(FramedStream::new(second)).await,
            Err(guest_server::Error::Busy)
        ));
        drop(spare);
        resume.notify_one();
        let accepted = tokio::time::timeout(Duration::from_secs(2), accept)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let guest = tokio::time::timeout(Duration::from_secs(2), client)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        accepted.close();
        guest.connection().close();
        network.close();
    }
}

#[tokio::test]
async fn relay_discovery_service_refuses_guest_sessions() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    #[derive(Debug, Default)]
    struct Service(AtomicUsize);
    impl keywire::relay::server::Service for Service {
        fn registered(&self, _: Arc<keywire::relay::server::Registration>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn ended(&self, _: Arc<keywire::relay::server::Registration>) {}
        fn serve(
            &self,
            _: Arc<keywire::relay::server::Registration>,
            _: mux::Stream,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }
    let (_guest_server, cfg, hello, _) = fixtures(true, 4);
    let service = Arc::new(Service::default());
    let mut config = keywire::relay::server::Config::new(Keypair::from_private([90; 32]));
    config.service = Some(service.clone());
    let relay = keywire::relay::server::Relay::new(config).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let serving = relay.clone();
    let network = cfg.network;
    let task = tokio::spawn(async move { serving.serve(FramedStream::new(right), network).await });
    let prepared = keywire::relay::client::connect(
        FramedStream::new(left),
        network,
        cfg.keypair,
        Duration::from_secs(2),
        |_| proto::v1::RelayHello {
            guest: Some(hello),
            ..Default::default()
        },
        mux::Config::default(),
    )
    .await
    .unwrap();
    let session = prepared.start();
    let mut stream = session.open_service_stream(6).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), stream.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_REFUSED,
            remote: true
        })
    );
    assert_eq!(service.0.load(Ordering::SeqCst), 0);
    relay.close();
    task.await.unwrap().unwrap();
    session.close();
}

#[tokio::test]
async fn revocation_service_refuses_anonymous_and_invite_only_guests() {
    use tokio::io::AsyncReadExt;
    let (server, cfg, shared, _) = fixtures(true, 4);
    for hello in [shared, GuestHello::default()] {
        let (client, accepted) = connect(&server, &cfg, &hello).await;
        let client = client.unwrap();
        let (_, conn) = accepted.unwrap();
        let mut stream = client
            .connection()
            .session()
            .open_service_stream(8)
            .await
            .unwrap();
        let mut byte = [0];
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
                .await
                .unwrap()
                .is_err()
        );
        conn.close();
        client.connection().close();
    }
}

#[derive(Debug)]
struct ExpiringAuthority(i64);
impl Authority for ExpiringAuthority {
    fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
        ShareDecision {
            honored: true,
            value: ShareGrant {
                grant: vec![],
                expires_ms: self.0,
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

#[tokio::test]
async fn application_expiry_closes_guest_and_refuses_later_admission() {
    let expiry = now() + 200;
    let (server, cfg, hello, _) =
        fixtures_with_authority(Arc::new(ExpiringAuthority(expiry)), Limits::default());
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (peer, conn) = accepted.unwrap();
    assert_eq!(peer.expires_ms, expiry);
    tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    let (_, refused) = connect(&server, &cfg, &hello).await;
    assert!(matches!(
        refused,
        Err(guest_server::Error::Handshake(
            keywire::guest_runtime::Error::ShareEnded
        ))
    ));
    client.connection().close();
}

#[tokio::test]
async fn guest_extension_streams_are_bounded() {
    use tokio::io::AsyncReadExt;
    let (server, cfg, hello, _) = fixtures(true, 4);
    server
        .register_extension(guest_server::Extension::new(16, |_, _, _| async {}).unwrap())
        .unwrap();
    let (a, b) = tokio::io::duplex(131072);
    let node = Keypair::from_private([1; 32]).public;
    let domain = Domain::default();
    let mux = mux::Config {
        max_extension_streams: 1,
        ..mux::Config::default()
    };
    let (client, accepted) = tokio::join!(
        guest_connection::dial_path(
            FramedStream::new(a),
            &cfg,
            node,
            &hello,
            &domain,
            now(),
            mux
        ),
        server.accept_path(FramedStream::new(b))
    );
    let client = client.unwrap();
    let (_, conn) = accepted.unwrap();
    let first = server.open_extension(&conn, 16, false).await.unwrap();
    let mut second = conn.session().open_service_stream(16).await.unwrap();
    let mut byte = [0];
    let error = tokio::time::timeout(Duration::from_secs(1), second.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>()),
        Some(&mux::ResetError {
            code: mux::CODE_REFUSED,
            remote: true
        })
    );
    let (_service, first_guest) =
        tokio::time::timeout(Duration::from_secs(1), client.accept_extension())
            .await
            .unwrap()
            .unwrap();
    first_guest.write(b"x").await.unwrap();
    first_guest.close_write().await.unwrap();
    assert_eq!(first.read(&mut byte).await.unwrap(), 1);
    assert_eq!(&byte, b"x");
    first_guest.close().await.unwrap();
    conn.close();
}

#[tokio::test]
async fn closing_network_interrupts_guest_dial() {
    let (_, cfg, _, roster) = fixtures(true, 4);
    let handshake = HandshakeConfig {
        keypair: Keypair::from_private([1; 32]),
        ..cfg
    };
    let network = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake,
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (a, _b) = tokio::io::duplex(131072);
    let copy = network.clone();
    let pending = tokio::spawn(async move {
        copy.dial_guest_path(
            FramedStream::new(a),
            [8; 32],
            Keypair::from_private([4; 32]).public,
            None,
        )
        .await
    });
    tokio::task::yield_now().await;
    network.close();
    let result = tokio::time::timeout(Duration::from_secs(1), pending)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(keywire::network::Error::Closed)));
}

/// Set KEYWIRE_GUEST_GO_BIN to a built Go interop peer to exercise its relay.
#[tokio::test(flavor = "multi_thread")]
async fn rust_node_receives_guest_through_go_relay() {
    use prost::Message;
    use std::io::{BufRead, BufReader, Read};
    let Some(binary) = std::env::var_os("KEYWIRE_GUEST_GO_BIN") else {
        return;
    };
    struct Process(std::process::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = Process(
        std::process::Command::new(binary)
            .arg("-loopback-secret")
            .arg(format!(
                "/private/tmp/keywire-guest-relay-{}",
                std::process::id()
            ))
            .arg("-allow")
            .arg(hex::encode([42; 32]))
            .arg("-invite")
            .arg(hex::encode([7; 32]))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut reader = BufReader::new(child.0.stdout.take().unwrap()).take(65536);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let info: serde_json::Value = serde_json::from_str(&line).unwrap();
    let relay_url = info["relayURL"].as_str().unwrap();
    let (server, cfg, hello, roster) = fixtures(true, 4);
    let network = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg.clone()
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![
            keywire::network::extension::Extension::new(17, |_, stream| async move {
                let mut bytes = [0; 5];
                stream.read(&mut bytes).await.unwrap();
                stream.write(&bytes).await.unwrap();
                stream.close_write().await.unwrap();
            })
            .unwrap()
            .serve_guests(true),
        ],
    })
    .unwrap();
    network.attach_guest_server(server).unwrap();
    let carrier = network
        .register_guest_relay_endpoint(relay_url)
        .await
        .unwrap();
    let token = hello.share.unwrap().encode_to_vec();
    let domain = Domain::default();
    let guest_hello = GuestHello::default();
    let mut connected = None;
    for _ in 0..20 {
        let options = keywire::guest_relay::Dial {
            handshake: &cfg,
            node: Keypair::from_private([1; 32]).public,
            hello: &guest_hello,
            token: &token,
            invite_key: None,
            domain: &domain,
            now_ms: now(),
            mux: mux::Config::default(),
        };
        match keywire::guest_relay::dial_endpoint(relay_url, options).await {
            Ok(guest) => {
                connected = Some(guest);
                break;
            }
            Err(keywire::guest_relay::Error::Forward(3)) => {
                tokio::time::sleep(Duration::from_millis(25)).await
            }
            Err(error) => panic!("relay dial: {error}"),
        }
    }
    let guest = connected.expect("relay registration did not become ready");
    let outgoing = guest.connection().open_stream().await.unwrap();
    let (peer, incoming) =
        tokio::time::timeout(Duration::from_secs(2), network.accept_guest_stream())
            .await
            .unwrap()
            .unwrap();
    assert!(peer.forwarded && peer.relayed);
    outgoing.write(b"relay").await.unwrap();
    let mut bytes = [0; 5];
    incoming.read(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"relay");
    if let Some(client_binary) = std::env::var_os("KEYWIRE_GO_GUEST_CLIENT") {
        let endpoint = relay_url.to_owned();
        let serving = hex::encode(cfg.network);
        let node = hex::encode(Keypair::from_private([1; 32]).public);
        let token = hex::encode(&token);
        let task = tokio::task::spawn_blocking(move || {
            std::process::Command::new(client_binary)
                .arg(endpoint)
                .arg(serving)
                .arg(node)
                .arg(token)
                .arg("relay")
                .output()
                .unwrap()
        });
        let (go_peer, go_stream) =
            tokio::time::timeout(Duration::from_secs(5), network.accept_guest_stream())
                .await
                .unwrap()
                .unwrap();
        assert!(go_peer.relayed);
        let mut message = [0; 5];
        go_stream.read(&mut message).await.unwrap();
        assert_eq!(&message, b"hello");
        go_stream.write(&message).await.unwrap();
        go_stream.close_write().await.unwrap();
        let output = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    carrier.close();
    tokio::time::timeout(Duration::from_secs(2), carrier.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), guest.connection().closed())
        .await
        .unwrap();
    let retry = keywire::network::GuestRelayRetry {
        initial: Duration::from_millis(25),
        maximum: Duration::from_millis(50),
        replaced_initial: Duration::from_millis(100),
        replaced_maximum: Duration::from_millis(200),
        stable_after: Duration::from_secs(30),
    };
    network
        .set_guest_relays_with_retry(&[relay_url.to_owned()], retry)
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if network
                .guest_relay_status()
                .first()
                .is_some_and(|status| status.connected)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let replacement = network
        .register_guest_relay_endpoint(relay_url)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), replacement.closed())
        .await
        .unwrap();
    let options = keywire::guest_relay::Dial {
        handshake: &cfg,
        node: Keypair::from_private([1; 32]).public,
        hello: &guest_hello,
        token: &token,
        invite_key: None,
        domain: &domain,
        now_ms: now(),
        mux: mux::Config::default(),
    };
    let guest = keywire::guest_relay::dial_endpoint(relay_url, options)
        .await
        .unwrap();
    drop(network);
    tokio::time::timeout(Duration::from_secs(2), guest.connection().closed())
        .await
        .unwrap();
}

#[tokio::test]
async fn dropping_guest_server_closes_live_connections() {
    let (server, cfg, hello, _) = fixtures(true, 4);
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (_, conn) = accepted.unwrap();
    drop(server);
    tokio::time::timeout(Duration::from_secs(1), conn.closed())
        .await
        .unwrap();
    client.connection().close();
}

#[tokio::test]
async fn invite_service_allows_only_one_attempt_per_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (server, cfg, _, _) = fixtures(true, 4);
    let (client, accepted) = connect(&server, &cfg, &GuestHello::default()).await;
    let client = client.unwrap();
    let (_, conn) = accepted.unwrap();
    let mut first = client
        .connection()
        .session()
        .open_service_stream(4)
        .await
        .unwrap();
    first.write_all(&0_u32.to_be_bytes()).await.unwrap();
    let mut header = [0; 4];
    first.read_exact(&mut header).await.unwrap();
    let length = u32::from_be_bytes(header) as usize;
    assert!(length <= guest::MAX_FRAME);
    let mut frame = header.to_vec();
    frame.resize(4 + length, 0);
    first.read_exact(&mut frame[4..]).await.unwrap();
    let (reply, _): (keywire::proto::v1::InviteAccepted, _) =
        guest::decode_invite_frame(&frame).unwrap();
    assert_eq!(reply.status, 2);
    let mut second = client
        .connection()
        .session()
        .open_service_stream(4)
        .await
        .unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(1), second.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    conn.close();
}

#[tokio::test]
async fn maintained_relays_retry_and_validate_configuration() {
    use keywire::network::{Config, GuestRelayRetry, Network};
    let (_, cfg, _, roster) = fixtures(true, 4);
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}", listener.local_addr().unwrap());
    let retry = GuestRelayRetry {
        initial: Duration::from_millis(20),
        maximum: Duration::from_millis(20),
        replaced_initial: Duration::from_millis(30),
        replaced_maximum: Duration::from_millis(30),
        stable_after: Duration::from_secs(30),
    };
    assert!(
        network
            .set_guest_relays(&[endpoint.clone(), endpoint.clone()])
            .is_err()
    );
    assert!(
        network
            .set_guest_relays(&["https://example.invalid".to_owned()])
            .is_err()
    );
    assert!(
        network
            .set_guest_relays(&[
                endpoint.clone(),
                "ws://127.0.0.1:1".into(),
                "ws://127.0.0.1:2".into()
            ])
            .is_err()
    );
    network
        .set_guest_relays_with_retry(std::slice::from_ref(&endpoint), retry)
        .unwrap();
    for _ in 0..2 {
        let (socket, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        drop(socket);
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while network.guest_relay_status()[0].last_error.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    network.set_guest_relays(&[]).unwrap();
    assert!(network.guest_relay_status().is_empty());
    network.close();
    assert!(matches!(
        network.set_guest_relays(&[endpoint]),
        Err(keywire::network::Error::Closed)
    ));
}

#[tokio::test]
async fn relay_source_refreshes_on_network_change_and_rejects_invalid_lists() {
    use keywire::network::{Config, GuestRelayRetry, Network};
    let (_, cfg, _, roster) = fixtures(true, 4);
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let first = "ws://127.0.0.1:1".to_owned();
    let second = "ws://127.0.0.1:2".to_owned();
    let urls = Arc::new(std::sync::Mutex::new(vec![first.clone()]));
    let source = urls.clone();
    network
        .set_guest_relay_source_with_retry(
            move || source.lock().unwrap().clone(),
            GuestRelayRetry::default(),
            Duration::from_secs(60),
        )
        .unwrap();
    async fn wait_urls(network: &Network, expected: &[String]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let actual: Vec<_> = network
                    .guest_relay_status()
                    .into_iter()
                    .map(|status| status.url)
                    .collect();
                if actual == expected {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
    wait_urls(&network, std::slice::from_ref(&first)).await;
    *urls.lock().unwrap() = vec![second.clone(), first.clone()];
    network.network_changed();
    wait_urls(&network, &[second.clone(), first.clone()]).await;
    *urls.lock().unwrap() = vec![first.clone(), first.clone()];
    network.network_changed();
    wait_urls(&network, &[]).await;
    for invalid in [
        vec![
            "wss://a.example/".into(),
            "wss://b.example/".into(),
            "wss://c.example/".into(),
        ],
        vec!["https://a.example/".into()],
    ] {
        *urls.lock().unwrap() = vec![first.clone()];
        network.network_changed();
        wait_urls(&network, std::slice::from_ref(&first)).await;
        *urls.lock().unwrap() = invalid;
        network.network_changed();
        wait_urls(&network, &[]).await;
    }
    *urls.lock().unwrap() = vec![second.clone()];
    network.network_changed();
    wait_urls(&network, std::slice::from_ref(&second)).await;
    network
        .set_guest_relays(std::slice::from_ref(&first))
        .unwrap();
    *urls.lock().unwrap() = vec![second];
    network.network_changed();
    tokio::time::sleep(Duration::from_millis(30)).await;
    wait_urls(&network, &[first]).await;
    network.close();
}

#[tokio::test]
async fn removing_guest_owner_closes_only_guests_admitted_by_that_owner() {
    use keywire::{guest::MemoryGuestRosterStore, guest_revocation_runtime};
    let stamp = now();
    let serving_signer = Signer::from_seed(&[9; 32]);
    let serving = network_id(&serving_signer.public(), "keywire").unwrap();
    let serving_key = Keypair::from_private([1; 32]);
    let serving_genesis = record::sign(
        &serving_signer,
        &serving,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: serving_key.public.to_vec().into(),
            subject_signing_key: serving_signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (roster, _) =
        Roster::open(serving, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
    roster
        .apply(std::slice::from_ref(&serving_genesis), stamp)
        .unwrap();
    let root = Signer::from_seed(&[30; 32]);
    let child = Signer::from_seed(&[31; 32]);
    let guest_network = network_id(&root.public(), "keywire").unwrap();
    let victim = Keypair::from_private([32; 32]);
    let survivor = Keypair::from_private([33; 32]);
    let root_record = record::sign(
        &root,
        &guest_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 20) as u64,
            subject_noise_key: Keypair::from_private([34; 32]).public.to_vec().into(),
            subject_signing_key: root.public().to_vec().into(),
            name: "root".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let child_record = record::sign(
        &root,
        &guest_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 19) as u64,
            subject_noise_key: Keypair::from_private([35; 32]).public.to_vec().into(),
            subject_signing_key: child.public().to_vec().into(),
            name: "child".into(),
            node_id: vec![3; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = |signer: &Signer, key: &Keypair, seq| {
        record::sign(
            signer,
            &guest_network,
            &RecordPayload {
                kind: 1,
                seq,
                subject_noise_key: key.public.to_vec().into(),
                name: "guest".into(),
                expires_ms: (stamp + 3_600_000) as u64,
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let victim_record = member(&child, &victim, (stamp - 18) as u64);
    let survivor_record = member(&root, &survivor, (stamp - 17) as u64);
    let removal = record::sign(
        &root,
        &guest_network,
        &RecordPayload {
            kind: 4,
            seq: (stamp - 16) as u64,
            subject_signing_key: child.public().to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let token = guest::sign_token(
        &TokenPayload {
            kind: 2,
            node_id: vec![1; 16].into(),
            share_id: vec![3; 16].into(),
            grantee: guest_network.to_vec().into(),
            grant: b"grant".to_vec().into(),
            ..Default::default()
        },
        serving,
        stamp,
        &Domain::default(),
        &serving_signer,
        &[serving_genesis],
        serving_key.public,
    )
    .unwrap();
    let share: keywire::proto::v1::Token = proto::decode(&token).unwrap();
    let hello = |member: Vec<u8>| GuestHello {
        network: guest_network.to_vec().into(),
        records: vec![
            member.into(),
            child_record.clone().into(),
            root_record.clone().into(),
        ],
        share: Some(share.clone()),
        features: 0,
    };
    let server_handshake = HandshakeConfig {
        app: "example.test".into(),
        network: serving,
        keypair: serving_key,
        features: 0,
        timeout: Duration::from_secs(3),
        loopback: None,
    };
    let victim_cfg = HandshakeConfig {
        keypair: victim,
        ..server_handshake.clone()
    };
    let survivor_cfg = HandshakeConfig {
        keypair: survivor,
        ..server_handshake.clone()
    };
    let server = GuestServer::new(guest_server::Config {
        handshake: server_handshake,
        roster: Arc::new(roster),
        domain: Domain::default(),
        authority: Arc::new(AuthorityImpl { honors: true }),
        guest_rosters: Some(Arc::new(MemoryGuestRosterStore::new(4).unwrap())),
        anonymous_only: false,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: None,
    })
    .unwrap();
    let victim_hello = hello(victim_record);
    let (victim_client, victim_accepted) = connect(&server, &victim_cfg, &victim_hello).await;
    let victim_client = victim_client.unwrap();
    let (_, victim_conn) = victim_accepted.unwrap();
    let survivor_hello = hello(survivor_record);
    let (survivor_client, survivor_accepted) =
        connect(&server, &survivor_cfg, &survivor_hello).await;
    let survivor_client = survivor_client.unwrap();
    let (_, survivor_conn) = survivor_accepted.unwrap();
    let _ = guest_revocation_runtime::push(
        survivor_client.connection().session(),
        &[root_record.clone(), removal],
        Duration::from_secs(2),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(2), victim_conn.closed())
        .await
        .unwrap();
    assert!(survivor_conn.error().is_none());
    let (_, readmission) = connect(&server, &victim_cfg, &victim_hello).await;
    assert!(readmission.is_err());
    let expiring_key = Keypair::from_private([36; 32]);
    let expires = now() + 500;
    let expiring_record = record::sign(
        &root,
        &guest_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 15) as u64,
            subject_noise_key: expiring_key.public.to_vec().into(),
            name: "expiring".into(),
            expires_ms: expires as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let expiring_cfg = HandshakeConfig {
        keypair: expiring_key,
        ..survivor_cfg.clone()
    };
    let (expiring_client, accepted) =
        connect(&server, &expiring_cfg, &hello(expiring_record)).await;
    let expiring_client = expiring_client.unwrap();
    let (expiring_peer, expiring_conn) = accepted.unwrap();
    assert_eq!(expiring_peer.expires_ms, expires);
    tokio::time::timeout(Duration::from_secs(2), expiring_conn.closed())
        .await
        .unwrap();
    assert!(survivor_conn.error().is_none());
    expiring_client.connection().close();
    victim_client.connection().close();
    survivor_client.connection().close();
}

#[derive(Debug)]
struct PendingInviteAuthority {
    entered: Arc<tokio::sync::Notify>,
    cancelled: Arc<tokio::sync::Notify>,
}
impl Authority for PendingInviteAuthority {
    fn admit(&self, _: &Token, _: Grantee) -> ShareDecision {
        ShareDecision {
            honored: true,
            value: ShareGrant {
                grant: Vec::new(),
                expires_ms: 0,
            },
        }
    }
    fn accept(
        &self,
        _: AcceptRequest,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, AcceptError>> + Send + '_>> {
        struct Signal(Arc<tokio::sync::Notify>);
        impl Drop for Signal {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }
        Box::pin(async move {
            let _signal = Signal(self.cancelled.clone());
            self.entered.notify_one();
            std::future::pending().await
        })
    }
}

#[tokio::test]
async fn invite_gate_reports_busy_and_releases_when_guest_disconnects() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let cancelled = Arc::new(tokio::sync::Notify::new());
    let authority = Arc::new(PendingInviteAuthority {
        entered: entered.clone(),
        cancelled: cancelled.clone(),
    });
    let (server, cfg, _, roster) = fixtures_with_authority(authority, Limits::default());
    let owner = Signer::from_seed(&[9; 32]);
    let invite_key = Signer::from_seed(&[42; 32]);
    let stamp = now();
    let node = Keypair::from_private([1; 32]).public;
    let chain = roster.snapshot().unwrap().credentials(&node, stamp);
    let invite = guest::sign_token(
        &TokenPayload {
            kind: 1,
            node_id: vec![1; 16].into(),
            expires_ms: stamp + 60_000,
            invite_key: invite_key.public().to_vec().into(),
            share_id: vec![3; 16].into(),
            grant: b"grant".to_vec().into(),
            ..Default::default()
        },
        cfg.network,
        stamp,
        &Domain::default(),
        &owner,
        &chain,
        node,
    )
    .unwrap();
    let (first, accepted) = connect(&server, &cfg, &GuestHello::default()).await;
    let first = first.unwrap();
    let (_, first_server) = accepted.unwrap();
    let first_invite = invite.clone();
    let task = tokio::spawn(async move {
        first
            .accept_invite(
                &first_invite,
                &Signer::from_seed(&[42; 32]),
                &[],
                &[],
                stamp,
                Duration::from_secs(5),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    let (second, accepted) = connect(&server, &cfg, &GuestHello::default()).await;
    let second = second.unwrap();
    let (_, second_server) = accepted.unwrap();
    assert!(matches!(
        second
            .accept_invite(
                &invite,
                &invite_key,
                &[],
                &[],
                stamp,
                Duration::from_secs(2)
            )
            .await,
        Err(guest_connection::Error::Busy)
    ));
    first_server.close();
    tokio::time::timeout(Duration::from_secs(2), cancelled.notified())
        .await
        .unwrap();
    assert!(task.await.unwrap().is_err());
    let (third, accepted) = connect(&server, &cfg, &GuestHello::default()).await;
    let third = third.unwrap();
    let (_, third_server) = accepted.unwrap();
    let retry = tokio::spawn(async move {
        third
            .accept_invite(
                &invite,
                &Signer::from_seed(&[42; 32]),
                &[],
                &[],
                stamp,
                Duration::from_secs(5),
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    third_server.close();
    tokio::time::timeout(Duration::from_secs(2), cancelled.notified())
        .await
        .unwrap();
    assert!(retry.await.unwrap().is_err());
    second_server.close();
}

#[tokio::test]
async fn token_expiry_and_closing_one_share_leave_other_guests_alive() {
    let (server, cfg, _, roster) = fixtures(true, 8);
    let stamp = now();
    let expires = stamp + 500;
    let owner = Signer::from_seed(&[9; 32]);
    let node = Keypair::from_private([1; 32]).public;
    let chain = roster.snapshot().unwrap().credentials(&node, stamp);
    let token = |share_id: u8, expires_ms| {
        let encoded = guest::sign_token(
            &TokenPayload {
                kind: 2,
                node_id: vec![1; 16].into(),
                share_id: vec![share_id; 16].into(),
                grantee: cfg.keypair.public.to_vec().into(),
                anonymous: true,
                grant: b"grant".to_vec().into(),
                expires_ms,
                ..Default::default()
            },
            cfg.network,
            stamp,
            &Domain::default(),
            &owner,
            &chain,
            node,
        )
        .unwrap();
        GuestHello {
            share: Some(proto::decode(&encoded).unwrap()),
            ..Default::default()
        }
    };
    let expiring = token(3, expires);
    let enduring = token(4, 0);
    let (client, accepted) = connect(&server, &cfg, &expiring).await;
    let client = client.unwrap();
    let (peer, conn) = accepted.unwrap();
    assert_eq!(peer.expires_ms, expires);
    let (other, accepted) = connect(&server, &cfg, &enduring).await;
    let other = other.unwrap();
    let (_, other_conn) = accepted.unwrap();
    let (invite, accepted) = connect(&server, &cfg, &GuestHello::default()).await;
    let invite = invite.unwrap();
    let (_, invite_conn) = accepted.unwrap();
    tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    assert!(other_conn.error().is_none());
    assert!(invite_conn.error().is_none());
    server.close_guests([4; 16]);
    tokio::time::timeout(Duration::from_secs(2), other_conn.closed())
        .await
        .unwrap();
    assert!(invite_conn.error().is_none());
    client.connection().close();
    other.connection().close();
    invite.connection().close();
}

#[tokio::test]
async fn guest_authentication_does_not_inherit_local_membership() {
    use keywire::roster::store::{Grant, GrantKind};
    use tokio::io::AsyncReadExt;
    let (server, cfg, hello, roster) = fixtures(true, 4);
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(cfg.keypair.public));
    member.name = "member".into();
    member.expires_ms = (now() + 60_000) as u64;
    roster
        .grant(&Signer::from_seed(&[9; 32]), &member, now())
        .unwrap();
    let before = roster.snapshot().unwrap().records();
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    let client = client.unwrap();
    let (mut peer, conn) = accepted.unwrap();
    assert_eq!(peer.grantee.id, cfg.keypair.public);
    assert!(peer.grantee.anonymous);
    for service in [1, 2, 3, 4, 16, 255] {
        let mut stream = client
            .connection()
            .session()
            .open_service_stream(service)
            .await
            .unwrap();
        let mut byte = [0];
        let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .unwrap();
        assert!(result.is_err(), "service {service} unexpectedly available");
    }
    peer.grant.as_mut().unwrap()[0] ^= 1;
    peer.grantee.id = [0; 32];
    let current = conn.guest_peer().unwrap();
    assert_eq!(current.grantee.id, cfg.keypair.public);
    assert_eq!(current.grant.as_deref(), Some(b"grant".as_slice()));
    assert!(matches!(
        conn.open_extension_stream(16, false).await,
        Err(keywire::network::Error::NotExtension)
    ));
    assert_eq!(roster.snapshot().unwrap().records(), before);
    let mut rename = Grant::new(GrantKind::Network);
    rename.name = "renamed".into();
    roster
        .grant(&Signer::from_seed(&[9; 32]), &rename, now() + 1)
        .unwrap();
    assert!(conn.error().is_none());
    conn.close();
}

#[derive(Debug)]
struct RevokingAdmission {
    server: Arc<std::sync::Mutex<Option<GuestServer>>>,
    revoke: std::sync::atomic::AtomicBool,
}
impl Authority for RevokingAdmission {
    fn admit(&self, token: &Token, _: Grantee) -> ShareDecision {
        if self.revoke.load(std::sync::atomic::Ordering::SeqCst) {
            let share: [u8; 16] = token.payload.share_id.as_ref().try_into().unwrap();
            self.server
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .close_guests(share);
        }
        ShareDecision {
            honored: true,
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

#[tokio::test]
async fn closing_share_during_admission_refuses_that_handshake_but_allows_later_redial() {
    let slot = Arc::new(std::sync::Mutex::new(None));
    let authority = Arc::new(RevokingAdmission {
        server: slot.clone(),
        revoke: std::sync::atomic::AtomicBool::new(true),
    });
    let (server, cfg, hello, _) = fixtures_with_authority(authority.clone(), Limits::default());
    *slot.lock().unwrap() = Some(server.clone());
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    assert!(accepted.is_err());
    if let Ok(client) = client {
        client.connection().close();
    }
    authority
        .revoke
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (client, accepted) = connect(&server, &cfg, &hello).await;
    assert!(accepted.is_ok());
    client.unwrap().connection().close();
    *slot.lock().unwrap() = None;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replacing_relay_source_discards_an_older_in_flight_result() {
    use keywire::network::{Config, Network};
    let (_, cfg, _, roster) = fixtures(true, 4);
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let callback_entered = entered.clone();
    let callback_gate = gate.clone();
    network
        .set_guest_relay_source(move || {
            callback_entered.notify_one();
            let mut released = callback_gate.0.lock().unwrap();
            while !*released {
                released = callback_gate.1.wait(released).unwrap();
            }
            vec!["ws://127.0.0.1:1".into()]
        })
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    let wanted = "ws://127.0.0.1:2".to_owned();
    network
        .set_guest_relays(std::slice::from_ref(&wanted))
        .unwrap();
    *gate.0.lock().unwrap() = true;
    gate.1.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let statuses = network.guest_relay_status();
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].url, wanted);
    network.close();
}

#[tokio::test]
async fn closing_share_notifies_network_even_without_a_live_guest() {
    let (server, cfg, _, roster) = fixtures(true, 4);
    let network = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: Keypair::from_private([1; 32]),
            ..cfg
        },
        host_secret: None,
        domain: Domain::default(),
        roster,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    network.attach_guest_server(server.clone()).unwrap();
    let mut changes = network.watch();
    server.close_guests([8; 16]);
    tokio::time::timeout(Duration::from_secs(1), changes.changed())
        .await
        .unwrap()
        .unwrap();
    network.close();
}

#[test]
fn relay_admission_refuses_mixed_credentials_and_wrong_guest_binding() {
    use keywire::guest_relay;
    let (_, cfg, guest, roster) = fixtures(true, 4);
    let node = Keypair::from_private([1; 32]).public;
    let records = roster.snapshot().unwrap().credentials(&node, now());
    let base = proto::v1::RelayHello {
        guest: Some(guest),
        ..Default::default()
    };
    let binding = [11; 32];
    let result = guest_relay::admit_guest(
        &base,
        cfg.network,
        cfg.keypair.public,
        &binding,
        now(),
        &Domain::default(),
    )
    .unwrap();
    assert_eq!(result.node, [1; 16]);
    assert_eq!(result.grantee.id, cfg.keypair.public);
    assert!(result.grantee.anonymous);
    assert_eq!(result.share, Some([3; 16]));
    let mut cases = Vec::new();
    let mut mixed_records = base.clone();
    mixed_records.records = records.iter().cloned().map(Into::into).collect();
    cases.push(("relay records", mixed_records));
    let mut mixed_tokens = base.clone();
    mixed_tokens.invite = mixed_tokens.guest.as_ref().unwrap().share.clone();
    cases.push(("mixed invite and share", mixed_tokens));
    let mut signed_share = base.clone();
    signed_share.invite_signature = vec![1; 64].into();
    cases.push(("signature with share", signed_share));
    let mut missing = base.clone();
    missing.guest.as_mut().unwrap().share = None;
    cases.push(("missing token", missing));
    let mut network = base.clone();
    network.guest.as_mut().unwrap().network = cfg.network.to_vec().into();
    cases.push(("network with anonymous token", network));
    let mut guest_records = base.clone();
    guest_records.guest.as_mut().unwrap().records = records.into_iter().map(Into::into).collect();
    cases.push(("anonymous guest records", guest_records));
    let signed_network_share = guest::sign_token(
        &TokenPayload {
            kind: 2,
            node_id: vec![1; 16].into(),
            share_id: vec![3; 16].into(),
            grantee: cfg.keypair.public.to_vec().into(),
            grant: b"grant".to_vec().into(),
            ..Default::default()
        },
        cfg.network,
        now(),
        &Domain::default(),
        &Signer::from_seed(&[9; 32]),
        &roster.snapshot().unwrap().credentials(&node, now()),
        node,
    )
    .unwrap();
    let mut network_share = base.clone();
    network_share.guest.as_mut().unwrap().share =
        Some(proto::decode(&signed_network_share).unwrap());
    cases.push(("network share without network identity", network_share));
    let mut knock = base.clone();
    knock.knock = true;
    cases.push(("knock", knock));
    let mut pair = base.clone();
    pair.pair_node = vec![1; 16].into();
    cases.push(("pair target", pair));
    let mut tampered = base.clone();
    tampered
        .guest
        .as_mut()
        .unwrap()
        .share
        .as_mut()
        .unwrap()
        .envelope = vec![1; 20].into();
    cases.push(("tampered token", tampered));
    for (name, hello) in cases {
        assert!(
            guest_relay::admit_guest(
                &hello,
                cfg.network,
                cfg.keypair.public,
                &binding,
                now(),
                &Domain::default()
            )
            .is_err(),
            "{name}"
        );
    }
    assert!(
        guest_relay::admit_guest(
            &base,
            cfg.network,
            Keypair::from_private([7; 32]).public,
            &binding,
            now(),
            &Domain::default()
        )
        .is_err()
    );
    assert!(
        guest_relay::admit_guest(
            &base,
            [7; 32],
            cfg.keypair.public,
            &binding,
            now(),
            &Domain::default()
        )
        .is_err()
    );
}

#[tokio::test]
async fn relay_accepts_guest_xx_and_reserves_authenticated_session() {
    use keywire::{
        guest_relay::{self, AcceptGuest, GuestSessionSlots},
        noise::{self, Handshake, NoisePattern, Pattern},
        path::Path,
    };
    let (_, cfg, guest_hello, _) = fixtures(true, 4);
    let relay_key = Keypair::from_private([5; 32]);
    let network = cfg.network;
    let guest_key = cfg.keypair.clone();
    let slots = GuestSessionSlots::default();
    let (client, server) = tokio::io::duplex(131_072);
    let client = FramedStream::new(client);
    let server = FramedStream::new(server);
    let initiate = async {
        let mut handshake = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: true,
            static_key: guest_key,
            prologue: noise::relay_prologue(&network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        let first = handshake.write_message(&[]).unwrap();
        client
            .send(&noise::first_message(Pattern::Relay, &network, &first).unwrap())
            .await
            .unwrap();
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let length = client.receive(&mut buffer).await.unwrap();
        let payload = handshake.read_message(&buffer[..length]).unwrap();
        let _: proto::v1::RelayWelcome = noise::decode_payload(&payload).unwrap();
        let hello = proto::v1::RelayHello {
            guest: Some(guest_hello),
            ..Default::default()
        };
        let payload = noise::encode_payload(&hello).unwrap();
        client
            .send(&handshake.write_message(&payload).unwrap())
            .await
            .unwrap();
        handshake.hash()
    };
    let accept = async {
        let mut first = vec![0; noise::MAX_MESSAGE + 34];
        let length = server.receive(&mut first).await.unwrap();
        guest_relay::accept_guest_first(
            &server,
            &first[..length],
            AcceptGuest {
                network,
                relay_key: &relay_key,
                domain: &Domain::default(),
                now_ms: now(),
                timeout: Duration::from_secs(2),
                slots: &slots,
            },
        )
        .await
        .unwrap()
    };
    let (hash, accepted) = tokio::join!(initiate, accept);
    assert_eq!(accepted.handshake.hash(), hash);
    assert_eq!(accepted.guest.key, cfg.keypair.public);
    assert!(accepted.guest.permits_target([1; 16]));
}

#[tokio::test]
async fn relay_guest_handshake_refuses_wrong_network_without_reply() {
    use keywire::{
        guest_relay::{self, AcceptGuest, GuestSessionSlots},
        noise::{self, Handshake, NoisePattern, Pattern},
        path::Path,
    };
    let relay_key = Keypair::from_private([5; 32]);
    let guest_key = Keypair::from_private([6; 32]);
    let mut handshake = Handshake::new(noise::Config {
        pattern: NoisePattern::Xx,
        initiator: true,
        static_key: guest_key,
        prologue: noise::relay_prologue(&[8; 32]),
        remote_static: None,
        psk: None,
        ephemeral: None,
    })
    .unwrap();
    let first = noise::first_message(
        Pattern::Relay,
        &[8; 32],
        &handshake.write_message(&[]).unwrap(),
    )
    .unwrap();
    let (client, server) = tokio::io::duplex(131_072);
    let client = FramedStream::new(client);
    let server = FramedStream::new(server);
    let slots = GuestSessionSlots::default();
    let result = guest_relay::accept_guest_first(
        &server,
        &first,
        AcceptGuest {
            network: [9; 32],
            relay_key: &relay_key,
            domain: &Domain::default(),
            now_ms: now(),
            timeout: Duration::from_secs(1),
            slots: &slots,
        },
    )
    .await;
    assert!(matches!(result, Err(guest_relay::Error::Refused)));
    let mut buffer = [0; 1024];
    assert!(
        tokio::time::timeout(Duration::from_millis(30), client.receive(&mut buffer))
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rust_relay_forwards_guests_and_members_to_registered_owner() {
    use keywire::{
        guest_relay,
        relay::server::{Config as RelayConfig, Relay},
        roster::store::{Grant, GrantKind},
    };
    use prost::Message;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (server, guest_cfg, hello, roster) = fixtures(true, 8);
    let member_key = Keypair::from_private([7; 32]);
    let mut member = Grant::new(GrantKind::Member);
    member.noise = Some(x25519_dalek::PublicKey::from(member_key.public));
    member.name = "member".into();
    member.expires_ms = (now() + 60_000) as u64;
    roster
        .grant(&Signer::from_seed(&[9; 32]), &member, now())
        .unwrap();
    let owner_key = Keypair::from_private([1; 32]);
    let owner_cfg = HandshakeConfig {
        keypair: owner_key.clone(),
        ..guest_cfg.clone()
    };
    let owner = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: owner_cfg.clone(),
        host_secret: None,
        domain: Domain::default(),
        roster: roster.clone(),
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    owner.attach_guest_server(server).unwrap();
    let mut relay_config = RelayConfig::new(Keypair::from_private([5; 32]));
    relay_config.sessions.guests = 1;
    let relay = Relay::new(relay_config).unwrap();
    let (a, b) = tokio::io::duplex(131_072);
    let (registered, accepted) = tokio::join!(
        owner.register_guest_relay_path(FramedStream::new(a)),
        relay.start(FramedStream::new(b), guest_cfg.network)
    );
    let owner_carrier = registered.unwrap();
    accepted.unwrap();
    let (a, b) = tokio::io::duplex(131_072);
    let (replacement, accepted) = tokio::join!(
        owner.register_guest_relay_path(FramedStream::new(a)),
        relay.start(FramedStream::new(b), guest_cfg.network)
    );
    let replacement = replacement.unwrap();
    accepted.unwrap();
    tokio::time::timeout(Duration::from_secs(2), owner_carrier.closed())
        .await
        .unwrap();
    let owner_carrier = replacement;
    let (a, b) = tokio::io::duplex(131_072);
    let token = hello.share.unwrap().encode_to_vec();
    let empty_hello = GuestHello::default();
    let domain = Domain::default();
    let (guest, accepted) = tokio::join!(
        guest_relay::dial_path(
            FramedStream::new(a),
            guest_relay::Dial {
                handshake: &guest_cfg,
                node: owner_key.public,
                hello: &empty_hello,
                token: &token,
                invite_key: None,
                domain: &domain,
                now_ms: now(),
                mux: mux::Config::default(),
            }
        ),
        relay.start(FramedStream::new(b), guest_cfg.network)
    );
    let guest = guest.unwrap();
    accepted.unwrap();
    let stream = guest.connection().open_stream().await.unwrap();
    let (peer, incoming) =
        tokio::time::timeout(Duration::from_secs(2), owner.accept_guest_stream())
            .await
            .unwrap()
            .unwrap();
    assert!(peer.relayed);
    stream.write(b"guest").await.unwrap();
    let mut bytes = [0; 5];
    incoming.read(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"guest");
    let member_cfg = HandshakeConfig {
        keypair: member_key,
        ..owner_cfg
    };
    let credentials = roster
        .snapshot()
        .unwrap()
        .credentials(&member_cfg.keypair.public, now());
    let (a, b) = tokio::io::duplex(131_072);
    let (member_carrier, accepted) = tokio::join!(
        guest_relay::register_owner_path(
            FramedStream::new(a),
            &member_cfg,
            &credentials,
            mux::Config::default(),
            |mut stream| {
                let _ = stream.reset(mux::CODE_REFUSED);
            }
        ),
        relay.start(FramedStream::new(b), guest_cfg.network)
    );
    let member_carrier = member_carrier.unwrap();
    accepted.unwrap();
    let mut forwarded = member_carrier
        .session()
        .open_service_stream(2)
        .await
        .unwrap();
    forwarded.write_all(&[1; 16]).await.unwrap();
    let mut status = [0];
    forwarded.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [1]);
    let refs: Vec<_> = credentials.iter().map(Vec::as_slice).collect();
    let member_conn = keywire::connection::dial(
        FramedStream::from_mux(forwarded),
        &member_cfg,
        owner_key.public,
        &refs,
        mux::Config::default(),
    )
    .await
    .unwrap();
    let outgoing = member_conn.open_stream().await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, member_cfg.keypair.public);
    assert_eq!(peer.role, keywire::roster::state::Role::Member);
    outgoing.write(b"member").await.unwrap();
    let mut bytes = [0; 6];
    incoming.read(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"member");
    relay.close();
    tokio::time::timeout(Duration::from_secs(2), owner_carrier.closed())
        .await
        .unwrap();
    owner.close();
}

fn relay_test_server(guest_limit: usize, pending: usize) -> keywire::relay::server::Relay {
    let mut config = keywire::relay::server::Config::new(Keypair::from_private([5; 32]));
    if guest_limit != 0 {
        config.sessions.guests = guest_limit;
    }
    if pending != 0 {
        config.pending_handshakes = pending;
    }
    config.handshake_timeout = Duration::from_secs(2);
    config.forward_timeout = Duration::from_millis(100);
    keywire::relay::server::Relay::new(config).unwrap()
}

async fn raw_relay_guest(
    relay: &keywire::relay::server::Relay,
    cfg: &HandshakeConfig,
    guest_hello: &GuestHello,
) -> (
    mux::Session,
    Result<mux::Session, keywire::relay::server::Error>,
) {
    use keywire::{
        noise::{self, Handshake, NoisePattern, Pattern},
        path::{NoiseTransport, Path},
    };
    let (a, b) = tokio::io::duplex(131_072);
    let client = FramedStream::new(a);
    let server = FramedStream::new(b);
    let dial = async {
        let mut hs = Handshake::new(noise::Config {
            pattern: NoisePattern::Xx,
            initiator: true,
            static_key: cfg.keypair.clone(),
            prologue: noise::relay_prologue(&cfg.network),
            remote_static: None,
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        let first = hs.write_message(&[]).unwrap();
        client
            .send(&noise::first_message(Pattern::Relay, &cfg.network, &first).unwrap())
            .await
            .unwrap();
        let mut buffer = vec![0; noise::MAX_MESSAGE];
        let n = client.receive(&mut buffer).await.unwrap();
        hs.read_message(&buffer[..n]).unwrap();
        let hello = proto::v1::RelayHello {
            guest: Some(guest_hello.clone()),
            ..Default::default()
        };
        client
            .send(
                &hs.write_message(&noise::encode_payload(&hello).unwrap())
                    .unwrap(),
            )
            .await
            .unwrap();
        let (send, receive) = hs.ciphers().unwrap();
        mux::Session::new(
            Arc::new(NoiseTransport::new(client, send.clone(), receive.clone())),
            mux::Config {
                dialer: true,
                ..Default::default()
            },
        )
        .unwrap()
    };
    tokio::join!(dial, relay.start(server, cfg.network))
}

#[tokio::test]
async fn rust_relay_refuses_wrong_targets_unavailable_nodes_and_guest_overflow() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (_, cfg, hello, _) = fixtures(true, 4);
    let relay = relay_test_server(1, 0);
    let (first, accepted) = raw_relay_guest(&relay, &cfg, &hello).await;
    accepted.unwrap();
    let mut wrong = first.open_service_stream(2).await.unwrap();
    wrong.write_all(&[99; 16]).await.unwrap();
    let mut status = [0];
    wrong.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [5]);
    let mut absent = first.open_service_stream(2).await.unwrap();
    absent.write_all(&[1; 16]).await.unwrap();
    absent.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [3]);
    for service in [0, 1, 3, 4] {
        let mut stream = first.open_service_stream(service).await.unwrap();
        let mut byte = [0];
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stream.read(&mut byte))
                .await
                .unwrap()
                .is_err()
        );
    }
    let mut stalled = first.open_service_stream(2).await.unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(1), stalled.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut stream = first.open_service_stream(2).await.unwrap();
        stream.write_all(&[1]).await.unwrap();
        held.push(stream);
    }
    let mut overflow = first.open_service_stream(2).await.unwrap();
    overflow.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [4]);
    for mut stream in held {
        let _ = stream.reset(mux::CODE_CANCEL);
    }
    let (second, refused) = raw_relay_guest(&relay, &cfg, &hello).await;
    assert!(matches!(
        refused,
        Err(keywire::relay::server::Error::Sessions(
            keywire::relay::sessions::Error::Full
        ))
    ));
    second.close();
    first.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while relay.sessions() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (third, accepted) = raw_relay_guest(&relay, &cfg, &hello).await;
    accepted.unwrap();
    third.close();
    relay.close();
}

#[tokio::test]
async fn rust_relay_bounds_pending_handshakes_and_close_interrupts_them() {
    use keywire::path::Path;
    let relay = relay_test_server(0, 1);
    let (a, b) = tokio::io::duplex(131_072);
    let _held = FramedStream::new(a);
    let copy = relay.clone();
    let pending = tokio::spawn(async move { copy.start(FramedStream::new(b), [1; 32]).await });
    tokio::task::yield_now().await;
    let (c, d) = tokio::io::duplex(131_072);
    let refused = relay.start(FramedStream::new(c), [1; 32]).await;
    assert!(matches!(refused, Err(keywire::relay::server::Error::Busy)));
    let other = FramedStream::new(d);
    let mut buffer = [0; 8];
    assert!(other.receive(&mut buffer).await.is_err());
    relay.close();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .unwrap()
            .unwrap(),
        Err(keywire::relay::server::Error::Closed)
    ));
}

#[tokio::test]
async fn rust_relay_counts_anonymous_keys_as_one_grantee() {
    use keywire::relay::{
        server::{Config, Error, Relay},
        sessions,
    };
    let (_, first_cfg, first_hello, roster) = fixtures(true, 8);
    let mut config = Config::new(Keypair::from_private([5; 32]));
    config.sessions.guests = 4;
    config.sessions.guests_per_network = 4;
    config.sessions.guests_per_grantee = 1;
    let relay = Relay::new(config).unwrap();
    let second_cfg = HandshakeConfig {
        keypair: Keypair::from_private([3; 32]),
        ..first_cfg.clone()
    };
    let node = Keypair::from_private([1; 32]).public;
    let stamp = now();
    let token = guest::sign_token(
        &TokenPayload {
            kind: 2,
            node_id: vec![1; 16].into(),
            share_id: vec![3; 16].into(),
            grantee: second_cfg.keypair.public.to_vec().into(),
            anonymous: true,
            grant: b"grant".to_vec().into(),
            ..Default::default()
        },
        first_cfg.network,
        stamp,
        &Domain::default(),
        &Signer::from_seed(&[9; 32]),
        &roster.snapshot().unwrap().credentials(&node, stamp),
        node,
    )
    .unwrap();
    let second_hello = GuestHello {
        share: Some(proto::decode(&token).unwrap()),
        ..Default::default()
    };
    let (first, accepted) = raw_relay_guest(&relay, &first_cfg, &first_hello).await;
    accepted.unwrap();
    let (second, refused) = raw_relay_guest(&relay, &second_cfg, &second_hello).await;
    assert!(matches!(
        refused,
        Err(Error::Sessions(sessions::Error::Full))
    ));
    second.close();
    first.close();
    tokio::time::timeout(Duration::from_secs(1), async {
        while relay.sessions() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (second, accepted) = raw_relay_guest(&relay, &second_cfg, &second_hello).await;
    accepted.unwrap();
    second.close();
    relay.close();
}

#[tokio::test(flavor = "multi_thread")]
async fn guest_through_rust_relay_reaches_attached_node() {
    use keywire::{
        guest_relay,
        relay::{
            http::{self, Host},
            network::{Client, ClientConfig},
            server::{Config as RelayConfig, Relay},
        },
    };
    let (_unused_server, guest_cfg, _hello, roster) = fixtures(true, 8);
    let owner_key = Keypair::from_private([1; 32]);
    let server = GuestServer::new(guest_server::Config {
        handshake: HandshakeConfig {
            keypair: owner_key.clone(),
            ..guest_cfg.clone()
        },
        roster: roster.clone(),
        domain: Domain::default(),
        authority: Arc::new(RelayRedeemer {
            roster: roster.clone(),
            network: guest_cfg.network,
            node: owner_key.public,
        }),
        guest_rosters: Some(Arc::new(guest::MemoryGuestRosterStore::new(8).unwrap())),
        anonymous_only: false,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: None,
    })
    .unwrap();
    let owner = keywire::network::Network::new(keywire::network::Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            keypair: owner_key.clone(),
            ..guest_cfg.clone()
        },
        host_secret: None,
        domain: Domain::default(),
        roster: roster.clone(),
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    owner.attach_guest_server(server).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let relay = Relay::new(RelayConfig::new(Keypair::from_private([5; 32]))).unwrap();
    let host = Host::new(relay.clone(), http::Config::default()).unwrap();
    let task = tokio::spawn(async move { host.serve(listener).await.unwrap() });
    let registration = Client::new(
        owner.clone(),
        owner_key.clone(),
        vec![url.clone()],
        ClientConfig::default(),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while registration
            .manager()
            .status()
            .first()
            .is_none_or(|state| !state.connected)
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let stamp = now();
    let guest_owner = Signer::from_seed(&[21; 32]);
    let guest_network = network_id(&guest_owner.public(), "keywire").unwrap();
    let guest_genesis = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 10) as u64,
            subject_noise_key: Keypair::from_private([22; 32]).public.to_vec().into(),
            subject_signing_key: guest_owner.public().to_vec().into(),
            name: "guest owner".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let guest_member = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 1,
            seq: (stamp - 9) as u64,
            subject_noise_key: guest_cfg.keypair.public.to_vec().into(),
            expires_ms: (stamp + 3_600_000) as u64,
            name: "guest member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let invite_key = Signer::from_seed(&[42; 32]);
    let chain = roster
        .snapshot()
        .unwrap()
        .credentials(&owner_key.public, stamp);
    for anonymous in [false, true] {
        for invite in [false, true] {
            let grantee = if anonymous {
                guest_cfg.keypair.public
            } else {
                guest_network
            };
            let token = guest::sign_token(
                &TokenPayload {
                    kind: if invite { 1 } else { 2 },
                    node_id: vec![1; 16].into(),
                    share_id: vec![3; 16].into(),
                    grantee: if invite { vec![] } else { grantee.to_vec() }.into(),
                    anonymous: !invite && anonymous,
                    expires_ms: if invite { stamp + 60_000 } else { 0 },
                    invite_key: if invite {
                        invite_key.public().to_vec()
                    } else {
                        vec![]
                    }
                    .into(),
                    grant: b"grant".to_vec().into(),
                },
                guest_cfg.network,
                stamp,
                &Domain::default(),
                &Signer::from_seed(&[9; 32]),
                &chain,
                owner_key.public,
            )
            .unwrap();
            let hello = if anonymous {
                GuestHello::default()
            } else {
                GuestHello {
                    network: guest_network.to_vec().into(),
                    records: vec![guest_member.clone().into(), guest_genesis.clone().into()],
                    ..Default::default()
                }
            };
            let guest = guest_relay::dial_endpoint(
                &url,
                guest_relay::Dial {
                    handshake: &guest_cfg,
                    node: owner_key.public,
                    hello: &hello,
                    token: &token,
                    invite_key: invite.then_some(&invite_key),
                    domain: &Domain::default(),
                    now_ms: now(),
                    mux: mux::Config::default(),
                },
            )
            .await
            .unwrap();
            assert!(guest.relayed());
            if invite {
                let share = guest
                    .accept_invite(
                        &token,
                        &invite_key,
                        b"data",
                        &[],
                        now(),
                        Duration::from_secs(3),
                    )
                    .await
                    .unwrap();
                let verified =
                    guest::verify_token(&share, guest_cfg.network, now(), &Domain::default())
                        .unwrap();
                assert_eq!(verified.payload.grantee.as_ref(), &grantee);
                assert_eq!(verified.payload.anonymous, anonymous);
            } else {
                let outgoing = guest.connection().open_stream().await.unwrap();
                let (peer, incoming) =
                    tokio::time::timeout(Duration::from_secs(3), owner.accept_guest_stream())
                        .await
                        .unwrap()
                        .unwrap();
                assert!(peer.relayed && peer.forwarded);
                assert_eq!(peer.grantee.id, grantee);
                assert_eq!(peer.grantee.anonymous, anonymous);
                outgoing.write(b"guest").await.unwrap();
                let mut payload = [0; 5];
                assert_eq!(incoming.read(&mut payload).await.unwrap(), 5);
                assert_eq!(&payload, b"guest");
            }
            guest.connection().close();
        }
    }
    registration.close();
    owner.close();
    relay.close();
    task.await.unwrap();
}

#[tokio::test]
async fn lost_guest_roster_file_refuses_revoked_and_unrevoked_guests() {
    use keywire::{guest::GuestRosterStore, nodekit::store::GuestRosterDir};
    let stamp = now();
    let owner = Signer::from_seed(&[9; 32]);
    let serving = network_id(&owner.public(), "keywire").unwrap();
    let server_key = Keypair::from_private([1; 32]);
    let serving_genesis = record::sign(
        &owner,
        &serving,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: server_key.public.to_vec().into(),
            subject_signing_key: owner.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (serving_roster, _) =
        Roster::open(serving, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
    serving_roster
        .apply(std::slice::from_ref(&serving_genesis), stamp)
        .unwrap();
    let guest_owner = Signer::from_seed(&[21; 32]);
    let guest_network = network_id(&guest_owner.public(), "keywire").unwrap();
    let revoked_key = Keypair::from_private([2; 32]);
    let allowed_key = Keypair::from_private([3; 32]);
    let guest_genesis = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 3,
            seq: (stamp - 10) as u64,
            subject_noise_key: Keypair::from_private([22; 32]).public.to_vec().into(),
            subject_signing_key: guest_owner.public().to_vec().into(),
            name: "guest owner".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = |key: &Keypair, seq| {
        record::sign(
            &guest_owner,
            &guest_network,
            &RecordPayload {
                kind: 1,
                seq,
                subject_noise_key: key.public.to_vec().into(),
                name: "member".into(),
                expires_ms: (stamp + 3_600_000) as u64,
                ..Default::default()
            },
            "keywire",
        )
        .unwrap()
    };
    let revoked_member = member(&revoked_key, (stamp - 9) as u64);
    let allowed_member = member(&allowed_key, (stamp - 8) as u64);
    let revoke = record::sign(
        &guest_owner,
        &guest_network,
        &RecordPayload {
            kind: 2,
            seq: (stamp - 7) as u64,
            subject_noise_key: revoked_key.public.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let token = guest::sign_token(
        &TokenPayload {
            kind: 2,
            node_id: vec![1; 16].into(),
            share_id: vec![3; 16].into(),
            grantee: guest_network.to_vec().into(),
            grant: b"grant".to_vec().into(),
            ..Default::default()
        },
        serving,
        stamp,
        &Domain::default(),
        &owner,
        &[serving_genesis],
        server_key.public,
    )
    .unwrap();
    let make_hello = |record: Vec<u8>| GuestHello {
        network: guest_network.to_vec().into(),
        records: vec![guest_genesis.clone().into(), record.into()],
        share: Some(proto::decode(&token).unwrap()),
        features: 0,
    };
    let handshake = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network: serving,
        keypair,
        features: 0,
        timeout: Duration::from_secs(3),
        loopback: None,
    };
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).unwrap();
    let dir = std::env::temp_dir().join(format!("keywire-guest-roster-{}", hex::encode(random)));
    std::fs::create_dir(&dir).unwrap();
    let store = Arc::new(GuestRosterDir::new(&dir));
    let server = GuestServer::new(guest_server::Config {
        handshake: handshake(server_key),
        roster: Arc::new(serving_roster),
        domain: Domain::default(),
        authority: Arc::new(AuthorityImpl { honors: true }),
        guest_rosters: Some(store.clone()),
        anonymous_only: false,
        limits: Limits::default(),
        compression: keywire::compress::negotiation::Mode::Auto,
        invite_timeout: Duration::ZERO,
        revocation_timeout: Duration::ZERO,
        on_roster_error: None,
    })
    .unwrap();
    let allowed_cfg = handshake(allowed_key);
    let revoked_cfg = handshake(revoked_key);
    let allowed_hello = make_hello(allowed_member);
    let revoked_hello = make_hello(revoked_member);
    let (allowed, accepted) = connect(&server, &allowed_cfg, &allowed_hello).await;
    let allowed = allowed.unwrap();
    let (_, accepted) = accepted.unwrap();
    keywire::guest_revocation_runtime::push(
        allowed.connection().session(),
        &[guest_genesis.clone(), revoke],
        Duration::from_secs(2),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if !store.load(guest_network).unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (_, denied) = connect(&server, &revoked_cfg, &revoked_hello).await;
    assert!(denied.is_err());
    allowed.connection().close();
    tokio::time::timeout(Duration::from_secs(2), accepted.closed())
        .await
        .unwrap();
    std::fs::remove_file(dir.join(format!("{}.json", hex::encode(guest_network)))).unwrap();
    let (_, denied_revoked) = connect(&server, &revoked_cfg, &revoked_hello).await;
    assert!(denied_revoked.is_err());
    let (_, denied_allowed) = connect(&server, &allowed_cfg, &allowed_hello).await;
    assert!(denied_allowed.is_err());
    server.close();
    std::fs::remove_dir_all(dir).unwrap();
}
