use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits,
    network::{Config, Error, Network},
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

#[test]
fn shared_dial_errors_preserve_every_network_error_in_the_source_chain() {
    use std::error::Error as _;

    let error = Error::Shared(Arc::new(Error::UnreachableCause(Box::new(
        Error::Forward {
            target: "peer".into(),
            source: Box::new(Error::Busy),
        },
    ))));
    let unreachable = error.source().unwrap();
    let shared = unreachable.downcast_ref::<Arc<Error>>().unwrap();
    assert!(matches!(shared.as_ref(), Error::UnreachableCause(_)));
    let forwarding = unreachable.source().unwrap();
    assert!(matches!(
        forwarding.downcast_ref::<Box<Error>>().map(Box::as_ref),
        Some(Error::Forward { target, .. }) if target == "peer"
    ));
    let busy = forwarding.source().unwrap();
    assert!(matches!(
        busy.downcast_ref::<Box<Error>>().map(Box::as_ref),
        Some(Error::Busy)
    ));
    assert_eq!(
        error.to_string(),
        "peer unreachable: forwarding to peer: too many pending handshakes"
    );

    let direct = Error::Shared(Arc::new(Error::Unreachable));
    assert!(matches!(
        direct
            .source()
            .and_then(|cause| cause.downcast_ref::<Arc<Error>>())
            .map(Arc::as_ref),
        Some(Error::Unreachable)
    ));
}

struct DroppablePath {
    inner: FramedStream<tokio::io::DuplexStream>,
    drop_sends: Arc<std::sync::atomic::AtomicBool>,
}

struct GatedHandshakeReply {
    inner: FramedStream<tokio::io::DuplexStream>,
    first: std::sync::atomic::AtomicBool,
    sent: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}
impl keywire::path::Path for GatedHandshakeReply {
    async fn send(&self, message: &[u8]) -> std::io::Result<()> {
        self.inner.send(message).await?;
        if !self.first.swap(true, std::sync::atomic::Ordering::AcqRel) {
            self.sent.notify_one();
            self.release.notified().await;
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

struct CloseObservedPath {
    inner: FramedStream<tokio::io::DuplexStream>,
    closed: Arc<std::sync::atomic::AtomicBool>,
}
impl keywire::path::Path for CloseObservedPath {
    async fn send(&self, message: &[u8]) -> std::io::Result<()> {
        self.inner.send(message).await
    }
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.receive(buffer).await
    }
    async fn close(&self) -> std::io::Result<()> {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        self.inner.close().await
    }
}

fn observed_path() -> (CloseObservedPath, Arc<std::sync::atomic::AtomicBool>) {
    let (local, _remote) = tokio::io::duplex(1024);
    let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    (
        CloseObservedPath {
            inner: FramedStream::new(local),
            closed: closed.clone(),
        },
        closed,
    )
}

#[tokio::test]
async fn rejected_paths_are_closed_before_handshake() {
    use std::sync::atomic::Ordering;
    let (a, b, _, _, _, ak, _) = fixtures();
    let (path, closed) = observed_path();
    assert!(matches!(a.dial_path(path, ak).await, Err(Error::SelfPeer)));
    assert!(closed.load(Ordering::SeqCst));
    let (path, closed) = observed_path();
    assert!(a.dial_path(path, [99; 32]).await.is_err());
    assert!(closed.load(Ordering::SeqCst));
    let mut permits = Vec::with_capacity(64);
    for _ in 0..64 {
        permits.push(a.try_accept().unwrap());
    }
    let (path, closed) = observed_path();
    assert!(matches!(a.accept_path(path).await, Err(Error::Busy)));
    assert!(closed.load(Ordering::SeqCst));
    let retained = permits.pop().unwrap();
    drop(permits);
    a.close();
    let (path, closed) = observed_path();
    assert!(matches!(
        retained.accept_path(path).await,
        Err(Error::Closed)
    ));
    assert!(closed.load(Ordering::SeqCst));
    let (path, closed) = observed_path();
    assert!(matches!(a.accept_path(path).await, Err(Error::Closed)));
    assert!(closed.load(Ordering::SeqCst));
    let (path, closed) = observed_path();
    assert!(matches!(
        a.dial_path(path, [99; 32]).await,
        Err(Error::Closed)
    ));
    assert!(closed.load(Ordering::SeqCst));
    b.close();
}

#[tokio::test]
async fn invalid_carried_origins_close_paths_and_release_accept_permits() {
    use keywire::{
        connection,
        network::PathKind,
        noise::{self, Pattern},
        path::Path,
    };
    use std::sync::atomic::Ordering;

    let (network, other, _, _, network_id, _, _) = fixtures();
    let (left, right) = tokio::io::duplex(1024);
    let sender = FramedStream::new(left);
    let receiver = FramedStream::new(right);
    sender
        .send(&noise::first_message(Pattern::Ik, &network_id, &[]).unwrap())
        .await
        .unwrap();
    let first = connection::read_first(&receiver, Duration::from_secs(1))
        .await
        .unwrap();
    for (kind, via) in [
        (PathKind::Direct, "ws://relay.example/"),
        (PathKind::Forwarded, ""),
        (PathKind::Relayed, "https://relay.example/"),
    ] {
        let (path, closed) = observed_path();
        assert!(matches!(
            network
                .try_accept()
                .unwrap()
                .accept_carried(path, kind, via)
                .await,
            Err(Error::Configuration)
        ));
        assert!(closed.load(Ordering::SeqCst));
        let (path, closed) = observed_path();
        assert!(matches!(
            network
                .try_accept()
                .unwrap()
                .accept_first_carried(path, &first, kind, via)
                .await,
            Err(Error::Configuration)
        ));
        assert!(closed.load(Ordering::SeqCst));
    }
    let permits: Vec<_> = (0..64).map(|_| network.try_accept().unwrap()).collect();
    assert!(matches!(network.try_accept(), Err(Error::Busy)));
    drop(permits);
    network.close();
    other.close();
}

#[tokio::test]
async fn closing_network_explicitly_closes_pending_outgoing_paths() {
    use keywire::{network::PathKind, path::Path};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct StalledPath {
        started: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }
    impl Path for StalledPath {
        async fn send(&self, _: &[u8]) -> std::io::Result<()> {
            self.started.notify_one();
            std::future::pending().await
        }
        async fn receive(&self, _: &mut [u8]) -> std::io::Result<usize> {
            std::future::pending().await
        }
        async fn close(&self) -> std::io::Result<()> {
            self.closed.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    for carried in [false, true] {
        let (network, other, _, _, _, _, peer) = fixtures();
        let started = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let path = StalledPath {
            started: started.clone(),
            closed: closed.clone(),
        };
        let task_network = network.clone();
        let task = tokio::spawn(async move {
            if carried {
                task_network
                    .dial_carried_path(path, peer, PathKind::Relayed, "wss://relay.example/")
                    .await
            } else {
                task_network.dial_path(path, peer).await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        network.close();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap(),
            Err(Error::Closed)
        ));
        assert!(closed.load(Ordering::SeqCst));
        other.close();
    }

    // After the first message has been dispatched, the responder can also be
    // cancelled while sending its reply. Exercise both closure and timeout.
    for close_network in [true, false] {
        use keywire::noise::{self, Handshake, NoisePattern, Pattern};

        let limits = Limits {
            handshake_timeout: Duration::from_millis(400),
            ..Limits::default()
        };
        let (network, other, _, _, network_id, owner, _) =
            fixtures_with_limits(vec![], vec![], true, true, limits);
        let mut handshake = Handshake::new(noise::Config {
            pattern: NoisePattern::Ik,
            initiator: true,
            static_key: Keypair::from_private([2; 32]),
            prologue: noise::prologue(Pattern::Ik, &network_id, "example.test").unwrap(),
            remote_static: Some(owner),
            psk: None,
            ephemeral: None,
        })
        .unwrap();
        let wire = noise::first_message(
            Pattern::Ik,
            &network_id,
            &handshake.write_message(&[]).unwrap(),
        )
        .unwrap();
        let (left, right) = tokio::io::duplex(1024);
        let sender = FramedStream::new(left);
        let receiver = FramedStream::new(right);
        sender.send(&wire).await.unwrap();
        let first = keywire::connection::read_first(&receiver, Duration::from_secs(1))
            .await
            .unwrap();
        let started = Arc::new(Notify::new());
        let closed = Arc::new(AtomicBool::new(false));
        let path = StalledPath {
            started: started.clone(),
            closed: closed.clone(),
        };
        let permit = network.try_accept().unwrap();
        let task = tokio::spawn(async move { permit.accept_first(path, &first).await });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        if close_network {
            network.close();
        }
        let result = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        if close_network {
            assert!(matches!(result, Err(Error::Closed)));
        } else {
            assert!(matches!(
                result,
                Err(Error::Handshake(keywire::connection::Error::Timeout))
            ));
        }
        assert!(closed.load(Ordering::SeqCst));
        network.close();
        other.close();
    }
}
impl keywire::path::Path for DroppablePath {
    async fn send(&self, message: &[u8]) -> std::io::Result<()> {
        while self.drop_sends.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.inner.send(message).await
    }
    async fn receive(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.inner.receive(buffer).await
    }
    async fn close(&self) -> std::io::Result<()> {
        self.inner.close().await
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}
type Fixtures = (
    Network,
    Network,
    Arc<Roster>,
    Signer,
    [u8; 32],
    [u8; 32],
    [u8; 32],
);
fn fixtures() -> Fixtures {
    fixtures_with_extensions(vec![], vec![])
}

#[tokio::test]
async fn closed_connection_streams_are_not_accepted_before_cleanup_runs() {
    let (a, b, _, _, _, _, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let dialed = dialed.unwrap();
    let accepted = accepted.unwrap();
    let stream = dialed.open_stream().await.unwrap();
    stream.write(b"queued").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    accepted.close();
    // The close is synchronous, but the task that removes its queued streams
    // has not been polled yet on this current-thread runtime.
    assert!(
        tokio::time::timeout(Duration::from_millis(30), b.accept_stream())
            .await
            .is_err()
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn evicting_an_old_connection_discards_its_queued_streams() {
    let (a, b, _, _, _, _, bk) = fixtures_with_peer_limit(vec![], vec![], true, true, 1);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let dialed = dialed.unwrap();
    let accepted = accepted.unwrap();
    let old = dialed.open_stream().await.unwrap();
    old.write(b"old").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, replacement) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let dialed = dialed.unwrap();
    replacement.unwrap();
    assert!(accepted.error().is_some());
    let fresh = dialed.open_stream().await.unwrap();
    fresh.write(b"new").await.unwrap();
    let (_, incoming) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut bytes = [0; 3];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 3);
    assert_eq!(&bytes, b"new");
    a.close();
    b.close();
}

#[tokio::test]
async fn streams_from_different_peers_are_accepted_in_turn() {
    let (owner, member, roster, signer, network_id, owner_key, member_key) = fixtures();
    let other_keypair = Keypair::from_private([3; 32]);
    let other_key = other_keypair.public;
    let other_signer = Signer::from_seed(&[33; 32]);
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 3,
            seq: (now() + 10) as u64,
            subject_noise_key: other_key.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![3; 16].into(),
            name: "other owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 10).unwrap();
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: other_keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (first, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let first = first.unwrap();
    incoming.unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (second, incoming) = tokio::join!(
        other.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let second = second.unwrap();
    incoming.unwrap();
    let one = first.open_stream().await.unwrap();
    one.write(b"1").await.unwrap();
    let two = first.open_stream().await.unwrap();
    two.write(b"2").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let three = second.open_stream().await.unwrap();
    three.write(b"3").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    for (key, byte) in [(member_key, b'1'), (other_key, b'3'), (member_key, b'2')] {
        let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.key, key);
        let mut data = [0];
        assert_eq!(incoming.read(&mut data).await.unwrap(), 1);
        assert_eq!(data[0], byte);
    }
    for (target, key) in [(&member, member_key), (&other, other_key)] {
        let outgoing = owner.open_stream(key, false).await.unwrap();
        outgoing.write(b"hi").await.unwrap();
        let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), target.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.key, owner_key);
        let mut data = [0; 2];
        assert_eq!(incoming.read(&mut data).await.unwrap(), 2);
        assert_eq!(&data, b"hi");
    }
    owner.close();
    member.close();
    other.close();
}

#[tokio::test]
async fn connected_peers_are_sorted_by_key_not_connection_order() {
    let (owner, member, roster, signer, network_id, owner_key, member_key) = fixtures();
    let other_keypair = Keypair::from_private([3; 32]);
    let other_key = other_keypair.public;
    let other_signer = Signer::from_seed(&[33; 32]);
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 3,
            seq: (now() + 10) as u64,
            subject_noise_key: other_key.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![3; 16].into(),
            name: "other owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 10).unwrap();
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: other_keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let mut devices = [(member_key, &member), (other_key, &other)];
    devices.sort_by_key(|item| std::cmp::Reverse(item.0));
    let mut connections = Vec::new();
    for (_, device) in devices {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            device.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right)),
        );
        connections.push((dialed.unwrap(), accepted.unwrap()));
    }
    let expected = if member_key < other_key {
        [member_key, other_key]
    } else {
        [other_key, member_key]
    };
    let actual: Vec<_> = owner.peers().iter().map(|peer| peer.peer.key).collect();
    assert_eq!(actual, expected);
    assert!(expected.iter().all(|key| owner.connected(*key)));
    drop(connections);
    owner.close();
    member.close();
    other.close();
}

#[tokio::test]
async fn connections_from_independent_devices_with_one_key_are_retained() {
    let (owner, first, _, _, network, owner_key, member_key) = fixtures();
    let second = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([2; 32]),
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: first.roster().clone(),
        host_secret: None,
        domain: Default::default(),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let mut incoming = Vec::new();
    let mut outgoing = Vec::new();
    for device in [&first, &second] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            device.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right)),
        );
        outgoing.push(dialed.unwrap());
        incoming.push(accepted.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    for conn in &incoming {
        assert!(conn.error().is_none());
        assert!(!conn.session().going_away());
    }
    for conn in &outgoing {
        let stream = conn.open_stream().await.unwrap();
        stream.write(b"ok").await.unwrap();
        let (peer, received) = owner.accept_stream().await.unwrap();
        assert_eq!(peer.key, member_key);
        assert_eq!(received.read(&mut [0; 2]).await.unwrap(), 2);
    }
    owner.close();
    first.close();
    second.close();
}

#[tokio::test]
async fn peer_connection_limit_closes_the_oldest_before_ranking() {
    let (owner, first, _, _, network, owner_key, member_key) =
        fixtures_with_peer_limit(vec![], vec![], true, true, 2);
    let make_member = || {
        Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network,
                keypair: Keypair::from_private([2; 32]),
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: first.roster().clone(),
            host_secret: None,
            domain: Default::default(),
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap()
    };
    let second = make_member();
    let third = make_member();
    let mut inbound = Vec::new();
    let mut outbound = Vec::new();
    for member in [&first, &second, &third] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            member.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right)),
        );
        outbound.push(dialed.unwrap());
        inbound.push(accepted.unwrap());
    }
    assert!(inbound[0].error().is_some());
    for connection in &inbound[1..] {
        assert!(connection.error().is_none());
        assert!(!connection.session().going_away());
    }
    for connection in &outbound[1..] {
        let stream = connection.open_stream().await.unwrap();
        stream.write(b"ok").await.unwrap();
        let (peer, received) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.key, member_key);
        assert_eq!(received.read(&mut [0; 2]).await.unwrap(), 2);
    }
    owner.close();
    first.close();
    second.close();
    third.close();
}

#[tokio::test]
async fn forwarded_streams_are_authenticated_and_ranked_by_path_class() {
    for _ in 0..32 {
        if exercise_forwarded_streams_and_retirement().await {
            return;
        }
    }
    panic!("could not obtain a suitable handshake rank");
}

async fn exercise_forwarded_streams_and_retirement() -> bool {
    use keywire::{
        connection, mux,
        network::{ForwardVia, PathKind},
    };
    let (owner, member, roster, _, network_id, owner_key, member_key) = fixtures();
    let config = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network: network_id,
        keypair,
        features: 0,
        timeout: Duration::from_secs(10),
        loopback: None,
    };
    let member_config = config(Keypair::from_private([2; 32]));
    let owner_config = config(Keypair::from_private([1; 32]));
    let mut snapshot = roster.snapshot().unwrap();
    let mut admission = connection::RosterAdmission {
        roster: &mut snapshot,
        now_ms: now(),
    };
    let (left, right) = tokio::io::duplex(131_080);
    let (outer, remote_outer) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &member_config,
            owner_key,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &owner_config,
            &mut admission,
            mux::Config::default()
        )
    );
    let (outer, remote_outer) = (outer.unwrap(), remote_outer.unwrap());
    async fn pair(a: &connection::Conn, b: &connection::Conn) -> (mux::Stream, mux::Stream) {
        let (left, right) = tokio::join!(
            a.session().open_encoded_stream(0, mux::ENCODING_NONE),
            b.session().accept_stream()
        );
        (left.unwrap(), right.unwrap())
    }
    let relay = "wss://relay.example/";
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    let (relayed, remote_relayed) = tokio::join!(
        member.dial_forwarded_stream(wire, owner_key, ForwardVia::Relay(relay.into())),
        owner.accept_forwarded_stream(remote_wire, ForwardVia::Relay(relay.into()))
    );
    let (relayed, remote_relayed) = (relayed.unwrap(), remote_relayed.unwrap());
    assert!(relayed.peer().unwrap().forwarded && relayed.peer().unwrap().relayed);
    assert!(remote_relayed.peer().unwrap().forwarded && remote_relayed.peer().unwrap().relayed);
    assert_eq!(relayed.via(), relay);
    assert_eq!(member.path(owner_key).unwrap().kind, PathKind::Relayed);
    assert_eq!(member.peers()[0].path.via, relay);
    let held_relay = relayed.open_stream().await.unwrap();
    held_relay.write(b"relay").await.unwrap();
    let (_, incoming_relay) = owner.accept_stream().await.unwrap();
    let mut data = [0; 5];
    assert_eq!(incoming_relay.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"relay");

    let via = [9; 32];
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    let (forwarded, remote_forwarded) = tokio::join!(
        member.dial_forwarded_stream(wire, owner_key, ForwardVia::Node(via)),
        owner.accept_forwarded_stream(remote_wire, ForwardVia::Node(via))
    );
    let (forwarded, remote_forwarded) = (forwarded.unwrap(), remote_forwarded.unwrap());
    assert!(forwarded.peer().unwrap().forwarded && !forwarded.peer().unwrap().relayed);
    assert_eq!(forwarded.via(), "09".repeat(32));
    assert_eq!(remote_forwarded.peer_key(), member_key);
    assert_eq!(member.path(owner_key).unwrap().kind, PathKind::Forwarded);
    let held_forward = forwarded.open_stream().await.unwrap();
    held_forward.write(b"node").await.unwrap();
    let (_, incoming_forward) = owner.accept_stream().await.unwrap();
    let mut data = [0; 4];
    assert_eq!(incoming_forward.read(&mut data).await.unwrap(), 4);
    assert_eq!(&data, b"node");

    let (left, right) = tokio::io::duplex(131_080);
    let (direct, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let direct = direct.unwrap();
    incoming.unwrap();
    // Leave ample rank space for the incoming path tested below.
    if direct.handshake_hash()[0] >= 128 {
        owner.close();
        member.close();
        outer.close();
        remote_outer.close();
        return false;
    }
    assert_eq!(member.path(owner_key).unwrap().kind, PathKind::Direct);
    assert_eq!(member.peers()[0].path.kind, PathKind::Direct);
    assert_eq!(direct.via(), "");
    tokio::time::timeout(Duration::from_secs(3), async {
        while !relayed.session().going_away() || !forwarded.session().going_away() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(relayed.error().is_none() && forwarded.error().is_none());

    // A better incoming connection belongs to the other side. With two busy
    // paths already draining, it must not make this side's busy direct path
    // drain as well.
    let held_direct = direct.open_stream().await.unwrap();
    held_direct.write(b"direct").await.unwrap();
    let (_, incoming_direct) = owner.accept_stream().await.unwrap();
    assert_eq!(incoming_direct.read(&mut [0; 6]).await.unwrap(), 6);
    let mut better = None;
    for _ in 0..64 {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            owner.dial_path(FramedStream::new(left), member_key),
            member.accept_path(FramedStream::new(right))
        );
        let dialed = dialed.unwrap();
        let accepted = accepted.unwrap();
        if accepted.handshake_hash() > direct.handshake_hash() {
            better = Some((dialed, accepted));
            break;
        }
        dialed.close();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (better_remote, better_incoming) = better.expect("a higher-ranked incoming connection");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(better_incoming.error().is_none());
    assert!(!direct.session().going_away());
    assert!(relayed.error().is_none() && forwarded.error().is_none());
    better_remote.close();
    let mut rejected_better = false;
    for _ in 0..64 {
        let (left, right) = tokio::io::duplex(131_080);
        let mut snapshot = roster.snapshot().unwrap();
        let mut admission = connection::RosterAdmission {
            roster: &mut snapshot,
            now_ms: now(),
        };
        let (dialed, accepted) = tokio::join!(
            member.dial_path(FramedStream::new(left), owner_key),
            connection::accept(
                FramedStream::new(right),
                &owner_config,
                &mut admission,
                mux::Config::default()
            )
        );
        let (Ok(dialed), Ok(accepted)) = (dialed, accepted) else {
            continue;
        };
        if dialed.handshake_hash() > direct.handshake_hash() {
            tokio::time::timeout(Duration::from_secs(3), dialed.closed())
                .await
                .unwrap();
            assert!(!direct.session().going_away());
            assert!(relayed.error().is_none() && forwarded.error().is_none());
            accepted.close();
            rejected_better = true;
            break;
        }
        dialed.close();
        accepted.close();
    }
    assert!(
        rejected_better,
        "no higher-ranked outgoing connection was observed"
    );
    held_forward.reset(mux::CODE_CANCEL).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while forwarded.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    held_relay.write(b"still open").await.unwrap();
    let mut continued = [0; 10];
    assert_eq!(incoming_relay.read(&mut continued).await.unwrap(), 10);
    assert_eq!(&continued, b"still open");
    held_relay.reset(mux::CODE_CANCEL).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while relayed.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    assert!(matches!(
        member
            .dial_forwarded_stream(wire, owner_key, ForwardVia::Relay("http://invalid/".into()))
            .await,
        Err(Error::Configuration)
    ));
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(remote_wire.failed());
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    assert!(matches!(
        member
            .dial_forwarded_stream(wire, member_key, ForwardVia::Node(via))
            .await,
        Err(Error::SelfPeer)
    ));
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(remote_wire.failed());
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    drop(member.dial_forwarded_stream(wire, owner_key, ForwardVia::Node(via)));
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(remote_wire.failed());
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    drop(owner.accept_forwarded_stream(wire, ForwardVia::Node(via)));
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(remote_wire.failed());
    let permits: Vec<_> = (0..64).map(|_| owner.try_accept().unwrap()).collect();
    let (wire, remote_wire) = pair(&outer, &remote_outer).await;
    assert!(matches!(
        owner
            .accept_forwarded_stream(wire, ForwardVia::Node(via))
            .await,
        Err(Error::Busy)
    ));
    tokio::time::timeout(Duration::from_secs(2), remote_wire.ended())
        .await
        .unwrap();
    assert!(remote_wire.failed());
    drop(permits);
    drop((held_relay, held_forward, incoming_relay, incoming_forward));
    owner.close();
    member.close();
    outer.close();
    remote_outer.close();
    true
}

#[tokio::test]
async fn owner_forward_requests_report_status_reset_and_connect_automatically() {
    use keywire::network::{ForwardVia, PathKind};
    use std::sync::atomic::{AtomicU8, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (owner, member, owner_roster, signer, network_id, owner_key, member_key) = fixtures();
    let carrier_keypair = Keypair::from_private([72; 32]);
    let carrier_key = carrier_keypair.public;
    let carrier_signer = Signer::from_seed(&[71; 32]);
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            name: "carrier".into(),
            subject_noise_key: carrier_key.to_vec().into(),
            subject_signing_key: carrier_signer.public().to_vec().into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster
        .apply(std::slice::from_ref(&grant), now() + 2)
        .unwrap();
    member.roster().apply(&[grant], now() + 2).unwrap();
    let carrier_network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: carrier_keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: owner_roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, served) = tokio::join!(
        member.dial_path(FramedStream::new(left), carrier_key),
        carrier_network.accept_path(FramedStream::new(right))
    );
    let (carrier, served) = (carrier.unwrap(), served.unwrap());
    let status = Arc::new(AtomicU8::new(2));
    let (observed, mut streams) = tokio::sync::mpsc::channel(8);
    served
        .session()
        .register_service(2, {
            let owner = owner.clone();
            let status = status.clone();
            move |mut stream| {
                let status = status.load(Ordering::SeqCst);
                let observed = observed.clone();
                let owner = owner.clone();
                tokio::spawn(async move {
                    let mut requested = [0; 32];
                    stream.read_exact(&mut requested).await.unwrap();
                    assert_eq!(requested, owner_key);
                    observed.send(stream.clone()).await.unwrap();
                    if status == 1 {
                        stream.write_all(&[status]).await.unwrap();
                        let _ = owner
                            .accept_forwarded_stream(stream, ForwardVia::Node(carrier_key))
                            .await;
                    } else if status == 254 {
                        stream.write_all(&[1]).await.unwrap();
                        stream.ended().await;
                    } else if status != 255 {
                        stream.reply_and_close(status).unwrap();
                    } else {
                        stream.ended().await;
                    }
                });
            }
        })
        .unwrap();
    for value in [2, 3, 4, 5, 0, 6] {
        status.store(value, Ordering::SeqCst);
        let result = member.dial_via_node(&carrier, owner_key).await;
        let Err(Error::Forward { target, source }) = result else {
            panic!("expected forward refusal")
        };
        assert_eq!(
            target,
            owner_key
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        assert!(matches!(
            (value, *source),
            (2, Error::NotAdmitted)
                | (3, Error::Unreachable)
                | (4, Error::Busy)
                | (5, Error::Refused)
                | (0, Error::UnknownForwardStatus(0))
                | (6, Error::UnknownForwardStatus(6))
        ));
        let stream = streams.recv().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), stream.ended())
            .await
            .unwrap();
        assert!(stream.failed());
    }
    status.store(255, Ordering::SeqCst);
    let waiting = {
        let member = member.clone();
        let carrier = carrier.clone();
        tokio::spawn(async move { member.dial_via_node(&carrier, owner_key).await })
    };
    let mut waiting_stream = streams.recv().await.unwrap();
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), waiting_stream.ended())
        .await
        .unwrap();
    let error = waiting_stream.read_u8().await.unwrap_err();
    assert!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>())
            .is_some_and(|reset| reset.remote)
    );
    status.store(254, Ordering::SeqCst);
    let waiting = {
        let member = member.clone();
        let carrier = carrier.clone();
        tokio::spawn(async move { member.dial_via_node(&carrier, owner_key).await })
    };
    let mut waiting_stream = streams.recv().await.unwrap();
    let mut header = [0; 4];
    tokio::time::timeout(
        Duration::from_secs(2),
        waiting_stream.read_exact(&mut header),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(u32::from_be_bytes(header) > 0);
    waiting.abort();
    assert!(waiting.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), waiting_stream.ended())
        .await
        .unwrap();
    let error = waiting_stream.read_u8().await.unwrap_err();
    assert!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>())
            .is_some_and(|reset| reset.remote)
    );
    let endpoint = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 4) as u64,
            name: "owner".into(),
            endpoints: vec!["ws://127.0.0.1:1/".into()],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[endpoint], now() + 4).unwrap();
    status.store(3, Ordering::SeqCst);
    let failure = member.node([1; 16]).connect().await.unwrap_err();
    let cause = std::error::Error::source(&failure).unwrap();
    assert!(matches!(
        cause.downcast_ref::<Arc<Error>>().map(Arc::as_ref),
        Some(Error::UnreachableCause(_))
    ));
    assert!(matches!(
        failure,
        Error::Shared(ref shared)
            if matches!(shared.as_ref(), Error::UnreachableCause(cause)
                if matches!(cause.as_ref(), Error::Forward { target, source }
                    if target == &owner_key.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
                        && matches!(source.as_ref(), Error::Unreachable)))
    ));
    let refused = streams.recv().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), refused.ended())
        .await
        .unwrap();
    status.store(1, Ordering::SeqCst);
    // A direct connection failure starts the indirect attempt immediately,
    // without waiting for the normal 1.5-second head start.
    let connected =
        tokio::time::timeout(Duration::from_millis(1200), member.node([1; 16]).connect())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(connected.peer_key(), owner_key);
    assert_eq!(member.path(owner_key).unwrap().kind, PathKind::Forwarded);
    assert_eq!(
        connected.via(),
        carrier_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let _ = streams.recv().await.unwrap();
    let out = connected.open_stream().await.unwrap();
    out.write(b"hello").await.unwrap();
    let (_, incoming) = owner.accept_stream().await.unwrap();
    let mut bytes = [0; 5];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 5);
    assert_eq!(&bytes, b"hello");
    connected.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while owner.connected(member_key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let (left, right) = tokio::io::duplex(131_080);
    let (owner_carrier, carrier_owner) = tokio::join!(
        owner.dial_path(FramedStream::new(left), carrier_key),
        carrier_network.accept_path(FramedStream::new(right))
    );
    owner_carrier.unwrap();
    let carrier_owner = carrier_owner.unwrap();
    let other_keypair = Keypair::from_private([73; 32]);
    let other_key = other_keypair.public;
    let other_signer = Signer::from_seed(&[74; 32]);
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 3,
            seq: (now() + 3) as u64,
            name: "second carrier".into(),
            subject_noise_key: other_key.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![3; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner.roster().apply(&[grant], now() + 3).unwrap();
    let other_network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: other_keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: owner.roster().clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (other_carrier, other_served) = tokio::join!(
        owner.dial_path(FramedStream::new(left), other_key),
        other_network.accept_path(FramedStream::new(right))
    );
    other_carrier.unwrap();
    let other_served = other_served.unwrap();
    let (entered, _) = tokio::sync::watch::channel(false);
    let (slow_streams, mut slow_rx) = tokio::sync::mpsc::channel(1);
    other_served
        .session()
        .register_service(2, {
            let entered = entered.clone();
            move |mut stream| {
                let entered = entered.clone();
                let slow_streams = slow_streams.clone();
                tokio::spawn(async move {
                    let mut requested = [0; 32];
                    stream.read_exact(&mut requested).await.unwrap();
                    assert_eq!(requested, member_key);
                    slow_streams.send(stream.clone()).await.unwrap();
                    entered.send_replace(true);
                    stream.ended().await;
                });
            }
        })
        .unwrap();
    carrier_owner
        .session()
        .register_service(2, {
            let member = member.clone();
            let entered = entered.clone();
            move |mut stream| {
                let member = member.clone();
                let mut entered = entered.subscribe();
                tokio::spawn(async move {
                    let mut requested = [0; 32];
                    stream.read_exact(&mut requested).await.unwrap();
                    assert_eq!(requested, member_key);
                    while !*entered.borrow_and_update() {
                        entered.changed().await.unwrap();
                    }
                    stream.write_all(&[1]).await.unwrap();
                    let _ = member
                        .accept_forwarded_stream(stream, ForwardVia::Node(carrier_key))
                        .await;
                });
            }
        })
        .unwrap();
    let out = tokio::time::timeout(Duration::from_secs(3), owner.open_stream(member_key, false))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.path(member_key).unwrap().kind, PathKind::Forwarded);
    out.write(b"member").await.unwrap();
    let (_, incoming) = member.accept_stream().await.unwrap();
    let mut bytes = [0; 6];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 6);
    assert_eq!(&bytes, b"member");
    let losing = slow_rx.recv().await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), losing.ended())
        .await
        .unwrap();
    assert!(losing.failed());
    owner.close();
    member.close();
    carrier_network.close();
    other_network.close();
}

#[tokio::test]
async fn direct_dial_rejects_noncanonical_urls_before_connecting() {
    let (a, b, _, _, network, _, bk) = fixtures();
    for url in [
        "http://127.0.0.1:1/",
        "ws://Example.com/",
        "ws://example.com/?x",
        "ws://127.0.0.1:0/",
    ] {
        assert!(
            matches!(a.dial_endpoint(url, bk).await, Err(Error::Configuration)),
            "accepted {url}"
        );
        let request = keywire::proto::v1::PairRequest {
            kind: 1,
            name: "device".into(),
            ..Default::default()
        };
        assert!(
            matches!(
                a.pair(url, bk, Some([1; 32]), request, None, |_| {}).await,
                Err(Error::Configuration)
            ),
            "paired at {url}"
        );
    }
    let invalid_app = HandshakeConfig {
        app: "Not An App".into(),
        network,
        keypair: Keypair::from_private([7; 32]),
        features: 0,
        timeout: Duration::from_secs(1),
        loopback: None,
    };
    let domain = keywire::identity::Domain::default();
    let options = keywire::guest_connection::AnonymousDial {
        handshake: &invalid_app,
        node: bk,
        share: None,
        domain: &domain,
        now_ms: now(),
        mux: keywire::mux::Config::default(),
    };
    assert!(matches!(
        keywire::guest_connection::dial_anonymous_endpoint("ws://127.0.0.1:1/", options).await,
        Err(keywire::guest_connection::Error::Refused)
    ));
    a.close();
    b.close();
}

fn fixtures_with_extensions(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
) -> Fixtures {
    fixtures_with_options(a_ext, b_ext, true, true)
}
fn fixtures_with_options(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
    passive_a: bool,
    passive_b: bool,
) -> Fixtures {
    fixtures_with_peer_limit(a_ext, b_ext, passive_a, passive_b, 8)
}

fn fixtures_with_peer_limit(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
    passive_a: bool,
    passive_b: bool,
    peer_conns: usize,
) -> Fixtures {
    fixtures_with_limits(
        a_ext,
        b_ext,
        passive_a,
        passive_b,
        Limits {
            peer_conns,
            ..Limits::default()
        },
    )
}

fn fixtures_with_limits(
    a_ext: Vec<keywire::network::extension::Extension>,
    b_ext: Vec<keywire::network::extension::Extension>,
    passive_a: bool,
    passive_b: bool,
    limits: Limits,
) -> Fixtures {
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let a = Keypair::from_private([1; 32]);
    let b = Keypair::from_private([2; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: a.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let member = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now() as u64,
            subject_noise_key: b.public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_roster = || {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
        roster
            .apply(&[genesis.clone(), member.clone()], now())
            .unwrap();
        Arc::new(roster)
    };
    let ra = make_roster();
    let rb = make_roster();
    let ak = a.public;
    let bk = b.public;
    static NEXT_SECRET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let unique = NEXT_SECRET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "keywire-test-{}-{unique}/loopback-secret",
        std::process::id()
    ));
    let host_secret = Arc::new(keywire::hostsecret::HostSecret::new(path, "test-host").unwrap());
    let cfg = |keypair, roster, extensions, passive| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: Some(host_secret.clone()),
        limits: limits.clone(),
        compression: Mode::Auto,
        passive,
        extensions,
    };
    (
        Network::new(cfg(a, ra.clone(), a_ext, passive_a)).unwrap(),
        Network::new(cfg(b, rb, b_ext, passive_b)).unwrap(),
        ra,
        signer,
        network,
        ak,
        bk,
    )
}
#[tokio::test]
async fn in_process_dial_accept_streams_and_roster_revocation() {
    let (a, b, roster, signer, network, ak, bk) = fixtures();
    let mut watch = a.watch();
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let (x, y) = (x.unwrap(), y.unwrap());
    assert_eq!(x.peer().unwrap().key, bk);
    assert_eq!(x.peer().unwrap().name, "member");
    assert_eq!(x.peer().unwrap().node, [0; 16]);
    assert!(!x.peer().unwrap().forwarded);
    assert!(!x.peer().unwrap().relayed);
    assert_eq!(y.peer().unwrap().key, ak);
    assert_eq!(y.peer().unwrap().name, "owner");
    assert_eq!(y.peer().unwrap().node, [1; 16]);
    let rename = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 1) as u64,
            name: "renamed owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[rename], now() + 1).unwrap();
    assert_eq!(b.peers()[0].peer.name, "owner");
    assert!(a.connected(bk) && b.connected(ak));
    watch.changed().await.unwrap();
    assert_eq!(a.peers()[0].peer.key, bk);
    let out = a.open_stream(bk, true).await.unwrap();
    assert_eq!(out.peer_key(), bk);
    assert_eq!(out.peer().unwrap(), x.peer().unwrap());
    let (peer, input) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, ak);
    assert_eq!(input.peer_key(), ak);
    assert_eq!(input.peer().unwrap(), y.peer().unwrap());
    assert!(out.compressed());
    assert_eq!(out.write(b"hello").await.unwrap(), 5);
    out.close_write().await.unwrap();
    let mut data = [0; 5];
    assert_eq!(input.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"hello");
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 1).unwrap();
    assert!(!a.connected(bk));
    assert!(matches!(
        a.open_stream(bk, false).await,
        Err(Error::Unreachable)
    ));
    a.close();
    b.close();
    assert!(matches!(a.accept_stream().await, Err(Error::Closed)));
}

#[tokio::test]
async fn accepted_peer_revoked_during_or_after_registration_is_closed() {
    for during_registration in [false, true] {
        let (owner, member, roster, signer, network, owner_key, member_key) = fixtures();
        let (left, right) = tokio::io::duplex(131_080);
        let sent = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let gated = GatedHandshakeReply {
            inner: FramedStream::new(right),
            first: std::sync::atomic::AtomicBool::new(!during_registration),
            sent: sent.clone(),
            release: release.clone(),
        };
        let server = owner.clone();
        let mut accepted = tokio::spawn(async move { server.accept_path(gated).await });
        let client = member.clone();
        let dialed =
            tokio::spawn(async move { client.dial_path(FramedStream::new(left), owner_key).await });
        let already = if during_registration {
            tokio::time::timeout(Duration::from_secs(2), sent.notified())
                .await
                .unwrap();
            None
        } else {
            Some(
                tokio::time::timeout(Duration::from_secs(2), &mut accepted)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap(),
            )
        };
        let revoke = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 2,
                seq: (now() + 1) as u64,
                subject_noise_key: member_key.to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        roster.apply(&[revoke], now() + 1).unwrap();
        assert!(!owner.connected(member_key));
        if let Some(conn) = already {
            tokio::time::timeout(Duration::from_secs(2), conn.closed())
                .await
                .unwrap();
        } else {
            release.notify_one();
            let result = tokio::time::timeout(Duration::from_secs(2), accepted)
                .await
                .unwrap()
                .unwrap();
            if let Ok(conn) = result {
                tokio::time::timeout(Duration::from_secs(2), conn.closed())
                    .await
                    .unwrap();
            }
        }
        if let Ok(conn) = tokio::time::timeout(Duration::from_secs(2), dialed)
            .await
            .unwrap()
            .unwrap()
        {
            tokio::time::timeout(Duration::from_secs(2), conn.closed())
                .await
                .unwrap();
        }
        owner.close();
        member.close();
    }
}

#[tokio::test]
async fn peer_goaway_notifies_watch_while_existing_stream_drains() {
    let (a, b, _, _, _, ak, bk) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    let outgoing = outgoing.unwrap();
    incoming.unwrap();
    let stream = outgoing.open_stream().await.unwrap();
    let (_, remote_stream) = tokio::time::timeout(Duration::from_secs(2), b.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut watch = b.watch();
    outgoing.session().go_away();
    tokio::time::timeout(Duration::from_secs(2), async {
        while b.path(ak).is_some() {
            watch.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert!(b.connected(ak));
    assert_eq!(stream.write(b"drain").await.unwrap(), 5);
    let mut data = [0; 5];
    assert_eq!(remote_stream.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"drain");
    a.close();
    b.close();
}
#[tokio::test]
async fn tcp_listener_and_direct_dial() {
    let (a, b, _, _, _, ak, bk) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = b.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let conn = a.dial_endpoint(&format!("ws://{addr}/"), bk).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !b.connected(ak) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(conn.peer_key(), bk);
    assert!(conn.loopback());
    a.close();
    b.close();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn direct_dial_reports_incompatible_version() {
    use futures_util::{SinkExt, StreamExt};
    use keywire::path::SUBPROTOCOL;
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    };

    let (a, b, _, _, _, _, peer_key) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut websocket =
            tokio_tungstenite::accept_hdr_async(socket, |_: &Request, mut response: Response| {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
                Ok(response)
            })
            .await
            .unwrap();
        assert!(matches!(
            websocket.next().await,
            Some(Ok(Message::Binary(_)))
        ));
        websocket
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Library(4002),
                reason: "incompatible version".into(),
            })))
            .await
            .unwrap();
    });
    let result = a.dial_endpoint(&format!("ws://{address}/"), peer_key).await;
    assert!(matches!(
        result,
        Err(Error::Handshake(
            keywire::connection::Error::IncompatibleVersion
        ))
    ));
    server.await.unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn direct_pair_reports_incompatible_version() {
    use futures_util::{SinkExt, StreamExt};
    use keywire::{path::SUBPROTOCOL, proto::v1::PairRequest};
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    };

    let (network, other, _, _, _, _, peer_key) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut websocket =
            tokio_tungstenite::accept_hdr_async(socket, |_: &Request, mut response: Response| {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
                Ok(response)
            })
            .await
            .unwrap();
        assert!(matches!(
            websocket.next().await,
            Some(Ok(Message::Binary(_)))
        ));
        websocket
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Library(4002),
                reason: "incompatible version".into(),
            })))
            .await
            .unwrap();
    });
    let result = network
        .pair(
            &format!("ws://{address}/"),
            peer_key,
            Some([7; 32]),
            PairRequest {
                kind: 1,
                name: "device".into(),
                ..Default::default()
            },
            None,
            |_| {},
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::Handshake(
            keywire::connection::Error::IncompatibleVersion
        ))
    ));
    server.await.unwrap();
    network.close();
    other.close();
}

#[tokio::test]
async fn relay_pair_reports_incompatible_version() {
    use futures_util::{SinkExt, StreamExt};
    use keywire::{path::SUBPROTOCOL, proto::v1::PairRequest};
    use tokio_tungstenite::tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::{CloseFrame, frame::coding::CloseCode},
    };

    let (network, other, _, _, _, _, peer_key) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut websocket =
            tokio_tungstenite::accept_hdr_async(socket, |_: &Request, mut response: Response| {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
                Ok(response)
            })
            .await
            .unwrap();
        assert!(matches!(
            websocket.next().await,
            Some(Ok(Message::Binary(_)))
        ));
        websocket
            .send(Message::Close(Some(CloseFrame {
                code: CloseCode::Library(4002),
                reason: "incompatible version".into(),
            })))
            .await
            .unwrap();
    });
    let result = network
        .pair_relay(
            &format!("ws://{address}/"),
            [1; 16],
            peer_key,
            Some([7; 32]),
            PairRequest {
                kind: 1,
                name: "device".into(),
                ..Default::default()
            },
            None,
            |_| {},
        )
        .await;
    assert!(matches!(
        result,
        Err(Error::Handshake(
            keywire::connection::Error::IncompatibleVersion
        ))
    ));
    server.await.unwrap();
    network.close();
    other.close();
}

#[tokio::test]
async fn http_server_can_pass_upgraded_websocket_to_network() {
    use keywire::path::{MAX_WIRE_MESSAGE, SUBPROTOCOL, WebSocketPath};
    use tokio_tungstenite::tungstenite::{
        handshake::server::{Request, Response},
        protocol::WebSocketConfig,
    };

    let (a, b, _, _, _, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server_network = a.clone();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let permit = server_network.try_accept().unwrap();
        let settings = WebSocketConfig::default()
            .max_message_size(Some(MAX_WIRE_MESSAGE))
            .max_frame_size(Some(MAX_WIRE_MESSAGE));
        let websocket = tokio_tungstenite::accept_hdr_async_with_config(
            socket,
            |request: &Request, mut response: Response| {
                assert_eq!(request.uri().path(), "/application-selected-path");
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", SUBPROTOCOL.parse().unwrap());
                Ok(response)
            },
            Some(settings),
        )
        .await
        .unwrap();
        let path = WebSocketPath::from_upgraded(websocket, SUBPROTOCOL, MAX_WIRE_MESSAGE).unwrap();
        permit.accept_path(path).await.unwrap()
    });
    b.dial_endpoint(&format!("ws://{address}/application-selected-path"), ak)
        .await
        .unwrap();
    server.await.unwrap();
    let stream = b.open_stream(ak, false).await.unwrap();
    let (_, incoming) = tokio::time::timeout(Duration::from_secs(2), a.accept_stream())
        .await
        .unwrap()
        .unwrap();
    stream.write(b"mounted").await.unwrap();
    let mut data = [0; 7];
    assert_eq!(incoming.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"mounted");
    a.close();
    b.close();
}

#[tokio::test]
async fn open_stream_races_roster_endpoints() {
    let (a, b, _, signer, network, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec!["ws://127.0.0.1:1/".into(), format!("ws://{addr}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let server = a.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let out = tokio::time::timeout(Duration::from_secs(3), b.open_stream(ak, false))
        .await
        .unwrap()
        .unwrap();
    let (_peer, input) = tokio::time::timeout(Duration::from_secs(3), a.accept_stream())
        .await
        .unwrap()
        .unwrap();
    out.write(b"race").await.unwrap();
    let mut buf = [0; 4];
    assert_eq!(input.read(&mut buf).await.unwrap(), 4);
    assert_eq!(&buf, b"race");
    a.close();
    b.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn cancelling_a_waiter_does_not_cancel_shared_dial() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};

    let (a, b, _, signer, network, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let server = a.clone();
    let serving = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        entered_tx.send(()).unwrap();
        release_rx.await.unwrap();
        let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        server.accept_path(path).await.unwrap()
    });
    let caller = b.clone();
    let first = tokio::spawn(async move { caller.open_stream(ak, false).await });
    tokio::time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .unwrap()
        .unwrap();
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    let caller = b.clone();
    let second = tokio::spawn(async move { caller.open_stream(ak, false).await });
    release_tx.send(()).unwrap();
    let outgoing = tokio::time::timeout(Duration::from_secs(2), second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let incoming = tokio::time::timeout(Duration::from_secs(2), a.accept_stream())
        .await
        .unwrap()
        .unwrap()
        .1;
    assert_eq!(outgoing.write(b"ok").await.unwrap(), 2);
    let mut bytes = [0; 2];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 2);
    assert_eq!(&bytes, b"ok");
    serving.await.unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn unreachable_peer_preserves_the_last_dial_error() {
    let (a, b, _, signer, network, ak, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        drop(socket);
    });
    let error = tokio::time::timeout(Duration::from_secs(2), b.open_stream(ak, false))
        .await
        .unwrap()
        .unwrap_err();
    let Error::Shared(error) = error else {
        panic!("expected shared dial error");
    };
    assert!(matches!(&*error, Error::UnreachableCause(_)));
    assert!(std::error::Error::source(&*error).is_some());
    assert!(error.to_string().contains("peer unreachable"));
    server.await.unwrap();
    a.close();
    b.close();
}

#[tokio::test]
async fn extensions_require_both_roles_and_support_compressed_streams() {
    use keywire::network::extension::Extension;
    use keywire::roster::state::Role;
    for service in [0, 1, 7, 15] {
        assert!(Extension::new(service, |_, _| async {}).is_err());
    }
    assert!(Extension::new(255, |_, _| async {}).is_ok());
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let sender_extension = Extension::new(16, |_, _| async {}).unwrap();
    let receiver_extension = Extension::new(16, move |conn, stream| {
        let tx = tx.clone();
        async move {
            let mut data = [0; 4];
            let n = stream.read(&mut data).await.unwrap();
            tx.send((conn.peer_key(), n, data, stream.compressed()))
                .await
                .unwrap();
            stream.close().await.unwrap();
        }
    })
    .unwrap();
    let (a, b, _, _, _, ak, bk) =
        fixtures_with_extensions(vec![sender_extension], vec![receiver_extension]);
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let conn = x.unwrap();
    y.unwrap();
    assert_eq!(conn.admitted(), Some((Role::Owner, Role::Member)));
    assert_eq!(a.admitted(bk).unwrap(), (Role::Owner, Role::Member));
    assert!(matches!(
        a.open_extension_stream(bk, 17, false).await,
        Err(Error::NotExtension)
    ));
    assert!(matches!(
        a.open_extension_stream([99; 32], 16, false).await,
        Err(Error::Unreachable)
    ));
    assert!(matches!(
        a.open_extension_stream(ak, 16, false).await,
        Err(Error::SelfPeer)
    ));
    let stream = conn.open_extension_stream(16, true).await.unwrap();
    stream.write(b"test").await.unwrap();
    stream.close_write().await.unwrap();
    let (peer, n, data, compressed) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer, ak);
    assert_eq!(n, 4);
    assert_eq!(&data, b"test");
    assert!(compressed);
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_is_refused_when_local_device_is_not_admitted() {
    use keywire::network::extension::Extension;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let initiator = Extension::new(16, |_, _| async {}).unwrap();
    let receiver = Extension::new(16, move |_, _| {
        let tx = tx.clone();
        async move {
            let _ = tx.send(()).await;
        }
    })
    .unwrap();
    let (a, b, _, signer, network, ak, bk) =
        fixtures_with_extensions(vec![initiator], vec![receiver]);
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[revoke], now() + 1).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    x.unwrap();
    y.unwrap();
    assert!(matches!(
        b.open_extension_stream(ak, 16, false).await,
        Err(Error::NotExtension)
    ));
    let stream = a.open_extension_stream(bk, 16, false).await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0; 1]))
        .await
        .unwrap();
    assert!(result.is_err());
    assert!(rx.try_recv().is_err());
    a.close();
    b.close();
}

#[tokio::test]
async fn close_interrupts_pending_handshake() {
    let (a, b, _, _, _, _, _) = fixtures();
    let (left, mut right) = tokio::io::duplex(1024);
    let server = b.clone();
    let task = tokio::spawn(async move { server.accept_path(FramedStream::new(left)).await });
    tokio::task::yield_now().await;
    b.close();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap(),
        Err(Error::Closed)
    ));
    use tokio::io::AsyncReadExt;
    assert_eq!(right.read(&mut [0; 1]).await.unwrap(), 0);
    a.close();
}

#[tokio::test]
async fn roster_change_triggers_automatic_owner_dial() {
    let (a, b, _, signer, network, ak, _) = fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = a.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{addr}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let mut events = b.watch();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !b.connected(ak) {
            events.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    a.close();
    b.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn roster_change_resets_the_automatic_dial_backoff() {
    let (owner, member, _, signer, network, _, _) =
        fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (attempts, mut observed) = tokio::sync::mpsc::channel(4);
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
            if attempts.send(()).await.is_err() {
                break;
            }
        }
    });
    let endpoint = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[endpoint], now() + 2).unwrap();
    tokio::time::timeout(Duration::from_secs(3), observed.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(observed.try_recv().is_err());
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: Keypair::from_private([44; 32]).public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "another member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[grant], now() + 3).unwrap();
    tokio::time::timeout(Duration::from_secs(1), observed.recv())
        .await
        .unwrap()
        .unwrap();
    owner.close();
    member.close();
    server.abort();
}

#[tokio::test]
async fn automatic_round_dials_every_endpoint_before_either_answers() {
    let (owner, member, _, signer, network, _, _) =
        fixtures_with_options(vec![], vec![], true, false);
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = [first.local_addr().unwrap(), second.local_addr().unwrap()];
    let update = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: addresses
                .iter()
                .map(|address| format!("ws://{address}/"))
                .collect(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    let (one, two) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(first.accept(), second.accept())
    })
    .await
    .unwrap();
    let (one, _) = one.unwrap();
    let (two, _) = two.unwrap();
    // Both handshakes remain stalled until the network is closed.
    member.close();
    drop((one, two));
    owner.close();
}

#[tokio::test]
async fn automatic_owner_dial_reconnects_after_the_connection_closes() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};

    let (owner, member, _, signer, network_id, owner_key, member_key) =
        fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (connections, mut received) = tokio::sync::mpsc::channel(2);
    let (release, released) = tokio::sync::oneshot::channel();
    let server = owner.clone();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
                .await
                .unwrap();
            let connection = server.accept_path(path).await.unwrap();
            connections.send(connection).await.unwrap();
        }
        let _ = released.await;
    });
    let endpoint = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[endpoint], now() + 2).unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.peer_key(), member_key);
    let first_hash = first.handshake_hash();
    first.close();
    let replacement = tokio::time::timeout(Duration::from_secs(10), received.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replacement.peer_key(), member_key);
    assert_ne!(replacement.handshake_hash(), first_hash);
    let mut changes = member.watch();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !member.connected(owner_key) {
            changes.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let stream = tokio::time::timeout(Duration::from_secs(3), member.open_stream(owner_key, false))
        .await
        .unwrap()
        .unwrap();
    stream.write(b"reconnected").await.unwrap();
    let (_, incoming) = tokio::time::timeout(Duration::from_secs(3), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut data = [0; 11];
    let mut used = 0;
    while used < data.len() {
        let count = incoming.read(&mut data[used..]).await.unwrap();
        assert_ne!(count, 0);
        used += count;
    }
    assert_eq!(&data, b"reconnected");
    let _ = release.send(());
    task.await.unwrap();
    owner.close();
    member.close();
}

#[tokio::test]
async fn passive_network_dials_only_on_explicit_stream_open() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};

    let (owner, member, _, signer, network_id, owner_key, _) =
        fixtures_with_options(vec![], vec![], true, true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let record = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[record], now() + 2).unwrap();
    member.network_changed();
    assert!(
        tokio::time::timeout(Duration::from_millis(500), listener.accept())
            .await
            .is_err()
    );
    let dialing = {
        let member = member.clone();
        tokio::spawn(async move { member.open_stream(owner_key, false).await })
    };
    let (socket, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let path = tokio::time::timeout(
        Duration::from_secs(3),
        WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE),
    )
    .await
    .unwrap()
    .unwrap();
    let _accepted = tokio::time::timeout(Duration::from_secs(3), owner.accept_path(path))
        .await
        .unwrap()
        .unwrap();
    let stream = tokio::time::timeout(Duration::from_secs(3), dialing)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    stream.write(b"passive").await.unwrap();
    let (_, received) = tokio::time::timeout(Duration::from_secs(3), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let mut message = [0; 7];
    assert_eq!(received.read(&mut message).await.unwrap(), message.len());
    assert_eq!(&message, b"passive");
    owner.close();
    member.close();
}

#[tokio::test]
async fn closing_network_cancels_stalled_automatic_dial() {
    use tokio::io::AsyncReadExt;

    let (owner, member, _, signer, network_id, _, _) =
        fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (started, seen) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 4096];
        assert!(socket.read(&mut buffer).await.unwrap() > 0);
        started.send(()).unwrap();
        while socket.read(&mut buffer).await.unwrap() != 0 {}
    });
    let record = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[record], now() + 2).unwrap();
    tokio::time::timeout(Duration::from_secs(3), seen)
        .await
        .unwrap()
        .unwrap();
    member.close();
    tokio::time::timeout(Duration::from_secs(1), server)
        .await
        .unwrap()
        .unwrap();
    owner.close();
}

#[tokio::test]
async fn automatic_dial_backs_off_when_owner_immediately_closes() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (owner, member, _, signer, network_id, _, _) =
        fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let (closed, mut seen) = tokio::sync::mpsc::channel(4);
    let server = {
        let attempts = attempts.clone();
        let owner = owner.clone();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                attempts.fetch_add(1, Ordering::SeqCst);
                let owner = owner.clone();
                let closed = closed.clone();
                tokio::spawn(async move {
                    if let Ok(path) = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE).await
                        && let Ok(connection) = owner.accept_path(path).await
                    {
                        connection.close();
                        let _ = closed.send(()).await;
                    }
                });
            }
        })
    };
    let record = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[record], now() + 2).unwrap();
    tokio::time::timeout(Duration::from_secs(3), seen.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    owner.close();
    member.close();
    server.abort();
}

#[tokio::test]
async fn probes_older_connections_before_retiring_lower_hash() {
    let (a, b, _, _, _, ak, bk) = fixtures();
    let (a1, b1) = tokio::io::duplex(131_080);
    let (left, right) = tokio::join!(
        a.dial_path(FramedStream::new(a1), bk),
        b.accept_path(FramedStream::new(b1))
    );
    let first = left.unwrap();
    let first_remote = right.unwrap();
    let (a2, b2) = tokio::io::duplex(131_080);
    let (left, right) = tokio::join!(
        a.dial_path(FramedStream::new(a2), bk),
        b.accept_path(FramedStream::new(b2))
    );
    let second = left.unwrap();
    let second_remote = right.unwrap();
    let (best, other) = if first.handshake_hash() > second.handshake_hash() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        while !other.session().going_away() && other.session().error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(best.session().error().is_none());
    let (best_remote, other_remote) = if best.handshake_hash() == first_remote.handshake_hash() {
        (&first_remote, &second_remote)
    } else {
        (&second_remote, &first_remote)
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        while !other_remote.session().going_away() && other_remote.error().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        b.node([1; 16]).connect().await.unwrap().handshake_hash(),
        best.handshake_hash()
    );
    best.close();
    tokio::time::timeout(Duration::from_secs(2), best_remote.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while b.connected(ak) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(b.node([1; 16]).connect().await.is_err());
    a.close();
    b.close();
}

#[tokio::test]
async fn saturated_probe_slots_defer_ranking_for_other_peers() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (existing, peer, roster, signer, network_id, _, peer_key) = fixtures();
    let third_keypair = Keypair::from_private([3; 32]);
    let third_key = third_keypair.public;
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: (now() + 10) as u64,
            subject_noise_key: third_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "another member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 10).unwrap();
    let config = |keypair, limits| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let local = Network::new(config(
        Keypair::from_private([1; 32]),
        Limits {
            pending_handshakes: 1,
            probe_timeout: Duration::from_millis(400),
            ..Limits::default()
        },
    ))
    .unwrap();
    let third = Network::new(config(third_keypair, Limits::default())).unwrap();
    let stalled = Arc::new(AtomicBool::new(false));
    let (a, b) = tokio::io::duplex(131_080);
    let (first, remote) = tokio::join!(
        local.dial_path(FramedStream::new(a), peer_key),
        peer.accept_path(DroppablePath {
            inner: FramedStream::new(b),
            drop_sends: stalled.clone()
        }),
    );
    let first = first.unwrap();
    remote.unwrap();
    stalled.store(true, Ordering::Release);
    let (a, b) = tokio::io::duplex(131_080);
    let (second, remote) = tokio::join!(
        local.dial_path(FramedStream::new(a), peer_key),
        peer.accept_path(FramedStream::new(b))
    );
    second.unwrap();
    remote.unwrap();

    let mut paths = Vec::with_capacity(2);
    for _ in 0..2 {
        let (a, b) = tokio::io::duplex(131_080);
        let (local_conn, remote) = tokio::join!(
            local.dial_path(FramedStream::new(a), third_key),
            third.accept_path(FramedStream::new(b))
        );
        paths.push(local_conn.unwrap());
        remote.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), first.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while paths
            .iter()
            .all(|conn| !conn.session().going_away() && conn.error().is_none())
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        paths
            .iter()
            .any(|conn| conn.error().is_none() && !conn.session().going_away())
    );
    stalled.store(false, Ordering::Release);
    local.close();
    third.close();
    existing.close();
    peer.close();
}

#[tokio::test]
async fn extension_callbacks_precede_service_and_end_once() {
    use keywire::network::extension::Extension;
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let serve_tx = tx.clone();
    let connected_tx = tx.clone();
    let ended_tx = tx.clone();
    let ext = Extension::new(16, move |_, stream| {
        let tx = serve_tx.clone();
        async move {
            tx.send("serve").await.unwrap();
            stream.close().await.unwrap();
        }
    })
    .unwrap()
    .on_connected(move |_, _| {
        connected_tx.try_send("connected").unwrap();
    })
    .on_ended(move |_| {
        ended_tx.try_send("ended").unwrap();
    });
    let sender = Extension::new(16, |_, _| async {}).unwrap();
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(vec![sender], vec![ext]);
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    x.unwrap();
    y.unwrap();
    let stream = a.open_extension_stream(bk, 16, false).await.unwrap();
    stream.write(b"x").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some("connected")
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some("serve")
    );
    b.close();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap(),
        Some("ended")
    );
    assert!(rx.try_recv().is_err());
    a.close();
}

#[tokio::test]
async fn extension_echo_reports_both_lifecycle_roles_and_refuses_unclaimed_services() {
    use keywire::{mux, network::extension::Extension};
    use tokio::io::AsyncReadExt;
    let (events, mut received) = tokio::sync::mpsc::channel(8);
    let extension = || {
        let connected = events.clone();
        let ended = events.clone();
        Extension::new(20, |_, stream| async move {
            let mut request = [0; 2];
            assert_eq!(stream.read(&mut request).await.unwrap(), 2);
            assert_eq!(&request, b"hi");
            stream.write(b"echo hi").await.unwrap();
            stream.close_write().await.unwrap();
        })
        .unwrap()
        .on_connected(move |_, dialer| {
            connected.try_send((false, dialer)).unwrap();
        })
        .on_ended(move |_| {
            ended.try_send((true, false)).unwrap();
        })
    };
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(vec![extension()], vec![extension()]);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    let conn = dialed.unwrap();
    let _accepted = accepted.unwrap();
    let mut flags = Vec::new();
    for _ in 0..2 {
        let (ended, dialer) = tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!ended);
        flags.push(dialer);
    }
    flags.sort();
    assert_eq!(flags, [false, true]);
    for service in [0, 21] {
        assert!(matches!(
            conn.open_extension_stream(service, false).await,
            Err(Error::NotExtension)
        ));
    }
    for service in [16, 21, 255] {
        let mut stream = conn.session().open_service_stream(service).await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0]))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<mux::ResetError>()),
            Some(&mux::ResetError {
                code: mux::CODE_REFUSED,
                remote: true
            })
        );
    }
    let stream = conn.open_extension_stream(20, false).await.unwrap();
    stream.write(b"hi").await.unwrap();
    stream.close_write().await.unwrap();
    let mut echo = [0; 7];
    assert_eq!(stream.read(&mut echo).await.unwrap(), echo.len());
    assert_eq!(&echo, b"echo hi");
    conn.close();
    for _ in 0..2 {
        assert!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap()
                .0
        );
    }
    a.close();
    b.close();
}

#[tokio::test]
async fn opening_extension_redials_closed_and_draining_connections() {
    use keywire::network::extension::Extension;
    let echo = Extension::new(20, |_, stream| async move {
        let mut data = [0; 2];
        assert_eq!(stream.read(&mut data).await.unwrap(), 2);
        stream.write(&data).await.unwrap();
        stream.close_write().await.unwrap();
    })
    .unwrap();
    let client_extension = Extension::new(20, |_, _| async {}).unwrap();
    let (owner, client, _, signer, network, owner_key, client_key) =
        fixtures_with_extensions(vec![echo], vec![client_extension]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    client.roster().apply(&[endpoint], now() + 2).unwrap();
    let server = owner.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    for invalid in [0, 15, 21] {
        assert!(matches!(
            client
                .open_extension_stream(owner_key, invalid, false)
                .await,
            Err(Error::NotExtension)
        ));
    }
    assert!(matches!(
        client.open_extension_stream(client_key, 20, false).await,
        Err(Error::SelfPeer)
    ));
    let mut previous = None;
    for iteration in 0..3 {
        let stream = tokio::time::timeout(
            Duration::from_secs(3),
            client.open_extension_stream(owner_key, 20, false),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write(b"hi").await.unwrap();
        stream.close_write().await.unwrap();
        let mut data = [0; 2];
        assert_eq!(stream.read(&mut data).await.unwrap(), 2);
        assert_eq!(&data, b"hi");
        let conn = client.node([1; 16]).connect().await.unwrap();
        if let Some(hash) = previous {
            assert_ne!(conn.handshake_hash(), hash);
        }
        previous = Some(conn.handshake_hash());
        if iteration == 0 {
            conn.close();
        } else if iteration == 1 {
            conn.session().go_away();
        }
    }
    owner.close();
    client.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn stalled_extension_handler_does_not_block_other_services() {
    use keywire::network::extension::Extension;

    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let slow_events = events.clone();
    let slow = Extension::new(16, move |_, stream| {
        let events = slow_events.clone();
        async move {
            let _ = events.send("slow entered").await;
            let _ = stream.read(&mut [0; 1]).await;
            let _ = events.send("slow finished").await;
            let _ = stream.close().await;
        }
    })
    .unwrap();
    let fast = Extension::new(255, move |_, stream| {
        let events = events.clone();
        async move {
            let _ = events.send("fast served").await;
            let _ = stream.close().await;
        }
    })
    .unwrap();
    let sender = [16, 255]
        .into_iter()
        .map(|service| {
            Extension::new(service, |_, stream| async move {
                let _ = stream.close().await;
            })
            .unwrap()
        })
        .collect();
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(sender, vec![slow, fast]);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    dialed.unwrap();
    accepted.unwrap();
    let slow = a.open_extension_stream(bk, 16, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("slow entered")
    );
    let _fast = a.open_extension_stream(bk, 255, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("fast served")
    );
    slow.close_write().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("slow finished")
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_limit_counts_handlers_after_stream_reset() {
    use keywire::{connection_stream::StreamError, mux, network::extension::Extension};

    let (events, mut received) = tokio::sync::mpsc::channel(8);
    let release = Arc::new(tokio::sync::Notify::new());
    let slow_events = events.clone();
    let slow_release = release.clone();
    let slow = Extension::new(20, move |_, stream| {
        let events = slow_events.clone();
        let release = slow_release.clone();
        async move {
            let mut byte = [0; 1];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
            events.send("started").await.unwrap();
            assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
            stream.write(b"echo").await.unwrap();
            stream.ended().await;
            events.send("reset").await.unwrap();
            release.notified().await;
            events.send("finished").await.unwrap();
        }
    })
    .unwrap();
    let fast = Extension::new(21, move |_, stream| {
        let events = events.clone();
        async move {
            events.send("other").await.unwrap();
            let _ = stream.close().await;
        }
    })
    .unwrap();
    let sender = [20, 21]
        .into_iter()
        .map(|service| Extension::new(service, |_, _| async {}).unwrap())
        .collect();
    let limits = Limits {
        extension_streams: 1,
        ..Limits::default()
    };
    let (a, b, _, _, _, _, bk) = fixtures_with_limits(sender, vec![slow, fast], true, true, limits);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    dialed.unwrap();
    accepted.unwrap();
    let first = a.open_extension_stream(bk, 20, false).await.unwrap();
    first.write(b"a").await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("started")
    );
    let second = a.open_extension_stream(bk, 21, false).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), second.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, StreamError::Io(ref e) if e.get_ref().and_then(|e| e.downcast_ref::<mux::ResetError>()) == Some(&mux::ResetError { code: mux::CODE_REFUSED, remote: true }))
    );
    first.write(b"b").await.unwrap();
    let mut echo = [0; 4];
    assert_eq!(first.read(&mut echo).await.unwrap(), 4);
    assert_eq!(&echo, b"echo");
    first.reset(mux::CODE_CANCEL).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("reset")
    );
    let third = a.open_extension_stream(bk, 21, false).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), third.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(error, StreamError::Io(ref e) if e.get_ref().and_then(|e| e.downcast_ref::<mux::ResetError>()) == Some(&mux::ResetError { code: mux::CODE_REFUSED, remote: true }))
    );
    release.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("finished")
    );
    tokio::task::yield_now().await;
    let _fourth = a.open_extension_stream(bk, 21, false).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("other")
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_handler_slot_is_released_when_handler_returns() {
    use keywire::network::extension::Extension;

    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let receiver = Extension::new(20, move |_, stream| {
        let tx = tx.clone();
        async move { tx.send(stream).await.unwrap() }
    })
    .unwrap();
    let sender = Extension::new(20, |_, _| async {}).unwrap();
    let limits = Limits {
        extension_streams: 1,
        ..Limits::default()
    };
    let (a, b, _, _, _, _, bk) =
        fixtures_with_limits(vec![sender], vec![receiver], true, true, limits);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    dialed.unwrap();
    accepted.unwrap();
    let first = a.open_extension_stream(bk, 20, false).await.unwrap();
    let first_received = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::task::yield_now().await;
    let second = a.open_extension_stream(bk, 20, false).await.unwrap();
    let second_received = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    first.write(b"a").await.unwrap();
    second.write(b"b").await.unwrap();
    let mut byte = [0];
    assert_eq!(first_received.read(&mut byte).await.unwrap(), 1);
    assert_eq!(byte, *b"a");
    assert_eq!(second_received.read(&mut byte).await.unwrap(), 1);
    assert_eq!(byte, *b"b");
    a.close();
    b.close();
}

#[tokio::test]
async fn extension_connected_callback_can_revoke_peer() {
    use keywire::network::extension::Extension;
    type Revoke = Option<(Arc<Roster>, Vec<u8>)>;
    let action: Arc<std::sync::Mutex<Revoke>> = Arc::new(std::sync::Mutex::new(None));
    let callback_action = action.clone();
    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let connected_events = events.clone();
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_connected(move |_, _| {
            connected_events.try_send("connected start").unwrap();
            let (roster, record) = callback_action.lock().unwrap().take().unwrap();
            roster.apply(&[record], now() + 1).unwrap();
            connected_events.try_send("connected end").unwrap();
        })
        .on_ended(move |_| {
            events.try_send("ended").unwrap();
        });
    let (a, b, roster, signer, network, _, bk) = fixtures_with_extensions(vec![extension], vec![]);
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    *action.lock().unwrap() = Some((roster, revoke));
    let (left, right) = tokio::io::duplex(131_080);
    let (x, y) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right))
    );
    x.unwrap();
    y.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while a.connected(bk) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    for event in ["connected start", "connected end", "ended"] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap(),
            Some(event)
        );
    }
    assert!(received.try_recv().is_err());
    a.close();
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_end_waits_for_an_in_progress_connected_callback() {
    use keywire::network::extension::Extension;
    use std::sync::{Condvar, Mutex};

    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let callback_gate = gate.clone();
    let (events, mut received) = tokio::sync::mpsc::channel(4);
    let connected_events = events.clone();
    let extension = Extension::new(16, |_, stream| async move {
        let _ = stream.close().await;
    })
    .unwrap()
    .on_connected(move |_, _| {
        connected_events.try_send("connected start").unwrap();
        let (lock, wake) = &*callback_gate;
        let released = lock.lock().unwrap();
        let (released, _) = wake
            .wait_timeout_while(released, Duration::from_secs(2), |released| !*released)
            .unwrap();
        assert!(*released);
        connected_events.try_send("connected end").unwrap();
    })
    .on_ended(move |_| {
        events.try_send("ended").unwrap();
    });
    let (a, b, _, _, _, _, bk) = fixtures_with_extensions(vec![extension], vec![]);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        a.dial_path(FramedStream::new(left), bk),
        b.accept_path(FramedStream::new(right)),
    );
    dialed.unwrap();
    accepted.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("connected start")
    );
    a.close();
    assert!(received.try_recv().is_err());
    {
        let (lock, wake) = &*gate;
        *lock.lock().unwrap() = true;
        wake.notify_one();
    }
    for event in ["connected end", "ended"] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap(),
            Some(event)
        );
    }
    assert!(received.try_recv().is_err());
    b.close();
}

#[tokio::test]
async fn extension_role_feed_tracks_admission_and_closes() {
    use keywire::network::extension::Extension;
    use keywire::roster::state::Role;
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let ext = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment).unwrap();
            Ok(())
        });
    let (a, b, roster, signer, network, ak, bk) = fixtures_with_extensions(vec![ext], vec![]);
    let attachment = rx.recv().await.unwrap();
    assert_eq!(attachment.local_key, ak);
    let feed = attachment.role;
    let state = feed.state();
    assert_eq!(state.role, Some(Role::Owner));
    assert_eq!(state.generation, 1);
    assert_eq!(state.owner_since, 1);
    assert_eq!(state.admitted_since, 1);
    assert_eq!(state.roster, 1);
    let mut events = feed.subscribe();
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: bk.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 1).unwrap();
    events.changed().await.unwrap();
    assert_eq!(feed.state().roster, 2);
    assert_eq!(feed.state().generation, 1);
    a.close();
    b.close();
    events.changed().await.unwrap();
    assert!(feed.state().closed);
    assert!(events.changed().await.is_err());
}

#[tokio::test]
async fn failed_attachment_ends_previously_created_feeds() {
    use keywire::network::extension::{AttachError, Extension};
    let (existing, peer, roster, _, network, _, _) = fixtures();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let first = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            tx.try_send(attachment.role).unwrap();
            Ok(())
        });
    let second = Extension::new(17, |_, _| async {})
        .unwrap()
        .on_attach(|_| Err(AttachError));
    let cfg = Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![first, second],
    };
    assert!(matches!(Network::new(cfg), Err(Error::Attach(_))));
    assert!(rx.recv().await.unwrap().state().closed);
    existing.close();
    peer.close();
}

#[tokio::test]
async fn strict_configuration_rejects_mismatched_roster_key_and_services() {
    use keywire::network::extension::Extension;
    let (existing, other, roster, _, network, _, _) = fixtures();
    let make = || Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let mut cfg = make();
    cfg.handshake.app = "INVALID".into();
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.handshake.network = [9; 32];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.handshake.keypair.public = [5; 32];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.handshake.keypair = Keypair::from_private([0; 32]);
    cfg.handshake.keypair.public = [0; 32];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    for mode in [Mode::Auto, Mode::Off, Mode::Force] {
        let mut cfg = make();
        cfg.compression = mode;
        Network::new(cfg).unwrap().close();
    }
    let mut cfg = make();
    cfg.domain = keywire::identity::Domain::new("another").unwrap();
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    let extension = Extension::new(16, |_, _| async {}).unwrap();
    cfg.extensions = vec![extension.clone(), extension];
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.limits.extension_streams = tokio::sync::Semaphore::MAX_PERMITS + 1;
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.limits.relay_pairings = tokio::sync::Semaphore::MAX_PERMITS + 1;
    assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
    let mut cfg = make();
    cfg.limits.relay_pairings = tokio::sync::Semaphore::MAX_PERMITS;
    let boundary = Network::new(cfg).unwrap();
    boundary.close();
    existing.close();
    other.close();
}

#[tokio::test]
async fn ik_credentials_are_refused_when_roster_persistence_fails() {
    use keywire::roster::store::{Roster, RosterStore, StoreError};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct FailingStore {
        inner: MemoryStore,
        fail: AtomicBool,
        failures: AtomicUsize,
    }
    impl RosterStore for FailingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            self.inner.load()
        }
        fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
            if self.fail.load(Ordering::SeqCst) {
                self.failures.fetch_add(1, Ordering::SeqCst);
                Err(StoreError::Failure("save failed".into()))
            } else {
                self.inner.save(records)
            }
        }
    }

    let (old_owner, member, _, signer, network, owner_key, member_key) = fixtures();
    let store = Arc::new(FailingStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), now()).unwrap();
    let genesis = record::sign(
        &signer,
        &network,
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
    roster.apply(&[genesis], now()).unwrap();
    let before = roster.snapshot().unwrap().records();
    store.fail.store(true, Ordering::SeqCst);
    let roster = Arc::new(roster);
    let owner = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        host_secret: None,
        domain: Default::default(),
        roster: roster.clone(),
        limits: Limits::default(),
        compression: Mode::Off,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dial, accept) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right)),
    );
    assert!(dial.is_err());
    assert!(matches!(
        accept,
        Err(Error::Roster(keywire::roster::store::Error::Store(
            StoreError::Failure(ref message)
        ))) if message == "save failed"
    ));
    assert_eq!(store.failures.load(Ordering::SeqCst), 1);
    assert_eq!(roster.snapshot().unwrap().records(), before);
    assert!(
        roster
            .snapshot()
            .unwrap()
            .admit(&member_key, now())
            .is_none()
    );
    assert_eq!(store.load().unwrap(), before);
    old_owner.close();
    owner.close();
    member.close();
}

#[tokio::test]
async fn stun_configuration_is_strict_and_bounded() {
    let (existing, other, roster, _, network, _, _) = fixtures();
    let make = || Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    for invalid in [
        vec!["stun.example.test".into()],
        vec!["STUN.example.test:3478".into()],
        vec!["stun.example.test:0".into()],
        vec!["[0:0:0:0:0:0:0:1]:3478".into()],
        vec!["stun.example.test:03478".into()],
        vec!["stun.example.test:3478".into(); 2],
        (0..9).map(|i| format!("s{i}.test:3478")).collect(),
    ] {
        let mut cfg = make();
        cfg.stun = invalid.clone();
        assert!(matches!(Network::new(cfg), Err(Error::Configuration)));
        let mut cfg = make();
        cfg.stun = invalid;
        assert!(matches!(
            Network::new_with_clock(cfg, Arc::new(now)),
            Err(Error::Configuration)
        ));
    }
    let servers: Vec<String> = (0..8).map(|i| format!("s{i}.test:3478")).collect();
    let mut cfg = make();
    cfg.stun = servers.clone();
    let configured = Network::new(cfg).unwrap();
    assert_eq!(configured.stun_addresses().unwrap(), servers);
    let mut cfg = make();
    cfg.stun = servers.clone();
    let clocked = Network::new_with_clock(cfg, Arc::new(now)).unwrap();
    assert_eq!(clocked.stun_addresses().unwrap(), servers);
    let mut cfg = make();
    cfg.stun = vec!["[::1]:3478".into()];
    let ipv6 = Network::new(cfg).unwrap();
    assert_eq!(ipv6.stun_addresses().unwrap(), ["[::1]:3478"]);
    let default = Network::new(make()).unwrap();
    assert!(default.stun_addresses().unwrap().is_empty());
    configured.close();
    clocked.close();
    ipv6.close();
    default.close();
    existing.close();
    other.close();
}

#[tokio::test]
async fn rtc_offer_order_follows_current_roles_and_noise_keys() {
    let (owner, member, owner_roster, signer, network, owner_key, member_key) = fixtures();
    assert!(!owner.offers_rtc(member_key).unwrap());
    assert!(member.offers_rtc(owner_key).unwrap());

    let other_owner_keypair = Keypair::from_private([3; 32]);
    let other_owner_key = other_owner_keypair.public;
    let other_signer = Signer::from_seed(&[7; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            subject_noise_key: other_owner_key.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![2; 16].into(),
            name: "other owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[grant], now() + 2).unwrap();
    let config = |keypair, roster| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let other_owner = Network::new(config(other_owner_keypair, owner_roster)).unwrap();
    assert_eq!(
        owner.offers_rtc(other_owner_key).unwrap(),
        owner_key < other_owner_key
    );
    assert_eq!(
        other_owner.offers_rtc(owner_key).unwrap(),
        other_owner_key < owner_key
    );

    let other_member_keypair = Keypair::from_private([4; 32]);
    let other_member_key = other_member_keypair.public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: other_member_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "other member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[grant], now() + 3).unwrap();
    let other_member = Network::new(config(other_member_keypair, member.roster().clone())).unwrap();
    assert_eq!(
        member.offers_rtc(other_member_key).unwrap(),
        member_key < other_member_key
    );
    assert_eq!(
        other_member.offers_rtc(member_key).unwrap(),
        other_member_key < member_key
    );
    assert_eq!(member.offers_rtc([0; 32]).unwrap(), member_key < [0; 32]);
    assert!(!owner.offers_rtc([255; 32]).unwrap());
    assert!(!owner.offers_rtc(owner_key).unwrap());
    other_member.close();
    other_owner.close();
    owner.close();
    member.close();
}

#[tokio::test]
async fn rtc_path_accepts_only_the_authenticated_offering_device() {
    use keywire::{connection, mux, noise::Pattern, path::Path};

    let (owner, member, roster, signer, network, owner_key, member_key) = fixtures();
    let other_keypair = Keypair::from_private([5; 32]);
    let other_key = other_keypair.public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: other_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "other member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 3).unwrap();
    let handshake = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair,
        features: 0,
        timeout: Duration::from_secs(3),
        loopback: None,
    };

    let (left, right) = tokio::io::duplex(131_080);
    let other_handshake = handshake(other_keypair);
    let (dialed, accepted) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &other_handshake,
            owner_key,
            &[],
            mux::Config::default(),
        ),
        owner.accept_rtc_path(FramedStream::new(right), member_key),
    );
    assert!(matches!(accepted, Err(Error::Refused)));
    if let Ok(conn) = dialed {
        tokio::time::timeout(Duration::from_secs(2), conn.closed())
            .await
            .unwrap();
    }
    assert!(!owner.connected(other_key));
    assert!(!owner.connected(member_key));

    for pattern in [Pattern::Guest, Pattern::Pair, Pattern::Knock] {
        let (left, right) = tokio::io::duplex(128);
        let sending = FramedStream::new(left);
        sending
            .send(&keywire::noise::first_message(pattern, &network, &[]).unwrap())
            .await
            .unwrap();
        assert!(matches!(
            owner
                .accept_rtc_path(FramedStream::new(right), member_key)
                .await,
            Err(Error::Handshake(connection::Error::UnsupportedPattern))
        ));
        assert!(sending.receive(&mut [0; 1]).await.is_err());
    }
    let (left, right) = tokio::io::duplex(128);
    let sending = FramedStream::new(left);
    assert!(matches!(
        owner
            .accept_rtc_path(FramedStream::new(right), [255; 32])
            .await,
        Err(Error::NotAdmitted)
    ));
    assert!(sending.receive(&mut [0; 1]).await.is_err());

    let (left, right) = tokio::io::duplex(131_080);
    let member_handshake = handshake(Keypair::from_private([2; 32]));
    let (dialed, accepted) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &member_handshake,
            owner_key,
            &[],
            mux::Config::default(),
        ),
        owner.accept_rtc_path(FramedStream::new(right), member_key),
    );
    let dialed = dialed.unwrap();
    let accepted = accepted.unwrap();
    assert_eq!(accepted.peer_key(), member_key);
    assert!(!accepted.peer().unwrap().forwarded && !accepted.peer().unwrap().relayed);
    let stream = dialed.open_stream().await.unwrap();
    stream.write(b"direct").await.unwrap();
    let (_, incoming) = owner.accept_stream().await.unwrap();
    let mut bytes = [0; 6];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 6);
    assert_eq!(&bytes, b"direct");
    dialed.close();
    owner.close();
    member.close();
}

#[tokio::test]
async fn cancelling_an_rtc_handshake_closes_the_path_and_releases_its_slot() {
    use keywire::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    struct PendingPath {
        started: Arc<Notify>,
        closed: Arc<Notify>,
        release: Arc<Notify>,
        is_closed: Arc<AtomicBool>,
    }
    impl Path for PendingPath {
        async fn send(&self, _: &[u8]) -> std::io::Result<()> {
            std::future::pending().await
        }
        async fn receive(&self, _: &mut [u8]) -> std::io::Result<usize> {
            self.started.notify_one();
            std::future::pending().await
        }
        async fn close(&self) -> std::io::Result<()> {
            self.is_closed.store(true, Ordering::SeqCst);
            self.closed.notify_one();
            self.release.notified().await;
            Ok(())
        }
    }

    let (owner, member, _, _, _, _, member_key) = fixtures();
    let started = Arc::new(Notify::new());
    let closed = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let is_closed = Arc::new(AtomicBool::new(false));
    let path = PendingPath {
        started: started.clone(),
        closed: closed.clone(),
        release: release.clone(),
        is_closed: is_closed.clone(),
    };
    let accepting = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.accept_rtc_path(path, member_key).await })
    };
    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .unwrap();
    accepting.abort();
    assert!(accepting.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(2), closed.notified())
        .await
        .unwrap();
    assert!(is_closed.load(Ordering::SeqCst));
    let mut permits: Vec<_> = (0..63).map(|_| owner.try_accept().unwrap()).collect();
    assert!(matches!(owner.try_accept(), Err(Error::Busy)));
    release.notify_one();
    let last = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match owner.try_accept() {
                Ok(permit) => break permit,
                Err(Error::Busy) => tokio::task::yield_now().await,
                Err(error) => panic!("unexpected admission error: {error}"),
            }
        }
    })
    .await
    .unwrap();
    permits.push(last);
    let (path, closed) = observed_path();
    assert!(matches!(
        owner.accept_rtc_path(path, member_key).await,
        Err(Error::Busy)
    ));
    assert!(closed.load(Ordering::SeqCst));
    drop(permits);
    owner.close();
    let (path, closed) = observed_path();
    assert!(matches!(
        owner.accept_rtc_path(path, [255; 32]).await,
        Err(Error::Closed)
    ));
    assert!(closed.load(Ordering::SeqCst));
    member.close();
}

#[tokio::test]
async fn rtc_handshake_uses_the_configured_timeout() {
    use keywire::{connection, path::Path};

    let (owner, member, _, _, _, _, member_key) = fixtures_with_limits(
        vec![],
        vec![],
        true,
        true,
        Limits {
            handshake_timeout: Duration::from_millis(40),
            ..Limits::default()
        },
    );
    let (left, right) = tokio::io::duplex(128);
    let sending = FramedStream::new(left);
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        owner.accept_rtc_path(FramedStream::new(right), member_key),
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(Error::Handshake(connection::Error::Timeout))
    ));
    assert!(sending.receive(&mut [0; 1]).await.is_err());
    owner.close();
    member.close();
}

#[tokio::test]
async fn pending_handshakes_are_bounded() {
    let (existing, other, roster, _, network, _, peer_key) = fixtures();
    let limits = Limits {
        pending_handshakes: 1,
        ..Limits::default()
    };
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let reservation = network.try_accept().unwrap();
    assert!(matches!(network.try_accept(), Err(Error::Busy)));
    drop(reservation);
    {
        use keywire::{connection, path::Path};
        let (a, b) = tokio::io::duplex(128);
        let sender = FramedStream::new(a);
        let path = FramedStream::new(b);
        let permit = network.try_accept().unwrap();
        sender.send(&[1, 2]).await.unwrap();
        let first = connection::read_first(&path, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(matches!(network.try_accept(), Err(Error::Busy)));
        assert!(matches!(
            permit.accept_first(path, &first).await,
            Err(Error::Handshake(connection::Error::UnsupportedPattern))
        ));
        drop(network.try_accept().unwrap());
    }
    let (a, _peer) = tokio::io::duplex(128);
    let worker = network.clone();
    let pending = tokio::spawn(async move { worker.accept_path(FramedStream::new(a)).await });
    tokio::task::yield_now().await;
    let (b, _peer2) = tokio::io::duplex(128);
    assert!(matches!(
        network.accept_path(FramedStream::new(b)).await,
        Err(Error::Busy)
    ));
    assert!(matches!(network.try_accept(), Err(Error::Busy)));
    // Go's HTTP listener answers an ordinary request with 503 while full.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = network.clone();
    let serving = tokio::spawn(async move { server.listen(listener).await });
    let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
    socket
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    let mut response = [0; 512];
    assert!(
        tokio::time::timeout(Duration::from_millis(30), socket.read(&mut response))
            .await
            .is_err()
    );
    socket.write_all(b"\r\n").await.unwrap();
    let length = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert!(response[..length].starts_with(b"HTTP/1.1 503 Service Unavailable\r\n"));

    // The incoming limit does not prevent this network from dialing out.
    let (outbound, inbound) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        network.dial_path(FramedStream::new(outbound), peer_key),
        other.accept_path(FramedStream::new(inbound)),
    );
    dialed.unwrap();
    accepted.unwrap();

    let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_address = peer_listener.local_addr().unwrap();
    let peer = other.clone();
    let peer_serving = tokio::spawn(async move { peer.listen(peer_listener).await });
    network
        .dial_endpoint(&format!("ws://{peer_address}/"), peer_key)
        .await
        .unwrap();
    network.close();
    assert!(matches!(pending.await.unwrap(), Err(Error::Closed)));
    serving.await.unwrap().unwrap();
    existing.close();
    other.close();
    peer_serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn silent_websocket_handshake_times_out() {
    use keywire::path::{MAX_WIRE_MESSAGE, Path, WebSocketPath};

    let (existing, other, roster, _, network_id, _, _) = fixtures();
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits: Limits {
            handshake_timeout: Duration::from_millis(100),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = network.clone();
    let serving = tokio::spawn(async move { server.listen(listener).await });
    let client = WebSocketPath::dial(&format!("ws://{address}/"), MAX_WIRE_MESSAGE)
        .await
        .unwrap();
    let mut buffer = [0; 32];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), client.receive(&mut buffer))
            .await
            .unwrap()
            .is_err()
    );
    network.close();
    serving.await.unwrap().unwrap();
    existing.close();
    other.close();
}

#[tokio::test]
async fn network_change_probes_and_closes_silent_connections() {
    use keywire::mux::SessionError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (existing, other, roster, _, network_id, _, peer_key) = fixtures();
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits: Limits {
            probe_timeout: Duration::from_millis(150),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let drop_sends = Arc::new(AtomicBool::new(false));
    let path = DroppablePath {
        inner: FramedStream::new(right),
        drop_sends: drop_sends.clone(),
    };
    let (dialed, accepted) = tokio::join!(
        network.dial_path(FramedStream::new(left), peer_key),
        other.accept_path(path),
    );
    let conn = dialed.unwrap();
    accepted.unwrap();
    drop_sends.store(true, Ordering::Release);
    network.network_changed();
    network.network_changed();
    let error = tokio::time::timeout(Duration::from_secs(2), conn.closed())
        .await
        .unwrap();
    assert!(matches!(error, SessionError::Timeout));
    drop_sends.store(false, Ordering::Release);
    network.close();
    existing.close();
    other.close();
}

#[tokio::test]
async fn network_change_probes_registered_relay_carriers() {
    use keywire::{
        mux::SessionError,
        relay::server::{Config as RelayConfig, Relay},
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let (existing, other, roster, _, network_id, _, _) = fixtures();
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster,
        host_secret: None,
        limits: Limits {
            probe_timeout: Duration::from_millis(150),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let relay = Relay::new(RelayConfig::new(Keypair::from_private([5; 32]))).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let drop_sends = Arc::new(AtomicBool::new(false));
    let remote = DroppablePath {
        inner: FramedStream::new(right),
        drop_sends: drop_sends.clone(),
    };
    let (registered, accepted) = tokio::join!(
        network.register_guest_relay_path(FramedStream::new(left)),
        relay.start(remote, network_id),
    );
    let carrier = registered.unwrap();
    let _session = accepted.unwrap();
    drop_sends.store(true, Ordering::Release);
    network.network_changed();
    network.network_changed();
    let error = tokio::time::timeout(Duration::from_secs(2), carrier.closed())
        .await
        .unwrap();
    assert!(matches!(error, SessionError::Timeout));
    drop_sends.store(false, Ordering::Release);
    network.close();
    relay.close();
    existing.close();
    other.close();
}

#[tokio::test]
async fn repeated_network_change_probes_new_connections_without_waiting() {
    use keywire::mux::SessionError;
    use std::sync::atomic::{AtomicBool, Ordering};

    let (existing, peer, roster, signer, network_id, _, peer_key) = fixtures();
    let third_keypair = Keypair::from_private([3; 32]);
    let third_key = third_keypair.public;
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: (now() + 10) as u64,
            subject_noise_key: third_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "another member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 10).unwrap();
    let config = |keypair, limits| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits,
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let local = Network::new(config(
        Keypair::from_private([1; 32]),
        Limits {
            probe_timeout: Duration::from_millis(400),
            ..Limits::default()
        },
    ))
    .unwrap();
    let third = Network::new(config(third_keypair, Limits::default())).unwrap();
    let first_stalled = Arc::new(AtomicBool::new(false));
    let (a, b) = tokio::io::duplex(131_080);
    let (first, remote) = tokio::join!(
        local.dial_path(FramedStream::new(a), peer_key),
        peer.accept_path(DroppablePath {
            inner: FramedStream::new(b),
            drop_sends: first_stalled.clone()
        }),
    );
    let first = first.unwrap();
    remote.unwrap();
    first_stalled.store(true, Ordering::Release);
    local.network_changed();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let second_stalled = Arc::new(AtomicBool::new(false));
    let (a, b) = tokio::io::duplex(131_080);
    let (second, remote) = tokio::join!(
        local.dial_path(FramedStream::new(a), third_key),
        third.accept_path(DroppablePath {
            inner: FramedStream::new(b),
            drop_sends: second_stalled.clone()
        }),
    );
    let second = second.unwrap();
    remote.unwrap();
    second_stalled.store(true, Ordering::Release);
    local.network_changed();
    assert!(matches!(
        tokio::time::timeout(Duration::from_millis(650), second.closed())
            .await
            .unwrap(),
        SessionError::Timeout
    ));
    assert!(matches!(first.closed().await, SessionError::Timeout));
    first_stalled.store(false, Ordering::Release);
    second_stalled.store(false, Ordering::Release);
    local.close();
    third.close();
    existing.close();
    peer.close();
}

#[tokio::test]
async fn active_network_notifies_watchers_when_owner_silence_changes() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let limits = Limits {
        node_watch_interval: Duration::from_millis(20),
        suspect_after: Duration::from_millis(100),
        ..Limits::default()
    };
    let (owner, network, _, _, _, owner_key, member_key) =
        fixtures_with_limits(vec![], vec![], true, false, limits);
    let (left, right) = tokio::io::duplex(131_080);
    let drop_sends = Arc::new(AtomicBool::new(false));
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(
            DroppablePath {
                inner: FramedStream::new(left),
                drop_sends: drop_sends.clone(),
            },
            member_key,
        ),
        network.accept_path(FramedStream::new(right)),
    );
    let owner_conn = dialed.unwrap();
    let _member_conn = accepted.unwrap();
    let mut watch = network.watch();
    tokio::time::sleep(Duration::from_millis(50)).await;
    watch.borrow_and_update();
    drop_sends.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            watch.changed().await.unwrap();
            if network.path(owner_key).is_none() {
                break;
            }
        }
    })
    .await
    .unwrap();
    watch.borrow_and_update();
    drop_sends.store(false, Ordering::Release);
    let stream = owner_conn.open_stream().await.unwrap();
    stream.write(b"recovered").await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            watch.changed().await.unwrap();
            if network.path(owner_key).is_some() {
                break;
            }
        }
    })
    .await
    .unwrap();
    network.close();
    owner.close();
}

#[tokio::test]
async fn passive_network_selects_silent_owner_paths_without_periodic_notifications() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let (owner, existing, _, _, network_id, owner_key, member_key) = fixtures();
    let network = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: Keypair::from_private([2; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: existing.roster().clone(),
        host_secret: None,
        limits: Limits {
            node_watch_interval: Duration::from_millis(20),
            suspect_after: Duration::from_millis(100),
            probe_timeout: Duration::from_millis(150),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let drop_sends = Arc::new(AtomicBool::new(false));
    let path = DroppablePath {
        inner: FramedStream::new(left),
        drop_sends: drop_sends.clone(),
    };
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(path, member_key),
        network.accept_path(FramedStream::new(right)),
    );
    let owner_conn = dialed.unwrap();
    let member_conn = accepted.unwrap();
    let mut watch = network.watch();
    tokio::time::sleep(Duration::from_millis(50)).await;
    watch.borrow_and_update();
    drop_sends.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while network.path(owner_key).is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(network.connected(owner_key));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!watch.has_changed().unwrap());
    drop_sends.store(false, Ordering::Release);
    let stream = owner_conn.open_stream().await.unwrap();
    stream.write(b"recovered").await.unwrap();
    let recovered = tokio::time::timeout(Duration::from_secs(2), async {
        while network.path(owner_key).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        recovered.is_ok(),
        "silence {:?}, error {:?}",
        member_conn.silence(),
        member_conn.session().error()
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(!watch.has_changed().unwrap());

    // A newly available relay path must replace a silent direct path; the
    // probe of the older path closes it when it still does not answer.
    drop_sends.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while network.path(owner_key).is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let make_config = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network: network_id,
        keypair,
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    let client_config = make_config(Keypair::from_private([2; 32]));
    let server_config = make_config(Keypair::from_private([1; 32]));
    let mut roster = owner.roster().snapshot().unwrap();
    let mut admission = keywire::connection::RosterAdmission {
        roster: &mut roster,
        now_ms: now(),
    };
    let (left, right) = tokio::io::duplex(131_080);
    let (outer, remote_outer) = tokio::join!(
        keywire::connection::dial(
            FramedStream::new(left),
            &client_config,
            owner_key,
            &[],
            keywire::mux::Config::default()
        ),
        keywire::connection::accept(
            FramedStream::new(right),
            &server_config,
            &mut admission,
            keywire::mux::Config::default()
        )
    );
    let (outer, remote_outer) = (outer.unwrap(), remote_outer.unwrap());
    let (wire, remote_wire) = tokio::join!(
        outer
            .session()
            .open_encoded_stream(0, keywire::mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let route = keywire::network::ForwardVia::Relay("wss://relay.example/".into());
    let (replacement, accepted) = tokio::join!(
        network.dial_forwarded_stream(wire.unwrap(), owner_key, route.clone()),
        owner.accept_forwarded_stream(remote_wire.unwrap(), route)
    );
    let replacement = replacement.unwrap();
    accepted.unwrap();
    tokio::time::timeout(Duration::from_secs(2), member_conn.closed())
        .await
        .unwrap();
    assert!(member_conn.error().is_some());
    assert!(replacement.error().is_none());
    assert_eq!(
        network.path(owner_key).unwrap().kind,
        keywire::network::PathKind::Relayed
    );
    outer.close();
    remote_outer.close();
    network.close();
    owner.close();
    existing.close();
}

#[tokio::test]
async fn winning_direct_attempt_cancels_stalled_endpoint() {
    use tokio::io::AsyncReadExt;

    let (a, b, _, signer, network, ak, _) = fixtures();
    let slow = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fast = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow.local_addr().unwrap();
    let fast_addr = fast.local_addr().unwrap();
    let owner = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{slow_addr}/"), format!("ws://{fast_addr}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    b.roster().apply(&[owner], now() + 2).unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let stalled = tokio::spawn(async move {
        let (mut socket, _) = slow.accept().await.unwrap();
        accepted_tx.send(()).unwrap();
        let mut buf = [0; 1024];
        loop {
            match socket.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });
    let server = a.clone();
    let serving = tokio::spawn(async move {
        accepted_rx.await.unwrap();
        server.listen(fast).await
    });
    let stream = tokio::time::timeout(Duration::from_secs(3), b.open_stream(ak, false))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), stalled)
        .await
        .unwrap()
        .unwrap();
    let (_, incoming) = a.accept_stream().await.unwrap();
    stream.write(b"race").await.unwrap();
    let mut bytes = [0; 4];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 4);
    assert_eq!(&bytes, b"race");
    a.close();
    b.close();
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn node_without_paths_is_unreachable() {
    let (owner, member, _, _, _, _, member_key) = fixtures();
    let error = owner.open_stream(member_key, false).await.unwrap_err();
    assert!(matches!(error, Error::Shared(source) if matches!(&*source, Error::Unreachable)));
    let error = member.node([1; 16]).connect().await.unwrap_err();
    assert!(matches!(error, Error::Shared(source) if matches!(&*source, Error::Unreachable)));
    assert!(matches!(
        owner.open_stream([99; 32], false).await,
        Err(Error::Unreachable)
    ));
    owner.close();
    member.close();
}

#[tokio::test]
async fn failed_credential_persistence_refuses_handshake_without_mutation() {
    use keywire::roster::store::{RosterStore, StoreError};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct RefusingStore(AtomicUsize);
    impl RosterStore for RefusingStore {
        fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
            Ok(Vec::new())
        }
        fn save(&self, _: &[Vec<u8>]) -> Result<(), StoreError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(StoreError::Failure("save refused".into()))
        }
    }

    let (source, member, source_roster, _, network, owner_key, member_key) = fixtures();
    let credentials = source_roster
        .snapshot()
        .unwrap()
        .credentials(&member_key, now());
    assert!(!credentials.is_empty());
    let records: Vec<&[u8]> = credentials.iter().map(Vec::as_slice).collect();
    let store = Arc::new(RefusingStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), now()).unwrap();
    let roster = Arc::new(roster);
    let server = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        roster: roster.clone(),
        host_secret: None,
        domain: Default::default(),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let config = HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair: Keypair::from_private([2; 32]),
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        keywire::connection::dial(
            FramedStream::new(left),
            &config,
            owner_key,
            &records,
            keywire::mux::Config::default()
        ),
        server.accept_path(FramedStream::new(right)),
    );
    assert!(dialed.is_err());
    assert!(accepted.is_err());
    assert_eq!(store.0.load(Ordering::SeqCst), 1);
    assert!(roster.snapshot().unwrap().records().is_empty());
    source.close();
    member.close();
    server.close();
}

#[tokio::test]
async fn direct_dial_sends_and_persists_the_full_credential_chain() {
    use keywire::roster::state::Role;

    let (source, old_member, roster, signer, network, owner_key, _) = fixtures();
    let delegated_signer = Signer::from_seed(&[48; 32]);
    let delegated_key = Keypair::from_private([47; 32]);
    let member_pair = Keypair::from_private([49; 32]);
    let member_key = member_pair.public;
    let timestamp = now();
    let delegated = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: timestamp as u64,
            subject_noise_key: delegated_key.public.to_vec().into(),
            subject_signing_key: delegated_signer.public().to_vec().into(),
            node_id: vec![2; 16].into(),
            name: "delegated owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let grant = record::sign(
        &delegated_signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: timestamp as u64 + 1,
            subject_noise_key: member_key.to_vec().into(),
            name: "new member".into(),
            expires_ms: (timestamp + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let applied = roster.apply(&[delegated, grant], timestamp + 1).unwrap();
    assert!(applied.results.iter().all(|result| result.accepted));
    assert!(
        roster
            .snapshot()
            .unwrap()
            .credentials(&member_key, timestamp + 1)
            .len()
            >= 3
    );

    let make_config = |keypair, roster| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair,
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        roster,
        host_secret: None,
        domain: Default::default(),
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let store = Arc::new(MemoryStore::default());
    let (empty, _) = Roster::open(network, "keywire", store.clone(), timestamp).unwrap();
    let receiver =
        Network::new(make_config(Keypair::from_private([1; 32]), Arc::new(empty))).unwrap();
    let sender = Network::new(make_config(member_pair, roster.clone())).unwrap();
    assert!(receiver.roster().snapshot().unwrap().records().is_empty());
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        sender.dial_path(FramedStream::new(left), owner_key),
        receiver.accept_path(FramedStream::new(right))
    );
    let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
    assert_eq!(dialed.peer().unwrap().role, Role::Owner);
    assert_eq!(accepted.peer().unwrap().key, member_key);
    assert_eq!(accepted.peer().unwrap().role, Role::Member);
    assert_eq!(accepted.peer().unwrap().name, "new member");
    let (reopened, _) = Roster::open(network, "keywire", store, timestamp + 1).unwrap();
    assert!(matches!(
        reopened
            .snapshot()
            .unwrap()
            .admit(&member_key, timestamp + 1),
        Some((Role::Member, _))
    ));
    sender.close();
    receiver.close();
    source.close();
    old_member.close();
}

#[tokio::test]
async fn node_resolves_owner_and_reuses_existing_connection() {
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (outgoing, incoming) = (outgoing.unwrap(), incoming.unwrap());
    let node = member.node([1; 16]);
    assert_eq!(node.id(), [1; 16]);
    assert_eq!(node.key().unwrap(), owner_key);
    assert_eq!(
        node.connect().await.unwrap().handshake_hash(),
        outgoing.handshake_hash()
    );
    let stream = node.open_stream(false).await.unwrap();
    let (peer, accepted) = owner.accept_stream().await.unwrap();
    assert_eq!(peer.key, member_key);
    stream.write(b"node").await.unwrap();
    let mut bytes = [0; 4];
    assert_eq!(accepted.read(&mut bytes).await.unwrap(), 4);
    assert_eq!(&bytes, b"node");
    assert!(matches!(
        owner.node([1; 16]).connect().await,
        Err(Error::SelfPeer)
    ));
    assert!(matches!(
        member.node([99; 16]).connect().await,
        Err(Error::NotAdmitted)
    ));
    owner.close();
    member.close();
    incoming.close();
}

#[tokio::test]
async fn node_races_direct_endpoints_and_reports_conflict() {
    let (owner, member, _, signer, network, owner_key, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let update = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec!["ws://127.0.0.1:1/".into(), format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    let node = member.node([1; 16]);
    let server = owner.clone();
    let task = tokio::spawn(async move { server.listen(listener).await });
    let conn = tokio::time::timeout(Duration::from_secs(3), node.connect())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.peer_key(), owner_key);
    let other = Signer::from_seed(&[71; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 3) as u64,
            name: "other owner".into(),
            subject_noise_key: Keypair::from_private([72; 32]).public.to_vec().into(),
            subject_signing_key: other.public().to_vec().into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[grant], now() + 3).unwrap();
    assert!(matches!(node.key(), Err(Error::ConflictedNode)));
    assert!(matches!(node.connect().await, Err(Error::ConflictedNode)));
    assert!(matches!(
        member.open_stream(owner_key, false).await,
        Err(Error::ConflictedNode)
    ));
    owner.close();
    member.close();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn node_conflict_uses_the_last_matching_owner_before_self_check() {
    for other_last in [false, true] {
        let (owner, member, roster, signer, network, owner_key, _) = fixtures();
        let other_signer = (10..=u8::MAX)
            .map(|seed| Signer::from_seed(&[seed; 32]))
            .find(|other| (other.public() > signer.public()) == other_last)
            .unwrap();
        let other_key = Keypair::from_private([92; 32]).public;
        let grant = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 3,
                seq: (now() + 3) as u64,
                name: "other owner".into(),
                subject_noise_key: other_key.to_vec().into(),
                subject_signing_key: other_signer.public().to_vec().into(),
                node_id: vec![1; 16].into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        roster.apply(&[grant], now() + 3).unwrap();
        let snapshot = roster.snapshot().unwrap();
        let matching: Vec<_> = snapshot
            .owners()
            .iter()
            .filter(|entry| entry.node_id == [1; 16])
            .collect();
        assert_eq!(matching.len(), 2);
        assert_eq!(matching[usize::from(other_last)].noise_key, other_key);
        assert_eq!(matching[usize::from(!other_last)].noise_key, owner_key);
        assert!(matching.iter().all(|entry| entry.conflict));
        let node = owner.node([1; 16]);
        let expected = |error| {
            matches!(
                (other_last, error),
                (true, Error::ConflictedNode) | (false, Error::SelfPeer)
            )
        };
        assert!(expected(node.key().unwrap_err()));
        assert!(expected(node.connect().await.unwrap_err()));
        assert!(expected(node.open_stream(false).await.unwrap_err()));
        owner.close();
        member.close();
    }
}

#[tokio::test]
async fn closed_network_preserves_stream_error_precedence() {
    use keywire::network::extension::Extension;
    let extension = Extension::new(16, |_, _| async {}).unwrap();
    let (owner, member, _, _, _, owner_key, member_key) =
        fixtures_with_extensions(vec![extension], vec![]);
    owner.close();
    assert!(matches!(owner.accept_stream().await, Err(Error::Closed)));
    assert!(matches!(owner.try_accept(), Err(Error::Closed)));
    assert!(matches!(
        owner.open_stream(member_key, false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_stream([99; 32], false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_stream(owner_key, false).await,
        Err(Error::SelfPeer)
    ));
    assert!(matches!(
        owner.open_extension_stream(member_key, 16, false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_extension_stream([99; 32], 16, false).await,
        Err(Error::Closed)
    ));
    assert!(matches!(
        owner.open_extension_stream(owner_key, 16, false).await,
        Err(Error::SelfPeer)
    ));
    assert!(matches!(
        owner.open_extension_stream(member_key, 17, false).await,
        Err(Error::NotExtension)
    ));
    member.close();
}

#[tokio::test]
async fn simultaneous_stream_opens_share_one_direct_dial() {
    use keywire::path::{MAX_WIRE_MESSAGE, WebSocketPath};
    let (owner, member, _, signer, network, owner_key, member_key) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let update = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    let server = owner.clone();
    let listener_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let path = WebSocketPath::accept_tcp(socket, MAX_WIRE_MESSAGE)
            .await
            .unwrap();
        let conn = server.accept_path(path).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(250), listener.accept())
                .await
                .is_err()
        );
        conn
    });
    let barrier = Arc::new(tokio::sync::Barrier::new(9));
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let member = member.clone();
        let barrier = barrier.clone();
        callers.spawn(async move {
            barrier.wait().await;
            let stream = member.open_stream(owner_key, false).await.unwrap();
            assert_eq!(stream.write(b"x").await.unwrap(), 1);
            stream
        });
    }
    barrier.wait().await;
    let mut streams = Vec::new();
    for _ in 0..8 {
        let (peer, stream) = tokio::time::timeout(Duration::from_secs(3), owner.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer.key, member_key);
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
        assert_eq!(byte, *b"x");
        streams.push(stream);
    }
    while let Some(result) = callers.join_next().await {
        streams.push(result.unwrap());
    }
    let conn = listener_task.await.unwrap();
    owner.close();
    member.close();
    conn.close();
}

#[tokio::test]
async fn member_expiry_is_applied_at_the_admission_check() {
    let signer = Signer::from_seed(&[9; 32]);
    let network_id = network_id(&signer.public(), "keywire").unwrap();
    let owner_keypair = Keypair::from_private([1; 32]);
    let member_keypair = Keypair::from_private([2; 32]);
    let owner_key = owner_keypair.public;
    let member_key = member_keypair.public;
    let timestamp = now();
    let genesis = record::sign(
        &signer,
        &network_id,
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
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: timestamp as u64,
            subject_noise_key: member_key.to_vec().into(),
            expires_ms: (timestamp - 300_000 + 1000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let make_roster = || {
        let (roster, _) = Roster::open(
            network_id,
            "keywire",
            Arc::new(MemoryStore::default()),
            timestamp,
        )
        .unwrap();
        let result = roster
            .apply(&[genesis.clone(), grant.clone()], timestamp)
            .unwrap();
        assert!(result.results.iter().all(|result| result.accepted));
        Arc::new(roster)
    };
    let roster = make_roster();
    let config = |keypair, roster| Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits {
            admission_check: Duration::from_secs(3),
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let owner = Network::new(config(owner_keypair, roster.clone())).unwrap();
    let member = Network::new(config(member_keypair, make_roster())).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (conn, incoming) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let (conn, incoming) = (conn.unwrap(), incoming.unwrap());
    assert_eq!(incoming.peer_key(), owner_key);
    tokio::time::timeout(Duration::from_secs(2), async {
        while roster
            .snapshot()
            .unwrap()
            .admit(&member_key, now())
            .is_some()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(owner.connected(member_key));
    assert_eq!(owner.peers().len(), 1);
    assert!(owner.path(member_key).is_some());
    let (out, input) = tokio::join!(owner.open_stream(member_key, false), member.accept_stream());
    let (out, (_, input)) = (out.unwrap(), input.unwrap());
    out.write(b"x").await.unwrap();
    let mut data = [0; 1];
    assert_eq!(input.read(&mut data).await.unwrap(), 1);
    assert_eq!(data, *b"x");
    let (out, input) = tokio::join!(member.open_stream(owner_key, false), owner.accept_stream());
    let (out, (peer, input)) = (out.unwrap(), input.unwrap());
    assert_eq!(peer.key, member_key);
    out.write(b"y").await.unwrap();
    assert_eq!(input.read(&mut data).await.unwrap(), 1);
    assert_eq!(data, *b"y");
    tokio::time::timeout(Duration::from_secs(4), conn.closed())
        .await
        .unwrap();
    assert!(!owner.connected(member_key));
    assert!(owner.peers().is_empty());
    owner.close();
    member.close();
}

#[tokio::test]
async fn network_watch_ends_when_the_network_closes() {
    let (owner, member, _, _, _, _, _) = fixtures();
    let mut before = owner.watch();
    owner.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while before.changed().await.is_ok() {}
    })
    .await
    .unwrap();
    let mut after = owner.watch();
    assert!(after.changed().await.is_err());
    member.close();
}

#[tokio::test]
async fn dispatcher_hands_first_ik_message_to_reserved_network_acceptor() {
    use keywire::{connection, noise::Pattern};
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let dial = member.dial_path(FramedStream::new(left), owner_key);
    let accept = async {
        let permit = owner.try_accept().unwrap();
        let path = FramedStream::new(right);
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(first.pattern(), Pattern::Ik);
        permit.accept_first(path, &first).await.unwrap()
    };
    let (dialed, accepted) = tokio::join!(dial, accept);
    let (dialed, accepted) = (dialed.unwrap(), accepted);
    assert_eq!(accepted.peer_key(), member_key);
    assert!(owner.connected(member_key));
    let stream = member.open_stream(owner_key, false).await.unwrap();
    let (peer, incoming) = owner.accept_stream().await.unwrap();
    assert_eq!(peer.key, member_key);
    stream.write(b"dispatch").await.unwrap();
    let mut bytes = [0; 8];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"dispatch");
    dialed.close();
    accepted.close();
    owner.close();
    member.close();
}

#[tokio::test]
async fn dispatcher_retains_forwarding_identity_after_first_message() {
    use keywire::{
        connection,
        network::{ForwardVia, PathKind},
    };
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let dial = member.dial_path(FramedStream::new(left), owner_key);
    let accept = async {
        let permit = owner.try_accept().unwrap();
        let path = FramedStream::new(right);
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        permit
            .accept_forwarded_first(path, &first, ForwardVia::Node([7; 32]))
            .await
            .unwrap()
    };
    let (dialed, accepted) = tokio::join!(dial, accept);
    let dialed = dialed.unwrap();
    assert_eq!(accepted.peer_key(), member_key);
    assert!(accepted.peer().unwrap().forwarded);
    assert_eq!(owner.path(member_key).unwrap().kind, PathKind::Forwarded);
    assert_eq!(owner.path(member_key).unwrap().via, "07".repeat(32));
    dialed.close();
    accepted.close();
    owner.close();
    member.close();
}

#[tokio::test]
async fn automatic_owner_dial_upgrades_a_forwarded_connection() {
    use keywire::{
        connection, mux,
        network::{ForwardVia, PathKind},
    };
    let (owner, member, _, signer, network_id, owner_key, member_key) =
        fixtures_with_options(vec![], vec![], true, false);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let listener_task = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.listen(listener).await })
    };
    let config = HandshakeConfig {
        app: "example.test".into(),
        network: network_id,
        keypair: Keypair::from_private([1; 32]),
        features: 0,
        timeout: Duration::from_secs(10),
        loopback: None,
    };
    let (left, right) = tokio::io::duplex(131_080);
    let dial = connection::dial(
        FramedStream::new(left),
        &config,
        member_key,
        &[],
        mux::Config::default(),
    );
    let accept = async {
        let permit = member.try_accept().unwrap();
        let path = FramedStream::new(right);
        let first = connection::read_first(&path, Duration::from_secs(2))
            .await
            .unwrap();
        permit
            .accept_forwarded_first(path, &first, ForwardVia::Node([9; 32]))
            .await
            .unwrap()
    };
    let (carrier_peer, forwarded) = tokio::join!(dial, accept);
    let carrier_peer = carrier_peer.unwrap();
    assert_eq!(member.path(owner_key).unwrap().kind, PathKind::Forwarded);
    let update = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    let mut events = member.watch();
    tokio::time::timeout(Duration::from_secs(3), async {
        while member
            .path(owner_key)
            .is_none_or(|path| path.kind != PathKind::Direct)
        {
            events.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(member.path(owner_key).unwrap().kind, PathKind::Direct);
    carrier_peer.close();
    forwarded.close();
    owner.close();
    member.close();
    listener_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn owner_carrier_accepts_forwarded_handshake_and_closes_it_with_carrier() {
    use keywire::{connection, mux};
    let (owner, member, _, _, network, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    let accepted = accepted.unwrap();
    let raw = carrier.session().open_service_stream(3).await.unwrap();
    let cfg = HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair: Keypair::from_private([1; 32]),
        features: 1,
        timeout: Duration::from_secs(3),
        loopback: None,
    };
    let nested = tokio::time::timeout(
        Duration::from_secs(3),
        connection::dial(
            FramedStream::from_mux(raw),
            &cfg,
            member_key,
            &[],
            mux::Config::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let outbound = nested.open_stream().await.unwrap();
    outbound.write(b"forwarded").await.unwrap();
    let (peer, inbound) = tokio::time::timeout(Duration::from_secs(3), member.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, owner_key);
    assert!(peer.forwarded);
    assert!(!peer.relayed);
    let mut message = [0; 9];
    assert_eq!(inbound.read(&mut message).await.unwrap(), 9);
    assert_eq!(&message, b"forwarded");
    outbound.close_write().await.unwrap();
    assert_eq!(inbound.read(&mut [0; 1]).await.unwrap(), 0);
    inbound.write(b"reply").await.unwrap();
    inbound.close_write().await.unwrap();
    let mut reply = [0; 5];
    assert_eq!(outbound.read(&mut reply).await.unwrap(), 5);
    assert_eq!(&reply, b"reply");
    assert_eq!(outbound.read(&mut [0; 1]).await.unwrap(), 0);
    accepted.close();
    tokio::time::timeout(Duration::from_secs(3), nested.closed())
        .await
        .unwrap();
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarded_service_rejects_member_carrier_and_full_handshakes() {
    use tokio::io::AsyncReadExt;
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let carrier = dialed.unwrap();
    let reverse = accepted.unwrap();
    let mut rejected = reverse.session().open_service_stream(3).await.unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(3), rejected.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    let mut permits = Vec::new();
    for _ in 0..64 {
        permits.push(member.try_accept().unwrap());
    }
    let mut busy = carrier.session().open_service_stream(3).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(3), busy.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>())
            .is_some_and(|reset| reset.remote)
    );
    drop(permits);
    for pattern in [
        keywire::noise::Pattern::Pair as u8,
        keywire::noise::Pattern::Guest as u8,
        99,
    ] {
        use keywire::path::Path;
        let raw = carrier.session().open_service_stream(3).await.unwrap();
        let path = FramedStream::from_mux(raw);
        let mut first = vec![1, pattern];
        if pattern == keywire::noise::Pattern::Guest as u8 {
            first.resize(96, 0);
        }
        path.send(&first).await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), path.receive(&mut [0; 1]))
                .await
                .unwrap()
                .is_err()
        );
    }
    assert_eq!(reverse.peer_key(), owner_key);
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarded_service_bounds_incomplete_handshakes_per_carrier() {
    use tokio::io::AsyncReadExt;
    let (owner, member, _, _, _, _, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let carrier = dialed.unwrap();
    let _accepted = accepted.unwrap();
    let mut streams = Vec::new();
    for _ in 0..32 {
        streams.push(carrier.session().open_service_stream(3).await.unwrap());
    }
    let mut excess = carrier.session().open_service_stream(3).await.unwrap();
    let mut byte = [0];
    let error = tokio::time::timeout(Duration::from_secs(3), excess.read(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>())
            .is_some_and(|reset| reset.remote)
    );
    streams[0].reset(keywire::mux::CODE_CANCEL).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut replacement = carrier.session().open_service_stream(3).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), replacement.read(&mut byte))
            .await
            .is_err()
    );
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarded_service_rejects_a_node_forwarded_carrier() {
    use keywire::{connection, network::ForwardVia};
    use tokio::io::AsyncReadExt;
    let (owner, member, _, _, _, _, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        async {
            let permit = member.try_accept().unwrap();
            let path = FramedStream::new(right);
            let first = connection::read_first(&path, Duration::from_secs(2))
                .await
                .unwrap();
            permit
                .accept_forwarded_first(path, &first, ForwardVia::Node([7; 32]))
                .await
        }
    );
    let carrier = dialed.unwrap();
    let _accepted = accepted.unwrap();
    let mut stream = carrier.session().open_service_stream(3).await.unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarded_service_checks_carrier_admission_even_when_local_device_is_not_admitted() {
    use keywire::{connection, mux};
    let (owner, member, _, signer, network, _, member_key) = fixtures();
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: member_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[revoke], now() + 1).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    let _accepted = accepted.unwrap();
    let stream = carrier.session().open_service_stream(3).await.unwrap();
    let cfg = HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair: Keypair::from_private([1; 32]),
        features: 1,
        timeout: Duration::from_secs(3),
        loopback: None,
    };
    let nested = tokio::time::timeout(
        Duration::from_secs(3),
        connection::dial(
            FramedStream::from_mux(stream),
            &cfg,
            member_key,
            &[],
            mux::Config::default(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let outgoing = nested.open_stream().await.unwrap();
    outgoing.write(b"test").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(3), member.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert!(peer.forwarded);
    let mut bytes = [0; 4];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"test");
    owner.close();
    member.close();
}

#[tokio::test]
async fn forward_request_checks_carrier_when_local_device_is_not_admitted() {
    use tokio::io::AsyncReadExt;
    let (owner, member, _, signer, network, owner_key, member_key) = fixtures();
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 1) as u64,
            subject_noise_key: member_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[revoke], now() + 1).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, served) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let carrier = dialed.unwrap();
    let served = served.unwrap();
    let target = [99; 32];
    served
        .session()
        .register_service(2, move |mut stream| {
            tokio::spawn(async move {
                let mut request = [0; 32];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, target);
                stream.reply_and_close(4).unwrap();
            });
        })
        .unwrap();
    let result = member.dial_via_node(&carrier, target).await;
    assert!(matches!(result, Err(Error::Forward { source, .. }) if matches!(*source, Error::Busy)));
    owner.close();
    member.close();
}

#[tokio::test]
async fn owner_forwards_between_members_and_revocation_resets_the_pipe() {
    for reverse in [false, true] {
        exercise_forwarded_members(reverse).await;
    }
}

async fn exercise_forwarded_members(reverse_first: bool) {
    let (owner, requester, owner_roster, signer, network, owner_key, requester_key) = fixtures();
    let target_pair = Keypair::from_private([44; 32]);
    let target_key = target_pair.public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: target_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "target".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster
        .apply(std::slice::from_ref(&grant), now() + 2)
        .unwrap();
    requester.roster().apply(&[grant], now() + 2).unwrap();
    let target = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: target_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: owner_roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (requester_carrier, owner_requester) = tokio::join!(
        requester.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (_requester_carrier, _owner_requester) =
        (requester_carrier.unwrap(), owner_requester.unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (target_carrier, owner_target) = tokio::join!(
        target.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (_target_carrier, _owner_target) = (target_carrier.unwrap(), owner_target.unwrap());
    let (source, source_key, destination, destination_key) = if reverse_first {
        (&target, target_key, &requester, requester_key)
    } else {
        (&requester, requester_key, &target, target_key)
    };
    let outgoing = tokio::time::timeout(
        Duration::from_secs(3),
        source.open_stream(destination_key, false),
    )
    .await
    .unwrap()
    .unwrap();
    outgoing.write(b"request").await.unwrap();
    let (peer, incoming) =
        tokio::time::timeout(Duration::from_secs(3), destination.accept_stream())
            .await
            .unwrap()
            .unwrap();
    assert!(peer.forwarded && !peer.relayed);
    assert_eq!(peer.role, keywire::network::StreamPeerRole::Member);
    for path in [
        requester.path(target_key).unwrap(),
        target.path(requester_key).unwrap(),
    ] {
        assert_eq!(path.kind, keywire::network::PathKind::Forwarded);
        assert_eq!(path.via, hex::encode(owner_key));
    }
    let mut bytes = [0; 7];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 7);
    assert_eq!(&bytes, b"request");
    incoming.write(b"response").await.unwrap();
    let mut response = [0; 8];
    assert_eq!(outgoing.read(&mut response).await.unwrap(), 8);
    assert_eq!(&response, b"response");
    let reverse = destination.open_stream(source_key, false).await.unwrap();
    reverse.write(b"reverse").await.unwrap();
    let (reverse_peer, reverse_incoming) =
        tokio::time::timeout(Duration::from_secs(3), source.accept_stream())
            .await
            .unwrap()
            .unwrap();
    assert!(reverse_peer.forwarded && !reverse_peer.relayed);
    assert_eq!(reverse_peer.role, keywire::network::StreamPeerRole::Member);
    let mut reverse_bytes = [0; 7];
    assert_eq!(reverse_incoming.read(&mut reverse_bytes).await.unwrap(), 7);
    assert_eq!(&reverse_bytes, b"reverse");
    reverse_incoming.write(b"back").await.unwrap();
    let mut back = [0; 4];
    assert_eq!(reverse.read(&mut back).await.unwrap(), 4);
    assert_eq!(&back, b"back");
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 3) as u64,
            subject_noise_key: target_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[revoke], now() + 3).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), outgoing.read(&mut [0; 1]))
            .await
            .unwrap()
            .is_err()
    );
    owner.close();
    requester.close();
    target.close();
}

#[tokio::test]
async fn owner_cannot_open_stream_to_an_offline_member_or_self() {
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let error = owner.open_stream(member_key, false).await.unwrap_err();
    assert!(matches!(error, Error::Shared(source) if matches!(&*source, Error::Unreachable)));
    assert!(matches!(
        owner.open_stream(owner_key, false).await,
        Err(Error::SelfPeer)
    ));
    owner.close();
    member.close();
}

#[tokio::test]
async fn member_dial_reports_unreachable_without_an_eligible_carrier() {
    fn unreachable(error: &Error) -> bool {
        match error {
            Error::Shared(inner) => unreachable(inner),
            Error::Unreachable | Error::UnreachableCause(_) => true,
            _ => false,
        }
    }
    fn not_admitted(error: &Error) -> bool {
        match error {
            Error::Shared(inner) => not_admitted(inner),
            Error::UnreachableCause(inner) | Error::Forward { source: inner, .. } => {
                not_admitted(inner)
            }
            Error::NotAdmitted => true,
            _ => false,
        }
    }
    let (owner, member, owner_roster, signer, network, owner_key, member_key) = fixtures();
    let target_pair = Keypair::from_private([73; 32]);
    let target_key = target_pair.public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: target_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "target".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster
        .apply(std::slice::from_ref(&grant), now() + 2)
        .unwrap();
    member.roster().apply(&[grant], now() + 2).unwrap();
    let target = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: target_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: owner_roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (target_conn, accepted) = tokio::join!(
        target.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let target_conn = target_conn.unwrap();
    accepted.unwrap();
    assert!(unreachable(
        &member.open_stream(target_key, false).await.unwrap_err()
    ));
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, accepted) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let carrier = carrier.unwrap();
    accepted.unwrap();
    target_conn.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while owner.connected(target_key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(unreachable(
        &member.open_stream(target_key, false).await.unwrap_err()
    ));
    let (left, right) = tokio::io::duplex(131_080);
    let (target_conn, accepted) = tokio::join!(
        target.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    target_conn.unwrap();
    accepted.unwrap();
    assert!(unreachable(
        &member.open_stream([99; 32], false).await.unwrap_err()
    ));
    for key in [[99; 32], member_key] {
        assert!(matches!(
            keywire::forward::request(carrier.session(), &key, Duration::from_secs(2)).await,
            Err(keywire::forward::Error::NotAdmitted)
        ));
    }
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 3) as u64,
            subject_noise_key: target_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[revoke], now() + 3).unwrap();
    assert!(
        member
            .roster()
            .snapshot()
            .unwrap()
            .admit(&target_key, now())
            .is_some()
    );
    let error = member.open_stream(target_key, false).await.unwrap_err();
    assert!(unreachable(&error));
    assert!(not_admitted(&error));
    owner.close();
    member.close();
    target.close();
}

#[tokio::test]
async fn owner_reaches_member_through_another_owner_and_reuses_connection() {
    let (carrier, member, roster, signer, network, carrier_key, member_key) = fixtures();
    let other_keypair = Keypair::from_private([71; 32]);
    let other_key = other_keypair.public;
    let other_signer = Signer::from_seed(&[72; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            subject_noise_key: other_key.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![7; 16].into(),
            name: "other owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster
        .apply(std::slice::from_ref(&grant), now() + 2)
        .unwrap();
    member.roster().apply(&[grant], now() + 2).unwrap();
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: other_keypair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    for network in [&other, &member] {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            network.dial_path(FramedStream::new(left), carrier_key),
            carrier.accept_path(FramedStream::new(right))
        );
        dialed.unwrap();
        accepted.unwrap();
    }
    let outgoing = other.open_stream(member_key, false).await.unwrap();
    outgoing.write(b"request").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(3), member.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert!(peer.forwarded && !peer.relayed);
    assert_eq!(peer.role, keywire::network::StreamPeerRole::Owner);
    assert_eq!(
        member.path(other_key).unwrap().via,
        hex::encode(carrier_key)
    );
    let mut request = [0; 7];
    assert_eq!(incoming.read(&mut request).await.unwrap(), 7);
    assert_eq!(&request, b"request");
    incoming.write(b"reply").await.unwrap();
    let mut reply = [0; 5];
    assert_eq!(outgoing.read(&mut reply).await.unwrap(), 5);
    assert_eq!(&reply, b"reply");
    let reverse = member.open_stream(other_key, false).await.unwrap();
    reverse.write(b"back").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(3), other.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert!(peer.forwarded && !peer.relayed);
    assert_eq!(peer.role, keywire::network::StreamPeerRole::Member);
    let mut back = [0; 4];
    assert_eq!(incoming.read(&mut back).await.unwrap(), 4);
    assert_eq!(&back, b"back");
    assert_eq!(
        other.path(member_key).unwrap().via,
        hex::encode(carrier_key)
    );
    carrier.close();
    other.close();
    member.close();
}

#[tokio::test]
async fn node_uses_forwarded_connection_then_direct_then_forwarded_again() {
    use keywire::network::PathKind;

    let (carrier, unused_member, roster, signer, network, carrier_key, _) = fixtures();
    let keys = [
        Keypair::from_private([71; 32]),
        Keypair::from_private([72; 32]),
    ];
    let mut nodes = Vec::new();
    for (index, keypair) in keys.iter().enumerate() {
        let owner_signer = Signer::from_seed(&[80 + index as u8; 32]);
        let grant = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 3,
                seq: (now() + index as i64 + 2) as u64,
                subject_noise_key: keypair.public.to_vec().into(),
                subject_signing_key: owner_signer.public().to_vec().into(),
                node_id: vec![7 + index as u8; 16].into(),
                name: format!("owner {index}"),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        roster.apply(&[grant], now() + index as i64 + 2).unwrap();
        nodes.push(
            Network::new(Config {
                stun: Vec::new(),
                handshake: HandshakeConfig {
                    app: "example.test".into(),
                    network,
                    keypair: keypair.clone(),
                    features: 0,
                    timeout: Duration::from_secs(10),
                    loopback: None,
                },
                roster: roster.clone(),
                domain: Default::default(),
                host_secret: None,
                limits: Limits::default(),
                compression: Mode::Auto,
                passive: true,
                extensions: vec![],
            })
            .unwrap(),
        );
    }
    for node in &nodes {
        let (left, right) = tokio::io::duplex(131_080);
        let (dialed, accepted) = tokio::join!(
            node.dial_path(FramedStream::new(left), carrier_key),
            carrier.accept_path(FramedStream::new(right))
        );
        dialed.unwrap();
        accepted.unwrap();
    }
    let target = nodes[0].node([8; 16]);
    let forwarded = tokio::time::timeout(Duration::from_secs(3), target.connect())
        .await
        .unwrap()
        .unwrap();
    assert!(forwarded.peer().unwrap().forwarded);
    assert_eq!(
        target.connect().await.unwrap().handshake_hash(),
        forwarded.handshake_hash()
    );
    let stream = target.open_stream(false).await.unwrap();
    let (peer, incoming) = nodes[1].accept_stream().await.unwrap();
    assert!(peer.forwarded);
    stream.write(b"forwarded").await.unwrap();
    let mut bytes = [0; 9];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), 9);
    assert_eq!(&bytes, b"forwarded");
    drop(stream);
    drop(incoming);
    let (left, right) = tokio::io::duplex(131_080);
    let (direct, incoming_direct) = tokio::join!(
        nodes[0].dial_path(FramedStream::new(left), keys[1].public),
        nodes[1].accept_path(FramedStream::new(right))
    );
    let direct = direct.unwrap();
    let incoming_direct = incoming_direct.unwrap();
    assert_eq!(
        nodes[0].path(keys[1].public).unwrap().kind,
        PathKind::Direct
    );
    assert_eq!(
        target.connect().await.unwrap().handshake_hash(),
        direct.handshake_hash()
    );
    direct.close();
    incoming_direct.close();
    tokio::time::timeout(Duration::from_secs(2), direct.closed())
        .await
        .unwrap();
    let fallback = tokio::time::timeout(Duration::from_secs(3), target.connect())
        .await
        .unwrap()
        .unwrap();
    assert!(fallback.peer().unwrap().forwarded);
    assert_ne!(fallback.handshake_hash(), direct.handshake_hash());
    assert_ne!(fallback.handshake_hash(), forwarded.handshake_hash());
    for node in nodes {
        node.close();
    }
    carrier.close();
    unused_member.close();
}

#[tokio::test]
async fn forwarding_refuses_requester_and_forwarder_as_targets() {
    let (owner, member, roster, signer, network, owner_key, member_key) = fixtures();
    let offline = Keypair::from_private([85; 32]).public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            subject_noise_key: offline.to_vec().into(),
            subject_signing_key: Signer::from_seed(&[86; 32]).public().to_vec().into(),
            node_id: vec![8; 16].into(),
            name: "offline owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 2).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, accepted) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right)),
    );
    let carrier = carrier.unwrap();
    let _accepted = accepted.unwrap();
    for target in [member_key, owner_key] {
        let error = member.dial_via_node(&carrier, target).await.unwrap_err();
        assert!(
            matches!(error, Error::Forward { source, .. } if matches!(*source, Error::NotAdmitted)),
            "forwarding target should be refused as not admitted"
        );
    }
    assert!(matches!(
        member.dial_via_node(&carrier, offline).await,
        Err(Error::Forward { source, .. }) if matches!(*source, Error::Unreachable)
    ));
    assert!(matches!(
        member.open_stream(member_key, false).await,
        Err(Error::SelfPeer)
    ));
    member.close();
    owner.close();
}

#[tokio::test]
async fn forwarding_service_reports_refusals_and_bounds_concurrent_requests() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (owner, member, owner_roster, signer, network, owner_key, member_key) = fixtures();
    let target_key = Keypair::from_private([45; 32]).public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: target_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "offline".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[grant], now() + 2).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (client, server) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = client.unwrap();
    let server = server.unwrap();
    for (target, expected) in [
        ([99; 32], 2),
        (owner_key, 2),
        (member_key, 2),
        (target_key, 3),
    ] {
        let mut stream = client.session().open_service_stream(2).await.unwrap();
        stream.write_all(&target).await.unwrap();
        let mut status = [0];
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut status))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status[0], expected);
    }
    let mut refused = server.session().open_service_stream(2).await.unwrap();
    let mut status = [0];
    tokio::time::timeout(Duration::from_secs(3), refused.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 5);
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(client.session().open_service_stream(2).await.unwrap());
    }
    let mut excess = client.session().open_service_stream(2).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), excess.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 4);
    held[0].reset(keywire::mux::CODE_CANCEL).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut resumed = client.session().open_service_stream(2).await.unwrap();
    resumed.write_all(&target_key).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), resumed.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 3);
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarding_resets_truncated_and_timed_out_targets() {
    use keywire::mux::{CODE_CANCEL, ResetError};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let limits = Limits {
        forward_setup_timeout: Duration::from_millis(100),
        ..Limits::default()
    };
    let (owner, member, _, _, _, owner_key, _) =
        fixtures_with_limits(vec![], vec![], true, true, limits);
    let (left, right) = tokio::io::duplex(131_080);
    let (client, server) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let client = client.unwrap();
    let _server = server.unwrap();

    for truncated in [true, false] {
        let mut stream = client.session().open_service_stream(2).await.unwrap();
        stream.write_all(&[1]).await.unwrap();
        if truncated {
            stream.close_write().unwrap();
        }
        let mut status = [0];
        let error = tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut status))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<ResetError>()),
            Some(&ResetError {
                code: CODE_CANCEL,
                remote: true,
            })
        );
    }
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarding_network_limit_and_setup_timeout_release_slots() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let limits = Limits {
        forwards_per_network: 1,
        forward_setup_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let (owner, member, roster, signer, network, owner_key, _) =
        fixtures_with_limits(vec![], vec![], true, true, limits);
    let pair = Keypair::from_private([46; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: pair.public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "second".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 2).unwrap();
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (a, a_remote) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (a, _a_remote) = (a.unwrap(), a_remote.unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (b, b_remote) = tokio::join!(
        other.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (b, _b_remote) = (b.unwrap(), b_remote.unwrap());
    let mut held = a.session().open_service_stream(2).await.unwrap();
    held.write_all(&[7]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut excess = b.session().open_service_stream(2).await.unwrap();
    let mut status = [0];
    tokio::time::timeout(Duration::from_secs(3), excess.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 4);
    assert!(
        tokio::time::timeout(Duration::from_secs(3), held.read(&mut status))
            .await
            .unwrap()
            .is_err()
    );
    let mut after = b.session().open_service_stream(2).await.unwrap();
    after.write_all(&[99; 32]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), after.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 2);
    owner.close();
    member.close();
    other.close();
}

#[tokio::test]
async fn forwarding_service_rejects_a_node_forwarded_requester() {
    use keywire::{connection, network::ForwardVia};
    use tokio::io::AsyncReadExt;
    let (owner, member, _, _, _, owner_key, _) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        async {
            let permit = owner.try_accept().unwrap();
            let path = FramedStream::new(right);
            let first = connection::read_first(&path, Duration::from_secs(2))
                .await
                .unwrap();
            permit
                .accept_forwarded_first(path, &first, ForwardVia::Node([7; 32]))
                .await
        }
    );
    let dialed = dialed.unwrap();
    let _accepted = accepted.unwrap();
    let mut stream = dialed.session().open_service_stream(2).await.unwrap();
    let mut status = [0];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 5);
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarded_handshake_merges_credentials_for_an_unknown_member() {
    use keywire::network::PathKind;
    let (owner, member, owner_roster, signer, network, owner_key, member_key) = fixtures();
    let target_pair = Keypair::from_private([47; 32]);
    let target_key = target_pair.public;
    let target_signer = Signer::from_seed(&[48; 32]);
    let genesis = record::sign(
        &signer,
        &network,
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
    let target_grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            subject_noise_key: target_key.to_vec().into(),
            subject_signing_key: target_signer.public().to_vec().into(),
            name: "target".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster
        .apply(std::slice::from_ref(&target_grant), now() + 2)
        .unwrap();
    member
        .roster()
        .apply(std::slice::from_ref(&target_grant), now() + 2)
        .unwrap();
    let (target_roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    target_roster
        .apply(&[genesis, target_grant], now() + 2)
        .unwrap();
    let target_roster = Arc::new(target_roster);
    assert!(
        target_roster
            .snapshot()
            .unwrap()
            .admit(&member_key, now())
            .is_none()
    );
    let target = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: target_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: target_roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (member_carrier, owner_member) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (member_carrier, _owner_member) = (member_carrier.unwrap(), owner_member.unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (target_carrier, owner_target) = tokio::join!(
        target.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (_target_carrier, _owner_target) = (target_carrier.unwrap(), owner_target.unwrap());
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        member.dial_via_node(&member_carrier, target_key),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        target_roster
            .snapshot()
            .unwrap()
            .admit(&member_key, now())
            .is_some()
    );
    assert_eq!(member.path(target_key).unwrap().kind, PathKind::Forwarded);
    let stream = conn.open_stream().await.unwrap();
    stream.write(b"credential").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(3), target.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert!(peer.forwarded);
    assert_eq!(peer.key, member_key);
    assert_eq!(peer.role, keywire::roster::state::Role::Member);
    let mut bytes = [0; 10];
    assert_eq!(incoming.read(&mut bytes).await.unwrap(), bytes.len());
    assert_eq!(&bytes, b"credential");
    owner.close();
    member.close();
    target.close();
}

#[tokio::test]
async fn forwarded_handshake_times_out_and_rejects_unknown_identity() {
    use keywire::{connection, mux};
    use tokio::io::AsyncReadExt;
    let limits = Limits {
        handshake_timeout: Duration::from_millis(150),
        ..Limits::default()
    };
    let (owner, member, _, _, network, _, member_key) =
        fixtures_with_limits(vec![], vec![], true, true, limits);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let carrier = dialed.unwrap();
    let _accepted = accepted.unwrap();
    let mut idle = carrier.session().open_service_stream(3).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), idle.read(&mut [0; 1]))
            .await
            .unwrap()
            .is_err()
    );
    let raw = carrier.session().open_service_stream(3).await.unwrap();
    let unknown = HandshakeConfig {
        app: "example.test".into(),
        network,
        keypair: Keypair::from_private([49; 32]),
        features: 1,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    assert!(
        tokio::time::timeout(
            Duration::from_secs(3),
            connection::dial(
                FramedStream::from_mux(raw),
                &unknown,
                member_key,
                &[],
                mux::Config::default()
            )
        )
        .await
        .unwrap()
        .is_err()
    );
    owner.close();
    member.close();
}

#[tokio::test]
async fn forwarded_connections_end_with_either_carrier_network_or_stream() {
    let limits = Limits {
        forwards_per_conn: 1,
        forwards_per_network: 1,
        ..Limits::default()
    };
    for end in ["requester", "carrier", "network", "revocation", "stream"] {
        let (owner, member, roster, signer, network, owner_key, member_key) =
            fixtures_with_limits(vec![], vec![], true, true, limits.clone());
        let target_pair = Keypair::from_private([50; 32]);
        let target_key = target_pair.public;
        let grant = record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 1,
                seq: (now() + 2) as u64,
                subject_noise_key: target_key.to_vec().into(),
                expires_ms: (now() + 3_600_000) as u64,
                name: "target".into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap();
        roster
            .apply(std::slice::from_ref(&grant), now() + 2)
            .unwrap();
        member.roster().apply(&[grant], now() + 2).unwrap();
        let target = Network::new(Config {
            stun: Vec::new(),
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network,
                keypair: target_pair,
                features: 1,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            roster: roster.clone(),
            domain: Default::default(),
            host_secret: None,
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let (left, right) = tokio::io::duplex(131_080);
        let (requester, requester_remote) = tokio::join!(
            member.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right))
        );
        let (requester, _requester_remote) = (requester.unwrap(), requester_remote.unwrap());
        let (left, right) = tokio::io::duplex(131_080);
        let (carrier, carrier_remote) = tokio::join!(
            target.dial_path(FramedStream::new(left), owner_key),
            owner.accept_path(FramedStream::new(right))
        );
        let (carrier, _carrier_remote) = (carrier.unwrap(), carrier_remote.unwrap());
        if end == "stream" {
            for _ in 0..keywire::forward::FORWARDS_PER_CONNECTION {
                let mut stream = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        match keywire::forward::request(
                            requester.session(),
                            &target_key,
                            Duration::from_secs(1),
                        )
                        .await
                        {
                            Ok(stream) => break stream,
                            Err(keywire::forward::Error::Busy) => tokio::task::yield_now().await,
                            Err(error) => panic!("forward setup failed: {error}"),
                        }
                    }
                })
                .await
                .unwrap();
                stream.reset(keywire::mux::CODE_CANCEL).unwrap();
            }
        }
        let forwarded = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match member.dial_via_node(&requester, target_key).await {
                    Ok(conn) => break conn,
                    Err(Error::Forward { source, .. }) if matches!(*source, Error::Busy) => {
                        tokio::task::yield_now().await;
                    }
                    Err(error) => panic!("forwarded dial failed: {error}"),
                }
            }
        })
        .await
        .unwrap();
        let stream = forwarded.open_stream().await.unwrap();
        stream.write(b"x").await.unwrap();
        let (_, incoming) = tokio::time::timeout(Duration::from_secs(3), target.accept_stream())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(incoming.read(&mut [0]).await.unwrap(), 1);
        match end {
            "requester" => requester.close(),
            "carrier" => carrier.close(),
            "network" => owner.close(),
            "revocation" => {
                let revoke = record::sign(
                    &signer,
                    &network,
                    &RecordPayload {
                        kind: 2,
                        seq: (now() + 3) as u64,
                        subject_noise_key: member_key.to_vec().into(),
                        ..Default::default()
                    },
                    "keywire",
                )
                .unwrap();
                roster.apply(&[revoke], now() + 3).unwrap();
            }
            "stream" => forwarded.close(),
            _ => unreachable!(),
        }
        tokio::time::timeout(Duration::from_secs(3), forwarded.closed())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), incoming.read(&mut [0]))
                .await
                .unwrap()
                .is_err(),
            "{end}"
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            while target.connected(member_key) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        if end == "stream" {
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    match member.dial_via_node(&requester, target_key).await {
                        Ok(replacement) => {
                            replacement.close();
                            break;
                        }
                        Err(Error::Forward { source, .. }) if matches!(*source, Error::Busy) => {
                            tokio::task::yield_now().await
                        }
                        Err(error) => panic!("replacement failed: {error}"),
                    }
                }
            })
            .await
            .unwrap();
        }
        owner.close();
        member.close();
        target.close();
    }
}

#[tokio::test]
async fn owner_does_not_forward_to_a_node_forwarded_target() {
    use keywire::{connection, network::ForwardVia};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (owner, member, roster, signer, network, owner_key, member_key) = fixtures();
    let requester_pair = Keypair::from_private([51; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: requester_pair.public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "requester".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 2).unwrap();
    let requester = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: requester_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        async {
            let permit = owner.try_accept().unwrap();
            let path = FramedStream::new(right);
            let first = connection::read_first(&path, Duration::from_secs(2))
                .await
                .unwrap();
            permit
                .accept_forwarded_first(path, &first, ForwardVia::Node([8; 32]))
                .await
        }
    );
    let (_dialed, _accepted) = (dialed.unwrap(), accepted.unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        requester.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (dialed, _accepted) = (dialed.unwrap(), accepted.unwrap());
    let mut raw = dialed.session().open_service_stream(2).await.unwrap();
    raw.write_all(&member_key).await.unwrap();
    let mut status = [0];
    tokio::time::timeout(Duration::from_secs(3), raw.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status[0], 3);
    owner.close();
    member.close();
    requester.close();
}

#[tokio::test]
async fn forwarded_limit_counts_established_connections_and_handshakes_together() {
    use keywire::{connection, mux};
    use tokio::io::AsyncReadExt;
    let (owner, member, _, signer, network, _, member_key) = fixtures();
    let mut records = Vec::with_capacity(31);
    for index in 0..31_u8 {
        let key = Keypair::from_private([60 + index; 32]).public;
        records.push(
            record::sign(
                &signer,
                &network,
                &RecordPayload {
                    kind: 1,
                    seq: (now() + i64::from(index) + 2) as u64,
                    subject_noise_key: key.to_vec().into(),
                    expires_ms: (now() + 3_600_000) as u64,
                    name: "device".into(),
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap(),
        );
    }
    member.roster().apply(&records, now() + 40).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        owner.dial_path(FramedStream::new(left), member_key),
        member.accept_path(FramedStream::new(right))
    );
    let carrier = dialed.unwrap();
    let _accepted = accepted.unwrap();
    let mut established = Vec::with_capacity(31);
    for index in 0..31_u8 {
        let stream = carrier.session().open_service_stream(3).await.unwrap();
        let cfg = HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([60 + index; 32]),
            features: 0,
            timeout: Duration::from_secs(3),
            loopback: None,
        };
        let conn = tokio::time::timeout(
            Duration::from_secs(3),
            connection::dial(
                FramedStream::from_mux(stream),
                &cfg,
                member_key,
                &[],
                mux::Config::default(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        established.push(conn);
    }
    let mut idle = carrier.session().open_service_stream(3).await.unwrap();
    let mut excess = carrier.session().open_service_stream(3).await.unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(3), excess.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    established[0].close();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut replacement = carrier.session().open_service_stream(3).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), replacement.read(&mut byte))
            .await
            .is_err()
    );
    idle.reset(keywire::mux::CODE_CANCEL).unwrap();
    owner.close();
    member.close();
}

#[tokio::test]
async fn unknown_dialed_peer_stays_connected_until_revoked() {
    let (_unused, server, _, signer, network, owner_key, server_key) = fixtures();
    let genesis = record::sign(
        &signer,
        &network,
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
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    roster.apply(&[genesis], now()).unwrap();
    let roster = Arc::new(roster);
    let client = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
    let serving = {
        let server = server.clone();
        tokio::spawn(async move { server.listen(listener).await })
    };
    let dialed = client.dial_endpoint(&endpoint, server_key).await.unwrap();
    assert!(dialed.peer().is_none());
    assert_eq!(dialed.peer_key(), server_key);
    assert!(client.connected(server_key));
    assert_eq!(client.peer_connections().len(), 1);
    assert_eq!(client.peer_connections()[0].key, server_key);
    assert!(client.peer_connections()[0].peer.is_none());
    let peers = client.peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer.key, server_key);
    assert_eq!(
        peers[0].peer.role,
        keywire::network::StreamPeerRole::Unknown
    );
    assert_eq!(peers[0].path.kind, keywire::network::PathKind::Direct);
    {
        use tokio::io::AsyncReadExt;
        let carrier = server.node([1; 16]).connect().await.unwrap();
        let mut signal = carrier.session().open_service_stream(7).await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(2), signal.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: keywire::mux::CODE_CANCEL,
                remote: true
            })
        );
    }
    let outgoing = client.open_stream(server_key, false).await.unwrap();
    outgoing.write(b"request").await.unwrap();
    let (peer, incoming) = server.accept_stream().await.unwrap();
    assert_eq!(peer.key, owner_key);
    let mut data = [0; 7];
    assert_eq!(incoming.read(&mut data).await.unwrap(), 7);
    assert_eq!(&data, b"request");
    incoming.write(&data).await.unwrap();
    let mut echoed = [0; 7];
    assert_eq!(outgoing.read(&mut echoed).await.unwrap(), 7);
    assert_eq!(&echoed, b"request");
    let reverse = server.open_stream(owner_key, false).await.unwrap();
    reverse.write(b"reply").await.unwrap();
    let (unknown, inbound) = client.accept_any_stream().await.unwrap();
    assert!(unknown.is_none());
    assert_eq!(inbound.peer_key(), server_key);
    let mut data = [0; 5];
    assert_eq!(inbound.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"reply");
    let reverse = server.open_stream(owner_key, false).await.unwrap();
    reverse.write(b"again").await.unwrap();
    let (unknown, inbound) = tokio::time::timeout(Duration::from_secs(2), client.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unknown.key, server_key);
    assert_eq!(unknown.role, keywire::network::StreamPeerRole::Unknown);
    assert!(unknown.name.is_empty());
    assert_eq!(unknown.node, [0; 16]);
    assert!(!unknown.forwarded && !unknown.relayed);
    let mut data = [0; 5];
    assert_eq!(inbound.read(&mut data).await.unwrap(), 5);
    assert_eq!(&data, b"again");
    let unrelated = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: Keypair::from_private([55; 32]).public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "other".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[unrelated], now() + 2).unwrap();
    assert!(client.connected(server_key));
    let other_pair = Keypair::from_private([55; 32]);
    let other_key = other_pair.public;
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: other_pair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (known, known_remote) = tokio::join!(
        client.dial_path(FramedStream::new(left), other_key),
        other.accept_path(FramedStream::new(right))
    );
    let known = known.unwrap();
    let known_remote = known_remote.unwrap();
    let kept_pair = Keypair::from_private([56; 32]);
    let kept_key = kept_pair.public;
    let kept_grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: kept_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "kept".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[kept_grant], now() + 3).unwrap();
    let kept = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: kept_pair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (kept_conn, kept_remote) = tokio::join!(
        client.dial_path(FramedStream::new(left), kept_key),
        kept.accept_path(FramedStream::new(right))
    );
    let kept_conn = kept_conn.unwrap();
    let kept_remote = kept_remote.unwrap();
    let unrelated_revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 3) as u64,
            subject_noise_key: other_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[unrelated_revoke], now() + 3).unwrap();
    assert!(!client.connected(other_key));
    assert!(client.connected(server_key));
    assert!(client.connected(kept_key));
    assert!(kept_conn.error().is_none() && kept_remote.error().is_none());
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(known.closed(), known_remote.closed());
    })
    .await
    .unwrap();
    other.close();
    kept.close();
    tokio::time::timeout(Duration::from_secs(2), kept_conn.closed())
        .await
        .unwrap();
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: server_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "server".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 3).unwrap();
    assert!(dialed.admitted().is_some());
    assert!(dialed.peer().is_none());
    assert_eq!(
        client.peers()[0].peer.role,
        keywire::network::StreamPeerRole::Unknown
    );
    let reverse = server.open_stream(owner_key, false).await.unwrap();
    reverse.write(b"after").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), client.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.role, keywire::network::StreamPeerRole::Unknown);
    assert_eq!(incoming.read(&mut [0; 5]).await.unwrap(), 5);
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 4) as u64,
            subject_noise_key: server_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 4).unwrap();
    assert!(!client.connected(server_key));
    assert!(dialed.error().is_some());
    client.close();
    server.close();
    serving.await.unwrap().unwrap();
}

#[tokio::test]
async fn unknown_dials_are_bounded_and_revocation_closes_unadmitted_peer() {
    let (_unused, first, server_roster, signer, network, owner_key, first_key) = fixtures();
    let second_pair = Keypair::from_private([56; 32]);
    let second_key = second_pair.public;
    let second = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: second_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: server_roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let genesis = record::sign(
        &signer,
        &network,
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
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    roster.apply(&[genesis], now()).unwrap();
    let roster = Arc::new(roster);
    let client = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits {
            unadmitted_conns: 1,
            ..Limits::default()
        },
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (first_conn, accepted) = tokio::join!(
        client.dial_path(FramedStream::new(left), first_key),
        first.accept_path(FramedStream::new(right))
    );
    let (first_conn, _accepted) = (first_conn.unwrap(), accepted.unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (refused, _) = tokio::join!(
        client.dial_path(FramedStream::new(left), second_key),
        second.accept_path(FramedStream::new(right))
    );
    assert!(matches!(refused, Err(Error::Busy)));
    first_conn.close();
    let (left, right) = tokio::io::duplex(131_080);
    let (second_conn, accepted) = tokio::join!(
        client.dial_path(FramedStream::new(left), second_key),
        second.accept_path(FramedStream::new(right))
    );
    let (second_conn, _accepted) = (second_conn.unwrap(), accepted.unwrap());
    assert!(second_conn.peer().is_none());
    let unrelated = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 1) as u64,
            subject_noise_key: Keypair::from_private([58; 32]).public.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "other".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[unrelated], now() + 1).unwrap();
    assert!(client.connected(second_key));
    let revoke = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 2,
            seq: (now() + 2) as u64,
            subject_noise_key: second_key.to_vec().into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[revoke], now() + 2).unwrap();
    assert!(!client.connected(second_key));
    assert!(second_conn.error().is_some());
    client.close();
    first.close();
    second.close();
}

#[tokio::test]
async fn unknown_forwarded_peer_keeps_forwarded_route_and_stream_identity() {
    use keywire::network::PathKind;
    let (owner, member, roster, signer, network, owner_key, member_key) = fixtures();
    let target_pair = Keypair::from_private([57; 32]);
    let target_key = target_pair.public;
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: target_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "target".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 2).unwrap();
    assert!(
        member
            .roster()
            .snapshot()
            .unwrap()
            .admit(&target_key, now())
            .is_none()
    );
    let target = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: target_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster,
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, accepted) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (carrier, _accepted) = (carrier.unwrap(), accepted.unwrap());
    let (left, right) = tokio::io::duplex(131_080);
    let (target_carrier, accepted) = tokio::join!(
        target.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let (_target_carrier, _accepted) = (target_carrier.unwrap(), accepted.unwrap());
    let conn = tokio::time::timeout(
        Duration::from_secs(3),
        member.dial_via_node(&carrier, target_key),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(conn.peer().is_none());
    assert_eq!(member.path(target_key).unwrap().kind, PathKind::Forwarded);
    let state = &member.peers()[0];
    assert_eq!(state.peer.key, target_key);
    assert_eq!(state.peer.role, keywire::network::StreamPeerRole::Unknown);
    assert!(state.peer.forwarded && !state.peer.relayed);
    assert_eq!(
        member.path(target_key).unwrap().via,
        owner_key
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let outgoing = conn.open_stream().await.unwrap();
    outgoing.write(b"test").await.unwrap();
    let (peer, incoming) = target.accept_stream().await.unwrap();
    assert_eq!(peer.key, member_key);
    assert!(peer.forwarded);
    assert_eq!(incoming.read(&mut [0; 4]).await.unwrap(), 4);
    let reverse = target.open_stream(member_key, false).await.unwrap();
    reverse.write(b"reply").await.unwrap();
    let (unknown, incoming) =
        tokio::time::timeout(Duration::from_secs(3), member.accept_any_stream())
            .await
            .unwrap()
            .unwrap();
    assert!(unknown.is_none());
    assert_eq!(incoming.peer_key(), target_key);
    assert_eq!(incoming.read(&mut [0; 5]).await.unwrap(), 5);
    let reverse = target.open_stream(member_key, false).await.unwrap();
    reverse.write(b"again").await.unwrap();
    let (unknown, incoming) = tokio::time::timeout(Duration::from_secs(3), member.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unknown.key, target_key);
    assert_eq!(unknown.role, keywire::network::StreamPeerRole::Unknown);
    assert!(unknown.forwarded && !unknown.relayed);
    assert_eq!(incoming.read(&mut [0; 5]).await.unwrap(), 5);
    owner.close();
    member.close();
    target.close();
}

#[tokio::test]
async fn extension_callbacks_start_after_unknown_peer_is_admitted() {
    use keywire::network::extension::Extension;

    let (events, mut received) = tokio::sync::mpsc::channel(8);
    let serve_events = events.clone();
    let connected_events = events.clone();
    let ended_events = events.clone();
    let extension = Extension::new(16, move |conn, stream| {
        let events = serve_events.clone();
        async move {
            assert!(conn.peer().is_none());
            events.send("serve").await.unwrap();
            stream.close().await.unwrap();
        }
    })
    .unwrap()
    .on_connected(move |conn, dialer| {
        assert!(conn.peer().is_none());
        assert!(dialer);
        connected_events.try_send("connected").unwrap();
    })
    .on_ended(move |_| {
        ended_events.try_send("ended").unwrap();
    });
    let server_extension = Extension::new(16, |_, _| async {}).unwrap();
    let (_, server, _, signer, network, owner_key, server_key) =
        fixtures_with_extensions(vec![], vec![server_extension]);
    let genesis = record::sign(
        &signer,
        &network,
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
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    roster.apply(&[genesis], now()).unwrap();
    let roster = Arc::new(roster);
    let client = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![extension],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        client.dial_path(FramedStream::new(left), server_key),
        server.accept_path(FramedStream::new(right))
    );
    let dialed = dialed.unwrap();
    let accepted = accepted.unwrap();
    assert!(dialed.peer().is_none());
    let refused = accepted.open_extension_stream(16, false).await.unwrap();
    refused.write(b"x").await.unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), refused.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    assert!(received.try_recv().is_err());
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: server_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "server".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 3).unwrap();
    let stream = accepted.open_extension_stream(16, false).await.unwrap();
    stream.write(b"x").await.unwrap();
    for event in ["connected", "serve"] {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap(),
            Some(event)
        );
    }
    client.close();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), received.recv())
            .await
            .unwrap(),
        Some("ended")
    );
    assert!(received.try_recv().is_err());
    server.close();
}

#[tokio::test]
async fn quiet_unknown_carrier_remains_usable_after_owner_admission() {
    let limits = Limits {
        suspect_after: Duration::from_millis(1),
        ..Limits::default()
    };
    let (requester, unused, requester_roster, signer, network, requester_key, _) =
        fixtures_with_limits(vec![], vec![], true, true, limits);
    let owner_keypair = Keypair::from_private([81; 32]);
    let owner_key = owner_keypair.public;
    let owner_signer = Signer::from_seed(&[82; 32]);
    let genesis = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: requester_key.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "requester".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            subject_noise_key: owner_key.to_vec().into(),
            subject_signing_key: owner_signer.public().to_vec().into(),
            name: "forwarder".into(),
            node_id: vec![2; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    roster.apply(&[genesis, grant.clone()], now() + 2).unwrap();
    let owner = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: owner_keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: Arc::new(roster),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (carrier, accepted) = tokio::join!(
        requester.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right)),
    );
    let carrier = carrier.unwrap();
    let accepted = accepted.unwrap();
    assert!(carrier.peer().is_none());
    requester_roster.apply(&[grant], now() + 2).unwrap();
    assert!(carrier.admitted().is_some());
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(carrier.silence() > Duration::from_millis(1));
    assert!(requester.path(owner_key).is_some());
    let error = requester
        .dial_via_node(&carrier, [99; 32])
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Forward { .. }), "{error:?}");
    carrier.close();
    accepted.close();
    let (left, right) = tokio::io::duplex(131_080);
    let (known, accepted) = tokio::join!(
        requester.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right)),
    );
    let known = known.unwrap();
    let accepted = accepted.unwrap();
    assert_eq!(
        known.peer().unwrap().role,
        keywire::roster::state::Role::Owner
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(known.silence() > Duration::from_millis(1));
    assert!(known.error().is_none());
    assert!(matches!(
        requester.dial_via_node(&known, [99; 32]).await,
        Err(Error::Unreachable)
    ));
    accepted.close();
    requester.close();
    owner.close();
    unused.close();
}

#[tokio::test]
async fn forwarding_uses_a_direct_carrier_admitted_after_dialing() {
    let (owner, requester, owner_roster, signer, network, owner_key, requester_key) = fixtures();
    let target_pair = Keypair::from_private([59; 32]);
    let target_key = target_pair.public;
    let genesis = record::sign(
        &signer,
        &network,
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
    let requester_grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now() as u64,
            subject_noise_key: requester_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let target_grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 1,
            seq: (now() + 2) as u64,
            subject_noise_key: target_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "target".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let (target_roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    target_roster
        .apply(&[genesis, requester_grant, target_grant.clone()], now() + 2)
        .unwrap();
    let target = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: target_pair,
            features: 1,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: Arc::new(target_roster),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (owner_target, target_owner) = tokio::join!(
        owner.dial_path(FramedStream::new(left), target_key),
        target.accept_path(FramedStream::new(right))
    );
    let owner_target = owner_target.unwrap();
    let _target_owner = target_owner.unwrap();
    assert!(owner_target.peer().is_none());
    owner_roster
        .apply(std::slice::from_ref(&target_grant), now() + 2)
        .unwrap();
    requester
        .roster()
        .apply(&[target_grant], now() + 2)
        .unwrap();
    assert!(owner_target.admitted().is_some());
    let (left, right) = tokio::io::duplex(131_080);
    let (requester_owner, owner_requester) = tokio::join!(
        requester.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let _requester_owner = requester_owner.unwrap();
    let _owner_requester = owner_requester.unwrap();
    let stream = tokio::time::timeout(
        Duration::from_secs(3),
        requester.open_stream(target_key, false),
    )
    .await
    .unwrap()
    .unwrap();
    stream.write(b"forwarded").await.unwrap();
    let (peer, received) = tokio::time::timeout(Duration::from_secs(3), target.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, requester_key);
    assert!(peer.forwarded);
    let mut data = [0; 9];
    assert_eq!(received.read(&mut data).await.unwrap(), data.len());
    assert_eq!(&data, b"forwarded");
    owner.close();
    requester.close();
    target.close();
}

#[tokio::test]
async fn incoming_path_shutdown_closes_established_connections() {
    let (client, server, _, _, _, _, server_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (shutdown, wait) = tokio::sync::oneshot::channel::<()>();
    let task = {
        let server = server.clone();
        tokio::spawn(async move {
            server
                .serve_path(FramedStream::new(right), async {
                    let _ = wait.await;
                })
                .await
        })
    };
    let connection = client
        .dial_path(FramedStream::new(left), server_key)
        .await
        .unwrap();
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), connection.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    client.close();
    server.close();
}

#[tokio::test]
async fn incoming_path_shutdown_interrupts_handshake_and_releases_slot() {
    use tokio::io::AsyncReadExt;
    let (_, server, _, _, _, _, _) = fixtures();
    let (left, mut right) = tokio::io::duplex(128);
    let (shutdown, wait) = tokio::sync::oneshot::channel::<()>();
    let permit = server.try_accept().unwrap();
    let task = {
        tokio::spawn(async move {
            permit
                .serve_path(FramedStream::new(left), async {
                    let _ = wait.await;
                })
                .await
        })
    };
    tokio::task::yield_now().await;
    shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), right.read(&mut [0; 1]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    let permits: Vec<_> = (0..64).map(|_| server.try_accept().unwrap()).collect();
    assert!(matches!(server.try_accept(), Err(Error::Busy)));
    drop(permits);
    server.close();
}

#[tokio::test]
async fn peer_watch_reports_connection_and_disconnection() {
    use keywire::network::PathKind;
    let (local, remote, _, _, _, _, remote_key) = fixtures();
    let mut changes = local.watch();
    assert!(local.peers().is_empty());
    let started = std::time::Instant::now();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        local.dial_path(FramedStream::new(left), remote_key),
        remote.accept_path(FramedStream::new(right)),
    );
    let outgoing = outgoing.unwrap();
    let _incoming = incoming.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            changes.changed().await.unwrap();
            let peers = local.peers();
            if let [peer] = peers.as_slice() {
                assert_eq!(peer.peer.key, remote_key);
                assert_eq!(peer.path.kind, PathKind::Direct);
                assert!(peer.since >= started);
                break;
            }
        }
    })
    .await
    .unwrap();
    // Consume any already queued notification before closing the connection.
    changes.borrow_and_update();
    outgoing.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            changes.changed().await.unwrap();
            if local.peers().is_empty() {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(!local.connected(remote_key));
    assert!(local.path(remote_key).is_none());
    local.close();
    remote.close();
}

#[tokio::test]
async fn peer_watch_coalesces_changes_and_reports_the_latest_connection() {
    let (local, remote, _, _, _, _, remote_key) = fixtures();
    let mut changes = local.watch();
    assert!(local.peers().is_empty());
    changes.borrow_and_update();

    let (left, right) = tokio::io::duplex(131_080);
    let (first, accepted) = tokio::join!(
        local.dial_path(FramedStream::new(left), remote_key),
        remote.accept_path(FramedStream::new(right)),
    );
    let first = first.unwrap();
    let accepted = accepted.unwrap();
    assert!(local.connected(remote_key));
    first.close();
    accepted.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        while local.connected(remote_key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let (left, right) = tokio::io::duplex(131_080);
    let (second, accepted) = tokio::join!(
        local.dial_path(FramedStream::new(left), remote_key),
        remote.accept_path(FramedStream::new(right)),
    );
    let second = second.unwrap();
    let accepted = accepted.unwrap();
    tokio::time::timeout(Duration::from_secs(2), changes.changed())
        .await
        .unwrap()
        .unwrap();
    let peers = local.peers();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].peer.key, remote_key);
    assert!(local.connected(remote_key));
    assert!(!changes.has_changed().unwrap());

    second.close();
    accepted.close();
    local.close();
    remote.close();
}

#[tokio::test]
async fn rtc_automatically_upgrades_a_relayed_connection() {
    use keywire::{
        connection, mux,
        network::{ForwardVia, PathKind},
    };
    let (owner, member, roster, signer, network_id, owner_key, _) =
        fixtures_with_options(vec![], vec![], true, false);
    let rtc = keywire::rtc::Config {
        local_address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        upgrade_first_delay: Duration::from_secs(60),
        upgrade_retry_min: Duration::from_millis(50),
        upgrade_retry_max: Duration::from_millis(100),
        ..Default::default()
    };
    owner.configure_rtc(rtc.clone()).unwrap();
    member.configure_rtc(rtc).unwrap();
    let config = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network: network_id,
        keypair,
        features: 0,
        timeout: Duration::from_secs(10),
        loopback: None,
    };
    let mut snapshot = roster.snapshot().unwrap();
    let mut admission = connection::RosterAdmission {
        roster: &mut snapshot,
        now_ms: now(),
    };
    let (left, right) = tokio::io::duplex(131_080);
    let member_config = config(Keypair::from_private([2; 32]));
    let owner_config = config(Keypair::from_private([1; 32]));
    let (outer, remote_outer) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &member_config,
            owner_key,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &owner_config,
            &mut admission,
            mux::Config::default()
        )
    );
    let (outer, remote_outer) = (outer.unwrap(), remote_outer.unwrap());
    let (wire, remote_wire) = tokio::join!(
        outer.session().open_encoded_stream(0, mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let route = ForwardVia::Relay("wss://relay.example/".into());
    let (forwarded, incoming) = tokio::join!(
        member.dial_forwarded_stream(wire.unwrap(), owner_key, route.clone()),
        owner.accept_forwarded_stream(remote_wire.unwrap(), route)
    );
    let _forwarded = forwarded.unwrap();
    let _incoming = incoming.unwrap();
    // Keep the direct endpoint pending so the RTC attempt must race it.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (accepted, saw_endpoint) = tokio::sync::oneshot::channel();
    let stalled = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let _ = accepted.send(());
        std::future::pending::<()>().await;
        drop(socket);
    });
    let update = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 5,
            seq: (now() + 2) as u64,
            name: "owner".into(),
            endpoints: vec![format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    member.roster().apply(&[update], now() + 2).unwrap();
    tokio::time::timeout(Duration::from_secs(4), async {
        saw_endpoint.await.unwrap();
        loop {
            if member
                .path(owner_key)
                .is_some_and(|path| path.kind == PathKind::Direct)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let stream = member.open_stream(owner_key, false).await.unwrap();
    stream.write(b"upgraded").await.unwrap();
    let (_, received) = owner.accept_stream().await.unwrap();
    let mut bytes = [0; 8];
    assert_eq!(received.read(&mut bytes).await.unwrap(), 8);
    assert_eq!(&bytes, b"upgraded");
    owner.close();
    member.close();
    stalled.abort();
}

#[tokio::test]
async fn rtc_automatically_upgrades_between_members() {
    use keywire::{
        connection, mux,
        network::{ForwardVia, PathKind},
    };
    let (owner, member, _, signer, network_id, _, member_key) =
        fixtures_with_options(vec![], vec![], true, false);
    let roster = member.roster().clone();
    let other_keypair = Keypair::from_private([3; 32]);
    let other_key = other_keypair.public;
    let grant = record::sign(
        &signer,
        &network_id,
        &RecordPayload {
            kind: 1,
            seq: (now() + 3) as u64,
            subject_noise_key: other_key.to_vec().into(),
            expires_ms: (now() + 3_600_000) as u64,
            name: "other member".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    roster.apply(&[grant], now() + 3).unwrap();
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: other_keypair,
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        domain: Default::default(),
        roster: roster.clone(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: false,
        extensions: vec![],
    })
    .unwrap();
    let rtc = keywire::rtc::Config {
        local_address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        upgrade_first_delay: Duration::from_millis(20),
        ..Default::default()
    };
    member.configure_rtc(rtc.clone()).unwrap();
    other.configure_rtc(rtc).unwrap();
    let config = |keypair| HandshakeConfig {
        app: "example.test".into(),
        network: network_id,
        keypair,
        features: 0,
        timeout: Duration::from_secs(10),
        loopback: None,
    };
    let member_config = config(Keypair::from_private([2; 32]));
    let other_config = config(Keypair::from_private([3; 32]));
    let mut snapshot = roster.snapshot().unwrap();
    let mut admission = connection::RosterAdmission {
        roster: &mut snapshot,
        now_ms: now() + 3,
    };
    let (left, right) = tokio::io::duplex(131_080);
    let (outer, remote_outer) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &member_config,
            other_key,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &other_config,
            &mut admission,
            mux::Config::default()
        )
    );
    let (outer, remote_outer) = (outer.unwrap(), remote_outer.unwrap());
    let (wire, remote_wire) = tokio::join!(
        outer.session().open_encoded_stream(0, mux::ENCODING_NONE),
        remote_outer.session().accept_stream()
    );
    let route = ForwardVia::Relay("wss://relay.example/".into());
    let (forwarded, incoming) = tokio::join!(
        member.dial_forwarded_stream(wire.unwrap(), other_key, route.clone()),
        other.accept_forwarded_stream(remote_wire.unwrap(), route)
    );
    let _forwarded = forwarded.unwrap();
    let _incoming = incoming.unwrap();
    assert_ne!(
        member.offers_rtc(other_key).unwrap(),
        other.offers_rtc(member_key).unwrap()
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if member
                .path(other_key)
                .is_some_and(|path| path.kind == PathKind::Direct)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let stream = member.open_stream(other_key, false).await.unwrap();
    stream.write(b"member path").await.unwrap();
    let (peer, received) = other.accept_stream().await.unwrap();
    assert_eq!(peer.key, member_key);
    let mut bytes = [0; 11];
    assert_eq!(received.read(&mut bytes).await.unwrap(), 11);
    assert_eq!(&bytes, b"member path");
    owner.close();
    member.close();
    other.close();
}

#[tokio::test]
async fn rtc_refuses_a_second_offer_on_the_same_connection() {
    use tokio::io::AsyncReadExt;
    let (owner, member, _, _, _, owner_key, _) = fixtures();
    let rtc = keywire::rtc::Config {
        local_address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ..Default::default()
    };
    owner.configure_rtc(rtc).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let outgoing = outgoing.unwrap();
    let _incoming = incoming.unwrap();
    let first = outgoing.session().open_service_stream(7).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = outgoing.session().open_service_stream(7).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), second.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: keywire::mux::CODE_CANCEL,
            remote: true
        })
    );
    drop(first);
    owner.close();
    member.close();
}

#[tokio::test]
async fn rtc_upgrade_carries_authenticated_stream_data() {
    let (owner, member, _, _, _, owner_key, _) = fixtures();
    let rtc = keywire::rtc::Config {
        local_address: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        ..Default::default()
    };
    owner.configure_rtc(rtc.clone()).unwrap();
    member.configure_rtc(rtc).unwrap();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let outgoing = outgoing.unwrap();
    let _incoming = incoming.unwrap();
    let direct = tokio::time::timeout(Duration::from_secs(20), member.upgrade_rtc(&outgoing))
        .await
        .unwrap()
        .unwrap();
    let sent = direct.open_stream().await.unwrap();
    let (_, received) = tokio::time::timeout(Duration::from_secs(5), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let data: Vec<u8> = (0..200 * 1024).map(|i| i as u8).collect();
    let expected = data.clone();
    let writer = tokio::spawn(async move {
        sent.write(&data).await.unwrap();
    });
    let mut got = vec![0; expected.len()];
    let mut offset = 0;
    while offset < got.len() {
        let n = tokio::time::timeout(Duration::from_secs(10), received.read(&mut got[offset..]))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        offset += n;
    }
    writer.await.unwrap();
    assert_eq!(got, expected);
    owner.close();
    member.close();
}

#[tokio::test]
async fn rtc_service_establishes_an_authenticated_direct_connection() {
    let (owner, member, _, _, _, owner_key, member_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let outgoing = outgoing.unwrap();
    let _incoming = incoming.unwrap();
    let direct = tokio::time::timeout(Duration::from_secs(10), member.upgrade_rtc(&outgoing))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(direct.peer_key(), owner_key);
    let sent = direct.open_stream().await.unwrap();
    let (peer, received) = tokio::time::timeout(Duration::from_secs(5), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, member_key);
    sent.write(b"rtc").await.unwrap();
    let mut bytes = [0; 3];
    assert_eq!(received.read(&mut bytes).await.unwrap(), 3);
    assert_eq!(&bytes, b"rtc");
    owner.close();
    member.close();
}

#[tokio::test]
async fn rtc_service_refuses_a_second_offer_until_the_first_ends() {
    use tokio::io::AsyncReadExt;
    let (owner, member, _, _, _, owner_key, _) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let outgoing = outgoing.unwrap();
    let _incoming = incoming.unwrap();
    let mut first = outgoing.session().open_service_stream(7).await.unwrap();
    let mut second = outgoing.session().open_service_stream(7).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), second.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>()),
        Some(&keywire::mux::ResetError {
            code: keywire::mux::CODE_CANCEL,
            remote: true
        })
    );
    first.reset(keywire::mux::CODE_CANCEL).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let direct = tokio::time::timeout(Duration::from_secs(5), member.upgrade_rtc(&outgoing))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(direct.peer_key(), owner_key);
    owner.close();
    member.close();
}

#[tokio::test]
async fn network_close_releases_a_bounded_roster_watch() {
    let (existing, other, roster, _, network, _, _) = fixtures();
    let make_config = || Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([1; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        },
        roster: roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    // The fixture network already holds one of the 64 roster watch slots.
    let mut networks = Vec::with_capacity(63);
    for _ in 0..63 {
        networks.push(Network::new(make_config()).unwrap());
    }
    assert!(matches!(
        Network::new(make_config()),
        Err(Error::Roster(keywire::roster::store::Error::WatchLimit))
    ));
    networks.pop().unwrap().close();
    let replacement = Network::new(make_config()).unwrap();
    drop(replacement);
    let replacement = Network::new(make_config()).unwrap();
    replacement.close();
    for network in networks {
        network.close();
    }
    existing.close();
    other.close();
}

#[tokio::test]
async fn malformed_rtc_offer_resets_signalling_on_both_device_connections() {
    use keywire::path::Path;
    let (owner, member, _, _, _, owner_key, _) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (outgoing, incoming) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key),
        owner.accept_path(FramedStream::new(right))
    );
    let outgoing = outgoing.unwrap();
    let incoming = incoming.unwrap();
    for session in [outgoing.session(), incoming.session()] {
        let stream = session.open_service_stream(7).await.unwrap();
        let signal = FramedStream::from_mux(stream);
        signal.send(b"invalid session description").await.unwrap();
        let mut frame = [0; 1024];
        let error = tokio::time::timeout(Duration::from_secs(2), signal.receive(&mut frame))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>()),
            Some(&keywire::mux::ResetError {
                code: keywire::mux::CODE_CANCEL,
                remote: true
            })
        );
    }
    let sent = outgoing.open_stream().await.unwrap();
    let (_, received) = owner.accept_stream().await.unwrap();
    sent.write(b"ok").await.unwrap();
    let mut bytes = [0; 2];
    assert_eq!(received.read(&mut bytes).await.unwrap(), 2);
    assert_eq!(&bytes, b"ok");
    owner.close();
    member.close();
}

#[tokio::test]
async fn pair_rejects_unheld_signing_key_before_dialing() {
    use keywire::{pair_connection, proto::v1::PairRequest};
    let (network, other, _, _, _, _, remote) = fixtures();
    let key = Signer::from_seed(&[46; 32]).public();
    let request = PairRequest {
        kind: 1,
        name: "Phone".into(),
        signing_key: key.to_vec().into(),
        ..Default::default()
    };
    for seed in [None, Some(&[45; 32])] {
        let result = network
            .pair(
                "ws://127.0.0.1:1/",
                remote,
                Some([7; 32]),
                request.clone(),
                seed,
                |_| {},
            )
            .await;
        assert!(
            matches!(result, Err(Error::Pairing(pair_connection::Error::Refused))),
            "{result:?}"
        );
    }
    network.close();
    other.close();
}

#[tokio::test]
async fn extension_attachment_reports_unadmitted_initial_role() {
    use keywire::network::extension::Extension;
    let (existing, other, roster, _, network, _, _) = fixtures();
    let local = Keypair::from_private([44; 32]);
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            sender.try_send(attachment).unwrap();
            Ok(())
        });
    let config = Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: local.clone(),
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        host_secret: None,
        domain: Default::default(),
        roster,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![extension],
        stun: Vec::new(),
    };
    let network = Network::new(config).unwrap();
    let attachment = receiver.recv().await.unwrap();
    assert_eq!(attachment.local_key, local.public);
    let state = attachment.role.state();
    assert_eq!(
        (
            state.role,
            state.generation,
            state.admitted_since,
            state.owner_since,
            state.roster
        ),
        (None, 1, 0, 0, 1)
    );
    network.close();
    existing.close();
    other.close();
}

#[tokio::test]
async fn invalid_configuration_neither_attaches_extensions_nor_consumes_roster_watchers() {
    use keywire::network::extension::Extension;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (existing, other, source, _, network, _, _) = fixtures();
    let roster_limits = keywire::roster::state::Limits {
        watchers: 1,
        ..Default::default()
    };
    let (roster, _) = Roster::open_with_limits(
        network,
        "keywire",
        Arc::new(MemoryStore::default()),
        now(),
        roster_limits,
    )
    .unwrap();
    roster
        .apply(&source.snapshot().unwrap().records(), now())
        .unwrap();
    let roster = Arc::new(roster);
    let attached = Arc::new(AtomicUsize::new(0));
    let count = attached.clone();
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
    for case in 0..5 {
        let mut cfg = Config {
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network,
                keypair: Keypair::from_private([1; 32]),
                features: 0,
                timeout: Duration::from_secs(2),
                loopback: None,
            },
            host_secret: None,
            domain: Default::default(),
            roster: roster.clone(),
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![extension.clone()],
            stun: Vec::new(),
        };
        match case {
            0 => cfg.handshake.app.clear(),
            1 => cfg.handshake.keypair.public = [0; 32],
            2 => cfg.stun.push("not an address".into()),
            3 => cfg.extensions.push(extension.clone()),
            4 => cfg.limits.pending_handshakes = tokio::sync::Semaphore::MAX_PERMITS + 1,
            _ => unreachable!(),
        }
        assert!(Network::new(cfg).is_err(), "case {case}");
        assert_eq!(attached.load(Ordering::SeqCst), 0);
        let token = roster.watch(Arc::new(|| {})).unwrap();
        roster.unwatch(token).unwrap();
    }
    existing.close();
    other.close();
}

#[tokio::test]
async fn closing_a_guest_share_notifies_feeds_without_a_guest_server() {
    use keywire::network::extension::Extension;
    use keywire::roster::state::Role;
    let (sender, mut incoming) = tokio::sync::mpsc::channel(1);
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            sender.try_send(attachment).unwrap();
            Ok(())
        });
    let (owner, member, _, _, _, _, _) = fixtures_with_extensions(vec![], vec![extension]);
    let feed = incoming.recv().await.unwrap().role;
    let mut changes = feed.subscribe();
    assert_eq!(
        (
            feed.state().role,
            feed.state().generation,
            feed.state().roster
        ),
        (Some(Role::Member), 1, 1)
    );
    for expected in [2, 3] {
        member.close_guests([1; 16]);
        tokio::time::timeout(Duration::from_secs(2), changes.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (
                feed.state().role,
                feed.state().generation,
                feed.state().roster
            ),
            (Some(Role::Member), 1, expected)
        );
    }
    owner.close();
    member.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extension_attaches_after_watcher_and_before_any_automatic_dial() {
    use keywire::{
        network::extension::Extension,
        roster::store::{Grant, GrantKind},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    let (old_owner, old_member, source, signer, network_id, _, _) = fixtures();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
    let limits = keywire::roster::state::Limits {
        watchers: 1,
        ..Default::default()
    };
    let (roster, _) = Roster::open_with_limits(
        network_id,
        "keywire",
        Arc::new(MemoryStore::default()),
        now(),
        limits,
    )
    .unwrap();
    roster
        .apply(&source.snapshot().unwrap().records(), now())
        .unwrap();
    let mut node = Grant::new(GrantKind::Node);
    node.name = "owner".into();
    node.endpoints = vec![endpoint];
    roster.grant(&signer, &node, now() + 1).unwrap();
    let roster = Arc::new(roster);
    let local = Keypair::from_private([44; 32]);
    let attached = Arc::new(AtomicBool::new(false));
    let early = Arc::new(AtomicBool::new(false));
    let observed = attached.clone();
    let early_dial = early.clone();
    let accept = tokio::spawn(async move {
        if listener.accept().await.is_ok() && !observed.load(Ordering::SeqCst) {
            early_dial.store(true, Ordering::SeqCst);
        }
    });
    let callback_roster = roster.clone();
    let callback_signer = signer.clone();
    let callback_attached = attached.clone();
    let key = local.public;
    let (sender, mut incoming) = tokio::sync::mpsc::channel(1);
    let extension = Extension::new(16, |_, _| async {})
        .unwrap()
        .on_attach(move |attachment| {
            assert!(callback_roster.watch(Arc::new(|| {})).is_err());
            let mut grant = Grant::new(GrantKind::Member);
            grant.noise = Some(key.into());
            grant.name = "self".into();
            grant.expires_ms = (now() + 3_600_000) as u64;
            callback_roster
                .grant(&callback_signer, &grant, now() + 10)
                .unwrap();
            callback_attached.store(true, Ordering::SeqCst);
            sender.try_send(attachment).unwrap();
            Ok(())
        });
    let network = Network::new(Config {
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: network_id,
            keypair: local,
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        host_secret: None,
        domain: Default::default(),
        roster,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: false,
        extensions: vec![extension],
        stun: Vec::new(),
    })
    .unwrap();
    let feed = incoming.recv().await.unwrap().role;
    assert_eq!(
        (feed.state().role, feed.state().generation),
        (Some(keywire::roster::state::Role::Member), 2)
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!early.load(Ordering::SeqCst));
    network.close();
    accept.abort();
    old_owner.close();
    old_member.close();
}

#[test]
fn domain_validation_covers_ascii_boundaries_and_default() {
    use keywire::identity::Domain;
    for invalid in [
        "",
        "has space",
        "nul\0",
        "line\n",
        "é",
        "\x7f",
        &"a".repeat(65),
    ] {
        assert!(Domain::new(invalid).is_err(), "accepted {invalid:?}");
    }
    for valid in ["keywire", "example.alpha", "!~", &"a".repeat(64)] {
        assert_eq!(Domain::new(valid).unwrap().as_str(), valid);
    }
    assert_eq!(Domain::new("keywire").unwrap(), Domain::default());
}

#[tokio::test]
async fn network_roster_watchers_are_bounded_and_released_on_close() {
    let signer = Signer::from_seed(&[81; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let (roster, _) =
        Roster::open(network, "keywire", Arc::new(MemoryStore::default()), now()).unwrap();
    let config = Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: Keypair::from_private([82; 32]),
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        roster: Arc::new(roster),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    };
    let mut networks = Vec::with_capacity(64);
    for _ in 0..64 {
        networks.push(Network::new(config.clone()).unwrap());
    }
    assert!(Network::new(config.clone()).is_err());
    networks[0].close();
    let replacement = Network::new(config).unwrap();
    replacement.close();
    for network in networks {
        network.close();
    }
}

#[tokio::test]
async fn closing_network_ends_both_sides_of_established_connection() {
    let (client, server, _, _, _, _, server_key) = fixtures();
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        client.dial_path(FramedStream::new(left), server_key),
        server.accept_path(FramedStream::new(right))
    );
    let (dialed, accepted) = (dialed.unwrap(), accepted.unwrap());
    server.close();
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(dialed.closed(), accepted.closed());
    })
    .await
    .unwrap();
    client.close();
}

#[tokio::test]
async fn node_dialed_by_endpoint_preserves_both_owner_identities_and_echoes() {
    let (owner, member, owner_roster, signer, network, owner_key, _) = fixtures();
    let other_pair = Keypair::from_private([83; 32]);
    let other_key = other_pair.public;
    let other_signer = Signer::from_seed(&[84; 32]);
    let grant = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 3,
            seq: (now() + 2) as u64,
            subject_noise_key: other_key.to_vec().into(),
            subject_signing_key: other_signer.public().to_vec().into(),
            node_id: vec![2; 16].into(),
            name: "other owner".into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[grant], now() + 2).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let endpoint = record::sign(
        &signer,
        &network,
        &RecordPayload {
            kind: 5,
            seq: (now() + 3) as u64,
            name: "owner".into(),
            endpoints: vec!["ws://127.0.0.1:1/".into(), format!("ws://{address}/")],
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    owner_roster.apply(&[endpoint], now() + 3).unwrap();
    let other = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network,
            keypair: other_pair,
            features: 0,
            timeout: Duration::from_secs(2),
            loopback: None,
        },
        roster: owner_roster.clone(),
        domain: Default::default(),
        host_secret: None,
        limits: Limits::default(),
        compression: Mode::Auto,
        passive: true,
        extensions: vec![],
    })
    .unwrap();
    let serving = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.listen(listener).await })
    };
    let connection = other.node([1; 16]).connect().await.unwrap();
    assert_eq!(connection.peer_key(), owner_key);
    assert_eq!(connection.peer().unwrap().node, [1; 16]);
    assert!(!connection.peer().unwrap().forwarded);
    let outgoing = connection.open_stream().await.unwrap();
    outgoing.write(b"hello").await.unwrap();
    let (peer, incoming) = tokio::time::timeout(Duration::from_secs(2), owner.accept_stream())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer.key, other_key);
    assert_eq!(peer.node, [2; 16]);
    let mut message = [0; 5];
    assert_eq!(incoming.read(&mut message).await.unwrap(), 5);
    incoming.write(&message).await.unwrap();
    let mut reply = [0; 5];
    assert_eq!(outgoing.read(&mut reply).await.unwrap(), 5);
    assert_eq!(&reply, b"hello");
    let duplicate = other
        .dial_endpoint(&format!("ws://{address}/"), owner_key)
        .await
        .unwrap();
    let expected = connection.handshake_hash().max(duplicate.handshake_hash());
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let left = other.node([1; 16]).connect().await;
            let right = owner.node([2; 16]).connect().await;
            if left.is_ok_and(|conn| conn.handshake_hash() == expected)
                && right.is_ok_and(|conn| conn.handshake_hash() == expected)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    owner.close();
    other.close();
    member.close();
    serving.await.unwrap().unwrap();
}
