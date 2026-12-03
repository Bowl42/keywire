use super::{Config, Error, Network, extension::Extension};
use crate::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::{Keypair, Signer},
    limits::Limits,
    proto::v1::RecordPayload,
    roster::{
        network_id, record,
        store::{MemoryStore, Roster},
    },
};
use std::{
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

type SelectionHook = (
    Weak<super::Inner>,
    Box<dyn FnMut(&crate::connection::Conn) + Send>,
);
static OPEN_SELECTION: Mutex<Option<SelectionHook>> = Mutex::new(None);

pub(super) fn selected(network: &Network, connection: &crate::connection::Conn) {
    let mut hook = OPEN_SELECTION
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some((target, callback)) = hook.as_mut()
        && target.ptr_eq(&Arc::downgrade(&network.0))
    {
        callback(connection);
    }
}

#[tokio::test]
async fn selected_connection_going_away_is_replaced_before_extension_open() {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let signer = Signer::from_seed(&[9; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner_key = Keypair::from_private([1; 32]);
    let member_key = Keypair::from_private([2; 32]);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("ws://{}/", listener.local_addr().unwrap());
    let sign =
        |payload: RecordPayload| record::sign(&signer, &network, &payload, "keywire").unwrap();
    let records = vec![
        sign(RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_key.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        }),
        sign(RecordPayload {
            kind: 1,
            seq: stamp as u64,
            subject_noise_key: member_key.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (stamp + 3_600_000) as u64,
            ..Default::default()
        }),
        sign(RecordPayload {
            kind: 5,
            seq: (stamp + 1) as u64,
            name: "owner".into(),
            endpoints: vec![endpoint],
            ..Default::default()
        }),
    ];
    let make = |keypair, extension| {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
        roster.apply(&records, stamp + 1).unwrap();
        Network::new(Config {
            stun: vec![],
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network,
                keypair,
                features: 0,
                timeout: Duration::from_secs(3),
                loopback: None,
            },
            roster: Arc::new(roster),
            domain: Default::default(),
            host_secret: None,
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![extension],
        })
        .unwrap()
    };
    let owner = make(
        owner_key.clone(),
        Extension::new(20, |_, stream| async move {
            let mut input = [0; 2];
            assert_eq!(stream.read(&mut input).await.unwrap(), 2);
            stream.write(&input).await.unwrap();
            stream.close_write().await.unwrap();
        })
        .unwrap(),
    );
    let member = make(member_key, Extension::new(20, |_, _| async {}).unwrap());
    let serving = owner.clone();
    let listener_task = tokio::spawn(async move { serving.listen(listener).await });
    let original = member.node([1; 16]).connect().await.unwrap();
    let original_hash = original.handshake_hash();
    let selections = Arc::new(AtomicUsize::new(0));
    let observed = selections.clone();
    *OPEN_SELECTION.lock().unwrap() = Some((
        Arc::downgrade(&member.0),
        Box::new(move |chosen| {
            if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                assert_eq!(chosen.handshake_hash(), original_hash);
                chosen.session().go_away();
            }
        }),
    ));
    let stream = tokio::time::timeout(
        Duration::from_secs(5),
        member.open_extension_stream(owner_key.public, 20, false),
    )
    .await
    .unwrap()
    .unwrap();
    *OPEN_SELECTION.lock().unwrap() = None;
    assert!(selections.load(Ordering::SeqCst) >= 2);
    assert_ne!(
        member
            .node([1; 16])
            .connect()
            .await
            .unwrap()
            .handshake_hash(),
        original_hash
    );
    stream.write(b"hi").await.unwrap();
    stream.close_write().await.unwrap();
    let mut answer = [0; 2];
    assert_eq!(stream.read(&mut answer).await.unwrap(), 2);
    assert_eq!(&answer, b"hi");
    assert!(matches!(
        member
            .open_extension_stream(owner_key.public, 21, false)
            .await,
        Err(Error::NotExtension)
    ));
    member.close();
    owner.close();
    listener_task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roster_revocation_waits_for_an_already_started_revocation() {
    use crate::{
        connection_stream::StreamError,
        mux,
        path::FramedStream,
        roster::store::{Grant, GrantKind},
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let signer = Signer::from_seed(&[19; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner_key = Keypair::from_private([11; 32]);
    let member_key = Keypair::from_private([12; 32]);
    let sign =
        |payload: RecordPayload| record::sign(&signer, &network, &payload, "keywire").unwrap();
    let records = vec![
        sign(RecordPayload {
            kind: 3,
            seq: 1,
            subject_noise_key: owner_key.public.to_vec().into(),
            subject_signing_key: signer.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![1; 16].into(),
            ..Default::default()
        }),
        sign(RecordPayload {
            kind: 1,
            seq: stamp as u64,
            subject_noise_key: member_key.public.to_vec().into(),
            name: "member".into(),
            expires_ms: (stamp + 3_600_000) as u64,
            ..Default::default()
        }),
    ];
    let make = |keypair| {
        let (roster, _) =
            Roster::open(network, "keywire", Arc::new(MemoryStore::default()), stamp).unwrap();
        roster.apply(&records, stamp).unwrap();
        let roster = Arc::new(roster);
        let network = Network::new(Config {
            stun: vec![],
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network,
                keypair,
                features: 0,
                timeout: Duration::from_secs(3),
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
        (network, roster)
    };
    let (owner, roster) = make(owner_key.clone());
    let (member, _) = make(member_key.clone());
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        member.dial_path(FramedStream::new(left), owner_key.public),
        owner.accept_path(FramedStream::new(right))
    );
    let dialed = dialed.unwrap();
    let accepted = accepted.unwrap();
    let outgoing = dialed.open_stream().await.unwrap();
    outgoing.write(b"buffered").await.unwrap();
    let (_, incoming) = owner.accept_stream().await.unwrap();
    let (entered, entered_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let connection = accepted.clone();
    let revoking = tokio::task::spawn_blocking(move || {
        connection.revoke_forwards_with(|| {
            entered.send(()).unwrap();
            release_rx.recv().unwrap();
        })
    });
    entered_rx.await.unwrap();
    let signer_for_grant = signer.clone();
    let roster_for_grant = roster.clone();
    let key = member_key.public;
    let (grant_started, grant_started_rx) = tokio::sync::oneshot::channel();
    let mut granting = tokio::task::spawn_blocking(move || {
        let mut grant = Grant::new(GrantKind::Revoke);
        grant.noise = Some(x25519_dalek::PublicKey::from(key));
        grant_started.send(()).unwrap();
        roster_for_grant
            .grant(&signer_for_grant, &grant, stamp + 1)
            .unwrap();
    });
    grant_started_rx.await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut granting)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    revoking.await.unwrap();
    granting.await.unwrap();
    for error in [
        incoming.read(&mut [0; 1]).await.unwrap_err(),
        incoming.write(b"x").await.unwrap_err(),
    ] {
        let StreamError::Io(error) = error else {
            panic!("unexpected stream error: {error:?}")
        };
        let reset = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<mux::ResetError>())
            .unwrap();
        assert_eq!(reset.code, mux::CODE_REFUSED);
        assert!(!reset.remote);
    }
    assert!(!owner.connected(member_key.public));
    assert!(owner.path(member_key.public).is_none());
    owner.close();
    member.close();
}
