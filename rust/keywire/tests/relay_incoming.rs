use keywire::{
    mux::{self, RecordTransport, Session},
    noise::Pattern,
    path::{FramedStream, Path},
    relay::incoming::{self, Config, Error, Kind},
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex, mpsc},
};
#[derive(Debug)]
struct Records {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl RecordTransport for Records {
    async fn send_record(&self, b: &[u8]) -> io::Result<()> {
        self.tx
            .send(b.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, b: &mut [u8]) -> io::Result<usize> {
        let data = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if data.len() > b.len() {
            return Err(io::Error::other("large"));
        }
        b[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}
fn sessions() -> (Session, Session) {
    let (a_tx, b_rx) = mpsc::channel(8);
    let (b_tx, a_rx) = mpsc::channel(8);
    let a = Session::new(
        Arc::new(Records {
            tx: a_tx,
            rx: Mutex::new(a_rx),
        }),
        mux::Config {
            dialer: true,
            ..Default::default()
        },
    )
    .unwrap();
    let b = Session::new(
        Arc::new(Records {
            tx: b_tx,
            rx: Mutex::new(b_rx),
        }),
        mux::Config::default(),
    )
    .unwrap();
    (a, b)
}
#[tokio::test]
async fn delivered_service_checks_pattern_and_holds_slots() {
    let (relay, node) = sessions();
    let mut queue = incoming::install(
        &node,
        Config {
            forwarded: 1,
            pending: 1,
            ..Default::default()
        },
        || true,
    )
    .unwrap();
    let sender = relay.open_service_stream(3).await.unwrap();
    let first = queue.recv().await.unwrap();
    assert_eq!(first.kind, Kind::Device);
    let path = first.into_path();
    let blocked = relay.open_service_stream(3).await.unwrap();
    let mut blocked = blocked;
    assert!(
        tokio::time::timeout(Duration::from_secs(1), blocked.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    let send_path = FramedStream::from_mux(sender);
    send_path.send(&[1, Pattern::Pair as u8]).await.unwrap();
    assert!(matches!(
        path.read_first(Duration::from_secs(1)).await,
        Err(Error::Pattern)
    ));
    drop(path);
    let sender = relay.open_service_stream(3).await.unwrap();
    let second = queue.recv().await.unwrap();
    let path = second.into_path();
    let permit = path.handshake_permit();
    let send_path = FramedStream::from_mux(sender);
    send_path.send(&[1, Pattern::Ik as u8]).await.unwrap();
    assert_eq!(
        path.read_first(Duration::from_secs(1))
            .await
            .unwrap()
            .pattern(),
        Pattern::Ik
    );
    permit.release();
    drop(path);
    relay.close();
    node.close();
}
#[tokio::test]
async fn pairing_policy_and_owner_revocation_refuse_streams() {
    let (relay, node) = sessions();
    let owner = Arc::new(AtomicBool::new(true));
    let check = owner.clone();
    let mut queue = incoming::install(&node, Config::default(), move || {
        check.load(Ordering::Acquire)
    })
    .unwrap();
    let mut knock = relay.open_service_stream(5).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), knock.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    let pair = relay.open_service_stream(4).await.unwrap();
    let incoming = queue.recv().await.unwrap();
    assert_eq!(incoming.kind, Kind::Pair);
    drop(incoming);
    drop(pair);
    owner.store(false, Ordering::Release);
    let mut denied = relay.open_service_stream(3).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), denied.read_u8())
            .await
            .unwrap()
            .is_err()
    );
    relay.close();
    node.close();
}

#[tokio::test]
async fn cancelling_device_accept_releases_all_delivery_slots() {
    use keywire::{
        connection::{HandshakeConfig, RosterAdmission},
        identity::Keypair,
        roster::state::State,
    };
    let (relay, node) = sessions();
    let mut queue = incoming::install(
        &node,
        Config {
            forwarded: 1,
            pending: 1,
            ..Default::default()
        },
        || true,
    )
    .unwrap();
    let first_sender = relay.open_service_stream(3).await.unwrap();
    let first = queue.recv().await.unwrap();
    let task = tokio::spawn(async move {
        let mut roster = State::new([1; 32], "keywire").unwrap();
        let mut admission = RosterAdmission {
            roster: &mut roster,
            now_ms: 0,
        };
        let cfg = HandshakeConfig {
            app: "example.test".into(),
            network: [1; 32],
            keypair: Keypair::from_private([2; 32]),
            features: 0,
            timeout: Duration::from_secs(10),
            loopback: None,
        };
        first
            .accept_device(&cfg, &mut admission, mux::Config::default())
            .await
    });
    tokio::task::yield_now().await;
    task.abort();
    let _ = task.await;
    drop(first_sender);
    let second_sender = relay.open_service_stream(3).await.unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), queue.recv())
        .await
        .unwrap()
        .unwrap();
    drop(second);
    drop(second_sender);
    let pair_sender = relay.open_service_stream(4).await.unwrap();
    let pair = queue.recv().await.unwrap();
    let mut roster = State::new([1; 32], "keywire").unwrap();
    let mut admission = RosterAdmission {
        roster: &mut roster,
        now_ms: 0,
    };
    let cfg = HandshakeConfig {
        app: "example.test".into(),
        network: [1; 32],
        keypair: Keypair::from_private([2; 32]),
        features: 0,
        timeout: Duration::from_secs(1),
        loopback: None,
    };
    assert!(matches!(
        pair.accept_device(&cfg, &mut admission, mux::Config::default())
            .await,
        Err(Error::Pattern)
    ));
    drop(pair_sender);
    relay.close();
    node.close();
}

#[tokio::test]
async fn cancelling_pair_responder_releases_pending_and_pairing_slots() {
    use keywire::{
        identity::{Keypair, Signer},
        pairing::Invite,
        relay::pair::responder,
        roster::store::{MemoryStore, Roster},
    };
    let (relay, node) = sessions();
    let mut queue = incoming::install(
        &node,
        Config {
            pairings: 1,
            pending: 1,
            ..Default::default()
        },
        || true,
    )
    .unwrap();
    let first_sender = relay.open_service_stream(4).await.unwrap();
    let first = queue.recv().await.unwrap();
    let (roster, _) =
        Roster::open([1; 32], "keywire", Arc::new(MemoryStore::default()), 0).unwrap();
    let config = responder::Config {
        app: "example.test".into(),
        network: [1; 32],
        keypair: Keypair::from_private([2; 32]),
        signer: Signer::from_seed(&[3; 32]),
        domain: Default::default(),
        roster: Arc::new(roster),
        invites: Arc::new(std::sync::RwLock::new(vec![Invite {
            id: [4; 16],
            secret: [5; 32],
        }])),
        knocks: false,
        features: 0,
        handshake_timeout: Duration::from_secs(2),
        pair_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(1),
    };
    let worker = tokio::spawn(async move {
        responder::accept(first.into_path(), &config, |_| async {
            responder::Approval::default()
        })
        .await
    });
    tokio::task::yield_now().await;
    let mut excess = relay.open_service_stream(4).await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), excess.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        error
            .get_ref()
            .and_then(|source| source.downcast_ref::<keywire::mux::ResetError>())
            .is_some_and(|reset| reset.remote)
    );
    worker.abort();
    let _ = worker.await;
    drop(first_sender);
    let second_sender = relay.open_service_stream(4).await.unwrap();
    let second = tokio::time::timeout(Duration::from_secs(1), queue.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second.kind, Kind::Pair);
    drop(second);
    drop(second_sender);
    relay.close();
    node.close();
}
