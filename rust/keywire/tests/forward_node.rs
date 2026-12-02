use keywire::{
    forward::{
        self,
        node::{Carrier, Config, NodeForwarder, Policy},
    },
    identity::Key,
    mux::{self, RecordTransport, Session},
};
use std::{
    collections::BTreeSet,
    io,
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc, watch},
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
struct Access {
    members: StdMutex<BTreeSet<Key>>,
    carrier: StdMutex<Option<Carrier>>,
    changed: watch::Sender<u64>,
}
impl Policy for Access {
    fn is_owner(&self) -> bool {
        true
    }
    fn admitted(&self, key: &Key) -> bool {
        self.members.lock().unwrap().contains(key)
    }
    fn local_key(&self) -> Key {
        [9; 32]
    }
    fn carrier(&self, target: &Key) -> Option<Carrier> {
        if *target == [2; 32] {
            self.carrier.lock().unwrap().clone()
        } else {
            None
        }
    }
    fn changes(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}
fn policy(carrier: Carrier) -> Arc<Access> {
    let (changed, _) = watch::channel(0);
    Arc::new(Access {
        members: StdMutex::new([[1; 32], [2; 32], [3; 32]].into_iter().collect()),
        carrier: StdMutex::new(Some(carrier)),
        changed,
    })
}
#[tokio::test]
async fn node_forwards_refuses_bad_targets_and_revokes_both_legs() {
    let (requester, node_in) = sessions();
    let (node_out, target) = sessions();
    let (tx, mut rx) = mpsc::channel(2);
    target
        .register_service(3, move |stream| {
            let _ = tx.try_send(stream);
        })
        .unwrap();
    let access = policy(Carrier {
        session: node_out.clone(),
        forwarded: false,
        relayed: false,
    });
    let forwarding = NodeForwarder::new(access.clone(), Config::default()).unwrap();
    forwarding.install(&node_in, [1; 32], false, false).unwrap();
    assert!(matches!(
        forward::request(&requester, &[9; 32], Duration::from_secs(1)).await,
        Err(forward::Error::NotAdmitted)
    ));
    assert!(matches!(
        forward::request(&requester, &[3; 32], Duration::from_secs(1)).await,
        Err(forward::Error::Unreachable)
    ));
    let mut a = forward::request(&requester, &[2; 32], Duration::from_secs(1))
        .await
        .unwrap();
    let mut b = rx.recv().await.unwrap();
    a.write_all(b"one").await.unwrap();
    let mut data = [0; 3];
    b.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"one");
    b.write_all(b"two").await.unwrap();
    a.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"two");
    access.members.lock().unwrap().remove(&[2; 32]);
    access.changed.send_replace(1);
    let err = tokio::time::timeout(Duration::from_secs(1), a.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>())
            .map(|e| e.code),
        Some(mux::CODE_REFUSED)
    );
    let err = tokio::time::timeout(Duration::from_secs(1), b.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.get_ref()
            .and_then(|e| e.downcast_ref::<mux::ResetError>())
            .map(|e| e.code),
        Some(mux::CODE_REFUSED)
    );
    requester.close();
    node_in.close();
    node_out.close();
    target.close();
}
#[tokio::test]
async fn node_enforces_one_hop_and_per_connection_limit() {
    let (requester, node_in) = sessions();
    let (node_out, target) = sessions();
    let (tx, mut rx) = mpsc::channel(2);
    target
        .register_service(3, move |s| {
            let _ = tx.try_send(s);
        })
        .unwrap();
    let access = policy(Carrier {
        session: node_out.clone(),
        forwarded: true,
        relayed: false,
    });
    let forwarding = NodeForwarder::new(
        access.clone(),
        Config {
            per_connection: 1,
            ..Default::default()
        },
    )
    .unwrap();
    forwarding.install(&node_in, [1; 32], false, false).unwrap();
    assert!(matches!(
        forward::request(&requester, &[2; 32], Duration::from_secs(1)).await,
        Err(forward::Error::Unreachable)
    ));
    *access.carrier.lock().unwrap() = Some(Carrier {
        session: node_out.clone(),
        forwarded: true,
        relayed: true,
    });
    let _first = forward::request(&requester, &[2; 32], Duration::from_secs(1))
        .await
        .unwrap();
    let _second = rx.recv().await.unwrap();
    assert!(matches!(
        forward::request(&requester, &[2; 32], Duration::from_secs(1)).await,
        Err(forward::Error::Busy)
    ));
    requester.close();
    node_in.close();
    node_out.close();
    target.close();
}
