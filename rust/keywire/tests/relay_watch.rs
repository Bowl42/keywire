use keywire::{
    mux::{self, RecordTransport, Session},
    relay::watch::{Error, MAX_WATCHES, Registrations},
};
use std::{io, sync::Arc, time::Duration};
use tokio::sync::{Mutex, mpsc};

#[derive(Debug)]
struct Records {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
}
impl RecordTransport for Records {
    async fn send_record(&self, record: &[u8]) -> io::Result<()> {
        self.tx
            .send(record.to_vec())
            .await
            .map_err(|_| io::Error::other("closed"))
    }
    async fn receive_record(&self, buf: &mut [u8]) -> io::Result<usize> {
        let data = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if data.len() > buf.len() {
            return Err(io::Error::other("too large"));
        }
        buf[..data.len()].copy_from_slice(&data);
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
#[test]
fn watch_limits_and_invalid_urls() {
    assert!(Registrations::new(vec!["http://host".into()]).is_err());
    assert!(Registrations::new(vec!["ws://host".into(), "ws://host".into()]).is_err());
    let registrations = Registrations::new(vec!["ws://host".into()]).unwrap();
    let mut watches = Vec::new();
    for _ in 0..MAX_WATCHES {
        watches.push(registrations.watch().unwrap());
    }
    assert!(matches!(registrations.watch(), Err(Error::Busy)));
    watches.pop();
    assert!(registrations.watch().is_ok());
    registrations.close();
    assert!(matches!(registrations.watch(), Err(Error::Closed)));
}
#[tokio::test]
async fn watch_reports_changes_and_service_is_bound_to_current_manager() {
    let (a, b) = sessions();
    let (tx, mut rx) = mpsc::channel(1);
    b.register_service(6, move |s| {
        let _ = tx.try_send(s);
    })
    .unwrap();
    let r = Registrations::new(vec!["ws://host".into()]).unwrap();
    let other = Registrations::new(vec!["ws://host".into()]).unwrap();
    let (other_a, other_b) = sessions();
    other.register("ws://host", other_a).unwrap();
    let mut watch = r.watch().unwrap();
    let registration = r.register("ws://host", a).unwrap();
    watch.changed().await.unwrap();
    assert_eq!(watch.registrations().len(), 1);
    for service in [0, 1, 2, 3, 4, 5, 7, 15, 16, 255] {
        assert!(
            matches!(
                r.open_service(&registration, service, Duration::from_secs(1))
                    .await,
                Err(Error::InvalidService)
            ),
            "service {service} was accepted"
        );
    }
    assert!(matches!(
        other
            .open_service(&registration, 6, Duration::from_secs(1))
            .await,
        Err(Error::Closed)
    ));
    let _stream = r
        .open_service(&registration, 6, Duration::from_secs(1))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .unwrap()
        .unwrap();
    registration.session().close();
    tokio::time::timeout(Duration::from_secs(1), watch.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(watch.registrations().is_empty());
    assert!(matches!(
        r.open_service(&registration, 6, Duration::from_secs(1))
            .await,
        Err(Error::Closed)
    ));
    r.close();
    assert!(watch.changed().await.is_err());
    other.close();
    b.close();
    other_b.close();
}

#[tokio::test]
async fn registration_watch_coalesces_changes_and_reports_latest_state() {
    let (client, peer) = sessions();
    let registrations = Registrations::new(vec!["ws://host".into()]).unwrap();
    let mut watch = registrations.watch().unwrap();
    registrations.register("ws://host", client).unwrap();
    registrations.set_urls(Vec::new()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), watch.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(watch.registrations().is_empty());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), watch.changed())
            .await
            .is_err()
    );
    registrations.close();
    assert!(watch.changed().await.is_err());
    peer.close();
}
