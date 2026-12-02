use keywire::{
    roster::{state::State, store},
    roster_sync::{Backend, Session, SessionConfig},
};
use std::{sync::Arc, time::Duration};
use tokio::{io::duplex, sync::mpsc};

struct BackendWithEvents {
    state: State,
    started: mpsc::Sender<()>,
}
impl Backend for BackendWithEvents {
    fn snapshot(&self) -> Result<State, store::Error> {
        let _ = self.started.try_send(());
        Ok(self.state.clone())
    }
    fn apply_sync(&self, _: &[Vec<u8>]) -> Result<(), store::Error> {
        Ok(())
    }
}

#[tokio::test]
async fn cancelled_slot_waiter_does_not_open_exchange_or_consume_slot() {
    let (started, mut events) = mpsc::channel(3);
    let backend = Arc::new(BackendWithEvents {
        state: State::new([0; 32], "keywire").unwrap(),
        started,
    });
    let session = Arc::new(
        Session::new(
            backend,
            SessionConfig {
                timeout: Duration::from_secs(3),
                concurrent: 2,
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let mut tasks = Vec::new();
    let mut peers = Vec::new();
    for _ in 0..2 {
        let (mut stream, peer) = duplex(1024);
        peers.push(peer);
        let session = session.clone();
        tasks.push(tokio::spawn(async move {
            session.exchange(&mut stream, true).await
        }));
    }
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .unwrap()
            .unwrap();
    }
    let (mut third, third_peer) = duplex(1024);
    peers.push(third_peer);
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            session.exchange(&mut third, true)
        )
        .await
        .is_err()
    );
    assert!(events.try_recv().is_err());
    tasks.remove(0).abort();
    let session_copy = session.clone();
    let third_task = tokio::spawn(async move { session_copy.exchange(&mut third, true).await });
    tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    third_task.abort();
    for task in tasks {
        task.abort();
    }
    drop(peers);
}
