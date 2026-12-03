use keywire::{
    forward,
    mux::{Config, RecordTransport, Session},
};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Mutex, mpsc},
};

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
    async fn receive_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let message = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::other("closed"))?;
        if message.len() > buffer.len() {
            return Err(io::Error::other("too large"));
        }
        buffer[..message.len()].copy_from_slice(&message);
        Ok(message.len())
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
        Config {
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
        Config::default(),
    )
    .unwrap();
    (a, b)
}

#[tokio::test]
async fn request_exchanges_target_and_status() {
    let (client, server) = sessions();
    let (tx, mut rx) = mpsc::channel(1);
    server
        .register_service(2, move |s| {
            let _ = tx.try_send(s);
        })
        .unwrap();
    let task = tokio::spawn(async move {
        let mut stream = rx.recv().await.unwrap();
        assert_eq!(
            forward::read_target::<16>(&mut stream, Duration::from_secs(1))
                .await
                .unwrap(),
            [7; 16]
        );
        stream.write_all(&[1]).await.unwrap();
        let mut msg = [0; 4];
        stream.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"test");
    });
    let mut stream = forward::request(&client, &[7; 16], Duration::from_secs(1))
        .await
        .unwrap();
    stream.write_all(b"test").await.unwrap();
    task.await.unwrap();
    client.close();
    server.close();
}

#[tokio::test]
async fn request_maps_refusals_and_times_out() {
    for byte in [0, 2, 3, 4, 5, 6, 255] {
        let (client, server) = sessions();
        server
            .register_service(2, move |s| {
                forward::refuse(&s, byte).unwrap();
            })
            .unwrap();
        let err = forward::request(&client, &[1; 32], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(
            match byte {
                2 => matches!(err, forward::Error::NotAdmitted),
                3 => matches!(err, forward::Error::Unreachable),
                4 => matches!(err, forward::Error::Busy),
                5 => matches!(err, forward::Error::Refused),
                _ => matches!(err, forward::Error::UnknownStatus(value) if value == byte),
            },
            "incorrect error for status {byte}: {err:?}"
        );
        client.close();
        server.close();
    }
    let (client, server) = sessions();
    server.register_service(2, |_| {}).unwrap();
    assert!(matches!(
        forward::request(&client, &[1; 16], Duration::from_millis(20)).await,
        Err(forward::Error::Timeout)
    ));
    client.close();
    server.close();
}

#[tokio::test]
async fn pipe_carries_both_directions_and_resets_on_end() {
    let (a, carrier_a) = sessions();
    let (b, carrier_b) = sessions();
    let (tx_a, mut rx_a) = mpsc::channel(1);
    let (tx_b, mut rx_b) = mpsc::channel(1);
    carrier_a
        .register_service(2, move |s| {
            let _ = tx_a.try_send(s);
        })
        .unwrap();
    carrier_b
        .register_service(3, move |s| {
            let _ = tx_b.try_send(s);
        })
        .unwrap();
    let mut client = a.open_service_stream(2).await.unwrap();
    let mut target = b.open_service_stream(3).await.unwrap();
    let first = rx_a.recv().await.unwrap();
    let second = rx_b.recv().await.unwrap();
    let bridge = tokio::spawn(forward::pipe(first, second));
    client.write_all(b"from client").await.unwrap();
    let mut message = [0; 11];
    target.read_exact(&mut message).await.unwrap();
    assert_eq!(&message, b"from client");
    target.write_all(b"from target").await.unwrap();
    client.read_exact(&mut message).await.unwrap();
    assert_eq!(&message, b"from target");
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), bridge)
        .await
        .unwrap()
        .unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_secs(1), target.read(&mut byte))
            .await
            .unwrap()
            .is_err()
    );
    a.close();
    b.close();
    carrier_a.close();
    carrier_b.close();
}
