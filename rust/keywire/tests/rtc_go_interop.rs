use keywire::{
    path::{MAX_WIRE_MESSAGE, Path},
    rtc, rtc_transport,
};
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Mutex,
    time::Duration,
};

struct Signal {
    input: Mutex<ChildStdin>,
    output: Mutex<BufReader<ChildStdout>>,
}
impl Path for Signal {
    async fn send(&self, msg: &[u8]) -> io::Result<()> {
        let s = std::str::from_utf8(msg).map_err(io::Error::other)?;
        let data = serde_json::to_vec(s).map_err(io::Error::other)?;
        let mut input = self
            .input
            .lock()
            .map_err(|_| io::Error::other("signalling lock poisoned"))?;
        input.write_all(&data)?;
        input.write_all(b"\n")?;
        input.flush()
    }
    async fn receive(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut output = self
            .output
            .lock()
            .map_err(|_| io::Error::other("signalling lock poisoned"))?;
        let mut line = Vec::new();
        let n = output
            .by_ref()
            .take((6 * rtc::MAX_DESCRIPTION + 4) as u64)
            .read_until(b'\n', &mut line)?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let s: String = serde_json::from_slice(&line).map_err(io::Error::other)?;
        if s.len() > buffer.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        buffer[..s.len()].copy_from_slice(s.as_bytes());
        Ok(s.len())
    }
    async fn close(&self) -> io::Result<()> {
        Ok(())
    }
}
struct Helper(Child);
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn build() -> PathBuf {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let binary = std::env::temp_dir().join(format!(
        "keywire-rtc-interop-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let go = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../go");
    let status = Command::new("go")
        .current_dir(go)
        .args(["build", "-tags", "keywire_interop", "-o"])
        .arg(&binary)
        .arg("./internal/interop/rtc")
        .env("GOENV", "off")
        .env("GOCACHEPROG", "")
        .env("GOCACHE", std::env::temp_dir().join("keywire-go-cache"))
        .env("GOTMPDIR", std::env::temp_dir())
        .status()
        .expect("Go is required for WebRTC interop tests");
    assert!(status.success(), "Go RTC helper failed to build");
    binary
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_rust_data_channels_exchange_maximum_message_in_both_directions() {
    let binary = build();
    for role in ["offer", "answer"] {
        let mut helper = Helper(
            Command::new(&binary)
                .arg(role)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let signal = Signal {
            input: Mutex::new(helper.0.stdin.take().unwrap()),
            output: Mutex::new(BufReader::new(helper.0.stdout.take().unwrap())),
        };
        let config = rtc::Config::default();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let path = if role == "offer" {
            rtc_transport::answer(&signal, addr, &config).await
        } else {
            rtc_transport::offer(&signal, addr, &config).await
        }
        .unwrap();
        let message: Vec<u8> = (0..MAX_WIRE_MESSAGE).map(|i| i as u8).collect();
        path.send(&message).await.unwrap();
        let mut received = vec![0; MAX_WIRE_MESSAGE];
        let n = tokio::time::timeout(Duration::from_secs(5), path.receive(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..n], message);
        path.close().await.unwrap();
    }
    let _ = std::fs::remove_file(binary);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn go_rust_webrtc_paths_carry_noise_and_mux_streams() {
    use keywire::{
        compress::negotiation::Mode,
        connection::HandshakeConfig,
        identity::Keypair,
        limits::Limits,
        network::{Config, Network},
        roster::store::{MemoryStore, Roster},
    };
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    let binary = build();
    for role in ["stream-offer", "stream-answer"] {
        let mut helper = Helper(
            Command::new(&binary)
                .arg(role)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .unwrap(),
        );
        let signal = Signal {
            input: Mutex::new(helper.0.stdin.take().unwrap()),
            output: Mutex::new(BufReader::new(helper.0.stdout.take().unwrap())),
        };
        let mut line = String::new();
        signal.output.lock().unwrap().read_line(&mut line).unwrap();
        let info: serde_json::Value = serde_json::from_str(&line).unwrap();
        let network_id: [u8; 32] = hex::decode(info["network"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let records: Vec<Vec<u8>> = info["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| hex::decode(r.as_str().unwrap()).unwrap())
            .collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        let (roster, _) =
            Roster::open(network_id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
        roster.apply(&records, now).unwrap();
        let (local, remote) = if role == "stream-offer" {
            (1, 2)
        } else {
            (2, 1)
        };
        let network = Network::new(Config {
            handshake: HandshakeConfig {
                app: "example.test".into(),
                network: network_id,
                keypair: Keypair::from_private([local; 32]),
                features: 0,
                timeout: Duration::from_secs(10),
                loopback: None,
            },
            domain: Default::default(),
            roster: Arc::new(roster),
            host_secret: None,
            limits: Limits::default(),
            compression: Mode::Auto,
            passive: true,
            extensions: vec![],
        })
        .unwrap();
        let remote = Keypair::from_private([remote; 32]).public;
        let config = rtc::Config::default();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let result = tokio::time::timeout(Duration::from_secs(30), async {
            let path = if role == "stream-offer" {
                rtc_transport::answer(&signal, addr, &config).await.unwrap()
            } else {
                rtc_transport::offer(&signal, addr, &config).await.unwrap()
            };
            let conn = if role == "stream-offer" {
                network.accept_path(path).await.unwrap()
            } else {
                network.dial_path(path, remote).await.unwrap()
            };
            let stream = Arc::new(conn.open_stream().await.unwrap());
            let data: Vec<u8> = (0..200 * 1024).map(|i| i as u8).collect();
            let sent = data.clone();
            let writer = stream.clone();
            let task = tokio::spawn(async move {
                writer.write(&sent).await.unwrap();
                writer.close_write().await.unwrap();
            });
            let mut got = vec![0; data.len()];
            let mut offset = 0;
            while offset < got.len() {
                let n = stream.read(&mut got[offset..]).await.unwrap();
                assert_ne!(n, 0);
                offset += n;
            }
            task.await.unwrap();
            assert_eq!(got, data);
            signal.input.lock().unwrap().write_all(b"\n").unwrap();
        })
        .await;
        network.close();
        result.unwrap();
    }
    let _ = std::fs::remove_file(binary);
}
