use keywire::{
    compress::negotiation::Mode,
    connection::HandshakeConfig,
    identity::Keypair,
    limits::Limits,
    network::{Config, Network},
    roster::store::{MemoryStore, Roster},
    rtc,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::io::AsyncReadExt;

struct Helper {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    binary: PathBuf,
}
impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.binary);
    }
}
impl Helper {
    fn new() -> (Self, serde_json::Value) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let binary = std::env::temp_dir().join(format!(
            "keywire-rtc-network-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let status = Command::new("go")
            .current_dir(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../go"))
            .args(["build", "-tags", "keywire_interop", "-o"])
            .arg(&binary)
            .arg("./internal/interop/rtc_network")
            .env("GOENV", "off")
            .env("GOCACHEPROG", "")
            .env("GOCACHE", std::env::temp_dir().join("keywire-go-cache"))
            .env("GOTMPDIR", std::env::temp_dir())
            .status()
            .expect("Go is required for RTC network interoperability");
        assert!(status.success(), "Go RTC network helper failed to build");
        let mut child = Command::new(&binary)
            .arg("network")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut helper = Self {
            child,
            input,
            output,
            binary,
        };
        let info = helper.read();
        (helper, info)
    }
    fn read(&mut self) -> serde_json::Value {
        const MAX_HELPER_LINE: u64 = 64 * 1024;
        let mut line = Vec::new();
        self.output
            .by_ref()
            .take(MAX_HELPER_LINE)
            .read_until(b'\n', &mut line)
            .unwrap();
        assert_eq!(
            line.last(),
            Some(&b'\n'),
            "Go helper closed stdout or exceeded its output limit"
        );
        serde_json::from_slice(&line).unwrap()
    }
    fn command(&mut self, command: &str) -> serde_json::Value {
        writeln!(self.input, "{command}").unwrap();
        self.input.flush().unwrap();
        self.read()
    }
}
fn network(info: &serde_json::Value) -> (Network, [u8; 32]) {
    let id: [u8; 32] = hex::decode(info["network"].as_str().unwrap())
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
    let (roster, _) = Roster::open(id, "keywire", Arc::new(MemoryStore::default()), now).unwrap();
    roster.apply(&records, now).unwrap();
    let net = Network::new(Config {
        stun: Vec::new(),
        handshake: HandshakeConfig {
            app: "example.test".into(),
            network: id,
            keypair: Keypair::from_private([2; 32]),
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
    net.configure_rtc(rtc::Config {
        port_mapper: None,
        ..Default::default()
    })
    .unwrap();
    (net, Keypair::from_private([1; 32]).public)
}
async fn connect(
    net: &Network,
    key: [u8; 32],
    info: &serde_json::Value,
) -> keywire::connection::Conn {
    net.dial_endpoint(&format!("ws://{}/", info["address"].as_str().unwrap()), key)
        .await
        .unwrap()
}
async fn exchange(net: &Network, key: [u8; 32]) {
    let stream = Arc::new(net.open_stream(key, false).await.unwrap());
    let data: Vec<u8> = (0..200_000).map(|i| i as u8).collect();
    let sent = data.clone();
    let writer = stream.clone();
    let task = tokio::spawn(async move {
        writer.write(&sent).await.unwrap();
        writer.close_write().await.unwrap();
    });
    let mut result = vec![0; data.len()];
    let mut offset = 0;
    while offset < result.len() {
        let n = stream.read(&mut result[offset..]).await.unwrap();
        assert!(n > 0);
        offset += n;
    }
    task.await.unwrap();
    assert_eq!(result, data);
}
async fn upgrade(go_offers: bool) {
    let (mut helper, info) = Helper::new();
    let (net, key) = network(&info);
    let carrier = connect(&net, key, &info).await;
    let mut selected = false;
    for _ in 0..16 {
        if go_offers {
            let result = helper.command("upgrade");
            assert!(result.get("error").is_none(), "{result}");
        } else {
            net.upgrade_rtc(&carrier).await.unwrap();
        }
        // Direct paths are ranked by their handshake hashes. Give both
        // networks time to retire the lower-ranked path before trying again.
        tokio::time::sleep(Duration::from_millis(250)).await;
        selected = net.path(key).is_some_and(|path| path.webrtc)
            && helper.command("status")["rtc"] == true;
        if selected {
            break;
        }
    }
    assert!(selected, "WebRTC did not become Go's selected path");
    carrier.close();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if net.path(key).is_some_and(|path| path.webrtc) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Rust must select WebRTC");
    tokio::time::timeout(Duration::from_secs(15), exchange(&net, key))
        .await
        .unwrap();
    assert!(
        net.path(key).is_some_and(|path| path.webrtc),
        "Rust must still select WebRTC"
    );
    assert_eq!(
        helper.command("status")["rtc"],
        true,
        "Go must still select WebRTC after the direct carrier closes"
    );
    net.close();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_network_offers_to_go_network() {
    tokio::time::timeout(Duration::from_secs(75), upgrade(false))
        .await
        .unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn go_network_offers_to_rust_network() {
    tokio::time::timeout(Duration::from_secs(75), upgrade(true))
        .await
        .unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn go_network_refuses_second_offer_on_the_same_connection() {
    let (_helper, info) = Helper::new();
    let (net, key) = network(&info);
    let carrier = connect(&net, key, &info).await;
    let mut first = carrier
        .session()
        .open_service_stream(rtc::SERVICE)
        .await
        .unwrap();
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(250), first.read_exact(&mut byte))
            .await
            .is_err(),
        "first offer must stay pending"
    );
    let mut second = carrier
        .session()
        .open_service_stream(rtc::SERVICE)
        .await
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), second.read_exact(&mut byte))
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        err.to_string().contains("reset (code 0, remote: true)"),
        "expected remote cancellation, got {err}"
    );
    net.close();
}
