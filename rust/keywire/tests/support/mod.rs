#![allow(dead_code)]
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};

// Hash files independently so directory iteration order does not affect the cache key.
fn hash_tree(root: &Path, directory: &Path, combined: &mut [u8; 32]) {
    for entry in fs::read_dir(directory).expect("read Go source directory") {
        let entry = entry.expect("read Go source entry");
        let path = entry.path();
        let kind = entry.file_type().expect("read Go source type");
        if kind.is_dir() {
            hash_tree(root, &path, combined);
        } else if kind.is_file() {
            let mut hash = Sha256::new();
            hash.update(
                path.strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .as_bytes(),
            );
            let mut file = fs::File::open(&path).expect("open Go source");
            let mut buffer = [0; 8192];
            loop {
                let count = file.read(&mut buffer).expect("read Go source");
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
            }
            for (byte, digest) in combined.iter_mut().zip(hash.finalize()) {
                *byte ^= digest;
            }
        }
    }
}

fn fingerprint(root: &Path, package: &str) -> String {
    let version = Command::new("go")
        .arg("version")
        .output()
        .unwrap_or_else(|error| {
            panic!("Go is required for interop tests (failed to run go): {error}")
        });
    assert!(
        version.status.success(),
        "go version failed: {}",
        version.status
    );
    let environment = Command::new("go")
        .current_dir(root)
        .args([
            "env",
            "GOOS",
            "GOARCH",
            "CGO_ENABLED",
            "GOFLAGS",
            "GOWORK",
            "GOTOOLCHAIN",
        ])
        .output()
        .expect("failed to read Go build environment");
    assert!(
        environment.status.success(),
        "go env failed: {}",
        environment.status
    );
    let mut sources = [0; 32];
    hash_tree(root, root, &mut sources);
    let mut hash = Sha256::new();
    hash.update(sources);
    hash.update(package.as_bytes());
    hash.update(version.stdout);
    hash.update(environment.stdout);
    hex::encode(hash.finalize())
}

fn build(package: &str, name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("rust/target"));
    let target = if target.is_absolute() {
        target
    } else {
        root.join("rust").join(target)
    };
    fs::create_dir_all(&target).unwrap();
    let lock = target.join("keywire-interop-build.lock");
    let start = Instant::now();
    loop {
        match fs::create_dir(&lock) {
            Ok(()) => break,
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && start.elapsed() < Duration::from_secs(120) =>
            {
                thread::sleep(Duration::from_millis(100))
            }
            Err(e) => panic!("cannot acquire Go interop build lock: {e}"),
        }
    }
    struct Lock(PathBuf);
    impl Drop for Lock {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _lock = Lock(lock);
    let output = target.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let stamp = target.join(format!("{name}.sha256"));
    let fingerprint = fingerprint(&root.join("go"), package);
    if output.is_file() && fs::read(&stamp).ok().as_deref() == Some(fingerprint.as_bytes()) {
        return output;
    }
    // An interrupted or failed build must not leave a valid cache entry.
    let _ = fs::remove_file(&stamp);
    let status = Command::new("go")
        .current_dir(root.join("go"))
        .args(["build", "-o"])
        .arg(&output)
        .arg(package)
        .status()
        .unwrap_or_else(|e| {
            panic!("Go is required for interop tests (failed to run go build): {e}")
        });
    assert!(status.success(), "go build {package} failed: {status}");
    fs::write(stamp, fingerprint).expect("write Go build cache stamp");
    output
}

pub fn helper(name: &str) -> PathBuf {
    static CONNECTION: OnceLock<PathBuf> = OnceLock::new();
    static PAIR: OnceLock<PathBuf> = OnceLock::new();
    static LAN: OnceLock<PathBuf> = OnceLock::new();
    match name {
        "connection" => CONNECTION
            .get_or_init(|| {
                build(
                    "./internal/interop/connection",
                    "keywire-interop-connection",
                )
            })
            .clone(),
        "pair_dialer" => PAIR
            .get_or_init(|| {
                build(
                    "./internal/interop/pair_dialer",
                    "keywire-interop-pair-dialer",
                )
            })
            .clone(),
        "lan" => LAN
            .get_or_init(|| build("./internal/interop/lan", "keywire-interop-lan"))
            .clone(),
        _ => panic!("unknown interop helper"),
    }
}

pub fn peer_binary() -> OsString {
    static PEER: OnceLock<OsString> = OnceLock::new();
    PEER.get_or_init(|| {
        std::env::var_os("KEYWIRE_PEER")
            .unwrap_or_else(|| build("./cmd/keywire-peer", "keywire-peer").into_os_string())
    })
    .clone()
}

pub struct Process(pub Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl Process {
    pub fn start(binary: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> Self {
        Self(
            Command::new(binary)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("failed to start interop peer"),
        )
    }
    pub fn json<T: serde::de::DeserializeOwned>(&mut self) -> T {
        let stdout = self.0.stdout.take().expect("peer stdout");
        let mut reader = BufReader::new(stdout).take(1024 * 1024);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read peer JSON");
        assert!(
            line.ends_with('\n'),
            "peer did not print a bounded JSON line"
        );
        serde_json::from_str(&line).expect("invalid peer JSON")
    }
}
