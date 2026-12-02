//! Host-local secret files used for loopback proof negotiation.
use crate::connection::LoopbackSecret;
#[cfg(unix)]
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::OnceLock,
};
use zeroize::Zeroizing;

/// A lazily loaded host secret. A failure disables loopback claims.
#[derive(Debug)]
pub struct HostSecret {
    path: PathBuf,
    host: String,
    value: OnceLock<Option<LoopbackSecret>>,
}
/// Invalid host secret configuration.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The path must be absolute and the host name must be nonempty and bounded.
    #[error("invalid host secret configuration")]
    Configuration,
}
impl HostSecret {
    /// Set an absolute file path and the local host name used in proofs.
    pub fn new(path: impl Into<PathBuf>, host: &str) -> Result<Self, Error> {
        let path = path.into();
        if !path.is_absolute() || host.is_empty() || host.len() > 255 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            path,
            host: host.to_owned(),
            value: OnceLock::new(),
        })
    }
    /// Construct the default per-user cache path and operating-system host name.
    /// Returns `None` when either value is unavailable.
    pub fn user_default() -> Option<Self> {
        let home = std::env::var_os("HOME");
        #[cfg(target_os = "macos")]
        let cache = PathBuf::from(home?).join("Library/Caches");
        #[cfg(all(unix, not(target_os = "macos")))]
        let cache = match std::env::var_os("XDG_CACHE_HOME") {
            Some(path) if Path::new(&path).is_absolute() => PathBuf::from(path),
            _ => PathBuf::from(home?).join(".cache"),
        };
        #[cfg(not(unix))]
        let cache = {
            let _ = home;
            PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
        };
        let host = hostname::get().ok()?.into_string().ok()?;
        Self::new(cache.join("keywire").join("loopback-secret"), &host).ok()
    }
    /// Return a cached key, creating the file atomically when it does not exist.
    /// An unreadable, insecure, malformed, or uncreatable file yields `None`.
    pub fn get(&self) -> Option<LoopbackSecret> {
        self.value
            .get_or_init(|| {
                load_or_create(&self.path)
                    .ok()
                    .and_then(|key| LoopbackSecret::new(*key, &self.host).ok())
            })
            .clone()
    }
}

#[cfg(unix)]
fn read_secret(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    use std::os::unix::fs::PermissionsExt;
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != 32 || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid host secret file",
        ));
    }
    let mut secret = Zeroizing::new([0; 32]);
    file.read_exact(secret.as_mut())?;
    Ok(secret)
}
#[cfg(not(unix))]
fn read_secret(_path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "host secret permissions unavailable",
    ))
}
#[cfg(unix)]
struct TempFile(PathBuf);
#[cfg(unix)]
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(unix)]
fn load_or_create(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    match read_secret(path) {
        Ok(secret) => return Ok(secret),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let mut secret = Zeroizing::new([0; 32]);
    getrandom::fill(secret.as_mut()).map_err(io::Error::other)?;
    for _ in 0..16 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(io::Error::other)?;
        let mut name = String::with_capacity(49);
        name.push_str(".loopback-secret-");
        use std::fmt::Write as _;
        for byte in random {
            let _ = write!(name, "{byte:02x}");
        }
        let temporary = dir.join(name);
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let _remove = TempFile(temporary.clone());
        file.write_all(secret.as_ref())?;
        file.sync_all()?;
        drop(file);
        return match fs::hard_link(&temporary, path) {
            Ok(()) => Ok(secret),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => read_secret(path),
            Err(err) => Err(err),
        };
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot create temporary secret",
    ))
}
#[cfg(not(unix))]
fn load_or_create(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    read_secret(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        sync::Arc,
    };
    fn directory() -> PathBuf {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).unwrap();
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        std::env::temp_dir().join(format!("keywire-hostsecret-{suffix}"))
    }
    #[test]
    fn concurrent_creation_and_refusals() {
        let directory = directory();
        let path = Arc::new(directory.join("sub/secret"));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || *load_or_create(&path).unwrap())
            })
            .collect();
        let keys: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert!(keys.iter().all(|key| *key == keys[0]));
        assert_eq!(
            fs::metadata(&*path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(*read_secret(&path).unwrap(), keys[0]);
        let short = directory.join("short");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&short)
            .unwrap();
        file.write_all(&[0; 31]).unwrap();
        drop(file);
        assert!(load_or_create(&short).is_err());
        let open = directory.join("open");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&open)
            .unwrap();
        file.write_all(&[0; 32]).unwrap();
        drop(file);
        fs::set_permissions(&open, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create(&open).is_err());
        assert!(HostSecret::new("relative/secret", "host").is_err());
        fs::remove_dir_all(directory).unwrap();
    }
}
