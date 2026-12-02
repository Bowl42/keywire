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
    /// The path must be absolute and the host name must be bounded.
    #[error("invalid host secret configuration")]
    Configuration,
}
impl HostSecret {
    /// Set an absolute file path and the local host name used in proofs.
    /// An empty name uses the operating-system host name when loaded.
    pub fn new(path: impl Into<PathBuf>, host: &str) -> Result<Self, Error> {
        let path = path.into();
        if !path.is_absolute() || host.len() > 255 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            path,
            host: host.to_owned(),
            value: OnceLock::new(),
        })
    }
    /// Construct the default per-user cache path.
    /// Returns `None` when the cache directory is unavailable.
    pub fn user_default() -> Option<Self> {
        let home = std::env::var_os("HOME");
        #[cfg(target_os = "macos")]
        let cache = PathBuf::from(home?).join("Library/Caches");
        #[cfg(all(unix, not(target_os = "macos")))]
        let cache = unix_cache_dir(std::env::var_os("XDG_CACHE_HOME"), home)?;
        #[cfg(not(unix))]
        let cache = {
            let _ = home;
            PathBuf::from(std::env::var_os("LOCALAPPDATA")?)
        };
        Self::new(cache.join("keywire").join("loopback-secret"), "").ok()
    }
    /// Return a cached key, creating the file atomically when it does not exist.
    /// An unreadable, insecure, malformed, or uncreatable file yields `None`.
    pub fn get(&self) -> Option<LoopbackSecret> {
        self.value
            .get_or_init(|| {
                let key = load_or_create(&self.path).ok()?;
                let hostname;
                let host = if self.host.is_empty() {
                    hostname = hostname::get()
                        .ok()
                        .and_then(|name| name.into_string().ok())
                        .unwrap_or_default();
                    &hostname
                } else {
                    &self.host
                };
                LoopbackSecret::new(*key, host).ok()
            })
            .clone()
    }
}

#[cfg(any(all(unix, not(target_os = "macos")), all(test, unix)))]
fn unix_cache_dir(
    cache: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    match cache.filter(|path| !path.is_empty()) {
        Some(path) if Path::new(&path).is_absolute() => Some(PathBuf::from(path)),
        Some(_) => None,
        None => Some(PathBuf::from(home.filter(|path| !path.is_empty())?).join(".cache")),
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
#[cfg(not(any(unix, windows)))]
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
#[cfg(not(any(unix, windows)))]
fn load_or_create(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    read_secret(path)
}

#[cfg(windows)]
use windows::load_or_create;

#[cfg(windows)]
mod windows {
    use super::*;
    use std::{
        fs::{self, File},
        io::Read,
    };
    use windows_permissions::{
        LocalBox, SecurityDescriptor, Sid,
        constants::{SeObjectType, SecurityInformation},
        utilities, wrappers,
    };
    use winsafe::{self as win, co};

    fn invalid_acl() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "invalid host secret ACL")
    }

    fn validate_acl(file: &File) -> io::Result<()> {
        let descriptor = wrappers::GetSecurityInfo(
            file,
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner | SecurityInformation::Dacl,
        )?;
        let owner = wrappers::GetSecurityDescriptorOwner(&descriptor)?.ok_or_else(invalid_acl)?;
        let user = utilities::current_process_sid()?;
        let system: LocalBox<Sid> = "S-1-5-18".parse()?;
        let admins: LocalBox<Sid> = "S-1-5-32-544".parse()?;
        // Converting fails for a null DACL. A missing DACL has no D: component.
        let sddl = wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(
            &descriptor,
            SecurityInformation::Dacl,
        )?;
        let sddl = sddl.to_str().ok_or_else(invalid_acl)?;
        validate_dacl(sddl, |text| {
            let Ok(sid) = text.parse::<LocalBox<Sid>>() else {
                return false;
            };
            *sid == *owner || *sid == *user || *sid == *system || *sid == *admins
        })
    }

    fn validate_dacl(sddl: &str, mut allowed: impl FnMut(&str) -> bool) -> io::Result<()> {
        let dacl = sddl.strip_prefix("D:").ok_or_else(invalid_acl)?;
        let first = dacl.find('(').unwrap_or(dacl.len());
        let flags = &dacl[..first];
        // Windows emits only P, AI and AR as DACL flags.
        let mut rest = flags;
        while !rest.is_empty() {
            if let Some(next) = rest
                .strip_prefix('P')
                .or_else(|| rest.strip_prefix("AI"))
                .or_else(|| rest.strip_prefix("AR"))
            {
                rest = next;
            } else {
                return Err(invalid_acl());
            }
        }
        let mut aces = &dacl[first..];
        while !aces.is_empty() {
            let body = aces.strip_prefix('(').ok_or_else(invalid_acl)?;
            let end = body.find(')').ok_or_else(invalid_acl)?;
            let entry = &body[..end];
            if entry.contains('(') {
                return Err(invalid_acl());
            }
            let mut fields = entry.split(';');
            let kind = fields.next().ok_or_else(invalid_acl)?;
            let _flags = fields.next().ok_or_else(invalid_acl)?;
            let _rights = fields.next().ok_or_else(invalid_acl)?;
            let _object = fields.next().ok_or_else(invalid_acl)?;
            let _inherited = fields.next().ok_or_else(invalid_acl)?;
            let sid = fields.next().ok_or_else(invalid_acl)?;
            if fields.next().is_some()
                || sid.is_empty()
                || (kind != "D" && (kind != "A" || !allowed(sid)))
            {
                return Err(invalid_acl());
            }
            aces = &body[end + 1..];
        }
        Ok(())
    }

    pub(super) fn read_secret(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
        let mut file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() != 32 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid host secret file",
            ));
        }
        validate_acl(&file)?;
        let mut key = Zeroizing::new([0; 32]);
        file.read_exact(key.as_mut())?;
        Ok(key)
    }

    struct TempFile(PathBuf);
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }

    fn win_error(error: co::ERROR) -> io::Error {
        io::Error::from_raw_os_error(error.raw() as i32)
    }

    fn create_secret(path: &Path, key: &[u8; 32]) -> io::Result<()> {
        let user = utilities::current_process_sid()?;
        let user = wrappers::ConvertSidToStringSid(&user)?;
        let user = user.to_str().ok_or_else(invalid_acl)?;
        let text = format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)");
        let relative: LocalBox<SecurityDescriptor> = text.parse()?;
        let acl = wrappers::GetSecurityDescriptorDacl(&relative)?.ok_or_else(invalid_acl)?;
        let mut descriptor = win::InitializeSecurityDescriptor().map_err(win_error)?;
        descriptor.Control = co::SE::DACL_PRESENT | co::SE::DACL_PROTECTED;
        descriptor.Dacl = std::ptr::from_ref(acl).cast::<win::ACL>().cast_mut();
        let mut attributes = win::SECURITY_ATTRIBUTES::default();
        attributes.set_lpSecurityDescriptor(Some(&mut descriptor));
        let path_text = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid host secret path")
        })?;
        let (file, _) = win::HFILE::CreateFile(
            path_text,
            co::GENERIC::READ | co::GENERIC::WRITE,
            None,
            Some(&attributes),
            co::DISPOSITION::CREATE_NEW,
            co::FILE_ATTRIBUTE::NORMAL,
            Some(co::FILE_FLAG::WRITE_THROUGH),
            None,
            None,
        )
        .map_err(win_error)?;
        let result = file.WriteFile(key).map_err(win_error).and_then(|written| {
            if written == key.len() as u32 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "short host secret write",
                ))
            }
        });
        drop(file);
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }

    pub(super) fn load_or_create(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
        match read_secret(path) {
            Ok(key) => return Ok(key),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent"))?;
        fs::create_dir_all(dir)?;
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(key.as_mut()).map_err(io::Error::other)?;
        for _ in 0..16 {
            let mut random = [0; 16];
            getrandom::fill(&mut random).map_err(io::Error::other)?;
            let mut name = String::with_capacity(49);
            name.push_str(".loopback-secret-");
            use std::fmt::Write as _;
            for byte in random {
                let _ = write!(name, "{byte:02x}");
            }
            let temporary = dir.join(name);
            match create_secret(&temporary, &key) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
            let _remove = TempFile(temporary.clone());
            return match fs::hard_link(&temporary, path) {
                Ok(()) => Ok(key),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => read_secret(path),
                Err(error) => Err(error),
            };
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot create temporary secret",
        ))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::Arc;

        fn directory() -> PathBuf {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            std::env::temp_dir().join(format!("keywire-hostsecret-{suffix}"))
        }

        #[test]
        fn dacl_accepts_only_regular_allowed_or_denied_entries() {
            let allowed = |sid: &str| sid == "SY" || sid == "BA";
            for dacl in ["D:", "D:PAI(A;;FA;;;SY)(D;;FA;;;WD)(A;;FA;;;BA)"] {
                assert!(validate_dacl(dacl, allowed).is_ok(), "{dacl}");
            }
            for dacl in [
                "",
                "D:NO_ACCESS_CONTROL",
                "D:(A;;FA;;;WD)",
                "D:(OA;;FA;;;SY)",
                "D:(A;;FA;;;SY;extra)",
                "D:(A;;FA;;;SY",
            ] {
                assert!(validate_dacl(dacl, allowed).is_err(), "{dacl}");
            }
        }

        #[test]
        fn creation_is_concurrent_and_acl_is_checked() {
            let directory = directory();
            let path = Arc::new(directory.join("sub/secret"));
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    let path = Arc::clone(&path);
                    std::thread::spawn(move || *load_or_create(&path).unwrap())
                })
                .collect();
            let keys: Vec<_> = threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect();
            assert!(keys.iter().all(|key| *key == keys[0]));
            assert_eq!(*read_secret(&path).unwrap(), keys[0]);

            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&*path)
                .unwrap();
            let descriptor: LocalBox<SecurityDescriptor> = "D:P(A;;FA;;;WD)".parse().unwrap();
            let acl = wrappers::GetSecurityDescriptorDacl(&descriptor)
                .unwrap()
                .unwrap();
            wrappers::SetSecurityInfo(
                &mut file,
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
                None,
                None,
                Some(acl),
                None,
            )
            .unwrap();
            assert!(validate_acl(&file).is_err());
            wrappers::SetSecurityInfo(
                &mut file,
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
                None,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(validate_acl(&file).is_err());
            drop(file);
            fs::remove_dir_all(directory).unwrap();
        }
    }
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
    fn unix_default_cache_requires_absolute_nonempty_xdg_path() {
        let home = std::env::temp_dir().join("home");
        let cache = std::env::temp_dir().join("cache");
        let home_value = Some(home.clone().into_os_string());
        assert_eq!(
            unix_cache_dir(Some(cache.clone().into_os_string()), None),
            Some(cache)
        );
        assert_eq!(
            unix_cache_dir(None, home_value.clone()),
            Some(home.join(".cache"))
        );
        assert_eq!(
            unix_cache_dir(Some("".into()), home_value.clone()),
            Some(home.join(".cache"))
        );
        assert_eq!(unix_cache_dir(Some("relative".into()), home_value), None);
        assert_eq!(unix_cache_dir(None, Some("".into())), None);
        assert_eq!(unix_cache_dir(None, None), None);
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
        let without_hostname = HostSecret::new(&*path, "").unwrap();
        assert!(without_hostname.get().is_some());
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
        let cached_failure = HostSecret::new(&short, "host").unwrap();
        assert!(cached_failure.get().is_none());
        fs::write(&short, [3; 32]).unwrap();
        assert!(cached_failure.get().is_none());
        assert!(HostSecret::new(&short, "host").unwrap().get().is_some());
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
