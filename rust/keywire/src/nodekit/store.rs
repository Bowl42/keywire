//! Bounded, atomic files for roster records and guest rosters.

use crate::{
    guest::{GuestRosterStore, MAX_GUEST_NETWORKS, StoreError as GuestError},
    identity::NetworkId,
    roster::{
        state::{MAX_RECORDS, MAX_ROSTER_SIZE},
        store::{RosterStore, StoreError},
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{
    Deserialize, Serialize,
    de::{self, DeserializeSeed, SeqAccess, Visitor},
};
#[cfg(not(windows))]
use std::{fs::OpenOptions, io::Write};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
};

/// Maximum encoded size of a roster file.
pub const MAX_ROSTER_FILE: usize = MAX_ROSTER_SIZE / 3 * 4 + 7 * MAX_RECORDS + 64;

#[derive(Serialize)]
struct Output<'a> {
    version: u8,
    records: &'a [Option<String>],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    version: u8,
    #[serde(deserialize_with = "bounded_records")]
    records: Vec<Option<String>>,
}
fn bounded_records<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<Option<String>>, D::Error> {
    struct NoMore;
    impl<'de> DeserializeSeed<'de> for NoMore {
        type Value = ();
        fn deserialize<T: serde::Deserializer<'de>>(self, _: T) -> Result<(), T::Error> {
            Err(de::Error::custom("too many records"))
        }
    }
    struct Records;
    impl<'de> Visitor<'de> for Records {
        type Value = Vec<Option<String>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded record array")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while out.len() < MAX_RECORDS {
                match seq.next_element()? {
                    Some(value) => out.push(value),
                    None => return Ok(out),
                }
            }
            seq.next_element_seed(NoMore)?;
            Ok(out)
        }
    }
    d.deserialize_seq(Records)
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid roster file")
}
fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    read_limited(path, MAX_ROSTER_FILE)
}
pub(super) fn read_limited(path: &Path, limit: usize) -> io::Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if file.metadata()?.len() > limit as u64 {
        return Err(invalid());
    }
    let mut data = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(invalid());
    }
    Ok(Some(data))
}
fn decode_optional(bytes: &[u8]) -> io::Result<Vec<Option<Vec<u8>>>> {
    let input: Input = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if input.version != 1 {
        return Err(invalid());
    }
    let canonical = serde_json::to_vec(&Output {
        version: 1,
        records: &input.records,
    })
    .map_err(|_| invalid())?;
    if canonical != bytes {
        return Err(invalid());
    }
    input
        .records
        .iter()
        .map(|record| {
            record
                .as_ref()
                .map(|record| STANDARD.decode(record).map_err(|_| invalid()))
                .transpose()
        })
        .collect()
}
fn decode(bytes: &[u8]) -> io::Result<Vec<Vec<u8>>> {
    Ok(decode_optional(bytes)?
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect())
}
fn encode_iter<'a, I>(records: I) -> io::Result<Vec<u8>>
where
    I: Iterator<Item = Option<&'a [u8]>> + Clone,
{
    let mut count = 0usize;
    let mut size = 0usize;
    for record in records.clone() {
        count += 1;
        if count > MAX_RECORDS {
            return Err(invalid());
        }
        size = size
            .checked_add(record.map_or(0, <[u8]>::len))
            .ok_or_else(invalid)?;
        if size > MAX_ROSTER_SIZE {
            return Err(invalid());
        }
    }
    let encoded: Vec<_> = records
        .map(|record| record.map(|record| STANDARD.encode(record)))
        .collect();
    let bytes = serde_json::to_vec(&Output {
        version: 1,
        records: &encoded,
    })
    .map_err(|_| invalid())?;
    if bytes.len() > MAX_ROSTER_FILE {
        return Err(invalid());
    }
    Ok(bytes)
}
fn encode(records: &[Vec<u8>]) -> io::Result<Vec<u8>> {
    encode_iter(records.iter().map(|record| Some(record.as_slice())))
}
pub(super) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(invalid)?;
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| io::Error::other("randomness unavailable"))?;
    let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let mut temp_name = name.to_os_string();
    temp_name.push(".");
    temp_name.push(suffix);
    let temp = dir.join(temp_name);
    let mut created = false;
    let result = (|| {
        #[cfg(not(windows))]
        {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temp)?;
            created = true;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
        }
        #[cfg(windows)]
        windows::write_temp(&temp, bytes, &mut created)?;
        fs::rename(&temp, path)
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(temp);
    }
    result
}

#[cfg(windows)]
mod windows {
    use std::{io, path::Path};
    use windows_permissions::{LocalBox, SecurityDescriptor, utilities, wrappers};
    use winsafe::{self as win, co};

    fn win_error(error: co::ERROR) -> io::Error {
        io::Error::from_raw_os_error(error.raw() as i32)
    }

    pub(super) fn write_temp(path: &Path, bytes: &[u8], created: &mut bool) -> io::Result<()> {
        let expected = u32::try_from(bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "file is too large"))?;
        let user = utilities::current_process_sid()?;
        let user = wrappers::ConvertSidToStringSid(&user)?;
        let user = user
            .to_str()
            .ok_or_else(|| io::Error::other("invalid user SID"))?;
        let sddl = format!("D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)");
        let relative: LocalBox<SecurityDescriptor> = sddl.parse()?;
        let acl = wrappers::GetSecurityDescriptorDacl(&relative)?
            .ok_or_else(|| io::Error::other("missing file ACL"))?;
        let mut descriptor = win::InitializeSecurityDescriptor().map_err(win_error)?;
        descriptor.Control = co::SE::DACL_PRESENT | co::SE::DACL_PROTECTED;
        descriptor.Dacl = std::ptr::from_ref(acl).cast::<win::ACL>().cast_mut();
        let mut attributes = win::SECURITY_ATTRIBUTES::default();
        attributes.set_lpSecurityDescriptor(Some(&mut descriptor));
        let name = path
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file path"))?;
        let (file, _) = win::HFILE::CreateFile(
            name,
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
        *created = true;
        let count = file.WriteFile(bytes).map_err(win_error)?;
        if count != expected {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short file write"));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn collision_does_not_claim_the_existing_file() {
            let mut random = [0; 16];
            getrandom::fill(&mut random).unwrap();
            let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            let path = std::env::temp_dir().join(format!("keywire-collision-{name}"));
            std::fs::write(&path, b"existing").unwrap();
            let mut created = false;
            assert!(write_temp(&path, b"replacement", &mut created).is_err());
            assert!(!created);
            assert_eq!(std::fs::read(&path).unwrap(), b"existing");
            std::fs::remove_file(path).unwrap();
        }
    }
}
/// File-backed roster store. A missing file loads as an empty roster.
#[derive(Debug, Clone)]
pub struct RosterFile {
    path: PathBuf,
}
impl RosterFile {
    /// Creates a store for a path without opening it.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
    /// Loads records while preserving null entries and a missing file.
    ///
    /// The ordinary [`RosterStore`] interface represents null records as empty
    /// byte strings; use this method when preserving the JSON representation.
    pub fn load_optional_records(&self) -> Result<Option<Vec<Option<Vec<u8>>>>, StoreError> {
        read(&self.path)
            .and_then(|bytes| bytes.map(|bytes| decode_optional(&bytes)).transpose())
            .map_err(|error| StoreError::Failure(error.to_string()))
    }
    /// Atomically saves records, preserving null entries.
    pub fn save_optional_records(&self, records: &[Option<Vec<u8>>]) -> Result<(), StoreError> {
        encode_iter(records.iter().map(Option::as_deref))
            .and_then(|bytes| write(&self.path, &bytes))
            .map_err(|error| StoreError::Failure(error.to_string()))
    }
}
impl RosterStore for RosterFile {
    fn load_optional_records(
        &self,
    ) -> Result<Option<crate::roster::store::StoredRecords>, StoreError> {
        RosterFile::load_optional_records(self)
    }
    fn save_optional_records(&self, records: &[Option<Vec<u8>>]) -> Result<(), StoreError> {
        RosterFile::save_optional_records(self, records)
    }
    fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        read(&self.path)
            .and_then(|b| b.map_or(Ok(Vec::new()), |b| decode(&b)))
            .map_err(|e| StoreError::Failure(e.to_string()))
    }
    fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
        encode(records)
            .and_then(|b| write(&self.path, &b))
            .map_err(|e| StoreError::Failure(e.to_string()))
    }
}
/// File-backed guest roster store, one file per network.
#[derive(Debug, Clone)]
pub struct GuestRosterDir {
    dir: PathBuf,
}
impl GuestRosterDir {
    /// Creates a store for an existing directory.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
    /// Loads a tracked roster while preserving null record entries.
    pub fn load_optional_records(&self, id: NetworkId) -> Result<Vec<Option<Vec<u8>>>, GuestError> {
        let bytes = read(&self.path(id))
            .map_err(guest_failure)?
            .ok_or(GuestError::Missing)?;
        decode_optional(&bytes).map_err(guest_failure)
    }
    /// Atomically saves a tracked roster, preserving null record entries.
    pub fn save_optional_records(
        &self,
        id: NetworkId,
        records: &[Option<Vec<u8>>],
    ) -> Result<(), GuestError> {
        if records.len() > MAX_RECORDS {
            return Err(GuestError::Limit);
        }
        let bytes = encode_iter(records.iter().map(Option::as_deref)).map_err(guest_failure)?;
        write(&self.path(id), &bytes).map_err(guest_failure)
    }
    fn path(&self, id: NetworkId) -> PathBuf {
        let name: String = id.iter().map(|b| format!("{b:02x}")).collect();
        self.dir.join(format!("{name}.json"))
    }
}
fn file_network(name: &str) -> Option<NetworkId> {
    let stem = name.strip_suffix(".json")?;
    crate::identity::parse_hex(stem).ok()
}
fn guest_failure(e: io::Error) -> GuestError {
    GuestError::Failure(e.to_string())
}
impl GuestRosterStore for GuestRosterDir {
    fn load_optional_records(
        &self,
        network: NetworkId,
    ) -> Result<crate::roster::store::StoredRecords, GuestError> {
        GuestRosterDir::load_optional_records(self, network)
    }
    fn save_optional_records(
        &self,
        network: NetworkId,
        records: &[Option<Vec<u8>>],
    ) -> Result<(), GuestError> {
        GuestRosterDir::save_optional_records(self, network, records)
    }
    fn networks(&self) -> Result<Vec<NetworkId>, GuestError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(guest_failure)? {
            let entry = entry.map_err(guest_failure)?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| GuestError::Failure("invalid directory entry".into()))?;
            if let Some(id) =
                file_network(name).filter(|_| entry.file_type().is_ok_and(|t| t.is_file()))
            {
                if out.len() == MAX_GUEST_NETWORKS {
                    return Err(GuestError::Limit);
                }
                out.push(id);
            } else if let Some((prefix, suffix)) = name.split_once(".json.") {
                if suffix.is_empty() || file_network(&format!("{prefix}.json")).is_none() {
                    return Err(GuestError::Failure("invalid directory entry".into()));
                }
            } else {
                return Err(GuestError::Failure("invalid directory entry".into()));
            }
        }
        out.sort_unstable();
        Ok(out)
    }
    fn load(&self, id: NetworkId) -> Result<Vec<Vec<u8>>, GuestError> {
        let bytes = read(&self.path(id))
            .map_err(guest_failure)?
            .ok_or(GuestError::Missing)?;
        decode(&bytes).map_err(guest_failure)
    }
    fn save(&self, id: NetworkId, records: &[Vec<u8>]) -> Result<(), GuestError> {
        if records.len() > MAX_RECORDS {
            return Err(GuestError::Limit);
        }
        let bytes = encode(records).map_err(guest_failure)?;
        write(&self.path(id), &bytes).map_err(guest_failure)
    }
    fn delete(&self, id: NetworkId) -> Result<(), GuestError> {
        match fs::remove_file(self.path(id)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(guest_failure(e)),
        }
    }
}
