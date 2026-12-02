//! Validated, persistent relay lists.

use super::store;
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Maximum relay URLs in a node record.
pub const MAX_RELAYS: usize = 2;
const MAX_RELAY_FILE: usize = 1024;
/// Invalid relay list or storage failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The list exceeds its limit or contains duplicates or invalid URLs.
    #[error("relay list must contain at most two distinct valid URLs")]
    Invalid,
    /// The store could not read or replace its file.
    #[error("relay storage: {0}")]
    Io(#[from] std::io::Error),
    /// A lock was poisoned.
    #[error("relay list lock poisoned")]
    Poisoned,
}
/// Refuses excessive, duplicated, or invalid relay URLs.
pub fn check_relays(urls: &[String]) -> Result<(), Error> {
    if urls.len() > MAX_RELAYS {
        return Err(Error::Invalid);
    }
    for (i, url) in urls.iter().enumerate() {
        if !crate::urls::endpoint(url) || urls[..i].contains(url) {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}
/// Storage for relay URL lists.
pub trait RelayStore: Send + Sync + std::fmt::Debug {
    /// Loads the list, returning an empty list if absent.
    fn load(&self) -> Result<Vec<String>, Error>;
    /// Saves a list atomically.
    fn save(&self, urls: &[String]) -> Result<(), Error>;
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct JsonRelays {
    version: u8,
    urls: Vec<String>,
}
/// Owner-readable atomic relay list file.
#[derive(Debug, Clone)]
pub struct RelayFile {
    path: PathBuf,
}
impl RelayFile {
    /// Creates a store at the given path.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}
impl RelayStore for RelayFile {
    fn load(&self) -> Result<Vec<String>, Error> {
        let Some(bytes) = store::read_limited(&self.path, MAX_RELAY_FILE)? else {
            return Ok(Vec::new());
        };
        let json: JsonRelays = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if json.version != 1 || serde_json::to_vec(&json).map_err(|_| Error::Invalid)? != bytes {
            return Err(Error::Invalid);
        }
        check_relays(&json.urls)?;
        Ok(json.urls)
    }
    fn save(&self, urls: &[String]) -> Result<(), Error> {
        // A file store writes the supplied list; Relays::set validates it.
        // Bound both the number and total length before JSON serialization.
        if urls.len() > MAX_RELAY_FILE / 2
            || urls
                .iter()
                .try_fold(0usize, |sum, url| {
                    sum.checked_add(url.len())
                        .filter(|size| *size <= MAX_RELAY_FILE)
                })
                .is_none()
        {
            return Err(Error::Invalid);
        }
        let json = serde_json::to_vec(&JsonRelays {
            version: 1,
            urls: urls.to_vec(),
        })
        .map_err(|_| Error::Invalid)?;
        // Match encoding/json's HTML and JavaScript separator escaping.
        let mut bytes = Vec::with_capacity(MAX_RELAY_FILE);
        let mut i = 0;
        while i < json.len() {
            let (encoded, consumed): (&[u8], usize) = match json[i] {
                b'<' => (b"\\u003c", 1),
                b'>' => (b"\\u003e", 1),
                b'&' => (b"\\u0026", 1),
                0xe2 if json[i..].starts_with(&[0xe2, 0x80, 0xa8]) => (b"\\u2028", 3),
                0xe2 if json[i..].starts_with(&[0xe2, 0x80, 0xa9]) => (b"\\u2029", 3),
                _ => (&json[i..i + 1], 1),
            };
            if encoded.len() > MAX_RELAY_FILE - bytes.len() {
                return Err(Error::Invalid);
            }
            bytes.extend_from_slice(encoded);
            i += consumed;
        }
        store::write(&self.path, &bytes)?;
        Ok(())
    }
}
/// Function invoked after a relay list is saved.
pub type Changed = Arc<dyn Fn(&[String]) + Send + Sync>;

/// A persisted relay list, synchronized with its backing store.
pub struct Relays {
    store: Arc<dyn RelayStore>,
    urls: Mutex<Vec<String>>,
    changed: Option<Changed>,
}
impl std::fmt::Debug for Relays {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relays")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}
impl Relays {
    /// Loads and validates a stored list.
    pub fn open(store: Arc<dyn RelayStore>) -> Result<Self, Error> {
        Self::open_with_callback(store, None)
    }
    /// Loads a relay list and registers a callback for successful updates.
    pub fn open_with_callback(
        store: Arc<dyn RelayStore>,
        changed: Option<Changed>,
    ) -> Result<Self, Error> {
        let urls = store.load()?;
        check_relays(&urls)?;
        Ok(Self {
            store,
            urls: Mutex::new(urls),
            changed,
        })
    }
    /// Returns a copy of the list in dial order.
    pub fn urls(&self) -> Result<Vec<String>, Error> {
        Ok(self.urls.lock().map_err(|_| Error::Poisoned)?.clone())
    }
    /// Saves and replaces the list; failure preserves the current list.
    pub fn set(&self, urls: &[String]) -> Result<(), Error> {
        check_relays(urls)?;
        let mut current = self.urls.lock().map_err(|_| Error::Poisoned)?;
        self.store.save(urls)?;
        *current = urls.to_vec();
        if let Some(callback) = &self.changed {
            callback(&current);
        }
        Ok(())
    }
}
