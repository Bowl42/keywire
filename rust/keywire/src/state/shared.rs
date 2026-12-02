//! Canonical shared collection entries and their ordering.
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

/// Number of anti-entropy buckets.
pub const BUCKETS: usize = 16;
/// Greatest valid entry time.
pub const MAX_INTEGER: u64 = (1 << 53) - 1;
/// Maximum entries in a synchronization batch.
pub const BATCH_ENTRIES: usize = 60;
/// Target maximum bytes in a multi-entry batch.
pub const BATCH_FILL: usize = 64 << 10;

/// A shared collection write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Row identifier.
    pub id: String,
    /// Row data, empty for deletions.
    pub value: Vec<u8>,
    /// Whether this entry is a tombstone.
    pub deleted: bool,
    /// Write timestamp in milliseconds.
    pub time_ms: u64,
    /// Logical counter at the timestamp.
    pub counter: u32,
    /// Writer's public key.
    pub writer: [u8; 32],
}

/// Check a name's byte length and Unicode control characters.
pub fn valid_name(name: &str, max: usize) -> bool {
    !name.is_empty() && name.len() <= max && !name.chars().any(char::is_control)
}

impl Entry {
    /// Check an entry's shape against the collection's per-entry limits.
    pub fn valid(&self, max_id: usize, max_value: usize) -> bool {
        valid_name(&self.id, max_id)
            && self.value.len() <= max_value
            && (!self.deleted || self.value.is_empty())
            && self.time_ms > 0
            && self.time_ms <= MAX_INTEGER
            && self.writer != [0; 32]
    }
    /// Bytes counted against a collection's byte limit.
    pub fn size(&self) -> usize {
        self.id.len() + self.value.len()
    }
}

/// Compare writes of the same identifier; the greater wins.
pub fn compare(a: &Entry, b: &Entry) -> Ordering {
    a.time_ms
        .cmp(&b.time_ms)
        .then(a.counter.cmp(&b.counter))
        .then(a.writer.cmp(&b.writer))
        .then(a.deleted.cmp(&b.deleted))
        .then(a.value.cmp(&b.value))
}

/// Hash an entry in its collection's namespace.
pub fn hash(collection: &str, e: &Entry) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"keywire state entry\0");
    h.update((collection.len() as u16).to_be_bytes());
    h.update(collection.as_bytes());
    h.update((e.id.len() as u16).to_be_bytes());
    h.update(e.id.as_bytes());
    h.update([u8::from(e.deleted)]);
    h.update(e.time_ms.to_be_bytes());
    h.update(e.counter.to_be_bytes());
    h.update(e.writer);
    h.update((e.value.len() as u32).to_be_bytes());
    h.update(&e.value);
    h.finalize().into()
}

/// Find an identifier's anti-entropy bucket.
pub fn bucket(collection: &str, id: &str) -> usize {
    let mut h = Sha256::new();
    h.update(b"keywire state id\0");
    h.update((collection.len() as u16).to_be_bytes());
    h.update(collection.as_bytes());
    h.update(id.as_bytes());
    usize::from(h.finalize()[0] >> 4)
}

use super::limits::SharedLimits;
use std::collections::BTreeMap;

/// A shared entry decoding refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The entry is malformed or exceeds its per-entry limits.
    #[error("malformed shared entry")]
    Malformed,
}

/// A strictly decoded, validated shared entry.
pub fn decode(bytes: &[u8], limits: SharedLimits) -> Result<Entry, Error> {
    // Inspect length-delimited fields before prost copies peer-controlled data.
    let descriptor =
        crate::proto::descriptor("keywire.state.v1.SharedEntry").ok_or(Error::Malformed)?;
    crate::proto::check(bytes, &descriptor).map_err(|_| Error::Malformed)?;
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let (tag, n) = crate::proto::varint(remaining).ok_or(Error::Malformed)?;
        remaining = &remaining[n..];
        match tag & 7 {
            0 => {
                let (_, n) = crate::proto::varint(remaining).ok_or(Error::Malformed)?;
                remaining = &remaining[n..];
            }
            1 => remaining = &remaining[8..],
            5 => remaining = &remaining[4..],
            2 => {
                let (len, n) = crate::proto::varint(remaining).ok_or(Error::Malformed)?;
                remaining = &remaining[n..];
                if (tag >> 3 == 1 && len > limits.max_id)
                    || (tag >> 3 == 2 && len > limits.max_value)
                    || (tag >> 3 == 6 && len != 32)
                {
                    return Err(Error::Malformed);
                }
                remaining = &remaining[len as usize..];
            }
            _ => return Err(Error::Malformed),
        }
    }
    let m: crate::proto::state::SharedEntry =
        crate::proto::decode(bytes).map_err(|_| Error::Malformed)?;
    let writer = m.writer.as_ref().try_into().map_err(|_| Error::Malformed)?;
    let e = Entry {
        id: m.id,
        value: m.value.to_vec(),
        deleted: m.deleted,
        time_ms: m.time_ms,
        counter: m.counter,
        writer,
    };
    if !e.valid(limits.max_id as usize, limits.max_value as usize) {
        return Err(Error::Malformed);
    }
    Ok(e)
}

/// Outcome of attempting to merge an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The entry was staged.
    Applied,
    /// An equal or greater entry is already held.
    Lost,
    /// The timestamp exceeds the allowed clock skew.
    Ahead,
    /// A tombstone has passed its retention.
    Lapsed,
    /// The collection's capacity would be exceeded.
    Full,
    /// The entry's shape is invalid.
    Invalid,
}

/// A bounded shared collection index.
#[derive(Debug)]
pub struct Index {
    collection: String,
    limits: SharedLimits,
    entries: BTreeMap<String, Entry>,
    bytes: usize,
}
impl Index {
    /// Create an empty index with fixed, validated limits.
    pub fn new(collection: String, limits: SharedLimits) -> Result<Self, super::limits::Error> {
        Self::with_state_limits(collection, limits, super::limits::Limits::default())
    }
    /// Create an index under caller-supplied State limits.
    pub fn with_state_limits(
        collection: String,
        limits: SharedLimits,
        state_limits: super::limits::Limits,
    ) -> Result<Self, super::limits::Error> {
        let limits = limits.with_defaults(state_limits)?;
        if !valid_name(&collection, u16::MAX as usize) {
            return Err(super::limits::Error::Invalid("collection"));
        }
        Ok(Self {
            collection,
            limits,
            entries: BTreeMap::new(),
            bytes: 0,
        })
    }
    /// Collection name.
    pub fn collection(&self) -> &str {
        &self.collection
    }
    /// Number of entries, including tombstones.
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Whether the index contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Bytes counted against the collection limit.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    /// Look up an entry.
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }
    /// Entries in UTF-8 byte order.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }
    /// Install a validated entry without applying conflict or clock rules.
    ///
    /// This supports rebuilding an index from stored rows. Shape and capacity
    /// are still checked before the entry is inserted.
    pub fn set(&mut self, e: Entry) -> Outcome {
        if !e.valid(self.limits.max_id as usize, self.limits.max_value as usize) {
            return Outcome::Invalid;
        }
        let previous = self.entries.get(&e.id);
        let count = self.entries.len() + usize::from(previous.is_none());
        let bytes = self.bytes + e.size() - previous.map_or(0, Entry::size);
        if count > self.limits.max_entries as usize || bytes > self.limits.max_bytes as usize {
            return Outcome::Full;
        }
        self.entries.insert(e.id.clone(), e);
        self.bytes = bytes;
        Outcome::Applied
    }
    /// Drop an entry from the index.
    pub fn remove(&mut self, id: &str) {
        if let Some(e) = self.entries.remove(id) {
            self.bytes -= e.size();
        }
    }
    /// Identifiers of tombstones older than retention, in byte order.
    pub fn lapsed(&self, now_ms: i64) -> impl Iterator<Item = &str> {
        self.entries
            .values()
            .filter(move |e| {
                e.deleted
                    && (e.time_ms as i64).saturating_add(self.limits.retention_ms as i64) < now_ms
            })
            .map(|e| e.id.as_str())
    }
    /// Compute each bucket's digest in identifier order.
    pub fn digests(&self) -> [[u8; 32]; BUCKETS] {
        let mut states: [Sha256; BUCKETS] = std::array::from_fn(|_| Sha256::new());
        for e in self.entries.values() {
            states[bucket(&self.collection, &e.id)].update(hash(&self.collection, e));
        }
        states.map(|h| h.finalize().into())
    }
    /// Entries whose bucket differs from the remote digest.
    pub fn differing(&self, remote: &[[u8; 32]; BUCKETS]) -> impl Iterator<Item = &Entry> {
        let local = self.digests();
        self.entries.values().filter(move |e| {
            let b = bucket(&self.collection, &e.id);
            local[b] != remote[b]
        })
    }
    /// Greatest timestamp and counter held.
    pub fn top(&self) -> (u64, u32) {
        self.entries
            .values()
            .map(|e| (e.time_ms, e.counter))
            .max()
            .unwrap_or_default()
    }
    /// Begin a set of writes, applied only on commit.
    pub fn stage(&mut self) -> Staged<'_> {
        let bytes = self.bytes;
        let count = self.entries.len();
        Staged {
            index: self,
            over: BTreeMap::new(),
            order: Vec::new(),
            bytes,
            count,
        }
    }
}

/// A bounded set of uncommitted writes over an index.
#[derive(Debug)]
pub struct Staged<'a> {
    index: &'a mut Index,
    over: BTreeMap<String, Entry>,
    order: Vec<String>,
    bytes: usize,
    count: usize,
}
impl Staged<'_> {
    /// Look up the staged entry or the original.
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.over.get(id).or_else(|| self.index.get(id))
    }
    /// Changed entries in first-staged order.
    pub fn changed(&self) -> impl Iterator<Item = &Entry> {
        self.order.iter().filter_map(|id| self.over.get(id))
    }
    /// Next logical clock at a Unix millisecond time.
    pub fn next(&self, now_ms: i64) -> (u64, u32) {
        let top = self
            .over
            .values()
            .map(|e| (e.time_ms, e.counter))
            .max()
            .unwrap_or_default()
            .max(self.index.top());
        let now = now_ms.max(1) as u64;
        if top.0 < now {
            (now, 0)
        } else if top.1 == u32::MAX {
            (top.0 + 1, 0)
        } else {
            (top.0, top.1 + 1)
        }
    }
    /// Stage an entry subject to capacity, retention and optionally skew.
    pub fn merge(&mut self, e: Entry, now_ms: i64, skew: bool) -> Outcome {
        self.merge_with_limits(e, now_ms, skew, self.index.limits)
    }
    /// Stage with limits no larger than the fixed index capacity.
    pub fn merge_with_limits(
        &mut self,
        e: Entry,
        now_ms: i64,
        skew: bool,
        l: SharedLimits,
    ) -> Outcome {
        let l = SharedLimits {
            max_id: l.max_id.min(self.index.limits.max_id),
            max_value: l.max_value.min(self.index.limits.max_value),
            max_entries: l.max_entries.min(self.index.limits.max_entries),
            max_bytes: l.max_bytes.min(self.index.limits.max_bytes),
            ..l
        };
        if !e.valid(l.max_id as usize, l.max_value as usize) {
            return Outcome::Invalid;
        }
        if skew && e.time_ms > (now_ms.saturating_add(l.max_skew_ms as i64) as u64) {
            return Outcome::Ahead;
        }
        if e.deleted && (e.time_ms as i64).saturating_add(l.retention_ms as i64) < now_ms {
            return Outcome::Lapsed;
        }
        let cur = self.get(&e.id);
        if cur.is_some_and(|c| compare(&e, c) != Ordering::Greater) {
            return Outcome::Lost;
        }
        let bytes = self.bytes + e.size() - cur.map_or(0, Entry::size);
        let count = self.count + usize::from(cur.is_none());
        if bytes > l.max_bytes as usize || count > l.max_entries as usize {
            return Outcome::Full;
        }
        if !self.over.contains_key(&e.id) {
            self.order.push(e.id.clone());
        }
        self.over.insert(e.id.clone(), e);
        self.bytes = bytes;
        self.count = count;
        Outcome::Applied
    }
    /// Commit staged writes to the index.
    pub fn commit(self) {
        self.index.bytes = self.bytes;
        self.index.entries.extend(self.over);
    }
}
