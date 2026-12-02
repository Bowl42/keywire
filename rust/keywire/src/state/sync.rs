//! Validation of shared synchronization summaries.
use super::{
    limits::Limits,
    shared::{self, BUCKETS},
};
use crate::proto::state::SyncSummary;

/// Whether a local role may keep a replica validated at `generation`.
///
/// A role lost and later regained requires the old replica to be discarded,
/// even if the current role again permits it.
pub fn role_allows(
    participants: super::collections::Participants,
    state: crate::network::extension::RoleState,
    generation: u64,
) -> bool {
    use crate::roster::state::Role;
    if state.closed {
        return false;
    }
    match participants {
        super::collections::Participants::Owners => {
            state.role == Some(Role::Owner)
                && state.owner_since != 0
                && state.owner_since <= generation
        }
        super::collections::Participants::Admitted => {
            matches!(state.role, Some(Role::Owner | Role::Member))
                && state.admitted_since != 0
                && state.admitted_since <= generation
        }
    }
}

/// Whether two currently admitted roles may synchronize a collection.
pub fn may_share(
    participants: super::collections::Participants,
    local: crate::roster::state::Role,
    remote: crate::roster::state::Role,
) -> bool {
    use crate::roster::state::Role;
    match participants {
        super::collections::Participants::Owners => local == Role::Owner && remote == Role::Owner,
        super::collections::Participants::Admitted => {
            matches!(local, Role::Owner | Role::Member)
                && matches!(remote, Role::Owner | Role::Member)
        }
    }
}

/// A validated collection's bucket digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionDigests {
    /// Exact collection name.
    pub collection: String,
    /// Digests in bucket order.
    pub buckets: [[u8; 32]; BUCKETS],
}

/// An invalid synchronization summary or State limit.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The State limits are invalid.
    #[error(transparent)]
    Limits(#[from] super::limits::Error),
    /// Names are invalid, repeated, out of order, or there are too many.
    #[error("invalid shared synchronization collection names")]
    Collections,
    /// A batch has an invalid shape, order, or cumulative size.
    #[error("invalid shared synchronization batch")]
    Batch,
    /// A collection does not contain exactly sixteen 32-byte digests.
    #[error("invalid shared synchronization bucket digests")]
    Digests,
}

/// Validate an already strictly decoded summary before retaining its contents.
///
/// Collection names must be distinct and ascending by UTF-8 bytes. This also
/// checks the receiver's collection bound before allocating the result.
pub fn read_summary(
    summary: &SyncSummary,
    limits: Limits,
) -> Result<Vec<CollectionDigests>, Error> {
    let limits = limits.with_defaults()?;
    if summary.collections.len() as u64 > limits.max_collections {
        return Err(Error::Collections);
    }
    let mut previous: Option<&str> = None;
    for collection in &summary.collections {
        let name = collection.collection.as_str();
        if !shared::valid_name(name, limits.max_name as usize)
            || previous.is_some_and(|prev| prev >= name)
        {
            return Err(Error::Collections);
        }
        if collection.buckets.len() != BUCKETS || collection.buckets.iter().any(|d| d.len() != 32) {
            return Err(Error::Digests);
        }
        previous = Some(name);
    }
    let mut result = Vec::with_capacity(summary.collections.len());
    for collection in &summary.collections {
        let mut buckets = [[0; 32]; BUCKETS];
        for (output, input) in buckets.iter_mut().zip(&collection.buckets) {
            output.copy_from_slice(input);
        }
        result.push(CollectionDigests {
            collection: collection.collection.clone(),
            buckets,
        });
    }
    Ok(result)
}

/// Select the collections offered by the peer that this device also shares.
///
/// `local` must contain ascending, distinct names and `remote` must come from
/// [`read_summary`]. Results retain the order of the received summary.
pub fn intersection<'a>(
    local: &'a [String],
    remote: &'a [CollectionDigests],
) -> impl Iterator<Item = &'a CollectionDigests> + 'a {
    remote
        .iter()
        .filter(move |entry| local.binary_search(&entry.collection).is_ok())
}

/// Refuse an answering summary that names a collection not offered locally.
///
/// Both lists must have ascending, distinct names; summaries returned by
/// [`read_summary`] already satisfy this requirement.
pub fn check_answer(local: &[String], answer: &[CollectionDigests]) -> Result<(), Error> {
    if answer
        .iter()
        .any(|entry| local.binary_search(&entry.collection).is_err())
    {
        return Err(Error::Collections);
    }
    Ok(())
}

/// Checks the order and cumulative limits of received synchronization batches.
#[derive(Debug)]
pub struct BatchReader {
    collections: std::collections::BTreeMap<String, super::limits::SharedLimits>,
    limits: Limits,
    current: String,
    last: String,
    count: u64,
    size: u64,
}
impl BatchReader {
    /// Create a reader for the agreed collections and their local limits.
    pub fn new(
        collections: Vec<(String, super::limits::SharedLimits)>,
        limits: Limits,
    ) -> Result<Self, Error> {
        let limits = limits.with_defaults()?;
        if collections.len() as u64 > limits.max_collections {
            return Err(Error::Collections);
        }
        let mut result = std::collections::BTreeMap::new();
        for (name, collection_limits) in collections {
            if !shared::valid_name(&name, limits.max_name as usize) || result.contains_key(&name) {
                return Err(Error::Collections);
            }
            result.insert(name, collection_limits.with_defaults(limits)?);
        }
        Ok(Self {
            collections: result,
            limits,
            current: String::new(),
            last: String::new(),
            count: 0,
            size: 0,
        })
    }

    /// Validate and return one batch, advancing only when the entire batch passes.
    /// The input must already have been decoded with the State wire decoder.
    pub fn read(
        &mut self,
        batch: &crate::proto::state::SyncBatch,
    ) -> Result<Vec<shared::Entry>, Error> {
        use prost::Message;
        if batch.entries.is_empty()
            || batch.entries.len() > shared::BATCH_ENTRIES
            || (batch.entries.len() > 1 && batch.encoded_len() > shared::BATCH_FILL)
            || batch.collection < self.current
        {
            return Err(Error::Batch);
        }
        let Some(limits) = self.collections.get(&batch.collection) else {
            return Err(Error::Batch);
        };
        let same = batch.collection == self.current;
        let mut last = if same { self.last.as_str() } else { "" };
        let mut count = if same { self.count } else { 0 };
        let mut size = if same { self.size } else { 0 };
        for entry in &batch.entries {
            if !shared::valid_name(&entry.id, self.limits.max_name as usize)
                || entry.value.len() as u64 > self.limits.max_value
                || (entry.deleted && !entry.value.is_empty())
                || entry.time_ms == 0
                || entry.time_ms > shared::MAX_INTEGER
                || entry.writer.len() != 32
                || entry.writer.iter().all(|b| *b == 0)
                || (!last.is_empty() && entry.id.as_str() <= last)
            {
                return Err(Error::Batch);
            }
            count = count.checked_add(1).ok_or(Error::Batch)?;
            size = size
                .checked_add(entry.id.len() as u64)
                .and_then(|s| s.checked_add(entry.value.len() as u64))
                .ok_or(Error::Batch)?;
            if count > limits.max_entries || size > limits.max_bytes {
                return Err(Error::Batch);
            }
            last = &entry.id;
        }
        let mut entries = Vec::with_capacity(batch.entries.len());
        for entry in &batch.entries {
            let mut writer = [0; 32];
            writer.copy_from_slice(&entry.writer);
            entries.push(shared::Entry {
                id: entry.id.clone(),
                value: entry.value.to_vec(),
                deleted: entry.deleted,
                time_ms: entry.time_ms,
                counter: entry.counter,
                writer,
            });
        }
        self.current.clone_from(&batch.collection);
        self.last = last.to_owned();
        self.count = count;
        self.size = size;
        Ok(entries)
    }
}

/// Builds bounded, ordered batches for buckets whose digests differ.
///
/// The writer borrows the index and retains no copy of the collection. A batch
/// contains at most 60 entries and targets 64 KiB, except that a single large
/// entry is sent alone.
pub struct BatchWriter<'a> {
    collection: &'a str,
    entries: std::iter::Peekable<Box<dyn Iterator<Item = &'a shared::Entry> + Send + 'a>>,
}
impl std::fmt::Debug for BatchWriter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchWriter")
            .field("collection", &self.collection)
            .finish_non_exhaustive()
    }
}
impl<'a> BatchWriter<'a> {
    /// Select entries in buckets that differ from the peer's digests.
    pub fn new(index: &'a shared::Index, remote: &'a [[u8; 32]; BUCKETS]) -> Self {
        let entries: Box<dyn Iterator<Item = &'a shared::Entry> + Send + 'a> =
            Box::new(index.differing(remote));
        Self {
            collection: index.collection(),
            entries: entries.peekable(),
        }
    }
    /// Return the next batch, or `None` after all selected entries.
    pub fn next_batch(&mut self) -> Option<crate::proto::state::SyncBatch> {
        use prost::Message;
        let mut batch = crate::proto::state::SyncBatch {
            collection: self.collection.to_owned(),
            entries: Vec::with_capacity(shared::BATCH_ENTRIES),
        };
        let mut size = batch.encoded_len();
        while batch.entries.len() < shared::BATCH_ENTRIES {
            let Some(entry) = self.entries.peek() else {
                break;
            };
            let n = entry_wire_len(entry);
            let field = 1 + super::wire::varint_len(n as u64) as usize + n;
            if !batch.entries.is_empty() && size.saturating_add(field) > shared::BATCH_FILL {
                break;
            }
            let entry = self.entries.next()?;
            batch.entries.push(crate::proto::state::SharedEntry {
                id: entry.id.clone(),
                value: entry.value.clone().into(),
                deleted: entry.deleted,
                time_ms: entry.time_ms,
                counter: entry.counter,
                writer: entry.writer.to_vec().into(),
            });
            size += field;
        }
        (!batch.entries.is_empty()).then_some(batch)
    }
}

fn entry_wire_len(entry: &shared::Entry) -> usize {
    fn bytes(n: usize) -> usize {
        if n == 0 {
            0
        } else {
            1 + super::wire::varint_len(n as u64) as usize + n
        }
    }
    fn integer(n: u64) -> usize {
        if n == 0 {
            0
        } else {
            1 + super::wire::varint_len(n) as usize
        }
    }
    bytes(entry.id.len())
        + bytes(entry.value.len())
        + usize::from(entry.deleted) * 2
        + integer(entry.time_ms)
        + integer(entry.counter as u64)
        + bytes(entry.writer.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn entry_wire_lengths_match_encoder_at_boundaries() {
        for id_len in [1, 127, 128, 255] {
            for value_len in [0, 1, 127, 128, 16_383, 16_384] {
                for counter in [0, 1, 127, 128, u32::MAX] {
                    let entry = shared::Entry {
                        id: "a".repeat(id_len),
                        value: vec![4; value_len],
                        deleted: false,
                        time_ms: 1_800_000_000_000,
                        counter,
                        writer: [5; 32],
                    };
                    let wire = crate::proto::state::SharedEntry {
                        id: entry.id.clone(),
                        value: entry.value.clone().into(),
                        deleted: entry.deleted,
                        time_ms: entry.time_ms,
                        counter: entry.counter,
                        writer: entry.writer.to_vec().into(),
                    };
                    assert_eq!(entry_wire_len(&entry), wire.encoded_len());
                }
            }
        }
    }
}
