//! State limits and derived frame bounds.
use super::wire::varint_len;
use std::time::Duration;

/// An invalid limit or unrepresentable frame bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A named limit is outside its allowed range.
    #[error("invalid state limit: {0}")]
    Invalid(&'static str),
}

/// Limits for State. Zero fields take their defaults. The outcome age is a duration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Limit for max name.
    pub max_name: u64,
    /// Limit for max value.
    pub max_value: u64,
    /// Limit for max payload.
    pub max_payload: u64,
    /// Limit for page entries.
    pub page_entries: u64,
    /// Limit for page bytes.
    pub page_bytes: u64,
    /// Limit for max query args.
    pub max_query_args: u64,
    /// Limit for max query result.
    pub max_query_result: u64,
    /// Limit for max channel message.
    pub max_channel_message: u64,
    /// Limit for chunk size.
    pub chunk_size: u64,
    /// Limit for max blob.
    pub max_blob: u64,
    /// Limit for querying.
    pub querying: u64,
    /// Limit for reading.
    pub reading: u64,
    /// Limit for writing.
    pub writing: u64,
    /// Limit for commanding.
    pub commanding: u64,
    /// Limit for channels per conn.
    pub channels_per_conn: u64,
    /// Limit for syncs per conn.
    pub syncs_per_conn: u64,
    /// Limit for max collections.
    pub max_collections: u64,
    /// Limit for tx rows.
    pub tx_rows: u64,
    /// Limit for tx bytes.
    pub tx_bytes: u64,
    /// Limit for live rows.
    pub live_rows: u64,
    /// Limit for live bytes.
    pub live_bytes: u64,
    /// Limit for max outcomes.
    pub max_outcomes: u64,
    /// Retention age for command outcomes.
    pub outcome_age: Duration,
    /// Limit for authorizing.
    pub authorizing: u64,
    /// Limit for authorize queue.
    pub authorize_queue: u64,
}
impl Limits {
    /// Return protocol defaults.
    pub fn defaults() -> Self {
        Self {
            max_name: 256,
            max_value: 524288,
            max_payload: 524288,
            page_entries: 1024,
            page_bytes: 262144,
            max_query_args: 65536,
            max_query_result: 524288,
            max_channel_message: 524288,
            chunk_size: 1048576,
            max_blob: 4294967296,
            querying: 8,
            reading: 16,
            writing: 4,
            commanding: 64,
            channels_per_conn: 16,
            syncs_per_conn: 2,
            max_collections: 64,
            tx_rows: 4096,
            tx_bytes: 67108864,
            live_rows: 100000,
            live_bytes: 268435456,
            max_outcomes: 100000,
            outcome_age: Duration::from_secs(604800),
            authorizing: 8,
            authorize_queue: 256,
        }
    }
    /// Fill zero fields and validate all bounds.
    pub fn with_defaults(mut self) -> Result<Self, Error> {
        if self.max_name == 0 {
            self.max_name = 256;
        }
        if !(1..=65535).contains(&self.max_name) {
            return Err(Error::Invalid("max_name"));
        }
        if self.max_value == 0 {
            self.max_value = 524288;
        }
        if !(1..=16777216).contains(&self.max_value) {
            return Err(Error::Invalid("max_value"));
        }
        if self.max_payload == 0 {
            self.max_payload = 524288;
        }
        if !(1..=16777216).contains(&self.max_payload) {
            return Err(Error::Invalid("max_payload"));
        }
        if self.page_entries == 0 {
            self.page_entries = 1024;
        }
        if !(1..=65536).contains(&self.page_entries) {
            return Err(Error::Invalid("page_entries"));
        }
        if self.page_bytes == 0 {
            self.page_bytes = 262144;
        }
        if !(1024..=16777216).contains(&self.page_bytes) {
            return Err(Error::Invalid("page_bytes"));
        }
        if self.max_query_args == 0 {
            self.max_query_args = 65536;
        }
        if !(1..=16777216).contains(&self.max_query_args) {
            return Err(Error::Invalid("max_query_args"));
        }
        if self.max_query_result == 0 {
            self.max_query_result = 524288;
        }
        if !(1..=16777216).contains(&self.max_query_result) {
            return Err(Error::Invalid("max_query_result"));
        }
        if self.max_channel_message == 0 {
            self.max_channel_message = 524288;
        }
        if !(1..=16777216).contains(&self.max_channel_message) {
            return Err(Error::Invalid("max_channel_message"));
        }
        if self.chunk_size == 0 {
            self.chunk_size = 1048576;
        }
        if !(65536..=16777216).contains(&self.chunk_size) {
            return Err(Error::Invalid("chunk_size"));
        }
        if self.querying == 0 {
            self.querying = 8;
        }
        if !(1..=1024).contains(&self.querying) {
            return Err(Error::Invalid("querying"));
        }
        if self.reading == 0 {
            self.reading = 16;
        }
        if !(1..=1024).contains(&self.reading) {
            return Err(Error::Invalid("reading"));
        }
        if self.writing == 0 {
            self.writing = 4;
        }
        if !(1..=1024).contains(&self.writing) {
            return Err(Error::Invalid("writing"));
        }
        if self.commanding == 0 {
            self.commanding = 64;
        }
        if !(1..=4096).contains(&self.commanding) {
            return Err(Error::Invalid("commanding"));
        }
        if self.channels_per_conn == 0 {
            self.channels_per_conn = 16;
        }
        if !(1..=4096).contains(&self.channels_per_conn) {
            return Err(Error::Invalid("channels_per_conn"));
        }
        if self.syncs_per_conn == 0 {
            self.syncs_per_conn = 2;
        }
        if !(1..=16).contains(&self.syncs_per_conn) {
            return Err(Error::Invalid("syncs_per_conn"));
        }
        if self.max_collections == 0 {
            self.max_collections = 64;
        }
        if !(1..=1024).contains(&self.max_collections) {
            return Err(Error::Invalid("max_collections"));
        }
        if self.tx_rows == 0 {
            self.tx_rows = 4096;
        }
        if !(1..=1048576).contains(&self.tx_rows) {
            return Err(Error::Invalid("tx_rows"));
        }
        if self.tx_bytes == 0 {
            self.tx_bytes = 67108864;
        }
        if !(1024..=1073741824).contains(&self.tx_bytes) {
            return Err(Error::Invalid("tx_bytes"));
        }
        if self.live_rows == 0 {
            self.live_rows = 100000;
        }
        if !(1..=4294967295).contains(&self.live_rows) {
            return Err(Error::Invalid("live_rows"));
        }
        if self.live_bytes == 0 {
            self.live_bytes = 268435456;
        }
        if !(1024..=1099511627776).contains(&self.live_bytes) {
            return Err(Error::Invalid("live_bytes"));
        }
        if self.max_outcomes == 0 {
            self.max_outcomes = 100000;
        }
        if !(1..=4294967295).contains(&self.max_outcomes) {
            return Err(Error::Invalid("max_outcomes"));
        }
        if self.outcome_age.is_zero() {
            self.outcome_age = Duration::from_secs(604800);
        }
        if !(Duration::from_secs(3600)..=Duration::from_secs(31536000)).contains(&self.outcome_age)
        {
            return Err(Error::Invalid("outcome_age"));
        }
        if self.authorizing == 0 {
            self.authorizing = 8;
        }
        if !(1..=1024).contains(&self.authorizing) {
            return Err(Error::Invalid("authorizing"));
        }
        if self.authorize_queue == 0 {
            self.authorize_queue = 256;
        }
        if !(1..=65536).contains(&self.authorize_queue) {
            return Err(Error::Invalid("authorize_queue"));
        }
        if !self.chunk_size.is_power_of_two() {
            return Err(Error::Invalid("chunk_size"));
        }
        let max = 65536 * self.chunk_size;
        if self.max_blob == 0 {
            self.max_blob = 4294967296_u64.min(max);
        }
        if self.max_blob > max {
            return Err(Error::Invalid("max_blob"));
        }
        Ok(self)
    }
}

/// Limits for one shared collection; durations are whole milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SharedLimits {
    /// Maximum identifier bytes.
    pub max_id: u64,
    /// Maximum value bytes.
    pub max_value: u64,
    /// Maximum held entries.
    pub max_entries: u64,
    /// Maximum held identifier and value bytes.
    pub max_bytes: u64,
    /// Tombstone retention in milliseconds.
    pub retention_ms: u64,
    /// Maximum future clock skew in milliseconds.
    pub max_skew_ms: u64,
}
impl SharedLimits {
    /// Fill defaults and validate against State limits.
    pub fn with_defaults(mut self, l: Limits) -> Result<Self, Error> {
        let l = l.with_defaults()?;
        if self.max_id == 0 {
            self.max_id = 128.min(l.max_name);
        }
        if self.max_value == 0 {
            self.max_value = 16384.min(l.max_value);
        }
        if self.max_entries == 0 {
            self.max_entries = 1024;
        }
        if self.max_bytes == 0 {
            self.max_bytes = 1048576.max(self.max_value);
        }
        if self.retention_ms == 0 {
            self.retention_ms = 2592000000;
        }
        if self.max_skew_ms == 0 {
            self.max_skew_ms = 3600000.min(self.retention_ms);
        }
        if self.max_id > l.max_name
            || self.max_value > l.max_value
            || self.max_entries > 1048576
            || self.max_bytes < self.max_value
            || self.max_bytes > 1073741824
            || self.retention_ms > 315619200000
            || self.max_skew_ms > self.retention_ms
        {
            return Err(Error::Invalid("shared"));
        }
        Ok(self)
    }
}

/// Derive the largest encoded frame under the given limits.
pub fn frame_bound(l: Limits, shared: &[SharedLimits]) -> Result<usize, Error> {
    let l = l.with_defaults()?;
    let f = |n: u64| 2 + varint_len(n) + n;
    let env = |n: u64| 12 + f(n);
    let name = f(l.max_name);
    let ro = 24 + 3 * (2 + varint_len(l.max_name + l.max_value + 64));
    let rows =
        env(48 + f(f(16) + 12) + l.page_entries * ro + l.page_bytes.max(l.max_name + l.max_value));
    let logs = env(24
        + f(16)
        + l.page_entries * (2 + varint_len(l.max_value))
        + l.page_bytes.max(l.max_value));
    let request = env(64 + name + f(l.max_payload.max(l.max_query_args)));
    let answer = env(12
        + f(l
            .max_query_result
            .max(l.max_channel_message)
            .max(l.page_bytes)));
    let mut sync = 0;
    for s in shared {
        let s = s.with_defaults(l)?;
        let entry = f(s.max_id) + f(s.max_value) + 36 + f(32);
        sync = sync.max(env(65536_u64.max(name + f(entry))));
    }
    let summary = env(l.max_collections * f(name + 16 * f(32)));
    let bound = 65536_u64
        .max(rows)
        .max(logs)
        .max(request)
        .max(answer)
        .max(sync)
        .max(summary);
    if bound > i32::MAX as u64 {
        return Err(Error::Invalid("frame bound"));
    }
    Ok(bound as usize)
}
