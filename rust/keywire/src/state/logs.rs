//! Bounded in-memory append-only logs.
use std::{
    collections::{BTreeMap, VecDeque},
    sync::Mutex,
};

/// Bounds for in-memory logs. All fields must be positive.
#[derive(Debug, Clone, Copy)]
pub struct MemLogsLimits {
    /// Maximum number of distinct logs.
    pub logs: usize,
    /// Maximum retained entries in each log.
    pub entries: usize,
    /// Maximum retained entry bytes in each log.
    pub bytes: usize,
    /// Maximum bytes in a log name.
    pub name_bytes: usize,
}
/// A log source failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A limit is zero.
    #[error("log limits must be positive")]
    InvalidLimits,
    /// A log or entry exceeds its configured bound.
    #[error("state log full")]
    Full,
    /// A random epoch could not be generated.
    #[error("random source failed")]
    Random,
    /// The log lock was poisoned.
    #[error("state log lock poisoned")]
    Poisoned,
}
/// A page from one snapshot of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPage {
    /// Identifies this log source's history.
    pub epoch: [u8; 16],
    /// First retained offset.
    pub start: u64,
    /// Offset following the last entry.
    pub head: u64,
    /// Contiguous entries beginning at the requested offset.
    pub entries: Vec<Vec<u8>>,
}
#[derive(Default)]
struct Log {
    start: u64,
    entries: VecDeque<Vec<u8>>,
    bytes: usize,
}
/// A bounded log source; each log trims its oldest entries after appending.
pub struct MemLogs {
    limits: MemLogsLimits,
    epoch: [u8; 16],
    changed: Box<dyn Fn(&str) + Send + Sync>,
    logs: Mutex<BTreeMap<String, Log>>,
}
impl std::fmt::Debug for MemLogs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemLogs")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}
impl MemLogs {
    /// Construct empty logs and call `changed` after each successful append.
    pub fn new<F: Fn(&str) + Send + Sync + 'static>(
        limits: MemLogsLimits,
        changed: F,
    ) -> Result<Self, Error> {
        if limits.logs == 0 || limits.entries == 0 || limits.bytes == 0 || limits.name_bytes == 0 {
            return Err(Error::InvalidLimits);
        }
        let mut epoch = [0; 16];
        getrandom::fill(&mut epoch).map_err(|_| Error::Random)?;
        Ok(Self {
            limits,
            epoch,
            changed: Box::new(changed),
            logs: Mutex::new(BTreeMap::new()),
        })
    }
    /// Append entries atomically, trimming oldest entries to fit the limits.
    pub fn append(&self, name: &str, entries: &[&[u8]]) -> Result<(), Error> {
        if name.len() > self.limits.name_bytes {
            return Err(Error::Full);
        }
        let mut logs = self.logs.lock().map_err(|_| Error::Poisoned)?;
        if !logs.contains_key(name) && logs.len() >= self.limits.logs {
            return Err(Error::Full);
        }
        let log = logs.entry(name.to_owned()).or_default();
        if entries.iter().any(|entry| entry.len() > self.limits.bytes) {
            return Err(Error::Full);
        }
        for entry in entries {
            while log.entries.len() >= self.limits.entries
                || log.bytes > self.limits.bytes - entry.len()
            {
                if let Some(old) = log.entries.pop_front() {
                    log.bytes -= old.len();
                    log.start = log.start.wrapping_add(1);
                }
            }
            log.bytes += entry.len();
            log.entries.push_back(entry.to_vec());
        }
        drop(logs);
        (self.changed)(name);
        Ok(())
    }
    /// Read a bounded page; the first entry may exceed `max_bytes`.
    pub fn read(
        &self,
        name: &str,
        from: u64,
        limit: usize,
        max_bytes: usize,
    ) -> Result<LogPage, Error> {
        let logs = self.logs.lock().map_err(|_| Error::Poisoned)?;
        let log = logs.get(name);
        let start = log.map_or(0, |log| log.start);
        let head = start.wrapping_add(log.map_or(0, |log| log.entries.len()) as u64);
        let mut page = LogPage {
            epoch: self.epoch,
            start,
            head,
            entries: Vec::new(),
        };
        if let Some(log) = log
            && from >= start
            && from < head
        {
            let mut size = 0usize;
            for entry in log.entries.iter().skip((from - start) as usize).take(limit) {
                if !page.entries.is_empty() && entry.len() > max_bytes.saturating_sub(size) {
                    break;
                }
                size += entry.len();
                page.entries.push(entry.clone());
            }
        }
        Ok(page)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    #[test]
    fn bounded_and_atomic() {
        let count = Arc::new(AtomicUsize::new(0));
        let callback_count = count.clone();
        let limits = MemLogsLimits {
            logs: 1,
            entries: 3,
            bytes: 10,
            name_bytes: 16,
        };
        let logs = MemLogs::new(limits, move |_| {
            callback_count.fetch_add(1, Ordering::Relaxed);
        })
        .unwrap();
        logs.append("a", &[b"1", b"2", b"3", b"4"]).unwrap();
        let page = logs.read("a", 0, 10, 100).unwrap();
        assert_eq!((page.start, page.head, page.entries.len()), (1, 4, 0));
        logs.append("a", &[b"123456789"]).unwrap();
        let page = logs.read("a", 4, 10, 1).unwrap();
        assert_eq!((page.start, page.head), (3, 5));
        assert_eq!(page.entries, vec![b"123456789".to_vec()]);
        assert!(matches!(logs.append("b", &[b"x"]), Err(Error::Full)));
        assert!(matches!(
            logs.append("a", &[b"ok", &[0; 11]]),
            Err(Error::Full)
        ));
        assert_eq!(logs.read("a", 4, 10, 100).unwrap().entries, page.entries);
        assert_eq!(count.load(Ordering::Relaxed), 2);
        assert!(matches!(
            MemLogs::new(MemLogsLimits { logs: 0, ..limits }, |_| {}),
            Err(Error::InvalidLimits)
        ));
    }
}
