//! Coalescing notifications with a fixed bound on watched names.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

pub(crate) struct Wakes {
    max: usize,
    entries: Mutex<BTreeMap<String, (watch::Sender<u64>, usize)>>,
}
pub(crate) struct Wake {
    owner: Arc<Wakes>,
    name: String,
    pub(crate) sender: watch::Sender<u64>,
}
impl Wakes {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            max,
            entries: Mutex::new(BTreeMap::new()),
        })
    }
    pub(crate) fn acquire(self: &Arc<Self>, name: &str) -> Option<Wake> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !entries.contains_key(name) {
            if entries.len() >= self.max {
                return None;
            }
            let (sender, _) = watch::channel(0);
            entries.insert(name.to_owned(), (sender, 0));
        }
        let (sender, count) = entries.get_mut(name)?;
        *count += 1;
        Some(Wake {
            owner: self.clone(),
            name: name.to_owned(),
            sender: sender.clone(),
        })
    }
    pub(crate) fn notify(&self, name: &str) {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((sender, _)) = entries.get(name) {
            sender.send_modify(|v| *v = v.wrapping_add(1));
        }
    }
    pub(crate) fn notify_all(&self) {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        for (sender, _) in entries.values() {
            sender.send_modify(|v| *v = v.wrapping_add(1));
        }
    }
}
impl Drop for Wake {
    fn drop(&mut self) {
        let mut entries = self.owner.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, count)) = entries.get_mut(&self.name) {
            *count -= 1;
            if *count == 0 {
                entries.remove(&self.name);
            }
        }
    }
}
