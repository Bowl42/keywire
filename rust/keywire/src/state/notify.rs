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
    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ended_watches_release_names_and_preserve_other_subscribers() {
        let wakes = Wakes::new(2);
        let first = wakes.acquire("first").unwrap();
        let same = wakes.acquire("first").unwrap();
        let second = wakes.acquire("second").unwrap();
        assert!(wakes.acquire("third").is_none());
        let mut changes = same.sender.subscribe();
        drop(first);
        assert!(wakes.acquire("third").is_none());
        wakes.notify("first");
        changes.changed().await.unwrap();
        drop(same);
        let third = wakes.acquire("third").unwrap();
        drop(second);
        drop(third);
        for index in 0..50 {
            let wake = wakes.acquire(&format!("prefix/{index}")).unwrap();
            drop(wake);
        }
        assert!(wakes.entries.lock().unwrap().is_empty());
    }
}
