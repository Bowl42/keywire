//! Staged, bounded storage for ephemeral owned rows.
use crate::state::store::{Page, Row, StoreError};
use std::{collections::BTreeMap, sync::Arc};

#[derive(Clone, Default)]
struct Collection {
    floor: u64,
    rows: BTreeMap<String, Arc<Row>>,
    order: BTreeMap<u64, String>,
}

#[derive(Clone)]
pub(super) struct Live {
    epoch: [u8; 16],
    head: u64,
    drop_floor: u64,
    rows: u64,
    bytes: u64,
    max_rows: u64,
    max_bytes: u64,
    max_collections: usize,
    collections: Arc<BTreeMap<String, Arc<Collection>>>,
}
impl Live {
    pub(super) fn new(max_rows: u64, max_bytes: u64) -> Result<Self, StoreError> {
        let mut epoch = [0; 16];
        getrandom::fill(&mut epoch).map_err(|_| StoreError::Random)?;
        Ok(Self {
            epoch,
            head: 0,
            drop_floor: 0,
            rows: 0,
            bytes: 0,
            max_rows,
            max_bytes,
            max_collections: i32::MAX as usize,
            collections: Arc::new(BTreeMap::new()),
        })
    }
    fn next(&self) -> Result<u64, StoreError> {
        if self.head >= i64::MAX as u64 {
            Err(StoreError::Full)
        } else {
            Ok(self.head + 1)
        }
    }
    pub(super) fn get(&self, name: &str, id: &str) -> Option<Row> {
        self.collections
            .get(name)
            .and_then(|c| c.rows.get(id))
            .map(|r| r.as_ref().clone())
    }
    pub(super) fn read(&self, name: &str, after: u64, limit: usize, max_bytes: usize) -> Page {
        use std::ops::Bound::{Excluded, Unbounded};
        let mut page = Page {
            epoch: self.epoch,
            floor: self.drop_floor,
            head: self.head,
            ..Page::default()
        };
        if let Some(coll) = self.collections.get(name) {
            page.floor = coll.floor;
            let mut bytes = 0usize;
            for (_, id) in coll.order.range((Excluded(after), Unbounded)) {
                if let Some(row) = coll.rows.get(id) {
                    let n = row.id.len().saturating_add(row.data.len());
                    if page.rows.len() == limit
                        || (!page.rows.is_empty() && bytes.saturating_add(n) > max_bytes)
                    {
                        page.more = true;
                        break;
                    }
                    bytes = bytes.saturating_add(n);
                    page.rows.push(row.as_ref().clone());
                }
            }
        }
        page
    }
    pub(super) fn put(&mut self, name: &str, mut row: Row) -> Result<(), StoreError> {
        let old = self.collections.get(name).and_then(|c| c.rows.get(&row.id));
        let count = self
            .rows
            .checked_add(u64::from(old.is_none()))
            .ok_or(StoreError::Full)?;
        let bytes = self
            .bytes
            .checked_sub(old.map_or(0, |r| (r.id.len() + r.data.len()) as u64))
            .and_then(|n| n.checked_add((row.id.len() + row.data.len()) as u64))
            .ok_or(StoreError::Full)?;
        if count > self.max_rows || bytes > self.max_bytes {
            return Err(StoreError::Full);
        }
        let version = self.next()?;
        if !self.collections.contains_key(name) && self.collections.len() >= self.max_collections {
            return Err(StoreError::Full);
        }
        let colls = Arc::make_mut(&mut self.collections);
        let coll = Arc::make_mut(colls.entry(name.to_owned()).or_insert_with(|| {
            Arc::new(Collection {
                floor: self.drop_floor,
                ..Collection::default()
            })
        }));
        if let Some(old) = coll.rows.remove(&row.id) {
            coll.order.remove(&old.version);
        }
        row.version = version;
        coll.order.insert(version, row.id.clone());
        coll.rows.insert(row.id.clone(), Arc::new(row));
        self.head = version;
        self.rows = count;
        self.bytes = bytes;
        Ok(())
    }
    pub(super) fn drop_collection(&mut self, name: &str) -> Result<(), StoreError> {
        let Some(coll) = self.collections.get(name) else {
            return Ok(());
        };
        let version = self.next()?;
        self.rows -= coll.rows.len() as u64;
        self.bytes -= coll
            .rows
            .values()
            .map(|r| (r.id.len() + r.data.len()) as u64)
            .sum::<u64>();
        Arc::make_mut(&mut self.collections).remove(name);
        self.head = version;
        self.drop_floor = version;
        Ok(())
    }
    pub(super) fn compact(&mut self, name: &str, added: u64, retained: u64) {
        let Some(coll) = Arc::make_mut(&mut self.collections).get_mut(name) else {
            return;
        };
        let coll = Arc::make_mut(coll);
        let held = coll.rows.values().filter(|r| r.deleted).count() as u64;
        let mut purge = added.min(held.saturating_sub(retained));
        while purge > 0 {
            let Some((version, id)) = coll.order.iter().find_map(|(v, id)| {
                coll.rows
                    .get(id)
                    .filter(|r| r.deleted)
                    .map(|_| (*v, id.clone()))
            }) else {
                break;
            };
            coll.order.remove(&version);
            if let Some(row) = coll.rows.remove(&id) {
                self.rows -= 1;
                self.bytes -= (row.id.len() + row.data.len()) as u64;
            }
            coll.floor = coll.floor.max(version);
            purge -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_limit_refuses_new_names_and_drop_releases_capacity() {
        let mut live = Live::new(10, 100).unwrap();
        live.max_collections = 1;
        let row = |id: &str| Row {
            id: id.into(),
            data: vec![1],
            ..Row::default()
        };
        live.put("first", row("a")).unwrap();
        let head = live.head;
        assert!(matches!(
            live.put("second", row("b")),
            Err(StoreError::Full)
        ));
        assert_eq!(live.head, head);
        assert!(live.get("second", "b").is_none());
        live.put("first", row("c")).unwrap();
        live.drop_collection("first").unwrap();
        live.put("second", row("b")).unwrap();
        assert_eq!(live.get("second", "b").unwrap().data, vec![1]);
    }

    #[test]
    fn version_ceiling_preserves_rows_and_allows_absent_drop() {
        let mut live = Live::new(10, 100).unwrap();
        live.put(
            "held",
            Row {
                id: "a".into(),
                data: vec![1],
                ..Row::default()
            },
        )
        .unwrap();
        live.head = i64::MAX as u64;
        assert!(matches!(
            live.drop_collection("held"),
            Err(StoreError::Full)
        ));
        assert_eq!(live.get("held", "a").unwrap().data, vec![1]);
        assert!(matches!(
            live.put(
                "held",
                Row {
                    id: "b".into(),
                    ..Row::default()
                }
            ),
            Err(StoreError::Full)
        ));
        live.drop_collection("absent").unwrap();
        assert_eq!(live.head, i64::MAX as u64);
    }
}
