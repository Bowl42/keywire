//! Staged memory-store writes, applied only after a successful callback.
use super::*;
use std::collections::BTreeSet;

#[derive(Debug, Default)]
struct Changes {
    discarded: bool,
    removed: bool,
    floor: u64,
    tombstones: usize,
    rows: BTreeMap<String, Option<Arc<Row>>>,
}

#[derive(Debug)]
pub(super) struct Staged<'a> {
    base: &'a RwLock<MemoryState>,
    limits: MemLimits,
    extra: MemExtraLimits,
    head: u64,
    drop_floor: u64,
    rows: usize,
    bytes: usize,
    colls: BTreeMap<String, Changes>,
    outcomes: BTreeMap<CommandKey, Option<Arc<Outcome>>>,
    drop_all: bool,
    outcome_count: usize,
    outcome_bytes: usize,
    meta: Option<OutcomeMeta>,
}
impl<'a> Staged<'a> {
    pub(super) fn begin(base: &'a RwLock<MemoryState>) -> Result<Self> {
        let s = base.read().map_err(|_| StoreError::Poisoned)?;
        Ok(Self {
            base,
            limits: s.limits,
            extra: s.extra,
            head: s.head,
            drop_floor: s.drop_floor,
            rows: s.row_count,
            bytes: s.row_bytes,
            colls: BTreeMap::new(),
            outcomes: BTreeMap::new(),
            drop_all: false,
            outcome_count: s.outcomes.len(),
            outcome_bytes: s.outcome_bytes,
            meta: None,
        })
    }
    fn next(&self) -> Result<u64> {
        if self.head >= i64::MAX as u64 {
            Err(StoreError::Full)
        } else {
            Ok(self.head + 1)
        }
    }
    fn held(&self, name: &str) -> Result<bool> {
        if let Some(c) = self.colls.get(name) {
            return Ok(!c.removed);
        }
        Ok(self
            .base
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .collections
            .contains_key(name))
    }
    fn held_count(&self) -> Result<usize> {
        let s = self.base.read().map_err(|_| StoreError::Poisoned)?;
        let mut n = s.collections.len();
        for (name, c) in &self.colls {
            let base = s.collections.contains_key(name);
            if base && c.removed {
                n -= 1
            } else if !base && !c.removed {
                n += 1
            }
        }
        Ok(n)
    }
    fn ensure(&mut self, name: &str) -> Result<&mut Changes> {
        if name.len() > self.extra.collection_name_bytes {
            return Err(StoreError::Full);
        }
        if self.colls.get(name).is_some_and(|c| !c.removed) {
            return self.colls.get_mut(name).ok_or(StoreError::Invalid);
        }
        let existing = self.colls.contains_key(name);
        let (present, floor, tombstones) = {
            let s = self.base.read().map_err(|_| StoreError::Poisoned)?;
            if let Some(c) = s.collections.get(name) {
                (true, c.floor, c.tombstones)
            } else {
                (false, self.drop_floor, 0)
            }
        };
        if (existing || !present) && self.held_count()? >= self.limits.collections {
            return Err(StoreError::Full);
        }
        if existing {
            let c = self.colls.get_mut(name).ok_or(StoreError::Invalid)?;
            c.removed = false;
            c.floor = self.drop_floor;
            return Ok(c);
        }
        self.colls.insert(
            name.to_owned(),
            Changes {
                floor,
                tombstones,
                ..Changes::default()
            },
        );
        self.colls.get_mut(name).ok_or(StoreError::Invalid)
    }
    fn row(&self, c: &str, id: &str) -> Result<Option<Arc<Row>>> {
        if let Some(ch) = self.colls.get(c) {
            if let Some(r) = ch.rows.get(id) {
                return Ok(r.clone());
            }
            if ch.discarded || ch.removed {
                return Ok(None);
            }
        }
        Ok(self
            .base
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .collections
            .get(c)
            .and_then(|c| c.rows.get(id))
            .cloned())
    }
    fn collection_counts(&self, name: &str) -> Result<(usize, usize)> {
        let s = self.base.read().map_err(|_| StoreError::Poisoned)?;
        let ch = self.colls.get(name);
        let mut n = 0;
        let mut bytes = 0;
        if !ch.is_some_and(|c| c.discarded || c.removed)
            && let Some(c) = s.collections.get(name)
        {
            for (id, row) in &c.rows {
                if ch.is_some_and(|ch| ch.rows.contains_key(id)) {
                    continue;
                }
                n += 1;
                bytes += id.len() + row.data.len();
            }
        }
        if let Some(ch) = ch {
            for row in ch.rows.values().flatten() {
                n += 1;
                bytes += row.id.len() + row.data.len();
            }
        }
        Ok((n, bytes))
    }
    fn read_outcome(&self, key: CommandKey) -> Result<Option<Arc<Outcome>>> {
        if let Some(o) = self.outcomes.get(&key) {
            return Ok(o.clone());
        }
        if self.drop_all {
            return Ok(None);
        }
        Ok(self
            .base
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .outcomes
            .get(&key)
            .cloned())
    }
    fn size(o: &Outcome) -> usize {
        o.name.len() + o.code.len() + o.message.len()
    }
    pub(super) fn commit(self) -> Result<()> {
        let mut s = self.base.write().map_err(|_| StoreError::Poisoned)?;
        let drop_floor = self.drop_floor;
        for (name, ch) in self.colls {
            let colls = Arc::make_mut(&mut s.collections);
            if ch.removed {
                colls.remove(&name);
                continue;
            }
            let coll = colls
                .entry(name.clone())
                .or_insert_with(|| Arc::new(Collection::default()));
            let coll = Arc::make_mut(coll);
            if ch.discarded {
                coll.rows.clear();
                coll.order.clear();
            }
            for (id, row) in ch.rows {
                if let Some(old) = coll.rows.remove(&id) {
                    coll.order.remove(&old.version);
                }
                if let Some(row) = row {
                    coll.order.insert(row.version, id.clone());
                    coll.rows.insert(id, row);
                }
            }
            coll.floor = ch.floor;
            coll.tombstones = ch.tombstones;
            if coll.rows.is_empty() && coll.floor <= drop_floor {
                colls.remove(&name);
            }
        }
        s.head = self.head;
        s.drop_floor = drop_floor;
        s.row_count = self.rows;
        s.row_bytes = self.bytes;
        if self.drop_all {
            s.outcomes = Arc::new(BTreeMap::new());
            s.outcome_age.clear();
        }
        for (key, value) in self.outcomes {
            let outcomes = Arc::make_mut(&mut s.outcomes);
            if let Some(value) = value {
                let at = value.at;
                outcomes.insert(key, value);
                let index = s.outcome_age.partition_point(|entry| entry.0 <= at);
                s.outcome_age.insert(index, (at, key));
            } else {
                outcomes.remove(&key);
            }
        }
        let expired_prefix = s
            .outcome_age
            .iter()
            .take_while(|(at, key)| !s.outcomes.get(key).is_some_and(|outcome| outcome.at == *at))
            .count();
        s.outcome_age.drain(..expired_prefix);
        if s.outcome_age.len() > s.outcomes.len().saturating_mul(2).saturating_add(64) {
            // Go compacts stale entries here. Collapse duplicate live entries as
            // well, so repeated writes at one timestamp stay within a fixed bound.
            let outcomes = Arc::clone(&s.outcomes);
            let mut seen = BTreeSet::new();
            s.outcome_age.retain(|(at, key)| {
                outcomes.get(key).is_some_and(|outcome| outcome.at == *at)
                    && seen.insert((*at, *key))
            });
        }
        s.outcome_bytes = self.outcome_bytes;
        if let Some(meta) = self.meta {
            s.meta = Some(meta);
        }
        Ok(())
    }
}
impl StoreTx for Staged<'_> {
    fn get(&mut self, c: &str, id: &str) -> Result<Option<Row>> {
        Ok(self.row(c, id)?.map(|r| r.as_ref().clone()))
    }
    fn put(&mut self, c: &str, mut r: Row) -> Result<u64> {
        if r.deleted {
            r.data = Vec::new();
        }
        let old = self.row(c, &r.id)?;
        let rows = self
            .rows
            .checked_add(usize::from(old.is_none()))
            .ok_or(StoreError::Full)?;
        let bytes = self
            .bytes
            .checked_sub(old.as_ref().map_or(0, |r| r.id.len() + r.data.len()))
            .and_then(|n| n.checked_add(r.id.len()))
            .and_then(|n| n.checked_add(r.data.len()))
            .ok_or(StoreError::Full)?;
        if rows > self.limits.rows || bytes > self.limits.bytes {
            return Err(StoreError::Full);
        }
        let v = self.next()?;
        r.version = v;
        let ch = self.ensure(c)?;
        if old.as_ref().is_some_and(|r| r.deleted) {
            ch.tombstones -= 1;
        }
        if r.deleted {
            ch.tombstones += 1;
        }
        // Inputs may have capacities much larger than their lengths. Keep only
        // the bytes charged to the store's configured limits.
        r.id = r.id.as_str().to_owned();
        r.data = r.data.as_slice().to_vec();
        ch.rows.insert(r.id.clone(), Some(Arc::new(r)));
        self.rows = rows;
        self.bytes = bytes;
        self.head = v;
        Ok(v)
    }
    fn purge(&mut self, c: &str, id: &str) -> Result<()> {
        let Some(old) = self.row(c, id)?.filter(|r| r.deleted) else {
            return Ok(());
        };
        let is_base = {
            let s = self.base.read().map_err(|_| StoreError::Poisoned)?;
            s.collections
                .get(c)
                .is_some_and(|c| c.rows.contains_key(id))
        };
        let ch = self.ensure(c)?;
        ch.floor = ch.floor.max(old.version);
        ch.tombstones -= 1;
        if is_base && !ch.discarded {
            ch.rows.insert(id.to_owned(), None);
        } else {
            ch.rows.remove(id);
        }
        self.rows -= 1;
        self.bytes -= id.len() + old.data.len();
        Ok(())
    }
    fn discard(&mut self, c: &str) -> Result<()> {
        let v = self.next()?;
        let (n, bytes) = self.collection_counts(c)?;
        let ch = self.ensure(c)?;
        *ch = Changes {
            discarded: true,
            floor: v,
            ..Changes::default()
        };
        self.rows -= n;
        self.bytes -= bytes;
        self.head = v;
        Ok(())
    }
    fn drop_collection(&mut self, c: &str) -> Result<()> {
        if !self.held(c)? {
            return Ok(());
        }
        let v = self.next()?;
        let (n, bytes) = self.collection_counts(c)?;
        let base_held = self
            .base
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .collections
            .contains_key(c);
        if base_held {
            self.colls.insert(
                c.to_owned(),
                Changes {
                    discarded: true,
                    removed: true,
                    floor: v,
                    ..Changes::default()
                },
            );
        } else {
            self.colls.remove(c);
        }
        self.rows -= n;
        self.bytes -= bytes;
        self.head = v;
        self.drop_floor = v;
        Ok(())
    }
    fn tombstones(&mut self, c: &str) -> Result<usize> {
        if let Some(ch) = self.colls.get(c) {
            return Ok(ch.tombstones);
        }
        Ok(self
            .base
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .collections
            .get(c)
            .map_or(0, |c| c.tombstones))
    }
    fn oldest_tombstone(&mut self, c: &str) -> Result<Option<String>> {
        let ch = self.colls.get(c);
        let s = self.base.read().map_err(|_| StoreError::Poisoned)?;
        let base = if ch.is_some_and(|c| c.discarded || c.removed) {
            None
        } else {
            s.collections.get(c).and_then(|coll| {
                coll.order.iter().find_map(|(v, id)| {
                    if ch.is_some_and(|ch| ch.rows.contains_key(id)) {
                        return None;
                    }
                    coll.rows
                        .get(id)
                        .filter(|r| r.deleted)
                        .map(|_| (*v, id.clone()))
                })
            })
        };
        let staged = ch.and_then(|ch| {
            ch.rows
                .values()
                .flatten()
                .filter(|r| r.deleted)
                .min_by_key(|r| r.version)
                .map(|r| (r.version, r.id.clone()))
        });
        Ok(match (base, staged) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a.1 } else { b.1 }),
            (Some(a), None) => Some(a.1),
            (None, Some(b)) => Some(b.1),
            _ => None,
        })
    }
    fn outcome(&mut self, key: CommandKey) -> Result<Option<Outcome>> {
        Ok(self.read_outcome(key)?.map(|o| o.as_ref().clone()))
    }
    fn put_outcome(&mut self, key: CommandKey, mut o: Outcome) -> Result<()> {
        let old = self.read_outcome(key)?;
        let n = self
            .outcome_count
            .checked_add(usize::from(old.is_none()))
            .ok_or(StoreError::Full)?;
        let bytes = self
            .outcome_bytes
            .checked_sub(old.as_ref().map_or(0, |o| Self::size(o)))
            .and_then(|n| n.checked_add(o.name.len()))
            .and_then(|n| n.checked_add(o.code.len()))
            .and_then(|n| n.checked_add(o.message.len()))
            .ok_or(StoreError::Full)?;
        if n > self.extra.outcomes || bytes > self.extra.outcome_bytes {
            return Err(StoreError::Full);
        }
        o.name = o.name.as_str().to_owned();
        o.code = o.code.as_str().to_owned();
        o.message = o.message.as_str().to_owned();
        self.outcomes.insert(key, Some(Arc::new(o)));
        self.outcome_count = n;
        self.outcome_bytes = bytes;
        Ok(())
    }
    fn outcomes(&mut self) -> Result<usize> {
        Ok(self.outcome_count)
    }
    fn drop_outcomes(&mut self, before: u64, max: usize) -> Result<usize> {
        if max == 0 || before == 0 {
            return Ok(0);
        }
        let mut n = 0;
        if !self.drop_all {
            let keys = {
                let s = self.base.read().map_err(|_| StoreError::Poisoned)?;
                let mut seen = BTreeSet::new();
                s.outcome_age
                    .iter()
                    .take_while(|(at, _)| *at < before)
                    .filter(|(at, key)| {
                        !self.outcomes.contains_key(key)
                            && s.outcomes.get(key).is_some_and(|outcome| outcome.at == *at)
                            && seen.insert(*key)
                    })
                    .take(max)
                    .map(|(_, key)| *key)
                    .collect::<Vec<_>>()
            };
            for key in keys {
                let old = self.read_outcome(key)?.ok_or(StoreError::Invalid)?;
                self.outcome_bytes -= Self::size(&old);
                self.outcomes.insert(key, None);
                n += 1;
            }
        }
        if n < max {
            let mut keys = self
                .outcomes
                .iter()
                .filter_map(|(k, o)| o.as_ref().filter(|o| o.at < before).map(|o| (*k, o.at)))
                .collect::<Vec<_>>();
            keys.sort_by_key(|(_, at)| *at);
            for (key, _) in keys.into_iter().take(max - n) {
                let old = self.read_outcome(key)?.ok_or(StoreError::Invalid)?;
                self.outcome_bytes -= Self::size(&old);
                let committed = !self.drop_all
                    && self
                        .base
                        .read()
                        .map_err(|_| StoreError::Poisoned)?
                        .outcomes
                        .contains_key(&key);
                if committed {
                    self.outcomes.insert(key, None);
                } else {
                    self.outcomes.remove(&key);
                }
                n += 1;
            }
        }
        self.outcome_count -= n;
        Ok(n)
    }
    fn drop_all_outcomes(&mut self) -> Result<()> {
        self.drop_all = true;
        self.outcomes.clear();
        self.outcome_count = 0;
        self.outcome_bytes = 0;
        Ok(())
    }
    fn outcome_meta(&mut self) -> Result<Option<OutcomeMeta>> {
        if self.meta.is_some() {
            return Ok(self.meta.clone());
        }
        Ok(self
            .base
            .read()
            .map_err(|_| StoreError::Poisoned)?
            .meta
            .clone())
    }
    fn set_outcome_meta(&mut self, m: OutcomeMeta) -> Result<()> {
        self.meta = Some(m);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_changes_do_not_accumulate() {
        let store = MemStore::new_with_extra_limits(
            MemLimits::default(),
            MemExtraLimits {
                outcomes: 1,
                outcome_bytes: 100,
                collection_name_bytes: 100,
            },
        )
        .unwrap();
        let mut tx = Staged::begin(&store.state).unwrap();
        for i in 0u32..1000 {
            let mut id = [0; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            let key = CommandKey { peer: [0; 32], id };
            tx.put_outcome(
                key,
                Outcome {
                    at: 1,
                    ..Outcome::default()
                },
            )
            .unwrap();
            assert_eq!(tx.drop_outcomes(2, 1).unwrap(), 1);
            assert!(tx.outcomes.is_empty());
            let collection = i.to_string();
            tx.put(
                &collection,
                Row {
                    id: "x".into(),
                    deleted: true,
                    ..Row::default()
                },
            )
            .unwrap();
            tx.purge(&collection, "x").unwrap();
            tx.drop_collection(&collection).unwrap();
            assert!(tx.colls.is_empty());
        }
        tx.commit().unwrap();
        assert_eq!(store.state.read().unwrap().row_count, 0);
    }

    #[test]
    fn stored_values_do_not_retain_unused_input_capacity() {
        let store = MemStore::new(MemLimits::default()).unwrap();
        let key = CommandKey {
            peer: [1; 32],
            id: [2; 16],
        };
        let roomy = || {
            let mut s = String::with_capacity(4096);
            s.push('x');
            s
        };
        store
            .update(&mut |tx| {
                let mut data = Vec::with_capacity(4096);
                data.push(1);
                tx.put(
                    "c",
                    Row {
                        id: roomy(),
                        data,
                        ..Row::default()
                    },
                )?;
                tx.put(
                    "c",
                    Row {
                        id: "t".into(),
                        deleted: true,
                        data: vec![1; 4096],
                        ..Row::default()
                    },
                )?;
                tx.put_outcome(
                    key,
                    Outcome {
                        name: roomy(),
                        code: roomy(),
                        message: roomy(),
                        ..Outcome::default()
                    },
                )?;
                Ok(())
            })
            .unwrap();
        let state = store.state.read().unwrap();
        let row = &state.collections["c"].rows["x"];
        assert_eq!(row.id.capacity(), row.id.len());
        assert_eq!(row.data.capacity(), row.data.len());
        assert_eq!(state.collections["c"].rows["t"].data.capacity(), 0);
        let outcome = &state.outcomes[&key];
        assert_eq!(outcome.name.capacity(), outcome.name.len());
        assert_eq!(outcome.code.capacity(), outcome.code.len());
        assert_eq!(outcome.message.capacity(), outcome.message.len());
    }

    #[test]
    fn committed_outcome_age_index_stays_bounded_during_rewrites() {
        let store = MemStore::new_with_extra_limits(
            MemLimits::default(),
            MemExtraLimits {
                outcomes: 2,
                outcome_bytes: 100,
                collection_name_bytes: 100,
            },
        )
        .unwrap();
        let key = CommandKey {
            peer: [0; 32],
            id: [1; 16],
        };
        for i in 0..1000 {
            store
                .update(&mut |tx| {
                    tx.put_outcome(
                        key,
                        Outcome {
                            at: i % 3,
                            ..Outcome::default()
                        },
                    )
                })
                .unwrap();
            let state = store.state.read().unwrap();
            assert!(state.outcome_age.len() <= 66);
            assert!(state.outcome_age.contains(&(i % 3, key)));
        }
        store.update(&mut |tx| tx.drop_all_outcomes()).unwrap();
        assert!(store.state.read().unwrap().outcome_age.is_empty());
    }

    #[test]
    fn replacing_and_dropping_committed_outcome_deletes_it() {
        let store = MemStore::new(MemLimits::default()).unwrap();
        let key = CommandKey {
            peer: [1; 32],
            id: [2; 16],
        };
        store
            .update(&mut |tx| {
                tx.put_outcome(
                    key,
                    Outcome {
                        at: 1,
                        ..Outcome::default()
                    },
                )
            })
            .unwrap();
        store
            .update(&mut |tx| {
                tx.put_outcome(
                    key,
                    Outcome {
                        at: 2,
                        ..Outcome::default()
                    },
                )?;
                assert_eq!(tx.drop_outcomes(3, 1)?, 1);
                Ok(())
            })
            .unwrap();
        assert_eq!(store.outcome(key).unwrap(), None);
    }
}
