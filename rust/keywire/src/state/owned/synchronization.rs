//! Shared replica operations used by the network exchange.
use super::{Error, OwnedState, shared};
use crate::{connection::Conn, proto::state, roster::state::Role, state::sync};
use std::collections::BTreeMap;

impl OwnedState {
    pub(crate) fn shared_limits(&self) -> Vec<crate::state::limits::SharedLimits> {
        self.declarations
            .shared_names()
            .iter()
            .filter_map(|name| self.declarations.get(name).map(|d| d.shared))
            .collect()
    }

    pub(crate) fn shared_compressed(&self) -> bool {
        self.declarations
            .shared_names()
            .iter()
            .any(|name| self.declarations.get(name).is_some_and(|d| d.compress))
    }
    pub(crate) fn shared_names(&self, conn: &Conn) -> Vec<String> {
        let Some((local, remote)) = conn.admitted() else {
            return Vec::new();
        };
        self.declarations
            .shared_names()
            .iter()
            .filter(|name| {
                self.declarations
                    .get(name)
                    .is_some_and(|d| sync::may_share(d.participants, local, remote))
                    && self.replicas.check(self, name).is_ok()
            })
            .cloned()
            .collect()
    }

    pub(crate) fn still_shares(&self, conn: &Conn, name: &str) -> bool {
        let Some((local, remote)) = conn.admitted() else {
            return false;
        };
        !self.is_stopped()
            && self.declarations.get(name).is_some_and(|d| {
                d.mode == super::Mode::Shared && sync::may_share(d.participants, local, remote)
            })
            && self.replicas.check(self, name).is_ok()
    }

    pub(crate) fn shared_index(&self, conn: &Conn, name: &str) -> Result<shared::Index, Error> {
        if !self.still_shares(conn, name) {
            return Err(Error::Forbidden);
        }
        self.replicas.snapshot(self, name).map(|(_, index)| index)
    }

    pub(crate) fn shared_summary(
        &self,
        conn: &Conn,
        names: &[String],
    ) -> Result<state::SyncSummary, Error> {
        let mut collections = Vec::with_capacity(names.len());
        for name in names {
            let index = self.shared_index(conn, name)?;
            collections.push(state::CollectionDigests {
                collection: name.clone(),
                buckets: index
                    .digests()
                    .iter()
                    .map(|digest| digest.to_vec().into())
                    .collect(),
            });
        }
        Ok(state::SyncSummary { collections })
    }

    pub(crate) fn shared_purge(&self, conn: &Conn, names: &[String]) -> Result<(), Error> {
        let _update = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let mut indexes = BTreeMap::new();
        let mut lapsed = BTreeMap::new();
        let now_ms = (self.clock)();
        for name in names {
            let index = self.shared_index(conn, name)?;
            let ids: Vec<String> = index.lapsed(now_ms).map(str::to_owned).collect();
            if !ids.is_empty() {
                indexes.insert(name.clone(), index);
                lapsed.insert(name.clone(), ids);
            }
        }
        if lapsed.is_empty() {
            return Ok(());
        }
        let mut called = false;
        let result = self.store.update(&mut |tx| {
            if called {
                return Err(super::StoreError::Backend(
                    "transaction callback repeated".into(),
                ));
            }
            called = true;
            for (name, ids) in &lapsed {
                if !self.still_shares(conn, name) {
                    return Err(super::StoreError::Cancelled);
                }
                for id in ids {
                    tx.purge(name, id)?;
                }
            }
            Ok(())
        });
        if matches!(result, Err(super::StoreError::Indeterminate(_))) {
            self.stop();
        }
        result?;
        if !called {
            return Err(Error::Store(super::StoreError::Backend(
                "transaction callback not invoked".into(),
            )));
        }
        for (name, ids) in &lapsed {
            if let Some(index) = indexes.get_mut(name) {
                for id in ids {
                    index.remove(id);
                }
            }
        }
        self.replicas.publish(self, indexes)?;
        for name in lapsed.keys() {
            self.wakes.notify(name);
        }
        Ok(())
    }

    pub(crate) fn shared_merge(
        &self,
        conn: &Conn,
        name: &str,
        entries: &[shared::Entry],
    ) -> Result<(), Error> {
        let _update = self.update.lock().map_err(|_| Error::Poisoned)?;
        self.check()?;
        let mut index = self.shared_index(conn, name)?;
        let declaration = self.declarations.get(name).ok_or(Error::NotFound)?;
        let (_, remote) = conn.admitted().ok_or(Error::Forbidden)?;
        let source = if remote == Role::Owner {
            shared::MergeSource::Owner
        } else {
            shared::MergeSource::Member(conn.peer_key())
        };
        let result = shared::merge_batch(
            self.store.as_ref(),
            &mut index,
            entries,
            source,
            (self.clock)(),
            || {
                self.still_shares(conn, name)
                    && conn.admitted().is_some_and(|(_, role)| role == remote)
            },
            declaration.allow.as_ref(),
        );
        let applied = match result {
            Ok(n) => n,
            Err(shared::MergeError::Store(error)) => {
                if matches!(error, super::StoreError::Indeterminate(_)) {
                    self.stop();
                }
                return Err(Error::Store(error));
            }
            Err(_) => return Err(Error::Forbidden),
        };
        self.replicas
            .publish(self, BTreeMap::from([(name.to_owned(), index)]))?;
        if applied > 0 {
            self.wakes.notify(name);
            self.push.send_modify(|n| *n = n.wrapping_add(1));
        }
        Ok(())
    }

    pub(crate) fn shared_mark_synced(&self, conn: &Conn, names: &[String]) -> Result<(), Error> {
        if !matches!(conn.admitted(), Some((_, Role::Owner))) {
            return Ok(());
        }
        let eligible: Vec<_> = names
            .iter()
            .filter(|name| self.still_shares(conn, name))
            .cloned()
            .collect();
        for name in self.replicas.mark_synced(&eligible)? {
            self.wakes.notify(&name);
        }
        Ok(())
    }

    pub(crate) fn shared_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.push.subscribe()
    }
    pub(crate) fn stop_signal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.replicas.shutdown()
    }
}
