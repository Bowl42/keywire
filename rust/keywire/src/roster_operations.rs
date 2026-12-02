//! Queries over a synchronized roster.

use crate::{
    identity::Key,
    roster::store::{Error, Roster},
};

/// Roster queries that operate on one consistent snapshot.
///
/// Import this trait to call these queries on a [`Roster`].
pub trait RosterExt {
    /// Reports whether only the given genesis node's initial records exist.
    fn pristine(&self, signing: &[u8; 32], noise: &Key) -> Result<bool, Error>;

    /// Returns the name chosen by the highest-sequence current owner record.
    fn network_name(&self) -> Result<Option<String>, Error>;
}

impl RosterExt for Roster {
    fn pristine(&self, signing: &[u8; 32], noise: &Key) -> Result<bool, Error> {
        Ok(self.snapshot()?.pristine(signing, noise))
    }

    fn network_name(&self) -> Result<Option<String>, Error> {
        Ok(self.snapshot()?.network_name().map(str::to_owned))
    }
}
