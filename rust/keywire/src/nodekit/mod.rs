//! Helpers for applications running a node.

/// Debounced owner record publication.
pub mod publisher;

/// Member grant renewal.
pub mod renewal;

/// Validated relay list storage.
pub mod relays;

/// Kept member standing and status.
pub mod member;

/// Network change monitoring.
pub mod netwatch;

/// Owner node initialization.
pub mod node;

/// Pending pairing decisions.
pub mod pairings;

/// Persistent roster files.
pub mod store;

/// Device identity and identity storage.
pub mod identity;

/// Expiring, single-use invitations.
pub mod invites;

/// Joining a network.
pub mod join;

/// Knock admission gate.
pub mod knock_gate;

/// Local network helpers.
pub mod lan;

/// Maximum number of endpoints in a node record.
pub const MAX_ENDPOINTS: usize = 6;

/// An invalid endpoint in a list passed to [`merge_endpoints`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("endpoint {index} of list {list} is not a valid ws or wss URL")]
pub struct EndpointError {
    /// Index of the list containing the invalid endpoint.
    pub list: usize,
    /// Index of the invalid endpoint within its list.
    pub index: usize,
}

/// Merges endpoint lists in priority order, retaining each endpoint once.
///
/// Every endpoint is validated, even after the result reaches its limit.
pub fn merge_endpoints(lists: &[&[&str]]) -> Result<Vec<String>, EndpointError> {
    for (list, entries) in lists.iter().enumerate() {
        for (index, entry) in entries.iter().enumerate() {
            if !crate::urls::endpoint(entry) {
                return Err(EndpointError { list, index });
            }
        }
    }
    let mut out = Vec::new();
    for entries in lists {
        for entry in *entries {
            if out.len() == MAX_ENDPOINTS {
                return Ok(out);
            }
            if !out.iter().any(|v| v == entry) {
                out.push((*entry).to_owned());
            }
        }
    }
    Ok(out)
}
