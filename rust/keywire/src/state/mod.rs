//! State protocol primitives and extension runtime.

/// Blob hashing and chunk bounds.
pub mod blobtree;
/// Envelope framing and command digests.
pub mod wire;

/// Shared collection entry primitives.
pub mod shared;

/// Shared synchronization summary validation.
pub mod sync;

/// State limits and frame bounds.
pub mod limits;

/// Transactional state stores.
pub mod store;

/// Reusable state store conformance checks.
#[cfg(any(test, feature = "storetest"))]
pub mod storetest;

/// Bounded in-memory logs.
pub mod logs;

/// Runtime configuration and route limits.
pub mod config;

/// Bounded route registration.
pub mod registration;

/// Asynchronous envelope framing.
pub mod async_wire;

/// Collection subscription cursor state.
pub mod follower;

/// One-shot client requests.
pub mod client;

/// Blob transfer client.
pub mod blob_client;

/// Collection declarations and routing.
pub mod collections;

/// Persistent owned collection transactions.
pub mod owned;

/// Query, command, log, collection, channel, and blob extension server.
pub mod query_server;

/// Bounded authorization checks.
pub mod authorization;

mod query_guard;

mod notify;
