//! State protocol primitives.

/// Blob hashing and chunk bounds.
pub mod blobtree;
/// Envelope framing and command digests.
pub mod wire;

/// Shared collection entry primitives.
pub mod shared;

/// State limits and frame bounds.
pub mod limits;
