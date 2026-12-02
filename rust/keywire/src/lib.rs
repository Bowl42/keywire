//! keywire: device identity, signed membership, pairing, Noise channels,
//! discovery, state and compression primitives.
//!
//! The protocol is specified in `spec/` at the repository root; the Go
//! implementation is the reference. This crate interoperates with it and
//! with the TypeScript implementation, checked by the shared vectors in
//! `testdata/vectors/`.

/// Per-stream compression.
pub mod compress;
/// Discovery wire formats.
pub mod discovery;
/// Guest tokens and admission primitives.
pub mod guest;
/// Keys, identifiers, names and domains.
pub mod identity;
/// The stream multiplexer.
pub mod mux;
/// Noise handshakes and transport ciphers.
pub mod noise;
/// Pairing codes, invites and signing proofs.
pub mod pairing;
/// Router port mapping.
pub mod portmap;
pub mod proto;
/// Signed membership: records, rosters, credentials and sync frames.
pub mod roster;
/// State wire primitives.
pub mod state;
/// Signed statements.
pub mod statement;
/// STUN binding messages and UDP helpers.
pub mod stun;
/// URL validation.
pub mod urls;
