//! keywire: device identity, signed membership, pairing, Noise channels,
//! path selection and stream multiplexing.
//!
//! The protocol is specified in `spec/` at the repository root; the Go
//! implementation is the reference. This crate interoperates with it and
//! with the TypeScript implementation, checked by the shared vectors in
//! `testdata/vectors/`.

pub mod noise;
pub mod pairing;
pub mod proto;

/// Discovery wire formats.
pub mod discovery;
/// Device and network identities.
pub mod identity;
/// State wire primitives.
pub mod state;
/// URL validation.
pub mod urls;
