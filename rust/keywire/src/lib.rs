//! keywire: device identity, signed membership, pairing, Noise channels,
//! discovery, state and compression primitives.
//!
//! The protocol is specified in `spec/` at the repository root; the Go
//! implementation is the reference. This crate interoperates with it and
//! with the TypeScript implementation, checked by the shared vectors in
//! `testdata/vectors/`.

/// Per-stream compression.
pub mod compress;
/// Authenticated connections.
pub mod connection;
/// Application streams and compression.
pub mod connection_stream;
/// Discovery wire formats.
pub mod discovery;
/// Forwarded stream wire operations.
pub mod forward;
/// Guest tokens and admission primitives.
pub mod guest;
/// Guest connections and invite redemption.
pub mod guest_connection;
/// Guest invite redemption runtime.
pub mod guest_invite_runtime;
/// Guest relay dialing.
pub mod guest_relay;
/// Guest revocation stream runtime.
pub mod guest_revocation_runtime;
/// Guest handshake runtime.
pub mod guest_runtime;
/// Guest-serving connection lifecycle.
pub mod guest_server;
/// Host-local loopback secret storage.
pub mod hostsecret;
/// Keys, identifiers, names and domains.
pub mod identity;
/// Connection and network bounds.
pub mod limits;
/// The stream multiplexer.
pub mod mux;
/// Network diagnostic probes.
pub mod netcheck;
/// Authenticated direct-path network management.
pub mod network;
/// Optional node helpers.
pub mod nodekit;
/// Noise handshakes and transport ciphers.
pub mod noise;
/// Pairing connection helpers.
pub mod pair_connection;
/// Pairing codes, invites and signing proofs.
pub mod pairing;
/// Message paths and encrypted record transport.
pub mod path;
/// Bounded peer dial scheduling.
pub mod peer_scheduler;
/// Router port mapping.
pub mod portmap;
pub mod proto;
/// Relay session handshake primitives.
pub mod relay;
/// Signed membership: records, rosters, credentials and sync frames.
pub mod roster;
/// Synchronized roster queries.
pub mod roster_operations;
/// Forward revocation links.
pub mod roster_revoke;
/// Roster sync state operations.
pub mod roster_sync;
/// Automatic roster sync triggers.
pub mod roster_sync_trigger;
/// WebRTC setup policy.
pub mod rtc;
/// Router-assisted WebRTC candidates.
pub mod rtc_portmap;
/// WebRTC signalling exchange.
pub mod rtc_signal;
/// WebRTC data-channel transport.
pub mod rtc_transport;
/// State wire primitives.
pub mod state;
/// Signed statements.
pub mod statement;
/// STUN binding messages and UDP helpers.
pub mod stun;
/// Coalescing roster sync scheduling.
pub mod sync_runner;
/// URL validation.
pub mod urls;

/// An authenticated multiplexed connection.
pub use connection::Conn;

/// A bounded application stream.
pub use connection_stream::Stream;

/// Network limits and timeouts.
pub use limits::Limits;

/// A set of authenticated peer connections.
pub use network::{Network, Node, PathInfo, PathKind, Peer, PeerState};

/// Stable identity of an owner node.
pub use identity::NodeId;
