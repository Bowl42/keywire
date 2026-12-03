//! Bounds and timeouts used by the connection layer.
use crate::mux;
use std::time::Duration;

/// Caller-selected network limits. Zero values take the Go defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Pending ordinary handshakes.
    pub pending_handshakes: usize,
    /// Simultaneous dialed connections whose peer has not been admitted.
    pub unadmitted_conns: usize,
    /// Simultaneous forward requests accepted from one connection.
    pub forwards_per_conn: usize,
    /// Simultaneous forward requests served by this network.
    pub forwards_per_network: usize,
    /// Time allowed to set up a forward request.
    pub forward_setup_timeout: Duration,
    /// Simultaneous forwarded connections accepted from one carrier.
    pub forwarded_per_conn: usize,
    /// Pending guest handshakes.
    pub guest_handshakes: usize,
    /// Simultaneous guest connections.
    pub guest_conns: usize,
    /// Guest connections from one network or anonymous group.
    pub guest_conns_per_network: usize,
    /// Application streams waiting for network acceptance.
    pub accept_queue: usize,
    /// Interval for rechecking grants that can expire without a roster change.
    pub admission_check: Duration,
    /// Time allowed for a dial and handshake.
    pub handshake_timeout: Duration,
    /// Time allowed for a probe of a previously established path.
    pub probe_timeout: Duration,
    /// Silence after which an owner path is considered suspect.
    pub suspect_after: Duration,
    /// Interval for watching owner paths.
    pub node_watch_interval: Duration,
    /// Timeout for each direct path attempt.
    pub direct_attempt: Duration,
    /// Head start for direct paths before indirect attempts begin.
    pub race_head_start: Duration,
    /// Timeout for each indirect path attempt.
    pub indirect_attempt: Duration,
    /// Time allowed for a pairing decision.
    pub pair_timeout: Duration,
    /// Pairing keepalive timeout.
    pub pair_idle: Duration,
    /// Simultaneously open streams per connection.
    pub max_streams: usize,
    /// Waiting incoming streams per peer and unnamed streams per connection.
    pub accept_backlog: usize,
    /// Concurrent incoming extension streams per connection.
    pub extension_streams: usize,
    /// Connections retained per peer.
    pub peer_conns: usize,
    /// Idle interval between keepalives.
    pub keep_alive: Duration,
    /// Maximum silence before closing a connection.
    pub idle_timeout: Duration,
    /// Maximum wait for flow-control credit.
    pub stall_timeout: Duration,
    /// Pairings per relay.
    pub relay_pairings: usize,
    /// Guest networks whose revocations may be tracked.
    pub max_guest_networks: usize,
    /// Compression memory per connection, in bytes.
    pub compression_memory: usize,
    /// Encoder idle time before eviction.
    pub compression_idle: Duration,
    /// Receive window per stream.
    pub stream_window: u64,
    /// Receive window per connection.
    pub conn_window: u64,
    /// Maximum buffered outgoing bytes per stream.
    pub max_stream_buffer: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            pending_handshakes: 64,
            unadmitted_conns: 64,
            forwards_per_conn: 8,
            forwards_per_network: 64,
            forward_setup_timeout: Duration::from_secs(5),
            forwarded_per_conn: 32,
            guest_handshakes: 16,
            guest_conns: 64,
            guest_conns_per_network: 8,
            accept_queue: 256,
            admission_check: Duration::from_secs(60),
            handshake_timeout: Duration::from_secs(10),
            probe_timeout: Duration::from_secs(3),
            suspect_after: Duration::from_secs(6),
            node_watch_interval: Duration::from_secs(2),
            direct_attempt: Duration::from_secs(5),
            race_head_start: Duration::from_millis(1500),
            indirect_attempt: Duration::from_secs(10),
            pair_timeout: Duration::from_secs(120),
            pair_idle: Duration::from_secs(15),
            max_streams: 256,
            accept_backlog: 32,
            extension_streams: 64,
            peer_conns: 8,
            keep_alive: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            stall_timeout: Duration::from_secs(30),
            relay_pairings: 4,
            max_guest_networks: 64,
            compression_memory: 4 << 20,
            compression_idle: Duration::from_secs(1),
            stream_window: mux::STREAM_WINDOW,
            conn_window: mux::CONN_WINDOW,
            max_stream_buffer: mux::MAX_STREAM_WINDOW,
        }
    }
}
/// Invalid bounds or incompatible timeout settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    /// A receive window is outside its protocol range.
    #[error("receive window outside protocol limits")]
    Window,
    /// The outgoing stream buffer is outside the supported range.
    #[error("stream buffer outside supported limits")]
    StreamBuffer,
    /// The guest network bound exceeds the protocol maximum.
    #[error("too many guest networks")]
    GuestNetworks,
    /// A keepalive or pairing timeout is not shorter than its deadline.
    #[error("incompatible timeouts")]
    Timeouts,
    /// A duration cannot be represented by the reference implementation or clock.
    #[error("duration exceeds supported range")]
    Duration,
}
impl Limits {
    /// Replace zero fields with defaults and validate the resulting bounds.
    pub fn normalized(mut self) -> Result<Self, LimitsError> {
        let d = Self::default();
        fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
            *value == T::default()
        }
        macro_rules! default_zero { ($($field:ident),* $(,)?) => { $(if is_zero(&self.$field) { self.$field = d.$field; })* }; }
        default_zero!(
            pending_handshakes,
            unadmitted_conns,
            forwards_per_conn,
            forwards_per_network,
            forward_setup_timeout,
            forwarded_per_conn,
            guest_handshakes,
            guest_conns,
            guest_conns_per_network,
            accept_queue,
            admission_check,
            handshake_timeout,
            direct_attempt,
            race_head_start,
            indirect_attempt,
            probe_timeout,
            suspect_after,
            node_watch_interval,
            pair_timeout,
            pair_idle,
            max_streams,
            accept_backlog,
            extension_streams,
            peer_conns,
            keep_alive,
            idle_timeout,
            stall_timeout,
            relay_pairings,
            max_guest_networks,
            compression_memory,
            compression_idle,
            stream_window,
            conn_window,
            max_stream_buffer
        );
        let now = std::time::Instant::now();
        if [
            self.admission_check,
            self.handshake_timeout,
            self.forward_setup_timeout,
            self.probe_timeout,
            self.suspect_after,
            self.node_watch_interval,
            self.direct_attempt,
            self.race_head_start,
            self.indirect_attempt,
            self.pair_timeout,
            self.pair_idle,
            self.keep_alive,
            self.idle_timeout,
            self.stall_timeout,
            self.compression_idle,
        ]
        .into_iter()
        .any(|duration| {
            duration.as_nanos() > i64::MAX as u128 || now.checked_add(duration).is_none()
        }) {
            return Err(LimitsError::Duration);
        }
        if !(mux::STREAM_WINDOW..=mux::MAX_STREAM_WINDOW).contains(&self.stream_window)
            || !(mux::CONN_WINDOW..=mux::MAX_CONN_WINDOW).contains(&self.conn_window)
        {
            return Err(LimitsError::Window);
        }
        if !(2..=mux::MAX_STREAM_WINDOW).contains(&self.max_stream_buffer) {
            return Err(LimitsError::StreamBuffer);
        }
        if self.max_guest_networks > 1 << 20 {
            return Err(LimitsError::GuestNetworks);
        }
        if self.keep_alive >= self.idle_timeout || self.pair_idle >= self.pair_timeout {
            return Err(LimitsError::Timeouts);
        }
        Ok(self)
    }
    /// Build the per-connection mux settings from these bounds.
    pub fn mux_config(&self) -> Result<mux::Config, LimitsError> {
        let limits = self.clone().normalized()?;
        Ok(mux::Config {
            max_streams: limits.max_streams,
            accept_backlog: limits.accept_backlog,
            max_extension_streams: limits.extension_streams,
            keep_alive: limits.keep_alive,
            timeout: limits.idle_timeout,
            stall_timeout: limits.stall_timeout,
            stream_window: limits.stream_window,
            conn_window: limits.conn_window,
            max_stream_buffer: limits.max_stream_buffer,
            ..mux::Config::default()
        })
    }
}
