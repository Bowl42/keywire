use keywire::{Limits, limits::LimitsError, mux};
use std::time::Duration;

#[test]
fn defaults_and_zero_values() {
    let defaults = Limits::default();
    let zero = Limits {
        pending_handshakes: 0,
        unadmitted_conns: 0,
        forwards_per_conn: 0,
        forwards_per_network: 0,
        forward_setup_timeout: Duration::ZERO,
        forwarded_per_conn: 0,
        guest_handshakes: 0,
        guest_conns: 0,
        guest_conns_per_network: 0,
        accept_queue: 0,
        admission_check: Duration::ZERO,
        handshake_timeout: Duration::ZERO,
        probe_timeout: Duration::ZERO,
        suspect_after: Duration::ZERO,
        node_watch_interval: Duration::ZERO,
        direct_attempt: Duration::ZERO,
        race_head_start: Duration::ZERO,
        indirect_attempt: Duration::ZERO,
        pair_timeout: Duration::ZERO,
        pair_idle: Duration::ZERO,
        max_streams: 0,
        accept_backlog: 0,
        extension_streams: 0,
        peer_conns: 0,
        keep_alive: Duration::ZERO,
        idle_timeout: Duration::ZERO,
        stall_timeout: Duration::ZERO,
        relay_pairings: 0,
        max_guest_networks: 0,
        compression_memory: 0,
        compression_idle: Duration::ZERO,
        stream_window: 0,
        conn_window: 0,
        max_stream_buffer: 0,
    };
    assert_eq!(zero.normalized().unwrap(), defaults);
    assert_eq!(defaults.unadmitted_conns, 64);
    assert_eq!(defaults.forwarded_per_conn, 32);
    assert_eq!(defaults.forwards_per_conn, 8);
    assert_eq!(defaults.forwards_per_network, 64);
    assert_eq!(defaults.forward_setup_timeout, Duration::from_secs(5));
    assert_eq!(defaults.race_head_start, Duration::from_millis(1500));
    assert_eq!(defaults.direct_attempt, Duration::from_secs(5));
    assert_eq!(defaults.indirect_attempt, Duration::from_secs(10));
    let mut custom = defaults.clone();
    custom.unadmitted_conns = 0;
    custom.forwarded_per_conn = 0;
    custom.forwards_per_conn = 0;
    custom.forwards_per_network = 0;
    custom.forward_setup_timeout = Duration::ZERO;
    custom.keep_alive = Duration::ZERO;
    custom.max_streams = 0;
    custom.stream_window = 0;
    custom.max_stream_buffer = 0;
    custom.race_head_start = Duration::ZERO;
    custom.indirect_attempt = Duration::ZERO;
    assert_eq!(custom.normalized().unwrap(), defaults);
    let config = defaults.mux_config().unwrap();
    assert_eq!(config.max_streams, 256);
    assert_eq!(config.stream_window, mux::STREAM_WINDOW);
    assert_eq!(config.max_stream_buffer, mux::MAX_STREAM_WINDOW);
}

#[test]
fn largest_windows_and_valid_custom_limits_are_preserved() {
    let limits = Limits {
        stream_window: mux::MAX_STREAM_WINDOW,
        conn_window: mux::MAX_CONN_WINDOW,
        max_stream_buffer: 262_144,
        max_streams: 19,
        accept_backlog: 7,
        extension_streams: 5,
        keep_alive: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(3),
        stall_timeout: Duration::from_secs(4),
        pair_idle: Duration::from_secs(8),
        pair_timeout: Duration::from_secs(9),
        max_guest_networks: 1 << 20,
        ..Limits::default()
    };
    assert_eq!(limits.clone().normalized().unwrap(), limits);
    let config = limits.mux_config().unwrap();
    assert_eq!(config.stream_window, mux::MAX_STREAM_WINDOW);
    assert_eq!(config.conn_window, mux::MAX_CONN_WINDOW);
    assert_eq!(config.max_stream_buffer, 262_144);
    assert_eq!(config.max_streams, 19);
    assert_eq!(config.accept_backlog, 7);
    assert_eq!(config.max_extension_streams, 5);
    assert_eq!(config.keep_alive, Duration::from_secs(2));
    assert_eq!(config.timeout, Duration::from_secs(3));
    assert_eq!(config.stall_timeout, Duration::from_secs(4));
}
#[test]
fn refuses_invalid_windows_and_timers() {
    for limits in [
        Limits {
            forward_setup_timeout: Duration::MAX,
            ..Limits::default()
        },
        Limits {
            race_head_start: Duration::MAX,
            ..Limits::default()
        },
        Limits {
            indirect_attempt: Duration::MAX,
            ..Limits::default()
        },
        Limits {
            handshake_timeout: Duration::MAX,
            ..Limits::default()
        },
        Limits {
            admission_check: Duration::MAX,
            ..Limits::default()
        },
    ] {
        assert_eq!(limits.normalized().unwrap_err(), LimitsError::Duration);
    }
    for window in [mux::STREAM_WINDOW - 1, mux::MAX_STREAM_WINDOW + 1] {
        assert_eq!(
            Limits {
                stream_window: window,
                ..Limits::default()
            }
            .normalized()
            .unwrap_err(),
            LimitsError::Window
        );
    }
    for window in [mux::CONN_WINDOW - 1, mux::MAX_CONN_WINDOW + 1] {
        assert_eq!(
            Limits {
                conn_window: window,
                ..Limits::default()
            }
            .normalized()
            .unwrap_err(),
            LimitsError::Window
        );
    }
    for size in [1, mux::MAX_STREAM_WINDOW + 1] {
        assert_eq!(
            Limits {
                max_stream_buffer: size,
                ..Limits::default()
            }
            .normalized()
            .unwrap_err(),
            LimitsError::StreamBuffer
        );
    }
    assert_eq!(
        Limits {
            max_guest_networks: (1 << 20) + 1,
            ..Limits::default()
        }
        .normalized()
        .unwrap_err(),
        LimitsError::GuestNetworks
    );
    assert_eq!(
        Limits {
            keep_alive: Duration::from_secs(45),
            ..Limits::default()
        }
        .normalized()
        .unwrap_err(),
        LimitsError::Timeouts
    );
    assert_eq!(
        Limits {
            pair_idle: Duration::from_secs(120),
            ..Limits::default()
        }
        .normalized()
        .unwrap_err(),
        LimitsError::Timeouts
    );
}
