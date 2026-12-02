use keywire::{Limits, limits::LimitsError, mux};
use std::time::Duration;

#[test]
fn defaults_and_zero_values() {
    let defaults = Limits::default();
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
    custom.race_head_start = Duration::ZERO;
    custom.indirect_attempt = Duration::ZERO;
    assert_eq!(custom.normalized().unwrap(), defaults);
    let config = defaults.mux_config().unwrap();
    assert_eq!(config.max_streams, 256);
    assert_eq!(config.stream_window, mux::STREAM_WINDOW);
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
