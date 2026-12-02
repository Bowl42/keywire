use keywire::{Limits, limits::LimitsError, mux};
use std::time::Duration;

#[test]
fn defaults_and_zero_values() {
    let defaults = Limits::default();
    let mut custom = defaults.clone();
    custom.keep_alive = Duration::ZERO;
    custom.max_streams = 0;
    custom.stream_window = 0;
    assert_eq!(custom.normalized().unwrap(), defaults);
    let config = defaults.mux_config().unwrap();
    assert_eq!(config.max_streams, 256);
    assert_eq!(config.stream_window, mux::STREAM_WINDOW);
}
#[test]
fn refuses_invalid_windows_and_timers() {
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
