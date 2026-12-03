//! WebRTC signalling limits and offer arbitration.

use std::{sync::Arc, time::Duration};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Mux service used to exchange WebRTC session descriptions.
pub const SERVICE: u8 = 7;
/// Default largest signalling session description, in bytes.
pub const MAX_DESCRIPTION: usize = 16 << 10;
/// Maximum number of local network interfaces considered for one channel.
pub const MAX_INTERFACES: usize = 32;

/// Bounds and deadlines used during WebRTC setup.
#[derive(Clone, Debug)]
pub struct Config {
    /// Maximum number of concurrent incoming setups across the network.
    pub max_setups: usize,
    /// Maximum size of a received SDP message.
    pub max_description: usize,
    /// Maximum number of local addresses used by a channel.
    pub max_interfaces: usize,
    /// Maximum UDP datagrams queued for the ICE driver.
    pub max_datagrams: usize,
    /// Maximum bytes read from one UDP datagram.
    pub max_datagram_size: usize,
    /// Maximum time for the entire setup.
    pub setup_timeout: Duration,
    /// Maximum time spent gathering ICE candidates.
    pub gather_wait: Duration,
    /// Maximum further gathering time after a server-reflexive candidate appears.
    pub gather_after_reflexive: Duration,
    /// Maximum ICE binding requests for each candidate pair.
    pub binding_requests: u16,
    /// Ask the local router to map the UDP port while a channel is open.
    pub map_ports: bool,
    /// Router discovery, retry and mapping limits.
    pub portmap: crate::rtc_portmap::Config,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            max_setups: 16,
            max_description: MAX_DESCRIPTION,
            max_interfaces: MAX_INTERFACES,
            max_datagrams: 128,
            max_datagram_size: 65535,
            setup_timeout: Duration::from_secs(15),
            gather_wait: Duration::from_secs(2),
            gather_after_reflexive: Duration::from_millis(250),
            binding_requests: 50,
            map_ports: true,
            portmap: crate::rtc_portmap::Config::default(),
        }
    }
}
/// Invalid WebRTC setup configuration.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[error("rtc: invalid configuration")]
pub struct InvalidConfig;
impl Config {
    /// Check limits before creating setup state or allocating a buffer.
    pub fn validate(&self) -> Result<(), InvalidConfig> {
        if self.max_setups == 0
            || self.max_setups > Semaphore::MAX_PERMITS
            || self.max_description == 0
            || self.max_description > crate::path::MAX_WIRE_MESSAGE
            || self.max_interfaces == 0
            || self.max_interfaces > MAX_INTERFACES
            || !(1..=1024).contains(&self.max_datagrams)
            || !(20..=65535).contains(&self.max_datagram_size)
            || self.setup_timeout.is_zero()
            || self.gather_wait.is_zero()
            || self.binding_requests == 0
            || self.portmap.wait.is_zero()
            || self.portmap.retry.is_zero()
            || self.portmap.lifetime.is_zero()
            || self.portmap.lifetime > crate::portmap::MAX_LIFETIME
            || self.portmap.max_description == 0
            || self.portmap.max_description > crate::path::MAX_WIRE_MESSAGE
            || [
                self.setup_timeout,
                self.gather_wait,
                self.gather_after_reflexive,
                self.portmap.wait,
                self.portmap.retry,
                self.portmap.lifetime,
            ]
            .into_iter()
            .any(|duration| std::time::Instant::now().checked_add(duration).is_none())
        {
            return Err(InvalidConfig);
        }
        Ok(())
    }
}

/// Return whether the local device should offer over an indirect connection.
///
/// A non-owner offers to an owner. When both have the same owner status,
/// the device with the lexicographically smaller Noise key offers.
pub fn offers(local: &[u8; 32], local_owner: bool, remote: &[u8; 32], remote_owner: bool) -> bool {
    if local_owner != remote_owner {
        remote_owner
    } else {
        local < remote
    }
}

/// Network-wide admission for incoming WebRTC setups.
#[derive(Clone, Debug)]
pub struct SetupLimiter {
    permits: Arc<Semaphore>,
}
/// Per-connection admission for incoming WebRTC setups.
#[derive(Clone, Debug)]
pub struct ConnectionLimiter {
    permit: Arc<Semaphore>,
}
/// A setup reservation. Dropping it releases both limits.
#[derive(Debug)]
pub struct SetupPermit {
    _network: OwnedSemaphorePermit,
    _connection: OwnedSemaphorePermit,
}
impl SetupLimiter {
    /// Construct the network-wide limiter using the configured maximum.
    pub fn new(config: &Config) -> Result<Self, InvalidConfig> {
        config.validate()?;
        Ok(Self {
            permits: Arc::new(Semaphore::new(config.max_setups)),
        })
    }
    /// Reserve one setup without waiting. Failure means the offer must be reset.
    pub fn try_start(&self, connection: &ConnectionLimiter) -> Option<SetupPermit> {
        let connection = connection.permit.clone().try_acquire_owned().ok()?;
        let network = self.permits.clone().try_acquire_owned().ok()?;
        Some(SetupPermit {
            _network: network,
            _connection: connection,
        })
    }
}
impl ConnectionLimiter {
    /// Construct the one-at-a-time limiter for one signalling connection.
    pub fn new() -> Self {
        Self {
            permit: Arc::new(Semaphore::new(1)),
        }
    }
}
impl Default for ConnectionLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offer_roles_and_keys_choose_one_side() {
        let low = [1; 32];
        let high = [2; 32];
        for local_owner in [false, true] {
            for remote_owner in [false, true] {
                let choice = offers(&low, local_owner, &high, remote_owner);
                assert_ne!(choice, offers(&high, remote_owner, &low, local_owner));
                assert_eq!(choice, !local_owner || remote_owner);
            }
        }
        assert!(!offers(&low, false, &low, false));
    }
    #[test]
    fn setup_limits_are_released_on_all_paths() {
        let config = Config {
            max_setups: 1,
            ..Config::default()
        };
        let network = SetupLimiter::new(&config).unwrap();
        let first = ConnectionLimiter::new();
        let second = ConnectionLimiter::new();
        let permit = network.try_start(&first).unwrap();
        assert!(network.try_start(&first).is_none());
        assert!(network.try_start(&second).is_none());
        drop(permit);
        let permit = network.try_start(&second).unwrap();
        assert!(network.try_start(&second).is_none());
        drop(permit);
        assert!(network.try_start(&first).is_some());
    }
    #[test]
    fn invalid_limits_are_refused() {
        for config in [
            Config {
                max_setups: 0,
                ..Config::default()
            },
            Config {
                max_description: crate::path::MAX_WIRE_MESSAGE + 1,
                ..Config::default()
            },
            Config {
                binding_requests: 0,
                ..Config::default()
            },
            Config {
                max_interfaces: MAX_INTERFACES + 1,
                ..Config::default()
            },
            Config {
                max_datagrams: 0,
                ..Config::default()
            },
            Config {
                max_datagram_size: 65536,
                ..Config::default()
            },
            Config {
                setup_timeout: Duration::MAX,
                ..Config::default()
            },
        ] {
            assert!(SetupLimiter::new(&config).is_err());
        }
    }
}
