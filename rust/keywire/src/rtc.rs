//! WebRTC signalling limits and offer arbitration.

use std::{sync::Arc, time::Duration};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Mux service used to exchange WebRTC session descriptions.
pub const SERVICE: u8 = 7;
/// Default largest signalling session description, in bytes.
pub const MAX_DESCRIPTION: usize = 16 << 10;

/// Bounds and deadlines used during WebRTC setup.
#[derive(Clone, Debug)]
pub struct Config {
    /// Maximum number of concurrent incoming setups across the network.
    pub max_setups: usize,
    /// Maximum size of a received SDP message.
    pub max_description: usize,
    /// Maximum time for the entire setup.
    pub setup_timeout: Duration,
    /// Maximum time spent gathering ICE candidates.
    pub gather_wait: Duration,
    /// Maximum further gathering time after a server-reflexive candidate appears.
    pub gather_after_reflexive: Duration,
    /// Resolved STUN server addresses used when gathering candidates.
    pub stun_servers: Vec<std::net::SocketAddr>,
    /// Maximum number of resolved STUN server addresses, up to 256.
    pub max_stun_servers: usize,
    /// STUN host and port names resolved while ICE candidates are gathered.
    pub stun_hostnames: Vec<String>,
    /// Maximum number of STUN host names, up to 256.
    pub max_stun_hostnames: usize,
    /// Local address for UDP ICE; `None` selects a usable interface.
    pub local_address: Option<std::net::IpAddr>,
    /// Additional local interface addresses to gather as ICE candidates.
    pub local_candidates: Vec<std::net::IpAddr>,
    /// Maximum number of local interface candidates, including the primary.
    pub max_local_candidates: usize,
    /// Optional router mapping for local host candidates.
    pub port_mapper: Option<crate::rtc_portmap::Mapper>,
    /// Delay before the first automatic offer to a member on an indirect path.
    pub upgrade_first_delay: Duration,
    /// Delay before the owner scheduler first upgrades an indirect path.
    pub owner_upgrade_first_delay: Duration,
    /// Interval between owner scheduler upgrade rounds.
    pub owner_upgrade_interval: Duration,
    /// Initial delay between unsuccessful automatic offers.
    pub upgrade_retry_min: Duration,
    /// Maximum delay between unsuccessful automatic offers.
    pub upgrade_retry_max: Duration,
    /// Maximum ICE binding requests for each candidate pair.
    pub binding_requests: u16,
    /// Interval between ICE connectivity checks.
    pub binding_interval: Duration,
    /// Interval between STUN gathering retries.
    pub stun_retry_interval: Duration,
    /// Capacity of each data-channel message queue.
    pub channel_queue: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            max_setups: 16,
            max_description: MAX_DESCRIPTION,
            setup_timeout: Duration::from_secs(15),
            gather_wait: Duration::from_secs(2),
            gather_after_reflexive: Duration::from_millis(250),
            stun_servers: Vec::new(),
            max_stun_servers: 32,
            stun_hostnames: Vec::new(),
            max_stun_hostnames: 10,
            local_address: None,
            local_candidates: Vec::new(),
            max_local_candidates: 512,
            port_mapper: Some(crate::rtc_portmap::Mapper::default()),
            upgrade_first_delay: Duration::from_secs(2),
            owner_upgrade_first_delay: Duration::from_secs(2),
            owner_upgrade_interval: Duration::from_secs(30),
            upgrade_retry_min: Duration::from_secs(30),
            upgrade_retry_max: Duration::from_secs(300),
            binding_requests: 50,
            binding_interval: Duration::from_millis(200),
            stun_retry_interval: Duration::from_millis(500),
            channel_queue: 1,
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
            || self.setup_timeout.is_zero()
            || self.gather_wait.is_zero()
            || self.max_stun_servers > 256
            || self.stun_servers.len() > self.max_stun_servers
            || self.max_stun_hostnames > 256
            || self.stun_hostnames.len() > self.max_stun_hostnames
            || self
                .stun_hostnames
                .iter()
                .any(|name| name.len() > 255 || name.is_empty())
            || self.owner_upgrade_interval.is_zero()
            || self.upgrade_retry_min.is_zero()
            || self.upgrade_retry_min > self.upgrade_retry_max
            || self.max_local_candidates == 0
            || self.max_local_candidates > 512
            || self.local_candidates.len() >= self.max_local_candidates
            || self.binding_requests == 0
            || self.binding_interval.is_zero()
            || self.stun_retry_interval.is_zero()
            || self.channel_queue == 0
            || self.channel_queue > 64
            || [
                self.setup_timeout,
                self.gather_wait,
                self.gather_after_reflexive,
                self.upgrade_first_delay,
                self.owner_upgrade_first_delay,
                self.owner_upgrade_interval,
                self.upgrade_retry_min,
                self.upgrade_retry_max,
                self.binding_interval,
                self.stun_retry_interval,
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
                setup_timeout: Duration::MAX,
                ..Config::default()
            },
            Config {
                owner_upgrade_interval: Duration::ZERO,
                ..Config::default()
            },
            Config {
                stun_hostnames: vec!["x".repeat(256)],
                ..Config::default()
            },
            Config {
                stun_hostnames: vec!["127.0.0.1:3478".into(); 11],
                ..Config::default()
            },
        ] {
            assert!(SetupLimiter::new(&config).is_err());
        }
    }
}
