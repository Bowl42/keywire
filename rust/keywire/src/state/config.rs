//! State runtime configuration and access validation.
use std::{
    ops::{BitOr, BitOrAssign},
    time::Duration,
};

/// Default extension service used by State.
pub const DEFAULT_SERVICE: u8 = 16;

/// Roles permitted to make an owned request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Access(u8);
impl Access {
    /// Admitted members.
    pub const MEMBERS: Self = Self(1);
    /// Owner nodes.
    pub const NODES: Self = Self(2);
    /// Authorized guests.
    pub const GUESTS: Self = Self(4);
    /// A local-only collection; cannot be combined with another role.
    pub const NO_PEERS: Self = Self(128);
    /// Construct a mask from its raw bits. Use [`Self::validate`] before registration.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }
    /// Return the raw mask.
    pub const fn bits(self) -> u8 {
        self.0
    }
    /// Test whether the mask includes a role.
    pub const fn contains(self, role: Self) -> bool {
        self.0 & role.0 == role.0
    }
    /// Validate a mask; local-only access is allowed only for collections.
    pub fn validate(self, local: bool) -> Result<(), Error> {
        if self.0 == 0
            || self.0 & !135 != 0
            || (self.0 & 128 != 0 && self.0 != 128)
            || (self == Self::NO_PEERS && !local)
        {
            return Err(Error::Access);
        }
        Ok(())
    }
}
impl BitOr for Access {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}
impl BitOrAssign for Access {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// A State configuration refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The extension service is reserved for core protocols.
    #[error("invalid state service")]
    Service,
    /// An access mask is empty, unknown, or unsuitable for its use.
    #[error("invalid state access")]
    Access,
    /// A timeout lies outside its supported range.
    #[error("invalid state timeout: {0}")]
    Timeout(&'static str),
    /// The blob idle timeout exceeds the overall blob timeout.
    #[error("blob idle timeout exceeds blob timeout")]
    BlobIdle,
    /// A registration option cannot be used for this route.
    #[error("invalid state registration option: {0}")]
    Registration(&'static str),
}

/// Durations governing State operations. Zero values select the Go defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Timeouts {
    /// Delay after a shared collection changes before synchronization.
    pub debounce: Duration,
    /// Period between owner synchronization attempts.
    pub interval: Duration,
    /// Maximum duration of one shared synchronization.
    pub sync: Duration,
    /// Maximum duration of a query handler.
    pub query: Duration,
    /// Maximum duration of a blob transfer.
    pub blob: Duration,
    /// Maximum idle time between blob chunks.
    pub blob_idle: Duration,
    /// Maximum time to read a request opener.
    pub request: Duration,
    /// Maximum duration of an authorization check.
    pub authorize: Duration,
}
impl Timeouts {
    /// Fill zero values and check all Go runtime bounds.
    pub fn with_defaults(mut self) -> Result<Self, Error> {
        fn fill(
            value: &mut Duration,
            default: Duration,
            lo: Duration,
            hi: Duration,
            name: &'static str,
        ) -> Result<(), Error> {
            if value.is_zero() {
                *value = default;
            }
            if *value < lo || *value > hi {
                return Err(Error::Timeout(name));
            }
            Ok(())
        }
        let ms = Duration::from_millis;
        let sec = Duration::from_secs;
        fill(&mut self.debounce, ms(500), ms(1), sec(3600), "debounce")?;
        fill(
            &mut self.interval,
            sec(600),
            sec(1),
            sec(604800),
            "interval",
        )?;
        fill(&mut self.sync, sec(10), sec(1), sec(600), "sync")?;
        fill(&mut self.query, sec(10), ms(1), sec(600), "query")?;
        fill(&mut self.blob, sec(3600), sec(60), sec(86400), "blob")?;
        fill(&mut self.blob_idle, sec(30), sec(1), sec(600), "blob_idle")?;
        fill(&mut self.request, sec(10), sec(1), sec(300), "request")?;
        fill(&mut self.authorize, sec(5), ms(1), sec(60), "authorize")?;
        if self.blob_idle > self.blob {
            return Err(Error::BlobIdle);
        }
        Ok(self)
    }
}

/// Validate the State service number, filling the default when zero.
pub fn service(service: u8) -> Result<u8, Error> {
    match service {
        0 => Ok(DEFAULT_SERVICE),
        1..=15 => Err(Error::Service),
        _ => Ok(service),
    }
}

/// Per-route limits for commands, queries and channel openers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestOptions {
    /// Override the maximum payload; `None` uses the State limit.
    pub max_payload: Option<usize>,
    /// Override the payload read timeout; `None` uses the request timeout.
    pub read_timeout: Option<Duration>,
    /// Bound the request from admission until release.
    pub deadline: Option<Duration>,
    /// Compress answers where supported.
    pub compressed: bool,
}
/// Validated per-route limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLimits {
    /// Maximum payload in bytes.
    pub max_payload: usize,
    /// Maximum time to read a payload after admission.
    pub read_timeout: Duration,
    /// Optional limit from admission until release.
    pub deadline: Option<Duration>,
    /// Whether answers use compression when available.
    pub compressed: bool,
}
impl RequestOptions {
    /// Validate options for a command, query, or channel.
    ///
    /// `most` is the State payload limit and `longest` its request timeout.
    /// Set `allow_compression` to false for commands.
    pub fn validate(
        self,
        most: usize,
        longest: Duration,
        allow_compression: bool,
    ) -> Result<RequestLimits, Error> {
        if self.compressed && !allow_compression {
            return Err(Error::Registration("compressed"));
        }
        let max_payload = self.max_payload.unwrap_or(most);
        if max_payload == 0 || max_payload > most {
            return Err(Error::Registration("max_payload"));
        }
        let read_timeout = self.read_timeout.unwrap_or(longest);
        if read_timeout < Duration::from_secs(1) || read_timeout > longest {
            return Err(Error::Registration("read_timeout"));
        }
        if self
            .deadline
            .is_some_and(|d| d < Duration::from_secs(1) || d > Duration::from_secs(86400))
        {
            return Err(Error::Registration("deadline"));
        }
        Ok(RequestLimits {
            max_payload,
            read_timeout,
            deadline: self.deadline,
            compressed: self.compressed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn access_and_service_refusals() {
        for bits in 0..=255 {
            let valid_local = bits == 128 || (bits != 0 && bits & !7 == 0);
            assert_eq!(Access::from_bits(bits).validate(true).is_ok(), valid_local);
            assert_eq!(
                Access::from_bits(bits).validate(false).is_ok(),
                valid_local && bits != 128
            );
        }
        assert_eq!(service(0), Ok(16));
        assert_eq!(service(15), Err(Error::Service));
        assert_eq!(service(255), Ok(255));
    }
    #[test]
    fn duration_defaults_and_bounds() {
        let d = Timeouts::default().with_defaults().unwrap();
        assert_eq!(d.debounce, Duration::from_millis(500));
        assert_eq!(d.interval, Duration::from_secs(600));
        assert_eq!(d.blob, Duration::from_secs(3600));
        assert_eq!(d.blob_idle, Duration::from_secs(30));
        assert_eq!(d.request, Duration::from_secs(10));
        assert!(matches!(
            Timeouts {
                debounce: Duration::from_nanos(1),
                ..Default::default()
            }
            .with_defaults(),
            Err(Error::Timeout("debounce"))
        ));
        assert!(matches!(
            Timeouts {
                request: Duration::from_secs(301),
                ..Default::default()
            }
            .with_defaults(),
            Err(Error::Timeout("request"))
        ));
        assert_eq!(
            Timeouts {
                blob: Duration::from_secs(60),
                blob_idle: Duration::from_secs(61),
                ..Default::default()
            }
            .with_defaults(),
            Err(Error::BlobIdle)
        );
    }
    #[test]
    fn request_options_refuse_out_of_range_values() {
        let timeout = Duration::from_secs(10);
        let defaults = RequestOptions::default()
            .validate(100, timeout, false)
            .unwrap();
        assert_eq!(
            (
                defaults.max_payload,
                defaults.read_timeout,
                defaults.deadline
            ),
            (100, timeout, None)
        );
        for n in [0, 101] {
            assert!(
                RequestOptions {
                    max_payload: Some(n),
                    ..Default::default()
                }
                .validate(100, timeout, true)
                .is_err()
            );
        }
        for d in [
            Duration::ZERO,
            Duration::from_millis(999),
            Duration::from_secs(11),
        ] {
            assert!(
                RequestOptions {
                    read_timeout: Some(d),
                    ..Default::default()
                }
                .validate(100, timeout, true)
                .is_err()
            );
        }
        for d in [
            Duration::ZERO,
            Duration::from_millis(999),
            Duration::from_secs(86401),
        ] {
            assert!(
                RequestOptions {
                    deadline: Some(d),
                    ..Default::default()
                }
                .validate(100, timeout, true)
                .is_err()
            );
        }
        assert!(
            RequestOptions {
                compressed: true,
                ..Default::default()
            }
            .validate(100, timeout, false)
            .is_err()
        );
        assert!(
            RequestOptions {
                max_payload: Some(1),
                read_timeout: Some(Duration::from_secs(1)),
                deadline: Some(Duration::from_secs(86400)),
                compressed: true
            }
            .validate(100, timeout, true)
            .is_ok()
        );
        for read_timeout in [Duration::from_secs(1), timeout] {
            for deadline in [Duration::from_secs(1), Duration::from_secs(86400)] {
                let validated = RequestOptions {
                    read_timeout: Some(read_timeout),
                    deadline: Some(deadline),
                    ..Default::default()
                }
                .validate(100, timeout, true)
                .unwrap();
                assert_eq!(validated.read_timeout, read_timeout);
                assert_eq!(validated.deadline, Some(deadline));
            }
        }
    }
}
