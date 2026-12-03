//! Bounded STUN configuration and relay-derived server addresses.

use super::Network;
use crate::{relay::watch::MAX_RELAYS, stun, urls::MAX_ENDPOINT};

pub(super) const MAX_CONFIGURED: usize = 8;

impl Network {
    /// Return distinct STUN addresses in relay order followed by configured
    /// addresses. Relay hosts use the standard keywire STUN port.
    ///
    /// The relay list reflects the manager's current configuration, even
    /// while a relay is disconnected. The result is bounded to ten entries.
    pub fn stun_addresses(&self) -> Result<Vec<String>, stun::Error> {
        let manager = self
            .0
            .relay_manager
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(|manager| manager.upgrade());
        let relays = manager
            .map(|manager| {
                manager
                    .status()
                    .into_iter()
                    .map(|status| status.url)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        stun::server_addresses(
            &relays,
            &self.0.stun_servers,
            MAX_RELAYS + MAX_CONFIGURED,
            MAX_ENDPOINT + 7,
        )
    }
}
