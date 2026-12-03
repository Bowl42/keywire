//! Network access to relay registrations and NAT diagnostics.

use super::{Error, Network};
use crate::{netcheck, relay::watch::Registrations};

impl Network {
    /// Returns the currently configured relay URLs in registration order.
    ///
    /// A network without an attached relay client has no configured relays.
    pub fn relay_urls(&self) -> Vec<String> {
        let manager = self
            .0
            .relay_manager
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(|manager| manager.upgrade());
        manager.map_or_else(Vec::new, |manager| {
            manager
                .status()
                .into_iter()
                .map(|status| status.url)
                .collect()
        })
    }

    /// Returns this network's live relay registration set.
    ///
    /// Watches may be opened before a relay client is attached. The set follows
    /// client replacement and closes when the network closes.
    pub fn relay_registrations(&self) -> Result<Registrations, Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        Ok(self.0.relay_registrations.clone())
    }

    /// Probes configured relay STUN servers, followed by the supplied servers.
    ///
    /// Relay URLs in `config` supplement the network's configured relays;
    /// duplicate STUN addresses are probed once. Limits and timeouts come
    /// from `config`, whose defaults match the standalone network check.
    pub async fn net_check(
        &self,
        config: &netcheck::Config,
    ) -> Result<netcheck::NetReport, netcheck::Error> {
        netcheck::validate_config(config)?;
        let relays = self.relay_urls();
        if relays
            .len()
            .saturating_add(config.relays.len())
            .saturating_add(config.stun.len())
            > config.max_servers
            || relays
                .iter()
                .chain(&config.relays)
                .chain(&config.stun)
                .any(|address| address.len() > config.max_address_len)
        {
            return Err(netcheck::Error::Servers);
        }
        let mut settings = config.clone();
        settings.relays.splice(0..0, relays);
        netcheck::check(&settings).await
    }
}

impl Network {
    pub(crate) fn start_relay_manager(
        &self,
        urls: Vec<String>,
        config: crate::relay::manager::Config,
        dial: crate::relay::manager::Dialer,
    ) -> Result<crate::relay::manager::Manager, crate::relay::manager::Error> {
        use crate::relay::manager::Manager;
        Manager::validate_start(&urls, config)?;
        let mut current = self
            .0
            .relay_manager
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.is_closed() {
            return Err(crate::relay::manager::Error::Closed);
        }
        if let Some(previous) = current.take().and_then(|manager| manager.upgrade()) {
            previous.close();
        }
        let manager = Manager::new_with_registrations(
            urls,
            config,
            dial,
            self.0.relay_registrations.clone(),
            false,
        )?;
        *current = Some(manager.downgrade());
        Ok(manager)
    }
}
