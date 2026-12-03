//! WebRTC signalling and authenticated connection handoff.

use super::{Conn, Error, Network, mux};
use crate::{path::FramedStream, rtc, rtc_transport};
use futures_util::{StreamExt, stream::FuturesUnordered};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::watch;

fn local_addresses(limit: usize) -> Result<Vec<SocketAddr>, Error> {
    let interfaces = if_addrs::get_if_addrs()?;
    let addresses = select_addresses(
        interfaces.into_iter().map(|interface| interface.ip()),
        limit,
    );
    if addresses.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no usable WebRTC interface",
        )
        .into());
    }
    Ok(addresses)
}

fn select_addresses(addresses: impl Iterator<Item = IpAddr>, limit: usize) -> Vec<SocketAddr> {
    let mut selected = Vec::with_capacity(limit);
    for ip in addresses {
        let usable = match ip {
            IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_link_local(),
            IpAddr::V6(ip) => {
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local()
            }
        };
        let address = SocketAddr::new(ip, 0);
        if usable && selected.len() < limit && !selected.contains(&address) {
            selected.push(address);
        }
    }
    selected
}

impl Network {
    pub(super) fn start_member_rtc_upgrade(&self, carrier: Conn) {
        if self.0.cfg.passive || !carrier.forwarded() {
            return;
        }
        let key = carrier.peer_key();
        let member = self.0.cfg.roster.snapshot().ok().is_some_and(|roster| {
            roster
                .admit(&key, self.0.now_ms())
                .is_some_and(|(role, _)| role == super::Role::Member)
        });
        if !member || !self.offers_rtc(key).unwrap_or(false) {
            return;
        }
        let weak = Arc::downgrade(&self.0);
        tokio::spawn(async move {
            let mut wait = Duration::from_secs(2);
            let mut retry = Duration::from_secs(30);
            loop {
                let jitter = 0.8 + 0.4 * super::jitter_random();
                tokio::select! {
                    _ = tokio::time::sleep(wait.mul_f64(jitter)) => {},
                    _ = carrier.closed() => return,
                }
                let Some(inner) = weak.upgrade() else { return };
                let network = Network(inner);
                if network.is_closed() {
                    return;
                }
                let Ok(Some(primary)) = network.primary(key) else {
                    return;
                };
                if !primary.forwarded() {
                    return;
                }
                wait = retry;
                if primary.handshake_hash() != carrier.handshake_hash() {
                    continue;
                }
                let Ok(permit) = network.0.rtc_offers.clone().try_acquire_owned() else {
                    continue;
                };
                let result = network.dial_rtc(&carrier).await;
                drop(permit);
                if result.is_ok() {
                    return;
                }
                retry = retry.saturating_mul(2).min(Duration::from_secs(300));
            }
        });
    }

    async fn rtc_servers(
        &self,
        locals: &[SocketAddr],
        wait: Duration,
    ) -> Result<Vec<SocketAddr>, Error> {
        let addresses = self.stun_addresses().map_err(|_| Error::Configuration)?;
        let mut lookups = FuturesUnordered::new();
        for address in addresses {
            lookups.push(async move { tokio::net::lookup_host(address).await });
        }
        let mut servers = Vec::with_capacity(20);
        let deadline = tokio::time::sleep(wait);
        tokio::pin!(deadline);
        loop {
            let result = tokio::select! {
                result = lookups.next() => match result { Some(result) => result, None => break },
                _ = &mut deadline => break,
            };
            if let Ok(addresses) = result {
                let mut v4 = false;
                let mut v6 = false;
                for address in addresses {
                    let seen = if address.is_ipv4() { &mut v4 } else { &mut v6 };
                    if !*seen
                        && locals
                            .iter()
                            .any(|local| local.is_ipv4() == address.is_ipv4())
                        && !servers.contains(&address)
                    {
                        servers.push(address);
                        *seen = true;
                    }
                    if v4 && v6 {
                        break;
                    }
                }
            }
        }
        Ok(servers)
    }

    /// Offer a direct WebRTC connection over an existing authenticated connection.
    ///
    /// The resulting Noise handshake authenticates the same device as `via`.
    pub async fn dial_rtc(&self, via: &Conn) -> Result<Conn, Error> {
        let config = &self.0.rtc_config;
        let operation = async {
            let stream = via.session().open_service_stream(rtc::SERVICE).await?;
            let signal = FramedStream::from_mux(stream);
            let started = tokio::time::Instant::now();
            let locals = local_addresses(config.max_interfaces)?;
            let servers = self.rtc_servers(&locals, config.gather_wait).await?;
            let mut gather_config = config.clone();
            gather_config.gather_wait = config
                .gather_wait
                .saturating_sub(started.elapsed())
                .max(Duration::from_nanos(1));
            let mapper = config.map_ports.then_some(&self.0.rtc_mapper);
            let path = rtc_transport::offer_with_interfaces(
                &signal,
                &locals,
                &servers,
                mapper,
                &gather_config,
            )
            .await?;
            self.dial_path(path, via.peer_key()).await
        };
        tokio::select! {
            result = tokio::time::timeout(config.setup_timeout, operation) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }

    pub(super) fn install_rtc_service(
        &self,
        session: &mux::Session,
        ready: watch::Sender<Option<u64>>,
    ) -> Result<(), mux::SessionError> {
        let weak = Arc::downgrade(&self.0);
        let limiter = rtc::ConnectionLimiter::new();
        session.register_service(rtc::SERVICE, move |mut stream| {
            let Some(inner) = weak.upgrade() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
            let Some(permit) = inner.rtc_setups.try_start(&limiter) else {
                let _ = stream.reset(mux::CODE_CANCEL); return;
            };
            let mut ready = ready.subscribe();
            tokio::spawn(async move {
                let _permit = permit;
                let id = loop {
                    if let Some(id) = *ready.borrow_and_update() { break id; }
                    tokio::select! {
                        _ = stream.ended() => return,
                        result = ready.changed() => if result.is_err() { let _ = stream.reset(mux::CODE_CANCEL); return; },
                    }
                };
                let Some(carrier) = inner.tracked_connection(id) else { let _ = stream.reset(mux::CODE_CANCEL); return; };
                let admitted = inner.cfg.roster.snapshot().ok().is_some_and(|roster| roster.admit(&carrier.peer_key(), inner.now_ms()).is_some());
                if !admitted { let _ = stream.reset(mux::CODE_CANCEL); return; }
                let network = Network(inner);
                let config = &network.0.rtc_config;
                let operation = async {
                    let signal = FramedStream::from_mux(stream);
                    let offer = crate::rtc_signal::receive(&signal, config).await.map_err(rtc_transport::Error::from)?;
                    let offer = rtc_transport::parse_offer(&offer, config)?;
                    let started = tokio::time::Instant::now();
                    let locals = local_addresses(config.max_interfaces)?;
                    let servers = network.rtc_servers(&locals, config.gather_wait).await?;
                    let mut gather_config = config.clone();
                    gather_config.gather_wait = config.gather_wait.saturating_sub(started.elapsed()).max(Duration::from_nanos(1));
                    let mapper = config.map_ports.then_some(&network.0.rtc_mapper);
                    let path = rtc_transport::answer_received(&signal, offer, &locals, &servers, mapper, &gather_config).await?;
                    network.accept_rtc_path(path, carrier.peer_key()).await?;
                    Ok::<(), Error>(())
                };
                tokio::select! {
                    _ = tokio::time::timeout(config.setup_timeout, operation) => {},
                    _ = network.wait_closed() => {},
                }
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_selection_bounds_and_filters_interfaces() {
        let addresses = [
            "fe80::1",
            "::1",
            "2001:db8::1",
            "169.254.1.1",
            "192.0.2.1",
            "192.0.2.1",
        ]
        .map(|address| address.parse().unwrap());
        assert_eq!(
            select_addresses(addresses.into_iter(), 3),
            ["[::1]:0", "[2001:db8::1]:0", "192.0.2.1:0"].map(|address| address.parse().unwrap())
        );
        assert_eq!(select_addresses(addresses.into_iter(), 2).len(), 2);
        assert!(select_addresses(["fe80::1".parse().unwrap()].into_iter(), 4).is_empty());
    }
}
