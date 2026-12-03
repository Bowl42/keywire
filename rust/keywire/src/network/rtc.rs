//! Authenticated service-7 setup and indirect path upgrades.
use super::{Error, Network};
use crate::{connection::Conn, mux, path::FramedStream, rtc, rtc_transport};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};
use tokio::sync::watch;

#[derive(Debug)]
pub(super) struct Runtime {
    config: rtc::Config,
    slots: rtc::SetupLimiter,
    offers: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    offer_hook: std::sync::Mutex<Option<OfferHook>>,
}
#[cfg(test)]
type OfferFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Result<Conn, Error>> + Send>>;
#[cfg(test)]
struct OfferHook(Box<dyn Fn(Conn) -> OfferFuture + Send + Sync>);
#[cfg(test)]
impl std::fmt::Debug for OfferHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OfferHook")
    }
}
impl Runtime {
    pub(super) fn new(config: rtc::Config) -> Result<Self, Error> {
        let slots = rtc::SetupLimiter::new(&config).map_err(|_| Error::Configuration)?;
        let offers = Arc::new(tokio::sync::Semaphore::new(config.max_setups));
        Ok(Self {
            config,
            slots,
            offers,
            #[cfg(test)]
            offer_hook: std::sync::Mutex::new(None),
        })
    }
}
impl Default for Runtime {
    fn default() -> Self {
        let config = rtc::Config {
            port_mapper: Some(crate::rtc_portmap::Mapper::default()),
            ..rtc::Config::default()
        };
        // The built-in values are valid by construction.
        let slots = rtc::SetupLimiter::new(&config).unwrap_or_else(|_| unreachable!());
        let offers = Arc::new(tokio::sync::Semaphore::new(config.max_setups));
        Self {
            config,
            slots,
            offers,
            #[cfg(test)]
            offer_hook: std::sync::Mutex::new(None),
        }
    }
}
impl Network {
    /// Configure peer-to-peer setup before the first connection is established.
    pub fn configure_rtc(&self, config: rtc::Config) -> Result<(), Error> {
        let runtime = Arc::new(Runtime::new(config)?);
        let state = self.0.lock();
        if state.closed {
            return Err(Error::Closed);
        }
        if state.sync_setup_started {
            return Err(Error::Configuration);
        }
        *self.0.rtc.write().unwrap_or_else(|e| e.into_inner()) = runtime;
        Ok(())
    }
    pub(super) fn rtc_owner_upgrade_timing(&self) -> (std::time::Duration, std::time::Duration) {
        let runtime = self.0.rtc.read().unwrap_or_else(|e| e.into_inner());
        (
            runtime.config.owner_upgrade_first_delay,
            runtime.config.owner_upgrade_interval,
        )
    }
    pub(super) fn reset_rtc_mapper(&self) {
        let mapper = self
            .0
            .rtc
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .port_mapper
            .clone();
        if let Some(mapper) = mapper {
            mapper.reset_now();
        }
    }
    async fn rtc_options(&self, runtime: &Runtime) -> Result<(rtc::Config, SocketAddr), Error> {
        let mut config = runtime.config.clone();
        let local = match config.local_address {
            Some(ip) => ip,
            None => {
                let addresses = local_ips(config.max_local_candidates)?;
                let local = addresses[0];
                for ip in addresses.into_iter().skip(1) {
                    if config.local_candidates.len() + 1 >= config.max_local_candidates {
                        break;
                    }
                    if !config.local_candidates.contains(&ip) {
                        config.local_candidates.push(ip);
                    }
                }
                local
            }
        };
        let names = self.stun_addresses().map_err(|_| Error::Configuration)?;
        for name in names {
            if !config.stun_hostnames.contains(&name) {
                if config.stun_hostnames.len() == config.max_stun_hostnames {
                    return Err(Error::Configuration);
                }
                config.stun_hostnames.push(name);
            }
        }
        Ok((config, SocketAddr::new(local, 0)))
    }
    pub(super) fn install_rtc_service(
        &self,
        session: &mux::Session,
        ready: watch::Sender<Option<u64>>,
    ) -> Result<(), mux::SessionError> {
        let weak = Arc::downgrade(&self.0);
        let connection = rtc::ConnectionLimiter::new();
        session.register_service(rtc::SERVICE, move |mut stream| {
            let Some(inner) = weak.upgrade() else { let _ = stream.reset(mux::CODE_CANCEL); return; };
            let runtime = inner.rtc.read().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(permit) = runtime.slots.try_start(&connection) else { let _ = stream.reset(mux::CODE_CANCEL); return; };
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
                let remote = carrier.peer_key();
                if !inner.cfg.roster.snapshot().ok().is_some_and(|r| r.admit(&remote, inner.now_ms()).is_some()) {
                    let _ = stream.reset(mux::CODE_CANCEL); return;
                }
                let network = Network(inner);
                let timeout = runtime.config.setup_timeout;
                let work = async {
                    let (config, local) = network.rtc_options(&runtime).await?;
                    let signal = FramedStream::from_mux(stream);
                    let path = rtc_transport::answer(&signal, local, &config).await?;
                    network.accept_rtc_path(path, remote).await.map(|_| ())
                };
                tokio::select! { _ = tokio::time::timeout(timeout, work) => {}, _ = network.wait_closed() => {} }
            });
        })
    }
    /// Offer a direct WebRTC path over an authenticated device connection.
    pub async fn upgrade_rtc(&self, carrier: &Conn) -> Result<Conn, Error> {
        let Some((owner, id)) = carrier.network_context() else {
            return Err(Error::Configuration);
        };
        if !owner
            .upgrade()
            .is_some_and(|inner| Arc::ptr_eq(&inner, &self.0))
            || self.0.tracked_connection(id).is_none()
        {
            return Err(Error::Closed);
        }
        let remote = carrier.peer_key();
        if self
            .0
            .cfg
            .roster
            .snapshot()?
            .admit(&remote, self.0.now_ms())
            .is_none()
        {
            return Err(Error::NotAdmitted);
        }
        let runtime = self.0.rtc.read().unwrap_or_else(|e| e.into_inner()).clone();
        let work = async {
            let (config, local) = self.rtc_options(&runtime).await?;
            let stream = carrier.session().open_service_stream(rtc::SERVICE).await?;
            let signal = FramedStream::from_mux(stream);
            let path = rtc_transport::offer(&signal, local, &config).await?;
            self.dial_path(path, remote).await
        };
        tokio::select! {
            result = tokio::time::timeout(runtime.config.setup_timeout, work) => result.map_err(|_| Error::Timeout)?,
            _ = self.wait_closed() => Err(Error::Closed),
        }
    }
    pub(super) fn owner_rtc_candidate(
        &self,
        key: crate::identity::Key,
    ) -> Option<super::race::Candidate<Conn>> {
        let carrier = self.primary(key).ok().flatten()?;
        if !carrier.forwarded() || !self.offers_rtc(key).ok()? {
            return None;
        }
        let network = self.clone();
        Some(super::race::Candidate {
            indirect: false,
            dial: Box::new(move |mut cancelled| {
                Box::pin(async move {
                    tokio::select! {
                        biased;
                        result = network.upgrade_rtc(&carrier) => result,
                        _ = cancelled.changed() => Err(Error::Closed),
                    }
                })
            }),
        })
    }
    async fn member_rtc_offer(&self, carrier: &Conn, runtime: &Runtime) -> Result<Conn, Error> {
        #[cfg(not(test))]
        let _ = runtime;
        #[cfg(test)]
        {
            let offer = runtime
                .offer_hook
                .lock()
                .unwrap()
                .as_ref()
                .map(|hook| (hook.0)(carrier.clone()));
            if let Some(offer) = offer {
                return offer.await;
            }
        }
        self.upgrade_rtc(carrier).await
    }
    pub(super) fn maybe_upgrade_rtc(&self, carrier: &Conn) {
        if self.0.cfg.passive
            || !carrier
                .peer()
                .is_some_and(|peer| peer.role == super::Role::Member)
            || !carrier.forwarded()
            || !self.offers_rtc(carrier.peer_key()).unwrap_or(false)
        {
            return;
        }
        let network = self.clone();
        let carrier = carrier.clone();
        let work: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
            Box::pin(async move {
                let runtime = network
                    .0
                    .rtc
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let mut wait = runtime.config.upgrade_first_delay;
                let mut retry = runtime.config.upgrade_retry_min;
                loop {
                    let jitter = 0.8 + 0.4 * super::jitter_random();
                    let delay = std::time::Duration::try_from_secs_f64(wait.as_secs_f64() * jitter)
                        .unwrap_or(wait);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {},
                        _ = carrier.closed() => return,
                        _ = network.wait_closed() => return,
                    }
                    let Some(primary) = network.primary(carrier.peer_key()).ok().flatten() else {
                        return;
                    };
                    if !primary.forwarded() {
                        return;
                    }
                    wait = retry;
                    if primary.network_context().map(|(_, id)| id)
                        != carrier.network_context().map(|(_, id)| id)
                    {
                        continue;
                    }
                    let runtime = network
                        .0
                        .rtc
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    let Ok(_permit) = runtime.offers.clone().try_acquire_owned() else {
                        continue;
                    };
                    if network.member_rtc_offer(&carrier, &runtime).await.is_ok() {
                        return;
                    }
                    retry = retry
                        .checked_mul(2)
                        .unwrap_or(runtime.config.upgrade_retry_max)
                        .min(runtime.config.upgrade_retry_max);
                }
            });
        tokio::spawn(work);
    }
}

#[cfg(test)]
#[path = "rtc_tests.rs"]
mod tests;
fn local_ips(max: usize) -> Result<Vec<IpAddr>, Error> {
    let interfaces = if_addrs::get_if_addrs()?;
    let usable = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => {
            !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast()
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unicast_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        }
    };
    let mut addresses = Vec::with_capacity(max);
    for ipv4 in [true, false] {
        for ip in interfaces.iter().map(|interface| interface.ip()) {
            if addresses.len() == max {
                break;
            }
            if ip.is_ipv4() == ipv4 && usable(ip) && !addresses.contains(&ip) {
                addresses.push(ip);
            }
        }
    }
    if addresses.is_empty() {
        addresses.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    Ok(addresses)
}
