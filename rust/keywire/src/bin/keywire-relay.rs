//! Standalone relay HTTP and STUN host.

use keywire::{
    identity::{Keypair, NetworkId},
    relay::{
        discovery::{Config as DiscoveryConfig, Directory},
        http,
        server::{self, Relay},
    },
    stun, urls,
};
use serde::{Deserialize, Serialize};
use std::{
    error::Error,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};
use tokio::net::{TcpListener, UdpSocket};

const MAX_NETWORKS: usize = 4096;

#[derive(Debug)]
struct Options {
    listen: String,
    stun: String,
    key_file: String,
    networks: Vec<NetworkId>,
    tls_cert: String,
    tls_key: String,
    discovery: Option<DiscoveryConfig>,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            listen: ":8443".into(),
            stun: ":3478".into(),
            key_file: String::new(),
            networks: Vec::new(),
            tls_cert: String::new(),
            tls_key: String::new(),
            discovery: None,
        }
    }
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
fn options(args: impl IntoIterator<Item = String>) -> Result<Options, io::Error> {
    let mut result = Options::default();
    let mut args = args.into_iter();
    let mut discovery = false;
    let mut discovery_option = false;
    let mut discovery_config = DiscoveryConfig::default();
    while let Some(arg) = args.next() {
        let Some(flag) = arg.strip_prefix('-') else {
            return Err(invalid("relay takes no positional arguments"));
        };
        let flag = flag.strip_prefix('-').unwrap_or(flag);
        if flag == "help" || flag == "h" {
            return Err(invalid(
                "usage: keywire-relay [-listen address] [-stun address] [-key-file path] [-network hex]",
            ));
        }
        let (name, inline) = flag
            .split_once('=')
            .map_or((flag, None), |(n, v)| (n, Some(v.to_owned())));
        if name == "discovery" {
            discovery = match inline.as_deref() {
                None | Some("true") => true,
                Some("false") => false,
                _ => return Err(invalid("invalid discovery flag")),
            };
            continue;
        }
        let value = match inline {
            Some(v) => v,
            None => args.next().ok_or_else(|| invalid("missing flag value"))?,
        };
        match name {
            "listen" => result.listen = value,
            "stun" => result.stun = value,
            "key-file" => result.key_file = value,
            "tls-cert" => result.tls_cert = value,
            "tls-key" => result.tls_key = value,
            "network" => {
                let network: NetworkId = if value.len() == 64 {
                    urls::relay_url_network(&value)
                } else {
                    None
                }
                .ok_or_else(|| invalid("network must be a 32-byte id in lowercase hex"))?;
                if result.networks.contains(&network) {
                    return Err(invalid("network given twice"));
                }
                if result.networks.len() >= MAX_NETWORKS {
                    return Err(invalid("too many networks"));
                }
                result.networks.push(network);
            }
            "page" => {
                discovery_option |= !value.is_empty();
                discovery_config.page = value;
            }
            "origin" => {
                discovery_option = true;
                if discovery_config.origins.len() >= 16 {
                    return Err(invalid("too many origins"));
                }
                discovery_config.origins.push(value);
            }
            "client-ip-header" => {
                discovery_option |= !value.is_empty();
                discovery_config.client_ip_header =
                    if value.is_empty() { None } else { Some(value) };
            }
            "trusted-proxy" => {
                discovery_option = true;
                if discovery_config.trusted_proxies.len() >= 64 {
                    return Err(invalid("too many trusted proxies"));
                }
                let net = value
                    .parse::<ipnet::IpNet>()
                    .or_else(|_| value.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                    .map_err(|_| invalid("invalid trusted proxy"))?;
                discovery_config.trusted_proxies.push(net);
            }
            "same-network" => {
                discovery_option |= value != "address";
                discovery_config.same_network = match value.as_str() {
                    "address" => keywire::discovery::SameNetwork::SameAddress,
                    "address-or-ipv6-64" => {
                        keywire::discovery::SameNetwork::SameAddressOrIpv6Prefix64
                    }
                    "private" => keywire::discovery::SameNetwork::PrivateNetworks,
                    _ => return Err(invalid("unknown same-network rule")),
                };
            }
            _ => return Err(invalid("unknown relay flag")),
        }
    }
    if result.tls_cert.is_empty() != result.tls_key.is_empty() {
        return Err(invalid("TLS certificate and key must be set together"));
    }
    if !discovery && discovery_option {
        return Err(invalid("discovery options need -discovery"));
    }
    if discovery {
        Directory::new(discovery_config.clone())
            .map_err(|_| invalid("invalid discovery configuration"))?;
        result.discovery = Some(discovery_config);
    }
    Ok(result)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredKey {
    #[serde(rename = "Private")]
    private: [u8; 32],
    #[serde(rename = "Public")]
    public: [u8; 32],
}
fn stored_key(key: &Keypair) -> StoredKey {
    StoredKey {
        private: *key.private(),
        public: key.public(),
    }
}
fn relay_key(path: &Path) -> Result<Keypair, Box<dyn Error>> {
    match fs::File::open(path) {
        Ok(file) => {
            let mut data = Vec::new();
            file.take(4097).read_to_end(&mut data)?;
            if data.len() > 4096 {
                return Err(invalid("relay key file is too large").into());
            }
            let stored: StoredKey = serde_json::from_slice(&data)?;
            if serde_json::to_vec(&stored)? != data
                || stored.private == [0; 32] && stored.public == [0; 32]
            {
                return Err(invalid("invalid relay key file").into());
            }
            let key = Keypair::from_private(stored.private);
            if key.public() != stored.public {
                return Err(invalid("invalid relay keypair").into());
            }
            Ok(key)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = Keypair::generate()?;
            let data = serde_json::to_vec(&stored_key(&key))?;
            let mut open = OpenOptions::new();
            open.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open.mode(0o600);
            }
            let mut file = open.open(path)?;
            file.write_all(&data)?;
            Ok(key)
        }
        Err(error) => Err(error.into()),
    }
}

fn bounded_file(path: &str) -> io::Result<Vec<u8>> {
    const LIMIT: u64 = 1024 * 1024;
    let mut data = Vec::new();
    fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > LIMIT {
        return Err(invalid("TLS file is too large"));
    }
    Ok(data)
}
fn tls_acceptor(cert: &str, key: &str) -> Result<tokio_rustls::TlsAcceptor, Box<dyn Error>> {
    let cert_data = bounded_file(cert)?;
    let key_data = zeroize::Zeroizing::new(bounded_file(key)?);
    let certs = rustls_pemfile::certs(&mut cert_data.as_slice()).collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut key_data.as_slice())?
        .ok_or_else(|| invalid("TLS private key missing"))?;
    let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}

fn bind_address(s: &str) -> String {
    if s.starts_with(':') {
        format!("0.0.0.0{s}")
    } else {
        s.to_owned()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("keywire-relay: {error}");
        std::process::exit(1);
    }
}
async fn run() -> Result<(), Box<dyn Error>> {
    let opts = options(std::env::args().skip(1))?;
    let key = if opts.key_file.is_empty() {
        Keypair::generate()?
    } else {
        relay_key(Path::new(&opts.key_file))?
    };
    let discovery = opts
        .discovery
        .map(Directory::new)
        .transpose()?
        .map(std::sync::Arc::new);
    let mut config = server::Config::new(key);
    config.service = discovery
        .as_ref()
        .map(|d| d.clone() as std::sync::Arc<dyn server::Service>);
    let relay = Relay::new(config)?;
    let host = http::Host::new(
        relay.clone(),
        http::Config {
            networks: opts.networks,
            discovery,
            ..Default::default()
        },
    )?;
    let tls = if opts.tls_cert.is_empty() {
        None
    } else {
        Some(tls_acceptor(&opts.tls_cert, &opts.tls_key)?)
    };
    let listener = TcpListener::bind(bind_address(&opts.listen)).await?;
    let stun_socket = if opts.stun.is_empty() {
        None
    } else {
        Some(UdpSocket::bind(bind_address(&opts.stun)).await?)
    };
    let http = async {
        match tls {
            Some(acceptor) => host.serve_tls(listener, acceptor).await,
            None => host.serve(listener).await,
        }
    };
    tokio::pin!(http);
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let stop = async {
        #[cfg(unix)]
        {
            tokio::select! { result = tokio::signal::ctrl_c() => result, _ = terminate.recv() => Ok(()) }
        }
        #[cfg(not(unix))]
        {
            tokio::signal::ctrl_c().await
        }
    };
    tokio::pin!(stop);
    let stun_server = async {
        match stun_socket {
            Some(socket) => stun::serve(&socket, stun::DEFAULT_RATE)
                .await
                .map_err(io::Error::other),
            None => std::future::pending().await,
        }
    };
    tokio::pin!(stun_server);
    tokio::select! {
        result = &mut http => { relay.close(); return result.map_err(io::Error::other).map_err(Into::into); },
        result = &mut stun_server => result?,
        result = &mut stop => result?,
    }
    relay.close();
    let _ = tokio::time::timeout(Duration::from_secs(5), &mut http).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_validate_networks_and_unsupported_options() {
        assert!(options(["-network".into(), "AB".repeat(32)]).is_err());
        assert!(
            options([
                "-network".into(),
                "ab".repeat(32),
                "-network".into(),
                "ab".repeat(32)
            ])
            .is_err()
        );
        assert!(options(["-tls-cert".into(), "cert".into()]).is_err());
        assert!(options(["-discovery".into()]).is_ok());
        assert!(
            options([
                "-discovery".into(),
                "-page".into(),
                "ws://example.test".into()
            ])
            .is_err()
        );
        assert!(options(["-discovery".into(), "-origin".into(), "*".into()]).is_err());
        assert!(
            options([
                "-discovery".into(),
                "-client-ip-header".into(),
                "x-client".into()
            ])
            .is_err()
        );
        assert!(
            options([
                "-discovery".into(),
                "-same-network".into(),
                "unknown".into()
            ])
            .is_err()
        );
        assert!(
            options([
                "-discovery".into(),
                "-trusted-proxy".into(),
                "invalid".into()
            ])
            .is_err()
        );
        assert!(options(["-page".into(), "https://example.test".into()]).is_err());
        let opts = options(["-network".into(), "ab".repeat(32), "-stun=".into()]).unwrap();
        assert_eq!(opts.networks.len(), 1);
        assert!(opts.stun.is_empty());
    }
    #[test]
    fn key_file_round_trip_and_noncanonical_refusal() {
        let path = std::env::temp_dir().join(format!(
            "keywire-relay-key-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let a = relay_key(&path).unwrap();
        let b = relay_key(&path).unwrap();
        assert_eq!(a.public(), b.public());
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(b'\n');
        fs::write(&path, bytes).unwrap();
        assert!(relay_key(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
