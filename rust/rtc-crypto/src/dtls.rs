//! DTLS implementation using dimpl with RustCrypto backend.

use std::sync::Arc;
use std::time::Instant;

use str0m_proto::crypto::CryptoError;
use str0m_proto::crypto::DtlsVersion;
use str0m_proto::crypto::dtls::ProtocolVersion;
use str0m_proto::crypto::dtls::{DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider};

// ============================================================================
// DTLS Provider Implementation
// ============================================================================

#[derive(Debug)]
pub(super) struct RustCryptoDtlsProvider;

impl DtlsProvider for RustCryptoDtlsProvider {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        generate_certificate()
    }

    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        dtls_version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, CryptoError> {
        let dimpl_cert = dimpl::DtlsCertificate {
            certificate: cert.certificate.clone(),
            private_key: cert.private_key.clone(),
        };

        // Create a default dimpl Config with RustCrypto crypto provider
        // ICE verifies return routability before DTLS, making server cookies redundant.
        let mut builder = dimpl::Config::builder().use_server_cookie(false);
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        if self.is_test() {
            // We need the DTLS impl to be deterministic for the BWE tests.
            builder = builder.dangerously_set_rng_seed(42);
        }

        let config = builder
            .build()
            .map_err(|e| CryptoError::Other(format!("dimpl config creation failed: {}", e)))?;

        let config = Arc::new(config);
        let dtls = match dtls_version {
            DtlsVersion::Dtls12 => dimpl::Dtls::new_12(config, dimpl_cert, now),
            DtlsVersion::Dtls13 => dimpl::Dtls::new_13(config, dimpl_cert, now),
            DtlsVersion::Auto => dimpl::Dtls::new_auto(config, dimpl_cert, now),
            _ => {
                return Err(CryptoError::Other(format!(
                    "Unsupported DTLS version: {dtls_version}"
                )));
            }
        };

        Ok(Box::new(RustCryptoDtlsInstance { dtls }))
    }
}

// ============================================================================
// DTLS Instance Wrapper
// ============================================================================

struct RustCryptoDtlsInstance {
    dtls: dimpl::Dtls,
}

impl std::fmt::Debug for RustCryptoDtlsInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustCryptoDtlsInstance").finish()
    }
}

impl DtlsInstance for RustCryptoDtlsInstance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }

    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }

    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        self.dtls.poll_output(buf)
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }

    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }

    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }

    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }

    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }

    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

// Generate an ephemeral P-256 identity without a native crypto backend.
fn generate_certificate() -> Option<DtlsCert> {
    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use x509_cert::builder::{Builder, CertificateBuilder, profile};
    use x509_cert::der::Encode;
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfo;
    use x509_cert::time::Validity;

    let key = (0..16).find_map(|_| {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *bytes).ok()?;
        SigningKey::from_slice(&*bytes).ok()
    })?;
    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).ok()?;
    serial[0] &= 0x7f;
    serial[15] |= 1;
    let serial = SerialNumber::new(&serial).ok()?;
    let validity = Validity::from_now(std::time::Duration::from_secs(86400)).ok()?;
    let subject: Name = "CN=keywire,O=keywire,C=US".parse().ok()?;
    // DTLS signs its handshake with this key; the certificate must permit it.
    let profile = profile::cabf::Root::new(true, subject).ok()?;
    let public = key.verifying_key().to_public_key_der().ok()?;
    let public = SubjectPublicKeyInfo::try_from(public.as_bytes()).ok()?;
    let builder = CertificateBuilder::new(profile, serial, validity, public).ok()?;
    let certificate = builder.build::<_, DerSignature>(&key).ok()?.to_der().ok()?;
    let private_key = key.to_pkcs8_der().ok()?.as_bytes().to_vec();
    Some(DtlsCert {
        certificate,
        private_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{DerSignature, SigningKey, signature::Verifier};
    use p256::pkcs8::DecodePrivateKey;
    use x509_cert::der::{Decode, Encode};

    #[test]
    fn generated_certificate_is_unique_and_signed_by_its_key() {
        let one = generate_certificate().expect("certificate generation");
        let two = generate_certificate().expect("certificate generation");
        assert_ne!(one.certificate, two.certificate);
        let certificate = x509_cert::Certificate::from_der(&one.certificate).unwrap();
        let key = SigningKey::from_pkcs8_der(&one.private_key).unwrap();
        let (_, usage) = certificate
            .tbs_certificate()
            .get_extension::<x509_cert::ext::pkix::KeyUsage>()
            .unwrap()
            .unwrap();
        assert!(usage.digital_signature());
        let signed = certificate.tbs_certificate().to_der().unwrap();
        let signature =
            DerSignature::from_bytes(certificate.signature().as_bytes().unwrap()).unwrap();
        key.verifying_key().verify(&signed, &signature).unwrap();
        assert_eq!(
            certificate.tbs_certificate().issuer(),
            certificate.tbs_certificate().subject()
        );
    }
}
