//! Application identifiers and their handshake binding.
use keywire::{
    connection::{self, HandshakeConfig},
    identity::{self, Keypair},
    mux,
    noise::{self, CredentialRoster, Pattern, PayloadError},
    path::FramedStream,
};
use std::time::Duration;

#[test]
fn application_identifier_boundaries_and_prologue_binding() {
    for app in ["a", "example.app", "my_app-2", "x"] {
        assert!(identity::valid_app(app), "{app:?}");
    }
    let max = "a".repeat(identity::MAX_LENGTH);
    let oversized = format!("{max}a");
    assert!(identity::valid_app(&max));
    for app in ["", "Upper", "a b", "a/1", "a\0", oversized.as_str(), "é"] {
        assert!(!identity::valid_app(app), "{app:?}");
        assert!(noise::prologue(Pattern::Ik, &[7; 32], app).is_err());
    }
    let first = noise::prologue(Pattern::Ik, &[7; 32], "one").unwrap();
    let second = noise::prologue(Pattern::Ik, &[7; 32], "two").unwrap();
    assert_ne!(first, second);
    let short = noise::prologue(Pattern::Ik, &[7; 32], "a").unwrap();
    let longer = noise::prologue(Pattern::Ik, &[7; 32], "ab").unwrap();
    assert_ne!(longer, [short.as_slice(), b"b"].concat());
}

struct Admitted([u8; 32]);
impl CredentialRoster for Admitted {
    fn admits(&self, key: &[u8; 32]) -> bool {
        *key == self.0
    }
    fn merge_credentials(&mut self, _: &[prost::bytes::Bytes]) -> Result<(), PayloadError> {
        Ok(())
    }
}

#[tokio::test]
async fn different_applications_cannot_complete_a_device_handshake() {
    let dial_key = Keypair::from_private([1; 32]);
    let accept_key = Keypair::from_private([2; 32]);
    let config = |app: &str, keypair| HandshakeConfig {
        app: app.into(),
        network: [7; 32],
        keypair,
        features: 0,
        timeout: Duration::from_secs(2),
        loopback: None,
    };
    let dial = config("one", dial_key.clone());
    let accept = config("two", accept_key.clone());
    let mut roster = Admitted(dial_key.public);
    let (left, right) = tokio::io::duplex(131_080);
    let (dialed, accepted) = tokio::join!(
        connection::dial(
            FramedStream::new(left),
            &dial,
            accept_key.public,
            &[],
            mux::Config::default()
        ),
        connection::accept(
            FramedStream::new(right),
            &accept,
            &mut roster,
            mux::Config::default()
        ),
    );
    assert!(dialed.is_err());
    assert!(accepted.is_err());
}
