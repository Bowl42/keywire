//! Feature and stream encoding selection.

/// The handshake feature bit that enables stream encoding bytes.
pub const FEATURE_STREAM_ENCODING: u64 = 1;

/// Compression policy for locally sent stream data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Mode {
    /// Compress except on an end-to-end loopback connection.
    #[default]
    Auto,
    /// Never compress locally sent data.
    Off,
    /// Compress even on an end-to-end loopback connection.
    Force,
}
impl Mode {
    /// Reports whether this policy compresses on the connection.
    pub fn compresses(self, loopback: bool) -> bool {
        match self {
            Self::Auto => !loopback,
            Self::Off => false,
            Self::Force => true,
        }
    }
}

/// An application or extension stream's encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Encoding {
    /// The bytes are transmitted without block framing.
    Plain = 0,
    /// The bytes are transmitted as deflate stream blocks.
    Deflate = 1,
}

/// An unrecognized stream encoding byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("unknown stream encoding {0}")]
pub struct InvalidEncoding(pub u8);
impl TryFrom<u8> for Encoding {
    type Error = InvalidEncoding;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Plain),
            1 => Ok(Self::Deflate),
            _ => Err(InvalidEncoding(value)),
        }
    }
}

/// Computes the features supported by both handshake participants.
pub fn negotiated(local: u64, remote: u64) -> u64 {
    local & remote
}

/// Reports whether a service carries an encoding byte on this connection.
pub fn has_encoding_byte(features: u64, service: u8) -> bool {
    features & FEATURE_STREAM_ENCODING != 0 && (service == 0 || service >= 16)
}

/// Chooses the encoding byte when opening a stream, if the service has one.
pub fn choose_encoding(
    features: u64,
    service: u8,
    requested: bool,
    mode: Mode,
    loopback: bool,
) -> Option<Encoding> {
    has_encoding_byte(features, service).then_some(if requested && mode.compresses(loopback) {
        Encoding::Deflate
    } else {
        Encoding::Plain
    })
}

/// Selects the features a responder may state in its handshake reply.
/// A dialer stating no features may be an older implementation that
/// requires the reply payload to retain its pre-feature form.
pub fn responder_features(local: u64, dialer: u64) -> u64 {
    if dialer == 0 { 0 } else { local }
}

/// A responder stated features when the dialer did not.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("handshake reply states unsolicited features")]
pub struct UnsolicitedFeatures;

/// Validates a reply's features and returns the negotiated feature set.
pub fn accept_reply_features(local: u64, remote: u64) -> Result<u64, UnsolicitedFeatures> {
    if local == 0 && remote != 0 {
        Err(UnsolicitedFeatures)
    } else {
        Ok(negotiated(local, remote))
    }
}

/// An IK responder sent a payload to a dialer that stated no features.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("unexpected IK handshake reply payload")]
pub struct UnexpectedIkPayload;

/// Checks the IK reply's pre-feature empty-payload rule before decoding it.
/// When `local` is zero, even a nonempty payload stating zero features is
/// refused. An empty payload is allowed for either kind of dialer.
pub fn validate_ik_reply_payload(local: u64, payload: &[u8]) -> Result<(), UnexpectedIkPayload> {
    if local == 0 && !payload.is_empty() {
        Err(UnexpectedIkPayload)
    } else {
        Ok(())
    }
}
