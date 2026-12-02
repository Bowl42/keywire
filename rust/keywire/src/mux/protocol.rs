//! Stream identifiers and the service prefix.

use super::MAX_VARINT;

/// A stream identifier violates the opening order or cannot be allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StreamIdError {
    /// The peer opened an identifier of the wrong parity or out of order.
    #[error("mux: invalid peer stream identifier")]
    InvalidPeerId,
    /// No further local stream identifier is representable on the wire.
    #[error("mux: stream identifiers exhausted")]
    Exhausted,
    /// The peer sent OPEN after GOAWAY.
    #[error("mux: open after goaway")]
    PeerGoingAway,
    /// The local side has stopped opening streams.
    #[error("mux: session going away")]
    GoingAway,
    /// The peer sent GOAWAY more than once.
    #[error("mux: duplicate goaway")]
    DuplicateGoAway,
}

/// Tracks both sides' stream identifier sequences and GOAWAY state.
#[derive(Debug, Clone)]
pub struct StreamIds {
    next: u64,
    last_peer: u64,
    going_away: bool,
    peer_going_away: bool,
}

impl StreamIds {
    /// Construct identifier state for the handshake dialer or responder.
    pub fn new(dialer: bool) -> Self {
        Self {
            next: if dialer { 1 } else { 2 },
            last_peer: 0,
            going_away: false,
            peer_going_away: false,
        }
    }

    /// Allocate the next local identifier.
    pub fn open(&mut self) -> Result<u64, StreamIdError> {
        if self.going_away {
            return Err(StreamIdError::GoingAway);
        }
        if self.next > MAX_VARINT {
            return Err(StreamIdError::Exhausted);
        }
        let id = self.next;
        self.next += 2;
        Ok(id)
    }

    /// Validate and record an incoming OPEN, including one later refused.
    pub fn receive_open(&mut self, id: u64) -> Result<(), StreamIdError> {
        if self.peer_going_away {
            return Err(StreamIdError::PeerGoingAway);
        }
        if id == 0 || id > MAX_VARINT || id % 2 == self.next % 2 || id <= self.last_peer {
            return Err(StreamIdError::InvalidPeerId);
        }
        self.last_peer = id;
        Ok(())
    }

    /// Report whether an identifier is from a sequence already passed.
    ///
    /// Like the Go implementation, this includes identifiers skipped by a peer.
    pub fn was_used(&self, id: u64) -> bool {
        if id == 0 || id > MAX_VARINT {
            return false;
        }
        if id % 2 == self.next % 2 {
            id < self.next
        } else {
            id <= self.last_peer
        }
    }

    /// Stop allocating local stream identifiers.
    pub fn go_away(&mut self) {
        self.going_away = true;
    }

    /// Record a peer GOAWAY and stop allocating local identifiers.
    pub fn receive_go_away(&mut self) -> Result<(), StreamIdError> {
        if self.peer_going_away {
            return Err(StreamIdError::DuplicateGoAway);
        }
        self.peer_going_away = true;
        self.going_away = true;
        Ok(())
    }

    /// Whether local stream creation has stopped.
    pub fn going_away(&self) -> bool {
        self.going_away
    }
}

/// An invalid or incomplete service prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrefixError {
    /// The peer supplied an unknown stream encoding.
    #[error("mux: unknown stream encoding")]
    UnknownEncoding,
    /// The stream closed before the service prefix was complete.
    #[error("mux: incomplete service prefix")]
    Incomplete,
    /// The prefix was already completed.
    #[error("mux: service prefix already complete")]
    AlreadyComplete,
}

/// Incrementally reads the service and optional encoding bytes of a stream.
#[derive(Debug, Clone)]
pub struct ServicePrefix {
    encodings: bool,
    service: Option<u8>,
    complete: bool,
}

impl ServicePrefix {
    /// Create a parser with or without the negotiated stream encodings feature.
    pub fn new(encodings: bool) -> Self {
        Self {
            encodings,
            service: None,
            complete: false,
        }
    }

    /// Consume prefix bytes, returning the number consumed and, when complete,
    /// the service and encoding. Any remaining input belongs to the stream.
    pub fn push(&mut self, input: &[u8]) -> Result<(usize, Option<(u8, u8)>), PrefixError> {
        if self.complete {
            return Err(PrefixError::AlreadyComplete);
        }
        let mut consumed = 0;
        if self.service.is_none() {
            if input.is_empty() {
                return Ok((0, None));
            }
            self.service = Some(input[0]);
            consumed = 1;
        }
        let service = self.service.ok_or(PrefixError::Incomplete)?;
        let encoding = if self.encodings && (service == 0 || service >= 16) {
            if consumed == input.len() {
                return Ok((consumed, None));
            }
            let encoding = input[consumed];
            if encoding > 1 {
                return Err(PrefixError::UnknownEncoding);
            }
            consumed += 1;
            encoding
        } else {
            0
        };
        self.complete = true;
        Ok((consumed, Some((service, encoding))))
    }

    /// Check that the prefix completed before the peer closed its direction.
    pub fn finish(&self) -> Result<(), PrefixError> {
        if self.complete {
            Ok(())
        } else {
            Err(PrefixError::Incomplete)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_VARINT, StreamIdError, StreamIds};

    #[test]
    fn local_identifiers_stop_at_wire_limit() {
        let mut ids = StreamIds::new(true);
        ids.next = MAX_VARINT;
        assert_eq!(ids.open(), Ok(MAX_VARINT));
        assert_eq!(ids.open(), Err(StreamIdError::Exhausted));
    }
}
