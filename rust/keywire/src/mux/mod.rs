//! Multiplexing frame encoding and decoding.

use std::{future::Future, io};

mod window;
pub use window::{ReceiveWindow, SendWindow, WindowError};
mod protocol;
pub use protocol::{PrefixError, ServicePrefix, StreamIdError, StreamIds};
mod runtime;
pub use runtime::{
    Config, ExtensionAdmission, ExtensionTable, PreparedSession, ReservationError, ResetError,
    Session, SessionError, Stream,
};

/// Largest plaintext record carried by the transport.
pub const MAX_RECORD: usize = 65_519;
/// Largest integer representable in a mux frame.
pub const MAX_VARINT: u64 = (1 << 53) - 1;
/// Initial per-stream flow-control window.
pub const STREAM_WINDOW: u64 = 1 << 20;
/// Initial connection flow-control window.
pub const CONN_WINDOW: u64 = 4 << 20;
/// Maximum per-stream flow-control window.
pub const MAX_STREAM_WINDOW: u64 = 16 << 20;
/// Maximum connection flow-control window.
pub const MAX_CONN_WINDOW: u64 = 64 << 20;
/// Reset code for cancellation.
pub const CODE_CANCEL: u64 = 0;
/// Reset code for a refused stream.
pub const CODE_REFUSED: u64 = 1;
/// Number of core service identifiers; later service numbers are extensions.
pub const CORE_SERVICES: u8 = 16;
/// Stream data has no compression encoding.
pub const ENCODING_NONE: u8 = 0;
/// Stream data uses the deflate block encoding supplied by the compression layer.
pub const ENCODING_DEFLATE: u8 = 1;

/// An ordered, reliable channel of complete plaintext records.
///
/// A session may call `send_record` and `receive_record` concurrently, but
/// calls in each direction are serialized. Closing must wake both operations.
/// The implementation must reject a record larger than the supplied buffer
/// before allocating or reading its body.
pub trait RecordTransport: Send + Sync {
    /// Send exactly one record. The implementation must not retain `record`.
    fn send_record(&self, record: &[u8]) -> impl Future<Output = io::Result<()>> + Send;

    /// Receive one record into `buffer`, returning the number of bytes read.
    fn receive_record(&self, buffer: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Close the channel and interrupt pending reads and writes.
    fn close(&self) -> impl Future<Output = io::Result<()>> + Send;
}

/// A malformed or unrepresentable frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("mux: malformed frame")]
pub struct FrameError;

/// A mux frame; payloads borrow their containing record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame<'a> {
    /// Stream data.
    Data {
        /// Stream identifier.
        stream: u64,
        /// Bytes carried by the frame.
        data: &'a [u8],
    },
    /// Open a stream.
    Open {
        /// Stream identifier.
        stream: u64,
    },
    /// Grant flow-control credit.
    Window {
        /// Stream identifier, or zero for the connection.
        stream: u64,
        /// Amount of credit granted.
        increment: u64,
    },
    /// Close a stream's sending direction.
    Close {
        /// Stream identifier.
        stream: u64,
    },
    /// Reset a stream.
    Reset {
        /// Stream identifier.
        stream: u64,
        /// Application or protocol reset code.
        code: u64,
    },
    /// Request a pong.
    Ping([u8; 8]),
    /// Reply to a ping.
    Pong([u8; 8]),
    /// Stop opening streams.
    GoAway,
}

fn read_varint(input: &[u8]) -> Result<(u64, usize), FrameError> {
    let mut value = 0u64;
    for (i, &byte) in input.iter().take(8).enumerate() {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            if (i > 0 && byte == 0) || value > MAX_VARINT {
                return Err(FrameError);
            }
            return Ok((value, i + 1));
        }
    }
    Err(FrameError)
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decode the first frame and return the unused portion of the record.
pub fn decode_frame(input: &[u8]) -> Result<(Frame<'_>, &[u8]), FrameError> {
    let (&kind, rest) = input.split_first().ok_or(FrameError)?;
    let (stream, n) = read_varint(rest)?;
    let body = &rest[n..];
    let (frame, used) = match kind {
        0 if stream != 0 => {
            let (len, prefix) = read_varint(body)?;
            let len = usize::try_from(len).map_err(|_| FrameError)?;
            let end = prefix
                .checked_add(len)
                .filter(|&end| end <= body.len())
                .ok_or(FrameError)?;
            (
                Frame::Data {
                    stream,
                    data: &body[prefix..end],
                },
                end,
            )
        }
        1 if stream != 0 => (Frame::Open { stream }, 0),
        2 => {
            let (increment, used) = read_varint(body)?;
            if increment == 0 {
                return Err(FrameError);
            }
            (Frame::Window { stream, increment }, used)
        }
        3 if stream != 0 => (Frame::Close { stream }, 0),
        4 if stream != 0 => {
            let (code, used) = read_varint(body)?;
            (Frame::Reset { stream, code }, used)
        }
        5 | 6 if stream == 0 && body.len() >= 8 => {
            let mut opaque = [0; 8];
            opaque.copy_from_slice(&body[..8]);
            (
                if kind == 5 {
                    Frame::Ping(opaque)
                } else {
                    Frame::Pong(opaque)
                },
                8,
            )
        }
        7 if stream == 0 => (Frame::GoAway, 0),
        _ => return Err(FrameError),
    };
    Ok((frame, &body[used..]))
}

/// Frames in one nonempty, bounded record. Parsing stops at the first error.
#[derive(Debug)]
pub struct RecordFrames<'a> {
    remaining: &'a [u8],
}

impl<'a> RecordFrames<'a> {
    /// Check the record bounds before iterating over its frames.
    pub fn new(record: &'a [u8]) -> Result<Self, FrameError> {
        if record.is_empty() || record.len() > MAX_RECORD {
            return Err(FrameError);
        }
        Ok(Self { remaining: record })
    }
}

impl<'a> Iterator for RecordFrames<'a> {
    type Item = Result<Frame<'a>, FrameError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match decode_frame(self.remaining) {
            Ok((frame, remaining)) => {
                self.remaining = remaining;
                Some(Ok(frame))
            }
            Err(err) => {
                self.remaining = &[];
                Some(Err(err))
            }
        }
    }
}

/// Encode a frame, refusing invalid values and frames larger than a record.
pub fn encode_frame(frame: &Frame<'_>) -> Result<Vec<u8>, FrameError> {
    let (kind, stream, number, payload) = match frame {
        Frame::Data { stream, data } => (0, *stream, Some(data.len() as u64), *data),
        Frame::Open { stream } => (1, *stream, None, &[][..]),
        Frame::Window { stream, increment } => (2, *stream, Some(*increment), &[][..]),
        Frame::Close { stream } => (3, *stream, None, &[][..]),
        Frame::Reset { stream, code } => (4, *stream, Some(*code), &[][..]),
        Frame::Ping(data) => (5, 0, None, &data[..]),
        Frame::Pong(data) => (6, 0, None, &data[..]),
        Frame::GoAway => (7, 0, None, &[][..]),
    };
    if stream > MAX_VARINT
        || number.is_some_and(|n| n > MAX_VARINT)
        || (matches!(kind, 0 | 1 | 3 | 4) && stream == 0)
        || (kind == 2 && number == Some(0))
        || payload.len() > MAX_RECORD
    {
        return Err(FrameError);
    }
    let varint_len = |v: u64| ((64 - v.leading_zeros()).max(1) as usize).div_ceil(7);
    let size = 1 + varint_len(stream) + number.map_or(0, varint_len) + payload.len();
    if size > MAX_RECORD {
        return Err(FrameError);
    }
    let mut out = Vec::with_capacity(size);
    out.push(kind);
    put_varint(&mut out, stream);
    if let Some(n) = number {
        put_varint(&mut out, n);
    }
    out.extend_from_slice(payload);
    Ok(out)
}
