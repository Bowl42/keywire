//! Bounded block encoding, decoding, and stream compression helpers.

mod budget;
mod encode;
pub mod loopback;
pub mod negotiation;
mod queue;
mod reader;
mod reserved;
mod reserved_queue;
mod writer;

pub use budget::{
    BODY_BYTES, Budget, CONTEXT_BYTES, DECODE_BLOCK_BYTES, DEFAULT_COMPRESSION_IDLE,
    DEFAULT_COMPRESSION_MEMORY, ENCODER_BYTES, HELPER_BYTES, OUT_BYTES, QUEUE_BYTES,
};
pub use encode::{Encoder, encode_plain};
pub use queue::{Queue as StreamQueue, QueueError};
pub use reader::{ReadError, Reader};
pub use reserved::{ReservedWriter, Sink, WriteFailure, max_encoded};
pub use reserved_queue::{ReservedQueue, ReservedQueue as Queue};
pub use writer::{WriteError, Writer};

use thiserror::Error;

/// Maximum number of uncompressed bytes in a block.
pub const MAX_BLOCK: usize = 65_536;
/// Maximum excess of a deflate body over its uncompressed size.
pub const SLACK: usize = 1_024;
/// Maximum size of the deflate history.
pub const WINDOW: usize = 32_768;

/// An invalid or truncated compressed block.
#[derive(Debug, Error)]
pub enum Error {
    /// A block must carry between one and 65536 bytes.
    #[error("invalid block size")]
    InvalidSize,
    /// The encoder produced a body outside the permitted bound.
    #[error("encoder output out of bounds")]
    Encoder,
    /// The wire block violates the compression format.
    #[error("malformed compression block: {0}")]
    Corrupt(&'static str),
}

type Result<T> = std::result::Result<T, Error>;
fn corrupt<T>(why: &'static str) -> Result<T> {
    Err(Error::Corrupt(why))
}

/// Decodes successive blocks, preserving the deflate history between them.
#[derive(Debug, Default)]
pub struct Decoder {
    context: Vec<u8>,
}
impl Decoder {
    /// Creates a decoder with an empty context.
    pub fn new() -> Self {
        Self::default()
    }
    /// Decodes one complete block and returns its data and the number of bytes consumed.
    /// Plain blocks do not alter the compression context.
    pub fn decode_block(&mut self, input: &[u8]) -> Result<(Vec<u8>, usize)> {
        let mut pos = 0;
        let head = varint(input, &mut pos)?;
        if !(2..=2 * MAX_BLOCK + 1).contains(&head) {
            return corrupt("head");
        }
        let size = head / 2;
        if head & 1 != 0 {
            let end = pos + size;
            let data = input
                .get(pos..end)
                .ok_or(Error::Corrupt("plain truncated"))?;
            return Ok((data.to_vec(), end));
        }
        let len = varint(input, &mut pos)?;
        if len == 0 || len > size + SLACK {
            return corrupt("length");
        }
        let end = pos + len;
        let body = input
            .get(pos..end)
            .ok_or(Error::Corrupt("truncated body"))?;
        let mut encoded = Vec::with_capacity(len + 4);
        encoded.extend_from_slice(body);
        encoded.extend_from_slice(&[0, 0, 255, 255]);
        let data = self.inflate_body(size, &encoded)?;
        Ok((data, end))
    }
    fn inflate_body(&mut self, size: usize, encoded: &[u8]) -> Result<Vec<u8>> {
        let data = Inflater::new(encoded, &self.context, size).run()?;
        if self.context.capacity() == 0 {
            self.context = Vec::with_capacity(WINDOW);
        }
        if data.len() >= WINDOW {
            self.context.clear();
            self.context.extend_from_slice(&data[data.len() - WINDOW..]);
        } else {
            let remove = (self.context.len() + data.len()).saturating_sub(WINDOW);
            self.context.drain(..remove);
            self.context.extend_from_slice(&data);
        }
        Ok(data)
    }
}
fn varint(input: &[u8], pos: &mut usize) -> Result<usize> {
    let mut value = 0;
    for i in 0..3 {
        let b = *input.get(*pos).ok_or(Error::Corrupt("truncated uvarint"))?;
        *pos += 1;
        value |= usize::from(b & 127) << (7 * i);
        if b < 128 {
            if i > 0 && b == 0 {
                return corrupt("uvarint form");
            }
            return Ok(value);
        }
    }
    if input.get(*pos).is_none() {
        corrupt("truncated uvarint")
    } else {
        corrupt("uvarint long")
    }
}

#[derive(Debug)]
struct Huffman {
    count: [usize; 16],
    symbols: [usize; 288],
    empty: bool,
}
impl Huffman {
    fn new(lengths: &[u8]) -> (Self, i32) {
        let mut h = Self {
            count: [0; 16],
            symbols: [0; 288],
            empty: false,
        };
        for &l in lengths {
            h.count[usize::from(l)] += 1;
        }
        h.empty = h.count[0] == lengths.len();
        if h.empty {
            return (h, 0);
        }
        let mut left = 1;
        for i in 1..=15 {
            left = (left << 1) - h.count[i] as i32;
            if left < 0 {
                return (h, left);
            }
        }
        let mut offsets = [0; 17];
        for i in 1..=15 {
            offsets[i + 1] = offsets[i] + h.count[i];
        }
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                let i = usize::from(l);
                h.symbols[offsets[i]] = sym;
                offsets[i] += 1;
            }
        }
        (h, left)
    }
}
const LB: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LE: [usize; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DB: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DE: [usize; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
struct Inflater<'a> {
    input: &'a [u8],
    context: &'a [u8],
    pos: usize,
    bits: u64,
    count: usize,
    output: Vec<u8>,
    limit: usize,
}
impl<'a> Inflater<'a> {
    fn new(input: &'a [u8], context: &'a [u8], limit: usize) -> Self {
        Self {
            input,
            context,
            pos: 0,
            bits: 0,
            count: 0,
            output: Vec::with_capacity(limit),
            limit,
        }
    }
    fn bits(&mut self, n: usize) -> Result<usize> {
        while self.count < n {
            let b = *self.input.get(self.pos).ok_or(Error::Corrupt("bits"))?;
            self.pos += 1;
            self.bits |= u64::from(b) << self.count;
            self.count += 8;
        }
        let v = (self.bits & ((1 << n) - 1)) as usize;
        self.bits >>= n;
        self.count -= n;
        Ok(v)
    }
    fn symbol(&mut self, h: &Huffman) -> Result<usize> {
        if h.empty {
            return corrupt("symbol");
        }
        let (mut code, mut first, mut index) = (0, 0, 0);
        for l in 1..=15 {
            code |= self.bits(1)?;
            let count = h.count[l];
            if code >= first && code - first < count {
                return Ok(h.symbols[index + code - first]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        corrupt("symbol")
    }
    fn codes(&mut self, lit: &Huffman, dist: &Huffman) -> Result<()> {
        loop {
            let sym = self.symbol(lit).map_err(|_| Error::Corrupt("symbol"))?;
            match sym {
                0..=255 => {
                    if self.output.len() == self.limit {
                        return corrupt("literal past size");
                    }
                    self.output.push(sym as u8);
                }
                256 => return Ok(()),
                257..=285 => {
                    let i = sym - 257;
                    let n = LB[i] + self.bits(LE[i]).map_err(|_| Error::Corrupt("extra bits"))?;
                    let d = self
                        .symbol(dist)
                        .map_err(|_| Error::Corrupt("distance symbol"))?;
                    if d >= 30 {
                        return corrupt("distance symbol");
                    }
                    let distance =
                        DB[d] + self.bits(DE[d]).map_err(|_| Error::Corrupt("extra bits"))?;
                    if distance > self.context.len() + self.output.len()
                        || n > self.limit - self.output.len()
                    {
                        return corrupt("distance");
                    }
                    for _ in 0..n {
                        let combined = self.context.len() + self.output.len() - distance;
                        let b = if combined < self.context.len() {
                            self.context[combined]
                        } else {
                            self.output[combined - self.context.len()]
                        };
                        self.output.push(b);
                    }
                }
                _ => return corrupt("length symbol"),
            }
        }
    }
    fn dynamic(&mut self) -> Result<()> {
        let v = self.bits(14).map_err(|_| Error::Corrupt("header"))?;
        let nl = (v & 31) + 257;
        let nd = ((v >> 5) & 31) + 1;
        let nc = (v >> 10) + 4;
        if nl > 286 || nd > 30 {
            return corrupt("hlit hdist");
        }
        let mut cl = [0; 19];
        for &i in &ORDER[..nc] {
            cl[i] = self.bits(3).map_err(|_| Error::Corrupt("code lengths"))? as u8;
        }
        let (h, left) = Huffman::new(&cl);
        if left != 0 {
            return corrupt("code-length code");
        }
        let mut lens = [0u8; 316];
        let mut i = 0;
        while i < nl + nd {
            let sym = self
                .symbol(&h)
                .map_err(|_| Error::Corrupt("code-length symbol"))?;
            if sym < 16 {
                lens[i] = sym as u8;
                i += 1;
                continue;
            }
            let (value, n) = match sym {
                16 => {
                    if i == 0 {
                        return corrupt("repeat first");
                    }
                    (
                        lens[i - 1],
                        self.bits(2).map_err(|_| Error::Corrupt("repeat overrun"))? + 3,
                    )
                }
                17 => (
                    0,
                    self.bits(3).map_err(|_| Error::Corrupt("repeat overrun"))? + 3,
                ),
                18 => (
                    0,
                    self.bits(7).map_err(|_| Error::Corrupt("repeat overrun"))? + 11,
                ),
                _ => return corrupt("code-length symbol"),
            };
            if i + n > nl + nd {
                return corrupt("repeat overrun");
            }
            lens[i..i + n].fill(value);
            i += n;
        }
        if lens[256] == 0 {
            return corrupt("no end of block");
        }
        let (lit, l) = Huffman::new(&lens[..nl]);
        if l != 0 && (l < 0 || nl != lit.count[0] + lit.count[1]) {
            return corrupt("literal/length code");
        }
        let (dist, d) = Huffman::new(&lens[nl..nl + nd]);
        if d != 0 && (d < 0 || nd != dist.count[0] + dist.count[1]) {
            return corrupt("distance code");
        }
        self.codes(&lit, &dist)
    }
    fn run(mut self) -> Result<Vec<u8>> {
        loop {
            if self.pos == self.input.len() && self.count == 0 {
                return corrupt("no end");
            }
            let h = self.bits(3).map_err(|_| Error::Corrupt("bfinal"))?;
            if h & 1 != 0 {
                return corrupt("bfinal");
            }
            match h >> 1 {
                0 => {
                    self.pos -= self.count >> 3;
                    self.bits = 0;
                    self.count = 0;
                    let header = self
                        .input
                        .get(self.pos..self.pos + 4)
                        .ok_or(Error::Corrupt("stored short"))?;
                    if header[2] != !header[0] || header[3] != !header[1] {
                        return corrupt("nlen");
                    }
                    let n = usize::from(header[0]) | usize::from(header[1]) << 8;
                    self.pos += 4;
                    if n > self.limit - self.output.len() {
                        return corrupt("stored overrun");
                    }
                    let bytes = self
                        .input
                        .get(self.pos..self.pos + n)
                        .ok_or(Error::Corrupt("stored overrun"))?;
                    self.output.extend_from_slice(bytes);
                    self.pos += n;
                    if n == 0 && self.pos == self.input.len() {
                        if self.output.len() != self.limit {
                            return corrupt("size");
                        }
                        return Ok(self.output);
                    }
                }
                1 => {
                    let mut ll = [0; 288];
                    ll[..144].fill(8);
                    ll[144..256].fill(9);
                    ll[256..280].fill(7);
                    ll[280..].fill(8);
                    let (lit, _) = Huffman::new(&ll);
                    let (dist, _) = Huffman::new(&[5; 30]);
                    self.codes(&lit, &dist)?;
                }
                2 => self.dynamic()?,
                _ => return corrupt("block type"),
            }
        }
    }
}
