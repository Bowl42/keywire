//! Wire messages generated from `proto/`, and the strict decoder every
//! message from a peer goes through.
//!
//! A field the message declares must have its declared wire type, appear at
//! most once unless repeated, never carry its default value, and hold a
//! value in range: a bool 0 or 1, an enum from 0 to 2^31-1, a string valid
//! UTF-8. Fields appear in ascending order of their numbers. Integers are
//! shortest-form varints. A field the message does not declare is checked
//! for being well formed and then skipped, so that later versions may add
//! fields; groups are refused.

use std::sync::LazyLock;

use prost::{Message, Name};
use prost_reflect::{Cardinality, DescriptorPool, FieldDescriptor, Kind, MessageDescriptor};

/// `keywire.v1`.
#[allow(missing_docs, clippy::all, missing_debug_implementations)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/keywire.v1.rs"));
}

/// `keywire.state.v1`.
#[allow(missing_docs, clippy::all, missing_debug_implementations)]
pub mod state {
    include!(concat!(env!("OUT_DIR"), "/keywire.state.v1.rs"));
}

/// `keywire.discovery.v1`.
#[allow(missing_docs, clippy::all, missing_debug_implementations)]
pub mod discovery {
    include!(concat!(env!("OUT_DIR"), "/keywire.discovery.v1.rs"));
}

static POOL: LazyLock<DescriptorPool> = LazyLock::new(|| {
    DescriptorPool::decode(&include_bytes!(concat!(env!("OUT_DIR"), "/descriptors.bin"))[..])
        .expect("descriptor set built by build.rs")
});

/// Every refusal of a message from a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("protobuf: malformed message")]
pub struct Malformed;

/// Bounds nested messages.
const MAX_DEPTH: usize = 8;

/// The descriptor of a message by its full name.
pub fn descriptor(name: &str) -> Option<MessageDescriptor> {
    POOL.get_message_by_name(name)
}

/// Checks `b` against `M` and decodes it.
pub fn decode<M: Message + Name + Default>(b: &[u8]) -> Result<M, Malformed> {
    check(b, &descriptor(&M::full_name()).ok_or(Malformed)?)?;
    M::decode(b).map_err(|_| Malformed)
}

/// Reports whether `b` is `md` in the one form [`decode`] takes.
pub fn check(b: &[u8], md: &MessageDescriptor) -> Result<(), Malformed> {
    walk(b, md, 0, None)
}

/// A stricter form, for protocols that add fields only with a new version: a
/// field the message does not declare is refused, at most one field of a
/// oneof appears, and each repeated field holds at most `most(field)`
/// elements in each message holding it, counted before anything is
/// allocated.
pub struct Closed<'a> {
    /// The most elements a repeated field holds.
    pub most: &'a dyn Fn(&FieldDescriptor) -> usize,
}

impl std::fmt::Debug for Closed<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Closed")
    }
}

impl Closed<'_> {
    /// Checks `b` against `M` in the closed form and decodes it.
    pub fn decode<M: Message + Name + Default>(&self, b: &[u8]) -> Result<M, Malformed> {
        self.check(b, &descriptor(&M::full_name()).ok_or(Malformed)?)?;
        M::decode(b).map_err(|_| Malformed)
    }

    /// Reports whether `b` is `md` in the closed form.
    pub fn check(&self, b: &[u8], md: &MessageDescriptor) -> Result<(), Malformed> {
        walk(b, md, 0, Some(self))
    }
}

fn walk(
    mut b: &[u8],
    md: &MessageDescriptor,
    depth: usize,
    closed: Option<&Closed<'_>>,
) -> Result<(), Malformed> {
    if depth > MAX_DEPTH {
        return Err(Malformed);
    }
    let mut previous = 0u32;
    let mut run = 0usize;
    let mut oneofs: Vec<String> = Vec::new();
    while !b.is_empty() {
        let (tag, n) = varint(b).ok_or(Malformed)?;
        b = &b[n..];
        let wire = tag & 7;
        let num = tag >> 3;
        if num == 0 || num > (1 << 29) - 1 {
            return Err(Malformed);
        }
        let num = num as u32;
        if num < previous {
            return Err(Malformed);
        }
        let fd = md.get_field(num);
        if let Some(fd) = &fd
            && num == previous
            && !fd.is_list()
        {
            return Err(Malformed);
        }
        if let Some(c) = closed {
            let fd = fd.as_ref().ok_or(Malformed)?;
            if num != previous {
                run = 0;
            }
            if fd.is_list() {
                // Fields come in ascending order, so a repeated field's
                // elements are one run.
                run += 1;
                if run > (c.most)(fd) {
                    return Err(Malformed);
                }
            }
            if let Some(o) = fd.containing_oneof()
                && !o.is_synthetic()
            {
                let name = o.full_name().to_owned();
                if oneofs.contains(&name) {
                    return Err(Malformed);
                }
                oneofs.push(name);
            }
        }
        previous = num;
        let mut v = 0u64;
        let mut value: &[u8] = &[];
        match wire {
            0 => {
                let (x, n) = varint(b).ok_or(Malformed)?;
                v = x;
                b = &b[n..];
            }
            1 | 5 => {
                let size = if wire == 5 { 4 } else { 8 };
                if b.len() < size {
                    return Err(Malformed);
                }
                b = &b[size..];
            }
            2 => {
                let (x, n) = varint(b).ok_or(Malformed)?;
                if x > (b.len() - n) as u64 {
                    return Err(Malformed);
                }
                let end = n + x as usize;
                value = &b[n..end];
                b = &b[end..];
            }
            _ => return Err(Malformed),
        }
        if let Some(fd) = fd {
            field(&fd, wire, v, value, depth, closed)?;
        }
    }
    Ok(())
}

/// Checks a declared field's value.
fn field(
    fd: &FieldDescriptor,
    wire: u64,
    v: u64,
    value: &[u8],
    depth: usize,
    closed: Option<&Closed<'_>>,
) -> Result<(), Malformed> {
    if fd.is_map() {
        return Err(Malformed);
    }
    let list = fd.cardinality() == Cardinality::Repeated;
    let ok = match fd.kind() {
        Kind::Bool => wire == 0 && v <= 1 && (v != 0 || list),
        Kind::Enum(_) => wire == 0 && v <= i32::MAX as u64 && (v != 0 || list),
        Kind::Int64 | Kind::Uint64 => wire == 0 && (v != 0 || list),
        Kind::Uint32 => wire == 0 && v <= u32::MAX as u64 && (v != 0 || list),
        Kind::String => {
            wire == 2 && std::str::from_utf8(value).is_ok() && (!value.is_empty() || list)
        }
        Kind::Bytes => wire == 2 && (!value.is_empty() || list),
        Kind::Message(m) => {
            if wire != 2 {
                return Err(Malformed);
            }
            return walk(value, &m, depth + 1, closed);
        }
        // keywire's messages use no other kind.
        _ => false,
    };
    if ok { Ok(()) } else { Err(Malformed) }
}

/// Decodes a shortest-form varint and its length.
pub fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &c) in b.iter().enumerate().take(10) {
        if i == 9 && c > 1 {
            return None;
        }
        v |= u64::from(c & 0x7f) << (7 * i);
        if c < 0x80 {
            if i > 0 && c == 0 {
                return None;
            }
            return Some((v, i + 1));
        }
    }
    None
}
