//! Bounded blob chunk hashing.
use sha2::{Digest, Sha256};
use std::io::{self, Read};

/// Maximum blob variant bytes.
pub const MAX_VARIANT: usize = 64;
/// Maximum number of hashes in a blob.
pub const MAX_BLOB_CHUNKS: u64 = 65_536;
/// Minimum chunk size in bytes.
pub const MIN_CHUNK_SIZE: u64 = 64 << 10;
/// Maximum chunk size in bytes.
pub const MAX_CHUNK_SIZE: u64 = 16 << 20;

/// A blob hashing refusal or read error.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The chunk size is outside the protocol bounds.
    #[error("invalid blob chunk size")]
    ChunkSize,
    /// The blob has too many chunks.
    #[error("too many blob chunks")]
    TooLarge,
    /// Hashing was cancelled by the caller.
    #[error("blob hashing cancelled")]
    Cancelled,
    /// A hash page is malformed or exceeds the declared list.
    #[error("invalid blob hash page")]
    HashPage,
    /// The source could not be read.
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Whether a chunk size is allowed by the protocol.
pub fn valid_chunk_size(size: u64) -> bool {
    (MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&size) && size.is_power_of_two()
}

/// Number of chunks, without overflowing at large sizes.
pub fn chunks(size: u64, chunk_size: u64) -> Result<u64, Error> {
    if !valid_chunk_size(chunk_size) {
        return Err(Error::ChunkSize);
    }
    Ok(size / chunk_size + u64::from(!size.is_multiple_of(chunk_size)))
}

// Allocate exactly the previously bounded number of hashes.
pub(super) fn hash_list(count: u64) -> Result<Vec<[u8; 32]>, Error> {
    if count > MAX_BLOB_CHUNKS {
        return Err(Error::TooLarge);
    }
    Ok(vec![[0; 32]; count as usize])
}

/// SHA-256 of the concatenated chunk hashes.
pub fn digest(hashes: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for hash in hashes {
        h.update(hash);
    }
    h.finalize().into()
}

/// Hash exactly `size` bytes, using a buffer of at most 64 KiB.
pub fn hash_blob(
    mut source: impl Read,
    size: u64,
    chunk_size: u64,
) -> Result<([u8; 32], Vec<[u8; 32]>), Error> {
    let count = chunks(size, chunk_size)?;
    if count > MAX_BLOB_CHUNKS {
        return Err(Error::TooLarge);
    }
    let mut hashes = Vec::with_capacity(count as usize);
    let mut buf = vec![0; size.min(chunk_size).min(64 << 10) as usize];
    let mut remaining = size;
    while remaining > 0 {
        let mut left = remaining.min(chunk_size);
        let mut h = Sha256::new();
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            source.read_exact(&mut buf[..n])?;
            h.update(&buf[..n]);
            left -= n as u64;
            remaining -= n as u64;
        }
        hashes.push(h.finalize().into());
    }
    Ok((digest(&hashes), hashes))
}

/// Maximum number of hashes in one hash page.
pub const HASH_PAGE: usize = 1024;

/// Copy a nonempty page of whole hashes into a preallocated list.
pub fn take_hashes(list: &mut [[u8; 32]], got: usize, page: &[u8]) -> Result<usize, Error> {
    let count = page.len() / 32;
    if page.is_empty()
        || !page.len().is_multiple_of(32)
        || count > HASH_PAGE
        || got > list.len()
        || count > list.len() - got
    {
        return Err(Error::HashPage);
    }
    for (dst, src) in list[got..got + count]
        .iter_mut()
        .zip(page.as_chunks::<32>().0.iter())
    {
        dst.copy_from_slice(src);
    }
    Ok(got + count)
}

/// Hash a random-access source from offset zero, checking cancellation before
/// each bounded read. A short read is treated as unexpected EOF.
pub fn hash_blob_at(
    mut read_at: impl FnMut(u64, &mut [u8]) -> io::Result<usize>,
    size: u64,
    chunk_size: u64,
    mut cancelled: impl FnMut() -> bool,
) -> Result<([u8; 32], Vec<[u8; 32]>), Error> {
    let count = chunks(size, chunk_size)?;
    if count > MAX_BLOB_CHUNKS {
        return Err(Error::TooLarge);
    }
    let mut hashes = Vec::with_capacity(count as usize);
    let mut buf = vec![0; size.min(chunk_size).min(64 << 10) as usize];
    let mut offset = 0;
    while offset < size {
        let mut left = (size - offset).min(chunk_size);
        let mut h = Sha256::new();
        while left > 0 {
            if cancelled() {
                return Err(Error::Cancelled);
            }
            let n = left.min(buf.len() as u64) as usize;
            if read_at(offset, &mut buf[..n])? != n {
                return Err(Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
            }
            h.update(&buf[..n]);
            offset += n as u64;
            left -= n as u64;
        }
        hashes.push(h.finalize().into());
    }
    Ok((digest(&hashes), hashes))
}

#[cfg(test)]
mod allocation_tests {
    use super::*;

    #[test]
    fn hash_list_has_exactly_the_bounded_declared_count() {
        for count in [0, 1, 2, 2_000, MAX_BLOB_CHUNKS] {
            let list = hash_list(count).unwrap();
            assert_eq!(list.len(), count as usize);
            assert_eq!(list.capacity(), count as usize);
            assert!(list.iter().all(|hash| *hash == [0; 32]));
        }
        assert!(matches!(
            hash_list(MAX_BLOB_CHUNKS + 1),
            Err(Error::TooLarge)
        ));
        assert!(matches!(hash_list(u64::MAX), Err(Error::TooLarge)));
    }
}
