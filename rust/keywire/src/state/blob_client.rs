//! Streaming, verified blob reads and resumable writes.
use super::{
    async_wire, blobtree,
    client::{Client, Error, Opener, Refusal, first, response_body},
    wire,
};
use crate::proto::state::{self, envelope::Body};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

/// A blob's verified identity and the next byte to read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlobInfo {
    /// Total size in bytes.
    pub size: u64,
    /// Digest of the complete chunk-hash list.
    pub digest: [u8; 32],
    /// End of the last chunk accepted by the destination.
    pub next: u64,
}
/// Options for a blob read.
#[derive(Debug, Clone, Default)]
pub struct BlobRead {
    /// Application-defined variant, at most 64 bytes.
    pub variant: Vec<u8>,
    /// Earlier read progress, or default to start from zero.
    pub from: BlobInfo,
    /// Maximum blob size; zero uses the client's limit.
    pub max_size: u64,
}
/// A blob read error including the last safe resume point.
#[derive(Debug, thiserror::Error)]
#[error("blob read failed: {error}")]
pub struct ReadError {
    /// Progress before the failure.
    pub info: BlobInfo,
    /// The reason the read failed.
    #[source]
    pub error: Box<Error>,
}
fn failure(code: &str, message: String) -> Error {
    Error::Failure(Refusal {
        code: code.into(),
        message,
        supported: vec![],
    })
}
fn io_error(e: std::io::Error) -> Error {
    Error::Exchange(wire::Error::Io(e))
}
fn blob_error(e: blobtree::Error) -> Error {
    match e {
        blobtree::Error::Io(e) => io_error(e),
        _ => Error::InvalidExchange,
    }
}
fn counts(limits: super::limits::Limits) -> wire::Counts {
    wire::Counts {
        page_entries: limits.page_entries as usize,
        max_collections: limits.max_collections as usize,
    }
}
async fn next(
    stream: &crate::connection_stream::Stream,
    frame: usize,
    limits: super::limits::Limits,
) -> Result<Option<Body>, Error> {
    match async_wire::read(stream, frame, counts(limits)).await {
        Err(wire::Error::Eof) => Ok(None),
        Err(e) => Err(e.into()),
        Ok((env, _)) => match response_body(env, false) {
            Err(Error::Failure(f))
                if !wire::valid_code(&f.code) || !wire::valid_message(&f.message) =>
            {
                Err(Error::InvalidExchange)
            }
            Err(e) => Err(e),
            Ok(body) => Ok(Some(body)),
        },
    }
}
async fn write_or_refusal(
    stream: &crate::connection_stream::Stream,
    frame: usize,
    limits: super::limits::Limits,
    env: &state::Envelope,
) -> Result<(), Error> {
    if let Err(err) = async_wire::write(stream, env, frame).await {
        if let Err(Error::Failure(f)) = next(stream, frame, limits).await {
            return Err(Error::Failure(f));
        }
        return Err(Error::Exchange(err));
    }
    Ok(())
}
impl<O: Opener> Client<O> {
    /// Read and verify chunks, reporting a safe resume point even on failure.
    pub async fn read_blob<W: AsyncWrite + Unpin>(
        &self,
        name: &str,
        writer: &mut W,
        options: BlobRead,
    ) -> Result<BlobInfo, ReadError> {
        let mut info = options.from;
        match self
            .read_blob_inner(name, writer, &options, &mut info)
            .await
        {
            Ok(()) => Ok(info),
            Err(error) => Err(ReadError {
                info,
                error: Box::new(error),
            }),
        }
    }
    async fn read_blob_inner<W: AsyncWrite + Unpin>(
        &self,
        name: &str,
        writer: &mut W,
        options: &BlobRead,
        info: &mut BlobInfo,
    ) -> Result<(), Error> {
        self.check_input(name, &options.variant)?;
        if options.variant.len() > blobtree::MAX_VARIANT {
            return Err(Error::InvalidExchange);
        }
        let most = if options.max_size == 0 {
            self.limits.max_blob
        } else {
            options.max_size
        };
        if most > self.limits.max_blob {
            return Err(Error::TooLarge);
        }
        let chunk = self.limits.chunk_size;
        let from = options.from.next;
        if !from.is_multiple_of(chunk) && from != options.from.size {
            return Err(Error::InvalidExchange);
        }
        let known = from > 0 || options.from.digest != [0; 32];
        let request = state::ReadBlob {
            name: name.into(),
            variant: options.variant.clone().into(),
            from,
            chunk_size: chunk,
            digest: if known {
                options.from.digest.to_vec().into()
            } else {
                Default::default()
            },
        };
        let stream = self.open(Body::ReadBlob(request), true, false).await?;
        let (env, _) = async_wire::read(stream.0.as_ref(), self.frame, counts(self.limits)).await?;
        let Body::BlobHead(head) = first(env)? else {
            return Err(Error::InvalidExchange);
        };
        let sum: [u8; 32] = head
            .digest
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidExchange)?;
        let size = head.size;
        if (known && sum != options.from.digest)
            || from > size
            || (!from.is_multiple_of(chunk) && from != size)
        {
            return Err(Error::InvalidExchange);
        }
        if size > most {
            return Err(failure(
                "too_large",
                "the blob is larger than this read takes".into(),
            ));
        }
        *info = BlobInfo {
            size,
            digest: sum,
            next: from,
        };
        let count = blobtree::chunks(size, chunk).map_err(blob_error)?;
        if count > blobtree::MAX_BLOB_CHUNKS {
            return Err(Error::InvalidExchange);
        }
        let mut hashes = blobtree::hash_list(count).map_err(|_| Error::InvalidExchange)?;
        let mut got = 0;
        while got < hashes.len() {
            let body = next(stream.0.as_ref(), self.frame, self.limits)
                .await?
                .ok_or_else(|| failure("short", "the blob ended before its last chunk".into()))?;
            let Body::BlobHashes(page) = body else {
                return Err(Error::InvalidExchange);
            };
            got = blobtree::take_hashes(&mut hashes, got, &page.hashes).map_err(blob_error)?;
        }
        if blobtree::digest(&hashes) != sum {
            return Err(failure(
                "digest",
                "the hash list is not the blob's digest".into(),
            ));
        }
        let mut buf = Vec::with_capacity(chunk.min(size.saturating_sub(from)) as usize);
        let start = blobtree::chunks(from, chunk).map_err(blob_error)?;
        for i in start..count {
            let want = chunk.min(size - i * chunk) as usize;
            buf.clear();
            while buf.len() < want {
                let body = next(stream.0.as_ref(), self.frame, self.limits)
                    .await?
                    .ok_or_else(|| {
                        failure("short", "the blob ended before its last chunk".into())
                    })?;
                let Body::Blob(data) = body else {
                    return Err(Error::InvalidExchange);
                };
                if data.data.is_empty() || data.data.len() > want - buf.len() {
                    return Err(Error::InvalidExchange);
                }
                buf.extend_from_slice(&data.data);
            }
            let hash: [u8; 32] = Sha256::digest(&buf).into();
            if hash != hashes[i as usize] {
                return Err(failure("corrupt", format!("chunk {i} is not its hash")));
            }
            if writer.write(&buf).await.map_err(io_error)? != buf.len() {
                return Err(io_error(std::io::Error::from(
                    std::io::ErrorKind::WriteZero,
                )));
            }
            info.next += want as u64;
        }
        if next(stream.0.as_ref(), self.frame, self.limits)
            .await?
            .is_some()
        {
            return Err(Error::InvalidExchange);
        }
        Ok(())
    }
    /// Upload a seekable source, resuming at the server's verified chunk boundary.
    ///
    /// The source is read twice and its cursor is moved by the operation.
    pub async fn write_blob<R: AsyncRead + AsyncSeek + Unpin>(
        &self,
        prefix: &str,
        source: &mut R,
        size: u64,
    ) -> Result<String, Error> {
        self.check_input(prefix, &[])?;
        if size > self.limits.max_blob {
            return Err(failure(
                "too_large",
                "the blob is larger than this client's MaxBlob".into(),
            ));
        }
        let chunk = self.limits.chunk_size;
        let count = blobtree::chunks(size, chunk).map_err(blob_error)?;
        if count > blobtree::MAX_BLOB_CHUNKS {
            return Err(Error::TooLarge);
        }
        let mut hashes = Vec::with_capacity(count as usize);
        let mut hash_buffer = vec![0; size.min(chunk).min(64 << 10) as usize];
        source
            .seek(std::io::SeekFrom::Start(0))
            .await
            .map_err(io_error)?;
        for i in 0..count {
            let mut remaining = chunk.min(size - i * chunk);
            let mut hash = Sha256::new();
            while remaining > 0 {
                let n = remaining.min(hash_buffer.len() as u64) as usize;
                source
                    .read_exact(&mut hash_buffer[..n])
                    .await
                    .map_err(io_error)?;
                hash.update(&hash_buffer[..n]);
                remaining -= n as u64;
            }
            hashes.push(hash.finalize().into());
        }
        drop(hash_buffer);
        let digest = blobtree::digest(&hashes);
        let request = state::WriteBlob {
            prefix: prefix.into(),
            size,
            chunk_size: chunk,
            digest: digest.to_vec().into(),
        };
        let stream = self.open(Body::WriteBlob(request), false, false).await?;
        let (env, _) = async_wire::read(stream.0.as_ref(), self.frame, counts(self.limits)).await?;
        let Body::BlobReady(ready) = first(env)? else {
            return Err(Error::InvalidExchange);
        };
        let held = ready.held;
        if held > size || (!held.is_multiple_of(chunk) && held != size) {
            return Err(Error::InvalidExchange);
        }
        for page in hashes.chunks(blobtree::HASH_PAGE) {
            let mut data = Vec::with_capacity(page.len() * 32);
            for hash in page {
                data.extend_from_slice(hash);
            }
            let env = state::Envelope {
                version: 0,
                body: Some(Body::BlobHashes(state::BlobHashes {
                    hashes: data.into(),
                })),
            };
            write_or_refusal(stream.0.as_ref(), self.frame, self.limits, &env).await?;
        }
        source
            .seek(std::io::SeekFrom::Start(held))
            .await
            .map_err(io_error)?;
        let mut buf = vec![0; chunk.min(size - held) as usize];
        let start = blobtree::chunks(held, chunk).map_err(blob_error)?;
        for i in start..count {
            let n = chunk.min(size - i * chunk) as usize;
            source.read_exact(&mut buf[..n]).await.map_err(io_error)?;
            let hash: [u8; 32] = Sha256::digest(&buf[..n]).into();
            if hash != hashes[i as usize] {
                return Err(failure(
                    "changed",
                    format!("chunk {i} changed since it was hashed"),
                ));
            }
            for page in buf[..n].chunks(self.limits.page_bytes as usize) {
                let env = state::Envelope {
                    version: 0,
                    body: Some(Body::Blob(state::Blob {
                        data: page.to_vec().into(),
                    })),
                };
                write_or_refusal(stream.0.as_ref(), self.frame, self.limits, &env).await?;
            }
        }
        if let Err(err) = stream.0.close_write().await {
            if let Err(Error::Failure(f)) = next(stream.0.as_ref(), self.frame, self.limits).await {
                return Err(Error::Failure(f));
            }
            return Err(io_error(std::io::Error::other(err)));
        }
        let body = next(stream.0.as_ref(), self.frame, self.limits)
            .await?
            .ok_or(Error::InvalidExchange)?;
        let Body::BlobWritten(result) = body else {
            return Err(Error::InvalidExchange);
        };
        Ok(result.name)
    }
}
