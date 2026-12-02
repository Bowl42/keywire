//! Asynchronous State framing with deferred opener payloads.
use super::wire::{self, Counts, Error};
use crate::{connection_stream::Stream, proto::state::Envelope};
use prost::Message;
use std::{future::Future, io};

/// A bounded stream that can asynchronously read and write bytes.
pub trait Transport: Sync {
    /// Read bytes, returning zero at end of stream.
    fn read<'a>(
        &'a self,
        output: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
    /// Write bytes, returning the number accepted.
    fn write<'a>(&'a self, input: &'a [u8]) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}
impl Transport for Stream {
    async fn read(&self, output: &mut [u8]) -> io::Result<usize> {
        Stream::read(self, output).await.map_err(io::Error::other)
    }
    async fn write(&self, input: &[u8]) -> io::Result<usize> {
        Stream::write(self, input).await.map_err(io::Error::other)
    }
}
async fn read_exact<T: Transport>(input: &T, mut out: &mut [u8]) -> Result<(), Error> {
    while !out.is_empty() {
        let n = input.read(out).await?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        if n > out.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid read count").into());
        }
        out = &mut out[n..];
    }
    Ok(())
}
async fn header<T: Transport>(input: &T, bound: usize) -> Result<usize, Error> {
    let mut bytes = [0; 4];
    if input.read(&mut bytes[..1]).await? == 0 {
        return Err(Error::Eof);
    }
    read_exact(input, &mut bytes[1..]).await?;
    let n = u32::from_be_bytes(bytes) as usize;
    if n > bound {
        return Err(Error::Frame);
    }
    Ok(n)
}
/// Read and strictly decode one bounded envelope.
pub async fn read<T: Transport>(
    input: &T,
    bound: usize,
    counts: Counts,
) -> Result<(Envelope, usize), Error> {
    let n = header(input, bound).await?;
    let mut bytes = vec![0; n];
    read_exact(input, &mut bytes).await?;
    Ok((wire::decode(&bytes, counts)?, n))
}
/// Encode and write one envelope after checking its size.
pub async fn write<T: Transport>(output: &T, env: &Envelope, bound: usize) -> Result<(), Error> {
    if let Some(crate::proto::state::envelope::Body::Failure(failure)) = &env.body {
        super::query_server::observe_refusal(&failure.code, &failure.message);
    }
    let n = env.encoded_len();
    if n > bound || n > u32::MAX as usize {
        return Err(Error::Frame);
    }
    let capacity = n.checked_add(4).ok_or(Error::Frame)?;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(&(n as u32).to_be_bytes());
    env.encode(&mut bytes).map_err(|_| Error::Malformed)?;
    let mut left = bytes.as_slice();
    while !left.is_empty() {
        let written = output.write(left).await?;
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
        }
        if written > left.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid write count").into());
        }
        left = &left[written..];
    }
    Ok(())
}
/// An opener whose large payload has not yet been read.
#[derive(Debug)]
pub struct Head<'a, T> {
    input: &'a T,
    counts: Counts,
    length: usize,
    bytes: Vec<u8>,
    env: Option<Envelope>,
    /// Protocol version, zero if absent.
    pub version: u32,
    /// Envelope body field number.
    pub body: u32,
    /// Command, query, or channel name.
    pub name: String,
    /// Command identifier, if present.
    pub id: Vec<u8>,
    /// Declared payload length in bytes.
    pub payload: usize,
}
impl<T: Transport> Head<'_, T> {
    /// Whether the remainder has yet to be read.
    pub fn deferred(&self) -> bool {
        self.env.is_none()
    }
    /// Read and strictly decode the remainder after admitting the request.
    pub async fn rest(mut self) -> Result<Envelope, Error> {
        if let Some(env) = self.env {
            return Ok(env);
        }
        let at = self.bytes.len();
        self.bytes.resize(self.length, 0);
        read_exact(self.input, &mut self.bytes[at..]).await?;
        wire::decode(&self.bytes, self.counts)
    }
}
struct Parser<'a, T> {
    input: &'a T,
    length: usize,
    bytes: Vec<u8>,
}
impl<T: Transport> Parser<'_, T> {
    fn left(&self) -> usize {
        self.length - self.bytes.len()
    }
    async fn take(&mut self, n: usize) -> Result<&[u8], Error> {
        if n > self.left() {
            return Err(Error::Malformed);
        }
        let at = self.bytes.len();
        self.bytes.resize(at + n, 0);
        read_exact(self.input, &mut self.bytes[at..]).await?;
        Ok(&self.bytes[at..])
    }
    async fn varint(&mut self) -> Result<u64, Error> {
        let mut bytes = [0; 10];
        for i in 0..10 {
            let c = self.take(1).await?[0];
            bytes[i] = c;
            if c < 128 || i == 9 {
                return crate::proto::varint(&bytes[..=i])
                    .map(|(v, _)| v)
                    .ok_or(Error::Malformed);
            }
        }
        Err(Error::Malformed)
    }
    async fn tag(&mut self) -> Result<(u32, u8), Error> {
        let tag = self.varint().await?;
        if tag >> 3 == 0 || tag >> 3 > (1 << 29) - 1 {
            return Err(Error::Malformed);
        }
        Ok(((tag >> 3) as u32, (tag & 7) as u8))
    }
}
/// Read opener metadata before its potentially large payload is admitted.
pub async fn read_head<T: Transport>(
    input: &T,
    bound: usize,
    max_name: usize,
    counts: Counts,
) -> Result<Head<'_, T>, Error> {
    let length = header(input, bound).await?;
    if length == 0 {
        return Err(Error::Malformed);
    }
    let mut p = Parser {
        input,
        length,
        bytes: Vec::with_capacity(64.min(length)),
    };
    let (mut body, mut wire_type) = p.tag().await?;
    let mut version = 0;
    if body == 1 {
        let v = p.varint().await?;
        if wire_type != 0 || v == 0 || v > u32::MAX as u64 {
            return Err(Error::Malformed);
        }
        version = v as u32;
        if version == wire::VERSION {
            if p.left() == 0 {
                return Err(Error::Malformed);
            }
            (body, wire_type) = p.tag().await?;
        }
    }
    if version != wire::VERSION {
        body = 0;
    }
    let mut name = String::new();
    let mut id = Vec::new();
    let mut payload = 0;
    let mut env = None;
    if version == wire::VERSION {
        let payload_field = match body {
            wire::BODY_COMMAND => 3,
            wire::BODY_QUERY | wire::BODY_OPEN_CHANNEL => 2,
            _ => 0,
        };
        if payload_field == 0 {
            let left = p.left();
            p.take(left).await?;
            env = Some(wire::decode(&p.bytes, counts)?);
        } else {
            if wire_type != 2 || p.varint().await? != p.left() as u64 {
                return Err(Error::Malformed);
            }
            let mut previous = 0;
            while p.left() > 0 {
                let (field, wire_type) = p.tag().await?;
                if wire_type != 2 || field <= previous || field > payload_field {
                    return Err(Error::Malformed);
                }
                previous = field;
                let n = p.varint().await?;
                if n == 0 || n > p.left() as u64 {
                    return Err(Error::Malformed);
                }
                let n = n as usize;
                if field == payload_field {
                    if n != p.left() {
                        return Err(Error::Malformed);
                    }
                    payload = n;
                    break;
                }
                if field == payload_field - 1 {
                    if n > max_name {
                        return Err(Error::Malformed);
                    }
                    name = std::str::from_utf8(p.take(n).await?)
                        .map_err(|_| Error::Malformed)?
                        .to_owned();
                } else {
                    if n != 16 {
                        return Err(Error::Malformed);
                    }
                    id.extend_from_slice(p.take(n).await?);
                }
                if p.bytes.len() > max_name.saturating_add(96) {
                    return Err(Error::Malformed);
                }
            }
            if p.bytes.len() > max_name.saturating_add(96) {
                return Err(Error::Malformed);
            }
        }
    }
    if let Some(envelope) = &env {
        use crate::proto::state::envelope::Body;
        name = match &envelope.body {
            Some(Body::Subscribe(r)) => &r.collection,
            Some(Body::SubscribeLog(r)) => &r.log,
            Some(Body::ReadLog(r)) => &r.log,
            Some(Body::ReadBlob(r)) => &r.name,
            Some(Body::WriteBlob(r)) => &r.prefix,
            _ => &name,
        }
        .clone();
    }
    Ok(Head {
        input,
        counts,
        length,
        bytes: p.bytes,
        env,
        version,
        body,
        name,
        id,
        payload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::state::{self, envelope::Body};
    use std::sync::Mutex;
    #[derive(Default)]
    struct Memory {
        data: Mutex<Vec<u8>>,
        position: Mutex<usize>,
    }
    impl Transport for Memory {
        async fn read(&self, output: &mut [u8]) -> io::Result<usize> {
            let data = self.data.lock().unwrap();
            let mut pos = self.position.lock().unwrap();
            let n = output.len().min(data.len() - *pos).min(3);
            output[..n].copy_from_slice(&data[*pos..*pos + n]);
            *pos += n;
            Ok(n)
        }
        async fn write(&self, input: &[u8]) -> io::Result<usize> {
            let n = input.len().min(3);
            self.data.lock().unwrap().extend_from_slice(&input[..n]);
            Ok(n)
        }
    }
    const COUNTS: Counts = Counts {
        page_entries: 4,
        max_collections: 4,
    };
    #[tokio::test]
    async fn deferred_payload_and_round_trip() {
        let stream = Memory::default();
        let original = Envelope {
            version: 1,
            body: Some(Body::Query(state::Query {
                name: "route".into(),
                args: vec![3; 1000].into(),
            })),
        };
        write(&stream, &original, 4096).await.unwrap();
        let length = stream.data.lock().unwrap().len();
        let head = read_head(&stream, 4096, 64, COUNTS).await.unwrap();
        assert!(head.deferred());
        assert_eq!(
            (head.body, head.name.as_str(), head.payload),
            (wire::BODY_QUERY, "route", 1000)
        );
        assert_eq!(*stream.position.lock().unwrap(), length - 1000);
        assert_eq!(head.rest().await.unwrap(), original);
        assert!(matches!(read(&stream, 4096, COUNTS).await, Err(Error::Eof)));
    }
    #[tokio::test]
    async fn limits_before_body_and_short_reads() {
        let stream = Memory::default();
        stream.data.lock().unwrap().extend_from_slice(&[0, 0, 4, 0]);
        assert!(matches!(
            read_head(&stream, 16, 64, COUNTS).await,
            Err(Error::Frame)
        ));
        assert_eq!(*stream.position.lock().unwrap(), 4);
        let stream = Memory::default();
        stream.data.lock().unwrap().extend_from_slice(&[0, 0]);
        assert!(
            matches!(read(&stream, 16, COUNTS).await, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
}
