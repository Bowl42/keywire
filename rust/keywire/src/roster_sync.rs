//! Roster synchronization state operations.
use crate::{
    proto::v1::{RosterSummary, SignerDigest},
    roster::{self, state::State},
};

/// Invalid input to a roster synchronization operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The transfer or roster batch limit is invalid.
    #[error("invalid roster exchange")]
    Limit,
}

/// Builds the local summary in ascending signer order.
pub fn summary(state: &State) -> RosterSummary {
    RosterSummary {
        signers: state
            .digests()
            .into_iter()
            .map(|d| SignerDigest {
                signer: d.signer.to_vec().into(),
                max_seq: d.max_seq,
                digest: d.digest.to_vec().into(),
            })
            .collect(),
    }
}

/// Returns retained records belonging to signers whose digest differs.
/// The remote summary must first be validated by `roster::decode_summary`.
pub fn differing_records(state: &State, remote: &RosterSummary) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    for digest in state.digests() {
        if !remote.signers.iter().any(|other| {
            other.signer.as_ref() == digest.signer
                && other.max_seq == digest.max_seq
                && other.digest.as_ref() == digest.digest
        }) {
            records.extend(state.signer_records(&digest.signer));
        }
    }
    records
}

/// Applies an exchange to a private state, retrying refused records once.
/// The caller must publish the resulting state atomically with persistence and
/// notification. Record transfer limits must be checked before reading bytes.
pub fn apply_records(state: &mut State, records: &[Vec<u8>], now: i64) -> Result<bool, Error> {
    if records.len() > roster::RECORD_LIMIT || records.iter().any(|r| r.len() > roster::FRAME_LIMIT)
    {
        return Err(Error::Limit);
    }
    if records.is_empty() {
        return Ok(false);
    }
    if state.limits().batch == 0 {
        return Err(Error::Limit);
    }
    let mut changed = false;
    let mut rejected: Vec<usize> = (0..records.len()).collect();
    for _ in 0..2 {
        let mut next = Vec::new();
        for chunk in rejected.chunks(state.limits().batch) {
            let batch: Vec<_> = chunk.iter().map(|&i| records[i].clone()).collect();
            let result = match state.apply(&batch, now) {
                Ok(result) => result,
                Err(error) => error.result().clone(),
            };
            changed |= result.changed;
            for (&index, result) in chunk.iter().zip(result.results) {
                if !result.accepted {
                    next.push(index);
                }
            }
        }
        rejected = next;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    #[test]
    fn retries_records_whose_owner_arrives_in_a_later_batch() {
        let vectors: Value =
            serde_json::from_str(include_str!("../../../testdata/vectors/roster/merge.json"))
                .unwrap();
        let network: [u8; 32] = hex::decode(vectors["network_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let step = &vectors["scenarios"][0]["steps"][0];
        let source: Vec<Vec<u8>> = step["apply"]
            .as_array()
            .unwrap()
            .iter()
            .take(3)
            .map(|v| hex::decode(v.as_str().unwrap()).unwrap())
            .collect();
        let now = step["now"].as_i64().unwrap();
        let mut state = State::new(network, "keywire").unwrap();
        let mut records = vec![source[2].clone(); 512];
        records.extend([source[0].clone(), source[1].clone()]);
        assert!(apply_records(&mut state, &records, now).unwrap());
        let mut expected = State::new(network, "keywire").unwrap();
        expected.apply(&source, now).unwrap();
        assert_eq!(state.records(), expected.records());
        assert!(!apply_records(&mut state, &records, now).unwrap());
        let local = summary(&state);
        assert!(differing_records(&state, &local).is_empty());
        let mut differing = differing_records(&state, &RosterSummary::default());
        let mut retained = state.records();
        differing.sort();
        retained.sort();
        assert_eq!(differing, retained);
    }
    #[test]
    fn refuses_excess_records_without_mutation() {
        let mut state = State::new([0; 32], "keywire").unwrap();
        let records = vec![vec![]; roster::RECORD_LIMIT + 1];
        assert_eq!(apply_records(&mut state, &records, 0), Err(Error::Limit));
        assert!(state.records().is_empty());
    }
    #[test]
    fn empty_exchange_succeeds_with_zero_roster_batch_limit() {
        let limits = roster::state::Limits {
            batch: 0,
            ..Default::default()
        };
        let mut state = State::with_limits([0; 32], "keywire", limits).unwrap();
        assert_eq!(apply_records(&mut state, &[], 0), Ok(false));
        assert_eq!(apply_records(&mut state, &[vec![0]], 0), Err(Error::Limit));
        assert!(state.records().is_empty());
    }
}

use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::Semaphore,
};

/// Persistent roster operations required by an exchange.
///
/// The merge must run under the same lock as other roster mutations, save at
/// most once, and notify watchers only after a successful save.
pub trait Backend: Send + Sync {
    /// Returns a consistent roster snapshot.
    fn snapshot(&self) -> Result<State, crate::roster::store::Error>;
    /// Atomically merges the received records and publishes any changes.
    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), crate::roster::store::Error>;
}

impl Backend for crate::roster::store::Roster {
    fn snapshot(&self) -> Result<State, crate::roster::store::Error> {
        crate::roster::store::Roster::snapshot(self)
    }

    fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), crate::roster::store::Error> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        crate::roster::store::Roster::apply_sync(self, records, now).map(|_| ())
    }
}

/// Bounds for a service 1 exchange.
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    /// Frame and transfer limits, no greater than the protocol maxima.
    pub frames: roster::FrameLimits,
    /// Deadline covering slot acquisition and the exchange.
    pub timeout: Duration,
    /// Maximum concurrent exchanges, at most two.
    pub concurrent: usize,
}
impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            frames: roster::FrameLimits::default(),
            timeout: Duration::from_secs(10),
            concurrent: 2,
        }
    }
}

/// A service 1 session failed.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    /// Configuration or wire data was invalid.
    #[error("invalid roster exchange")]
    Invalid,
    /// No roster synchronization service is installed on the network.
    #[error("roster synchronization is unavailable")]
    Unavailable,
    /// Both exchange slots are in use.
    #[error("roster exchange capacity reached")]
    Busy,
    /// The exchange exceeded its deadline.
    #[error("roster exchange timed out")]
    Timeout,
    /// A stream operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// A multiplexed session operation failed.
    #[error(transparent)]
    Mux(#[from] crate::mux::SessionError),
    /// Selecting or connecting a network peer failed.
    #[error(transparent)]
    Network(#[from] crate::network::Error),
    /// A roster read, merge, or save failed.
    #[error(transparent)]
    Roster(#[from] crate::roster::store::Error),
}

struct ResetOnDrop {
    stream: crate::mux::Stream,
    armed: bool,
}
impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.stream.reset(crate::mux::CODE_CANCEL);
        }
    }
}

/// A bounded service 1 exchange handler for one connection.
pub struct Session<B> {
    backend: Arc<B>,
    config: SessionConfig,
    slots: Arc<Semaphore>,
}
impl<B> std::fmt::Debug for Session<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
impl<B: Backend> Session<B> {
    /// Creates a session with caller-selected limits and timeout.
    pub fn new(backend: Arc<B>, config: SessionConfig) -> Result<Self, ExchangeError> {
        roster::FrameCodec::new(config.frames).map_err(|_| ExchangeError::Invalid)?;
        if config.concurrent == 0
            || config.concurrent > 2
            || config.timeout.is_zero()
            || std::time::Instant::now()
                .checked_add(config.timeout)
                .is_none()
        {
            return Err(ExchangeError::Invalid);
        }
        Ok(Self {
            backend,
            config,
            slots: Arc::new(Semaphore::new(config.concurrent)),
        })
    }

    /// Runs an exchange, waiting for a slot within the configured deadline.
    /// The caller resets its stream if this returns an error.
    pub async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        opener: bool,
    ) -> Result<(), ExchangeError> {
        tokio::time::timeout(self.config.timeout, async {
            let _permit = self
                .slots
                .acquire()
                .await
                .map_err(|_| ExchangeError::Invalid)?;
            exchange_inner(stream, self.backend.as_ref(), self.config.frames, opener).await
        })
        .await
        .map_err(|_| ExchangeError::Timeout)?
    }

    pub(crate) fn try_reserve(&self) -> Result<tokio::sync::OwnedSemaphorePermit, ExchangeError> {
        self.slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ExchangeError::Busy)
    }

    pub(crate) async fn serve_reserved(
        &self,
        stream: crate::mux::Stream,
        _permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let mut guard = ResetOnDrop {
            stream,
            armed: true,
        };
        let result = tokio::time::timeout(
            self.config.timeout,
            exchange_inner(
                &mut guard.stream,
                self.backend.as_ref(),
                self.config.frames,
                false,
            ),
        )
        .await;
        guard.armed = !matches!(result, Ok(Ok(())));
    }

    /// Serves one incoming mux stream and resets it on refusal, error, or timeout.
    pub async fn serve_mux(&self, stream: crate::mux::Stream) -> Result<(), ExchangeError> {
        let mut guard = ResetOnDrop {
            stream,
            armed: true,
        };
        let result = self.serve(&mut guard.stream).await;
        guard.armed = result.is_err();
        result
    }

    /// Opens and completes an exchange over an authenticated connection.
    /// Slot acquisition and opening the service stream share the deadline.
    pub async fn sync_connection(
        &self,
        conn: &crate::connection::Conn,
    ) -> Result<(), ExchangeError> {
        self.connection_exchange(conn, false).await
    }

    /// Opens an automatic exchange only when a slot is immediately available.
    pub async fn initiate_connection(
        &self,
        conn: &crate::connection::Conn,
    ) -> Result<(), ExchangeError> {
        self.connection_exchange(conn, true).await
    }

    async fn connection_exchange(
        &self,
        conn: &crate::connection::Conn,
        immediate: bool,
    ) -> Result<(), ExchangeError> {
        let deadline = tokio::time::Instant::now()
            .checked_add(self.config.timeout)
            .ok_or(ExchangeError::Invalid)?;
        let _permit = if immediate {
            self.slots.try_acquire().map_err(|_| ExchangeError::Busy)?
        } else {
            tokio::time::timeout_at(deadline, self.slots.acquire())
                .await
                .map_err(|_| ExchangeError::Timeout)?
                .map_err(|_| ExchangeError::Invalid)?
        };
        let stream = tokio::time::timeout_at(deadline, conn.session().open_service_stream(1))
            .await
            .map_err(|_| ExchangeError::Timeout)??;
        let mut guard = ResetOnDrop {
            stream,
            armed: true,
        };
        let result = tokio::time::timeout_at(
            deadline,
            exchange_inner(
                &mut guard.stream,
                self.backend.as_ref(),
                self.config.frames,
                true,
            ),
        )
        .await
        .map_err(|_| ExchangeError::Timeout)
        .and_then(|result| result);
        guard.armed = result.is_err();
        result
    }

    /// Runs an incoming exchange, refusing immediately when all slots are in use.
    /// The caller resets its stream if this returns an error.
    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<(), ExchangeError> {
        let _permit = self.slots.try_acquire().map_err(|_| ExchangeError::Busy)?;
        tokio::time::timeout(
            self.config.timeout,
            exchange_inner(stream, self.backend.as_ref(), self.config.frames, false),
        )
        .await
        .map_err(|_| ExchangeError::Timeout)?
    }

    /// Runs an automatic outgoing exchange only if a slot is immediately free.
    /// The caller resets its stream if this returns an error.
    pub async fn initiate<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<(), ExchangeError> {
        let _permit = self.slots.try_acquire().map_err(|_| ExchangeError::Busy)?;
        tokio::time::timeout(
            self.config.timeout,
            exchange_inner(stream, self.backend.as_ref(), self.config.frames, true),
        )
        .await
        .map_err(|_| ExchangeError::Timeout)?
    }
}

async fn read_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
    limit: usize,
) -> Result<Vec<u8>, ExchangeError> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let len = u32::from_be_bytes(header) as usize;
    if len > limit {
        return Err(ExchangeError::Invalid);
    }
    let mut frame = vec![0; len + 4];
    frame[..4].copy_from_slice(&header);
    stream.read_exact(&mut frame[4..]).await?;
    Ok(frame)
}

async fn receive<S: AsyncRead + Unpin, B: Backend>(
    stream: &mut S,
    backend: &B,
    limits: roster::FrameLimits,
) -> Result<(), ExchangeError> {
    let mut records = Vec::new();
    loop {
        let mut frame = read_frame(stream, limits.frame).await?;
        let frame_len = frame.len();
        // A synthetic empty final batch permits validating one non-final frame
        // with the existing strict codec without buffering the whole transfer.
        frame.extend_from_slice(&[0; 4]);
        let codec = roster::FrameCodec::new(roster::FrameLimits {
            records: limits.records - records.len(),
            ..limits
        })
        .map_err(|_| ExchangeError::Invalid)?;
        let (batch, used) = codec
            .decode_records(&frame)
            .map_err(|_| ExchangeError::Invalid)?;
        records.extend(batch);
        if used == frame_len {
            break;
        }
    }
    backend.apply_sync(&records)?;
    Ok(())
}

async fn send_summary<S: AsyncWrite + Unpin, B: Backend>(
    stream: &mut S,
    backend: &B,
    codec: &roster::FrameCodec,
) -> Result<(), ExchangeError> {
    let snapshot = backend.snapshot()?;
    let frame = codec
        .encode_frame(&summary(&snapshot))
        .map_err(|_| ExchangeError::Invalid)?;
    codec
        .decode_summary(&frame)
        .map_err(|_| ExchangeError::Invalid)?;
    stream.write_all(&frame).await?;
    Ok(())
}

async fn send_records<S: AsyncWrite + Unpin>(
    stream: &mut S,
    codec: &roster::FrameCodec,
    limits: roster::FrameLimits,
    records: &[Vec<u8>],
) -> Result<(), ExchangeError> {
    if records.len() > limits.records {
        return Err(ExchangeError::Invalid);
    }
    let mut offset = 0;
    loop {
        let mut count = limits.batch.min(records.len() - offset);
        while count > 0 {
            let mut size = if offset + count < records.len() {
                2usize
            } else {
                0
            };
            for record in &records[offset..offset + count] {
                size = size
                    .saturating_add(1)
                    .saturating_add(prost::length_delimiter_len(record.len()))
                    .saturating_add(record.len());
            }
            if size <= limits.frame {
                break;
            }
            count -= 1;
        }
        if count == 0 && offset < records.len() {
            return Err(ExchangeError::Invalid);
        }
        let batch = crate::proto::v1::RosterRecords {
            records: records[offset..offset + count]
                .iter()
                .map(|record| record.clone().into())
                .collect(),
            more: offset + count < records.len(),
        };
        let frame = codec
            .encode_frame(&batch)
            .map_err(|_| ExchangeError::Invalid)?;
        stream.write_all(&frame).await?;
        offset += count;
        if offset == records.len() {
            return Ok(());
        }
    }
}

async fn exchange_inner<S: AsyncRead + AsyncWrite + Unpin, B: Backend>(
    stream: &mut S,
    backend: &B,
    limits: roster::FrameLimits,
    opener: bool,
) -> Result<(), ExchangeError> {
    let codec = roster::FrameCodec::new(limits).map_err(|_| ExchangeError::Invalid)?;
    if opener {
        send_summary(stream, backend, &codec).await?;
        receive(stream, backend, limits).await?;
    }
    let frame = read_frame(stream, limits.frame).await?;
    let (remote, _) = codec
        .decode_summary(&frame)
        .map_err(|_| ExchangeError::Invalid)?;
    let snapshot = backend.snapshot()?;
    let records = differing_records(&snapshot, &remote);
    send_records(stream, &codec, limits, &records).await?;
    if !opener {
        send_summary(stream, backend, &codec).await?;
        receive(stream, backend, limits).await?;
    }
    stream.shutdown().await?;
    let mut extra = [0; 1];
    if stream.read(&mut extra).await? != 0 {
        return Err(ExchangeError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod exchange_tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::io::duplex;

    struct Memory {
        state: Mutex<State>,
        now: i64,
    }
    impl Backend for Memory {
        fn snapshot(&self) -> Result<State, crate::roster::store::Error> {
            Ok(self.state.lock().unwrap().clone())
        }
        fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), crate::roster::store::Error> {
            apply_records(&mut self.state.lock().unwrap(), records, self.now).unwrap();
            Ok(())
        }
    }
    fn fixture() -> (Arc<Memory>, Arc<Memory>) {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/vectors/roster/merge.json"))
                .unwrap();
        let network: [u8; 32] = hex::decode(data["network_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let step = &data["scenarios"][0]["steps"][0];
        let now = step["now"].as_i64().unwrap();
        let input: Vec<Vec<u8>> = step["apply"]
            .as_array()
            .unwrap()
            .iter()
            .take(3)
            .map(|v| hex::decode(v.as_str().unwrap()).unwrap())
            .collect();
        let mut source = State::new(network, "keywire").unwrap();
        source.apply(&input, now).unwrap();
        let empty = State::new(network, "keywire").unwrap();
        (
            Arc::new(Memory {
                state: Mutex::new(source),
                now,
            }),
            Arc::new(Memory {
                state: Mutex::new(empty),
                now,
            }),
        )
    }
    #[tokio::test]
    async fn exchanges_rosters_in_both_directions() {
        let (left, right) = fixture();
        let a = Session::new(left.clone(), SessionConfig::default()).unwrap();
        let b = Session::new(right.clone(), SessionConfig::default()).unwrap();
        let (mut x, mut y) = duplex(1024);
        let (one, two) = tokio::join!(a.exchange(&mut x, true), b.serve(&mut y));
        one.unwrap();
        two.unwrap();
        assert_eq!(
            left.snapshot().unwrap().records(),
            right.snapshot().unwrap().records()
        );
    }
    #[tokio::test]
    async fn refuses_oversized_header_before_reading_body() {
        let (_, backend) = fixture();
        let (mut a, mut b) = duplex(16);
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        a.write_all(&[42]).await.unwrap();
        assert!(matches!(
            receive(&mut b, backend.as_ref(), roster::FrameLimits::default()).await,
            Err(ExchangeError::Invalid)
        ));
        let mut byte = [0];
        b.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, [42]);
    }
    #[tokio::test]
    async fn refuses_malformed_batches_and_transfer_overflow() {
        use crate::proto::v1::RosterRecords;
        let (_, backend) = fixture();
        let limits = roster::FrameLimits {
            records: 1,
            ..Default::default()
        };
        for batch in [
            RosterRecords {
                records: vec![],
                more: true,
            },
            RosterRecords {
                records: vec![vec![1].into(), vec![2].into()],
                more: false,
            },
        ] {
            let frame = roster::encode_frame(&batch).unwrap();
            let (mut a, mut b) = duplex(1024);
            a.write_all(&frame).await.unwrap();
            assert!(matches!(
                receive(&mut b, backend.as_ref(), limits).await,
                Err(ExchangeError::Invalid)
            ));
        }
    }
    #[tokio::test]
    async fn incoming_exchange_refuses_malformed_summaries() {
        use crate::proto::v1::SignerDigest;
        let (_, backend) = fixture();
        let session = Session::new(backend.clone(), SessionConfig::default()).unwrap();
        let digest = |signer: u8, seq: u64| SignerDigest {
            signer: vec![signer; 32].into(),
            max_seq: seq,
            digest: vec![0; 32].into(),
        };
        let mut short_signer = digest(1, 1);
        short_signer.signer = vec![1; 31].into();
        let mut short_digest = digest(1, 1);
        short_digest.digest = vec![0; 31].into();
        let cases = [
            vec![short_signer],
            vec![short_digest],
            vec![digest(1, 0)],
            vec![digest(1, 1), digest(1, 1)],
            vec![digest(2, 1), digest(1, 1)],
            (0..33).map(|i| digest(i, 1)).collect(),
        ];
        let original = backend.snapshot().unwrap().records();
        for signers in cases {
            let frame = roster::encode_frame(&RosterSummary { signers }).unwrap();
            let (mut sender, mut receiver) = duplex(4096);
            sender.write_all(&frame).await.unwrap();
            assert!(matches!(
                session.serve(&mut receiver).await,
                Err(ExchangeError::Invalid)
            ));
            assert_eq!(backend.snapshot().unwrap().records(), original);
        }
    }
    #[tokio::test]
    async fn accepts_many_batches_and_rejects_cumulative_overflow() {
        struct Counter(std::sync::atomic::AtomicUsize);
        impl Backend for Counter {
            fn snapshot(&self) -> Result<State, crate::roster::store::Error> {
                Ok(State::new([0; 32], "keywire").unwrap())
            }
            fn apply_sync(&self, records: &[Vec<u8>]) -> Result<(), crate::roster::store::Error> {
                self.0
                    .store(records.len(), std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }
        let backend = Counter(std::sync::atomic::AtomicUsize::new(0));
        let input = vec![vec![42]; roster::RECORD_LIMIT];
        let bytes = roster::encode_records(&input).unwrap();
        let (mut a, mut b) = duplex(bytes.len());
        a.write_all(&bytes).await.unwrap();
        receive(&mut b, &backend, roster::FrameLimits::default())
            .await
            .unwrap();
        assert_eq!(
            backend.0.load(std::sync::atomic::Ordering::SeqCst),
            roster::RECORD_LIMIT
        );

        let batch = crate::proto::v1::RosterRecords {
            records: vec![vec![42].into(); 60],
            more: true,
        };
        let bytes = roster::encode_frame(&batch).unwrap().repeat(35);
        let (mut a, mut b) = duplex(bytes.len());
        a.write_all(&bytes).await.unwrap();
        assert!(matches!(
            receive(&mut b, &backend, roster::FrameLimits::default()).await,
            Err(ExchangeError::Invalid)
        ));
        assert_eq!(
            backend.0.load(std::sync::atomic::Ordering::SeqCst),
            roster::RECORD_LIMIT
        );
    }
    #[tokio::test]
    async fn sends_bounded_batches_matching_the_reference_codec() {
        for (count, size, frame) in [
            (0, 0, roster::FRAME_LIMIT),
            (1, 1024, roster::FRAME_LIMIT),
            (61, 1024, roster::FRAME_LIMIT),
            (roster::RECORD_LIMIT, 1024, roster::FRAME_LIMIT),
            (7, 30, 64),
        ] {
            let limits = roster::FrameLimits {
                frame,
                ..Default::default()
            };
            let codec = roster::FrameCodec::new(limits).unwrap();
            let records = vec![vec![42; size]; count];
            let expected = codec.encode_records(&records).unwrap();
            let (mut writer, mut reader) = duplex(128);
            let (sent, received) = tokio::join!(
                async {
                    send_records(&mut writer, &codec, limits, &records).await?;
                    writer.shutdown().await?;
                    Ok::<_, ExchangeError>(())
                },
                async {
                    let mut wire = Vec::new();
                    reader.read_to_end(&mut wire).await.unwrap();
                    wire
                }
            );
            sent.unwrap();
            assert_eq!(received, expected, "count={count}, frame={frame}");
            let (decoded, consumed) = codec.decode_records(&received).unwrap();
            assert_eq!(decoded, records);
            assert_eq!(consumed, received.len());
        }
    }

    #[tokio::test]
    async fn send_refuses_transfer_and_single_record_limits() {
        let limits = roster::FrameLimits {
            frame: 16,
            records: 1,
            ..Default::default()
        };
        let codec = roster::FrameCodec::new(limits).unwrap();
        for records in [vec![vec![0]; 2], vec![vec![0; 16]]] {
            let (mut writer, mut reader) = duplex(128);
            assert!(matches!(
                send_records(&mut writer, &codec, limits, &records).await,
                Err(ExchangeError::Invalid)
            ));
            writer.shutdown().await.unwrap();
            let mut wire = Vec::new();
            reader.read_to_end(&mut wire).await.unwrap();
            assert!(wire.is_empty());
        }
    }

    #[tokio::test]
    async fn sends_earlier_batches_before_refusing_a_later_oversized_record() {
        let limits = roster::FrameLimits {
            frame: 16,
            records: 2,
            batch: 1,
            ..Default::default()
        };
        let codec = roster::FrameCodec::new(limits).unwrap();
        let (mut writer, mut reader) = duplex(128);
        assert!(matches!(
            send_records(&mut writer, &codec, limits, &[vec![42], vec![0; 16]]).await,
            Err(ExchangeError::Invalid)
        ));
        writer.shutdown().await.unwrap();
        let mut wire = Vec::new();
        reader.read_to_end(&mut wire).await.unwrap();
        let expected = crate::proto::v1::RosterRecords {
            records: vec![vec![42].into()],
            more: true,
        };
        assert_eq!(wire, codec.encode_frame(&expected).unwrap());
    }
    #[tokio::test]
    async fn refuses_extra_bytes_after_fin() {
        let (_, backend) = fixture();
        let session = Session::new(backend, SessionConfig::default()).unwrap();
        let (mut a, mut b) = duplex(1024);
        let task = async {
            let _summary = read_frame(&mut a, roster::FRAME_LIMIT).await.unwrap();
            a.write_all(&roster::encode_records(&[]).unwrap())
                .await
                .unwrap();
            a.write_all(&roster::encode_frame(&RosterSummary::default()).unwrap())
                .await
                .unwrap();
            let _records = read_frame(&mut a, roster::FRAME_LIMIT).await.unwrap();
            a.write_all(&[1]).await.unwrap();
            a.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(session.exchange(&mut b, true), task);
        assert!(matches!(result, Err(ExchangeError::Invalid)));
    }
    #[tokio::test]
    async fn refuses_extra_sessions_and_times_out() {
        let (_, backend) = fixture();
        let config = SessionConfig {
            concurrent: 1,
            timeout: Duration::from_millis(30),
            ..Default::default()
        };
        let session = Arc::new(Session::new(backend, config).unwrap());
        let (_peer, mut first) = duplex(32);
        let copy = session.clone();
        let running = tokio::spawn(async move { copy.serve(&mut first).await });
        tokio::task::yield_now().await;
        let (_peer2, mut second) = duplex(32);
        assert!(matches!(
            session.serve(&mut second).await,
            Err(ExchangeError::Busy)
        ));
        assert!(matches!(
            running.await.unwrap(),
            Err(ExchangeError::Timeout)
        ));
    }
    #[tokio::test]
    async fn slot_wait_times_out_and_automatic_exchange_skips_busy_session() {
        let (_, backend) = fixture();
        let config = SessionConfig {
            concurrent: 2,
            timeout: Duration::from_millis(40),
            ..Default::default()
        };
        let session = Session::new(backend, config).unwrap();
        let first = session.try_reserve().unwrap();
        let second = session.try_reserve().unwrap();
        let (_peer, mut stream) = duplex(32);
        assert!(matches!(
            session.initiate(&mut stream).await,
            Err(ExchangeError::Busy)
        ));
        let before = tokio::time::Instant::now();
        assert!(matches!(
            session.exchange(&mut stream, true).await,
            Err(ExchangeError::Timeout)
        ));
        assert!(before.elapsed() >= Duration::from_millis(30));
        drop(first);
        drop(second);
        assert!(session.try_reserve().is_ok());
    }
    #[test]
    fn rejects_timeout_that_cannot_form_a_deadline() {
        let (_, backend) = fixture();
        let config = SessionConfig {
            timeout: Duration::MAX,
            ..Default::default()
        };
        assert!(matches!(
            Session::new(backend, config),
            Err(ExchangeError::Invalid)
        ));
    }
}
