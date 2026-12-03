//! Bounded exchange of WebRTC session descriptions on a message path.

use crate::{path::Path, rtc};
use std::{io, time::Duration};
use thiserror::Error;

/// Errors while exchanging a WebRTC session description.
#[derive(Debug, Error)]
pub enum Error {
    /// The configured size or deadline is invalid.
    #[error("rtc: invalid signalling configuration")]
    InvalidConfig,
    /// The peer's session description was too large or was not UTF-8.
    #[error("rtc: invalid session description")]
    Description,
    /// Signalling did not finish within its deadline.
    #[error("rtc: signalling timed out")]
    Timeout,
    /// The signalling path failed.
    #[error("rtc: signalling failed: {0}")]
    Io(#[from] io::Error),
}

/// Send one UTF-8 SDP message using a bounded signalling path.
///
/// A timeout, invalid size or path failure closes the path.
pub async fn send<P: Path>(path: &P, description: &str, config: &rtc::Config) -> Result<(), Error> {
    if config.validate().is_err() {
        return Err(Error::InvalidConfig);
    }
    if description.len() > config.max_description {
        let _ = path.close().await;
        return Err(Error::Description);
    }
    match tokio::time::timeout(config.setup_timeout, path.send(description.as_bytes())).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            let _ = path.close().await;
            Err(Error::Io(error))
        }
        Err(_) => {
            let _ = path.close().await;
            Err(Error::Timeout)
        }
    }
}

/// Receive one UTF-8 SDP message, checking its size before reading the body.
///
/// The path must enforce the size of the supplied buffer before reading a
/// message, as [`crate::path::FramedStream`] does. Failure closes the path.
pub async fn receive<P: Path>(path: &P, config: &rtc::Config) -> Result<String, Error> {
    if config.validate().is_err() {
        return Err(Error::InvalidConfig);
    }
    let mut bytes = vec![0; config.max_description];
    match tokio::time::timeout(config.setup_timeout, path.receive(&mut bytes)).await {
        Ok(Ok(size)) if size <= bytes.len() => {
            bytes.truncate(size);
            match String::from_utf8(bytes) {
                Ok(sdp) => Ok(sdp),
                Err(_) => {
                    let _ = path.close().await;
                    Err(Error::Description)
                }
            }
        }
        Ok(Ok(_)) => {
            let _ = path.close().await;
            Err(Error::Description)
        }
        Ok(Err(error)) => {
            let _ = path.close().await;
            Err(Error::Io(error))
        }
        Err(_) => {
            let _ = path.close().await;
            Err(Error::Timeout)
        }
    }
}

/// Exchange an offer and answer over a signalling path as the offerer.
///
/// A single deadline covers both messages, and the path is closed afterwards.
pub async fn offer<P: Path>(path: &P, sdp: &str, config: &rtc::Config) -> Result<String, Error> {
    exchange(path, config.setup_timeout, async {
        send(path, sdp, config).await?;
        receive(path, config).await
    })
    .await
}

/// Receive an offer, obtain an answer, and send it on the signalling path.
///
/// A single deadline covers both messages and the callback; the path closes
/// afterwards whether the exchange succeeds or fails.
pub async fn answer<P, F, Fut>(path: &P, config: &rtc::Config, respond: F) -> Result<(), Error>
where
    P: Path,
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<String, Error>>,
{
    exchange(path, config.setup_timeout, async {
        let sdp = receive(path, config).await?;
        let answer = respond(sdp).await?;
        send(path, &answer, config).await
    })
    .await
}

async fn exchange<P, F, T>(path: &P, timeout: Duration, operation: F) -> Result<T, Error>
where
    P: Path,
    F: std::future::Future<Output = Result<T, Error>>,
{
    let result = tokio::time::timeout(timeout, operation)
        .await
        .unwrap_or(Err(Error::Timeout));
    let _ = path.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::FramedStream;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn offer_and_answer_exchange_complete_descriptions() {
        let (a, b) = tokio::io::duplex(512);
        let a = FramedStream::new(a);
        let b = FramedStream::new(b);
        let config = rtc::Config::default();
        let (offered, answered) = tokio::join!(
            offer(&a, "v=0\r\no=offer\r\n", &config),
            answer(&b, &config, |offer| async move {
                assert_eq!(offer, "v=0\r\no=offer\r\n");
                Ok("v=0\r\no=answer\r\n".to_owned())
            })
        );
        assert_eq!(offered.unwrap(), "v=0\r\no=answer\r\n");
        answered.unwrap();
    }

    #[tokio::test]
    async fn rejects_length_before_reading_body() {
        let (mut peer, local) = tokio::io::duplex(16);
        let path = FramedStream::new(local);
        peer.write_all(&((rtc::MAX_DESCRIPTION as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            receive(&path, &rtc::Config::default()),
        )
        .await;
        assert!(matches!(result, Ok(Err(Error::Io(_)))));
    }

    #[tokio::test]
    async fn refuses_invalid_text_and_oversized_writes() {
        let (a, mut b) = tokio::io::duplex(64);
        let path = FramedStream::new(a);
        b.write_all(&1u32.to_be_bytes()).await.unwrap();
        b.write_all(&[0xff]).await.unwrap();
        assert!(matches!(
            receive(&path, &rtc::Config::default()).await,
            Err(Error::Description)
        ));
        let (a, _b) = tokio::io::duplex(64);
        let path = FramedStream::new(a);
        let config = rtc::Config {
            max_description: 1,
            ..rtc::Config::default()
        };
        assert!(matches!(
            send(&path, "ab", &config).await,
            Err(Error::Description)
        ));
    }

    #[tokio::test]
    async fn setup_timeout_closes_a_waiting_path() {
        let (a, _b) = tokio::io::duplex(64);
        let path = FramedStream::new(a);
        let config = rtc::Config {
            setup_timeout: Duration::from_millis(10),
            ..rtc::Config::default()
        };
        assert!(matches!(receive(&path, &config).await, Err(Error::Timeout)));
        assert!(path.send(b"after timeout").await.is_err());
    }
}
