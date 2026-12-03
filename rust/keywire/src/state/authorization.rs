//! Bounded asynchronous State authorization checks.
use super::{
    limits::{self, Limits},
    query_server::QueryContext,
};
use crate::network::Peer;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{sync::Semaphore, time::Instant};

type Reason = Arc<dyn std::error::Error + Send + Sync>;
type CheckFuture = Pin<Box<dyn Future<Output = Result<(), Option<Reason>>> + Send>>;
type Check = Arc<dyn Fn(QueryContext, AuthRequest) -> CheckFuture + Send + Sync>;
/// The kind of State request being authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Follow a collection.
    Subscribe,
    /// Follow a log.
    SubscribeLog,
    /// Read log history.
    ReadLog,
    /// Execute a command.
    Command,
    /// Read a command outcome.
    ReadOutcome,
    /// Execute a query.
    Query,
    /// Read a blob.
    ReadBlob,
    /// Write a blob.
    WriteBlob,
    /// Open a channel.
    OpenChannel,
}
/// Information presented to an authorization callback.
#[derive(Debug, Clone)]
pub struct AuthRequest {
    /// The currently admitted peer.
    pub peer: Peer,
    /// Request kind.
    pub kind: Kind,
    /// Collection, route, log, blob, or prefix name.
    pub name: String,
}
/// An authorization refusal.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The callback refused or panicked.
    #[error("state authorization refused")]
    Refused,
    /// The authorization callback supplied a reason for refusing the request.
    #[error("state authorization refused: {0}")]
    Rejected(#[source] Arc<dyn std::error::Error + Send + Sync>),
    /// The check exceeded its timeout.
    #[error("state authorization timed out")]
    Timeout,
    /// Too many checks already wait for a slot.
    #[error("state authorization queue full")]
    QueueFull,
    /// An invalid concurrency or timeout limit was supplied.
    #[error("invalid authorization limits")]
    Limits,
}
impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Refused, Self::Refused)
            | (Self::Timeout, Self::Timeout)
            | (Self::QueueFull, Self::QueueFull)
            | (Self::Limits, Self::Limits) => true,
            (Self::Rejected(a), Self::Rejected(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}
impl Eq for Error {}
impl Error {
    /// Return the callback's original refusal reason, when one was supplied.
    pub fn reason(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)> {
        match self {
            Self::Rejected(reason) => Some(reason.as_ref()),
            _ => None,
        }
    }
}
/// Runs bounded checks, retaining callback slots until callbacks return.
pub struct Authorizer {
    callback: Check,
    timeout: Duration,
    slots: Arc<Semaphore>,
    waiting: Arc<Semaphore>,
}
impl std::fmt::Debug for Authorizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorizer")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}
impl Authorizer {
    /// Construct an authorizer with State limits and the Go timeout bounds.
    pub fn new<F, Fut>(limits: Limits, timeout: Duration, callback: F) -> Result<Self, Error>
    where
        F: Fn(QueryContext, AuthRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        Self::from_callback(
            limits,
            timeout,
            Arc::new(move |ctx, request| {
                let future = callback(ctx, request);
                Box::pin(async move { if future.await { Ok(()) } else { Err(None) } })
            }),
        )
    }
    /// Construct an authorizer whose callback can retain a refusal reason.
    ///
    /// The reason is available locally and is never sent to the peer.
    pub fn new_with_reason<F, Fut, E>(
        limits: Limits,
        timeout: Duration,
        callback: F,
    ) -> Result<Self, Error>
    where
        F: Fn(QueryContext, AuthRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::from_callback(
            limits,
            timeout,
            Arc::new(move |ctx, request| {
                let future = callback(ctx, request);
                Box::pin(async move {
                    future
                        .await
                        .map_err(|error| Some(Arc::new(error) as Reason))
                })
            }),
        )
    }
    fn from_callback(limits: Limits, timeout: Duration, callback: Check) -> Result<Self, Error> {
        let limits = limits
            .with_defaults()
            .map_err(|_: limits::Error| Error::Limits)?;
        let timeout = if timeout.is_zero() {
            Duration::from_secs(5)
        } else {
            timeout
        };
        if !(Duration::from_millis(1)..=Duration::from_secs(60)).contains(&timeout) {
            return Err(Error::Limits);
        }
        Ok(Self {
            callback,
            timeout,
            slots: Arc::new(Semaphore::new(limits.authorizing as usize)),
            waiting: Arc::new(Semaphore::new(limits.authorize_queue as usize)),
        })
    }
    /// Ask the callback; a timeout covers both queueing and the callback.
    ///
    /// Cancelling this future signals the callback. A callback that continues
    /// running retains its slot until it returns.
    pub async fn ask(&self, request: AuthRequest) -> Result<(), Error> {
        let due = Instant::now() + self.timeout;
        let permit = match self.slots.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let waiting = self
                    .waiting
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::QueueFull)?;
                let slot = tokio::time::timeout_at(due, self.slots.clone().acquire_owned()).await;
                drop(waiting);
                match slot {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => return Err(Error::Refused),
                    Err(_) => return Err(Error::Timeout),
                }
            }
        };
        let (cancel, receiver) = tokio::sync::watch::channel(false);
        let context = QueryContext {
            cancelled: receiver,
            deadline: Some(due),
        };
        let callback = self.callback.clone();
        let mut task = tokio::spawn(async move {
            let _permit = permit;
            callback(context, request).await
        });
        let result = tokio::time::timeout_at(due, &mut task).await;
        cancel.send_replace(true);
        match result {
            Err(_) => Err(Error::Timeout),
            Ok(Ok(Ok(()))) if Instant::now() < due => Ok(()),
            Ok(Ok(Ok(()))) => Err(Error::Timeout),
            Ok(Ok(Err(Some(reason)))) => Err(Error::Rejected(reason)),
            Ok(Ok(Err(None))) | Ok(Err(_)) => Err(Error::Refused),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::state::Role;
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn request() -> AuthRequest {
        AuthRequest {
            peer: Peer {
                key: [1; 32],
                role: Role::Member,
                name: "peer".into(),
                node: [0; 16],
                forwarded: false,
                relayed: false,
                guest: None,
            },
            kind: Kind::Query,
            name: "route".into(),
        }
    }
    #[tokio::test]
    async fn queue_and_running_callbacks_are_bounded() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let entered_cb = entered.clone();
        let release_cb = release.clone();
        let auth = Arc::new(
            Authorizer::new(
                Limits {
                    authorizing: 1,
                    authorize_queue: 1,
                    ..Default::default()
                },
                Duration::from_secs(1),
                move |_, _| {
                    let entered = entered_cb.clone();
                    let release = release_cb.clone();
                    async move {
                        entered.notify_one();
                        release.notified().await;
                        true
                    }
                },
            )
            .unwrap(),
        );
        let a = auth.clone();
        let first = tokio::spawn(async move { a.ask(request()).await });
        entered.notified().await;
        let a = auth.clone();
        let second = tokio::spawn(async move { a.ask(request()).await });
        tokio::time::timeout(Duration::from_secs(1), async {
            while auth.waiting.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(auth.ask(request()).await, Err(Error::QueueFull));
        release.notify_one();
        assert_eq!(first.await.unwrap(), Ok(()));
        entered.notified().await;
        release.notify_one();
        assert_eq!(second.await.unwrap(), Ok(()));
    }
    #[tokio::test]
    async fn timed_out_callback_keeps_slot_and_receives_cancellation() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let cancellations = Arc::new(AtomicUsize::new(0));
        let e = entered.clone();
        let r = release.clone();
        let c = cancellations.clone();
        let auth = Authorizer::new(
            Limits {
                authorizing: 1,
                authorize_queue: 1,
                ..Default::default()
            },
            Duration::from_millis(20),
            move |mut ctx, _| {
                let e = e.clone();
                let r = r.clone();
                let c = c.clone();
                async move {
                    e.notify_one();
                    ctx.cancelled().await;
                    c.fetch_add(1, Ordering::SeqCst);
                    r.notified().await;
                    true
                }
            },
        )
        .unwrap();
        assert_eq!(auth.ask(request()).await, Err(Error::Timeout));
        tokio::time::timeout(Duration::from_secs(1), async {
            while cancellations.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(auth.slots.available_permits(), 0);
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), async {
            while auth.slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancelled_caller_signals_callback_and_retains_its_slot() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let auth = Arc::new(
            Authorizer::new(
                Limits {
                    authorizing: 1,
                    authorize_queue: 1,
                    ..Default::default()
                },
                Duration::from_secs(2),
                {
                    let entered = entered.clone();
                    let cancelled = cancelled.clone();
                    let release = release.clone();
                    move |mut ctx, _| {
                        let entered = entered.clone();
                        let cancelled = cancelled.clone();
                        let release = release.clone();
                        async move {
                            entered.notify_one();
                            ctx.cancelled().await;
                            cancelled.notify_one();
                            release.notified().await;
                            true
                        }
                    }
                },
            )
            .unwrap(),
        );
        let first = tokio::spawn({
            let auth = auth.clone();
            async move { auth.ask(request()).await }
        });
        entered.notified().await;
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_secs(1), cancelled.notified())
            .await
            .unwrap();
        assert_eq!(auth.slots.available_permits(), 0);
        let waiting = tokio::spawn({
            let auth = auth.clone();
            async move { auth.ask(request()).await }
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while auth.waiting.available_permits() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(auth.ask(request()).await, Err(Error::QueueFull));
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert_eq!(auth.waiting.available_permits(), 1);
        assert_eq!(auth.slots.available_permits(), 0);
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(1), async {
            while auth.slots.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fallible_authorizer_preserves_the_original_reason() {
        #[derive(Debug, thiserror::Error)]
        #[error("application policy refused the request")]
        struct PolicyRefusal;
        let auth =
            Authorizer::new_with_reason(Limits::default(), Duration::from_secs(1), |_, _| async {
                Err::<(), _>(PolicyRefusal)
            })
            .unwrap();
        let error = auth.ask(request()).await.unwrap_err();
        assert!(
            error
                .reason()
                .is_some_and(|reason| reason.is::<PolicyRefusal>())
        );
        assert!(std::error::Error::source(&error).is_some());
        let allowed =
            Authorizer::new_with_reason(Limits::default(), Duration::from_secs(1), |_, _| async {
                Ok::<(), PolicyRefusal>(())
            })
            .unwrap();
        assert_eq!(allowed.ask(request()).await, Ok(()));
        let refused = Authorizer::new(Limits::default(), Duration::from_secs(1), |_, _| async {
            false
        })
        .unwrap();
        assert_eq!(refused.ask(request()).await, Err(Error::Refused));
        assert!(Error::Refused.reason().is_none());
    }
}
