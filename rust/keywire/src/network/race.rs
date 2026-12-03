//! Bounded racing of direct and indirect connection attempts.
use super::Error;
use std::{future::Future, pin::Pin, time::Duration};
use tokio::sync::{mpsc, watch};

type Attempt<T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send>>;

/// A candidate owns its attempt and is told when the race is over.
pub(super) struct Candidate<T> {
    pub indirect: bool,
    pub dial: Box<dyn FnOnce(watch::Receiver<bool>) -> Attempt<T> + Send>,
}

/// The maximum roster endpoints, forwarding owners, relay addresses, and RTC path.
const MAX_CANDIDATES: usize = 6 + 32 + 2 + 1;

pub(super) async fn race<T: Send + 'static>(
    candidates: Vec<Candidate<T>>,
    head_start: Duration,
    direct_timeout: Duration,
    indirect_timeout: Duration,
) -> Result<T, Error> {
    if candidates.is_empty() {
        return Err(Error::Unreachable);
    }
    if candidates.len() > MAX_CANDIDATES {
        return Err(Error::Configuration);
    }
    let (sender, mut results) = mpsc::channel(candidates.len());
    let (cancel, _) = watch::channel(false);
    let mut direct = Vec::with_capacity(candidates.len());
    let mut indirect = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if candidate.indirect {
            indirect.push(candidate);
        } else {
            direct.push(candidate);
        }
    }
    let start = |candidate: Candidate<T>| {
        let sender = sender.clone();
        let cancel = cancel.subscribe();
        let timeout = if candidate.indirect {
            indirect_timeout
        } else {
            direct_timeout
        };
        tokio::spawn(async move {
            let result = tokio::time::timeout(timeout, (candidate.dial)(cancel))
                .await
                .unwrap_or(Err(Error::Timeout));
            let _ = sender.send((candidate.indirect, result)).await;
        });
    };
    let mut pending = direct.len();
    let mut direct_left = pending;
    for candidate in direct {
        start(candidate);
    }
    let timer = tokio::time::sleep(head_start);
    tokio::pin!(timer);
    let mut last = None;
    loop {
        if direct_left == 0 && !indirect.is_empty() {
            pending += indirect.len();
            for candidate in indirect.drain(..) {
                start(candidate);
            }
        }
        if pending == 0 {
            cancel.send_replace(true);
            return Err(last.unwrap_or(Error::Unreachable));
        }
        tokio::select! {
            _ = &mut timer, if !indirect.is_empty() => {
                pending += indirect.len();
                for candidate in indirect.drain(..) {
                    start(candidate);
                }
            }
            result = results.recv() => {
                let Some((is_indirect, result)) = result else {
                    cancel.send_replace(true);
                    return Err(last.unwrap_or(Error::Unreachable));
                };
                pending -= 1;
                if !is_indirect { direct_left -= 1; }
                match result {
                    Ok(value) => {
                        cancel.send_replace(true);
                        return Ok(value);
                    }
                    Err(error) => last = Some(error),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::time::Instant;

    fn candidate(
        indirect: bool,
        delay: Duration,
        succeeds: bool,
        started: Arc<AtomicBool>,
        ignores_cancel: bool,
    ) -> Candidate<u8> {
        Candidate {
            indirect,
            dial: Box::new(move |mut cancel| {
                Box::pin(async move {
                    started.store(true, Ordering::SeqCst);
                    if ignores_cancel {
                        tokio::time::sleep(delay).await;
                    } else {
                        tokio::select! {
                            _ = tokio::time::sleep(delay) => {}
                            _ = cancel.changed() => return Err(Error::Closed),
                        }
                    }
                    if succeeds {
                        Ok(u8::from(indirect))
                    } else {
                        Err(Error::Unreachable)
                    }
                })
            }),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn head_start_fallback_and_timeouts() {
        let head = Duration::from_millis(1500);
        let direct = Duration::from_secs(5);
        let indirect = Duration::from_secs(10);
        let flag = || Arc::new(AtomicBool::new(false));
        let relay_started = flag();
        let now = Instant::now();
        let result = race(
            vec![
                candidate(false, Duration::from_millis(200), true, flag(), false),
                candidate(true, Duration::ZERO, true, relay_started.clone(), false),
            ],
            head,
            direct,
            indirect,
        )
        .await
        .unwrap();
        assert_eq!(result, 0);
        assert_eq!(now.elapsed(), Duration::from_millis(200));
        assert!(!relay_started.load(Ordering::SeqCst));
        let now = Instant::now();
        assert_eq!(
            race(
                vec![
                    candidate(false, Duration::from_secs(60), false, flag(), false),
                    candidate(true, Duration::from_millis(100), true, flag(), false)
                ],
                head,
                direct,
                indirect
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(now.elapsed(), head + Duration::from_millis(100));
        let now = Instant::now();
        assert_eq!(
            race(
                vec![
                    candidate(false, Duration::from_millis(10), false, flag(), false),
                    candidate(true, Duration::ZERO, true, flag(), false)
                ],
                head,
                direct,
                indirect
            )
            .await
            .unwrap(),
            1
        );
        assert_eq!(now.elapsed(), Duration::from_millis(10));
        let now = Instant::now();
        assert!(matches!(
            race(
                vec![
                    candidate(false, Duration::from_secs(60), false, flag(), false),
                    candidate(true, Duration::from_secs(60), false, flag(), false)
                ],
                head,
                direct,
                indirect
            )
            .await,
            Err(Error::Timeout)
        ));
        assert_eq!(now.elapsed(), head + indirect);
    }

    #[tokio::test(start_paused = true)]
    async fn late_attempt_is_allowed_to_finish_after_winner() {
        let started = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicBool::new(false));
        let end = completed.clone();
        let late = Candidate {
            indirect: false,
            dial: Box::new(move |_| {
                Box::pin(async move {
                    started.store(true, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    end.store(true, Ordering::SeqCst);
                    Ok(2)
                })
            }),
        };
        let first = candidate(
            false,
            Duration::from_millis(100),
            true,
            Arc::new(AtomicBool::new(false)),
            false,
        );
        assert_eq!(
            race(
                vec![first, late],
                Duration::from_secs(1),
                Duration::from_secs(5),
                Duration::from_secs(10)
            )
            .await
            .unwrap(),
            0
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(completed.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn indirect_only_starts_immediately_and_candidate_count_is_bounded() {
        let now = Instant::now();
        let started = Arc::new(AtomicBool::new(false));
        assert_eq!(
            race(
                vec![candidate(
                    true,
                    Duration::ZERO,
                    true,
                    started.clone(),
                    false
                )],
                Duration::from_secs(2),
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .await
            .unwrap(),
            1
        );
        assert!(started.load(Ordering::SeqCst));
        assert_eq!(now.elapsed(), Duration::ZERO);
        let candidates = (0..=MAX_CANDIDATES)
            .map(|_| candidate(false, Duration::ZERO, true, started.clone(), false))
            .collect();
        assert!(matches!(
            race(
                candidates,
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(1)
            )
            .await,
            Err(Error::Configuration)
        ));
        assert!(matches!(
            race::<u8>(
                Vec::new(),
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(1)
            )
            .await,
            Err(Error::Unreachable)
        ));
    }
}
