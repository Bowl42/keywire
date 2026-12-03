use keywire::{
    nodekit::knock_gate::KnockGate,
    noise::Pattern,
    pair_connection::{Approval, Pairing},
    proto::v1::PairRequest,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
fn pairing(pattern: Pattern) -> Pairing {
    Pairing {
        pattern,
        key: [1; 32],
        request: PairRequest::default(),
        code: "123456".into(),
        invite: [0; 16],
        relayed: false,
    }
}
#[tokio::test]
async fn denied_knocks_cool_down_but_invites_pass() {
    let gate = KnockGate::new(Duration::from_secs(1));
    let calls = AtomicUsize::new(0);
    let approve = |_| async {
        calls.fetch_add(1, Ordering::SeqCst);
        Approval::default()
    };
    assert!(!gate.approve(pairing(Pattern::Knock), approve).await.allow);
    assert!(!gate.approve(pairing(Pattern::Knock), approve).await.allow);
    let result = gate
        .approve(pairing(Pattern::Pair), |_| async {
            calls.fetch_add(1, Ordering::SeqCst);
            Approval {
                allow: true,
                temporary: true,
                ..Approval::default()
            }
        })
        .await;
    assert!(result.allow && result.temporary);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn cancelled_knock_releases_gate_and_starts_cooldown() {
    let gate = Arc::new(KnockGate::new(Duration::from_secs(1)));
    let (tx, rx) = tokio::sync::oneshot::channel();
    let other = gate.clone();
    let task = tokio::spawn(async move {
        other
            .approve(pairing(Pattern::Knock), |_| async {
                let _ = tx.send(());
                std::future::pending::<Approval>().await
            })
            .await
    });
    rx.await.unwrap();
    assert!(
        !gate
            .approve(pairing(Pattern::Knock), |_| async {
                Approval {
                    allow: true,
                    ..Approval::default()
                }
            })
            .await
            .allow
    );
    task.abort();
    let _ = task.await;
    assert!(
        !gate
            .approve(pairing(Pattern::Knock), |_| async {
                Approval {
                    allow: true,
                    ..Approval::default()
                }
            })
            .await
            .allow
    );
}

#[tokio::test]
async fn unrepresentable_cooldown_stays_closed_after_refusal() {
    let gate = KnockGate::new(Duration::MAX);
    assert!(
        !gate
            .approve(pairing(Pattern::Knock), |_| async { Approval::default() })
            .await
            .allow
    );
    assert!(
        !gate
            .approve(pairing(Pattern::Knock), |_| async {
                Approval {
                    allow: true,
                    ..Approval::default()
                }
            })
            .await
            .allow
    );
}

#[tokio::test]
async fn cooldown_uses_the_supplied_clock() {
    use std::sync::atomic::AtomicU64;
    use std::time::Instant;
    let gate = KnockGate::new(Duration::from_secs(10));
    let start = Instant::now();
    let elapsed = AtomicU64::new(0);
    let clock = || start + Duration::from_secs(elapsed.load(Ordering::SeqCst));
    assert!(
        !gate
            .approve_with_clock(pairing(Pattern::Knock), clock, |_| async {
                Approval::default()
            })
            .await
            .allow
    );
    elapsed.store(9, Ordering::SeqCst);
    assert!(
        !gate
            .approve_with_clock(pairing(Pattern::Knock), clock, |_| async {
                Approval {
                    allow: true,
                    ..Default::default()
                }
            })
            .await
            .allow
    );
    elapsed.store(10, Ordering::SeqCst);
    assert!(
        gate.approve_with_clock(pairing(Pattern::Knock), clock, |_| async {
            Approval {
                allow: true,
                ..Default::default()
            }
        })
        .await
        .allow
    );
}
