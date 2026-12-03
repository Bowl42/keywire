use keywire::{
    nodekit::pairings::{Error, Pairings},
    noise::Pattern,
    pair_connection::Pairing,
    proto::v1::PairRequest,
};
fn pairing(key: u8, code: &str) -> Pairing {
    Pairing {
        pattern: Pattern::Knock,
        key: [key; 32],
        request: PairRequest::default(),
        code: code.into(),
        invite: [0; 16],
        relayed: false,
    }
}
#[tokio::test]
async fn bounded_unique_decisions_and_cancellation() {
    let list = Pairings::new(2).unwrap();
    let mut changes = list.watch();
    let first = {
        let list = list.clone();
        tokio::spawn(async move { list.approve(pairing(1, "111111"), None).await.allow })
    };
    changes.changed().await.unwrap();
    let second = {
        let list = list.clone();
        tokio::spawn(async move { list.approve(pairing(2, "111111"), None).await.allow })
    };
    changes.changed().await.unwrap();
    assert!(!list.approve(pairing(3, "333333"), None).await.allow);
    let pending = list.list().unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].pairing.key, [1; 32]);
    assert_eq!(list.answer_code("111111", true), Err(Error::AmbiguousCode));
    assert_eq!(list.answer_code("999999", true), Err(Error::NoPairing));
    assert!(list.answer(pending[0].id, true).unwrap());
    assert!(!list.answer(pending[0].id, false).unwrap());
    assert!(first.await.unwrap());
    list.answer_code("111111", false).unwrap();
    assert!(!second.await.unwrap());
    assert!(list.list().unwrap().is_empty());
    let task = {
        let list = list.clone();
        tokio::spawn(async move { list.approve(pairing(4, "444444"), None).await })
    };
    tokio::task::yield_now().await;
    assert_eq!(list.list().unwrap().len(), 1);
    task.abort();
    let _ = task.await;
    assert!(list.list().unwrap().is_empty());
}

#[tokio::test]
async fn pending_uses_the_supplied_clock() {
    use std::time::{Duration, UNIX_EPOCH};
    let list = Pairings::new(1).unwrap();
    let mut changes = list.watch();
    let runner = list.clone();
    let started = UNIX_EPOCH + Duration::from_secs(1234);
    let task = tokio::spawn(async move {
        runner
            .approve_with_clock(pairing(1, "111111"), None, || started)
            .await
    });
    changes.changed().await.unwrap();
    let pending = list.list().unwrap();
    assert_eq!(pending[0].started, started);
    assert!(list.answer(pending[0].id, true).unwrap());
    assert!(task.await.unwrap().allow);
}
