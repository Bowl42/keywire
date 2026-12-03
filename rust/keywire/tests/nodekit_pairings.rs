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
    use std::time::{Duration, UNIX_EPOCH};

    let list = Pairings::new(2).unwrap();
    let mut changes = list.watch();
    let started = UNIX_EPOCH + Duration::from_secs(1234);
    let expires = started + Duration::from_secs(60);
    let first = {
        let list = list.clone();
        tokio::spawn(async move {
            list.approve_with_clock(pairing(1, "111111"), Some(expires), || started)
                .await
                .allow
        })
    };
    changes.changed().await.unwrap();
    let second = {
        let list = list.clone();
        tokio::spawn(async move {
            list.approve_with_clock(pairing(2, "111111"), Some(expires), || {
                started + Duration::from_secs(1)
            })
            .await
            .allow
        })
    };
    changes.changed().await.unwrap();
    assert!(!list.approve(pairing(3, "333333"), None).await.allow);
    let pending = list.list().unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].pairing.key, [1; 32]);
    assert_eq!(pending[1].pairing.key, [2; 32]);
    assert_eq!(
        pending[0].expires,
        Some(pending[0].started + Duration::from_secs(60))
    );
    assert_eq!(*changes.borrow(), 2);
    assert_eq!(list.answer_code("111111", true), Err(Error::AmbiguousCode));
    assert_eq!(list.answer_code("999999", true), Err(Error::NoPairing));
    assert!(list.answer(pending[0].id, true).unwrap());
    assert!(!list.answer(pending[0].id, false).unwrap());
    assert!(first.await.unwrap());
    list.answer_code("111111", false).unwrap();
    assert!(!second.await.unwrap());
    assert!(list.list().unwrap().is_empty());
    assert_eq!(*changes.borrow(), 4);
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

#[tokio::test]
async fn equal_start_times_sort_by_id_and_retain_deadline_and_request() {
    use std::time::{Duration, UNIX_EPOCH};
    let list = Pairings::new(3).unwrap();
    let mut changes = list.watch();
    let started = UNIX_EPOCH + Duration::from_secs(1234);
    let expires = started + Duration::from_secs(60);
    let mut tasks = Vec::new();
    for key in 1..=3 {
        let runner = list.clone();
        tasks.push(tokio::spawn(async move {
            let mut request = pairing(key, "111111");
            request.request.name = "Synthetic".into();
            request.request.data = b"secret".to_vec().into();
            runner
                .approve_with_clock(request, Some(expires), || started)
                .await
        }));
        changes.changed().await.unwrap();
    }
    let pending = list.list().unwrap();
    assert_eq!(pending.len(), 3);
    assert!(pending.windows(2).all(|pair| pair[0].id < pair[1].id));
    for entry in &pending {
        assert_eq!(entry.started, started);
        assert_eq!(entry.expires, Some(expires));
        assert_eq!(entry.pairing.request.name, "Synthetic");
        assert_eq!(entry.pairing.request.data.as_ref(), b"secret");
    }
    assert_eq!(*changes.borrow_and_update(), 3);
    for entry in pending {
        assert!(list.answer(entry.id, true).unwrap());
        assert!(!list.answer(entry.id, false).unwrap());
    }
    assert_eq!(*changes.borrow_and_update(), 6);
    for task in tasks {
        assert!(task.await.unwrap().allow);
    }
    assert!(list.list().unwrap().is_empty());
}

#[tokio::test]
async fn clock_can_inspect_the_queue_and_is_read_when_full() {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::UNIX_EPOCH,
    };

    let list = Pairings::new(1).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut changes = list.watch();
    let runner = list.clone();
    let inspect = list.clone();
    let first_calls = calls.clone();
    let task = tokio::spawn(async move {
        runner
            .approve_with_clock(pairing(1, "111111"), None, || {
                assert!(inspect.list().unwrap().is_empty());
                first_calls.fetch_add(1, Ordering::SeqCst);
                UNIX_EPOCH
            })
            .await
    });
    changes.changed().await.unwrap();
    let denied = list
        .approve_with_clock(pairing(2, "222222"), None, || {
            assert_eq!(list.list().unwrap().len(), 1);
            calls.fetch_add(1, Ordering::SeqCst);
            UNIX_EPOCH
        })
        .await;
    assert!(!denied.allow);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let id = list.list().unwrap()[0].id;
    assert!(list.answer(id, true).unwrap());
    assert!(task.await.unwrap().allow);
}
