use keywire::{
    roster::{
        self,
        state::State,
        store::{Roster, RosterStore, StoreError},
    },
    roster_sync::{self, Backend},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Debug, Default)]
struct CountingStore {
    records: Mutex<Vec<Vec<u8>>>,
    saves: AtomicUsize,
    fail: AtomicBool,
}

impl RosterStore for CountingStore {
    fn load(&self) -> Result<Vec<Vec<u8>>, StoreError> {
        Ok(self.records.lock().unwrap().clone())
    }

    fn save(&self, records: &[Vec<u8>]) -> Result<(), StoreError> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            return Err(StoreError::Failure("save refused".into()));
        }
        *self.records.lock().unwrap() = records.to_vec();
        Ok(())
    }
}

fn fixture() -> ([u8; 32], i64, Vec<Vec<u8>>) {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../testdata/vectors/roster/merge.json")).unwrap();
    let network = hex::decode(vectors["network_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let step = &vectors["scenarios"][0]["steps"][0];
    let records = step["apply"]
        .as_array()
        .unwrap()
        .iter()
        .take(3)
        .map(|value| hex::decode(value.as_str().unwrap()).unwrap())
        .collect();
    (network, step["now"].as_i64().unwrap(), records)
}

#[test]
fn sync_commits_all_batches_once_and_rolls_back_failed_save() {
    let (network, now, source) = fixture();
    let store = Arc::new(CountingStore::default());
    let (roster, changes) = Roster::open(network, "keywire", store.clone(), now).unwrap();
    let notifications = Arc::new(AtomicUsize::new(0));
    let notified = notifications.clone();
    roster
        .watch(Arc::new(move || {
            notified.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    // The member's signer is admitted in a later ordinary merge batch.
    let mut exchange = vec![source[2].clone(); 512];
    exchange.extend([source[0].clone(), source[1].clone()]);
    let mut expected = State::new(network, "keywire").unwrap();
    expected.apply(&source, now).unwrap();

    store.fail.store(true, Ordering::SeqCst);
    assert!(roster.apply_sync(&exchange, now).is_err());
    assert!(roster.snapshot().unwrap().records().is_empty());
    assert!(store.load().unwrap().is_empty());
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
    assert_eq!(notifications.load(Ordering::SeqCst), 0);
    assert!(changes.try_recv().is_err());

    store.fail.store(false, Ordering::SeqCst);
    assert!(roster.apply_sync(&exchange, now).unwrap());
    assert_eq!(roster.snapshot().unwrap().records(), expected.records());
    assert_eq!(store.load().unwrap(), expected.records());
    assert_eq!(store.saves.load(Ordering::SeqCst), 2);
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    assert!(changes.try_recv().is_ok());
    assert!(!roster.apply_sync(&exchange, now).unwrap());
    assert_eq!(store.saves.load(Ordering::SeqCst), 2);
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    assert!(changes.try_recv().is_err());
}

#[test]
fn sync_bounds_refuse_before_mutation_and_roster_is_a_backend() {
    let (network, now, _) = fixture();
    let store = Arc::new(CountingStore::default());
    let (roster, _) = Roster::open(network, "keywire", store.clone(), now).unwrap();
    for exchange in [
        vec![vec![]; roster::RECORD_LIMIT + 1],
        vec![vec![0; roster::FRAME_LIMIT + 1]],
    ] {
        assert!(matches!(
            roster.apply_sync(&exchange, now),
            Err(roster::store::Error::Sync(roster_sync::Error::Limit))
        ));
    }
    Backend::apply_sync(&roster, &[]).unwrap();
    assert!(Backend::snapshot(&roster).unwrap().records().is_empty());
    assert_eq!(store.saves.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn persistent_roster_backend_exchanges_several_wire_batches_atomically() {
    use keywire::{
        identity::{Keypair, Signer},
        proto::v1::RecordPayload,
        roster::{network_id, record},
    };
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let signer = Signer::from_seed(&[71; 32]);
    let network = network_id(&signer.public(), "keywire").unwrap();
    let owner = Keypair::from_private([72; 32]);
    let mut records = vec![
        record::sign(
            &signer,
            &network,
            &RecordPayload {
                kind: 3,
                seq: 1,
                name: "owner".into(),
                node_id: vec![1; 16].into(),
                subject_noise_key: owner.public.to_vec().into(),
                subject_signing_key: signer.public().to_vec().into(),
                ..Default::default()
            },
            "keywire",
        )
        .unwrap(),
    ];
    for index in 0..(roster::BATCH_SIZE * 2 + 1) {
        let mut seed = [0; 32];
        seed[..8].copy_from_slice(&(index as u64 + 1).to_be_bytes());
        let member = Keypair::from_private(seed);
        records.push(
            record::sign(
                &signer,
                &network,
                &RecordPayload {
                    kind: 1,
                    seq: now as u64 + index as u64 + 1,
                    name: "member".into(),
                    subject_noise_key: member.public.to_vec().into(),
                    expires_ms: (now + 86_400_000) as u64,
                    ..Default::default()
                },
                "keywire",
            )
            .unwrap(),
        );
    }
    let source_store = Arc::new(CountingStore::default());
    let target_store = Arc::new(CountingStore::default());
    let (source, _) = Roster::open(network, "keywire", source_store, now).unwrap();
    let (target, changes) = Roster::open(network, "keywire", target_store.clone(), now).unwrap();
    let applied = source.apply(&records, now).unwrap();
    assert!(applied.results.iter().all(|result| result.accepted));
    assert_eq!(source.snapshot().unwrap().records().len(), records.len());
    let source = Arc::new(source);
    let target = Arc::new(target);
    let notifications = Arc::new(AtomicUsize::new(0));
    let notified = notifications.clone();
    target
        .watch(Arc::new(move || {
            notified.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    let sender = roster_sync::Session::new(source.clone(), Default::default()).unwrap();
    let receiver = roster_sync::Session::new(target.clone(), Default::default()).unwrap();
    let (mut left, mut right) = tokio::io::duplex(131_072);
    let (sent, received) = tokio::join!(
        sender.exchange(&mut left, true),
        receiver.exchange(&mut right, false)
    );
    sent.unwrap();
    received.unwrap();
    assert_eq!(
        target.snapshot().unwrap().records(),
        source.snapshot().unwrap().records()
    );
    assert_eq!(target_store.saves.load(Ordering::SeqCst), 1);
    assert_eq!(notifications.load(Ordering::SeqCst), 1);
    assert!(changes.try_recv().is_ok());
    assert!(changes.try_recv().is_err());
}
