use keywire::{
    identity::{Keypair, Signer},
    proto::v1::RecordPayload,
    roster::{network_id, record, state::State},
    roster_sync::apply_records,
};

fn owner_add(
    signer: &Signer,
    network: &[u8; 32],
    signing: &Signer,
    noise: [u8; 32],
    seq: u64,
    node: u8,
) -> Vec<u8> {
    record::sign(
        signer,
        network,
        &RecordPayload {
            kind: 3,
            seq,
            subject_noise_key: noise.to_vec().into(),
            subject_signing_key: signing.public().to_vec().into(),
            name: "owner".into(),
            node_id: vec![node; 16].into(),
            ..Default::default()
        },
        "keywire",
    )
    .unwrap()
}

#[test]
fn retries_dependent_chunks_only_once_per_exchange() {
    let root = Signer::from_seed(&[21; 32]);
    let owner1 = Signer::from_seed(&[22; 32]);
    let owner2 = Signer::from_seed(&[23; 32]);
    let network = network_id(&root.public(), "keywire").unwrap();
    let now = 1_800_000_000_000i64;
    let key0 = Keypair::from_private([31; 32]).public;
    let key1 = Keypair::from_private([32; 32]).public;
    let key2 = Keypair::from_private([33; 32]).public;
    let member_key = Keypair::from_private([34; 32]).public;
    let genesis = owner_add(&root, &network, &root, key0, 1, 1);
    let add1 = owner_add(&root, &network, &owner1, key1, 2, 2);
    let add2 = owner_add(&owner1, &network, &owner2, key2, 1, 3);
    let member = record::sign(
        &owner2,
        &network,
        &RecordPayload {
            kind: 1,
            seq: now as u64,
            subject_noise_key: member_key.to_vec().into(),
            name: "member".into(),
            expires_ms: (now + 3_600_000) as u64,
            ..Default::default()
        },
        "keywire",
    )
    .unwrap();
    let mut input = vec![member.clone(); 512];
    input.extend(vec![add2.clone(); 512]);
    input.extend([add1.clone(), genesis.clone(), vec![42]]);
    let mut target = State::new(network, "keywire").unwrap();
    assert!(apply_records(&mut target, &input, now).unwrap());
    assert_eq!(target.owners().len(), 3);
    assert!(target.admit(&member_key, now).is_none());
    assert!(apply_records(&mut target, &input, now).unwrap());
    assert!(target.admit(&member_key, now).is_some());
    assert!(!apply_records(&mut target, &input, now).unwrap());
    let mut source = State::new(network, "keywire").unwrap();
    source.apply(&[genesis, add1, add2, member], now).unwrap();
    assert_eq!(target.records(), source.records());
}
