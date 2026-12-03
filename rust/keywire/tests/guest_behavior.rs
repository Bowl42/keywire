use keywire::{
    guest::{self, Grantee, GuestRosterStore, MemoryGuestRosterStore, StoreError},
    identity::{Domain, Signer},
};

#[test]
fn store_copies_and_bounds_records() {
    let store = MemoryGuestRosterStore::new(1).unwrap();
    let a = [1; 32];
    let b = [2; 32];
    assert_eq!(store.load(a), Err(StoreError::Missing));
    let mut records = vec![vec![1; 98]];
    store.save(a, &records).unwrap();
    records[0][0] = 2;
    assert_eq!(store.load(a).unwrap()[0][0], 1);
    assert_eq!(store.save(b, &[]), Err(StoreError::Limit));
    assert_eq!(store.save(a, &[vec![0; 1537]]), Err(StoreError::Limit));
    assert_eq!(store.networks().unwrap(), vec![a]);
    store.delete(a).unwrap();
    store.delete(a).unwrap();
    assert_eq!(store.load(a), Err(StoreError::Missing));
}

#[test]
fn invite_proofs_bind_domain_handshake_and_grantee() {
    let signer = Signer::from_seed(&[42; 32]);
    let domain = Domain::default();
    let grantee = Grantee {
        id: [2; 32],
        anonymous: false,
    };
    let signature = guest::sign_invite_proof(&signer, &domain, &[3; 32], grantee, false);
    assert!(guest::verify_invite_proof(
        &signer.public(),
        &signature,
        &domain,
        &[3; 32],
        grantee,
        false
    ));
    assert!(!guest::verify_invite_proof(
        &signer.public(),
        &signature,
        &domain,
        &[4; 32],
        grantee,
        false
    ));
    assert!(!guest::verify_invite_proof(
        &signer.public(),
        &signature,
        &domain,
        &[3; 32],
        Grantee {
            id: [9; 32],
            ..grantee
        },
        false
    ));
    assert!(!guest::verify_invite_proof(
        &signer.public(),
        &signature,
        &domain,
        &[3; 32],
        grantee,
        true
    ));
}

#[test]
fn frame_and_name_limits() {
    let anon = Grantee {
        id: [0; 32],
        anonymous: true,
    };
    assert!(guest::valid_name_records(anon, &[]));
    assert!(!guest::valid_name_records(anon, &[vec![0; 98]]));
    let network = Grantee {
        anonymous: false,
        ..anon
    };
    let proof = vec![vec![0; 98]; 5];
    assert!(guest::valid_name_records(network, &proof[..4]));
    assert!(guest::valid_name_records(
        network,
        &[vec![0; keywire::roster::record::MAX_ENVELOPE_SIZE]]
    ));
    assert!(!guest::valid_name_records(network, &[vec![0; 97]]));
    assert!(!guest::valid_name_records(
        network,
        &[vec![0; keywire::roster::record::MAX_ENVELOPE_SIZE + 1]]
    ));
    assert!(!guest::valid_name_records(network, &proof));
    assert!(guest::decode_revocations(&[0, 1, 0, 1]).is_err());
    assert!(guest::decode_revocations(&[0, 0, 0, 0]).is_err());
}

#[test]
fn configuration_services_and_limits() {
    use guest::ServiceDecision::{Accept, Cancel, Refuse};
    for (g, a, s, h, ok) in [
        (false, false, false, false, true),
        (true, false, true, true, true),
        (true, true, false, false, true),
        (true, false, false, false, false),
        (false, true, false, false, false),
        (false, false, true, false, false),
        (true, true, true, false, false),
        (true, true, false, true, false),
    ] {
        assert_eq!(guest::validate_config(g, a, s, h).is_ok(), ok);
    }
    assert_eq!(
        guest::guest_service(0, true, false, false, false, false),
        Accept
    );
    assert_eq!(
        guest::guest_service(0, false, false, false, false, false),
        Refuse
    );
    assert_eq!(
        guest::guest_service(4, false, false, false, false, false),
        Accept
    );
    assert_eq!(
        guest::guest_service(4, false, false, true, false, false),
        Cancel
    );
    assert_eq!(
        guest::guest_service(8, true, false, false, false, false),
        Accept
    );
    assert_eq!(
        guest::guest_service(8, true, false, false, true, false),
        Refuse
    );
    assert_eq!(
        guest::guest_service(8, true, true, false, false, false),
        Refuse
    );
    assert_eq!(
        guest::guest_service(16, true, false, false, false, true),
        Accept
    );
    assert_eq!(
        guest::guest_service(16, true, false, false, false, false),
        Refuse
    );
    assert_eq!(
        guest::Limits {
            handshakes: 0,
            connections: 0,
            per_grantee: 0,
            networks: 0,
            invite_timeout: std::time::Duration::ZERO,
            revocation_timeout: std::time::Duration::ZERO,
            revocation_debounce: std::time::Duration::ZERO,
        }
        .normalized()
        .unwrap(),
        guest::Limits::default()
    );
    assert!(
        guest::Limits {
            networks: guest::MAX_GUEST_NETWORKS + 1,
            ..guest::Limits::default()
        }
        .normalized()
        .is_err()
    );
    let a = Grantee {
        id: [1; 32],
        anonymous: true,
    };
    let b = Grantee {
        id: [2; 32],
        anonymous: true,
    };
    assert!(guest::same_guest(a, None, b, None));
    assert!(!guest::same_guest(a, Some([1; 16]), b, None));
    assert_eq!(guest::guest_reply(3, 0, false).features, 0);
    assert_eq!(guest::guest_reply(3, 1, false).features, 3);
    assert!(guest::guest_reply(3, 1, true).share_ended);
}

#[test]
fn revocation_batches_preserve_records_and_respect_count_and_frame_limits() {
    for (count, size) in [(600, 142), (100, 1536)] {
        let records = vec![vec![1; size]; count];
        let frames = guest::revocation_frames(&records).unwrap();
        if size == 142 {
            assert_eq!(frames.len(), 2);
        }
        let mut actual = Vec::new();
        for frame in frames {
            assert!(frame.len() - 4 <= 65_536);
            let (batch, used) = guest::decode_revocations(&frame).unwrap();
            assert_eq!(used, frame.len());
            assert!(batch.len() <= 512);
            actual.extend(batch);
        }
        assert_eq!(actual, records);
    }
}
