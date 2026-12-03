use keywire::{
    guest::{self, MAX_NAME_RECORDS},
    proto::v1::InviteAccept,
    roster::record::MAX_ENVELOPE_SIZE,
};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn excessive_invite_name_records_are_refused_before_allocation() {
    let make_frame = |count| {
        guest::encode_frame(&InviteAccept {
            name_records: vec![vec![1; MAX_ENVELOPE_SIZE].into(); count],
            ..Default::default()
        })
        .unwrap()
    };
    let valid = make_frame(MAX_NAME_RECORDS);
    let refused = make_frame(MAX_NAME_RECORDS + 1);
    let (decoded, used) = guest::decode_invite_accept_frame(&valid).unwrap();
    assert_eq!(decoded.name_records.len(), MAX_NAME_RECORDS);
    assert_eq!(used, valid.len());
    assert!(guest::decode_invite_accept_frame(&refused).is_err());

    let region = Region::new(ALLOCATOR);
    for _ in 0..10 {
        assert!(guest::decode_invite_accept_frame(&refused).is_err());
    }
    let stats = region.change();
    assert_eq!(stats.allocations, 0);
    assert_eq!(stats.reallocations, 0);

    let header = ((guest::MAX_FRAME + 1) as u32).to_be_bytes();
    assert!(guest::decode_invite_accept_frame(&header).is_err());
    let region = Region::new(ALLOCATOR);
    for _ in 0..10 {
        assert!(guest::decode_invite_accept_frame(&header).is_err());
    }
    let stats = region.change();
    assert_eq!(stats.allocations, 0);
    assert_eq!(stats.reallocations, 0);
}
