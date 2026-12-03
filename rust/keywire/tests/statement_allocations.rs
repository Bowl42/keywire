//! Refuse oversized statements before constructing an encoded buffer.
use keywire::{
    identity::Signer,
    statement::{Error, Statement},
};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn oversized_statement_bytes_and_id_are_refused_without_allocation() {
    let mut statement = Statement::sign(
        &Signer::from_seed(&[4; 32]),
        &[5; 32],
        "doc",
        &[],
        "keywire",
    )
    .unwrap();
    statement.data = vec![0; 1 << 20];
    let region = Region::new(ALLOCATOR);
    for _ in 0..10 {
        assert_eq!(statement.to_bytes().unwrap_err(), Error::Data);
        assert_eq!(statement.id().unwrap_err(), Error::Data);
    }
    let allocations = region.change();
    assert_eq!(allocations.allocations, 0);
    assert_eq!(allocations.reallocations, 0);
}
