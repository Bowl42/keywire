use keywire::discovery::normalize_reach;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn normalizing_invalid_long_codes_has_bounded_allocation() {
    let long = "a".repeat(1 << 20);
    let separators = "- ".repeat(1 << 19);
    let region = Region::new(ALLOCATOR);
    for _ in 0..8 {
        assert!(normalize_reach(&long).is_none());
        assert!(normalize_reach(&separators).is_none());
    }
    assert!(region.change().bytes_allocated <= 64 << 10);
    assert!(normalize_reach("abcd-2345 2").is_none());
    assert!(normalize_reach("ABCD234é").is_none());
}
