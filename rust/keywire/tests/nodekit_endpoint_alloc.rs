use keywire::nodekit::{EndpointError, merge_endpoints};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn refusing_a_long_endpoint_does_not_allocate_in_proportion_to_input() {
    fn refusal(length: usize) -> usize {
        let endpoint = format!("ws://{}", "a".repeat(length));
        let entries = [endpoint.as_str()];
        let region = Region::new(ALLOCATOR);
        let error = merge_endpoints(&[&entries]).unwrap_err();
        let message = error.to_string();
        let allocated = region.change().bytes_allocated;
        assert_eq!(error, EndpointError { list: 0, index: 0 });
        assert!(message.len() <= 128);
        allocated
    }

    let small = refusal(1 << 10);
    let large = refusal(1 << 22);
    assert!(large <= small + (16 << 10), "{small} versus {large}");
}
