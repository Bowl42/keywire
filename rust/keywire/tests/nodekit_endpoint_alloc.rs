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

    fn refused_advert(length: usize) -> usize {
        use keywire::nodekit::lan::Advert;
        let advert = Advert {
            service: "_example._tcp".into(),
            network: [1; 32],
            key: [2; 32],
            name: "node".into(),
            network_name: String::new(),
            port: 7000,
            path: "/knock".into(),
            addrs: vec!["10.0.0.1".parse().unwrap(); length],
            datagrams: None,
        };
        let region = Region::new(ALLOCATOR);
        assert!(advert.endpoints().is_err());
        region.change().bytes_allocated
    }
    let small = refused_advert(1 << 10);
    let large = refused_advert(1 << 20);
    assert!(large <= small + (16 << 10), "{small} versus {large}");
}
