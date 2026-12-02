use keywire::identity::Keypair;
use keywire::noise::{Config, Handshake, NoisePattern};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn transport_in_place_does_not_allocate() {
    let config = |initiator, private| Config {
        pattern: NoisePattern::Xx,
        initiator,
        static_key: Keypair::from_private([private; 32]),
        prologue: Vec::new(),
        remote_static: None,
        psk: None,
        ephemeral: Some(Keypair::from_private([private + 2; 32])),
    };
    let mut a = Handshake::new(config(true, 1)).unwrap();
    let mut b = Handshake::new(config(false, 2)).unwrap();
    let m1 = a.write_message(&[]).unwrap();
    b.read_message(&m1).unwrap();
    let m2 = b.write_message(&[]).unwrap();
    a.read_message(&m2).unwrap();
    let m3 = a.write_message(&[]).unwrap();
    b.read_message(&m3).unwrap();
    let send = a.ciphers().unwrap().0;
    let recv = b.ciphers().unwrap().1;
    let mut buffer = Vec::with_capacity(1040);
    buffer.resize(1024, 7);
    let region = Region::new(ALLOCATOR);
    for _ in 0..100 {
        send.encrypt_in_place(&[], &mut buffer).unwrap();
        recv.decrypt_in_place(&[], &mut buffer).unwrap();
    }
    let stats = region.change();
    assert_eq!(stats.allocations, 0);
    assert_eq!(stats.reallocations, 0);
    assert_eq!(buffer, vec![7; 1024]);
}
