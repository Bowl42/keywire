//! Allocation regressions for untrusted State framing.
use keywire::state::wire::{self, Counts};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::{alloc::System, io::Cursor};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn varint(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        bytes.push(byte);
        if value == 0 {
            return bytes;
        }
    }
}
fn field(number: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![number << 3 | 2];
    bytes.extend(varint(data.len()));
    bytes.extend(data);
    bytes
}

#[test]
fn deferred_heads_do_not_allocate_declared_payload() {
    const SIZE: usize = 4 << 20;
    let counts = Counts {
        page_entries: 4,
        max_collections: 2,
    };
    for body in [6, 7, 10] {
        let mut fields = if body == 6 {
            field(1, &[7; 16])
        } else {
            Vec::new()
        };
        fields.extend(field(if body == 6 { 2 } else { 1 }, b"name"));
        fields.push(if body == 6 { 26 } else { 18 });
        fields.extend(varint(SIZE));
        let mut message = vec![8, 1, body << 3 | 2];
        message.extend(varint(fields.len() + SIZE));
        message.extend(fields);
        let mut bytes = ((message.len() + SIZE) as u32).to_be_bytes().to_vec();
        bytes.extend(&message);
        let header_len = bytes.len();
        let mut input = Cursor::new(bytes);
        let region = Region::new(ALLOCATOR);
        let head = wire::read_head(&mut input, 8 << 20, 64, counts).unwrap();
        let allocated = region.change();
        assert_eq!(head.payload, SIZE);
        assert!(head.deferred());
        assert!(
            allocated.bytes_allocated + allocated.bytes_reallocated.max(0) as usize <= 64 << 10,
            "allocated {allocated:?}"
        );
        drop(head);
        assert_eq!(input.position() as usize, header_len);
    }
}
