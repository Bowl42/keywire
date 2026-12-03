use keywire::discovery::{MAX_LISTING, read_frame};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::{
    alloc::System,
    io::{self, Read},
};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

struct HeaderOnly {
    header: [u8; 4],
    position: usize,
}

impl Read for HeaderOnly {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        assert!(
            self.position < self.header.len(),
            "read past oversized frame header"
        );
        let count = buffer.len().min(self.header.len() - self.position);
        buffer[..count].copy_from_slice(&self.header[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

#[test]
fn oversized_frame_is_rejected_before_body_reads_or_allocation() {
    let region = Region::new(ALLOCATOR);
    for _ in 0..10 {
        let mut reader = HeaderOnly {
            header: ((MAX_LISTING + 1) as u32).to_be_bytes(),
            position: 0,
        };
        assert!(read_frame(&mut reader, MAX_LISTING).is_err());
        assert_eq!(reader.position, 4);
    }
    let stats = region.change();
    assert_eq!(stats.allocations, 0);
    assert_eq!(stats.reallocations, 0);
}
