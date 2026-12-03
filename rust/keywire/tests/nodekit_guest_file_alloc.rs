use keywire::{
    guest::GuestRosterStore,
    nodekit::store::{GuestRosterDir, MAX_ROSTER_FILE},
};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::{alloc::System, fs};

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn guest_roster_refuses_oversized_file_with_bounded_allocation() {
    let mut random = [0; 16];
    getrandom::fill(&mut random).unwrap();
    let dir = std::env::temp_dir().join(format!("keywire-guest-{}", hex::encode(random)));
    fs::create_dir(&dir).unwrap();
    let id = [5; 32];
    let path = dir.join(format!("{}.json", hex::encode(id)));
    let file = fs::File::create(&path).unwrap();
    file.set_len(1 << 30).unwrap();
    drop(file);
    let store = GuestRosterDir::new(&dir);
    let region = Region::new(ALLOCATOR);
    let result = store.load(id);
    let allocated = region.change().bytes_allocated;
    fs::remove_dir_all(&dir).unwrap();
    assert!(result.is_err());
    assert!(
        allocated <= 8 * MAX_ROSTER_FILE,
        "allocated {allocated} bytes"
    );
}
