//! Allocation regression for SQLite row paging.
use keywire::state::store::{Row, Store as _};
use keywire_sqlite::{Options, Store};
use rusqlite::Connection;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

#[test]
fn paging_does_not_allocate_the_next_large_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    drop(db);
    let store = Store::new(&path, Options::default()).unwrap();
    store
        .update(&mut |tx| {
            tx.put(
                "c",
                Row {
                    id: "small".into(),
                    data: vec![0; 1 << 20],
                    ..Default::default()
                },
            )?;
            tx.put(
                "c",
                Row {
                    id: "large".into(),
                    data: vec![0; 32 << 20],
                    ..Default::default()
                },
            )?;
            Ok(())
        })
        .unwrap();
    let region = Region::new(ALLOCATOR);
    let page = store.read_rows("c", 0, 10, 2 << 20).unwrap();
    let allocated = region.change();
    assert_eq!(page.rows.len(), 1);
    assert!(page.more);
    assert_eq!(page.rows[0].data.len(), 1 << 20);
    assert!(
        allocated.bytes_allocated + (allocated.bytes_reallocated.max(0) as usize) < 16 << 20,
        "allocated {allocated:?}"
    );
    let next = store.read_rows("c", page.rows[0].version, 10, 1).unwrap();
    assert_eq!(next.rows.len(), 1);
    assert_eq!(next.rows[0].data.len(), 32 << 20);
    assert!(!next.more);
}
