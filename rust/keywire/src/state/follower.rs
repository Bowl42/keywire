//! Cursor and reset state for collection subscriptions.
use super::{
    limits::Limits,
    shared::valid_name,
    store::{Page, Row},
};

/// Position in one store epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    /// Epoch identifying the store history.
    pub epoch: [u8; 16],
    /// Last observed store version.
    pub seq: u64,
}
/// A subscription update from a committed page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// Discard rows absent before the next synchronized batch.
    pub reset: bool,
    /// The reader has reached the current synchronized head.
    pub synced: bool,
    /// Resume position after these rows.
    pub cursor: Cursor,
    /// Rows in increasing version order.
    pub rows: Vec<Row>,
    /// More rows were available in the snapshot.
    pub more: bool,
}
/// A follower's action after inspecting one page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Send this batch to the subscriber.
    Batch(Batch),
    /// Read again immediately at the follower's current position.
    Retry,
    /// Wait for a collection change before reading again.
    Wait,
}
/// A source returned a page violating its bounds or cursor contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid state row page")]
pub struct BadPage;

/// Validate a page returned by a row source before passing it to a follower.
pub fn check_page(page: &Page, after: u64, limits: Limits) -> Result<(), BadPage> {
    let limits = limits.with_defaults().map_err(|_| BadPage)?;
    if page.rows.len() as u64 > limits.page_entries || page.floor > page.head {
        return Err(BadPage);
    }
    let mut size = 0u64;
    let mut last = after;
    for (index, row) in page.rows.iter().enumerate() {
        if row.version <= last
            || row.version > page.head
            || !valid_name(&row.id, limits.max_name as usize)
            || row.data.len() as u64 > limits.max_value
            || (row.deleted && !row.data.is_empty())
        {
            return Err(BadPage);
        }
        size = size
            .checked_add(row.id.len() as u64)
            .and_then(|n| n.checked_add(row.data.len() as u64))
            .ok_or(BadPage)?;
        if index > 0 && size > limits.page_bytes {
            return Err(BadPage);
        }
        last = row.version;
    }
    if page.more && page.rows.is_empty() {
        return Err(BadPage);
    }
    Ok(())
}

/// State machine that turns successive pages into subscription batches.
///
/// It retains no rows or queue. The caller reads a page after [`Self::after`],
/// invokes [`Self::step`], and either sends a batch, retries, or waits.
#[derive(Debug, Clone)]
pub struct Follower {
    has: bool,
    epoch: [u8; 16],
    after: u64,
    resetting: bool,
    need_reset: bool,
    reset_epoch: [u8; 16],
    reset_floor: u64,
    synced_sent: bool,
}
impl Follower {
    /// Start at an optional cursor; an absent cursor requests a snapshot.
    pub fn new(from: Option<Cursor>) -> Self {
        Self {
            has: from.is_some(),
            epoch: from.map_or([0; 16], |c| c.epoch),
            after: from.map_or(0, |c| c.seq),
            resetting: false,
            need_reset: false,
            reset_epoch: [0; 16],
            reset_floor: 0,
            synced_sent: false,
        }
    }
    /// Version to pass to the next page read.
    pub fn after(&self) -> u64 {
        self.after
    }
    /// Check and consume a page, given the collection's current sync status.
    pub fn step(
        &mut self,
        page: Page,
        collection_synced: bool,
        limits: Limits,
    ) -> Result<Step, BadPage> {
        check_page(&page, self.after, limits)?;
        if !self.resetting {
            if !self.has
                || page.epoch != self.epoch
                || self.after < page.floor
                || self.after > page.head
            {
                self.resetting = true;
                self.need_reset = true;
                self.synced_sent = false;
                self.reset_epoch = page.epoch;
                self.reset_floor = page.floor;
                if self.after != 0 {
                    self.has = false;
                    self.after = 0;
                    self.resetting = false;
                    return Ok(Step::Retry);
                }
            }
        } else if page.epoch != self.reset_epoch || page.floor > self.reset_floor.max(self.after) {
            self.resetting = false;
            self.has = false;
            self.after = 0;
            return Ok(Step::Retry);
        }
        let seq = if page.more {
            page.rows.last().ok_or(BadPage)?.version
        } else {
            page.head
        };
        let batch = Batch {
            reset: self.need_reset,
            synced: !page.more && collection_synced,
            cursor: Cursor {
                epoch: page.epoch,
                seq,
            },
            rows: page.rows,
            more: page.more,
        };
        self.has = true;
        self.epoch = page.epoch;
        self.after = seq;
        self.need_reset = false;
        let emit = batch.reset || !batch.rows.is_empty() || (batch.synced && !self.synced_sent);
        if batch.synced {
            self.synced_sent = true;
            self.resetting = false;
        }
        if emit {
            Ok(Step::Batch(batch))
        } else if batch.more {
            Ok(Step::Retry)
        } else {
            Ok(Step::Wait)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(id: &str, version: u64) -> Row {
        Row {
            id: id.into(),
            version,
            data: vec![1],
            ..Default::default()
        }
    }
    fn page(epoch: u8, floor: u64, head: u64, rows: Vec<Row>, more: bool) -> Page {
        Page {
            epoch: [epoch; 16],
            floor,
            head,
            rows,
            more,
        }
    }
    #[test]
    fn snapshot_resume_and_idle() {
        let l = Limits::default();
        let mut f = Follower::new(None);
        let Step::Batch(first) = f
            .step(page(1, 0, 3, vec![row("a", 1), row("b", 2)], true), true, l)
            .unwrap()
        else {
            panic!("expected batch")
        };
        assert!(first.reset && !first.synced && first.more);
        assert_eq!(first.cursor.seq, 2);
        let Step::Batch(last) = f
            .step(page(1, 0, 3, vec![row("c", 3)], false), true, l)
            .unwrap()
        else {
            panic!("expected batch")
        };
        assert!(!last.reset && last.synced);
        assert_eq!(
            f.step(page(1, 0, 3, vec![], false), true, l),
            Ok(Step::Wait)
        );
        let mut resumed = Follower::new(Some(last.cursor));
        let Step::Batch(next) = resumed
            .step(page(1, 0, 4, vec![row("d", 4)], false), true, l)
            .unwrap()
        else {
            panic!("expected batch")
        };
        assert!(!next.reset && next.synced);
    }
    #[test]
    fn reset_for_old_epoch_floor_and_during_snapshot() {
        let l = Limits::default();
        for (epoch, floor, head) in [(2, 0, 4), (1, 3, 4), (1, 0, 1)] {
            let mut f = Follower::new(Some(Cursor {
                epoch: [1; 16],
                seq: 2,
            }));
            assert_eq!(
                f.step(page(epoch, floor, head, vec![], false), true, l),
                Ok(Step::Retry)
            );
            assert_eq!(f.after(), 0);
            let Step::Batch(b) = f
                .step(page(epoch, floor, head, vec![row("a", 1)], true), true, l)
                .unwrap()
            else {
                panic!("expected batch")
            };
            assert!(b.reset);
            assert_eq!(
                f.step(page(epoch + 1, 0, head, vec![], false), true, l),
                Ok(Step::Retry)
            );
            assert_eq!(f.after(), 0);
        }
    }
    #[test]
    fn source_page_refusals() {
        let l = Limits {
            page_entries: 1,
            ..Default::default()
        };
        assert!(check_page(&page(1, 0, 2, vec![row("a", 1), row("b", 2)], false), 0, l).is_err());
        assert!(check_page(&page(1, 0, 1, vec![], true), 0, l).is_err());
        assert!(check_page(&page(1, 2, 1, vec![], false), 0, l).is_err());
        assert!(check_page(&page(1, 0, 1, vec![row("a", 1)], false), 1, l).is_err());
        let mut deleted = row("a", 1);
        deleted.deleted = true;
        assert!(check_page(&page(1, 0, 1, vec![deleted], false), 0, l).is_err());
    }
}
