//! Simulates a full or broken disk for the files below a folder.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use crate::status::hold;

/// The faults of a folder. There are none at first.
#[derive(Debug)]
pub(crate) struct Faults {
    /// The free bytes. A write that needs more is cut short, and the next one fails.
    pub room: AtomicU64,
    /// How many of the next calls of `fdatasync` fail.
    pub bad_syncs: AtomicU32,
    /// How many calls of `fdatasync` succeeded.
    pub syncs: AtomicU64,
    /// How many of the next reads fail.
    pub bad_reads: AtomicU32,
    /// Whether files can't be shortened, as with the append-only attribute (`chattr
    /// +a`).
    pub append_only: AtomicBool,
    /// The content that a failed `fdatasync` lost. A later successful call doesn't
    /// write it, because Linux drops the data that a failed call should have written.
    lost: Mutex<Lost>,
}

#[derive(Debug, Default)]
struct Lost {
    /// The length up to which `fdatasync` was called, whether it succeeded or failed.
    settled: u64,
    ranges: Vec<(u64, u64)>,
}

static ALL: Mutex<Vec<(PathBuf, Arc<Faults>)>> = Mutex::new(Vec::new());

/// Creates the faults of a folder, which apply to files that are opened afterward.
pub(crate) fn at(folder: &Path) -> Arc<Faults> {
    let faults = Arc::new(Faults {
        room: AtomicU64::new(u64::MAX),
        bad_syncs: AtomicU32::new(0),
        bad_reads: AtomicU32::new(0),
        syncs: AtomicU64::new(0),
        append_only: AtomicBool::new(false),
        lost: Mutex::default(),
    });
    hold(&ALL).push((folder.to_owned(), Arc::clone(&faults)));
    faults
}

pub(super) fn of(path: &Path) -> Option<Arc<Faults>> {
    let all = hold(&ALL);
    all.iter()
        .find(|(folder, _)| path.starts_with(folder))
        .map(|(_, faults)| Arc::clone(faults))
}

impl Faults {
    /// Returns whether a power failure would lose content after a later `fdatasync`
    /// succeeded. It only works for a folder in which a single file is synced.
    pub fn lost(&self) -> bool {
        !hold(&self.lost).ranges.is_empty()
    }

    pub(super) fn write(&self, bytes: usize) -> io::Result<usize> {
        let room = self.room.load(SeqCst);
        if room == 0 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        let fits = room.min(bytes as u64);
        self.room
            .fetch_sub(if room == u64::MAX { 0 } else { fits }, SeqCst);
        Ok(usize::try_from(fits).unwrap())
    }

    pub(super) fn read(&self) -> io::Result<()> {
        let less = |left: u32| left.checked_sub(1);
        match self.bad_reads.try_update(SeqCst, SeqCst, less) {
            Ok(_) => Err(io::Error::from_raw_os_error(5)),
            Err(_) => Ok(()),
        }
    }

    pub(super) fn cut(&self, len: u64) -> io::Result<()> {
        if self.append_only.load(SeqCst) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut lost = hold(&self.lost);
        lost.settled = lost.settled.min(len);
        lost.ranges.retain(|(from, _)| *from < len);
        Ok(())
    }

    pub(super) fn sync(&self, len: u64) -> io::Result<()> {
        let mut lost = hold(&self.lost);
        let from = std::mem::replace(&mut lost.settled, len);
        let bad = self
            .bad_syncs
            .try_update(SeqCst, SeqCst, |left| left.checked_sub(1))
            .is_ok();
        if bad {
            if from < len {
                lost.ranges.push((from, len));
            }
            Err(io::Error::from_raw_os_error(5))
        } else {
            self.syncs.fetch_add(1, SeqCst);
            Ok(())
        }
    }
}
