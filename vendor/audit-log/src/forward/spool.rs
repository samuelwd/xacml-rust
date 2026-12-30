//! Keeps records on the disk until a receiver has them.
//!
//! A spool is a folder of segments, `<number>.spool`. Each segment begins with a line that names
//! its format, followed by one frame for each record. A frame consists of the length of its rest (4
//! bytes, big endian), the first 8 bytes of the rest's SHA-256, and the rest: the ID (16 bytes),
//! the time in microseconds since 1970 (8), the severity (1), the trace (25, all zero without a
//! trace), the number of lost records that the record reports (8), the length of the type (1), the
//! type, and the record.
//!
//! The file `position` says where reading continues after a restart: the number of a segment, a
//! position in it in bytes, and the first 8 bytes of the SHA-256 of both. The file `aside` has the
//! frames of records that are set aside, and wait for another attempt while later records are sent.

use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use super::frames::{Frames, encode, position, read_position};
use crate::destination::{Backoff, End, Item, Queue};
use crate::disk::{self, DiskFile};
use crate::status::{State, hold};
use crate::time::after;
use crate::{Sync, Trouble};

/// A folder in which records wait until they're sent, even if the application or the machine
/// restarts. Syslog has no confirmation, so a record can still be lost after it was sent.
///
/// Delivered records can stay in the last file until the file is full, the spool needs room, or the
/// log starts again. That file usually has at most an eighth of [`size`](Self::size), and at most
/// 16 MiB.
///
/// The folder is created with mode 700, and its files with mode 600. The privacy settings have
/// already been applied to the records in it.
///
/// [`Builder::start`](crate::Builder::start) returns an error if the group or others can write one
/// of its files. In
/// [Kubernetes](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#kubernetes),
/// a volume with `fsGroup` needs `fsGroupChangePolicy: OnRootMismatch`.
#[derive(Debug, Clone)]
#[must_use = "a spool is used once it's given to a destination"]
pub struct Spool {
    folder: PathBuf,
    most: u64,
    sync: Sync,
}

impl Spool {
    /// Creates the settings for a spool in this folder. Each destination needs a folder of its own.
    pub fn new(folder: impl Into<PathBuf>) -> Self {
        Spool {
            folder: folder.into(),
            most: 256 << 20,
            sync: Sync::Every(Duration::from_secs(1)),
        }
    }

    pub(crate) fn folder(&self) -> &Path {
        &self.folder
    }

    pub(crate) fn most(&self) -> u64 {
        self.most
    }

    /// Sets the most bytes that the spool can have (256 MiB by default, at least 1 MiB, and at
    /// least twice [`longest_record`](crate::Builder::longest_record)). When the spool is full, new
    /// records are dropped and counted, or refused with [`OnFull::Stop`](crate::OnFull::Stop).
    /// Records that are set aside to be tried separately can take up to about 4 MiB more.
    pub fn size(mut self, bytes: u64) -> Self {
        self.most = bytes.max(1 << 20);
        self
    }

    /// Sets when written records are synced to the disk (within a second by default).
    pub fn sync(mut self, sync: Sync) -> Self {
        self.sync = sync;
        self
    }
}

/// The file with the records that are set aside.
const ASIDE: &str = "aside";
/// The longest first line of a segment.
const HEADER: u64 = 128;
struct Segment {
    number: u64,
    /// The position after the last complete frame.
    end: u64,
    /// The number of records that haven't been read yet.
    unread: u64,
}

struct Files {
    folder: PathBuf,
    /// The first line of each segment.
    header: Vec<u8>,
    segments: VecDeque<Segment>,
    /// The last segment, open for writing.
    writes: Option<DiskFile>,
    /// The index of the segment that is being read. The segments before it have only records that
    /// were already read.
    reading: usize,
    /// The reader of that segment.
    reads: Option<Frames>,
    /// The position up to which that segment was read.
    read: u64,
    /// The number of records that were read since the position was last written.
    in_hand: u64,
    /// How many records were settled or set aside since the position was last written, minus the
    /// records that have left `aside`.
    settled: i64,
    /// The number of records that are set aside.
    aside: u64,
    /// The records that an earlier run set aside.
    aside_before: Vec<Item>,
    bytes: u64,
    until: Option<Instant>,
    unsynced: Option<Instant>,
    /// The number of records that were found to be lost when the spool was opened, because it was
    /// damaged.
    lost: u64,
}

pub(crate) struct Spooled {
    settings: Spool,
    files: Mutex<Files>,
    changed: Condvar,
    _lock: disk::Lock,
}

fn segment_path(folder: &Path, number: u64) -> PathBuf {
    folder.join(format!("{number:020}.spool"))
}

impl Spooled {
    pub fn open(settings: Spool, format: &str) -> io::Result<Self> {
        let folder = settings.folder.clone();
        disk::folder(&folder)?;
        let lock = disk::lock(&folder.join("spool"))?;
        let mut numbers: Vec<u64> = Vec::new();
        for entry in fs::read_dir(&folder)? {
            let name = entry?.file_name();
            numbers.extend(
                name.to_str()
                    .and_then(|name| name.strip_suffix(".spool")?.parse::<u64>().ok()),
            );
        }
        numbers.sort_unstable();
        let position = fs::read_to_string(folder.join("position")).ok();
        let position = position.map(|text| read_position(&text)).transpose()?;
        let mut files = Files {
            header: format!("audit-log spool 1 {format}\n").into_bytes(),
            folder,
            segments: VecDeque::new(),
            writes: None,
            reading: 0,
            reads: None,
            read: 0,
            in_hand: 0,
            settled: 0,
            aside: 0,
            aside_before: Vec::new(),
            bytes: 0,
            until: None,
            unsynced: None,
            lost: 0,
        };
        // The numbers of new segments continue after the last delivered one, because `position` may
        // name that one.
        let (first, mut at) = position.flatten().unwrap_or((0, 0));
        for number in numbers {
            if number == first {
                at = files.take_over(number, at)?;
            } else if number < first {
                fs::remove_file(segment_path(&files.folder, number))?;
            } else {
                files.take_over(number, 0)?;
            }
        }
        files.take_aside()?;
        // Every run begins a new segment, so that no record is written after an incomplete frame.
        let last = files
            .segments
            .back()
            .map_or(first, |segment| segment.number.max(first));
        files.begin(last.saturating_add(1))?;
        if files
            .segments
            .front()
            .is_some_and(|segment| segment.number == first)
        {
            files.read = at;
        }
        Ok(Spooled {
            settings,
            files: Mutex::new(files),
            changed: Condvar::new(),
            _lock: lock,
        })
    }

    /// Updates the status with the number of records in the spool.
    pub fn count(&self, state: &State) {
        hold(&self.files).count(state, || {});
    }

    /// Returns the number of records that haven't been read.
    #[cfg(test)]
    pub fn waiting(&self) -> u64 {
        hold(&self.files).unread()
    }

    /// Returns the records that an earlier run set aside.
    pub fn set_aside_before(&self) -> Vec<Item> {
        std::mem::take(&mut hold(&self.files).aside_before)
    }

    /// Counts a record that was read or set aside as sent or refused.
    pub fn settle(&self, state: &State, count: impl FnOnce()) {
        let mut files = hold(&self.files);
        files.settled += 1;
        files.count(state, count);
    }

    /// Stores the records that are set aside in a file of their own, so that the records around
    /// them can be deleted. They don't count toward the size of the spool. Otherwise, no record
    /// could be set aside in a full spool, and the first failing one would block all others.
    /// Returns `false`, without a change, if there are more records than before and they can't be
    /// written.
    pub fn keep_aside<'i>(
        &self,
        mut items: impl ExactSizeIterator<Item = &'i Item>,
        state: &State,
    ) -> bool {
        let mut files = hold(&self.files);
        let records = items.len() as u64;
        let mut bytes = files.header.clone();
        let encoded = items.try_for_each(|item| encode(&mut bytes, item));
        let more = records > files.aside;
        let path = files.folder.join(ASIDE);
        let kept = if records == 0 {
            fs::remove_file(&path)
        } else {
            encoded
                .inspect_err(|why| state.noted(state.unready(why)))
                .map_err(io::Error::from)
                .and_then(|()| disk::replace(&path, &bytes, true))
        };
        // If a settled record can't be removed from the file, it's sent again after a restart.
        if kept.is_err() && more {
            return false;
        }
        files.settled +=
            i64::try_from(records).unwrap_or(0) - i64::try_from(files.aside).unwrap_or(0);
        files.aside = records;
        files.count(state, || {});
        true
    }

    /// Writes these records again after all others, so that the records that were read together
    /// with them can be deleted. Returns `false` if no other records were read, the spool still has
    /// enough room, or the write fails.
    pub fn put_back(&self, items: &[Item], state: &State) -> bool {
        let mut files = hold(&self.files);
        // This waits until room is needed, because each of these records then has to fail again.
        if files.in_hand <= items.len() as u64 || files.bytes < self.settings.most / 2 {
            return false;
        }
        let mut out = Vec::new();
        let encoded = items.iter().try_for_each(|item| encode(&mut out, item));
        if let Err(why) = encoded {
            state.noted(state.unready(&why));
            return false;
        }
        // The last segment is never removed.
        let next = files.segments.back().map_or(0, |last| last.number) + 1;
        let written = files
            .begin(next)
            .and_then(|()| files.append(&out, items.len() as u64, u64::MAX, true));
        if written.is_err() {
            return false;
        }
        files.let_go(state);
        true
    }

    /// Returns how many records were lost since the last run, because the spool was damaged or a
    /// write was cut short.
    pub fn lost(&self) -> u64 {
        hold(&self.files).lost
    }

    /// Moves records from the queue to the disk, until the queue has ended.
    pub fn keep(&self, queue: &Queue, state: &State) {
        let mut backoff = Backoff::new(Duration::from_millis(50), Duration::from_secs(5));
        let mut out = Vec::new();
        loop {
            // Except for a single larger record, at most as many bytes as a segment has are taken
            // at once, because a segment's room only becomes free when all of its records are
            // delivered.
            let most = usize::try_from(self.segment_size()).unwrap_or(usize::MAX);
            let mut items = queue.pop(1024, most.min(1 << 20), Duration::from_millis(250));
            if items.is_empty() && queue.is_over() {
                break;
            }
            let mut size = items.len();
            while !items.is_empty() {
                size = size.clamp(1, items.len());
                out.clear();
                let encoded = items[..size]
                    .iter()
                    .try_for_each(|item| encode(&mut out, item));
                if let Err(why) = encoded {
                    // Without a checksum, a frame would count as damaged when it's read. So nothing
                    // is written, and the same records are tried again.
                    state.failed(state.unready(&why));
                    if !queue.sleep(backoff.next()) {
                        return self.close(queue);
                    }
                    continue;
                }
                let mut files = hold(&self.files);
                if files.bytes + out.len() as u64 > self.settings.most {
                    files.make_room();
                }
                if files.bytes + out.len() as u64 > self.settings.most {
                    drop(files);
                    // A record that never fits must not block the application forever.
                    let fits = 2 * HEADER + out.len() as u64 <= self.settings.most;
                    if size > 1 {
                        // Try again with fewer records.
                        size /= 2;
                    } else if state.stops && fits {
                        state.failed(Trouble::SpoolFull);
                        if !queue.sleep(backoff.next()) {
                            return self.close(queue);
                        }
                    } else {
                        state.noted(Trouble::SpoolFull);
                        let item = items.remove(0);
                        queue.done(1, || state.drop_one(&item));
                        item.settle(state, End::Dropped);
                    }
                    continue;
                }
                let always = self.settings.sync == Sync::Always;
                let kept = files.append(&out, size as u64, self.segment_size(), always);
                let settled = if kept.is_ok() { size } else { 0 };
                queue.done(settled, || files.count(state, || {}));
                drop(files);
                if kept.is_err() {
                    state.failed(Trouble::Write);
                    if !queue.sleep(backoff.next()) {
                        return self.close(queue);
                    }
                    continue;
                }
                state.unblocked();
                backoff.reset();
                items
                    .drain(..size)
                    .for_each(|item| item.settle(state, End::Kept));
                size = items.len();
                self.changed.notify_all();
            }
            let mut files = hold(&self.files);
            let due = |since: Instant| match self.settings.sync {
                Sync::Never => false,
                Sync::Every(wait) => since.elapsed() >= wait,
                Sync::Always => true,
            };
            if files.unsynced.is_some_and(due) {
                // The sync is tried again until it succeeds. With `OnFull::Stop`, no new record
                // arrives that could show that the disk works again.
                match files.sync() {
                    Ok(()) => state.unblocked(),
                    Err(_) => state.failed(Trouble::Write),
                }
            }
        }
        if hold(&self.files).sync().is_err() {
            state.failed(Trouble::Write);
        }
        self.close(queue);
    }

    fn segment_size(&self) -> u64 {
        (self.settings.most / 8).min(16 << 20)
    }

    fn close(&self, queue: &Queue) {
        hold(&self.files).until = queue.closing();
        self.changed.notify_all();
    }

    pub fn closing(&self) -> Option<Instant> {
        hold(&self.files).until
    }

    pub fn sleep(&self, time: Duration) -> bool {
        // The records stay in the spool, so a shutdown ends the wait.
        let files = hold(&self.files);
        let waited = self
            .changed
            .wait_timeout_while(files, time, |files| files.until.is_none());
        waited
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .until
            .is_none()
    }

    /// Returns the next records, up to a number of records and bytes. A first record that is larger
    /// is returned alone. Returns an empty list if no records arrive within `look` or they can't be
    /// read now, and `None` at the end or once the deadline has passed.
    pub fn next(
        &self,
        most: (usize, usize),
        linger: Duration,
        look: Duration,
        state: &State,
    ) -> Option<Vec<Item>> {
        let wait = |files, time, holds: &dyn Fn(&mut Files) -> bool| {
            self.changed
                .wait_timeout_while(files, time, holds)
                .unwrap_or_else(PoisonError::into_inner)
                .0
        };
        let nothing = |files: &mut Files| files.unread() == 0 && files.until.is_none();
        let mut files = wait(hold(&self.files), look, &nothing);
        if files.unread() == 0 {
            return files.until.is_none().then(Vec::new);
        }
        if files.until.is_some_and(|until| Instant::now() >= until) {
            return None;
        }
        let mut items = files.read(most, true, state);
        if items.is_empty() {
            // The records can't be read now.
            drop(wait(files, Duration::from_millis(500), &|files| {
                files.until.is_none()
            }));
            return Some(items);
        }
        state.set_oldest(items.first().map(Item::time));
        let end = after(linger);
        while files.until.is_none()
            && let Some(left) = end.checked_duration_since(Instant::now())
        {
            let bytes: usize = items.iter().map(Item::size).sum();
            if items.len() >= most.0 || bytes >= most.1 {
                break;
            }
            files = wait(files, left, &nothing);
            if files.unread() > 0 {
                let more = files.read((most.0 - items.len(), most.1 - bytes), false, state);
                if more.is_empty() {
                    // The next record doesn't fit in this batch.
                    break;
                }
                items.extend(more);
            }
        }
        Some(items)
    }

    pub fn more(&self, state: &State) -> Vec<Item> {
        hold(&self.files).read((8, 1 << 20), true, state)
    }

    /// Marks the records that were read as finished: each was taken, refused, set aside, or written
    /// to the spool again.
    pub fn delivered(&self, state: &State) {
        hold(&self.files).let_go(state);
    }
}

impl Files {
    fn unread(&self) -> u64 {
        self.segments.iter().map(|segment| segment.unread).sum()
    }

    /// Marks everything that was read as finished, and deletes the segments that aren't needed any
    /// more.
    fn let_go(&mut self, state: &State) {
        (self.in_hand, self.settled) = (0, 0);
        self.count(state, || {});
        let number = self
            .segments
            .get(self.reading)
            .map_or(0, |segment| segment.number);
        // If this fails, a few records are sent twice after a restart.
        match position(number, self.read) {
            Ok(position) => {
                let path = self.folder.join("position");
                let _ = disk::replace(&path, position.as_bytes(), false);
            }
            Err(why) => state.noted(state.unready(&why)),
        }
        self.drop_delivered();
    }

    /// Updates the status with the number of records in the spool, and calls `count` to count the
    /// fate of a record.
    fn count(&self, state: &State, count: impl FnOnce()) {
        let all = self.in_hand + self.unread() + self.aside;
        let settled = u64::try_from(self.settled).unwrap_or(0).min(all);
        state.count_spool(all - settled, settled, count);
    }

    /// Reads the records that an earlier run set aside.
    fn take_aside(&mut self) -> io::Result<()> {
        let path = self.folder.join(ASIDE);
        let mut file = match disk::open_there(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            opened => opened?,
        };
        let mut header = vec![0; self.header.len()];
        if file.read_exact(&mut header).is_err() || header != self.header {
            let text = "the records that were set aside are damaged or in another format";
            return Err(io::Error::new(io::ErrorKind::InvalidData, text));
        }
        let mut frames = Frames::new(file, header.len() as u64)?;
        while let Some((item, _)) = frames.next()? {
            self.aside_before.push(item);
        }
        self.lost += frames
            .damaged
            .iter()
            .map(|(_, records)| records)
            .sum::<u64>();
        self.aside = self.aside_before.len() as u64;
        Ok(())
    }

    /// Reads through a segment of an earlier run. That run has finished everything before `from`.
    /// Returns where the remaining records begin. If no frame begins at `from`, that's the first
    /// record.
    fn take_over(&mut self, number: u64, from: u64) -> io::Result<u64> {
        let path = segment_path(&self.folder, number);
        let file = disk::open(&path, false)?;
        let len = file.len()?;
        let mut reader = BufReader::new(file);
        let mut header = Vec::new();
        (&mut reader).take(HEADER).read_until(b'\n', &mut header)?;
        if len <= self.header.len() as u64 && self.header.starts_with(&header) {
            return fs::remove_file(path).map(|()| 0);
        }
        if header != self.header {
            let found = String::from_utf8_lossy(&header);
            let text = format!(
                "the spool has records in another format ({}). Use another folder",
                found.trim()
            );
            return Err(io::Error::new(io::ErrorKind::InvalidData, text));
        }
        let begin = self.header.len() as u64;
        let mut frames = Frames::new(reader.into_inner(), begin)?;
        // The number of all records, and of those before `from` if a frame begins there.
        let (mut records, mut before) = (0, None);
        loop {
            if frames.at == from {
                before = Some(records);
            }
            if frames.next()?.is_none() {
                break;
            }
            records += 1;
        }
        let (from, before) = before.map_or((begin, 0), |before| (from.max(begin), before));
        let (mut end, unread) = (frames.at, records - before);
        // Damaged records that the receiver already has aren't lost.
        frames.damaged.retain(|(place, _)| place.start >= from);
        self.lost += frames
            .damaged
            .iter()
            .map(|(_, records)| records)
            .sum::<u64>();
        if unread == 0 {
            return fs::remove_file(path).map(|()| 0);
        }
        if !frames.damaged.is_empty() {
            // The segment is written again without the damaged places, so that they aren't counted
            // again at the next start. If the disk has no room for the new file, they're counted
            // again.
            let bytes = fs::read(&path)?;
            let at = |byte: u64| usize::try_from(byte).unwrap_or(usize::MAX).min(bytes.len());
            let (mut whole, mut next) = (Vec::with_capacity(bytes.len()), 0);
            for (place, _) in &frames.damaged {
                whole.extend_from_slice(&bytes[next..at(place.start).max(next)]);
                next = at(place.end);
            }
            whole.extend_from_slice(&bytes[next..]);
            if disk::replace(&path, &whole, true).is_ok() {
                end = whole.len() as u64;
            }
        }
        self.bytes += end;
        self.segments.push_back(Segment {
            number,
            end,
            unread,
        });
        Ok(from)
    }

    /// Begins a new segment with this number, or with the next free one.
    fn begin(&mut self, number: u64) -> io::Result<()> {
        self.sync()?;
        for number in (number..=u64::MAX).take(1000) {
            let path = segment_path(&self.folder, number);
            let mut file = match disk::create(&path) {
                // A segment that couldn't be deleted has this number.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                made => made?,
            };
            let ready = file
                .write_all(&self.header)
                .and_then(|()| disk::sync_folder(&path));
            if let Err(error) = ready {
                // Otherwise, the next attempt would find its name taken.
                let _ = fs::remove_file(path);
                return Err(error);
            }
            self.writes = Some(file);
            let end = self.header.len() as u64;
            self.bytes += end;
            self.segments.push_back(Segment {
                number,
                end,
                unread: 0,
            });
            return Ok(());
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }

    /// Writes frames, and with `sync` waits until they're on the disk. After an error, none of the
    /// frames counts as written.
    fn append(
        &mut self,
        frames: &[u8],
        records: u64,
        segment_size: u64,
        sync: bool,
    ) -> io::Result<()> {
        let last = self
            .segments
            .back()
            .map_or((0, 0), |last| (last.number, last.end));
        let is_full = last.1 > self.header.len() as u64
            && last.1.saturating_add(frames.len() as u64) > segment_size;
        if is_full || self.writes.is_none() {
            self.begin(last.0.saturating_add(1))?;
        }
        let (Some(file), Some(last)) = (&mut self.writes, self.segments.back_mut()) else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let written = file.write_all(frames);
        // The frames are written again after a failed `fdatasync`, because another `fdatasync`
        // could succeed without having stored them.
        let written = written.and_then(|()| if sync { file.sync() } else { Ok(()) });
        if let Err(error) = written {
            // Removes an incomplete frame, so that the next frame follows a complete one.
            if file.cut_to(last.end).is_err() {
                self.writes = None;
            }
            return Err(error);
        }
        last.end += frames.len() as u64;
        self.bytes += frames.len() as u64;
        last.unread += records;
        if !sync {
            self.unsynced.get_or_insert_with(Instant::now);
        }
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        if self.unsynced.is_some()
            && let Some(file) = &self.writes
        {
            file.sync()?;
        }
        self.unsynced = None;
        Ok(())
    }

    /// Moves on to the next segment with unread records. Returns whether there is one.
    fn find_unread(&mut self) -> bool {
        while self
            .segments
            .get(self.reading)
            .is_none_or(|segment| segment.unread == 0)
        {
            if self.reading + 1 >= self.segments.len() {
                return false;
            }
            self.reading += 1;
            (self.read, self.reads) = (0, None);
        }
        true
    }

    /// Reads the next records. With `any`, the first record is returned even if it's larger than
    /// the limit.
    fn read(&mut self, most: (usize, usize), any: bool, state: &State) -> Vec<Item> {
        let mut items = Vec::new();
        let mut bytes = 0;
        while items.len() < most.0 && bytes < most.1 && self.find_unread() {
            let segment = &mut self.segments[self.reading];
            let begin = self.read.max(self.header.len() as u64);
            let mut frames = match self.reads.take() {
                Some(frames) => frames,
                None => {
                    let path = segment_path(&self.folder, segment.number);
                    match disk::open_there(&path).and_then(|file| Frames::new(file, begin)) {
                        Ok(frames) => frames,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            state.noted(Trouble::SpoolDamaged);
                            state.lost(segment.unread);
                            (segment.unread, self.read) = (0, segment.end);
                            continue;
                        }
                        Err(_) => {
                            // This is tried again later, because the records may still be there.
                            state.unreachable(Trouble::SpoolUnreadable);
                            break;
                        }
                    }
                }
            };
            match frames.next() {
                Ok(Some((item, size))) => {
                    if bytes + item.size() > most.1 && !(any && items.is_empty()) {
                        // This record is the first of the next batch.
                        if frames.back(size).is_ok() {
                            self.reads = Some(frames);
                        }
                        break;
                    }
                    bytes += item.size();
                    self.read = frames.at;
                    self.reads = Some(frames);
                    segment.unread -= 1;
                    items.push(item);
                }
                Ok(None) => {
                    // The file changed after it was written, and has no complete frame after this
                    // position.
                    state.noted(Trouble::SpoolDamaged);
                    state.lost(segment.unread);
                    (segment.unread, self.read) = (0, segment.end);
                }
                Err(error) => {
                    // The frame couldn't be read or checked, but it may be complete. It isn't
                    // skipped, and is tried again.
                    let trouble = state.trouble_of(&error, Trouble::SpoolUnreadable);
                    state.unreachable(trouble);
                    break;
                }
            }
        }
        self.in_hand += items.len() as u64;
        self.count(state, || {});
        items
    }

    /// Removes the segments whose records are all delivered, except the last one.
    fn drop_delivered(&mut self) {
        if self.in_hand > 0 {
            return;
        }
        self.find_unread();
        for segment in self.segments.drain(..self.reading) {
            let _ = fs::remove_file(segment_path(&self.folder, segment.number));
            self.bytes -= segment.end;
        }
        self.reading = 0;
    }

    /// Begins a new segment and removes the last one, if all records are delivered.
    fn make_room(&mut self) {
        let empty = self.header.len() as u64;
        let last = self.segments.back().filter(|last| last.end > empty);
        if let Some(number) = last.map(|last| last.number)
            && self.in_hand == 0
            && self.unread() == 0
            && self.begin(number.saturating_add(1)).is_ok()
        {
            self.drop_delivered();
        }
    }
}
