//! Records on the disk until a receiver has them.
//!
//! A spool is a folder of segments, `<number>.spool`. Each begins with a line that
//! names its format, and has one frame for each record: its length (4 bytes, big
//! endian), the first 8 bytes of the SHA-256 of the rest, and the rest: the ID, the
//! time in microseconds since 1970 (8 bytes), the severity (1), the trace (25, all
//! zero without one), how many lost records it tells of (8), the length of the type (1),
//! the type, and the record. The file `position` says up to where the receiver has them: the number of a segment, the
//! byte in it, and the first 8 bytes of the SHA-256 of both. The file `aside` has the frames of
//! records that failed alone and wait for another attempt, while those after them go on.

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

/// A folder in which records wait until they're sent, also when the application or the
/// machine starts again. Syslog has no confirmation, so a record that was sent can still be
/// lost.
///
/// Delivered records stay in the last file until it's full or the log starts again. It has up
/// to an eighth of [`size`](Self::size), 16 MiB at most.
///
/// It's created with mode 700, and its files with mode 600. Records in it have been
/// through the privacy settings.
///
/// [`Builder::start`](crate::Builder::start) returns an error if the group or others can write
/// one of its files. In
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
    /// A spool in this folder, which one destination has for itself.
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

    /// Sets the most bytes that it holds (256 MiB without it, at least 1 MiB, and twice
    /// [`longest_record`](crate::Builder::longest_record)). When it's full, new records are
    /// dropped and counted, or refused with [`OnFull::Stop`](crate::OnFull::Stop). Records
    /// that are set aside, as the receiver fails over each of them alone, have up to 4 MiB
    /// more.
    pub fn size(mut self, bytes: u64) -> Self {
        self.most = bytes.max(1 << 20);
        self
    }

    /// Sets when the disk is told to keep what was written (within a second
    /// without it).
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
    /// Where its last whole frame ends.
    end: u64,
    /// Records that weren't read yet.
    unread: u64,
}

struct Files {
    folder: PathBuf,
    /// The first line of each segment.
    header: Vec<u8>,
    segments: VecDeque<Segment>,
    /// The last segment.
    writes: Option<DiskFile>,
    /// Which segment is read. Those before it have only records in hand.
    reading: usize,
    /// It, as far as it was read.
    reads: Option<Frames>,
    /// Up to where its records were read.
    read: u64,
    /// Records that were read since the position was written.
    in_hand: u64,
    /// How many more of them are settled or set aside than went from there.
    settled: i64,
    /// Records that are set aside.
    aside: u64,
    /// Those of an earlier run.
    aside_before: Vec<Item>,
    bytes: u64,
    until: Option<Instant>,
    unsynced: Option<Instant>,
    /// Records that a damaged spool lost, found as it was opened.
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
        // After the last one that was delivered, as its number may be in `position`.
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
        // Always a new segment, so that nothing follows a part of a frame.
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

    /// Counts the records in it, for the status.
    pub fn count(&self, state: &State) {
        hold(&self.files).count(state, || {});
    }

    /// Records that weren't read.
    #[cfg(test)]
    pub fn waiting(&self) -> u64 {
        hold(&self.files).unread()
    }

    /// The records that an earlier run set aside.
    pub fn set_aside_before(&self) -> Vec<Item> {
        std::mem::take(&mut hold(&self.files).aside_before)
    }

    /// Counts a record that was read or set aside as sent or refused.
    pub fn settle(&self, state: &State, count: impl FnOnce()) {
        let mut files = hold(&self.files);
        files.settled += 1;
        files.count(state, count);
    }

    /// Keeps the records that are set aside apart, so that others can be let go of. They
    /// don't count toward the size of the spool: in a full one none could be set aside, and
    /// the first would hold up all of it. `false` if they can't be written: then nothing has
    /// changed.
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
        // If one that is settled can't be taken out, it's sent again after a restart.
        if kept.is_err() && more {
            return false;
        }
        files.settled +=
            i64::try_from(records).unwrap_or(0) - i64::try_from(files.aside).unwrap_or(0);
        files.aside = records;
        files.count(state, || {});
        true
    }

    /// Writes these behind all others, so that those that were read with them can be let go
    /// of. `false` if there are none, or the disk doesn't take them.
    pub fn put_back(&self, items: &[Item], state: &State) -> bool {
        let mut files = hold(&self.files);
        // Not before the room is needed, as each of them has to fail again then.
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

    /// Records that were lost since the last run, because the spool was damaged on the
    /// disk or a write was cut short.
    pub fn lost(&self) -> u64 {
        hold(&self.files).lost
    }

    /// Moves records from the queue to the disk, until the queue is over.
    pub fn keep(&self, queue: &Queue, state: &State) {
        let mut backoff = Backoff::new(Duration::from_millis(50), Duration::from_secs(5));
        let mut out = Vec::new();
        loop {
            // No more than a segment has, as its room is free only once all of it is delivered.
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
                    // They come again: nothing goes out that couldn't be told from damage.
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
                    // One that never fits can't stop the application for good.
                    let fits = 2 * HEADER + out.len() as u64 <= self.settings.most;
                    if size > 1 {
                        // As many as fit.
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
                // Tried again until it succeeds, as with `OnFull::Stop` no record comes that
                // would show that the disk works again.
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
        // The spool stays: at a shutdown nothing is waited for.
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

    /// The next records, at most so many and so many bytes, or none in this time. `None` at
    /// the end.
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
            // It can't be read now.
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
                    // The next one has no room in this batch.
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

    /// Lets go of the records that were read: the receiver has them, or they're set aside.
    pub fn delivered(&self, state: &State) {
        hold(&self.files).let_go(state);
    }
}

impl Files {
    fn unread(&self) -> u64 {
        self.segments.iter().map(|segment| segment.unread).sum()
    }

    /// Lets go of everything that was read.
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

    /// Counts the records in it, and what became of one of them.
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

    /// Reads through a segment of an earlier run, of which the receiver has what comes
    /// before `from`. Returns where the rest begins.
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
        // Records in all, and before `from` if a frame begins there.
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
        // What the receiver has isn't lost.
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
            // Without the damaged places, so that they aren't counted again at the next
            // start. If the disk has no room for that, they are.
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

    /// Begins a new segment, with this number or the next that is free.
    fn begin(&mut self, number: u64) -> io::Result<()> {
        self.sync()?;
        for number in (number..=u64::MAX).take(1000) {
            let path = segment_path(&self.folder, number);
            let mut file = match disk::create(&path) {
                // One that couldn't be removed.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                made => made?,
            };
            let ready = file
                .write_all(&self.header)
                .and_then(|()| disk::sync_folder(&path));
            if let Err(error) = ready {
                // Or its name would be taken at the next attempt.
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

    /// Writes frames, and with `sync` has the disk keep them. After an error none of
    /// them is there.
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
        // After a failed `fdatasync` they're written again: another one could succeed
        // without them.
        let written = written.and_then(|()| if sync { file.sync() } else { Ok(()) });
        if let Err(error) = written {
            // Takes a part of a frame back, so that the next one follows a whole one.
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

    /// Goes on to the next segment that has records. Whether there is one.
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

    /// Reads the next records. `any` gives one also if it has more bytes than wanted.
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
                            // Tried again later: its records may still be there.
                            state.unreachable(Trouble::SpoolUnreadable);
                            break;
                        }
                    }
                }
            };
            match frames.next() {
                Ok(Some((item, size))) => {
                    if bytes + item.size() > most.1 && !(any && items.is_empty()) {
                        // It's the first of the next batch.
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
                    // Changed since it was written, and nothing whole follows.
                    state.noted(Trouble::SpoolDamaged);
                    state.lost(segment.unread);
                    (segment.unread, self.read) = (0, segment.end);
                }
                Err(error) => {
                    // Nothing is given up: it may be whole.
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

    /// Removes the segments whose records are all delivered, but for the last one.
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

    /// Removes the last segment too if everything in it is delivered.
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
