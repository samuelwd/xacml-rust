//! A log in a file: rotation, recovery after a crash, and the optional hash chain.

use std::fs;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime};

use crate::catalog::own;
use crate::chain::{self, Checkpoint, LONGEST_LINE, Problem};
use crate::destination::Item;
use crate::disk::{self, DiskFile};
use crate::primitives::Unready;
use crate::sink::{Done, Sink};
use crate::status::State;
use crate::{Event, time};

/// When `fdatasync` is called.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Sync {
    /// Only when the file is rotated or opened again after a problem, or the log shuts down.
    /// Otherwise, the operating system decides when the data reaches the disk. A crash of the
    /// process loses nothing that was written, but a power failure can lose about the last half
    /// minute, or more on some systems.
    Never,
    /// This long after the first unsynced write. The time is checked after each batch, and every
    /// 250 ms while no records arrive.
    Every(Duration),
    /// After each write, before [`Logger::record_and_wait`](crate::Logger::record_and_wait)
    /// returns. Records that wait at the same time share one call.
    Always,
}

/// The settings of a file. See
/// [Settings](https://github.com/samuelwd/audit-log-rust/blob/main/docs/audit-log.md#settings).
///
/// ```
/// use std::time::Duration;
/// use audit_log::LogFile;
///
/// let file = LogFile::new("/var/log/payments/audit.log")
///     .rotate_at(256 << 20)
///     .rotate_after(Duration::from_secs(24 * 3600))
///     .keep(90)
///     .chain();
/// ```
#[derive(Debug, Clone)]
#[must_use = "a file is written once it's a destination"]
pub struct LogFile {
    path: PathBuf,
    size: u64,
    age: Option<Duration>,
    keep: Option<usize>,
    sync: Sync,
    chain: bool,
    checkpoint_lines: u64,
    checkpoint_every: Duration,
}

impl LogFile {
    /// Creates the settings for a file at this path. Its folder must exist. On Unix, the files that
    /// the log creates get mode 600, and an existing file keeps its mode.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        LogFile {
            path: path.into(),
            size: 100 << 20,
            age: None,
            keep: None,
            sync: Sync::Every(Duration::from_secs(1)),
            chain: false,
            checkpoint_lines: 10_000,
            checkpoint_every: Duration::from_secs(600),
        }
    }

    /// Sets the size in bytes at which the file is rotated (100 MiB by default, at least 64
    /// KiB). The file is renamed to `<path>.<UTC time>`, and a new file is created. If the
    /// clock was set back, the name has the time of the newest rotated file and a number.
    pub fn rotate_at(mut self, bytes: u64) -> Self {
        self.size = bytes.max(64 << 10);
        self
    }

    /// Also rotates the file at this age. A restart doesn't reset the age. An empty file isn't
    /// rotated.
    pub fn rotate_after(mut self, age: Duration) -> Self {
        self.age = Some(age.max(Duration::from_secs(1)));
        self
    }

    /// Deletes the oldest rotated files when there are more than this. By default, none is
    /// deleted. A client that can cause many records can also cause older files to be deleted.
    /// To prevent the loss, send the records to another destination too, or collect the files
    /// before they're deleted.
    pub fn keep(mut self, files: usize) -> Self {
        self.keep = Some(files);
        self
    }

    /// Sets when `fdatasync` is called ([`Sync::Every`] with one second by default).
    pub fn sync(mut self, sync: Sync) -> Self {
        self.sync = sync;
        self
    }

    /// Adds a hash chain: each line has its number, the hash of the line before it, and its own
    /// hash, so that [`verify`](crate::verify) finds a line that was changed, removed, or
    /// added. This needs [`Format::Json`](crate::Format::Json).
    pub fn chain(mut self) -> Self {
        self.chain = true;
        self
    }

    /// Sets how often a checkpoint of the chained file is sent as an event to every other
    /// destination, so that a copy of the checkpoint is kept elsewhere. A checkpoint is due
    /// after this many lines (10,000 by default), or this long after the last checkpoint if
    /// there's more than one new line (ten minutes by default). New lines that only have the
    /// checkpoints of other chained files don't cause a checkpoint. Whatever is set here, a
    /// checkpoint is also sent at the start if the chain has lines, and at the shutdown if there
    /// are lines after the last checkpoint.
    pub fn checkpoints(mut self, lines: u64, every: Duration) -> Self {
        self.checkpoint_lines = lines.max(1);
        self.checkpoint_every = every;
        self
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn is_chained(&self) -> bool {
        self.chain
    }
}

/// What was found wrong with a file, for an `audit_log.file.recover` record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Recovery {
    /// Bytes of an unfinished last line, which were moved to a separate file.
    pub cut: u64,
    /// Lines that the chain had, according to `.head`, and that are missing in the file.
    pub missing: u64,
    /// Bytes that were removed from the file, or were in a file that was deleted.
    pub removed: u64,
    /// Bytes of a file that was moved away.
    pub moved: u64,
    /// Whether the last line has the number in `.head` but a different hash.
    pub changed: bool,
    /// Lines that are in the file although `fdatasync` failed. A power failure can lose them.
    pub unsynced: u64,
}

impl Recovery {
    pub fn event(self, destination: String) -> Event {
        Event::new(own::RECOVERED)
            .detail("destination", destination)
            .detail("cut_bytes", self.cut)
            .detail("missing_records", self.missing)
            .detail("removed_bytes", self.removed)
            .detail("moved_bytes", self.moved)
            .detail("last_line_changed", self.changed)
            .detail("unsynced_records", self.unsynced)
    }
}

pub(crate) struct FileSink {
    settings: LogFile,
    /// The open file. `None` after an error, until the file can be opened again.
    file: Option<DiskFile>,
    head: Option<DiskFile>,
    _lock: disk::Lock,
    /// The length of the file up to the end of the last whole line.
    len: u64,
    /// Bytes after `len`: the start of the next line, from a write that was cut short and
    /// couldn't be undone. The next write continues after them.
    begun: usize,
    opened: Instant,
    age: Duration,
    /// The state of the hash chain after the last whole line.
    chain: Checkpoint,
    recovery: Recovery,
    checked: Instant,
    /// The time of the first write since the last `fdatasync`, and the number of lines written
    /// since then. The number is 0 if a failed `fdatasync` has already counted them as unsafe.
    unsynced: Option<(Instant, u64)>,
    rotation_failed: Option<Instant>,
    /// The number of the line of the last checkpoint, and when the checkpoint was made. `None`
    /// before the first checkpoint, and after the file was moved away, so that a new checkpoint
    /// is sent soon.
    checkpointed: Option<(u64, Instant)>,
    /// Whether a line after the last checkpoint has a record that isn't the checkpoint of
    /// another chained file.
    news: bool,
    buffer: Vec<u8>,
    /// The end of each line in the buffer.
    ends: Vec<usize>,
}

/// How long a check that the path still names the open file stays valid.
const LOOK_AGAIN: Duration = Duration::from_secs(1);
const WRITE_AT_ONCE: usize = 256 << 10;

impl FileSink {
    pub fn open(settings: LogFile) -> io::Result<Self> {
        let lock = disk::lock(&settings.path)?;
        let head = if settings.chain {
            Some(disk::open(&disk::beside(&settings.path, ".head"), false)?)
        } else {
            None
        };
        let now = Instant::now();
        let mut sink = FileSink {
            settings,
            file: None,
            head,
            _lock: lock,
            len: 0,
            begun: 0,
            opened: now,
            age: Duration::ZERO,
            chain: Checkpoint::start(),
            recovery: Recovery::default(),
            checked: now,
            unsynced: None,
            rotation_failed: None,
            checkpointed: None,
            news: false,
            buffer: Vec::new(),
            ends: Vec::new(),
        };
        let mut file = sink.open_file()?;
        if sink.settings.chain {
            sink.chain = sink.last_link(&mut file)?;
        }
        sink.file = Some(file);
        Ok(sink)
    }

    /// Returns the line after which the hash chain continues: the last line, or the one in
    /// `.head` if lines are missing at the end.
    fn last_link(&mut self, file: &mut DiskFile) -> io::Result<Checkpoint> {
        let head = self.read_head();
        let broken = |problem: Problem| {
            let text = format!("its last line can't be continued: {problem}. Move the file away");
            io::Error::new(io::ErrorKind::InvalidData, text)
        };
        let tail = match last_line(file, self.len)? {
            Some(line) => Some(Checkpoint::from(chain::read(&line)?.map_err(broken)?)),
            // The file is empty, for example after a rotation, so the last line is in the
            // newest rotated file. `.head` alone isn't enough, because it can be older than
            // that line after a power failure.
            None => match last_rotated(&self.settings.path)? {
                Some(Ok(link)) => Some(link.into()),
                Some(Err(Problem::NoChain)) | None => None,
                Some(Err(problem)) if head.is_none() => return Err(broken(problem)),
                Some(Err(_)) => None,
            },
        };
        let last = match (head, tail) {
            (Some(head), Some(tail)) if head.sequence > tail.sequence => {
                self.recovery.missing = head.sequence - tail.sequence;
                head
            }
            (head, Some(tail)) => {
                self.recovery.changed =
                    head.is_some_and(|head| head.sequence == tail.sequence && head != tail);
                tail
            }
            (head, None) => head.unwrap_or_else(Checkpoint::start),
        };
        if last.sequence == u64::MAX {
            let text =
                "no number comes after that of its last line. Move the file and its .head away";
            return Err(io::Error::new(io::ErrorKind::InvalidData, text));
        }
        Ok(last)
    }

    /// Opens the file, and moves an unfinished last line to a separate file.
    fn open_file(&mut self) -> io::Result<DiskFile> {
        let path = &self.settings.path;
        let mut file = disk::open(path, true)?;
        let len = file.len()?;
        if len == 0 {
            disk::sync_folder(path)?;
        }
        let good = end_of_lines(&mut file, len)?;
        if good < len {
            let (mut kept, name) = disk::create_beside(&disk::beside(path, ".cut"))?;
            file.seek(SeekFrom::Start(good))?;
            let moved = io::copy(&mut (&mut file).take(len - good), &mut kept)
                .and_then(|_| kept.sync())
                .and_then(|()| file.cut_to(good));
            if let Err(error) = moved {
                // The unfinished line is still in the file. Without the removal, each attempt
                // would leave another copy.
                let _ = fs::remove_file(name);
                return Err(error);
            }
            file.sync()?;
            self.recovery.cut += len - good;
        }
        self.age = began(&mut file)
            .or_else(|| file.began())
            .and_then(|began| began.elapsed().ok())
            .unwrap_or_default();
        self.opened = Instant::now();
        self.checked = self.opened;
        (self.len, self.begun) = (good, 0);
        Ok(file)
    }

    /// Reads the checkpoint in `.head`. It's a single line of fixed length that is overwritten
    /// in place.
    fn read_head(&mut self) -> Option<Checkpoint> {
        let head = self.head.as_mut()?;
        let mut text = String::new();
        head.seek(SeekFrom::Start(0)).ok()?;
        head.take(256).read_to_string(&mut text).ok()?;
        text.strip_suffix('\n')?.parse().ok()
    }

    fn write_head(&mut self) {
        if let Some(head) = &mut self.head {
            let line = format!("{:020}:{}\n", self.chain.sequence, self.chain.hash);
            // Errors are ignored. An old `.head` only means that missing lines or a changed last
            // line may not be detected at the next start.
            let _ = head
                .seek(SeekFrom::Start(0))
                .and_then(|_| head.write_all(line.as_bytes()));
        }
    }

    /// Checks that the file has the expected length and, at most once a second, that the path still
    /// names the file. If the file was moved, removed, or changed in length, opens the path again,
    /// and notes moved and lost bytes in `recovery`.
    fn look(&mut self) -> io::Result<()> {
        if let Some(file) = &self.file {
            let look = self.checked.elapsed() >= LOOK_AGAIN;
            let moved = look && !file.is_at(&self.settings.path);
            let (own, found) = (self.len + self.begun as u64, file.len()?);
            if look {
                self.checked = Instant::now();
            }
            if moved && file.is_removed() {
                self.recovery.removed += own;
            } else {
                self.recovery.removed += own.saturating_sub(found);
                if moved {
                    self.recovery.moved += own;
                    self.checkpointed = None;
                }
            }
            if moved || found != own {
                if self.sync_now().is_err() {
                    self.unsynced = None;
                }
                (self.file, self.begun) = (None, 0);
            }
        }
        if self.file.is_none() {
            self.file = Some(self.open_file()?);
        }
        Ok(())
    }

    /// Calls `fdatasync` for the written lines. If it fails, counts them once in
    /// `recovery.unsynced`, and the next call tries again.
    fn sync_now(&mut self) -> io::Result<()> {
        if let (Some((_, lines)), Some(file)) = (&mut self.unsynced, &self.file) {
            file.sync()
                .inspect_err(|_| self.recovery.unsynced += std::mem::take(lines))?;
        }
        self.unsynced = None;
        Ok(())
    }

    /// Returns whether the file must be rotated before `more` bytes are written to it. `begun`
    /// says that some of those bytes already belong to this file. After a failed rotation,
    /// waits a minute before the next attempt.
    fn is_due(&self, begun: bool, more: u64) -> bool {
        let old = || {
            self.settings
                .age
                .is_some_and(|age| self.age.saturating_add(self.opened.elapsed()) >= age)
        };
        let failed = || {
            self.rotation_failed
                .is_some_and(|failed| failed.elapsed() < Duration::from_secs(60))
        };
        (self.len > 0 || begun)
            && self.begun == 0
            && (self.len.saturating_add(more) > self.settings.size || old())
            && !failed()
    }

    /// Rotates the file. If the file can't be renamed, the log continues in it.
    fn rotate(&mut self) -> io::Result<()> {
        if self.sync_now().is_err() {
            // `sync_now` has already counted these lines. A later `fdatasync` can't save them.
            self.unsynced = None;
        }
        let head = self.head.as_ref().map_or(Ok(()), DiskFile::sync);
        // Reserves the name by creating an empty file, because a rename would silently replace
        // an existing file.
        let moved = head
            .and_then(|()| take_name(&self.settings.path))
            .and_then(|name| {
                fs::rename(&self.settings.path, &name).inspect_err(|_| {
                    let _ = fs::remove_file(&name);
                })
            });
        if let Err(error) = moved {
            self.rotation_failed = Some(Instant::now());
            return Err(error);
        }
        self.rotation_failed = None;
        self.file = None;
        self.look()?;
        self.delete_old();
        Ok(())
    }

    fn delete_old(&self) {
        let Some(keep) = self.settings.keep else {
            return;
        };
        let mut old = rotated(&self.settings.path);
        let extra = old.len().saturating_sub(keep);
        for (_, file) in old.drain(..extra) {
            let _ = fs::remove_file(file);
        }
    }

    /// Writes the first of these records, as many as fit into the current file and one write.
    fn write_some(&mut self, items: &[Item], done: &mut Done) -> io::Result<()> {
        self.look()?;
        self.buffer.clear();
        self.ends.clear();
        let mut chain = self.chain.clone();
        let mut hashed = Ok(());
        for item in items {
            let start = self.buffer.len();
            if self.settings.chain {
                hashed = chain::append(&mut self.buffer, &item.bytes, &mut chain);
                if hashed.is_err() {
                    // No line is written without its hash. The lines before this record are
                    // still written, and the caller retries from this record.
                    break;
                }
            } else {
                self.buffer.extend_from_slice(&item.bytes);
                self.buffer.push(b'\n');
            }
            if self.is_due(start > 0, self.buffer.len() as u64) {
                if start > 0 {
                    // The current line goes into the next file as a whole.
                    self.buffer.truncate(start);
                    break;
                }
                // If the file can't be moved, the log continues in it.
                let _ = self.rotate();
                if self.file.is_none() {
                    self.look()?;
                }
            }
            self.ends.push(self.buffer.len());
            if self.buffer.len() >= WRITE_AT_ONCE {
                break;
            }
        }
        if self.ends.is_empty() {
            return Ok(hashed?);
        }
        let before = (self.len, self.chain.clone());
        let written = self.write_buffer();
        let lines = self.unsettled(&before);
        if lines > 0 && self.settings.sync == Sync::Always {
            self.keep(before, lines, done)?;
        } else {
            done.safe += lines;
        }
        written.and_then(|()| Ok(hashed?))
    }

    /// Returns how many lines of the buffer were written since `before`.
    fn unsettled(&self, before: &(u64, Checkpoint)) -> usize {
        self.ends
            .partition_point(|end| before.0 + *end as u64 <= self.len)
    }

    /// Writes the lines in the buffer. After an error, the lines that were written completely
    /// stay and count as written.
    fn write_buffer(&mut self) -> io::Result<()> {
        let Some(file) = &mut self.file else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let begun = std::mem::take(&mut self.begun).min(self.buffer.len());
        let (written, result) = file.write_most(&self.buffer[begun..]);
        let written = begun + written;
        let whole = self.ends.partition_point(|end| *end <= written);
        let end = whole.checked_sub(1).map_or(0, |last| self.ends[last]);
        // Removes the written part of a line, so that nobody reads an incomplete line. This
        // also works on a full disk. If it fails, for example in an append-only file, the next
        // write adds the rest of the line.
        if written > end && file.cut_to(self.len + end as u64).is_err() {
            self.begun = written - end;
        }
        if whole == 0 {
            return result;
        }
        self.len += end as u64;
        if self.settings.chain {
            let start = whole.checked_sub(2).map_or(0, |last| self.ends[last]);
            // `appended` reads the hash from the line and computes nothing. The line is already
            // in the file, so a failing FIPS module must not cause an error here.
            let last = chain::appended(self.buffer[start..end].trim_ascii_end());
            self.chain = last.ok_or(io::ErrorKind::InvalidData)?.into();
            self.write_head();
        }
        self.unsynced.get_or_insert((Instant::now(), 0)).1 += whole as u64;
        result
    }

    /// Calls `fdatasync` for [`Sync::Always`], and counts the lines as safe if it succeeds. If it
    /// fails, removes the lines from the file so that the caller writes them again. A second
    /// `fdatasync` could succeed without having written them. Lines that can't be removed count as
    /// unsafe.
    fn keep(&mut self, before: (u64, Checkpoint), lines: usize, done: &mut Done) -> io::Result<()> {
        let Some(file) = &self.file else {
            return Err(io::ErrorKind::NotFound.into());
        };
        let Err(error) = file.sync() else {
            self.unsynced = None;
            done.safe += lines;
            return Ok(());
        };
        if self.begun == 0 && file.cut_to(before.0).is_ok() {
            (self.len, self.chain) = before;
            self.write_head();
            self.unsynced = None;
        } else {
            // The lines can't be removed, so they stay in the file and are reported as not
            // safe.
            self.recovery.unsynced += lines as u64;
            self.unsynced = Some((Instant::now(), 0));
            done.unsafe_ += lines;
        }
        Err(error)
    }
}

/// Creates an empty file under the name that the log is renamed to. The name sorts after those
/// of the other rotated files. If the clock was set back since the last rotation, the name has
/// the time of the newest rotated file and a number.
fn take_name(path: &Path) -> io::Result<PathBuf> {
    let (mut stamp, mut number) = (time::compact(SystemTime::now()), 0);
    if let Some(((last, last_number), _)) = rotated(path).pop()
        && last >= stamp
    {
        (stamp, number) = (last, last_number.saturating_add(1));
    }
    for number in (number..=u32::MAX).take(1000) {
        let name = if number == 0 {
            disk::beside(path, &format!(".{stamp}"))
        } else {
            disk::beside(path, &format!(".{stamp}.{number}"))
        };
        match disk::create(&name) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            made => return made.map(|_| name),
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

/// Returns the `chain` member of the last line in the newest rotated file that can be read and
/// has a line, or the problem with that line.
fn last_rotated(path: &Path) -> Result<Option<Result<chain::Link, Problem>>, Unready> {
    let last = rotated(path).iter().rev().find_map(|(_, path)| {
        let mut file = disk::open_to_read(path).ok()?;
        let len = file.len().ok()?;
        let good = end_of_lines(&mut file, len).ok()?;
        Some(chain::read(&last_line(&mut file, good).ok()??))
    });
    last.transpose()
}

/// Returns the files that a log was rotated into, the oldest first.
///
/// ```no_run
/// # use audit_log::{rotated_files, verify};
/// let mut files = rotated_files("audit.log");
/// files.push("audit.log".into());
/// let verified = verify(&files, &[])?;
/// # Ok::<(), audit_log::VerifyError>(())
/// ```
#[must_use]
pub fn rotated_files(path: impl AsRef<Path>) -> Vec<PathBuf> {
    rotated(path.as_ref())
        .into_iter()
        .map(|(_, path)| path)
        .collect()
}

/// The time and the number in the name of a rotated file, and its path.
type Rotated = ((String, u32), PathBuf);

fn rotated(path: &Path) -> Vec<Rotated> {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let file = entry.file_name();
        let Some(rest) = file
            .to_str()
            .and_then(|file| file.strip_prefix(name)?.strip_prefix('.'))
        else {
            continue;
        };
        let (stamp, number) = rest.split_once('.').unwrap_or((rest, "0"));
        let shape = stamp.len() == 16
            && stamp.bytes().enumerate().all(|(at, byte)| match at {
                8 => byte == b'T',
                15 => byte == b'Z',
                _ => byte.is_ascii_digit(),
            });
        if let (true, Ok(number)) = (shape, number.parse::<u32>()) {
            found.push(((stamp.to_owned(), number), entry.path()));
        }
    }
    found.sort();
    found
}

impl Sink for FileSink {
    fn write(&mut self, items: &[Item], done: &mut Done) -> io::Result<()> {
        while done.all() < items.len() {
            let before = done.all();
            let written = self.write_some(&items[before..], done);
            self.news |= items[before..done.all()]
                .iter()
                .any(|item| item.kind() != own::CHECKPOINT);
            written?;
        }
        Ok(())
    }

    fn idle(&mut self) -> io::Result<()> {
        if self.checked.elapsed() >= LOOK_AGAIN {
            self.look()?;
        }
        if self.is_due(false, 0) {
            let _ = self.rotate();
        }
        let wait = match self.settings.sync {
            Sync::Never => return Ok(()),
            Sync::Always => Duration::ZERO,
            Sync::Every(wait) => wait,
        };
        match self.unsynced {
            Some((since, _)) if since.elapsed() >= wait => self.sync_now(),
            _ => Ok(()),
        }
    }

    fn take_recovery(&mut self) -> Recovery {
        std::mem::take(&mut self.recovery)
    }

    fn finish(&mut self) -> io::Result<()> {
        self.unsynced.get_or_insert((Instant::now(), 0));
        self.sync_now()?;
        self.head.as_ref().map_or(Ok(()), DiskFile::sync)
    }

    fn checkpoint(&mut self, state: &State) -> Option<Checkpoint> {
        if !self.settings.chain {
            return None;
        }
        self.show_chain(state);
        let new = |since: u64| self.chain.sequence.saturating_sub(since);
        let due = match self.checkpointed {
            // Without this case, chained files would answer each other's checkpoints with
            // checkpoints forever.
            Some(_) if !self.news => false,
            Some((since, at)) => {
                new(since) >= self.settings.checkpoint_lines
                    || (new(since) > 1 && at.elapsed() >= self.settings.checkpoint_every)
            }
            None if self.chain.sequence > 0 => true,
            None => {
                self.checkpointed = Some((0, Instant::now()));
                false
            }
        };
        due.then(|| {
            self.checkpointed = Some((self.chain.sequence, Instant::now()));
            self.news = false;
            state
                .told_chain
                .store(self.chain.sequence, Ordering::SeqCst);
            self.chain.clone()
        })
    }

    fn show_chain(&self, state: &State) {
        if self.settings.chain {
            state.set_chain(&self.chain);
        }
    }
}

/// Returns the position after the last line break. The bytes after it are an unfinished line.
fn end_of_lines(file: &mut DiskFile, len: u64) -> io::Result<u64> {
    let mut block = [0; 4096];
    let mut end = len;
    while end > 0 {
        let start = end.saturating_sub(block.len() as u64);
        let part = &mut block[..usize::try_from(end - start).unwrap_or_default()];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(part)?;
        if let Some(at) = part.iter().rposition(|byte| *byte == b'\n') {
            return Ok(start + at as u64 + 1);
        }
        if len - start > 2 * LONGEST_LINE as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "it isn't a file of lines",
            ));
        }
        end = start;
    }
    Ok(0)
}

/// Returns the last line without its line break, or `None` if the file is empty.
fn last_line(file: &mut DiskFile, len: u64) -> io::Result<Option<Vec<u8>>> {
    if len == 0 {
        return Ok(None);
    }
    let start = end_of_lines(file, len - 1)?;
    let size = usize::try_from(len - 1 - start).unwrap_or(usize::MAX);
    if size > LONGEST_LINE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "its last line is too long",
        ));
    }
    let mut line = vec![0; size];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut line)?;
    Ok(Some(line))
}

/// Returns the time of the first record, from which the file's age is computed after a restart.
/// Returns `None` if the first 512 bytes have no JSON member `time`, as in most other formats.
fn began(file: &mut DiskFile) -> Option<SystemTime> {
    const BEFORE: &str = "\"time\":\"";
    let mut start = [0; 512];
    file.seek(SeekFrom::Start(0)).ok()?;
    let read = file.read(&mut start).ok()?;
    let text = String::from_utf8_lossy(&start[..read]);
    let at = text.find(BEFORE)? + BEFORE.len();
    time::parse(text.get(at..at + 27)?)
}
