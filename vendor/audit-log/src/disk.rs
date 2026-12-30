//! Files that only their owner can write.

#[cfg(test)]
pub(crate) mod faults;
#[cfg(all(test, feature = "forward"))]
mod tests;

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// A file that this crate writes. The crate's own tests can simulate a full or broken disk
/// for it.
#[derive(Debug)]
pub(crate) struct DiskFile {
    file: File,
    #[cfg(test)]
    faults: Option<std::sync::Arc<faults::Faults>>,
}

impl DiskFile {
    fn new(file: File, path: &Path) -> Self {
        let _ = path;
        DiskFile {
            #[cfg(test)]
            faults: faults::of(path),
            file,
        }
    }

    pub fn len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }

    /// Returns the earlier of the creation and modification times. A copy that replaced the
    /// file has a newer creation time, and some file systems only store the modification
    /// time.
    pub fn began(&self) -> Option<std::time::SystemTime> {
        let found = self.file.metadata().ok()?;
        let times = [found.created().ok(), found.modified().ok()];
        times.into_iter().flatten().min()
    }

    /// Shortens the file to `len` bytes. If the file is already shorter, for example because
    /// somebody else emptied it, returns an error, because extending it would fill it with
    /// zeros.
    pub fn cut_to(&self, len: u64) -> io::Result<()> {
        #[cfg(test)]
        if let Some(faults) = &self.faults {
            faults.cut(len)?;
        }
        match self.len()? {
            now if now < len => Err(io::ErrorKind::UnexpectedEof.into()),
            now if now == len => Ok(()),
            _ => self.file.set_len(len),
        }
    }

    /// Writes the content to the disk (`fdatasync`).
    pub fn sync(&self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(faults) = &self.faults {
            faults.sync(self.len()?)?;
        }
        self.file.sync_data()
    }

    /// Returns whether the path still names this file. Except on Unix, only compares the lengths.
    /// Returns `false` if the metadata of either can't be read.
    pub fn is_at(&self, path: &Path) -> bool {
        let (Ok(own), Ok(there)) = (self.file.metadata(), fs::symlink_metadata(path)) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            own.dev() == there.dev() && own.ino() == there.ino()
        }
        #[cfg(not(unix))]
        {
            own.len() == there.len()
        }
    }

    /// Returns whether the file has no name any more, so that its content is lost once the file is
    /// closed. Except on Unix, always returns `false`.
    pub fn is_removed(&self) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            self.file.metadata().is_ok_and(|found| found.nlink() == 0)
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    /// Writes as many bytes as possible. Returns their number, and the error that stopped
    /// the write.
    pub fn write_most(&mut self, bytes: &[u8]) -> (usize, io::Result<()>) {
        let mut written = 0;
        while written < bytes.len() {
            match self.write(&bytes[written..]) {
                Ok(0) => return (written, Err(io::ErrorKind::WriteZero.into())),
                Ok(more) => written += more,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return (written, Err(error)),
            }
        }
        (written, Ok(()))
    }
}

impl Write for DiskFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(faults) = &self.faults {
            let room = faults.write(bytes.len())?;
            return self.file.write(&bytes[..room]);
        }
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Read for DiskFile {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(faults) = &self.faults {
            faults.read()?;
        }
        self.file.read(bytes)
    }
}

impl Seek for DiskFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.file.seek(to)
    }
}

/// Appends text to the last component of the path.
pub(crate) fn beside(path: &Path, more: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(more);
    name.into()
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Opening a symbolic link fails. Otherwise, a user who can write in the folder could
        // redirect the log to another file.
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

fn refused(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// Returns the user that owns the files that this process creates (Linux's `fsuid`), or
/// `None` if it isn't known.
#[cfg(unix)]
fn own_user() -> Option<u32> {
    // The owner of `/proc/self` isn't used, because it's root for a process whose program
    // file has capabilities.
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    line.split_ascii_whitespace().nth(3)?.parse().ok()
}

/// Opens a regular file, or creates it with mode 600. An existing file keeps its mode.
///
/// On Unix, it refuses a file that somebody else could have changed or redirected: one that its
/// group or others can write, one that belongs to another user (if the process's own user is
/// known), and one with a second hard link. It also refuses a file that everybody can read.
pub(crate) fn open(path: &Path, append: bool) -> io::Result<DiskFile> {
    let mut options = options();
    options.read(true).create(true);
    if append {
        options.append(true)
    } else {
        options.write(true)
    };
    own(options.open(path)?, path)
}

/// Works like [`open`], but only reads, and doesn't create a missing file.
#[cfg(feature = "forward")]
pub(crate) fn open_there(path: &Path) -> io::Result<DiskFile> {
    own(options().read(true).open(path)?, path)
}

/// Checks the owner, hard links, and mode of an open file. See [`open`].
fn own(file: File, path: &Path) -> io::Result<DiskFile> {
    let found = file.metadata()?;
    if !found.is_file() {
        return Err(refused("it isn't a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if own_user().is_some_and(|own| own != found.uid()) {
            return Err(refused("it belongs to another user"));
        }
        if found.nlink() > 1 {
            return Err(refused("it has another hard link"));
        }
        let mode = found.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(refused("its group or others can write it"));
        }
        // The group may read the file, so that a log collector can read it.
        if mode & 0o005 != 0 {
            return Err(refused("others than its owner and group can read it"));
        }
    }
    Ok(DiskFile::new(file, path))
}

/// Opens an existing regular file for reading, without checking its owner or mode. On Unix, a path
/// that ends in a symbolic link is refused.
pub(crate) fn open_to_read(path: &Path) -> io::Result<DiskFile> {
    let file = options().read(true).open(path)?;
    if file.metadata()?.is_file() {
        Ok(DiskFile::new(file, path))
    } else {
        Err(refused("it isn't a regular file"))
    }
}

/// Opens a file whose path the user gave, for reading. A pipe or device is refused, because
/// reading it could block forever.
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if file.metadata()?.is_file() {
        Ok(file)
    } else {
        Err(refused("it isn't a regular file"))
    }
}

/// Creates a file, or fails if the path exists.
pub(crate) fn create(path: &Path) -> io::Result<DiskFile> {
    let mut options = options();
    options.read(true).append(true).create_new(true);
    Ok(DiskFile::new(options.open(path)?, path))
}

/// Creates a file under the first free name: the path itself, or the path with `.1`, `.2`,
/// and so on appended.
pub(crate) fn create_beside(path: &Path) -> io::Result<(DiskFile, PathBuf)> {
    for number in 0..1000 {
        let name = if number == 0 {
            path.to_owned()
        } else {
            beside(path, &format!(".{number}"))
        };
        match create(&name) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            made => return made.map(|file| (file, name)),
        }
    }
    Err(io::Error::from(io::ErrorKind::AlreadyExists))
}

/// Replaces the file atomically with a rename. With `sync`, the new content is on the disk
/// before the rename.
#[cfg(feature = "forward")]
pub(crate) fn replace(path: &Path, bytes: &[u8], sync: bool) -> io::Result<()> {
    let new = beside(path, ".new");
    let mut file = open(&new, false)?;
    file.cut_to(0)?;
    file.write_all(bytes)?;
    if sync {
        file.sync()?;
    }
    fs::rename(new, path)
}

/// Creates a folder with mode 700, if it doesn't exist.
#[cfg(feature = "forward")]
pub(crate) fn folder(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|found| found.is_dir()) {
        return Ok(());
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)
}

/// The lock of a file or spool. It's released on drop.
pub(crate) struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // Unlocks explicitly, because closing the file isn't enough: a child process that
        // another thread starts holds a copy of the file, and so the lock, until it runs its
        // program.
        let _ = self.0.unlock();
    }
}

/// Locks `<path>.lock` until the result is dropped. Returns an error if another process
/// holds the lock.
///
/// On a file system without locks, it succeeds without protection against a second writer.
pub(crate) fn lock(path: &Path) -> io::Result<Lock> {
    let file = open(&beside(path, ".lock"), false)?.file;
    match file.try_lock() {
        Ok(()) => Ok(Lock(file)),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "another process writes it",
        )),
        Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Unsupported => {
            Ok(Lock(file))
        }
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Writes the names in the folder of `path` to the disk (`fsync` of the folder).
pub(crate) fn sync_folder(path: &Path) -> io::Result<()> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    if !cfg!(unix) {
        return Ok(());
    }
    match File::open(folder)?.sync_all() {
        // Some network file systems don't support `fsync` for a folder.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        synced => synced,
    }
}
