//! Files that only their owner can read.

#[cfg(test)]
pub(crate) mod faults;
#[cfg(all(test, feature = "forward"))]
mod tests;

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// A file that this crate writes. The tests in this crate can give it a disk that
/// is full or broken.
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

    /// The oldest time that is known of it. A copy that was put in its place is younger, and
    /// some file systems know only when it was written last.
    pub fn began(&self) -> Option<std::time::SystemTime> {
        let found = self.file.metadata().ok()?;
        let times = [found.created().ok(), found.modified().ok()];
        times.into_iter().flatten().min()
    }

    /// Makes the file shorter. It's never made longer, as that would fill it with
    /// zeros where somebody else had emptied it.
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

    /// Has the disk keep the content (`fdatasync`).
    pub fn sync(&self) -> io::Result<()> {
        #[cfg(test)]
        if let Some(faults) = &self.faults {
            faults.sync(self.len()?)?;
        }
        self.file.sync_data()
    }

    /// Whether the path still names this file.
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

    /// Whether no name leads to the file any more, so that it's gone once it's closed.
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

    /// Writes as much as it can: how many bytes, and the error that stopped it.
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

/// The path with more at the end of its name.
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
        // A symbolic link is refused as the file is opened, so that nobody who can
        // write in the folder can have the log written elsewhere.
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

fn refused(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

/// The user that owns the files that this process makes (Linux's `fsuid`), or `None`
/// where that isn't known.
#[cfg(unix)]
fn own_user() -> Option<u32> {
    // In a process with capabilities of its file, `/proc/self` belongs to root, so its user
    // isn't asked for.
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find_map(|line| line.strip_prefix("Uid:"))?;
    line.split_ascii_whitespace().nth(3)?.parse().ok()
}

/// Opens or creates a regular file for its owner. One that others can write is
/// refused, as nothing in it could be relied on, and one that everybody can read.
/// So is one of another user, who could change that at any time, and one that has a
/// second name, which can lead to a file that somebody else chose.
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

/// The same for a file that is there: it isn't created.
#[cfg(feature = "forward")]
pub(crate) fn open_there(path: &Path) -> io::Result<DiskFile> {
    own(options().read(true).open(path)?, path)
}

/// Checks that nobody else can have a hand in a file.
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
        // Its group may read it: that's how a collector gets at it.
        if mode & 0o005 != 0 {
            return Err(refused("others than its owner and group can read it"));
        }
    }
    Ok(DiskFile::new(file, path))
}

/// Opens a file that is there, only to read it.
pub(crate) fn open_to_read(path: &Path) -> io::Result<DiskFile> {
    let file = options().read(true).open(path)?;
    if file.metadata()?.is_file() {
        Ok(DiskFile::new(file, path))
    } else {
        Err(refused("it isn't a regular file"))
    }
}

/// Opens a file that somebody named to be read, a pipe or a device excepted, which could
/// keep the reader waiting for good.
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

/// Creates a file that isn't there yet.
pub(crate) fn create(path: &Path) -> io::Result<DiskFile> {
    let mut options = options();
    options.read(true).append(true).create_new(true);
    Ok(DiskFile::new(options.open(path)?, path))
}

/// Creates a file under the first name that is free: the path itself, then with
/// `.1`, `.2`, and so on.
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

/// Puts a file in place of the one that's there, in one step. With `sync`, the disk
/// has the new one before the old one goes.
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

/// Creates a folder for its owner, if it isn't there.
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

/// The lock of a file or spool, until it's dropped.
pub(crate) struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // To close the file isn't enough. A child process that another thread starts has a
        // copy of it until it runs its program, and the copy holds the lock.
        let _ = self.0.unlock();
    }
}

/// Holds `<path>.lock` as long as the result lives. A second writer gets an error.
///
/// On a file system without locks nothing holds a second writer back.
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

/// Has the disk keep the names in the folder of `path`.
pub(crate) fn sync_folder(path: &Path) -> io::Result<()> {
    let folder = match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    if !cfg!(unix) {
        return Ok(());
    }
    match File::open(folder)?.sync_all() {
        // Some network file systems have no such call for a folder.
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
