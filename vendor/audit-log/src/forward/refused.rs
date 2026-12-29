//! Records that a receiver will never take, on the disk.

use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::path::PathBuf;
use std::time::SystemTime;

use serde_json::json;

use crate::destination::Item;
use crate::disk::{self, DiskFile};

/// The file with the records that a receiver refused.
pub(super) struct RefusedFile {
    path: PathBuf,
    most: u64,
    file: Option<DiskFile>,
    len: u64,
    /// The last line has no end: a write was cut short.
    begun: bool,
    _lock: disk::Lock,
}

impl RefusedFile {
    pub fn open(path: PathBuf, most: u64) -> io::Result<Self> {
        let mut refused = RefusedFile {
            _lock: disk::lock(&path)?,
            path,
            most,
            file: None,
            len: 0,
            begun: false,
        };
        refused.look()?;
        Ok(refused)
    }

    /// Makes sure that the file is the one at the path, as it was left. An operator who
    /// dealt with the records may have moved, removed, or emptied it.
    fn look(&mut self) -> io::Result<()> {
        if let Some(file) = &self.file
            && file.is_at(&self.path)
            && file.len()? == self.len
        {
            return Ok(());
        }
        let mut file = disk::open(&self.path, true)?;
        let (len, mut last) = (file.len()?, *b"\n");
        if len > 0 {
            file.seek(SeekFrom::Start(len - 1))?;
            file.read_exact(&mut last)?;
        } else {
            disk::sync_folder(&self.path)?;
        }
        (self.len, self.begun) = (len, last != *b"\n");
        self.file = Some(file);
        Ok(())
    }

    /// Writes a record. `false` if the disk doesn't have it.
    pub fn write(&mut self, destination: &str, item: &Item) -> bool {
        self.try_write(destination, item).unwrap_or(false)
    }

    fn try_write(&mut self, destination: &str, item: &Item) -> io::Result<bool> {
        self.look()?;
        let line = json!({
            "time": crate::time::rfc3339(SystemTime::now()),
            "destination": destination,
            "id": item.id.to_string(),
            "record": String::from_utf8_lossy(&item.bytes),
        });
        let mut bytes = Vec::with_capacity(item.bytes.len() + 256);
        if self.begun {
            bytes.push(b'\n');
        }
        crate::json::write(&mut bytes, &line, crate::json::Charset::Utf8);
        bytes.push(b'\n');
        let after = self.len + bytes.len() as u64;
        let Some(file) = self.file.as_mut().filter(|_| after <= self.most) else {
            return Ok(false);
        };
        let (written, result) = file.write_most(&bytes);
        let result = result.and_then(|()| file.sync());
        if result.is_ok() {
            (self.len, self.begun) = (after, false);
        } else if written > 0 && file.cut_to(self.len).is_err() {
            // Looks at it anew before the next one.
            self.file = None;
        }
        result.map(|()| true)
    }
}
