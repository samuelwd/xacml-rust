//! Reads single files that the settings name.

use std::fs::File;
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use crate::load::Failure;

/// The maximum bytes of a file with tokens, certificates, or a key.
pub(crate) const LARGEST: usize = 1 << 20;

/// Reads a file of at most `most` bytes. Stops after one byte more than that.
/// Follows links, because Kubernetes uses them in its volumes.
pub(crate) fn read_bytes(path: &Path, most: usize) -> Result<Vec<u8>, Failure> {
    let fail = |error| Failure::unreadable(path, error);
    let mut options = File::options();
    options.read(true);
    // Opening a named pipe would otherwise wait for a writer. A pipe can replace
    // the file at any time, so the type is checked on the open file and not on
    // the path.
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = options.open(path).map_err(fail)?;
    if !file.metadata().map_err(fail)?.is_file() {
        return Err(Failure::unreadable(path, "not a file"));
    }
    let mut bytes = Vec::new();
    file.take(most as u64 + 1).read_to_end(&mut bytes).map_err(fail)?;
    if bytes.len() > most {
        return Err(Failure::of(path, format_args!("over the limit of {most} bytes")));
    }
    Ok(bytes)
}

/// Like [`read_bytes`], for a file in UTF-8.
pub(crate) fn read(path: &Path, most: usize) -> Result<String, Failure> {
    String::from_utf8(read_bytes(path, most)?).map_err(|_| Failure::of(path, "not UTF-8"))
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_pipe_is_refused_without_a_wait_and_a_link_is_followed() {
        let folder = std::env::temp_dir().join(format!("xacml-server-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir(&folder).unwrap();
        let (pipe, file, link) = (folder.join("pipe"), folder.join("file"), folder.join("link"));
        assert!(Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        std::fs::write(&file, "text").unwrap();
        symlink("file", &link).unwrap();
        let (give, take) = std::sync::mpsc::channel();
        std::thread::spawn(move || give.send(read(&pipe, 4).map_err(|error| error.to_string())));
        let answer = take.recv_timeout(Duration::from_secs(60)).expect("it does not wait");
        assert!(answer.unwrap_err().contains("not a file"));
        assert_eq!(read(&link, 4).unwrap(), "text");
        assert!(read(&link, 3).unwrap_err().to_string().contains("over the limit"));
        assert!(read(&folder, 4).unwrap_err().to_string().contains("not a file"));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
