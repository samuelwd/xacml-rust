//! The addresses that the server listens on: TCP, or a Unix socket.

use std::fmt;
use std::fs::{DirBuilder, Permissions};
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

use crate::events::new_id;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Address {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl FromStr for Address {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        match text.strip_prefix("unix:") {
            Some("") => Err(()),
            Some(path) => Ok(Address::Unix(path.into())),
            None => text.parse().map(Address::Tcp).map_err(|_| ()),
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Tcp(address) => write!(f, "{address}"),
            Address::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

impl Address {
    /// Returns whether other machines can't reach the address.
    pub fn is_local(&self) -> bool {
        match self {
            Address::Tcp(address) => address.ip().is_loopback(),
            Address::Unix(_) => true,
        }
    }
}

/// A listener that accepts connections.
pub(crate) trait Accept: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + Unpin + 'static;

    /// Returns the next connection, and the client's address if there is one.
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Stream, Option<SocketAddr>)>> + Send;
}

impl Accept for TcpListener {
    type Stream = TcpStream;

    async fn accept(&self) -> io::Result<(TcpStream, Option<SocketAddr>)> {
        let (stream, address) = TcpListener::accept(self).await?;
        // Sends data without delay. A response is written as a whole, so waiting
        // for more data has no benefit.
        let _ = stream.set_nodelay(true);
        Ok((stream, Some(address)))
    }
}

impl Accept for UnixSocket {
    type Stream = UnixStream;

    async fn accept(&self) -> io::Result<(UnixStream, Option<SocketAddr>)> {
        Ok((self.listener.accept().await?.0, None))
    }
}

/// A Unix socket. Dropping it removes its file.
pub(crate) struct UnixSocket {
    listener: UnixListener,
    path: PathBuf,
    /// The device and inode numbers of the socket's file.
    file: (u64, u64),
}

impl UnixSocket {
    /// Listens on a path. The file is created in a folder that is closed to
    /// others, gets its mode there, and is then moved to the path, so nobody can
    /// connect before the mode is set.
    pub fn bind(path: &Path, mode: u32) -> io::Result<Self> {
        if let Ok(found) = std::fs::symlink_metadata(path) {
            // The file can be left over from a server that didn't stop cleanly, or
            // belong to one that is running.
            if !found.file_type().is_socket() {
                return Err(io::Error::other("there's a file that isn't a socket"));
            }
            match std::os::unix::net::UnixStream::connect(path) {
                // No server listens on the old socket, so it can be replaced.
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
                Ok(_) => return Err(io::ErrorKind::AddrInUse.into()),
                Err(error) => return Err(io::Error::other(format!("the socket there may be in use: {error}"))),
            }
        }
        path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        // The name of the folder is random, because servers in different
        // containers can have the same process ID. The name is short, because the
        // path of a socket is limited to about 100 bytes.
        let id = new_id().ok_or_else(|| io::Error::other("there are no random numbers"))?;
        let closed = path.with_file_name(format!(".{}", &id.to_string()[..8]));
        DirBuilder::new().mode(0o700).create(&closed)?;
        let made = Self::bind_in(&closed, path, mode);
        let _ = std::fs::remove_dir_all(&closed);
        made
    }

    fn bind_in(closed: &Path, path: &Path, mode: u32) -> io::Result<Self> {
        let new = closed.join("s");
        let listener = UnixListener::bind(&new)?;
        std::fs::set_permissions(&new, Permissions::from_mode(mode))?;
        let made = std::fs::symlink_metadata(&new)?;
        std::fs::rename(&new, path)?;
        Ok(UnixSocket { listener, path: path.to_owned(), file: (made.dev(), made.ino()) })
    }
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        // Another server may have replaced the file with its own.
        let is_ours = std::fs::symlink_metadata(&self.path).is_ok_and(|now| (now.dev(), now.ino()) == self.file);
        if is_ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
