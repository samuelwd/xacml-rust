//! Tests Unix sockets.

use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use crate::support::{Server, XML, exchange, folder_with, is, message, permits, run, with_string};

fn is_permitted(path: &Path) -> bool {
    let mut stream = UnixStream::connect(path).expect("a connection");
    let body = with_string("a", false);
    let message = message("POST", "/pdp", &[("Content-Type", XML)], body.as_bytes());
    is(&exchange(&mut stream, &message).expect("an answer").body, "Permit", "ok")
}

/// Returns a folder in the system's temporary folder, because the path of the
/// build folder can be too long for a socket.
fn short_folder(name: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("xacml-rust-server-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&folder).expect("a folder");
    folder
}

#[test]
fn decisions_over_a_unix_socket() {
    let policies = folder_with(&permits());
    let folder = short_folder("one");
    let path = folder.join("pdp");
    let listen = format!("unix:{}", path.display());
    let settings = [
        ("XACML_SERVER_POLICIES", policies.to_str().expect("a name")),
        ("XACML_SERVER_LISTEN", &listen),
        ("XACML_SERVER_SOCKET_MODE", "660"),
    ];
    // A socket that a stopped server left behind.
    drop(UnixListener::bind(&path).expect("a socket"));
    let mut server = Server::start_by_environment(&settings);
    let file = path.symlink_metadata().expect("the socket");
    assert!(file.file_type().is_socket());
    assert_eq!(file.mode() & 0o777, 0o660);
    assert_eq!(std::fs::read_dir(&folder).expect("a folder").count(), 1);
    assert!(is_permitted(&path));
    let check = || run(&["--health-check", "ready", "--listen", &listen], &[]).status.code();
    assert_eq!(check(), Some(0));
    // A second server can't take the socket from one that is running.
    let second = run(&[], &settings);
    assert_eq!(second.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&second.stderr).contains("can't listen on unix:"));
    assert!(is_permitted(&path));
    server.signal("TERM");
    assert!(server.end().success());
    assert!(!path.exists());
    assert_eq!(check(), Some(1));
    // A file that isn't a socket isn't replaced either.
    std::fs::write(&path, "text").expect("a file");
    assert_eq!(run(&[], &settings).status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&path).expect("the file"), "text");
    std::fs::remove_dir_all(&folder).expect("the folder");
}

/// The mode of the socket for decisions, which lets PEPs ask for decisions,
/// must not let them reload the policies.
#[test]
fn the_admin_socket_has_a_mode_of_its_own() {
    let policies = folder_with(&permits());
    let folder = short_folder("two");
    let (listen, admin) = (folder.join("pdp"), folder.join("admin"));
    let (listen_at, admin_at) = (format!("unix:{}", listen.display()), format!("unix:{}", admin.display()));
    let settings = [
        ("XACML_SERVER_POLICIES", policies.to_str().expect("a name")),
        ("XACML_SERVER_LISTEN", listen_at.as_str()),
        ("XACML_SERVER_ADMIN_LISTEN", admin_at.as_str()),
        ("XACML_SERVER_SOCKET_MODE", "666"),
    ];
    for (more, expected) in [(None, 0o600), (Some(("XACML_SERVER_ADMIN_SOCKET_MODE", "660")), 0o660)] {
        let settings: Vec<_> = settings.into_iter().chain(more).collect();
        let mut server = Server::start_by_environment(&settings);
        server.wait_for_log("listening for admin");
        let mode = |path: &Path| path.metadata().expect("the socket").mode() & 0o777;
        assert_eq!((mode(&listen), mode(&admin)), (0o666, expected));
        // Host names aren't checked on a Unix socket, because a browser can't
        // reach one.
        let mut stream = UnixStream::connect(&admin).expect("a connection");
        let message = b"GET /health/live HTTP/1.1\r\nHost: pdp.example\r\n\r\n";
        assert_eq!(exchange(&mut stream, message).expect("an answer").status, 200);
        server.signal("TERM");
        assert!(server.end().success());
    }
    std::fs::remove_dir_all(&folder).expect("the folder");
}

#[test]
fn a_socket_in_use_is_not_replaced() {
    let policies = folder_with(&permits());
    let folder = short_folder("three");
    let path = folder.join("other");
    // A socket of another program. It's a datagram socket, so a stream can't
    // connect to it.
    let other = UnixDatagram::bind(&path).expect("a socket");
    let listen = format!("unix:{}", path.display());
    let start = || run(&["--policies", policies.to_str().expect("a name"), "--listen", &listen], &[]);
    let output = start();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("may be in use"), "{output:?}");
    let sender = UnixDatagram::unbound().expect("a socket");
    sender.send_to(b"x", &path).expect("it still has its path");
    drop(other);
    std::fs::remove_dir_all(&folder).expect("the folder");
}
