//! Tests of TLS on a system without CA certificates, such as a container image built
//! from scratch.

use std::fs;
use std::process::Command;

use audit_log::{Destination, Endpoint, StartError, Syslog};

use crate::common::{Folder, LONG, builder, wait};
use crate::server::{Certificates, Http, give, ok, start};

/// The variables that name the system's certificates apply to a whole process, so the
/// test runs in a process of its own.
#[test]
fn only_tls_without_a_ca_needs_the_certificates_of_the_system() {
    let folder = Folder::new();
    fs::create_dir(folder.path("none")).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "roots::child"])
        .env("AUDIT_LOG_NO_ROOTS", folder.path("done"))
        .env("SSL_CERT_DIR", folder.path("none"))
        .env_remove("SSL_CERT_FILE")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&result.stdout);
    assert!(result.status.success(), "{text}");
    assert!(folder.path("done").exists(), "{text}");
}

#[test]
fn child() {
    let Some(done) = std::env::var_os("AUDIT_LOG_NO_ROOTS") else {
        return;
    };
    let certificates = Certificates::new();
    certificates.issue("client", "pdp.example");
    certificates.issue("other", "other.example");
    let (chain, key) = (
        certificates.path("client.pem"),
        certificates.path("client.key"),
    );

    let plain = Http::new(None, |_, _| ok(""));
    let secure = Http::new(Some(certificates.server("localhost", true)), |_, _| ok(""));
    let http = || Endpoint::new(plain.url("http"));
    let https = || Endpoint::new(secure.url("https"));
    let ca = certificates.path("ca.pem");
    for endpoint in [
        http(),
        http().client_certificate(&chain, &key),
        https().ca_file(&ca).client_certificate(&chain, &key),
    ] {
        let log = start(Destination::http(endpoint));
        give(&log, 1);
        wait("delivery", || log.status().destinations[0].sent == 1);
        log.shutdown(LONG);
    }
    assert_eq!((plain.seen().len(), secure.seen().len()), (2, 1));

    let error = |destination: Destination| match builder().to(destination).start() {
        Err(StartError::Settings(_, text)) => text,
        other => panic!("{other:?}"),
    };
    // The log starts without a connection.
    let tcp = Destination::syslog(Syslog::tcp("127.0.0.1:1"));
    drop(builder().to(tcp).start().unwrap());
    let tls = || Syslog::tls("127.0.0.1:1");
    let given = Destination::syslog(tls().ca_file(&ca));
    drop(builder().to(given).start().unwrap());
    for without in [
        Destination::http(https()),
        Destination::http(https().client_certificate(&chain, &key)),
        Destination::syslog(tls()),
        Destination::syslog(tls().client_certificate(&chain, &key)),
    ] {
        let text = error(without);
        assert!(
            text.contains("no CA certificates") && text.contains("`ca_file`"),
            "{text}"
        );
    }
    // Files that don't belong together are reported as such, even if TLS isn't used.
    let other = certificates.path("other.key");
    for wrong in [http(), https().ca_file(&ca)] {
        let text = error(Destination::http(wrong.client_certificate(&chain, &other)));
        assert!(text.contains("doesn't fit"), "{text}");
    }
    fs::write(done, "").unwrap();
}
