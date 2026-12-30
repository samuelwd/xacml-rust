//! TLS with receivers that have only some algorithms, with OpenSSL, and with receivers of
//! another build.
//!
//! With `fips-aws-lc`, a receiver that has only algorithms that aren't approved can't be reached.
//! The same receivers work without the feature, which shows that the algorithms cause the failure.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use audit_log::{Destination, Endpoint, Syslog, Trouble};
use rcgen::KeyPair;
use rustls::crypto::{CryptoProvider, aws_lc_rs as every};
use rustls::version::{TLS12, TLS13};
use rustls::{CipherSuite, NamedGroup, SupportedProtocolVersion};

use crate::common::{LONG, wait};
use crate::server::{Certificates, Http, Only, give, listen, ok, start};

type Versions = &'static [&'static SupportedProtocolVersion];

static ONLY_1_2: Versions = &[&TLS12];
static ONLY_1_3: Versions = &[&TLS13];

/// Whether this build refuses algorithms that aren't approved.
const FIPS: bool = cfg!(feature = "fips-aws-lc");

const RSA_2048: &str = include_str!("../fixtures/rsa/2048.pem");
const RSA_2049: &str = include_str!("../fixtures/rsa/2049.pem");

/// Sends a record to an HTTP receiver and to a syslog receiver on these ports of this machine,
/// with a client certificate. Returns the trouble with each, or `None` if the receiver took the
/// record. `folder` has the files of a `Certificates` with the certificate `client`.
fn send(http: u16, syslog: u16, folder: &Path) -> [Option<Trouble>; 2] {
    let [ca, chain, key] = ["ca.pem", "client.pem", "client.key"].map(|name| folder.join(name));
    let http = Endpoint::new(format!("https://localhost:{http}"));
    let syslog = Syslog::tls(format!("127.0.0.1:{syslog}")).server_name("localhost");
    [
        Destination::http(http.ca_file(&ca).client_certificate(&chain, &key)),
        Destination::syslog(syslog.ca_file(&ca).client_certificate(&chain, &key)),
    ]
    .map(|destination| {
        let log = start(destination);
        give(&log, 1);
        let mut found = None;
        wait("an end", || {
            let status = log.status().destinations.remove(0);
            // Until a receiver in another process listens, it can't be reached.
            let kind = status.trouble.map(|trouble| trouble.kind);
            found = kind.filter(|kind| status.failing && *kind != Trouble::Connect);
            status.sent == 1 || found.is_some()
        });
        log.shutdown(Duration::from_millis(100));
        found
    })
}

/// What each syslog receiver got, as text.
type Got = Arc<Mutex<String>>;

/// Returns the ports of an HTTP receiver and a syslog receiver with these settings, and what they
/// got.
fn receivers(tls: &crate::server::Tls) -> (u16, u16, Http, Got) {
    let got = Got::default();
    let http = Http::new(Some(Arc::clone(tls)), |_, _| ok(""));
    let own = Arc::clone(&got);
    let syslog = listen(Some(Arc::clone(tls)), move |mut stream| {
        let mut bytes = [0; 4096];
        while let Ok(read @ 1..) = stream.read(&mut bytes) {
            *own.lock().unwrap() += &String::from_utf8_lossy(&bytes[..read]);
        }
    });
    (http.address.port(), syslog.port(), http, got)
}

#[test]
fn only_receivers_with_approved_algorithms_are_reached() {
    let certificates = Certificates::new();
    certificates.issue("client", "pdp.example");
    let folder = certificates.path("");
    let only = |version: Versions, group: NamedGroup, suite: CipherSuite| -> Only {
        let groups = every::ALL_KX_GROUPS.iter().copied();
        let suites = every::ALL_CIPHER_SUITES.iter().copied();
        let provider = CryptoProvider {
            kx_groups: groups.filter(|one| one.name() == group).collect(),
            cipher_suites: suites.filter(|one| one.suite() == suite).collect(),
            ..every::default_provider()
        };
        assert_eq!(
            (provider.kx_groups.len(), provider.cipher_suites.len()),
            (1, 1)
        );
        (provider, version)
    };
    use CipherSuite as Suite;
    use NamedGroup as Group;
    let (aes_12, aes_13) = (
        Suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        Suite::TLS13_AES_256_GCM_SHA384,
    );
    let (chacha_12, chacha_13) = (
        Suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        Suite::TLS13_CHACHA20_POLY1305_SHA256,
    );
    for (version, group, suite, is_approved) in [
        (ONLY_1_2, Group::secp256r1, aes_12, true),
        (ONLY_1_2, Group::secp384r1, aes_12, true),
        (ONLY_1_2, Group::X25519, aes_12, false),
        (ONLY_1_2, Group::secp256r1, chacha_12, false),
        (ONLY_1_3, Group::secp256r1, aes_13, true),
        (ONLY_1_3, Group::secp384r1, aes_13, true),
        (ONLY_1_3, Group::X25519MLKEM768, aes_13, true),
        (ONLY_1_3, Group::X25519, aes_13, false),
        (ONLY_1_3, Group::secp256r1, chacha_13, false),
    ] {
        let key = KeyPair::generate().unwrap();
        let tls = certificates.server_with(&key, true, only(version, group, suite));
        let (http, syslog, seen, got) = receivers(&tls);
        let expected = (FIPS && !is_approved).then_some(Trouble::Tls);
        let found = send(http, syslog, &folder);
        assert_eq!(found, [expected; 2], "{group:?} {suite:?}");
        if expected.is_none() {
            assert_eq!(seen.seen().len(), 1);
            wait("the message", || {
                got.lock().unwrap().contains("door.lock.open")
            });
        }
    }
}

/// An RSA key with an odd number of bits isn't approved. This covers the receiver's certificate.
/// The client's own key is refused at the start.
#[test]
fn the_size_of_an_rsa_key() {
    let certificates = Certificates::new();
    certificates.issue("client", "pdp.example");
    for (key, is_approved) in [(RSA_2048, true), (RSA_2049, false)] {
        let key = KeyPair::from_pem(key).unwrap();
        for version in [ONLY_1_2, ONLY_1_3] {
            let only = (every::default_provider(), version);
            let tls = certificates.server_with(&key, true, only);
            let (http, syslog, ..) = receivers(&tls);
            let expected = (FIPS && !is_approved).then_some(Trouble::Tls);
            assert_eq!(send(http, syslog, &certificates.path("")), [expected; 2]);
        }
        certificates.issue_for("rsa", "pdp.example", &key);
        let [chain, key] = ["rsa.pem", "rsa.key"].map(|name| certificates.path(name));
        let endpoint = Endpoint::new("https://localhost:1").ca_file(certificates.path("ca.pem"));
        let to = Destination::http(endpoint.client_certificate(chain, key));
        let started = crate::common::builder().to(to).start();
        assert_eq!(started.is_ok(), !FIPS || is_approved, "{started:?}");
    }
}

/// A process that ends with the test.
struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `openssl s_server` with these options on a free port, and answers the first record
/// with an HTTP response. A syslog sender ignores the response. Returns the port and what the server
/// got.
fn openssl(folder: &Path, options: &[&str]) -> (Process, u16, Got) {
    let free = crate::server::bind();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let mut child = Command::new("openssl")
        .current_dir(folder)
        .args([
            "s_server",
            "-quiet",
            "-accept",
            &format!("127.0.0.1:{port}"),
        ])
        .args(["-cert", "server.pem", "-key", "server.key"])
        .args(["-CAfile", "ca.pem", "-Verify", "1", "-verify_return_error"])
        .args(options)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the program `openssl`");
    let (mut to, mut from) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let got = Got::default();
    let own = Arc::clone(&got);
    std::thread::spawn(move || {
        let mut bytes = [0; 4096];
        while let Ok(read @ 1..) = from.read(&mut bytes) {
            let mut got = own.lock().unwrap();
            *got += &String::from_utf8_lossy(&bytes[..read]);
            if got.matches("door.lock.open").count() == 1 {
                let _ = to.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n");
            }
        }
    });
    (Process(child), port, got)
}

#[test]
#[ignore = "needs the program `openssl` 3.5 or later"]
fn openssl_as_the_receiver() {
    let aes_12 = "ECDHE-RSA-AES128-GCM-SHA256";
    let chacha_12 = "ECDHE-RSA-CHACHA20-POLY1305";
    let chacha_13 = "TLS_CHACHA20_POLY1305_SHA256";
    let certificates = Certificates::new();
    // In TLS 1.2, `-groups` also applies to the curves of certificates, so these have RSA keys.
    let key = KeyPair::from_pem(RSA_2048).unwrap();
    certificates.issue_for("client", "pdp.example", &key);
    certificates.issue_for("server", "localhost", &key);
    let folder = certificates.path("");
    for (options, is_approved) in [
        (&["-tls1_2"][..], true),
        (&["-tls1_2", "-cipher", aes_12, "-groups", "P-256"], true),
        (&["-tls1_2", "-no_ems"], false),
        (&["-tls1_2", "-groups", "X25519"], false),
        (&["-tls1_2", "-cipher", chacha_12], false),
        (&["-tls1_3"], true),
        (&["-tls1_3", "-groups", "P-384"], true),
        (&["-tls1_3", "-groups", "X25519MLKEM768"], true),
        (&["-tls1_3", "-groups", "X25519"], false),
        (&["-tls1_3", "-ciphersuites", chacha_13], false),
    ] {
        // A server process answers only one sender, so the HTTP sender and the syslog sender each
        // get their own.
        let (_first, http, posted) = openssl(&folder, options);
        let (_second, syslog, got) = openssl(&folder, options);
        let expected = (FIPS && !is_approved).then_some(Trouble::Tls);
        assert_eq!(send(http, syslog, &folder), [expected; 2], "{options:?}");
        for got in [posted, got] {
            if expected.is_none() {
                wait("the record", || {
                    got.lock().unwrap().contains("door.lock.open")
                });
            } else {
                assert_eq!(*got.lock().unwrap(), "");
            }
        }
    }
}

/// Sends to the receivers of another build of these tests. `AUDIT_LOG_PEER` is the path of its
/// program, which runs `serve` below. `scripts/check-fips-aws-lc.sh` runs this test in the build
/// with `fips-aws-lc` and in the one without, each with the other as the receiver.
#[test]
#[ignore = "needs a second build in AUDIT_LOG_PEER"]
fn another_build_as_the_receiver() {
    let peer = std::env::var_os("AUDIT_LOG_PEER").expect("AUDIT_LOG_PEER");
    for version in ["1.2", "1.3"] {
        let mut child = Command::new(&peer)
            .args(["--exact", "peers::serve", "--ignored", "--nocapture"])
            .env("AUDIT_LOG_SERVE", version)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut process = Process(child);
        let mut next = |start: &str| {
            let mut lines = lines.by_ref().map(Result::unwrap);
            let found = lines.find_map(|line| Some(line.split_once(start)?.1.to_owned()));
            found.unwrap_or_else(|| panic!("no line with {start:?}"))
        };
        let ready = next("READY ");
        let [is_fips, http, syslog, folder] =
            ready.splitn(4, ' ').collect::<Vec<_>>().try_into().unwrap();
        assert_ne!(is_fips, FIPS.to_string(), "both builds are the same");
        let ports = [http, syslog].map(|port| port.parse().unwrap());
        assert_eq!(send(ports[0], ports[1], Path::new(folder)), [None; 2]);
        // The other process ends when its standard input is closed.
        drop(process.0.stdin.take());
        assert_eq!(next("GOT "), "1 1", "TLS {version}");
    }
}

#[test]
#[ignore = "another_build_as_the_receiver runs it"]
fn serve() {
    let Ok(version) = std::env::var("AUDIT_LOG_SERVE") else {
        return;
    };
    let certificates = Certificates::new();
    certificates.issue("client", "pdp.example");
    let version = if version == "1.2" { ONLY_1_2 } else { ONLY_1_3 };
    let only = (every::default_provider(), version);
    let tls = certificates.server_with(&KeyPair::generate().unwrap(), true, only);
    let (http, syslog, seen, got) = receivers(&tls);
    let folder = certificates.path("");
    println!("READY {FIPS} {http} {syslog} {}", folder.display());
    let _ = std::io::stdin().read(&mut [0]);
    // The header of a message has the type of its event once. The record itself has it again.
    let messages = || got.lock().unwrap().matches(" door.lock.open - ").count();
    let end = std::time::Instant::now() + LONG;
    while messages() == 0 && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    println!("GOT {} {}", seen.seen().len(), messages());
}
