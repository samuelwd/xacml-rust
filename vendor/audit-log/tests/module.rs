//! Tests of the `fips` build when the FIPS module is missing, isn't the default, or fails
//! later, and when another provider is loaded beside it. OpenSSL reads its configuration
//! once per process, so each case runs in its own process.
//!
//! Run these tests with `scripts/fips-env.sh`, which writes the OpenSSL configurations.
#![cfg(feature = "fips")]
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]

#[path = "it/common.rs"]
#[allow(dead_code)]
mod common;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;

use audit_log::{
    AuditLog, Builder, Destination, HashKey, LogFile, Privacy, StartError, VerifyError, verify,
};
use common::{Folder, Gate, LONG, builder, event, wait};

const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

/// Returns the folder with the OpenSSL configurations.
fn folder() -> PathBuf {
    let folder = std::env::var_os("AUDIT_LOG_FIPS");
    let folder = folder.expect("run the tests of the FIPS build with scripts/fips-env.sh");
    PathBuf::from(folder)
}

/// Runs one of the ignored tests below in a new process with this OpenSSL configuration.
/// `says` is passed on in `SAYS` and `ACME`, and `preload` is a library for `LD_PRELOAD`.
/// Returns what the test printed.
#[track_caller]
fn alone(test: &str, configuration: &str, says: &str, preload: &Path) -> String {
    let out = Command::new(std::env::current_exe().expect("the test knows its file"))
        .args(["--exact", test, "--ignored", "--nocapture"])
        // If `configuration` is an absolute path, `join` returns it unchanged.
        .env("OPENSSL_CONF", folder().join(configuration))
        .env("LD_PRELOAD", preload)
        .env("SAYS", says)
        // Selects what the provider in `acme.c` offers, if the configuration loads it.
        .env("ACME", says)
        .output()
        .expect("the test runs itself");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{configuration}: {said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    said.into_owned()
}

/// Compiles `tests/module/<name>.c` to a shared library, and returns its path.
fn library(name: &str) -> PathBuf {
    let library = folder().join(format!("{name}.so"));
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/module");
    let made = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&library)
        .arg(source.join(format!("{name}.c")))
        .status()
        .expect("a C compiler, which every build needs");
    assert!(made.success());
    library
}

#[test]
fn without_the_module_nothing_starts() {
    let missing = "no OpenSSL provider named `fips` is loaded and working";
    let property = "`default_properties` isn't `fips=yes`";
    for (configuration, says) in [
        ("/dev/null", missing),
        ("/no/such/file", missing),
        ("default.cnf", missing),
        ("loose.cnf", property),
        ("both.cnf", "isn't"),
    ] {
        alone("nothing_starts", configuration, says, Path::new(""));
    }
}

/// A provider that claims `fips=yes` and has SHA-256 or a kind of key that the log uses is refused,
/// whether it's listed before or after the module. If it's listed first, OpenSSL would select its
/// algorithms instead of the module's.
#[test]
fn another_provider_that_says_it_is_approved_is_refused() {
    library("acme");
    for configuration in ["acme-first.cnf", "acme-last.cnf"] {
        for has in ["sha256", "hmac", "ed25519", "generate"] {
            alone("nothing_starts", configuration, has, Path::new(""));
        }
        // OpenSSL never uses the HMAC operation of a provider without HMAC keys, so this
        // provider isn't refused.
        alone(
            "hashes_are_the_modules",
            configuration,
            "mac",
            Path::new(""),
        );
    }
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn hashes_are_the_modules() {
    use hmac::{KeyInit as _, Mac as _};
    let gate = Gate::default();
    let privacy = Privacy::new().hash_key(HashKey::new(KEY).unwrap());
    let privacy = privacy.hash("/details/note").unwrap();
    let to = Destination::writer(gate.clone());
    let log = builder().privacy(privacy).to(to).start().unwrap();
    log.logger().record(event(1).detail("note", "Zoë")).unwrap();
    assert_eq!(log.shutdown(LONG).records, 0);
    let mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(KEY).unwrap();
    let mac = mac.chain_update("Zoë").finalize().into_bytes();
    let mac: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
    let text = gate.text();
    assert!(text.contains(&mac), "{text}");
}

/// Adds the errors of a failed call to OpenSSL's error queue of this thread, `count` times, as a
/// host program does that doesn't read the errors of its own calls.
fn leave_errors(count: usize) {
    let errors = openssl::x509::X509::from_pem(b"none").unwrap_err();
    for _ in 0..count {
        errors.put();
    }
}

#[test]
fn errors_that_the_host_left_are_not_the_modules() {
    for count in [1, 20] {
        let folder = Folder::new();
        let path = folder.path("audit.log");
        leave_errors(count);
        let key = HashKey::from_bytes(KEY).unwrap();
        leave_errors(count);
        let privacy = Privacy::new().hash_key(key).hash("/actor/id").unwrap();
        let to = Destination::file(LogFile::new(&path).chain());
        let log = builder().privacy(privacy).to(to).start().unwrap();
        leave_errors(count);
        log.logger().record(event(1)).unwrap();
        assert_eq!(log.shutdown(LONG).records, 0);
        leave_errors(count);
        assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 1);
    }
}

/// Returns the settings of a log for several kinds of destinations, and of two logs without a
/// destination, which are invalid.
#[cfg_attr(not(feature = "forward"), allow(unused_mut))]
fn logs(folder: &Folder) -> Vec<Builder> {
    let file = || LogFile::new(folder.path("audit.log"));
    let mut logs = vec![
        builder(),
        builder().to(Destination::writer(std::io::sink())),
        builder().to(Destination::file(file())),
        builder().to(Destination::file(file().chain())),
        builder().privacy(Privacy::new().hash("/actor/id").unwrap()),
    ];
    #[cfg(feature = "forward")]
    logs.push(builder().to(remote::Receiver::default().spooled(folder)));
    #[cfg(feature = "syslog")]
    logs.push(builder().to(Destination::syslog(audit_log::Syslog::tcp("127.0.0.1:1"))));
    logs
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn nothing_starts() {
    let says = std::env::var("SAYS").expect("run by another test");
    let refuses = |error: &dyn std::fmt::Display| {
        let text = error.to_string();
        let why = text.strip_prefix("the OpenSSL FIPS module can't be used: ");
        let says = match &*says {
            // Two checks can find this provider, and both messages name SHA-256. If it's
            // listed before the module, it's also the default, which is checked first.
            "sha256" => "SHA-256",
            "hmac" => "HMAC also comes from outside the module",
            "ed25519" | "generate" => "Ed25519 also comes from outside the module",
            says => says,
        };
        assert!(why.is_some_and(|why| why.contains(says)), "{text}");
        // The message doesn't include the error that `leave_errors` left.
        assert!(!text.contains("no start line"), "{text}");
    };
    let folder = Folder::new();
    // Runs twice, because a failed first attempt must not make a later one succeed.
    for _ in 0..2 {
        for log in logs(&folder) {
            leave_errors(1);
            let error = log.start().expect_err("it is refused");
            assert!(matches!(error, StartError::Fips(_)), "{error}");
            refuses(&error);
        }
        // The file doesn't exist, but the module is checked first.
        let error = verify(&[folder.path("none")], &[]).unwrap_err();
        assert!(matches!(error, VerifyError::Fips(_)), "{error}");
        refuses(&error);
        for error in [
            HashKey::from_file(folder.path("none")).unwrap_err(),
            HashKey::from_bytes(KEY).unwrap_err(),
        ] {
            refuses(&error);
        }
        assert!(HashKey::new(KEY).is_none());
    }
    assert_eq!(std::fs::read_dir(folder.path("")).unwrap().count(), 0);
}

/// The test also runs with OpenSSL's `default` provider loaded, in `beside.cnf`. That
/// provider isn't used while `fips=yes` is a default property.
#[test]
fn a_process_that_stops_using_the_module_loses_no_record() {
    let library = library("lose");
    for configuration in ["openssl.cnf", "beside.cnf"] {
        for test in [
            "a_chained_file_waits",
            "a_value_without_its_hash_says_so",
            #[cfg(feature = "forward")]
            "remote::a_spool_waits",
        ] {
            alone(test, configuration, "", &library);
        }
    }
}

/// A host program can replace OpenSSL's random number generator, by a call or in the
/// configuration, and every check of the module still passes. Record IDs must not depend on
/// that generator.
#[test]
fn random_numbers_are_the_modules_whatever_the_host_uses() {
    let library = library("random");
    for (configuration, method) in [("openssl.cnf", "a method"), ("random.cnf", "")] {
        let id = || {
            let said = alone("an_id_is_made", configuration, method, &library);
            let id = said
                .lines()
                .find_map(|line| Some(line.split_once("the ID ")?.1.to_owned()));
            id.expect("the test says it")
        };
        // The first ID of a log depends only on its random key. With the replaced generator,
        // the two IDs would be equal, or the log wouldn't start.
        assert_ne!(id(), id(), "{configuration}");
    }
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn an_id_is_made() {
    turn();
    let log = common::log(Destination::writer(std::io::sink()));
    println!("the ID {}", log.logger().new_id());
}

/// Calls `getppid`, which the preloaded library replaces. `lose.c` removes the default
/// property `fips=yes`, or restores it. `random.c` replaces OpenSSL's random numbers.
fn turn() {
    assert!(std::os::unix::process::parent_id() > 0);
}

fn is_failing(log: &AuditLog) -> bool {
    let status = log.status().destinations.remove(0);
    let trouble = status.trouble.map(|trouble| trouble.kind);
    assert!(trouble.is_none_or(|kind| kind == audit_log::Trouble::Fips));
    // `fips_error` has the failed check, and keeps it after the module works again.
    let error = status.fips_error;
    assert!(trouble.is_none() || error.is_some());
    assert!(error.is_none_or(|text| text.contains("`default_properties` isn't `fips=yes`")));
    status.failing
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn a_chained_file_waits() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = || common::log(Destination::file(LogFile::new(&path).chain()));
    let give = |log: &AuditLog, numbers: std::ops::Range<i64>| {
        for number in numbers {
            log.logger().record(event(number)).unwrap();
        }
    };
    let lines = || verify(&[&path], &[]).unwrap().unwrap().lines;
    let running = log();
    give(&running, 0..3);
    wait("the first", || running.status().destinations[0].sent == 3);
    let before = std::fs::read(&path).unwrap();

    turn();
    give(&running, 3..6);
    wait("the failure", || is_failing(&running));
    let status = running.status();
    assert_eq!((status.waiting, status.destinations[0].waiting), (0, 3));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let error = verify(&[&path], &[]).unwrap_err();
    assert!(matches!(error, VerifyError::Fips(_)), "{error}");

    turn();
    wait("the rest", || running.status().destinations[0].sent == 6);
    assert_eq!((lines(), common::numbers(&path)), (6, (0..6).collect()));
    assert!(!is_failing(&running));

    // `shutdown` returns the number of records that it couldn't write in time.
    turn();
    give(&running, 6..8);
    let left = running.shutdown(std::time::Duration::from_millis(200));
    assert_eq!(
        (left.records, left.checkpoints[0].checkpoint.sequence),
        (2, 6)
    );
    turn();
    // The thread that couldn't write in time ends after `shutdown` has returned, and holds the
    // file until then.
    let mut started = None;
    wait("the file", || {
        let to = Destination::file(LogFile::new(&path).chain());
        started = match builder().to(to).start() {
            Err(StartError::Open(_, error)) if error.kind() == ErrorKind::ResourceBusy => None,
            other => Some(other.unwrap()),
        };
        started.is_some()
    });
    let running = started.unwrap();
    give(&running, 8..9);
    assert_eq!(running.shutdown(LONG).records, 0);
    assert_eq!(lines(), 7);
}

#[test]
#[ignore = "run by another test, in a process of its own"]
fn a_value_without_its_hash_says_so() {
    let privacy = || {
        let privacy = Privacy::new().hash_key(HashKey::new(KEY).unwrap());
        privacy.hash("/details/note").unwrap()
    };
    let gate = Gate::default();
    let to = Destination::writer(gate.clone()).on_full(audit_log::OnFull::Stop);
    let log = builder().privacy(privacy()).to(to).start().unwrap();
    let logger = log.logger();
    let give = || logger.record(event(1).detail("note", "Zoë")).unwrap();
    give();
    wait("the first", || log.status().destinations[0].sent == 1);

    turn();
    // `record_and_wait` returns `Ok`, because the record is written with `[unhashed]`.
    let event_with_note = event(1).detail("note", "Zoë");
    logger.record_and_wait(event_with_note, LONG).unwrap();
    wait("the second", || log.status().destinations[0].sent == 2);
    assert!(is_failing(&log));
    assert_eq!(logger.ready(), Err(audit_log::Refused::Unwritable));
    assert_eq!(logger.record(event(2)), Err(audit_log::Refused::Unwritable));
    assert!(HashKey::new(KEY).is_none());

    turn();
    wait("the module", || logger.ready().is_ok());
    assert!(!is_failing(&log));
    give();
    assert_eq!(log.shutdown(LONG).records, 0);
    let text = gate.text();
    assert!(!text.contains("Zoë"), "{text}");
    let records = gate.records();
    let notes: Vec<&str> = records
        .iter()
        .map(|record| {
            assert_eq!(record["masked"], serde_json::json!(["/details/note"]));
            record["details"]["note"].as_str().unwrap()
        })
        .collect();
    assert!(notes[0].starts_with("hmac-sha256:"), "{notes:?}");
    assert_eq!(notes, [notes[0], "[unhashed]", notes[0]]);
}

#[cfg(feature = "forward")]
mod remote {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use audit_log::{Delivery, Item, Spool, Transport, Trouble};

    use super::*;

    /// A transport that asks for the records again until `is_open(true)`, and then takes them and
    /// stores their numbers.
    #[derive(Clone, Default)]
    pub struct Receiver(Arc<Mutex<(bool, Vec<u64>)>>);

    impl Receiver {
        pub fn spooled(&self, folder: &Folder) -> Destination {
            let quick = Duration::from_millis(1);
            Destination::transport(self.clone())
                .linger(quick)
                .retry(quick, quick * 4)
                .spool(Spool::new(folder.path("spool")))
        }

        fn is_open(&self, is_open: bool) {
            self.0.lock().unwrap().0 = is_open;
        }

        fn taken(&self) -> Vec<u64> {
            let mut taken = self.0.lock().unwrap().1.clone();
            // If the read position of the spool can't be saved, some records are sent twice.
            taken.sort_unstable();
            taken.dedup();
            taken
        }
    }

    impl Transport for Receiver {
        fn send(&mut self, records: &[Item], _: Duration) -> Delivery {
            let mut state = self.0.lock().unwrap();
            if !state.0 {
                return Delivery::Again(Trouble::Connect, None);
            }
            for record in records {
                let record: serde_json::Value = serde_json::from_slice(record.bytes()).unwrap();
                state.1.push(record["details"]["number"].as_u64().unwrap());
            }
            Delivery::Taken
        }
    }

    /// A transport that leaves OpenSSL errors on the thread that also reads the spool.
    struct Careless(Receiver, usize);

    impl Transport for Careless {
        fn send(&mut self, records: &[Item], most: Duration) -> Delivery {
            leave_errors(self.1);
            self.0.send(records, most)
        }
    }

    #[test]
    fn a_transport_may_leave_errors() {
        for count in [1, 20] {
            let (folder, receiver) = (Folder::new(), Receiver::default());
            receiver.is_open(true);
            let to = Destination::transport(Careless(receiver.clone(), count));
            let to = to.batch(1, 1 << 20).spool(Spool::new(folder.path("spool")));
            let log = common::log(to);
            for number in 0..5 {
                log.logger().record(event(number)).unwrap();
            }
            wait("all", || {
                log.status().waiting == 0 && receiver.taken().len() == 5
            });
            let status = log.status().destinations.remove(0);
            assert!(status.trouble.is_none(), "{:?}", status.trouble);
        }
    }

    #[test]
    #[ignore = "run by another test, in a process of its own"]
    fn a_spool_waits() {
        let (folder, receiver) = (Folder::new(), Receiver::default());
        let log = common::log(receiver.spooled(&folder).batch(1, 1 << 20));
        let give = |numbers: std::ops::Range<i64>| {
            for number in numbers {
                log.logger().record(event(number)).unwrap();
            }
        };
        let segment = folder.path("spool").join("00000000000000000001.spool");
        let size = || std::fs::metadata(&segment).unwrap().len();
        give(0..4);
        wait("the spool", || {
            std::fs::read(&segment).unwrap().ends_with(b"}")
                && log.status().destinations[0].waiting == 4
        });
        std::thread::sleep(Duration::from_millis(50));
        let before = size();

        turn();
        // While the module fails, the spool is neither read nor written. The receiver can
        // still get the first record, which was read before.
        give(4..6);
        receiver.is_open(true);
        let kind = || {
            let trouble = log.status().destinations[0].trouble;
            trouble.map(|trouble| trouble.kind)
        };
        wait("the failure", || kind() == Some(Trouble::Fips));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(size(), before);
        assert!(receiver.taken().len() <= 1);
        let status = log.status().destinations.remove(0);
        assert_eq!((status.dropped, status.sent + status.waiting), (0, 6));
        assert!(status.fips_error.is_some());

        turn();
        wait("the rest", || receiver.taken() == [0, 1, 2, 3, 4, 5]);
        let left = log.shutdown(LONG);
        assert_eq!((left.records, left.untold), (0, 0));
    }
}

/// Each check of the module makes requests that OpenSSL refuses. The checks must also work on
/// many threads at the same time.
#[test]
fn many_threads_ask_at_once() {
    let folder = Folder::new();
    std::thread::scope(|scope| {
        for number in 0..8 {
            let path = folder.path(&format!("{number}.log"));
            scope.spawn(move || {
                let log = common::log(Destination::file(LogFile::new(&path).chain()));
                for number in 0..500 {
                    log.logger().record(event(number)).unwrap();
                }
                assert_eq!(log.shutdown(LONG).records, 0);
                assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 500);
            });
        }
    });
}
