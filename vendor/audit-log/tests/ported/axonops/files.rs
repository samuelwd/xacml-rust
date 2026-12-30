//! `file_output`.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::time::Duration;

use audit_log::{AuditLog, Destination, LogFile, Party, Refused, StartError, Sync, rotated_files};

use super::{auditor, builder, markers, numbered, user_create, write};
use crate::common::{Folder, LONG, records, wait};

/// The smallest size at which a file is rotated.
const SMALL: u64 = 64 << 10;

fn start(folder: &Folder, change: impl FnOnce(LogFile) -> LogFile) -> AuditLog {
    auditor(Destination::file(change(LogFile::new(
        folder.path("audit.log"),
    ))))
}

/// Writes records of about 1 KiB each, one after another.
fn fill(log: &AuditLog, count: usize) {
    for number in 0..count {
        log.logger()
            .record(user_create(format!("{number:0800}")))
            .unwrap();
    }
    wait("the file", || {
        log.status().destinations[0].sent == count as u64
    });
}

fn mode(folder: &Folder, name: &str) -> u32 {
    fs::metadata(folder.path(name))
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

/// Creates an empty log file with this mode, before the log starts.
fn existing(folder: &Folder, mode: u32) {
    fs::write(folder.path("audit.log"), "").unwrap();
    fs::set_permissions(folder.path("audit.log"), fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn write_json_event_to_file_with_complete_field_verification() {
    let folder = Folder::new();
    let log = start(&folder, |file| file);
    log.logger()
        .record(user_create("file_test").target(Party::new("user", "user-42")))
        .unwrap();
    log.shutdown(LONG);
    let record = records(&folder.path("audit.log")).remove(0);
    assert_eq!(
        (&record["type"], &record["outcome"]),
        (&"test.user.create".into(), &"success".into())
    );
    assert_eq!(
        (&record["actor"]["id"], &record["targets"][0]["id"]),
        (&"alice".into(), &"user-42".into())
    );
    assert_eq!(record["details"]["marker"], "file_test");
    assert_eq!(record["details"].get("duration_ms"), None);
}

#[test]
fn multiple_writes_produce_one_event_per_line() {
    let folder = Folder::new();
    let log = start(&folder, |file| file);
    numbered(5)
        .into_iter()
        .for_each(|number| write(&log.logger(), user_create(number)));
    log.shutdown(LONG);
    assert_eq!(records(&folder.path("audit.log")).len(), 5);
}

#[test]
fn concurrent_writes_do_not_interleave_lines() {
    let folder = Folder::new();
    let log = start(&folder, |file| file);
    std::thread::scope(|scope| {
        for _ in 0..10 {
            scope.spawn(|| {
                (0..10).for_each(|_| write(&log.logger(), user_create("a".repeat(3000))))
            });
        }
    });
    log.shutdown(LONG);
    assert_eq!(records(&folder.path("audit.log")).len(), 100);
}

#[test]
fn default_file_permissions_are_0600() {
    let folder = Folder::new();
    start(&folder, |file| file).shutdown(LONG);
    assert_eq!(mode(&folder, "audit.log"), 0o600);
}

#[test]
fn existing_audit_log_with_broader_permissions_is_rejected() {
    // Differs: a file that its group can read is accepted, because collectors read
    // it that way.
    for broad in [0o644, 0o604, 0o620, 0o666] {
        let folder = Folder::new();
        existing(&folder, broad);
        let started = builder()
            .to(Destination::file(LogFile::new(folder.path("audit.log"))))
            .start();
        assert!(matches!(started, Err(StartError::Open(..))), "{broad:o}");
    }
}

#[test]
fn existing_audit_log_with_narrower_permissions_is_accepted() {
    for narrow in [0o600, 0o640] {
        let folder = Folder::new();
        existing(&folder, narrow);
        start(&folder, |file| file).shutdown(LONG);
        assert_eq!(mode(&folder, "audit.log"), narrow);
    }
}

#[test]
fn symlink_path_is_rejected_on_write_symlink_target_stays_empty() {
    let folder = Folder::new();
    fs::write(folder.path("target"), "").unwrap();
    fs::set_permissions(folder.path("target"), fs::Permissions::from_mode(0o600)).unwrap();
    symlink(folder.path("target"), folder.path("audit.log")).unwrap();
    let started = builder()
        .to(Destination::file(LogFile::new(folder.path("audit.log"))))
        .start();
    assert!(matches!(started, Err(StartError::Open(..))));
    assert_eq!(fs::read(folder.path("target")).unwrap(), b"");
}

#[test]
fn file_rotates_when_max_size_mb_exceeded() {
    let folder = Folder::new();
    let log = start(&folder, |file| file.rotate_at(SMALL));
    fill(&log, 100);
    log.shutdown(LONG);
    let old = rotated_files(folder.path("audit.log"));
    assert!(!old.is_empty());
    let all: usize = old
        .iter()
        .chain([&folder.path("audit.log")])
        .map(|file| records(file).len())
        .sum();
    assert_eq!(all, 100);
}

#[test]
fn rotated_backup_has_timestamp_in_filename() {
    let folder = Folder::new();
    let log = start(&folder, |file| file.rotate_at(SMALL));
    fill(&log, 100);
    log.shutdown(LONG);
    let old = rotated_files(folder.path("audit.log")).remove(0);
    let name = old.file_name().unwrap().to_str().unwrap();
    // The name has the form `audit.log.20261224T153045Z`.
    let time = name.strip_prefix("audit.log.").unwrap();
    assert_eq!(
        (time.len(), &time[8..9], &time[15..]),
        (16, "T", "Z"),
        "{name}"
    );
}

#[test]
fn compression_disabled_preserves_plain_backup() {
    // Differs: there's no compression, so `verify` can read every file of a chain.
    let folder = Folder::new();
    let log = start(&folder, |file| file.rotate_at(SMALL));
    fill(&log, 100);
    log.shutdown(LONG);
    assert!(
        rotated_files(folder.path("audit.log"))
            .iter()
            .all(|file| !records(file).is_empty())
    );
}

#[test]
fn empty_path_is_rejected_with_exact_error() {
    let started = builder().to(Destination::file(LogFile::new(""))).start();
    assert!(
        matches!(started, Err(StartError::Settings(..))),
        "{started:?}"
    );
}

#[test]
fn non_existent_parent_directory_is_rejected() {
    let started = builder()
        .to(Destination::file(LogFile::new(
            "/nonexistent/dir/audit.log",
        )))
        .start();
    assert!(matches!(started, Err(StartError::Open(..))), "{started:?}");
}

#[test]
fn write_after_close_returns_error() {
    let folder = Folder::new();
    let log = start(&folder, |file| file);
    let logger = log.logger();
    log.shutdown(LONG);
    assert_eq!(logger.record(user_create("a")), Err(Refused::Closed));
}

#[test]
fn max_backups_enforced_excess_deleted() {
    let folder = Folder::new();
    let log = start(&folder, |file| file.rotate_at(SMALL).keep(2));
    fill(&log, 400);
    log.shutdown(LONG);
    assert_eq!(rotated_files(folder.path("audit.log")).len(), 2);
}

#[test]
fn multiple_rotations_trigger_multiple_metric_callbacks() {
    // Differs: there are no callbacks. Every rotation leaves a file.
    let folder = Folder::new();
    let log = start(&folder, |file| file.rotate_at(SMALL));
    fill(&log, 300);
    log.shutdown(LONG);
    assert!(rotated_files(folder.path("audit.log")).len() >= 3);
}

#[test]
fn fsync_each_batch_persists_events_without_an_explicit_close() {
    let folder = Folder::new();
    let log = start(&folder, |file| file.sync(Sync::Always));
    numbered(5)
        .into_iter()
        .for_each(|number| write(&log.logger(), user_create(number)));
    wait("the file", || {
        markers(&records(&folder.path("audit.log"))) == numbered(5)
    });
    log.shutdown(Duration::ZERO);
}
