use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::process::Command;
use std::time::Duration;

use audit_log::{
    Destination, LogFile, OnFull, Refused, StartError, Sync, Trouble, rotated_files, verify,
};

use crate::common::{Folder, LONG, builder, chained, event, log, numbers, records, wait};

fn mode(path: &std::path::Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn a_record_in_a_private_file() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(LogFile::new(&path)));
    let id = log.logger().record(event(1)).unwrap();
    let left = log.shutdown(LONG);
    assert_eq!(
        (left.records, left.spooled, left.checkpoints.len()),
        (0, 0, 0)
    );

    let records = records(&path);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], id.to_string());
    assert_eq!(records[0]["type"], "door.lock.open");
    assert_eq!(records[0]["details"]["number"], 1);
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn it_goes_on_in_the_same_file() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    for number in 0..3 {
        let log = chained(&path);
        log.logger().record(event(number)).unwrap();
        assert_eq!(
            log.shutdown(LONG).checkpoints[0].checkpoint.sequence,
            number as u64 + 1
        );
    }
    assert_eq!(numbers(&path), [0, 1, 2]);
    assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 3);
}

#[test]
fn files_that_cannot_be_relied_on_are_refused() {
    let folder = Folder::new();
    let start = |name: &str| {
        builder()
            .to(Destination::file(LogFile::new(folder.path(name))))
            .start()
    };

    fs::write(folder.path("target"), "").unwrap();
    symlink(folder.path("target"), folder.path("link")).unwrap();
    assert!(matches!(start("link"), Err(StartError::Open(..))));

    fs::write(folder.path("open"), "").unwrap();
    fs::set_permissions(folder.path("open"), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        start("open")
            .unwrap_err()
            .to_string()
            .contains("others can write it")
    );

    assert!(
        Command::new("mkfifo")
            .arg(folder.path("pipe"))
            .status()
            .unwrap()
            .success()
    );
    fs::set_permissions(folder.path("pipe"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        start("pipe")
            .unwrap_err()
            .to_string()
            .contains("regular file")
    );

    assert!(start("no/such/folder").is_err());
}

#[test]
fn one_writer_at_a_time() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let first = chained(&path);
    let second = builder().to(Destination::file(LogFile::new(&path))).start();
    assert!(second.unwrap_err().to_string().contains("another process"));
    first.shutdown(LONG);
    chained(&path).shutdown(LONG);
}

#[test]
fn rotated_by_size_with_one_chain_through_all_files() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(
        LogFile::new(&path).rotate_at(64 << 10).chain(),
    ));
    let logger = log.logger();
    for number in 0..500 {
        logger
            .record(event(number).detail("note", "x".repeat(900)))
            .unwrap();
    }
    let kept = log.shutdown(LONG).checkpoints.remove(0).checkpoint;

    let mut files = rotated_files(&path);
    assert!(files.len() >= 8, "{files:?}");
    files.push(path);
    let mut all = Vec::new();
    for file in &files {
        assert!(fs::metadata(file).unwrap().len() <= 64 << 10);
        assert_eq!(mode(file), 0o600);
        all.extend(numbers(file));
    }
    assert_eq!(all, (0..500).collect::<Vec<_>>());
    let verified = verify(&files, std::slice::from_ref(&kept))
        .unwrap()
        .unwrap();
    assert_eq!(
        (verified.first, verified.lines, verified.checkpoints),
        (1, 500, 1)
    );
    assert_eq!(verified.last, kept);

    // The files can be given in any order, and the oldest ones can be missing.
    files.reverse();
    assert_eq!(verify(&files, &[]).unwrap().unwrap().lines, 500);
    files.pop();
    assert!(verify(&files, &[]).unwrap().unwrap().first > 1);
}

#[test]
fn only_as_many_old_files_as_wanted() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    fs::write(folder.path("audit.log.notes"), "mine").unwrap();
    let log = log(Destination::file(
        LogFile::new(&path).rotate_at(64 << 10).keep(2),
    ));
    let logger = log.logger();
    for number in 0..500 {
        logger
            .record(event(number).detail("note", "x".repeat(900)))
            .unwrap();
    }
    log.shutdown(LONG);
    assert_eq!(rotated_files(&path).len(), 2);
    assert_eq!(numbers(&path).last(), Some(&499));
    assert!(folder.path("audit.log.notes").exists());
}

#[test]
fn rotated_by_age_also_when_nothing_comes() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(
        LogFile::new(&path).rotate_after(Duration::from_secs(1)),
    ));
    log.logger().record(event(1)).unwrap();
    wait("a rotation", || rotated_files(&path).len() == 1);
    log.logger().record(event(2)).unwrap();
    log.shutdown(LONG);
    assert_eq!(numbers(&rotated_files(&path)[0]), [1]);
}

#[test]
fn a_file_that_is_moved_or_removed_is_made_anew() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(LogFile::new(&path).chain()));
    let logger = log.logger();
    logger.record(event(1)).unwrap();
    wait("the first", || log.status().destinations[0].sent == 1);
    let bytes = fs::metadata(&path).unwrap().len();
    fs::rename(&path, folder.path("moved")).unwrap();
    // The move is reported without another event.
    wait("the notice", || log.status().destinations[0].sent == 2);
    logger.record(event(2)).unwrap();
    wait("the second", || log.status().destinations[0].sent == 3);
    assert_eq!(numbers(&path), [2]);
    let told = &records(&path)[0];
    assert_eq!(told["type"], "audit_log.file.recover");
    assert_eq!(told["details"]["moved_bytes"], bytes);
    assert_eq!(told["details"]["removed_bytes"], 0);
    verify(&[folder.path("moved"), path.clone()], &[]).unwrap();

    fs::remove_file(&path).unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    logger.record(event(3)).unwrap();
    log.shutdown(LONG);
    assert_eq!(numbers(&path), [3]);
}

#[test]
fn a_file_that_is_emptied_goes_on() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = log(Destination::file(LogFile::new(&path)));
    log.logger().record(event(1)).unwrap();
    wait("the first", || log.status().destinations[0].sent == 1);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(0)
        .unwrap();
    log.logger().record(event(2)).unwrap();
    log.shutdown(LONG);
    assert_eq!(numbers(&path), [2]);
}

#[test]
fn an_unfinished_line_is_moved_out_and_told() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let first = chained(&path);
    first.logger().record(event(1)).unwrap();
    first.shutdown(LONG);
    let whole = fs::read(&path).unwrap();
    let mut cut = whole.clone();
    cut.extend_from_slice(&whole[..100]);
    fs::write(&path, cut).unwrap();

    let second = chained(&path);
    wait("the report", || second.status().destinations[0].sent == 1);
    second.logger().record(event(2)).unwrap();
    second.shutdown(LONG);
    let records = records(&path);
    assert_eq!(records[1]["type"], "audit_log.file.recover");
    assert_eq!(records[1]["details"]["cut_bytes"], 100);
    assert_eq!(numbers(&path), [1, 2]);
    assert_eq!(
        fs::read(folder.path("audit.log.cut")).unwrap(),
        &whole[..100]
    );
    assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 3);
}

/// This isn't a test of its own. Other tests start it as a process that they can kill,
/// or whose disk seems full.
#[test]
fn child() {
    let Ok(path) = std::env::var("AUDIT_LOG_CHILD") else {
        return;
    };
    let full = std::env::var("AUDIT_LOG_FULL").is_ok();
    let file = LogFile::new(&path)
        .chain()
        .rotate_at(if full { 1 << 30 } else { 256 << 10 });
    let log = log(Destination::file(file.sync(Sync::Never)).on_full(OnFull::Stop));
    let logger = log.logger();
    if !full {
        for number in 0..i64::MAX {
            if logger
                .record(event(number).detail("note", "y".repeat(700)))
                .is_err()
            {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    let mut taken = 0;
    // An event for which `Late` is returned was accepted. Once the disk is full, no
    // event is accepted.
    let refused = loop {
        let event = event(taken).detail("note", "z".repeat(700));
        match logger.record_and_wait(event, Duration::from_millis(500)) {
            Ok(_) | Err(Refused::Late) => taken += 1,
            Err(refused) => break refused,
        }
    };
    assert_eq!(refused, Refused::Unwritable);
    assert_eq!(logger.ready(), Err(Refused::Unwritable));
    assert_eq!(logger.record(event(-1)), Err(Refused::Unwritable));
    let status = &log.status().destinations[0];
    assert!(status.failing);
    assert_eq!(status.trouble.unwrap().kind, Trouble::Write);
    // The next attempt may just have written an incomplete line after the complete ones,
    // which it removes again. The process that started this one checks that at the end.
    let whole = format!("{path}.whole");
    let mut text = fs::read(&path).unwrap();
    text.truncate(text.iter().rposition(|byte| *byte == b'\n').unwrap() + 1);
    fs::write(&whole, text).unwrap();
    let mut all = numbers(whole.as_ref());
    assert!(all.len() < taken as usize);
    // There's room again, so the late records are written.
    fs::rename(&path, format!("{path}.old")).unwrap();
    wait("room", || logger.ready().is_ok());
    logger.record_and_wait(event(-2), LONG).unwrap();
    log.shutdown(LONG);
    all.extend(numbers(path.as_ref()));
    assert_eq!(all, (0..taken).chain([-2]).collect::<Vec<_>>());
}

fn start_child(path: &std::path::Path, full: bool) -> std::process::Child {
    let program = std::env::current_exe().unwrap();
    // A limit on the size of files stops a write in the middle, as a full disk does.
    let script = if full {
        "trap '' XFSZ; ulimit -f 200; exec \"$0\" \"$@\""
    } else {
        "exec \"$0\" \"$@\""
    };
    let mut command = Command::new("sh");
    command
        .args(["-c", script])
        .arg(program)
        .args(["--exact", "file::child"]);
    command.env("AUDIT_LOG_CHILD", path).stdout(if full {
        std::process::Stdio::piped()
    } else {
        std::process::Stdio::null()
    });
    if full {
        command.env("AUDIT_LOG_FULL", "1");
    }
    command.spawn().unwrap()
}

#[test]
fn killed_while_it_writes_the_chain_goes_on() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    for round in 0..6 {
        let mut child = start_child(&path, false);
        wait("lines", || {
            fs::metadata(&path).is_ok_and(|found| found.len() > 10_000)
        });
        std::thread::sleep(Duration::from_millis(20 + 17 * round));
        child.kill().unwrap();
        child.wait().unwrap();
        // The next run begins with a file that has few lines, or that is rotated.
        let log = chained(&path);
        log.logger().record(event(-1)).unwrap();
        log.shutdown(LONG);
        let mut files = rotated_files(&path);
        files.push(path.clone());
        let verified = verify(&files, &[]).unwrap().unwrap();
        assert_eq!(verified.first, 1);
        assert_eq!(numbers(&path).last(), Some(&-1));
    }
}

#[test]
fn a_full_disk_is_told_and_leaves_whole_lines() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let child = start_child(&path, true).wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{text}");
    let files = [folder.path("audit.log.old"), path];
    verify(&files, &[]).unwrap();
}

#[test]
fn the_age_of_a_file_goes_on_over_a_restart() {
    let formats = vec![
        audit_log::Format::Json,
        #[cfg(feature = "ocsf")]
        audit_log::Format::Ocsf,
        #[cfg(feature = "ecs")]
        audit_log::Format::Ecs,
        #[cfg(feature = "cef")]
        audit_log::Format::Cef,
        #[cfg(feature = "leef")]
        audit_log::Format::Leef,
    ];
    let folder = Folder::new();
    let path = |format| folder.path(&format!("{format:?}"));
    // Each run is shorter than the age at which a file is rotated.
    for run in 0..3 {
        let mut log = builder();
        for format in &formats {
            let file = LogFile::new(path(*format)).rotate_after(Duration::from_secs(1));
            let destination = Destination::file(file).format(*format);
            log = log.to(destination.name(format!("{format:?}")));
        }
        let log = log.start().unwrap();
        log.logger().record(event(run)).unwrap();
        assert_eq!(log.shutdown(LONG).records, 0);
        std::thread::sleep(Duration::from_millis(600));
    }
    for format in formats {
        assert_eq!(rotated_files(path(format)).len(), 1, "{format:?}");
    }
}

#[test]
fn the_age_of_a_copy_is_that_of_its_first_record() {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let run = |number| {
        let file = LogFile::new(&path).rotate_after(Duration::from_secs(3600));
        let log = log(Destination::file(file));
        log.logger().record(event(number)).unwrap();
        log.shutdown(LONG);
    };
    run(1);
    // The file was restored from a backup, so the file is new, but its records are old.
    let text = fs::read_to_string(&path).unwrap();
    let (before, rest) = text.split_once("\"time\":\"").unwrap();
    let text = format!("{before}\"time\":\"2026-01-01T00{}", &rest[13..]);
    fs::write(&path, text).unwrap();
    run(2);
    assert_eq!(rotated_files(&path).len(), 1);
    assert_eq!(numbers(&path), [2]);
}
