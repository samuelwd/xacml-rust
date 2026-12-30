use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use audit_log::{AuditLog, Checkpoint, Destination, LogFile, Problem, VerifyError, verify};

use crate::common::{Folder, LONG, builder, chained, event, records, wait};

/// Returns a file with ten lines, the lines, and the checkpoint after the last line.
fn ten() -> (Folder, PathBuf, Vec<String>, Checkpoint) {
    let folder = Folder::new();
    let path = folder.path("audit.log");
    let log = chained(&path);
    for number in 1..=10 {
        log.logger().record(event(number)).unwrap();
    }
    let kept = log.shutdown(LONG).checkpoints.remove(0).checkpoint;
    let lines = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    (folder, path, lines, kept)
}

/// Writes changed lines to the file, and returns the line and the problem that `verify`
/// finds.
fn broken(path: &PathBuf, lines: &[String]) -> (u64, Problem) {
    fs::write(
        path,
        lines
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>(),
    )
    .unwrap();
    match verify(&[path], &[]) {
        Err(VerifyError::Broken {
            file,
            line,
            problem,
            ..
        }) => {
            assert_eq!(&file, path);
            (line, problem)
        }
        other => panic!("{other:?}"),
    }
}

/// Computes the chain again from a line on, as a forger with access to the whole file
/// could.
fn forge(lines: &mut [String], from: usize) {
    use sha2::Digest as _;
    let mut previous = (from > 0).then(|| hash(&lines[from - 1]));
    for line in &mut lines[from..] {
        let end = line.rfind(",\"hash\":\"").unwrap();
        let mut covered = line[..end].to_owned();
        if let Some(previous) = &previous {
            let at = covered.rfind("\"prev\":\"").unwrap() + 8;
            covered.replace_range(at..at + 64, previous);
        }
        let digest = sha2::Sha256::digest(format!("audit-log chain 1\n{covered}"));
        let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        *line = format!("{covered},\"hash\":\"{digest}\"}}}}");
        previous = Some(digest);
    }
}

fn hash(line: &str) -> String {
    line[line.len() - 67..line.len() - 3].to_owned()
}

#[test]
fn every_change_is_found_at_its_line() {
    let (_folder, path, lines, _) = ten();

    let mut changed = lines.clone();
    changed[4] = changed[4].replace("\"number\":5", "\"number\":6");
    assert_eq!(broken(&path, &changed), (5, Problem::Changed));

    let mut removed = lines.clone();
    removed.remove(4);
    assert_eq!(
        broken(&path, &removed),
        (
            5,
            Problem::Sequence {
                expected: 5,
                found: 6
            }
        )
    );

    let mut repeated = lines.clone();
    repeated.insert(4, lines[3].clone());
    assert_eq!(
        broken(&path, &repeated),
        (
            5,
            Problem::Sequence {
                expected: 5,
                found: 4
            }
        )
    );

    let mut moved = lines.clone();
    moved.swap(4, 5);
    assert_eq!(
        broken(&path, &moved),
        (
            5,
            Problem::Sequence {
                expected: 5,
                found: 6
            }
        )
    );

    let mut added = lines.clone();
    added.insert(4, "{\"type\":\"door.lock.open\"}".to_owned());
    assert_eq!(broken(&path, &added), (5, Problem::NoChain));

    let mut empty = lines.clone();
    empty.insert(4, String::new());
    assert_eq!(broken(&path, &empty), (5, Problem::NoChain));

    // The hash of one line was computed again, so the next line no longer fits.
    let mut forged = lines.clone();
    forged[4] = forged[4].replace("\"number\":5", "\"number\":6");
    let after = forged.split_off(5);
    forge(&mut forged, 4);
    forged.extend(after);
    assert_eq!(broken(&path, &forged), (6, Problem::Previous));

    let mut first = lines.clone();
    first[0] = first[0].replace("\"number\":1", "\"number\":2");
    assert_eq!(broken(&path, &first), (1, Problem::Changed));

    let mut without = lines;
    without[9].pop();
    assert_eq!(broken(&path, &without), (10, Problem::NoChain));
}

#[test]
fn any_changed_byte_is_found() {
    let (_folder, path, lines, _) = ten();
    let text = lines[..3]
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    let second = lines[0].len() + 1;
    for at in second..second + lines[1].len() + 1 {
        for bit in [1, 0x20, 0x80] {
            let mut bytes = text.clone().into_bytes();
            bytes[at] ^= bit;
            fs::write(&path, bytes).unwrap();
            assert!(
                matches!(
                    verify(&[&path], &[]),
                    Err(VerifyError::Broken { line: 2, .. })
                ),
                "byte {at}, bit {bit}"
            );
        }
    }
}

#[test]
fn what_only_a_checkpoint_shows() {
    let (_folder, path, lines, kept) = ten();
    let write = |lines: &[String]| {
        fs::write(
            &path,
            lines
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        )
        .unwrap();
    };

    // Lines at the end were removed.
    write(&lines[..7]);
    assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 7);
    let error = verify(&[&path], std::slice::from_ref(&kept)).unwrap_err();
    assert!(
        matches!(&error, VerifyError::EndsBefore { last, .. } if last.sequence == 7),
        "{error}"
    );
    let nothing: Vec<String> = Vec::new();
    write(&nothing);
    assert_eq!(verify(&[&path], &[]).unwrap(), None);
    assert!(verify(&[&path], std::slice::from_ref(&kept)).is_err());

    // Everything from line 5 on was rewritten.
    let mut forged = lines.clone();
    forged[4] = forged[4].replace("\"number\":5", "\"number\":6");
    forge(&mut forged, 4);
    write(&forged);
    assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 10);
    let error = verify(&[&path], std::slice::from_ref(&kept)).unwrap_err();
    assert!(
        matches!(
            error,
            VerifyError::Broken {
                line: 10,
                problem: Problem::Checkpoint,
                ..
            }
        ),
        "{error}"
    );

    // The file starts at line 6. Its first line can confirm the checkpoint for line 5,
    // but the checkpoint for line 2 is too early.
    write(&lines[5..]);
    let after = |line: usize| {
        format!("{line}:{}", hash(&lines[line - 1]))
            .parse::<Checkpoint>()
            .unwrap()
    };
    let (fifth, second) = (after(5), after(2));
    assert_eq!(
        verify(&[&path], &[kept.clone(), fifth])
            .unwrap()
            .unwrap()
            .checkpoints,
        2
    );
    assert!(matches!(
        verify(&[&path], &[kept, second]),
        Err(VerifyError::BeforeFirst(_))
    ));
}

#[test]
fn an_unfinished_or_endless_line() {
    let (_folder, path, lines, _) = ten();
    fs::write(&path, format!("{}\n{}", lines[0], lines[1])).unwrap();
    assert!(matches!(
        verify(&[&path], &[]),
        Err(VerifyError::Broken {
            line: 2,
            problem: Problem::Unfinished,
            ..
        })
    ));
    fs::write(&path, format!("{}\n{}", lines[0], "x".repeat(3 << 20))).unwrap();
    assert!(matches!(
        verify(&[&path], &[]),
        Err(VerifyError::Broken {
            line: 2,
            problem: Problem::NoChain,
            ..
        })
    ));
}

#[test]
fn a_tail_that_was_cut_is_told_at_the_next_start() {
    let (_folder, path, lines, _) = ten();
    fs::write(&path, format!("{}\n", lines[..7].join("\n"))).unwrap();
    let log = chained(&path);
    wait("the report", || log.status().destinations[0].sent == 1);
    log.shutdown(LONG);
    let last = records(&path).pop().unwrap();
    assert_eq!(last["type"], "audit_log.file.recover");
    assert_eq!(last["details"]["missing_records"], 3);
    assert_eq!(last["chain"]["seq"], 11);
    // The gap in the chain can still be found.
    assert!(matches!(
        verify(&[&path], &[]),
        Err(VerifyError::Broken { line: 8, .. })
    ));
}

#[test]
fn a_chain_is_not_continued_from_a_changed_line() {
    let (_folder, path, lines, _) = ten();
    let last = lines[9].replace("\"number\":10", "\"number\":11");
    fs::write(&path, format!("{}\n{last}\n", lines[..9].join("\n"))).unwrap();
    let error = builder()
        .to(Destination::file(LogFile::new(&path).chain()))
        .start()
        .unwrap_err();
    assert!(error.to_string().contains("can't be continued"), "{error}");
}

#[test]
fn checkpoints_go_to_the_other_destinations() {
    let folder = Folder::new();
    let (path, other) = (folder.path("audit.log"), folder.path("other.log"));
    let log = builder()
        .to(Destination::file(
            LogFile::new(&path).chain().checkpoints(5, LONG),
        ))
        .to(Destination::file(LogFile::new(&other)).name("other"))
        .start()
        .unwrap();
    for number in 0..5 {
        log.logger().record(event(number)).unwrap();
    }
    wait("a checkpoint", || log.status().destinations[1].sent >= 6);
    log.shutdown(LONG);
    let found = records(&other)
        .into_iter()
        .find(|record| record["type"] == "audit_log.chain.checkpoint")
        .unwrap();
    let details = &found["details"];
    assert_eq!(details["destination"], "file");
    let kept = format!(
        "{}:{}",
        details["sequence"],
        details["hash"].as_str().unwrap()
    );
    let kept: Checkpoint = kept.parse().unwrap();
    assert_eq!(verify(&[&path], &[kept]).unwrap().unwrap().checkpoints, 1);
}

#[cfg(feature = "ocsf")]
#[test]
fn only_its_own_format_is_chained() {
    let folder = Folder::new();
    let file =
        Destination::file(LogFile::new(folder.path("a")).chain()).format(audit_log::Format::Ocsf);
    assert!(matches!(
        builder().to(file).start(),
        Err(audit_log::StartError::ChainFormat(_))
    ));
    assert!(matches!(
        builder().start(),
        Err(audit_log::StartError::NoDestination)
    ));
}

/// Starts a log with a chained file and another destination, which gets the file's
/// checkpoints.
fn witnessed(path: &Path, other: &Path, file: impl Fn(LogFile) -> LogFile) -> AuditLog {
    builder()
        .to(Destination::file(file(LogFile::new(path).chain())))
        .to(Destination::file(LogFile::new(other)).name("other"))
        .start()
        .unwrap()
}

/// Returns the checkpoints in the records of a file.
fn told(path: &Path) -> Vec<Checkpoint> {
    let checkpoint = |record: &serde_json::Value| {
        let details = &record["details"];
        let text = format!("{}:{}", details["sequence"], details["hash"].as_str()?);
        text.parse().ok()
    };
    let found = records(path);
    let own = |record: &&serde_json::Value| record["type"] == "audit_log.chain.checkpoint";
    found.iter().filter(own).filter_map(checkpoint).collect()
}

#[test]
fn a_short_run_leaves_checkpoints_too() {
    let folder = Folder::new();
    let (path, other) = (folder.path("audit.log"), folder.path("other.log"));
    let run = || {
        let log = witnessed(&path, &other, |file| file);
        for number in 0..50 {
            log.logger().record(event(number)).unwrap();
        }
        let left = log.shutdown(LONG);
        assert_eq!((left.records, left.untold), (0, 0));
        left.checkpoints[0].checkpoint.clone()
    };
    let first = run();
    assert_eq!(told(&other), std::slice::from_ref(&first));
    let second = run();
    // The second run records the end of the chain that it found, and the end that it
    // left.
    let kept = told(&other);
    assert_eq!(kept, [first.clone(), first, second]);
    // The file doesn't contain its own checkpoints.
    assert_eq!(told(&path), []);
    assert_eq!(verify(&[&path], &kept).unwrap().unwrap().checkpoints, 3);

    // The end of the file is removed, and `.head` is changed to match.
    let text = fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = text.lines().take(70).collect();
    fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
    let head = format!("{:020}:{}\n", 70, hash(lines[69]));
    fs::write(folder.path("audit.log.head"), head).unwrap();
    run();
    assert_eq!(verify(&[&path], &[]).unwrap().unwrap().lines, 120);
    let error = verify(&[&path], &told(&other)).unwrap_err();
    assert!(
        matches!(
            error,
            VerifyError::Broken {
                line: 100,
                problem: Problem::Checkpoint,
                ..
            }
        ),
        "{error}"
    );
}

#[test]
fn two_chained_files_do_not_tell_each_other_for_ever() {
    let folder = Folder::new();
    let file = |name: &str| {
        let file = LogFile::new(folder.path(name)).chain();
        Destination::file(file.checkpoints(1000, Duration::ZERO)).name(name)
    };
    let log = builder().to(file("a")).to(file("b")).start().unwrap();
    for number in 0..10 {
        log.logger().record(event(number)).unwrap();
    }
    std::thread::sleep(Duration::from_secs(2));
    let sent = |log: &AuditLog| -> Vec<u64> {
        let status = log.status();
        status.destinations.iter().map(|line| line.sent).collect()
    };
    let before = sent(&log);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(sent(&log), before);
    let left = log.shutdown(LONG).checkpoints;
    // The first file is closed first, so the second one gets its last checkpoint.
    let first = told(&folder.path("b")).pop().unwrap();
    assert_eq!(first, left[0].checkpoint);
    assert!(!told(&folder.path("a")).is_empty());
}

#[cfg(feature = "forward")]
#[test]
fn a_file_that_cannot_be_written_leaves_time_to_the_receivers() {
    use crate::forward::{Receiver, give};
    let folder = Folder::new();
    let receiver = Receiver::new(|_| audit_log::Delivery::Taken);
    // The batch isn't full, so it's only sent when the log ends.
    let log = builder()
        .to(Destination::file(
            LogFile::new(folder.path("audit.log")).chain(),
        ))
        .to(receiver.destination().linger(LONG))
        .start()
        .unwrap();
    give(&log, 1..2);
    wait("the line", || log.status().destinations[0].sent == 1);
    // Without the folder, every attempt to write fails.
    drop(folder);
    std::thread::sleep(Duration::from_millis(1100));
    give(&log, 2..3);
    wait("the failure", || log.status().destinations[0].failing);
    let left = log.shutdown(Duration::from_millis(600));
    // The records are only lost in the file.
    assert_eq!(receiver.taken(), [1, 2]);
    assert!(left.records >= 1, "{left:?}");
}

#[test]
fn a_last_line_that_was_exchanged_is_told() {
    let (folder, path, mut lines, _) = ten();
    lines[9] = lines[9].replace("\"number\":10", "\"number\":11");
    forge(&mut lines, 9);
    fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();
    let log = chained(&path);
    wait("the report", || log.status().destinations[0].sent == 1);
    log.shutdown(LONG);
    let last = records(&path).pop().unwrap();
    assert_eq!(last["type"], "audit_log.file.recover");
    assert_eq!(last["details"]["last_line_changed"], true);
    drop(folder);
}

#[test]
fn the_highest_number_ends_a_chain() {
    let (folder, path, mut lines, _) = ten();
    let highest = u64::MAX;
    lines[0] = lines[0].replace("\"seq\":1,", &format!("\"seq\":{highest},"));
    forge(&mut lines[..1], 0);
    lines[1] = lines[1].replace("\"seq\":2,", "\"seq\":0,");
    forge(&mut lines[..2], 1);
    lines[2] = lines[2].replace("\"seq\":3,", "\"seq\":1,");
    forge(&mut lines[..3], 2);
    let problem = Problem::Sequence {
        expected: highest,
        found: 0,
    };
    assert_eq!(broken(&path, &lines[..3]), (2, problem));

    // The writer refuses to continue after the highest number, whether the file or
    // `.head` has it.
    let start = || {
        let log = builder().to(Destination::file(LogFile::new(&path).chain()));
        log.start().unwrap_err().to_string()
    };
    fs::write(&path, format!("{}\n", lines[0])).unwrap();
    assert!(start().contains("no number comes after"), "{}", start());
    fs::write(&path, "").unwrap();
    fs::write(
        folder.path("audit.log.head"),
        format!("{highest}:{}\n", hash(&lines[0])),
    )
    .unwrap();
    assert!(start().contains("no number comes after"), "{}", start());
}

#[test]
fn a_pipe_does_not_hold_up_a_verification() {
    let (folder, path, ..) = ten();
    let pipe = folder.path("audit.log.20270101T000000Z");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let mut files = audit_log::rotated_files(&path);
    assert_eq!(files, std::slice::from_ref(&pipe));
    files.push(path.clone());
    let error = verify(&files, &[]).unwrap_err();
    assert!(
        matches!(&error, VerifyError::Io(file, _) if *file == pipe),
        "{error}"
    );
    // A symbolic link is followed if the caller names it.
    std::os::unix::fs::symlink(&path, folder.path("link")).unwrap();
    assert!(verify(&[folder.path("link")], &[]).is_ok());
}

#[test]
fn a_checkpoint_of_the_line_before_the_first_file() {
    let (_folder, path, lines, _) = ten();
    fs::write(&path, format!("{}\n", lines[5..].join("\n"))).unwrap();
    let checkpoint = |hash: String| format!("5:{hash}").parse::<Checkpoint>().unwrap();
    let right = checkpoint(hash(&lines[4]));
    assert_eq!(verify(&[&path], &[right]).unwrap().unwrap().checkpoints, 1);
    let wrong = checkpoint("a".repeat(64));
    assert!(matches!(
        verify(&[&path], &[wrong]),
        Err(VerifyError::Broken {
            line: 1,
            problem: Problem::Checkpoint,
            ..
        })
    ));
}

#[test]
fn what_was_found_at_the_start_is_told_however_short_the_run() {
    for _ in 0..50 {
        let (folder, path, _, last) = ten();
        let head = folder.path("audit.log.head");
        fs::write(&head, format!("{}:{}\n", last.sequence, "a".repeat(64))).unwrap();
        let _ = chained(&path).shutdown(LONG);
        let last = records(&path).pop().unwrap();
        assert_eq!(last["type"], "audit_log.file.recover");
    }
}

#[test]
fn a_file_moved_just_before_the_shutdown_is_told_or_counted() {
    let short_run = || {
        let folder = Folder::new();
        let path = folder.path("audit.log");
        let log = chained(&path);
        for number in 0..3 {
            log.logger().record(event(number)).unwrap();
            std::thread::sleep(Duration::from_millis(350));
        }
        fs::rename(&path, folder.path("elsewhere")).unwrap();
        log.logger().record(event(3)).unwrap();
        let left = log.shutdown(LONG);
        // The log wrote to the moved file, or reported that it began a new one, or counts
        // the report as lost.
        let Ok(text) = fs::read_to_string(&path) else {
            return true;
        };
        text.contains("audit_log.file.recover") || left.untold + left.records > 0
    };
    let runs: Vec<_> = (0..16).map(|_| std::thread::spawn(short_run)).collect();
    for run in runs {
        assert!(run.join().unwrap());
    }
}

#[test]
fn chained_files_do_not_answer_checkpoints_with_checkpoints() {
    // Two files with a checkpoint after each line, and three files with one after each
    // millisecond if there are two new lines.
    for (names, lines, every) in [
        (&["a", "b"][..], 1, LONG),
        (&["a", "b", "c"], 2, LONG),
        (&["a", "b", "c"], 1000, Duration::from_millis(1)),
    ] {
        let folder = Folder::new();
        let mut all = builder();
        for name in names {
            let file = LogFile::new(folder.path(name)).chain();
            all = all.to(Destination::file(file.checkpoints(lines, every)).name(*name));
        }
        let log = all.start().unwrap();
        for number in 0..3 {
            log.logger().record(event(number)).unwrap();
        }
        std::thread::sleep(Duration::from_secs(1));
        let sent: Vec<u64> = log
            .status()
            .destinations
            .iter()
            .map(|line| line.sent)
            .collect();
        // Each event causes at most one checkpoint of each file, which the other files get.
        let most = 3 * names.len() as u64;
        assert!(
            sent.iter().all(|sent| (3..=most).contains(sent)),
            "{sent:?}"
        );
        log.shutdown(LONG);
        for name in names {
            verify(&[folder.path(name)], &[]).unwrap();
        }
    }
}
