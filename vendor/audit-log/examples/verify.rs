//! Verifies the hash chain of a log and of the files that it was rotated into.
//!
//! ```sh
//! cargo run --example verify -- [--checkpoint <file>]... <log>
//! ```
//!
//! A checkpoint file has `<sequence>:<hash>` on each line. The exit code is 0 if the
//! chain is valid, 1 if `verify` returns an error, and 2 if the arguments or a
//! checkpoint file are invalid or there's nothing to verify.

use std::path::PathBuf;
use std::process::ExitCode;

use audit_log::{Checkpoint, rotated_files, verify};

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let (mut files, mut checkpoints) = (Vec::new(), Vec::new());
    let mut arguments = std::env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        if argument == "--checkpoint" {
            let file = arguments.next().ok_or("--checkpoint needs a file")?;
            for line in std::fs::read_to_string(file)?.lines() {
                checkpoints.push(line.parse::<Checkpoint>()?);
            }
            continue;
        }
        let log = PathBuf::from(argument);
        files.extend(rotated_files(&log));
        files.push(log);
    }
    if files.is_empty() {
        return Err("usage: verify [--checkpoint <file>]... <log>".into());
    }
    match verify(&files, &checkpoints) {
        Ok(Some(found)) => {
            println!(
                "{} lines from {}, last {}",
                found.lines, found.first, found.last
            );
            println!(
                "{} of {} checkpoints met",
                found.checkpoints,
                checkpoints.len()
            );
            if found.first > 1 {
                println!(
                    "the lines before {} aren't in these files: they were deleted, or are elsewhere",
                    found.first
                );
            }
            if checkpoints.is_empty() {
                println!(
                    "without a checkpoint, removed lines at the end and a rewritten log don't show"
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Ok(None) => Err("the files are empty".into()),
        Err(error) => {
            eprintln!("{error}");
            Ok(ExitCode::from(1))
        }
    }
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::from(2)
    })
}
