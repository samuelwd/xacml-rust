//! The hash chain of a file, and its verification.

use std::fmt;
use std::fs::File;
use std::io::{self, BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::catalog::own;
use crate::disk;
use crate::event::{Event, to_hex};
use crate::primitives::{self, Unready, sha256};

/// Hashed before the bytes of each line, so that the input of a chain's hash differs from the input
/// of a hash that was made for another purpose.
const DOMAIN: &[u8] = b"audit-log chain 1\n";
const BEFORE_HASH: &str = ",\"hash\":\"";
const AFTER_HASH: &str = "\"}}";
/// The length above which a line can't have been written by this crate. The longest record is 1
/// MiB.
pub(crate) const LONGEST_LINE: usize = (1 << 20) + 4096;

/// The state of a hash chain after a line: the line's number and its hash.
///
/// Keep checkpoints where nobody who can write the log can change them, and pass them to
/// [`verify`]. The text form is `<sequence>:<hash>`, which `parse` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Checkpoint {
    /// The number of the last line. The first line of a chain has the number 1.
    pub sequence: u64,
    /// The hash of the last line, in hexadecimal.
    pub hash: String,
}

impl Checkpoint {
    /// Returns the state before the first line.
    pub(crate) fn start() -> Self {
        Checkpoint {
            sequence: 0,
            hash: "0".repeat(64),
        }
    }

    /// Returns the event that reports this checkpoint to the other destinations.
    pub(crate) fn event(self, destination: String) -> Event {
        Event::new(own::CHECKPOINT)
            .detail("destination", destination)
            .detail("sequence", self.sequence)
            .detail("hash", self.hash)
    }
}

impl fmt::Display for Checkpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.sequence, self.hash)
    }
}

/// The error for a text that isn't `<sequence>:<hash>`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckpointError;

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a checkpoint is <sequence>:<64 hexadecimal digits>")
    }
}

impl std::error::Error for CheckpointError {}

fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl FromStr for Checkpoint {
    type Err = CheckpointError;

    fn from_str(text: &str) -> Result<Self, CheckpointError> {
        let (sequence, hash) = text.trim().split_once(':').ok_or(CheckpointError)?;
        let sequence = sequence.parse().map_err(|_| CheckpointError)?;
        if is_hash(hash) {
            Ok(Checkpoint {
                sequence,
                hash: hash.to_owned(),
            })
        } else {
            Err(CheckpointError)
        }
    }
}

fn digest(bytes: &[u8]) -> Result<String, Unready> {
    Ok(to_hex(&sha256(&[DOMAIN, bytes])?))
}

/// Appends a record, which is a JSON object, to `out` as the line that follows `last`, and
/// sets `last` to the new line. On an error, `out` and `last` are unchanged.
pub(crate) fn append(
    out: &mut Vec<u8>,
    record: &[u8],
    last: &mut Checkpoint,
) -> Result<(), Unready> {
    let start = out.len();
    // A log doesn't start with a chain that has reached the highest number. If the chain reaches
    // that number while the log runs, the lines after it have the same number.
    let sequence = last.sequence.saturating_add(1);
    // Leaves out the record's closing brace, so that `chain` becomes its last member.
    out.extend_from_slice(record.strip_suffix(b"}").unwrap_or(record));
    out.extend_from_slice(
        format!(",\"chain\":{{\"seq\":{sequence},\"prev\":\"{}\"", last.hash).as_bytes(),
    );
    let hash = digest(&out[start..]).inspect_err(|_| out.truncate(start))?;
    out.extend_from_slice(BEFORE_HASH.as_bytes());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(AFTER_HASH.as_bytes());
    out.push(b'\n');
    *last = Checkpoint { sequence, hash };
    Ok(())
}

/// The `chain` member of a line.
pub(crate) struct Link {
    pub sequence: u64,
    pub previous: String,
    pub hash: String,
}

impl From<Link> for Checkpoint {
    fn from(link: Link) -> Self {
        Checkpoint {
            sequence: link.sequence,
            hash: link.hash,
        }
    }
}

/// Splits a line into the bytes that its hash covers and the hash. Returns `None` if the line
/// doesn't end in a hash.
fn cut(line: &[u8]) -> Option<(&[u8], String)> {
    let rest = line.strip_suffix(AFTER_HASH.as_bytes())?;
    let (rest, hash) = rest.split_at_checked(rest.len().checked_sub(64)?)?;
    let hash = std::str::from_utf8(hash)
        .ok()
        .filter(|hash| is_hash(hash))?;
    let covered = rest.strip_suffix(BEFORE_HASH.as_bytes())?;
    Some((covered, hash.to_owned()))
}

/// Parses the `chain` member at the end of the bytes that a hash covers.
fn link(covered: &[u8], hash: String) -> Option<Link> {
    const MEMBER: &[u8] = b",\"chain\":{\"seq\":";
    // The `chain` member is the last match. A string in the record can't contain `MEMBER`,
    // because its quotes would be escaped.
    let at = covered
        .windows(MEMBER.len())
        .rposition(|window| window == MEMBER)?;
    let member = std::str::from_utf8(&covered[at + MEMBER.len()..]).ok()?;
    let (sequence, previous) = member.split_once(",\"prev\":\"")?;
    let previous = previous
        .strip_suffix('"')
        .filter(|previous| is_hash(previous))?;
    Some(Link {
        sequence: sequence.parse().ok()?,
        previous: previous.to_owned(),
        hash,
    })
}

/// Checks the hash of a line, and returns the line's `chain` member or the problem with the line.
/// The outer error means that the FIPS module couldn't compute the hash. The line can still be
/// right.
pub(crate) fn read(line: &[u8]) -> Result<Result<Link, Problem>, Unready> {
    let Some((covered, hash)) = cut(line) else {
        return Ok(Err(Problem::NoChain));
    };
    if digest(covered)? != hash {
        return Ok(Err(Problem::Changed));
    }
    Ok(link(covered, hash).ok_or(Problem::NoChain))
}

/// Returns the `chain` member of a line that [`append`] just made, without checking its hash.
pub(crate) fn appended(line: &[u8]) -> Option<Link> {
    let (covered, hash) = cut(line)?;
    link(covered, hash)
}

/// What is wrong at a line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// The line has no `chain` member at its end, or is too long to be a line of a log.
    NoChain,
    /// The line's hash doesn't match its bytes: the line was changed.
    Changed,
    /// The line doesn't have the next number: lines were removed, added, repeated, or moved.
    Sequence {
        /// The number that should come next.
        expected: u64,
        /// The number that the line has.
        found: u64,
    },
    /// The line has the next number, but its `prev` isn't the hash of the line before it: a line
    /// was replaced, and its hash was computed again.
    Previous,
    /// The line has no line break at its end: a write was cut short.
    Unfinished,
    /// The line's hash isn't the hash that a checkpoint has for the same number, or the `prev` of
    /// the first line isn't the hash that a checkpoint has for the line before it. Every line up to
    /// the checkpoint may have been rewritten.
    Checkpoint,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::NoChain => f.write_str("there's no hash chain at its end"),
            Problem::Changed => f.write_str("it was changed: its hash isn't that of its bytes"),
            Problem::Sequence { expected, found } => {
                write!(f, "its number is {found}, and the next one is {expected}")
            }
            Problem::Previous => f.write_str("it doesn't follow the line before it"),
            Problem::Unfinished => f.write_str("it has no line break at its end"),
            Problem::Checkpoint => f.write_str("its hash isn't the one of the checkpoint"),
        }
    }
}

/// Why files didn't verify.
#[derive(Debug)]
#[non_exhaustive]
pub enum VerifyError {
    /// The first line with a problem.
    #[non_exhaustive]
    Broken {
        /// The file.
        file: PathBuf,
        /// The number of the line in the file, from 1.
        line: u64,
        /// What is wrong.
        problem: Problem,
    },
    /// Every line is right, but the chain ends before a checkpoint: lines at the end were removed.
    #[non_exhaustive]
    EndsBefore {
        /// The last line that was found.
        last: Checkpoint,
        /// The first checkpoint after the last line.
        checkpoint: Checkpoint,
    },
    /// A checkpoint precedes the first available line by more than one line, so it can't be
    /// checked. Pass the older files too, or leave the checkpoint out.
    BeforeFirst(Checkpoint),
    /// A file can't be read.
    Io(PathBuf, io::Error),
    /// The FIPS module can't be used, so the hashes couldn't be checked. The text has the
    /// reason. Only a build with the feature `fips` or `fips-aws-lc` returns this.
    Fips(String),
}

impl From<Unready> for VerifyError {
    fn from(unready: Unready) -> Self {
        VerifyError::Fips(unready.to_string())
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Broken {
                file,
                line,
                problem,
            } => write!(f, "{}, line {line}: {problem}", file.display()),
            VerifyError::EndsBefore { last, checkpoint } => write!(
                f,
                "the chain ends at line {}, and there's a checkpoint of line {}: lines at the end were removed",
                last.sequence, checkpoint.sequence
            ),
            VerifyError::BeforeFirst(checkpoint) => {
                write!(
                    f,
                    "the checkpoint of line {} is older than the first file",
                    checkpoint.sequence
                )
            }
            VerifyError::Io(file, error) => write!(f, "{}: {error}", file.display()),
            VerifyError::Fips(problem) => f.write_str(problem),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VerifyError::Io(_, error) => Some(error),
            _ => None,
        }
    }
}

/// The result of [`verify`] if the chain is right.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// The number of lines.
    pub lines: u64,
    /// The number of the first line. If it's above 1, the lines before it aren't in these files:
    /// they're in older files, or somebody removed them.
    pub first: u64,
    /// The last line.
    pub last: Checkpoint,
    /// How many of the given checkpoints matched the chain.
    pub checkpoints: usize,
}

/// Verifies the hash chain through files, given in any order, for example a log and the
/// files that it was rotated into. Returns `None` if the files have no lines and no
/// checkpoint is given.
///
/// It finds a line that was changed, removed, added, repeated, or moved, and returns
/// the first problem. The files alone can't show that lines at the end were removed, or
/// that lines were rewritten up to the end with new hashes. Checkpoints that were kept
/// elsewhere show both, for the lines up to the last checkpoint. Missing lines at the
/// beginning aren't an error, because old files may have been deleted: see
/// [`Verified::first`].
///
/// ```no_run
/// use audit_log::{Checkpoint, verify};
///
/// let kept: Checkpoint = std::fs::read_to_string("/mnt/worm/audit.checkpoint")?.parse()?;
/// if let Some(verified) = verify(&["audit.log.20261224T000000Z", "audit.log"], &[kept])? {
///     println!("{} lines, up to {}", verified.lines, verified.last);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns the first problem in the chain, or an error if a file can't be read. A log
/// that is being written can end in [`Problem::Unfinished`]. In that case, try again.
///
/// With `fips` or `fips-aws-lc`, also returns [`VerifyError::Fips`] if the FIPS module
/// can't be used. This is checked before a file is opened, and again for each line.
pub fn verify(
    files: &[impl AsRef<Path>],
    checkpoints: &[Checkpoint],
) -> Result<Option<Verified>, VerifyError> {
    primitives::ready()?;
    let mut found = Vec::new();
    for file in files {
        let path = file.as_ref();
        let io = |error| VerifyError::Io(path.to_owned(), error);
        let mut reader = Lines::open(path).map_err(io)?;
        // Files are sorted by the number of their first line. If the first lines are broken, that
        // number is computed from the first line that can be read.
        let (mut number, mut first) = (0, None);
        while let Some(line) = reader.next().map_err(io)? {
            if let Ok(link) = read(line.bytes)? {
                first = Some(link.sequence.saturating_sub(number));
                break;
            }
            number += 1;
        }
        if first.is_some() || number > 0 {
            found.push((first, path));
        }
    }
    found.sort_by_key(|(first, _)| *first);

    let mut checkpoints: Vec<&Checkpoint> = checkpoints.iter().collect();
    checkpoints.sort_by_key(|checkpoint| checkpoint.sequence);
    let mut waiting = checkpoints.iter().copied().peekable();
    let (mut lines, mut start, mut last, mut met) = (0, 0, Checkpoint::start(), 0);
    for (_, path) in found {
        let mut reader =
            Lines::open(path).map_err(|error| VerifyError::Io(path.to_owned(), error))?;
        let mut number = 0;
        while let Some(line) = reader
            .next()
            .map_err(|error| VerifyError::Io(path.to_owned(), error))?
        {
            number += 1;
            let broken = |problem| VerifyError::Broken {
                file: path.to_owned(),
                line: number,
                problem,
            };
            if !line.ended {
                return Err(broken(Problem::Unfinished));
            }
            let link = read(line.bytes)?.map_err(broken)?;
            if lines == 0 {
                start = link.sequence;
                last.sequence = link
                    .sequence
                    .checked_sub(1)
                    .ok_or_else(|| broken(Problem::NoChain))?;
                if last.sequence > 0 {
                    last.hash.clone_from(&link.previous);
                }
                if let Some(old) = waiting
                    .peek()
                    .filter(|checkpoint| checkpoint.sequence < last.sequence)
                {
                    return Err(VerifyError::BeforeFirst((*old).clone()));
                }
                // A checkpoint of the line just before the first line is checked against the first
                // line's `prev`.
                while let Some(old) =
                    waiting.next_if(|checkpoint| checkpoint.sequence == last.sequence)
                {
                    if old.hash != link.previous {
                        return Err(broken(Problem::Checkpoint));
                    }
                    met += 1;
                }
            }
            let next = last.sequence.checked_add(1);
            if next != Some(link.sequence) {
                return Err(broken(Problem::Sequence {
                    expected: next.unwrap_or(u64::MAX),
                    found: link.sequence,
                }));
            }
            if link.previous != last.hash {
                return Err(broken(Problem::Previous));
            }
            last = Checkpoint {
                sequence: link.sequence,
                hash: link.hash,
            };
            lines += 1;
            while let Some(checkpoint) =
                waiting.next_if(|checkpoint| checkpoint.sequence == last.sequence)
            {
                if checkpoint.hash != last.hash {
                    return Err(broken(Problem::Checkpoint));
                }
                met += 1;
            }
        }
    }
    if let Some(checkpoint) = waiting.next() {
        return Err(VerifyError::EndsBefore {
            last,
            checkpoint: checkpoint.clone(),
        });
    }
    Ok((lines > 0).then_some(Verified {
        lines,
        first: start,
        last,
        checkpoints: met,
    }))
}

/// Reads the lines of a file, and never holds more than [`LONGEST_LINE`] bytes of a line and its
/// line break.
struct Lines {
    reader: BufReader<File>,
    line: Vec<u8>,
}

struct Line<'l> {
    bytes: &'l [u8],
    ended: bool,
}

impl Lines {
    fn open(path: &Path) -> io::Result<Self> {
        Ok(Lines {
            reader: BufReader::with_capacity(1 << 16, disk::open_regular(path)?),
            line: Vec::new(),
        })
    }

    fn next(&mut self) -> io::Result<Option<Line<'_>>> {
        self.line.clear();
        let limit = LONGEST_LINE as u64 + 1;
        let read = (&mut self.reader)
            .take(limit)
            .read_until(b'\n', &mut self.line)?;
        if read == 0 {
            return Ok(None);
        }
        let ended = self.line.last() == Some(&b'\n');
        if ended {
            self.line.pop();
        }
        // A line that is too long is returned in pieces, which count as complete lines. The pieces
        // are empty, so that they fail with [`Problem::NoChain`]. The bytes of a piece could end in
        // a valid `chain` member, and the missing line break after it wouldn't be found.
        let too_long = !ended && read as u64 == limit;
        Ok(Some(Line {
            bytes: if too_long { &[] } else { &self.line },
            ended: ended || too_long,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_and_its_hash() {
        let mut last = Checkpoint::start();
        let mut out = Vec::new();
        append(&mut out, br#"{"a":1}"#, &mut last).unwrap();
        let line = String::from_utf8(out).unwrap();
        // printf 'audit-log chain 1\n%s' '{"a":1,"chain":{"seq":1,"prev":"<64 zeros>"' | sha256sum
        let covered = format!(r#"{{"a":1,"chain":{{"seq":1,"prev":"{}""#, "0".repeat(64));
        assert_eq!(
            line,
            format!(
                "{covered},\"hash\":\"{}\"}}}}\n",
                digest(covered.as_bytes()).unwrap()
            )
        );
        assert!(serde_json::from_str::<serde_json::Value>(&line).is_ok());
        let link = read(line.trim_end().as_bytes()).unwrap().unwrap();
        let own = appended(line.trim_end().as_bytes()).unwrap();
        assert_eq!((own.sequence, &own.hash), (1, &link.hash));
        assert_eq!(own.previous, link.previous);
        assert_eq!((link.sequence, link.hash.as_str()), (1, last.hash.as_str()));
        assert_eq!(last.to_string().parse(), Ok(last));
    }

    #[test]
    fn a_record_that_looks_like_a_chain() {
        let mut last = Checkpoint {
            sequence: 41,
            hash: "a".repeat(64),
        };
        let mut out = Vec::new();
        let text = r#"x\",\"chain\":{\"seq\":7,\"prev\":\""#;
        append(
            &mut out,
            format!(r#"{{"a":"{text}"}}"#).as_bytes(),
            &mut last,
        )
        .unwrap();
        assert_eq!(read(out.trim_ascii_end()).unwrap().unwrap().sequence, 42);
    }

    #[test]
    fn not_checkpoints() {
        for text in [
            "",
            "1",
            "1:",
            ":",
            "x:00",
            "-1:00",
            &format!("1:{}", "A".repeat(64)),
            &format!("1:{}", "0".repeat(63)),
        ] {
            assert_eq!(text.parse::<Checkpoint>(), Err(CheckpointError), "{text}");
        }
    }

    /// Returns a chained line of this many bytes, without its line break.
    fn line_of(bytes: usize, last: &mut Checkpoint) -> Vec<u8> {
        let made = |filler: usize, last: &mut Checkpoint| {
            let mut out = Vec::new();
            let record = format!("{{\"a\":\"{}\"}}", "x".repeat(filler));
            append(&mut out, record.as_bytes(), last).unwrap();
            out.pop();
            out
        };
        let empty = made(0, &mut last.clone()).len();
        made(bytes - empty, last)
    }

    #[test]
    fn a_line_break_that_is_missing_after_the_longest_line_is_found() {
        let name = format!("audit-log-longest-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let check = |parts: &[&[u8]]| {
            std::fs::write(&path, parts.concat()).unwrap();
            verify(&[&path], &[])
        };
        let problem = |parts: &[&[u8]]| match check(parts) {
            Err(VerifyError::Broken { line, problem, .. }) => (line, problem),
            other => panic!("{other:?}"),
        };
        for bytes in [LONGEST_LINE - 1, LONGEST_LINE] {
            let mut last = Checkpoint::start();
            let first = line_of(bytes, &mut last);
            assert_eq!(first.len(), bytes);
            let second = line_of(300, &mut last);
            let whole: [&[u8]; 4] = [&first, b"\n", &second, b"\n"];
            assert_eq!(check(&whole).unwrap().unwrap().lines, 2);
            assert_eq!(problem(&[&first]), (1, Problem::Unfinished));
            assert_eq!(problem(&[&first, &second, b"\n"]), (1, Problem::NoChain));
        }
        let long = line_of(LONGEST_LINE + 1, &mut Checkpoint::start());
        assert_eq!(problem(&[&long, b"\n"]), (1, Problem::NoChain));
        std::fs::remove_file(path).unwrap();
    }
}
