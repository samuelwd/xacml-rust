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

/// Before the bytes of a line, so that a hash of the chain is a hash of nothing else.
const DOMAIN: &[u8] = b"audit-log chain 1\n";
const BEFORE_HASH: &str = ",\"hash\":\"";
const AFTER_HASH: &str = "\"}}";
/// A line that's longer isn't one of ours. The longest record is 1 MiB.
pub(crate) const LONGEST_LINE: usize = (1 << 20) + 4096;

/// The state of a chain after a line: how many lines it has and the hash of the last.
///
/// Keep checkpoints where whoever can write the log can't change them, and give
/// them to [`verify`]. As a text it's `<sequence>:<hash>`, from which it can be read
/// with `parse`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Checkpoint {
    /// The number of the last line. The first line of a chain is 1.
    pub sequence: u64,
    /// The hash of the last line, in hexadecimal.
    pub hash: String,
}

impl Checkpoint {
    /// Before the first line.
    pub(crate) fn start() -> Self {
        Checkpoint {
            sequence: 0,
            hash: "0".repeat(64),
        }
    }

    /// The event that tells the other destinations of it.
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

/// A text that isn't `<sequence>:<hash>`.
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

/// Appends a record, a JSON object, as the line after `last`, and moves `last` on. If its
/// hash can't be made, neither has changed.
pub(crate) fn append(
    out: &mut Vec<u8>,
    record: &[u8],
    last: &mut Checkpoint,
) -> Result<(), Unready> {
    let start = out.len();
    // The highest number isn't reached: a log doesn't start with it.
    let sequence = last.sequence.saturating_add(1);
    // Without its last brace, so that the chain is one more member.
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

/// What a line says of itself, if its own hash is right.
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

/// A line's bytes that its hash covers, and the hash that it has.
fn cut(line: &[u8]) -> Option<(&[u8], String)> {
    let rest = line.strip_suffix(AFTER_HASH.as_bytes())?;
    let (rest, hash) = rest.split_at_checked(rest.len().checked_sub(64)?)?;
    let hash = std::str::from_utf8(hash)
        .ok()
        .filter(|hash| is_hash(hash))?;
    let covered = rest.strip_suffix(BEFORE_HASH.as_bytes())?;
    Some((covered, hash.to_owned()))
}

/// The chain's member at the end of what a hash covers.
fn link(covered: &[u8], hash: String) -> Option<Link> {
    const MEMBER: &[u8] = b",\"chain\":{\"seq\":";
    // The last one: a text in the record can't hold a bare quote.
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

/// What a line says of itself, if its hash is right. An error says nothing of the line:
/// its hash couldn't be checked.
pub(crate) fn read(line: &[u8]) -> Result<Result<Link, Problem>, Unready> {
    let Some((covered, hash)) = cut(line) else {
        return Ok(Err(Problem::NoChain));
    };
    if digest(covered)? != hash {
        return Ok(Err(Problem::Changed));
    }
    Ok(link(covered, hash).ok_or(Problem::NoChain))
}

/// What a line of [`append`]'s says of itself. Its hash was made just before.
pub(crate) fn appended(line: &[u8]) -> Option<Link> {
    let (covered, hash) = cut(line)?;
    link(covered, hash)
}

/// What is wrong at a line.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// It has no chain member at its end, or it's too long to be a line of a log.
    NoChain,
    /// Its hash isn't that of its bytes: the line was changed.
    Changed,
    /// It isn't the next number: lines were removed, added, repeated, or moved.
    Sequence {
        /// The number that comes next.
        expected: u64,
        /// The number that it has.
        found: u64,
    },
    /// Its `prev` isn't the hash of the line before, although its number is the
    /// next: a line was exchanged with its hash made anew.
    Previous,
    /// It ends without a line break: a write that was cut short.
    Unfinished,
    /// Its hash isn't the one that a checkpoint has for its number: everything up
    /// to here may have been rewritten.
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
    /// Every line is right, but the chain ends before a checkpoint: lines at the
    /// end were removed.
    #[non_exhaustive]
    EndsBefore {
        /// The last line.
        last: Checkpoint,
        /// The first checkpoint after it.
        checkpoint: Checkpoint,
    },
    /// A checkpoint is older than the first line of the first file, so it can't be
    /// checked. Give the older files too, or leave it out.
    BeforeFirst(Checkpoint),
    /// A file can't be read.
    Io(PathBuf, io::Error),
    /// The OpenSSL FIPS module can't be used, and why. It says nothing of the files. Only
    /// a build with the feature `fips` returns it.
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

/// What [`verify`] found right.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Verified {
    /// How many lines.
    pub lines: u64,
    /// The number of the first line. Above 1, the lines before it aren't in these
    /// files: they were in older ones, or somebody removed them.
    pub first: u64,
    /// The last line.
    pub last: Checkpoint,
    /// How many of the checkpoints were met.
    pub checkpoints: usize,
}

/// Verifies the hash chain through files, in any order, for example a log and the
/// files that it was rotated into.
///
/// It finds a line that was changed, removed, added, repeated, or moved, and names
/// the first. The files alone can't show that lines at the end were removed, or that
/// everything was rewritten, from the first line or from some line on, with hashes
/// made anew. Checkpoints that were kept elsewhere show both, for the lines up to the
/// last checkpoint. Lines that are missing at the beginning are no error, as old files
/// may have been deleted: see [`Verified::first`].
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
/// The first problem, or a file can't be read. A log that is being written can end
/// in [`Problem::Unfinished`]: try again. With the feature `fips`, also
/// [`VerifyError::Fips`], before a file is opened if the module isn't there.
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
        // By its first line, or by the first that can be read if that one is broken.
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
                // One of the line just before the first is met by its `prev`.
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

/// The lines of a file, without holding one that is longer than any of ours.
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
        let limit = LONGEST_LINE as u64;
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
        // One that is too long comes in pieces, of which the first has no chain.
        Ok(Some(Line {
            bytes: &self.line,
            ended: ended || read as u64 == limit,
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
}
