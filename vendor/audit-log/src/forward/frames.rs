//! The format of a record in a spool: a frame with a checksum, which shows whether the frame
//! was damaged.

use std::io::{self, BufReader, Read as _, Seek as _, SeekFrom};
use std::ops::Range;
use std::time::{Duration, UNIX_EPOCH};

use crate::destination::Item;
use crate::disk::DiskFile;
use crate::event::to_hex;
use crate::primitives::{Unready, sha256};
use crate::{RecordId, Severity, Text, Trace};

/// The bytes of a frame's head: the length of the rest, and its checksum.
const HEAD: usize = 12;
/// The bytes between the head and the record's type.
const FIXED: usize = 16 + 8 + 1 + 25 + 8 + 1;
/// More than the longest record in any format.
const LONGEST: usize = 16 << 20;

/// Appends the frame of a record to `out`. On an error, `out` ends in an incomplete frame, so
/// the caller must discard it.
pub(super) fn encode(out: &mut Vec<u8>, item: &Item) -> Result<(), Unready> {
    let start = out.len();
    out.extend_from_slice(&[0; HEAD]);
    out.extend_from_slice(&item.id.to_bytes());
    let micros = crate::time::since_epoch(item.time).as_micros();
    out.extend_from_slice(&u64::try_from(micros).unwrap_or(u64::MAX).to_be_bytes());
    out.push(item.severity as u8);
    out.extend_from_slice(&item.trace.map_or([0; 25], Trace::to_bytes));
    out.extend_from_slice(&item.tells.to_be_bytes());
    // The catalog limits a type's name to fewer bytes, so nothing is cut in practice.
    let kind = item.kind.as_str().as_bytes();
    let kind = &kind[..kind.len().min(255)];
    out.push(u8::try_from(kind.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(kind);
    out.extend_from_slice(&item.bytes);
    let rest = &out[start + HEAD..];
    let length = u32::try_from(rest.len()).unwrap_or(u32::MAX).to_be_bytes();
    let check = sha256(&[rest])?;
    out[start..start + 4].copy_from_slice(&length);
    out[start + 4..start + HEAD].copy_from_slice(&check[..8]);
    Ok(())
}

/// Reads the next frame, and returns its record and length. Returns `None` if the frame is
/// incomplete or damaged, and an error if reading fails or the FIPS module can't check it.
fn decode(reader: &mut impl io::Read) -> io::Result<Option<(Item, u64)>> {
    let mut head = [0; HEAD];
    let mut whole = |bytes: &mut [u8]| match reader.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    };
    if !whole(&mut head)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if !(FIXED..=LONGEST).contains(&length) {
        return Ok(None);
    }
    let mut rest = vec![0; length];
    if !whole(&mut rest)? || sha256(&[&rest])?[..8] != head[4..] {
        return Ok(None);
    }
    Ok(item(&rest).map(|item| (item, (HEAD + length) as u64)))
}

fn item(rest: &[u8]) -> Option<Item> {
    let (id, rest) = rest.split_first_chunk()?;
    let (micros, rest) = rest.split_first_chunk()?;
    let (severity, rest) = rest.split_first()?;
    let (trace, rest) = rest.split_first_chunk()?;
    let (tells, rest) = rest.split_first_chunk()?;
    let (kind, rest) = rest.split_first()?;
    let (kind, bytes) = rest.split_at_checked(usize::from(*kind))?;
    let severity = match severity {
        0 => Severity::Info,
        1 => Severity::Low,
        2 => Severity::Medium,
        _ => Severity::High,
    };
    Some(Item {
        id: RecordId::from_bytes(*id),
        kind: Text::from(std::str::from_utf8(kind).ok()?.to_owned()),
        time: UNIX_EPOCH.checked_add(Duration::from_micros(u64::from_be_bytes(*micros)))?,
        severity,
        trace: Trace::from_bytes(*trace),
        bytes: bytes.into(),
        ack: None,
        promised: false,
        tells: u64::from_be_bytes(*tells),
    })
}

/// Reads the frames of a segment, and continues after a damaged place.
pub(super) struct Frames {
    reader: BufReader<DiskFile>,
    /// The position up to which the file was read.
    pub at: u64,
    /// The damaged places, and how many records each seems to have contained (at least one).
    pub damaged: Vec<(Range<u64>, u64)>,
    budget: u64,
}

/// The most bytes that a single search for the next frame reads.
const SEARCHED: u64 = 64 << 20;
/// The bytes that the first search reads. It's small, because most damage is small.
const FIRST_WINDOW: u64 = 256 << 10;
/// About the most bytes that searches read and hash in one file. A file could be crafted so that
/// each position in it looks like the start of a long frame.
const BUDGET: u64 = 1 << 30;

enum Found {
    /// The position where a frame begins.
    Frame(usize),
    /// There's no frame, or a possible frame extends past the bytes that were read, and the
    /// file has more bytes.
    Nothing,
    GaveUp,
}

/// Returns whether the bytes after a head could be the rest of a frame. This is a fast check
/// without the checksum.
fn looks_like_one(rest: &[u8]) -> bool {
    let Some((fixed, rest)) = rest.split_at_checked(FIXED) else {
        return false;
    };
    let name = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._".contains(b);
    let kind = usize::from(fixed[FIXED - 1]).min(rest.len());
    fixed[16 + 8] <= Severity::High as u8 && rest[..kind].iter().all(name)
}

impl Frames {
    pub fn new(file: DiskFile, at: u64) -> io::Result<Self> {
        let mut reader = BufReader::with_capacity(1 << 16, file);
        reader.seek(SeekFrom::Start(at))?;
        Ok(Frames {
            reader,
            at,
            damaged: Vec::new(),
            budget: BUDGET,
        })
    }

    /// Returns the next record and the length of its frame, or `None` at the end. Skips
    /// damaged places and adds them to `damaged`.
    pub fn next(&mut self) -> io::Result<Option<(Item, u64)>> {
        if let Some((item, size)) = decode(&mut self.reader)? {
            self.at += size;
            return Ok(Some((item, size)));
        }
        let (from, mut rest) = (self.at, Vec::new());
        let (bad, frame) = loop {
            let window = if rest.is_empty() {
                FIRST_WINDOW
            } else {
                SEARCHED
            };
            self.reader.seek(SeekFrom::Start(from))?;
            rest.clear();
            (&mut self.reader).take(window).read_to_end(&mut rest)?;
            if rest.is_empty() {
                return Ok(None);
            }
            self.budget = self.budget.saturating_sub(rest.len() as u64);
            let last = window == SEARCHED || (rest.len() as u64) < window;
            match self.search(&rest, last)? {
                Found::Frame(at) => break (at, decode(&mut &rest[at..])?),
                Found::Nothing if last => break (rest.len(), None),
                Found::Nothing => {}
                Found::GaveUp => {
                    // The budget is used up, which isn't expected in a spool that this crate wrote,
                    // even if it's damaged. The rest of the file counts as damaged.
                    let end = self.reader.seek(SeekFrom::End(0))?.max(from + 1);
                    self.damaged.push((from..end, records_in(&rest)));
                    self.at = end;
                    return Ok(None);
                }
            }
        };
        self.damaged
            .push((from..from + bad as u64, records_in(&rest[..bad])));
        self.at = from + bad as u64 + frame.as_ref().map_or(0, |(_, size)| *size);
        self.reader.seek(SeekFrom::Start(self.at))?;
        Ok(frame)
    }

    /// Searches for a complete frame after the first byte. `last` means that the search can't
    /// read more bytes.
    fn search(&mut self, bytes: &[u8], last: bool) -> Result<Found, Unready> {
        // The first byte of a frame's length is 0, and no format has that byte in a record.
        for at in (1..bytes.len()).filter(|at| bytes[*at] == 0) {
            let Some((head, rest)) = bytes[at..].split_first_chunk::<HEAD>() else {
                break;
            };
            let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if !(FIXED..=LONGEST).contains(&length) || !looks_like_one(rest) {
                continue;
            }
            let Some(rest) = rest.get(..length) else {
                if last {
                    continue;
                }
                return Ok(Found::Nothing);
            };
            if self.budget == 0 {
                return Ok(Found::GaveUp);
            }
            self.budget = self.budget.saturating_sub(length as u64);
            if sha256(&[rest])?[..8] == head[4..] {
                return Ok(Found::Frame(at));
            }
        }
        Ok(Found::Nothing)
    }

    /// Moves the position back to the start of the last frame, whose length is `size`.
    pub fn back(&mut self, size: u64) -> io::Result<()> {
        self.at -= size;
        self.reader.seek(SeekFrom::Start(self.at)).map(|_| ())
    }
}

/// Returns how many records a damaged place contained, as far as the lengths of the frames
/// show, and at least one.
fn records_in(mut bytes: &[u8]) -> u64 {
    let mut records = 1;
    while let Some((length, _)) = bytes.split_first_chunk() {
        let length = u32::from_be_bytes(*length) as usize;
        if !(FIXED..=LONGEST).contains(&length) {
            break;
        }
        // Another frame must fit into the bytes after this one.
        match bytes.get(HEAD + length..) {
            Some(rest) if rest.len() >= HEAD + FIXED => bytes = rest,
            _ => break,
        }
        records += 1;
    }
    records
}

/// Returns the content of the file `position`: the number of a segment, a position in bytes in the
/// segment, and a checksum.
pub(super) fn position(number: u64, at: u64) -> Result<String, Unready> {
    let text = format!("{number}:{at}");
    let check = to_hex(&sha256(&[text.as_bytes()])?[..8]);
    Ok(format!("{text}:{check}\n"))
}

/// Parses the content of the file `position`. Returns `None` if it's incomplete or damaged.
/// Some records are then sent twice.
pub(super) fn read_position(text: &str) -> Result<Option<(u64, u64)>, Unready> {
    let mut parts = text.trim_end().split(':');
    let mut number = || parts.next()?.parse().ok();
    let (Some(number), Some(at)) = (number(), number()) else {
        return Ok(None);
    };
    Ok((position(number, at)? == text).then_some((number, at)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn a_frame_keeps_what_its_record_tells() {
        let item = Item {
            id: RecordId::from_bytes([7; 16]),
            kind: Text::from("audit_log.records.drop"),
            time: UNIX_EPOCH + Duration::from_micros(1_700_000_000_000_001),
            severity: Severity::High,
            trace: None,
            bytes: Arc::from(&b"{}"[..]),
            ack: None,
            promised: false,
            tells: 90,
        };
        let mut frame = Vec::new();
        encode(&mut frame, &item).unwrap();
        let (read, size) = decode(&mut &frame[..]).unwrap().unwrap();
        assert_eq!(size, frame.len() as u64);
        // If the receiver refuses this record and no file keeps it, the lost records that it
        // reports must be reported again.
        assert_eq!(read.tells, 90);
        assert_eq!((read.id, read.time), (item.id, item.time));
        assert_eq!((read.kind(), read.bytes()), (item.kind(), item.bytes()));
    }

    fn frame(number: u8, length: usize) -> Vec<u8> {
        let mut frame = Vec::new();
        let item = Item {
            id: RecordId::from_bytes([number; 16]),
            kind: Text::from("door.lock.open"),
            time: UNIX_EPOCH,
            severity: Severity::Info,
            trace: None,
            bytes: vec![b'x'; length].into(),
            ack: None,
            promised: false,
            tells: 0,
        };
        encode(&mut frame, &item).unwrap();
        frame
    }

    fn open(bytes: &[u8]) -> Frames {
        let path = std::env::temp_dir().join(format!(
            "audit-log-frames-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let mut file = crate::disk::open(&path, false).unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
        std::fs::remove_file(&path).unwrap();
        Frames::new(file, 0).unwrap()
    }

    fn all(frames: &mut Frames) -> Vec<u8> {
        let mut found = Vec::new();
        while let Some((item, _)) = frames.next().unwrap() {
            found.push(item.id.to_bytes()[0]);
        }
        found
    }

    fn read(bytes: &[u8]) -> (Vec<u8>, usize) {
        let mut frames = open(bytes);
        (all(&mut frames), frames.damaged.len())
    }

    #[test]
    fn a_file_that_looks_like_frames_everywhere_costs_no_more_than_its_budget() {
        // Every fourth byte looks like the start of a frame with 96 bytes after its head, and only
        // the checksum shows that it isn't one.
        let mut bytes = 96_u32.to_be_bytes().repeat(16 << 10);
        let frame = frame(7, 10);
        bytes.extend(&frame);
        let len = bytes.len() as u64;
        let mut frames = open(&bytes);
        assert_eq!(all(&mut frames), [7]);
        // The file is read once, and 24 times its length is hashed.
        let spent = BUDGET - frames.budget;
        assert!((24 * len..26 * len).contains(&spent), "{spent} of {len}");
        // The frame at the end is checked last. It's found if at least one byte of the budget
        // is left for it.
        let before = spent - (frame.len() - HEAD) as u64;
        for (budget, expected) in [(before + 1, &[7][..]), (before, &[]), (before / 2, &[])] {
            let mut frames = open(&bytes);
            frames.budget = budget;
            assert_eq!(all(&mut frames), expected, "{budget} of {spent}");
            assert_eq!(frames.budget, 0);
            let end = if expected.is_empty() {
                len
            } else {
                len - frame.len() as u64
            };
            assert_eq!(frames.damaged.len(), 1);
            assert_eq!(frames.damaged[0].0, 0..end);
        }
    }

    #[test]
    fn what_follows_a_damaged_place_is_found() {
        // The damage ends inside the first window, across its end, or after it.
        let window = FIRST_WINDOW as usize;
        for bad in [1, 11, 5000, window - 100, window, window * 3] {
            for length in [10, 5000, window * 2] {
                let mut bytes = frame(1, 10);
                bytes.extend(std::iter::repeat_n(b'y', bad));
                bytes.extend(frame(2, length));
                bytes.extend(frame(3, 10));
                assert_eq!(read(&bytes), (vec![1, 2, 3], 1), "{bad} {length}");
            }
        }
    }

    #[test]
    fn a_frame_that_seems_to_go_on_hides_none_behind_it() {
        // The head and the first bytes of a frame of 15 MiB. The rest of that frame is
        // missing.
        let long = frame(9, 15 << 20);
        let mut bytes = frame(1, 10);
        bytes.push(b'y');
        bytes.extend_from_slice(&long[..HEAD + FIXED + 14]);
        bytes.extend(frame(2, 10));
        assert_eq!(read(&bytes).0, [1, 2]);
    }
}
