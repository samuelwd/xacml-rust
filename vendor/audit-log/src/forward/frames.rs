//! How a record lies in a spool: a frame, which shows whether it was damaged.

use std::io::{self, BufReader, Read as _, Seek as _, SeekFrom};
use std::ops::Range;
use std::time::{Duration, UNIX_EPOCH};

use crate::destination::Item;
use crate::disk::DiskFile;
use crate::event::to_hex;
use crate::primitives::{Unready, sha256};
use crate::{RecordId, Severity, Text, Trace};

/// Bytes of a frame before its rest.
const HEAD: usize = 12;
/// Bytes of the rest before the type.
const FIXED: usize = 16 + 8 + 1 + 25 + 8 + 1;
/// Longer than the longest record in any format.
const LONGEST: usize = 16 << 20;

/// Appends a record's frame. If its check can't be made, what is appended is no frame.
pub(super) fn encode(out: &mut Vec<u8>, item: &Item) -> Result<(), Unready> {
    let start = out.len();
    out.extend_from_slice(&[0; HEAD]);
    out.extend_from_slice(&item.id.to_bytes());
    let micros = crate::time::since_epoch(item.time).as_micros();
    out.extend_from_slice(&u64::try_from(micros).unwrap_or(u64::MAX).to_be_bytes());
    out.push(item.severity as u8);
    out.extend_from_slice(&item.trace.map_or([0; 25], Trace::to_bytes));
    out.extend_from_slice(&item.tells.to_be_bytes());
    // The catalog bounds the names of types.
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

/// The next frame, and its length. `None` if there's no whole one, and an error if that
/// can't be told.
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

/// Reads the frames of a segment, those after a damaged place too.
pub(super) struct Frames {
    reader: BufReader<DiskFile>,
    /// Up to where it was read.
    pub at: u64,
    /// The damaged places, and how many records were in them, one at least in each.
    pub damaged: Vec<(Range<u64>, u64)>,
    budget: u64,
}

/// The most bytes that are searched for the next frame at once.
const SEARCHED: u64 = 64 << 20;
/// Bytes that are searched first, as most damage is small.
const FIRST_WINDOW: u64 = 256 << 10;
/// The most bytes that are read and hashed in searches in one file. A file can be made so
/// that each place in it looks like the beginning of a long frame.
const BUDGET: u64 = 1 << 30;

enum Found {
    /// Where one begins.
    Frame(usize),
    /// Or what may be one ends behind the bytes, and they aren't the last ones.
    Nothing,
    GaveUp,
}

/// Whether what follows a head can be the rest of a frame, by what is quick to see.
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

    /// The next record, and the length of its frame. `None` at the end.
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
                    // No spool that this crate wrote is like that, however damaged.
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

    /// Looks for a whole frame behind the first byte.
    fn search(&mut self, bytes: &[u8], last: bool) -> Result<Found, Unready> {
        // The first byte of a length is 0, which no record in any format has.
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

    /// Goes back over the last frame.
    pub fn back(&mut self, size: u64) -> io::Result<()> {
        self.at -= size;
        self.reader.seek(SeekFrom::Start(self.at)).map(|_| ())
    }
}

/// How many records were in a damaged place, as far as their lengths tell: one at least.
fn records_in(mut bytes: &[u8]) -> u64 {
    let mut records = 1;
    while let Some((length, _)) = bytes.split_first_chunk() {
        let length = u32::from_be_bytes(*length) as usize;
        if !(FIXED..=LONGEST).contains(&length) {
            break;
        }
        // Another one has to have room behind it.
        match bytes.get(HEAD + length..) {
            Some(rest) if rest.len() >= HEAD + FIXED => bytes = rest,
            _ => break,
        }
        records += 1;
    }
    records
}

/// What `position` has in it: the number of a segment and the byte in it.
pub(super) fn position(number: u64, at: u64) -> Result<String, Unready> {
    let text = format!("{number}:{at}");
    let check = to_hex(&sha256(&[text.as_bytes()])?[..8]);
    Ok(format!("{text}:{check}\n"))
}

/// Reads it. One that isn't whole is none, and records are sent twice.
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
        // Were it refused, these would have to be told again.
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
        // At every fourth byte begins what may be one of 96 bytes, and only its checksum
        // tells that it isn't.
        let mut bytes = 96_u32.to_be_bytes().repeat(16 << 10);
        let frame = frame(7, 10);
        bytes.extend(&frame);
        let len = bytes.len() as u64;
        let mut frames = open(&bytes);
        assert_eq!(all(&mut frames), [7]);
        // The file is read once, and 24 times its length goes through the checksum.
        let spent = BUDGET - frames.budget;
        assert!((24 * len..26 * len).contains(&spent), "{spent} of {len}");
        // The one at the end is the last that is checked. It's found if a byte is left for it.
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
        // Within the first window, over its end, and behind it.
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
        // The head of a frame of 15 MiB, of which nothing else is there.
        let long = frame(9, 15 << 20);
        let mut bytes = frame(1, 10);
        bytes.push(b'y');
        bytes.extend_from_slice(&long[..HEAD + FIXED + 14]);
        bytes.extend(frame(2, 10));
        assert_eq!(read(&bytes).0, [1, 2]);
    }
}
