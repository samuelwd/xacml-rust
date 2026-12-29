//! Loads the input as a policy, a zero byte, and a request, then decides, and
//! asserts that the time stays in proportion to the bytes that are read and
//! the steps that are counted. The memory is held by `-malloc_limit_mb` and
//! `-rss_limit_mb`.
//!
//! What takes time by the square of its size shows only when it is large, so
//! a part of the input is also repeated until it is, in two sizes.
//!
//! The time is the processor's for this thread, so that what else runs on the
//! machine makes little difference. It needs Linux.

#![no_main]

use xacml_rust::{Pdp, Request};

const BUDGET: u64 = 100_000;
/// How much slower than a release build this one is, with its checks.
const SLOWER: u64 = 40;
/// How long the parts are that are repeated: the first, and so many times it.
const LARGE: usize = 1 << 15;
const LARGER: usize = 4;

/// In nanoseconds.
fn time() -> u64 {
    let schedule = std::fs::read_to_string("/proc/thread-self/schedstat").expect("Linux");
    schedule.split(' ').next().and_then(|time| time.parse().ok()).expect("a time")
}

/// The clock moves by some milliseconds at once, and a first call may have to
/// set something up. So a time that is too long is measured once more.
fn hold(what: &str, more: u64, mut run: impl FnMut() -> u64) {
    let mut measure = || {
        let before = time();
        let work = run();
        (time() - before, work)
    };
    let most = |work: u64| 50_000_000 + more + SLOWER * 100 * work;
    let (first, work) = measure();
    if first > most(work) {
        let (second, work) = measure();
        assert!(second <= most(work), "{what}: {second} ns for {work} bytes and steps");
    }
}

/// All three parts of an answer, each held to its own work.
fn ask(policy: &str, xml: &str) {
    let load = || Pdp::builder().root(policy).budget(BUDGET).build();
    // A regular expression may be far larger than its text. What all of them
    // take together is a limit of its own, which costs.rs tests.
    let patterns = if policy.contains("regexp-match") { 5_000_000_000 } else { 0 };
    hold("loading", patterns, || {
        drop(load());
        policy.len() as u64
    });
    let Ok(pdp) = load() else { return };
    hold("reading", 0, || {
        drop(Request::from_xml(xml, pdp.request_limits()));
        xml.len() as u64
    });
    let request = Request::from_xml(xml, pdp.request_limits()).unwrap_or_default();
    let mut written = 0;
    hold("deciding", 0, || {
        let steps = match pdp.respond(&request) {
            Ok(response) => {
                written = response.to_xml().map_or(0, |text| text.len());
                response.results.iter().map(|result| result.steps).sum()
            }
            Err(_) => BUDGET,
        };
        (policy.len() + xml.len()) as u64 + steps
    });
    // The first result takes no steps for what it repeats of the request.
    assert!(written <= 1_000_000 + 10 * (policy.len() + xml.len()) + 16 * BUDGET as usize, "{written} bytes");
}

/// Numbers that depend on the input alone.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, count: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 8) as usize % count.max(1)
    }
}

/// A part of the text, by its first byte and the one after its last: elements,
/// an attribute, or any other.
fn part(text: &str, numbers: &mut Numbers) -> (usize, usize) {
    let from = numbers.below(text.len());
    let after = |at: usize, wanted: char| text.get(at..).and_then(|rest| rest.find(wanted)).map(|found| at + found);
    let from = (from..text.len()).find(|&at| text.is_char_boundary(at)).unwrap_or(0);
    let found = match numbers.below(3) {
        0 => after(from, '<').and_then(|start| {
            let ends: Vec<usize> = text[start..].match_indices('>').take(8).map(|(at, _)| start + at + 1).collect();
            Some((start, *ends.get(numbers.below(ends.len()))?))
        }),
        1 => after(from, ' ').and_then(|start| {
            let value = after(start, '"')?;
            Some((start, after(value + 1, '"')? + 1))
        }),
        _ => {
            let end = from + 1 + numbers.below(40);
            Some((from, (end..text.len()).find(|&at| text.is_char_boundary(at)).unwrap_or(text.len())))
        }
    };
    found.unwrap_or((from, text.len()))
}

/// The text with the part repeated up to so many bytes, each with a number
/// after its name; and cut after them, if that is wanted.
fn grown(text: &str, (from, to): (usize, usize), bytes: usize, is_numbered: bool, is_cut: bool) -> String {
    let (before, part, after) = (&text[..from], &text[from..to], &text[to..]);
    let name = part.find(['=', '>', '/']).unwrap_or(part.len());
    let mut out = before.to_owned();
    let mut index = 0;
    while out.len() < before.len() + bytes && !part.is_empty() {
        if is_numbered {
            out.push_str(&part[..name]);
            out.push_str(&index.to_string());
            out.push_str(&part[name..]);
        } else {
            out.push_str(part);
        }
        index += 1;
    }
    out.push_str(if is_cut { "" } else { after });
    out
}

libfuzzer_sys::fuzz_target!(|input: &str| {
    let (policy, xml) = input.split_once('\0').unwrap_or((input, ""));
    ask(policy, xml);
    let seed = input
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325, |hash: u64, byte| (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3));
    let mut numbers = Numbers(seed | 1);
    let of_policy = xml.is_empty() || numbers.below(2) == 0;
    let text = if of_policy { policy } else { xml };
    if text.is_empty() {
        return;
    }
    let part = part(text, &mut numbers);
    let (is_numbered, is_cut) = (numbers.below(2) == 0, numbers.below(4) == 0);
    for bytes in [LARGE, LARGE * LARGER] {
        let text = grown(text, part, bytes, is_numbered, is_cut);
        if of_policy { ask(&text, xml) } else { ask(policy, &text) }
    }
});
