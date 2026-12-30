//! The record of one event, as the application fills it in.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use serde_json::Value;

use crate::Text;
use crate::catalog::EventType;
use crate::primitives::{Scatter, Unready};

/// The ID of a record: 128 bits, written as a UUID (version 8, RFC 9562).
///
/// Receivers use it to drop a record that was sent twice.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordId(u128);

impl RecordId {
    /// The ID of these bytes, for example of a UUID that the application made.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        RecordId(u128::from_be_bytes(bytes))
    }

    /// The 16 bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut text = [b'-'; 36];
        let mut at = 0;
        for (index, byte) in self.to_bytes().iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                at += 1;
            }
            text[at] = HEX[usize::from(byte >> 4)];
            text[at + 1] = HEX[usize::from(byte & 15)];
            at += 2;
        }
        f.write_str(std::str::from_utf8(&text).unwrap_or_default())
    }
}

impl fmt::Debug for RecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Makes IDs without a system call: a counter through SipHash with random keys, so that an
/// ID doesn't tell how many came before it. Once it's made, it always has a next one.
pub(crate) struct Ids {
    high: Scatter,
    low: Scatter,
    next: AtomicU64,
}

impl Ids {
    pub fn new() -> Result<Self, Unready> {
        Ok(Ids {
            high: Scatter::new()?,
            low: Scatter::new()?,
            next: AtomicU64::new(0),
        })
    }

    pub fn next(&self) -> RecordId {
        let count = self.next.fetch_add(1, Ordering::Relaxed);
        let (high, low) = (self.high.number(count), self.low.number(count));
        let bits = (u128::from(high) << 64) | u128::from(low);
        // The version, 8, and the variant, binary 10.
        let bits = bits & !(0xf << 76) & !(0x3 << 62) | (0x8 << 76) | (0x2 << 62);
        RecordId(bits)
    }
}

/// The trace that an event belongs to, from a W3C Trace Context `traceparent`.
///
/// ```
/// use audit_log::Trace;
///
/// let trace: Trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".parse()?;
/// assert_eq!(trace.trace_id(), "4bf92f3577b34da6a3ce929d0e0e4736");
/// # Ok::<(), audit_log::TraceError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trace {
    trace: [u8; 16],
    span: [u8; 8],
    flags: u8,
}

/// A text that isn't a valid `traceparent`. Go on without a trace, as the
/// specification says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TraceError;

impl fmt::Display for TraceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a valid traceparent")
    }
}

impl std::error::Error for TraceError {}

fn hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

impl Trace {
    /// 25 bytes: the trace, the span, and the flags.
    #[cfg(feature = "forward")]
    pub(crate) fn to_bytes(self) -> [u8; 25] {
        let mut bytes = [self.flags; 25];
        bytes[..16].copy_from_slice(&self.trace);
        bytes[16..24].copy_from_slice(&self.span);
        bytes
    }

    #[cfg(feature = "forward")]
    pub(crate) fn from_bytes(bytes: [u8; 25]) -> Option<Self> {
        let (trace, rest) = bytes.split_first_chunk()?;
        let (span, flags) = rest.split_first_chunk()?;
        Trace::new(*trace, *span, *flags.first()?)
    }

    /// A trace from its parts. `None` if either ID is all zeros, which the
    /// specification calls invalid.
    #[must_use]
    pub fn new(trace_id: [u8; 16], span_id: [u8; 8], flags: u8) -> Option<Self> {
        (trace_id != [0; 16] && span_id != [0; 8]).then_some(Trace {
            trace: trace_id,
            span: span_id,
            flags,
        })
    }

    /// The trace ID, in hexadecimal.
    #[must_use]
    pub fn trace_id(&self) -> String {
        to_hex(&self.trace)
    }

    /// The span ID (`parent-id`), in hexadecimal.
    #[must_use]
    pub fn span_id(&self) -> String {
        to_hex(&self.span)
    }

    /// The trace flags.
    #[must_use]
    pub fn flags(&self) -> u8 {
        self.flags
    }
}

impl FromStr for Trace {
    type Err = TraceError;

    fn from_str(text: &str) -> Result<Self, TraceError> {
        let parse = || {
            let text = text.trim_matches([' ', '\t']);
            let mut parts = text.splitn(5, '-');
            let [version] = hex::<1>(parts.next()?)?;
            let (trace, span) = (hex(parts.next()?)?, hex(parts.next()?)?);
            let [flags] = hex::<1>(parts.next()?)?;
            // A later version may add parts. This one has none.
            if version == 0xff || (version == 0 && parts.next().is_some()) {
                return None;
            }
            Trace::new(trace, span, flags)
        };
        parse().ok_or(TraceError)
    }
}

/// How an event ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Outcome {
    /// It was done.
    #[default]
    Success,
    /// It was refused, or it failed.
    Failure,
    /// The application can't tell.
    Unknown,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Outcome::Success => "success",
            Outcome::Failure => "failure",
            Outcome::Unknown => "unknown",
        }
    }
}

/// Who did it, or what it was done to.
#[derive(Clone, PartialEq, Eq)]
pub struct Party {
    pub(crate) kind: Text,
    pub(crate) id: Text,
    pub(crate) name: Option<Text>,
}

impl Party {
    /// A party of a kind, for example `certificate`, `token`, `user`, or
    /// `policy`, with the ID that it has among them. Use the name of a token or
    /// the subject of a certificate, never the token itself.
    pub fn new(kind: impl Into<Text>, id: impl Into<Text>) -> Self {
        Party {
            kind: kind.into(),
            id: id.into(),
            name: None,
        }
    }

    /// Adds a name for people to read.
    #[must_use]
    pub fn name(mut self, name: impl Into<Text>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub(crate) fn weight(&self) -> usize {
        self.kind.len() + self.id.len() + self.name.as_ref().map_or(0, Text::len)
    }
}

impl fmt::Debug for Party {
    /// Without its values: they haven't been through the privacy settings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Party").finish_non_exhaustive()
    }
}

/// One event, to give to [`Logger::record`](crate::Logger::record).
#[derive(Clone)]
#[must_use = "an event is written once it's given to a logger"]
pub struct Event {
    pub(crate) kind: Text,
    pub(crate) id: Option<RecordId>,
    pub(crate) time: Option<SystemTime>,
    pub(crate) outcome: Outcome,
    pub(crate) actor: Option<Party>,
    pub(crate) address: Option<Text>,
    pub(crate) targets: Vec<Party>,
    pub(crate) reason: Option<Text>,
    pub(crate) trace: Option<Trace>,
    pub(crate) request: Option<Text>,
    pub(crate) details: Vec<(Text, Value)>,
    /// Places of which some were left out, as there were too many.
    pub(crate) over: Vec<&'static str>,
    pub(crate) repeats: bool,
    /// How many events this one stands for.
    pub(crate) count: u64,
    #[cfg(feature = "decision")]
    pub(crate) decision: Option<Box<crate::Decision>>,
}

impl Event {
    /// An event of a type in the application's [`Catalog`](crate::Catalog).
    pub fn new(kind: impl Into<Text>) -> Self {
        Event {
            kind: kind.into(),
            id: None,
            time: None,
            outcome: Outcome::Success,
            actor: None,
            address: None,
            targets: Vec::new(),
            reason: None,
            trace: None,
            request: None,
            details: Vec::new(),
            over: Vec::new(),
            repeats: false,
            count: 1,
            #[cfg(feature = "decision")]
            decision: None,
        }
    }

    /// Sets the record's ID, from [`Logger::new_id`](crate::Logger::new_id) or
    /// the application. Without it the logger makes one. Never take it from a client:
    /// receivers may drop a second record with the same ID.
    pub fn id(mut self, id: RecordId) -> Self {
        self.id = Some(id);
        self
    }

    /// Sets when it happened. Without it, that's when the logger takes it.
    pub fn at(mut self, time: SystemTime) -> Self {
        self.time = Some(time);
        self
    }

    /// Sets how it ended.
    pub fn outcome(mut self, outcome: Outcome) -> Self {
        self.outcome = outcome;
        self
    }

    /// Sets who did it. For a decision, that's the application that asked for it.
    pub fn actor(mut self, actor: Party) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Sets the network address that the request came from.
    pub fn address(mut self, address: impl Into<Text>) -> Self {
        self.address = Some(address.into());
        self
    }

    /// Adds what it was done to. A record keeps the first 16, and names `/targets` in
    /// its `cut` if there were more.
    pub fn target(mut self, target: Party) -> Self {
        push(
            &mut self.targets,
            target,
            MOST_TARGETS,
            &mut self.over,
            "/targets",
        );
        self
    }

    /// Sets why it ended so: a code, or a text without data of the request.
    pub fn reason(mut self, reason: impl Into<Text>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Sets the trace.
    pub fn trace(mut self, trace: Option<Trace>) -> Self {
        self.trace = trace;
        self
    }

    /// Sets the ID of the request, for example from `X-Request-ID`.
    pub fn request_id(mut self, id: impl Into<Text>) -> Self {
        self.request = Some(id.into());
        self
    }

    /// Adds a detail. Its field must be declared in the event's type, with a
    /// value of the declared kind. Any other is left out of the record and named
    /// in its `undeclared`. Beyond the first 32 they're left out, and the record names
    /// `/details` in its `cut`.
    pub fn detail(mut self, field: impl Into<Text>, value: impl Into<Value>) -> Self {
        push(
            &mut self.details,
            (field.into(), value.into()),
            EventType::MOST_FIELDS,
            &mut self.over,
            "/details",
        );
        self
    }

    /// Marks an event that a client can cause at will, such as a refused caller. Of equal
    /// ones, the first is written at once, and the rest of a minute's as one record with a
    /// `count`. Equal means that all is the same but the ID, the time, the trace, and the
    /// request ID. An event with a decision is always written by itself.
    ///
    /// Up to 1,024 different ones are told apart, in 4 MiB. Beyond that, failures of one type
    /// are counted together whatever is in them, and the others are written by themselves.
    pub fn repeats(mut self) -> Self {
        self.repeats = true;
        self
    }

    /// What makes it equal to another that repeats, each part with its length before it, so
    /// that no text can pass for two.
    pub(crate) fn sameness(&self) -> Vec<u8> {
        fn part(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
            let length = bytes.map_or(u64::MAX, |bytes| bytes.len() as u64);
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(bytes.unwrap_or_default());
        }
        let mut out = Vec::with_capacity(256);
        let text = |out: &mut Vec<u8>, text: Option<&Text>| {
            part(out, text.map(|text| text.as_str().as_bytes()));
        };
        text(&mut out, Some(&self.kind));
        part(&mut out, Some(self.outcome.as_str().as_bytes()));
        text(&mut out, self.address.as_ref());
        text(&mut out, self.reason.as_ref());
        let party = |out: &mut Vec<u8>, party: Option<&Party>| {
            text(out, party.map(|party| &party.kind));
            text(out, party.map(|party| &party.id));
            text(out, party.and_then(|party| party.name.as_ref()));
        };
        party(&mut out, self.actor.as_ref());
        part(&mut out, Some(&self.targets.len().to_be_bytes()));
        for target in &self.targets {
            party(&mut out, Some(target));
        }
        for (name, value) in &self.details {
            text(&mut out, Some(name));
            part(&mut out, Some(value.to_string().as_bytes()));
        }
        out
    }

    /// Whether equal ones are counted.
    pub(crate) fn is_counted(&self) -> bool {
        #[cfg(feature = "decision")]
        if self.decision.is_some() {
            return false;
        }
        self.repeats
    }

    /// Roughly the bytes that it holds while it waits.
    pub(crate) fn weight(&self) -> usize {
        let texts = [&self.address, &self.reason, &self.request];
        let mut total = size_of::<Event>() + self.kind.len();
        total += texts
            .iter()
            .filter_map(|text| text.as_ref())
            .map(Text::len)
            .sum::<usize>();
        total += self
            .actor
            .iter()
            .chain(&self.targets)
            .map(Party::weight)
            .sum::<usize>();
        total += self
            .details
            .iter()
            .map(|(name, value)| name.len() + value_weight(value))
            .sum::<usize>();
        #[cfg(feature = "decision")]
        {
            total += self
                .decision
                .as_ref()
                .map_or(0, |decision| decision.weight());
        }
        total
    }
}

pub(crate) const MOST_TARGETS: usize = 16;

/// Adds an item, or notes the place if there are too many.
pub(crate) fn push<T>(
    list: &mut Vec<T>,
    item: T,
    most: usize,
    over: &mut Vec<&'static str>,
    place: &'static str,
) {
    if list.len() < most {
        list.push(item);
    } else if !over.contains(&place) {
        over.push(place);
    }
}

pub(crate) fn value_weight(value: &Value) -> usize {
    size_of::<Value>()
        + match value {
            Value::String(text) => text.len(),
            Value::Array(items) => items.iter().map(value_weight).sum(),
            Value::Object(members) => {
                // The tree's nodes have room for eleven, and are about half full.
                let node = 11 * (size_of::<String>() + size_of::<Value>());
                let inside = |(name, value): (&String, &Value)| {
                    name.len() + value_weight(value) - size_of::<Value>()
                };
                members.len().div_ceil(6) * node + members.iter().map(inside).sum::<usize>()
            }
            _ => 0,
        }
}

impl fmt::Debug for Event {
    /// The type alone: the rest hasn't been through the privacy settings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Event")
            .field("type", &self.kind.as_str())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn ids_are_uuids_and_differ() {
        let ids = Ids::new().unwrap();
        let made: HashSet<_> = (0..100_000).map(|_| ids.next()).collect();
        assert_eq!(made.len(), 100_000);
        for id in made.iter().take(1000) {
            let text = id.to_string();
            assert_eq!(text.len(), 36);
            assert_eq!(text.as_bytes()[14], b'8');
            assert!(b"89ab".contains(&text.as_bytes()[19]), "{text}");
            assert_eq!(text.replace('-', ""), to_hex(&id.to_bytes()));
        }
    }

    #[test]
    fn what_waits_is_weighed_whole() {
        let long = || "x".repeat(100_000);
        let party = || Party::new("user", "eve").name(long());
        assert!(Event::new("a.b.c").actor(party()).weight() > 100_000);
        assert!(Event::new("a.b.c").target(party()).weight() > 100_000);
        #[cfg(feature = "decision")]
        {
            use crate::{Decision, Effect};
            let decision = || Decision::new(Effect::Deny);
            assert!(decision().subject(party()).weight() > 100_000);
            assert!(decision().resource(party()).weight() > 100_000);
        }
        let named = Value::Object([(long(), Value::Null)].into_iter().collect());
        assert!(value_weight(&named) > 100_000);
        // Small objects take a hundred times what is written of them.
        let small: Value =
            serde_json::from_str(&format!("[{}0]", "{\"\":0},".repeat(1000))).unwrap();
        assert!(value_weight(&small) > 600_000, "{}", value_weight(&small));
    }

    #[test]
    fn traceparents() {
        let good = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let trace: Trace = good.parse().unwrap();
        assert_eq!(
            (
                trace.trace_id().as_str(),
                trace.span_id().as_str(),
                trace.flags()
            ),
            ("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7", 1)
        );
        // A later version, with a part that this one doesn't know.
        assert!(
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-later"
                .parse::<Trace>()
                .is_ok()
        );
        for bad in [
            "",
            "00",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
            "00-4bf92f3577b34da6a3ce929d0e0e47-00f067aa0ba902b7-01",
            "00-é",
        ] {
            assert_eq!(bad.parse::<Trace>(), Err(TraceError), "{bad}");
        }
    }
}
