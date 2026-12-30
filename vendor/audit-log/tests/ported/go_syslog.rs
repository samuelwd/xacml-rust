//! Messages and frames of go-syslog, <https://github.com/leodido/go-syslog>, commit
//! 3fd54b1cd30355a667471a294fa4eb981c4eaea1, `rfc5424/machine_test.go` and
//! `octetcounting/parser_test.go` (their cases are in `tests/fixtures/ported`).
//! Copyright (c) 2018 Leonardo Di Donato, MIT License.
//!
//! go-syslog is a parser, and this crate only writes messages. So the cases check the
//! strict parser in this file, and the parser then checks everything that this crate
//! writes.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use audit_log::{
    AuditLog, Catalog, Destination, Event, EventType, Field, Format, Party, Service, Syslog,
};
use serde_json::Value;

use crate::common::{LONG, wait};
use crate::server::listen;

/// The priority, the five fields after the version, and the text of a message.
type Parts<'t> = (u32, Vec<&'t [u8]>, &'t [u8]);

/// Returns the parts of a message, or `None` if RFC 5424, section 6, doesn't allow it.
fn message(text: &[u8]) -> Option<Parts<'_>> {
    let text = text.strip_prefix(b"<")?;
    let (priority, rest) = split(text, b'>')?;
    let number = |digits: &[u8], most: usize| {
        let fits = (1..=most).contains(&digits.len()) && digits.iter().all(u8::is_ascii_digit);
        fits.then(|| std::str::from_utf8(digits).ok()?.parse::<u32>().ok())?
    };
    let value = number(priority, 3)
        .filter(|value| *value <= 191 && (priority.len() == 1 || priority[0] != b'0'))?;
    let (version, mut rest) = split(rest, b' ')?;
    if version[..1] == *b"0" || number(version, 3).is_none() {
        return None;
    }
    let mut fields = Vec::new();
    let (time, after) = split(rest, b' ')?;
    if time != b"-" && !timestamp(time) {
        return None;
    }
    fields.push(time);
    rest = after;
    for longest in [255, 48, 128, 32] {
        let (field, after) = split(rest, b' ')?;
        if field.is_empty() || field.len() > longest || !field.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        fields.push(field);
        rest = after;
    }
    let rest = structured(rest)?;
    match rest {
        [] => Some((value, fields, rest)),
        [b' ', text @ ..] => {
            // A text that begins with a byte order mark must be UTF-8.
            let marked = text.strip_prefix(b"\xef\xbb\xbf");
            marked
                .is_none_or(|text| std::str::from_utf8(text).is_ok())
                .then_some((value, fields, text))
        }
        _ => None,
    }
}

fn split(text: &[u8], at: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|byte| *byte == at)?;
    Some((&text[..at], &text[at + 1..])).filter(|(first, _)| !first.is_empty())
}

/// Checks a time such as `2003-10-11T22:14:15.003Z`, with at most six decimal places
/// for the seconds.
fn timestamp(text: &[u8]) -> bool {
    let digits = |at: std::ops::Range<usize>, least: u32, most: u32| {
        let text = text
            .get(at)
            .filter(|text| text.iter().all(u8::is_ascii_digit));
        text.and_then(|text| std::str::from_utf8(text).ok()?.parse().ok())
            .filter(|n| (least..=most).contains(n))
    };
    let (Some(year), Some(month), Some(day)) = (
        digits(0..4, 0, 9999),
        digits(5..7, 1, 12),
        digits(8..10, 1, 31),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        28 + u32::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ][month as usize - 1];
    let time = digits(11..13, 0, 23).is_some()
        && digits(14..16, 0, 59).is_some()
        && digits(17..19, 0, 59).is_some();
    let signs = [
        text.get(4),
        text.get(7),
        text.get(10),
        text.get(13),
        text.get(16),
    ];
    if day > days || !time || signs != [&b'-', &b'-', &b'T', &b':', &b':'].map(Some) {
        return false;
    }
    let mut rest = &text[19..];
    if let [b'.', fraction @ ..] = rest {
        let length = fraction
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=6).contains(&length) {
            return false;
        }
        rest = &fraction[length..];
    }
    let at = text.len() - rest.len();
    match rest {
        b"Z" => true,
        [b'+' | b'-', _, _, b':', _, _] => {
            digits(at + 1..at + 3, 0, 23).is_some() && digits(at + 4..at + 6, 0, 59).is_some()
        }
        _ => false,
    }
}

/// Returns the text after the structured data, or `None` if the structured data isn't
/// valid.
fn structured(text: &[u8]) -> Option<&[u8]> {
    if let [b'-', rest @ ..] = text {
        return Some(rest);
    }
    let name = |text: &[u8]| {
        let length = text
            .iter()
            .take_while(|b| b.is_ascii_graphic() && !matches!(b, b'=' | b']' | b'"'))
            .count();
        (1..=32).contains(&length).then_some(length)
    };
    let (mut rest, mut seen) = (text, Vec::new());
    while let [b'[', inside @ ..] = rest {
        let length = name(inside)?;
        // Each element name can only occur once.
        if seen.contains(&&inside[..length]) {
            return None;
        }
        seen.push(&inside[..length]);
        rest = &inside[length..];
        while let [b' ', parameter @ ..] = rest {
            let value = parameter[name(parameter)?..].strip_prefix(b"=\"")?;
            let mut at = 0;
            loop {
                match value.get(at)? {
                    b'"' => break,
                    b']' => return None,
                    // A backslash before any other character is a regular character.
                    b'\\'
                        if value
                            .get(at + 1)
                            .is_some_and(|b| matches!(b, b'"' | b'\\' | b']')) =>
                    {
                        at += 2
                    }
                    _ => at += 1,
                }
            }
            std::str::from_utf8(&value[..at]).ok()?;
            rest = &value[at + 1..];
        }
        rest = rest.strip_prefix(b"]")?;
    }
    (rest.len() < text.len()).then_some(rest)
}

/// Returns the messages of a stream (RFC 5425, section 4.3), and whether the stream
/// ends after a complete message.
fn frames(mut text: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut found = Vec::new();
    while !text.is_empty() {
        let Some((length, rest)) = split(text, b' ') else {
            return (found, false);
        };
        let digits = length.iter().all(u8::is_ascii_digit) && length[0] != b'0';
        let length: Option<usize> = digits
            .then(|| std::str::from_utf8(length).ok()?.parse().ok())
            .flatten();
        let Some((one, rest)) = length.and_then(|length| rest.split_at_checked(length)) else {
            return (found, false);
        };
        if message(one).is_none() {
            return (found, false);
        }
        found.push(one);
        text = rest;
    }
    let whole = !found.is_empty();
    (found, whole)
}

fn cases(text: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(text).unwrap();
    file["cases"].as_array().unwrap().clone()
}

/// Returns the input of a case. The fixture stores its bytes as Latin-1.
fn input(case: &Value) -> Vec<u8> {
    case["input"]
        .as_str()
        .unwrap()
        .chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap())
        .collect()
}

/// The 141 cases of `rfc5424/machine_test.go` whose input is a literal.
#[test]
fn machine_parse() {
    let cases = cases(include_str!("../fixtures/ported/rfc5424.json"));
    assert_eq!(cases.len(), 141);
    let mut others = Vec::new();
    for case in &cases {
        let text = input(case);
        if message(&text).is_some() != (case["valid"] == true) {
            others.push(String::from_utf8_lossy(&text).into_owned());
        }
    }
    assert_eq!(others, DIFFERENT, "{others:#?}");
}

/// The cases in which the RFC requires a different result.
const DIFFERENT: [&str; 1] = [
    // Only a quote, a backslash, and `]` can be escaped. A backslash before any other
    // character is a regular character (section 6.3.3).
    "<29>8 2016-01-15T01:00:43Z hn S - - [meta escape=\"\\n\"] 127.0.0.1 - - 1452819643 \"GET\"",
];

/// The 19 cases of `octetcounting/parser_test.go` that don't set a limit of their own.
#[test]
fn octet_counting() {
    let cases = cases(include_str!("../fixtures/ported/octetcounting.json"));
    assert_eq!(cases.len(), 19);
    for case in &cases {
        let text = input(case);
        let messages = case["messages"].as_array().unwrap();
        // go-syslog skips a line break after a frame. RFC 5425 doesn't allow one
        // there.
        let line_break = case["descr"] == "1st ok/2nd ok/LF/3rd ok";
        let good =
            messages.iter().take_while(|good| **good == true).count() - usize::from(line_break);
        let (found, whole) = frames(&text);
        assert_eq!(
            (found.len(), whole),
            (good, good == messages.len()),
            "{case}"
        );
    }
}

/// The parser accepts everything that this crate writes, whatever the event contains.
#[test]
fn all_that_is_written_can_be_parsed() {
    let hostile = [
        "plain",
        "",
        "\n17 <2>1 - - - - - - \u{0}",
        "] \"\\ [id a=\"b\"]",
        "é 日本語 \u{202e}\u{feff}💥",
        "<13>1 2026-12-24T00:00:00Z a b c d - ",
    ];
    let catalog =
        Catalog::new([EventType::new("test.text.hold", "A text").field(Field::text("text", 4096))])
            .unwrap();
    for format in [
        Format::Json,
        Format::Ecs,
        Format::Ocsf,
        Format::Cef,
        Format::Leef,
    ] {
        for (number, name) in hostile.iter().enumerate() {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let bytes = Arc::clone(&seen);
            let address = listen(None, move |mut stream| {
                let mut part = Vec::new();
                let _ = stream.read_to_end(&mut part);
                bytes.lock().unwrap().extend(part);
            });
            let syslog = Syslog::tcp(address.to_string())
                .hostname(*name)
                .app_name(*name);
            let log =
                AuditLog::builder(Service::new(*name, *name).host(*name)).catalog(catalog.clone());
            let log = log
                .to(Destination::syslog(syslog)
                    .format(format)
                    .linger(Duration::from_millis(20)))
                .start();
            let log = log.unwrap();
            for text in hostile {
                let party = Party::new(text, text).name(text);
                let event = Event::new("test.text.hold")
                    .actor(party.clone())
                    .target(party)
                    .address(text);
                log.logger()
                    .record(event.reason(text).request_id(text).detail("text", text))
                    .unwrap();
            }
            assert_eq!(log.shutdown(LONG).records, 0);
            wait("the end", || {
                !seen.lock().unwrap().is_empty() && Arc::strong_count(&seen) >= 1 && {
                    let seen = seen.lock().unwrap();
                    frames(&seen).0.len() == hostile.len()
                }
            });
            let text = seen.lock().unwrap().clone();
            let (messages, whole) = frames(&text);
            assert!(whole, "{format:?} {number}");
            for one in messages {
                let (priority, fields, _) = message(one).unwrap();
                assert_eq!((priority, fields[4]), (110, b"test.text.hold".as_slice()));
                // No message contains a line break or a NUL, at which some receivers
                // would split it.
                assert!(
                    !one.contains(&b'\n') && !one.contains(&0),
                    "{format:?} {number}"
                );
            }
        }
    }
}
