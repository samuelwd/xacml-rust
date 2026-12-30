//! What must hold for any text and any document that an application hands over.
//! `cargo fuzz` calls [`check`] with bytes of its own (`fuzz/`), and a test here
//! with some that are made at random.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Map, Value, json};

use crate::json::{self, Charset};
use crate::path::pointer;
use crate::privacy::{Limits, up_to};
use crate::record::Recorder;
use crate::{
    Catalog, Checkpoint, Decision, Effect, Event, EventType, Field, Format, Item, Party, Privacy,
    RecordId, Service, Syslog, chain, forward,
};

/// A value that no line may have.
const HIDDEN: &str = "h1dd3n-v4lu3";
const FORMATS: [Format; 7] = [
    Format::Json,
    Format::Ocsf,
    Format::Ecs,
    Format::Cef,
    Format::Leef,
    Format::Opa,
    Format::OpaConsole,
];

/// # Panics
///
/// Something doesn't hold.
pub fn check(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes).replace(HIDDEN, "");
    // Texts for each place, and a document if there is one.
    let parts: Vec<&str> = text.split('\u{1}').collect();
    let part = |at: usize| {
        parts
            .get(at)
            .copied()
            .unwrap_or(parts[at % parts.len()])
            .to_owned()
    };
    let document = parts
        .iter()
        .find_map(|part| serde_json::from_str::<Value>(part).ok())
        .unwrap_or(part(0).into());

    if let Ok(path) = part(1).parse::<crate::Path>() {
        assert_eq!(path.to_string().parse(), Ok(path));
    }
    if let Ok(checkpoint) = part(1).parse::<Checkpoint>() {
        assert_eq!(checkpoint.to_string().parse(), Ok(checkpoint));
    }
    let _ = chain::read(bytes);

    // A value is hidden at an odd place by its path, and beside it by its name.
    let (one, two) = (
        up_to(&part(2), 60).to_owned(),
        up_to(&part(3), 60).to_owned(),
    );
    let mut input = Map::new();
    input.insert("document".into(), document);
    input.insert("API-Key".into(), json!([{"x": HIDDEN}]));
    input.insert(
        "list".into(),
        json!([{"name": "password", "value": HIDDEN}]),
    );
    input.insert(
        "header".into(),
        format!("{} Authorization: Bearer {HIDDEN}aaaaaaaaaaaaaaaa", part(4)).into(),
    );
    input.insert(one.clone(), json!({two.clone(): HIDDEN}));
    // In a rule, `*` is written `~2`.
    let mask = pointer(&["decision", "input", &one, &two]).replace('*', "~2");
    let privacy = Privacy::new()
        .allow("/decision/input")
        .unwrap()
        .allow("/decision/action")
        .unwrap();
    let privacy = privacy
        .mask(&mask)
        .unwrap_or_else(|error| panic!("{mask:?}: {error}"));

    let party = |at| Party::new(part(at), part(at + 1)).name(part(at + 2));
    let common = |event: Event| {
        event
            .actor(party(0))
            .address(part(3))
            .reason(part(4))
            .request_id(part(5))
            .target(party(1))
            .target(party(2))
    };
    let decision = Decision::new(Effect::Deny)
        .subject(Party::new("user", HIDDEN))
        .action(part(1))
        .path(part(2));
    let decision = decision
        .policy(part(3), Some(part(4).into()))
        .reason(part(5))
        .erased(part(1))
        .masked(format!("/decision/input/{}", part(3)))
        .input(Arc::new(Value::Object(input)));
    let events = [
        common(Event::decision(decision)),
        common(
            Event::new("test.thing.make")
                .detail("text", part(6))
                .detail("texts", vec![part(1), part(2)]),
        ),
        common(Event::new("test.thing.unknown").detail("text", HIDDEN)),
    ];

    let made = EventType::new("test.thing.make", "Thing | made").field(Field::text("text", 2000));
    let kinds = crate::decision_server_events()
        .into_iter()
        .chain([made.field(Field::texts("texts", 4, 100))]);
    let catalog = Catalog::new(kinds).unwrap().complete().unwrap();
    let service = Service::new(part(0), part(1))
        .vendor(part(2))
        .host(part(3))
        .instance(part(4))
        .label(part(5), part(6));
    let limits = Limits {
        text: 1024,
        items: 64,
        depth: 16,
        values: 1000,
    };
    let longest = 16 * 1024;
    let mut recorder = Recorder::new(service.clone(), catalog, privacy, limits, longest);
    let mut sender = forward::syslog::Sender::new(
        Syslog::tcp("localhost:601")
            .hostname(part(1))
            .app_name(part(2)),
    );
    forward::Transport::prepare(&mut sender, &service, Format::Json).unwrap();

    let mut last = Checkpoint::start();
    for event in &events {
        let record = recorder.record(
            event,
            RecordId::from_bytes([7; 16]),
            UNIX_EPOCH + Duration::from_secs(1),
        );
        for format in FORMATS {
            for charset in [Charset::Utf8, Charset::Ascii] {
                let mut line = Vec::new();
                if format.write(&record, &service, charset, &mut line) {
                    whole(format, charset, &line, longest);
                    let item = Item::new(&record, line.into());
                    let mut message = Vec::new();
                    sender.message(&item, &mut message);
                    let message = std::str::from_utf8(&message).unwrap();
                    let fields: Vec<&str> = message.splitn(8, ' ').collect();
                    assert!(
                        fields.len() == 8
                            && fields[0].starts_with('<')
                            && fields[0].ends_with(">1"),
                        "{message}"
                    );
                    let printable = |field: &&str| {
                        !field.is_empty() && field.bytes().all(|b| b.is_ascii_graphic())
                    };
                    assert!(
                        fields[..7].iter().all(printable) && fields[6] == "-",
                        "{message}"
                    );
                }
            }
        }
        let (mut own, mut line) = (Vec::new(), Vec::new());
        record.write_json(&mut own, Charset::Utf8);
        let before = last.clone();
        chain::append(&mut line, &own, &mut last).expect("a hash");
        let link = chain::read(line.trim_ascii_end())
            .expect("a hash")
            .unwrap_or_else(|problem| panic!("{problem}"));
        assert!(
            before.to_string().ends_with(&link.previous) && last.to_string().ends_with(&link.hash)
        );
    }
}

fn whole(format: Format, charset: Charset, line: &[u8], longest: usize) {
    let line = std::str::from_utf8(line).unwrap();
    assert!(!line.contains(HIDDEN), "{format:?}: {line}");
    let tab = format == Format::Leef;
    assert!(
        !line
            .chars()
            .any(|c| (c.is_control() && !(tab && c == '\t')) || json::misleads(c)),
        "{format:?}: {line}"
    );
    // A format may repeat what the record has, and JSON in JSON is escaped again.
    let bound = if format == Format::Json {
        longest
    } else {
        longest * 8
    };
    assert!(
        charset == Charset::Ascii || line.len() <= bound,
        "{format:?}: {} bytes",
        line.len()
    );
    match format {
        Format::Cef => {
            let parts = unescaped(line, '|');
            assert_eq!(parts.len(), 8, "{line}");
            let extension = unescaped(parts[7], '=');
            for part in &extension[..extension.len() - 1] {
                let key = part.rsplit(' ').next().unwrap();
                assert!(
                    KEYS.contains(&key.trim_end_matches("Label")),
                    "{key:?} in {line}"
                );
            }
            assert!(extension.len() < 32, "{line}");
        }
        Format::Leef => {
            let parts: Vec<&str> = line.splitn(7, '|').collect();
            assert_eq!((parts[0], parts[5]), ("LEEF:2.0", "x09"), "{line}");
            for attribute in parts[6].split('\t') {
                let key = attribute.split_once('=').unwrap().0;
                assert!(
                    key.bytes().all(|b| b.is_ascii_alphabetic()),
                    "{key:?} in {line}"
                );
            }
        }
        _ => {
            let value: Value =
                serde_json::from_str(line).unwrap_or_else(|error| panic!("{error}: {line}"));
            assert!(value.is_object() && (charset == Charset::Utf8 || line.is_ascii()));
        }
    }
}

const KEYS: [&str; 21] = [
    "rt",
    "externalId",
    "act",
    "outcome",
    "reason",
    "cnt",
    "suid",
    "suser",
    "src",
    "spt",
    "shost",
    "dvchost",
    "cs1",
    "cs2",
    "cs3",
    "cs4",
    "cs5",
    "cs6",
    "msg",
    "flexString1",
    "flexString2",
];

/// The parts between a character where no `\` stands before it: 8 at most at a `|`,
/// as the extension doesn't escape it.
fn unescaped(text: &str, at: char) -> Vec<&str> {
    let (mut parts, mut from, mut escaped) = (Vec::new(), 0, false);
    for (index, c) in text.char_indices() {
        if c == at && !escaped && (at != '|' || parts.len() < 7) {
            parts.push(&text[from..index]);
            from = index + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    parts.push(&text[from..]);
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chosen() {
        let long = "é=|\\\n\"]\u{2028}".repeat(3000);
        for text in [
            "",
            "a",
            "\u{1}/a/*/~2\u{1}*\u{1}~/",
            "{\"a\":[1,{\"password\":2}]}",
            "\\",
            "\\\\|=",
            &long,
        ] {
            check(text.as_bytes());
        }
        // A key and a tail that look like the chain's.
        check(br#"{"a":",\"chain\":{\"seq\":1,\"prev\":\"","hash":"0"}"#);
        check(&[0xff, 0xfe, 0x00, 0x01, 0xc3, 0x28]);
    }

    #[test]
    fn made_at_random() {
        let pieces = [
            "\u{1}",
            "\\",
            "\"",
            "|",
            "=",
            "\n",
            "\r",
            "\t",
            " ",
            "a",
            "~",
            "/",
            "*",
            "é",
            "\u{2028}",
            "\u{202e}",
            "\0",
            "💥",
            "]",
            "{\"a\":1}",
            "[",
            "Bearer ",
            "password",
            "src=1.1.1.1",
            "<13>1 ",
            "CEF:0|",
            "\u{feff}",
            ":",
            ",",
            "10.0.0.1:80",
            "\\n",
            "-----BEGIN PRIVATE KEY-----",
            "[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]",
        ];
        // xorshift, so that a failure comes again.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % below
        };
        let texts: Vec<String> = (0..3000)
            .map(|_| (0..next(60)).map(|_| pieces[next(pieces.len())]).collect())
            .collect();
        std::thread::scope(|scope| {
            for some in texts.chunks(750) {
                scope.spawn(|| some.iter().for_each(|text| check(text.as_bytes())));
            }
        });
    }
}
