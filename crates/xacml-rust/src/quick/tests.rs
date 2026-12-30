//! Compares the quick reader with the whole reader. If the quick reader accepts
//! a document, the whole reader must return the same request. All other
//! documents are read by the whole reader anyway.

use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::generate::{OWN_TYPES, Random, TEXTS, value};
use crate::request;
use crate::xml::escape;

const SEED: u64 = 20_261_223;

/// Returns whether the quick reader accepted the document.
fn compare(text: &str, limits: &Limits, case: &dyn Fn() -> String) -> bool {
    let Some(quick) = read(text, limits, &*OWN_TYPES) else { return false };
    let whole = request::read(text, limits, &*OWN_TYPES);
    let whole = whole.unwrap_or_else(|error| panic!("{}: taken, but refused with {error}\n{text}", case()));
    // The debug output is compared, because a NaN isn't equal to itself.
    assert_eq!(format!("{quick:?}"), format!("{whole:?}"), "{}\n{text}", case());
    true
}

fn requests(folder: &Path, out: &mut Vec<(PathBuf, String)>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(folder).unwrap().map(|entry| entry.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            requests(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "xml") {
            let text = fs::read_to_string(&path).unwrap_or_default();
            if text.contains("Request") {
                out.push((path, text));
            }
        }
    }
}

/// Returns this project's own test cases, and OASIS's if `XACML_SUITE` has
/// their path.
fn documents() -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    requests(Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/own")), &mut found);
    if let Some(suite) = std::env::var_os("XACML_SUITE") {
        requests(Path::new(&suite), &mut found);
    }
    assert!(found.len() >= 8, "{}", found.len());
    found
}

#[test]
fn the_suites_requests_are_read_alike() {
    let documents = documents();
    let taken = documents.iter().filter(|(path, text)| compare(text, &Limits::requests(), &|| format!("{path:?}")));
    let taken = taken.count();
    println!("{taken} of {} documents were taken", documents.len());
    assert!(taken * 2 > documents.len());
}

/// Pieces of text that change the meaning of a document, or nearly do.
const PIECES: [&str; 58] = [
    "<",
    ">",
    "/",
    "/>",
    "</",
    "\"",
    "'",
    "=",
    " ",
    "\n",
    "\t",
    "\r",
    "\r\n",
    "&",
    "&amp;",
    "&lt;",
    "&#65;",
    "&x;",
    ";",
    "]]>",
    "<!-- c -->",
    "--",
    "-",
    "<![CDATA[x]]>",
    "<?p x?>",
    "<!DOCTYPE a>",
    "\u{FFFE}",
    "\u{FFFF}",
    "\u{1}",
    "\u{7F}",
    "é",
    "\u{A0}",
    ":",
    "x:",
    "ns2:",
    "2",
    ".",
    "_",
    " xmlns:ns2=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"",
    " xmlns:n-s.2_=\"urn:x\"",
    "xmlns=\"\"",
    " xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"",
    " xmlns:x=\"urn:x\"",
    " x:a=\"1\"",
    " x:AttributeId=\"a\"",
    " x:CombinedDecision=\"true\"",
    " x:ReturnPolicyIdList=\"true\"",
    " xsi:type=\"a\"",
    " xml:id=\"a\"",
    " Issuer=\"i\"",
    " Category=\"c\"",
    " IncludeInResult='true'",
    " DataType=\"http://www.w3.org/2001/XMLSchema#integer\"",
    "<Attribute",
    "</Attribute>",
    "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\"/>",
    "Request",
    "<Content/>",
];

fn place(random: &mut Random, text: &str) -> usize {
    let mut at = random.below(text.len() + 1);
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Inserts a piece, removes a part, or copies a part to another place.
fn change(random: &mut Random, text: &str) -> String {
    let (one, other) = (place(random, text), place(random, text));
    let near = text[one..].char_indices().map(|(at, _)| one + at).nth(1 + random.below(30)).unwrap_or(text.len());
    match random.below(7) {
        0 | 1 => format!("{}{}{}", &text[..one], random.pick(&PIECES), &text[one..]),
        2 => format!("{}{}", &text[..one], &text[near..]),
        3 => format!("{}{}{}", &text[..other], &text[one..near], &text[other..]),
        // At a quote or a bracket, where a change most likely has an effect.
        4 => {
            let marks: Vec<usize> = text.match_indices(['<', '>', '"', '=', ' ']).map(|(at, _)| at).collect();
            let at = marks.get(random.below(marks.len().max(1))).copied();
            // Each mark is one byte long. Without a mark, the only place is the start.
            let at = at.map_or(0, |at| at + random.below(2));
            format!("{}{}{}", &text[..at], random.pick(&PIECES), &text[at..])
        }
        // From one tag to another one soon after it, so that a whole element
        // can be removed.
        5 => {
            let tags: Vec<usize> = text.match_indices('<').map(|(at, _)| at).collect();
            let from = random.below(tags.len().max(1));
            let to = tags.get(from + 1 + random.below(3)).copied().unwrap_or(text.len());
            format!("{}{}", &text[..tags.get(from).copied().unwrap_or(0)], &text[to..])
        }
        // Duplicates the text between two delimiters, such as an attribute.
        _ => {
            let from = text[..one].rfind(['<', ' ']).unwrap_or(0);
            let to = text[one..].find(['>', ' ']).map_or(text.len(), |at| one + at);
            format!("{}{}{}", &text[..to], &text[from..to], &text[to..])
        }
    }
}

/// Repeated changes can remove every mark that [`change`] looks for, and leave text
/// that starts with a character of several bytes.
#[test]
fn a_text_with_no_marks_can_be_changed() {
    let mut random = Random(SEED);
    for _ in 0..1000 {
        change(&mut random, "\u{e9}");
        change(&mut random, "");
    }
}

/// Returns a document in one of the forms that other programs write: with or
/// without a prefix, on one or many lines, with either kind of quotes, and with
/// attributes in either order.
fn document(random: &mut Random) -> String {
    let prefix = random.pick(&["", "", "xacml:", "p:", "ns2:", "_x-0.b:", "xmlx:"]);
    let (space, quote) = (random.pick(&["", "\n  ", "\r\n\t", " "]), random.pick(&["\"", "\"", "'"]));
    let attributes = |random: &mut Random, mut pairs: Vec<(String, String)>| {
        if random.one_in(4) {
            pairs.reverse();
        }
        pairs.iter().map(|(name, value)| format!(" {name}={quote}{value}{quote}")).collect::<String>()
    };
    let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    let mut out = random
        .pick(&["", "", "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n", "<!-- c -->", "<!-- a - b -->\r\n<!--\t-->"])
        .to_owned();
    let namespace = if prefix.is_empty() { "xmlns".into() } else { format!("xmlns:{}", prefix.trim_end_matches(':')) };
    let mut own = vec![
        pair(&namespace, XACML),
        pair("ReturnPolicyIdList", random.pick(&["true", "false", "1", "0"])),
        pair("CombinedDecision", "false"),
    ];
    if random.one_in(3) {
        own.push(pair("xmlns:xsi", "http://www.w3.org/2001/XMLSchema-instance"));
        own.push(pair("xsi:schemaLocation", &format!("{XACML} http://example.com/x.xsd")));
    }
    out += &format!("<{prefix}Request{}>{space}", attributes(random, own));
    for _ in 0..1 + random.below(4) {
        let category = random.pick(&["urn:oasis:names:tc:xacml:3.0:attribute-category:action", "c", "é"]);
        out += &format!("<{prefix}Attributes{}>{space}", attributes(random, vec![pair("Category", category)]));
        for _ in 0..random.below(4) {
            let mut own = vec![pair("AttributeId", random.pick(&["a", "urn:example:a-very-long-name"]))];
            if random.one_in(3) {
                own.push(pair("Issuer", random.pick(&["", "i", "http://example.com/a-long-issuer"])));
            }
            own.push(pair("IncludeInResult", random.pick(&["true", "false"])));
            out += &format!("<{prefix}Attribute{}>{space}", attributes(random, own));
            let (mut data_type, mut texts) = TEXTS[random.below(TEXTS.len())];
            for _ in 0..1 + random.below(5) {
                if random.one_in(6) {
                    (data_type, texts) = TEXTS[random.below(TEXTS.len())];
                }
                let mut text = String::new();
                escape(&value(random, data_type, texts).to_string().replace('\0', "0"), |piece| text.push_str(piece));
                let data_type = attributes(random, vec![pair("DataType", data_type.uri())]);
                out += &format!("<{prefix}AttributeValue{data_type}>{text}</{prefix}AttributeValue>{space}");
            }
            out += &format!("</{prefix}Attribute>{space}");
        }
        out += &format!("</{prefix}Attributes>{space}");
    }
    out + &format!("</{prefix}Request>{}", random.pick(&["", "\n"]))
}

/// Returns the document with a prefix on each element. Returns `None` unless
/// XACML's namespace is its only declaration and the default one, and also if
/// the document has an XML declaration, a comment, or anything else that starts
/// with `<!` or `<?`.
fn prefixed(text: &str) -> Option<String> {
    let default = format!("xmlns=\"{XACML}\"");
    let is_plain = text.matches("xmlns").count() == 1 && !text.contains("<!") && !text.contains("<?");
    (is_plain && text.contains(&default)).then(|| {
        let text = text.replace("</", "\0").replace('<', "<ns2:").replace('\0', "</ns2:");
        text.replacen(&default, &format!("xmlns:ns2=\"{XACML}\""), 1)
    })
}

/// Tests prefixes that are valid and invalid XML names. The whole reader
/// refuses the invalid ones.
#[test]
fn a_prefix_may_be_any_name() {
    let mut random = Random(SEED);
    let plain = std::iter::repeat_with(|| document(&mut random)).find_map(|text| prefixed(&text)).unwrap();
    let with = |prefix: &str| {
        let text = plain.replace("ns2", prefix);
        let taken = read(&text, &Limits::requests(), &*OWN_TYPES).is_some();
        compare(&text, &Limits::requests(), &|| format!("the prefix {prefix:?}"));
        (taken, Request::from_xml_whole(&text, &Limits::requests()).is_ok())
    };
    for prefix in ["a", "ns2", "NS12", "_", "_1", "a-b", "a.b", "xacml3.0_x-y", "xmla"] {
        assert_eq!(with(prefix), (true, true), "{prefix}");
    }
    assert_eq!(with("é"), (false, true), "left to the whole reader");
    for prefix in ["2", "-a", ".a", "a b", "", "a:b", "xmlns", "xml", "a/", "a+"] {
        assert_eq!(with(prefix), (false, false), "{prefix}");
    }
}

#[test]
fn made_requests_are_read_alike() {
    let mut random = Random(SEED);
    let mut taken = 0;
    for round in 0..3000 {
        let text = document(&mut random);
        taken += usize::from(compare(&text, &Limits::requests(), &|| format!("seed {SEED} round {round}")));
    }
    assert!(taken > 2500, "{taken}");
}

#[test]
fn changed_requests_are_read_alike() {
    let mut random = Random(SEED);
    let mut documents = documents();
    // Each document that `prefixed` can change is also tested with a prefix on
    // every element, as many programs write it.
    let prefixed = documents.iter().filter_map(|(path, text)| Some((path.clone(), prefixed(text)?)));
    let prefixed: Vec<_> = prefixed.collect();
    documents.extend(prefixed);
    documents.extend((0..200).map(|index| (format!("made {index}").into(), document(&mut random))));
    documents.retain(|(_, text)| text.len() < 20_000);
    let mut taken = 0;
    for round in 0..60_000 {
        let (path, text) = &documents[round % documents.len()];
        let mut changed = change(&mut random, text);
        while random.one_in(3) {
            changed = change(&mut random, &changed);
        }
        let case = || format!("seed {SEED} round {round}, from {path:?}");
        taken += usize::from(compare(&changed, &Limits::requests(), &case));
    }
    assert!(taken > 3000, "{taken}");
}

/// Tests that both readers have the same limits for nodes, bytes, and the
/// length of a namespace. For the other limits, tests that the quick reader
/// never accepts a document that the whole reader refuses.
#[test]
fn limits_are_the_same() {
    let mut random = Random(SEED);
    for round in 0..300 {
        let text = document(&mut random);
        let case = || format!("seed {SEED} round {round}");
        let whole = Limits::requests();
        if !compare(&text, &whole, &case) {
            continue;
        }
        let allowed = |limits: &Limits| {
            (read(&text, limits, &*OWN_TYPES).is_some(), request::read(&text, limits, &*OWN_TYPES).is_ok())
        };
        for nodes in 1..200 {
            let (quick, whole) = allowed(&Limits { nodes, ..whole });
            assert_eq!(quick, whole, "{nodes} nodes, {}\n{text}", case());
        }
        // The maximum length of a namespace isn't a field of `Limits`.
        for (length, may_be) in [(LONGEST_NAMESPACE, true), (LONGEST_NAMESPACE + 1, false)] {
            let other = format!(" xmlns:other=\"{}\" ReturnPolicyIdList", "u".repeat(length));
            let text = text.replacen(" ReturnPolicyIdList", &other, 1);
            assert_eq!(read(&text, &whole, &*OWN_TYPES).is_some(), may_be, "a namespace of {length} bytes, {}", case());
            assert_eq!(
                request::read(&text, &whole, &*OWN_TYPES).is_ok(),
                may_be,
                "a namespace of {length} bytes, {}",
                case()
            );
        }
        for document_bytes in [text.len() - 1, text.len()] {
            let (quick, whole) = allowed(&Limits { document_bytes, ..whole });
            assert_eq!(quick, whole, "{document_bytes} bytes, {}", case());
        }
        for depth in 1..6 {
            let (quick, whole) = allowed(&Limits { depth, ..whole });
            assert!(!quick || whole, "depth {depth}, {}", case());
        }
        for count in 0..12 {
            for limits in [Limits { attributes: count, ..whole }, Limits { namespaces: count, ..whole }] {
                let (quick, whole) = allowed(&limits);
                assert!(!quick || whole, "{limits:?}, {}", case());
            }
        }
    }
}

/// Tests every position and every ending byte, inside and outside the eight
/// bytes that are checked together.
#[test]
fn plain_text_ends_where_it_should() {
    for length in 0..40 {
        for end in 0..=255_u8 {
            for filler in [b'a', b' ', 0x80, 0xFF, b'=', b'%', b';', b'!'] {
                let mut text = vec![filler; 40];
                text[length] = end;
                // A second ending after the first one must not be found
                // instead.
                text.push(b'<');
                let ends = |byte: &u8| *byte < 0x20 || b"<>&".contains(byte);
                let expected = text.iter().position(ends);
                assert_eq!(Some(plain(&text, *b"<>&")), expected, "{length} {end} {filler}");
                assert_eq!(plain(&text[..length], *b"<>&"), length);
            }
        }
    }
}
