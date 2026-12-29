//! What each function of core spec A.3 answers, held to the specification's
//! text. The value is read back out of an obligation, so that no other
//! function of the library stands between it and the test.

use std::collections::{BTreeMap, BTreeSet};

use xacml_rust::{DataType, Decision, Request, StatusCode, Value};

use crate::support::{apply, load, policy, rule};

const TABLE: &str = include_str!("../data/answers.txt");
const FUNCTIONS: &str = include_str!("../data/functions.txt");

const TYPES: [DataType; 17] = [
    DataType::String,
    DataType::Boolean,
    DataType::Integer,
    DataType::Double,
    DataType::Time,
    DataType::Date,
    DataType::DateTime,
    DataType::AnyUri,
    DataType::HexBinary,
    DataType::Base64Binary,
    DataType::DayTimeDuration,
    DataType::YearMonthDuration,
    DataType::X500Name,
    DataType::Rfc822Name,
    DataType::IpAddress,
    DataType::DnsName,
    DataType::XPathExpression,
];

/// The values of a function's answer, each with its type, in the order of
/// their texts; or the status code of an "Indeterminate".
pub type Answer = Result<Vec<(DataType, String)>, StatusCode>;

pub fn uri(name: &str) -> String {
    let (version, name) = name.split_once(':').expect("a version and a name");
    format!("urn:oasis:names:tc:xacml:{version}:function:{name}")
}

fn type_named(name: &str) -> DataType {
    *TYPES.iter().find(|data| data.short_name() == name).unwrap_or_else(|| panic!("no type {name}"))
}

/// The type and the texts of `integer 1` or `bag integer 1; 2`.
pub fn values(text: &str) -> (DataType, Vec<&str>) {
    if matches!(text, "true" | "false") {
        return (DataType::Boolean, vec![text]);
    }
    let bare = |text| -> &str {
        let text = str::trim(text);
        text.strip_prefix('\'').and_then(|text| text.strip_suffix('\'')).unwrap_or(text)
    };
    let one = text.strip_prefix("bag ").unwrap_or(text);
    let (kind, rest) = one.split_once(' ').unwrap_or((one, ""));
    let texts = match (one == text, rest) {
        (true, _) => vec![bare(rest)],
        (false, "") => vec![],
        (false, _) => rest.split(';').map(bare).collect(),
    };
    (type_named(kind), texts)
}

pub fn argument(text: &str) -> String {
    if let Some(name) = text.strip_prefix("fn ") {
        return format!(r#"<Function FunctionId="{}"/>"#, uri(name));
    }
    let (data, texts) = values(text);
    let literal = |text: &&str| format!(r#"<AttributeValue DataType="{}">{text}</AttributeValue>"#, data.uri());
    let literals: Vec<String> = texts.iter().map(literal).collect();
    if !text.starts_with("bag ") {
        return literals.concat();
    }
    let version = if matches!(data, DataType::IpAddress | DataType::DnsName) { "2.0" } else { "1.0" };
    let literals: Vec<&str> = literals.iter().map(String::as_str).collect();
    apply(&uri(&format!("{version}:{}-bag", data.short_name())), &literals)
}

/// Asks for the function's value in an obligation of a Permit.
pub fn ask(name: &str, arguments: &[&str]) -> Answer {
    let arguments: Vec<String> = arguments.iter().map(|text| argument(text)).collect();
    let call = apply(&uri(name), &arguments.iter().map(String::as_str).collect::<Vec<_>>());
    let duty = format!(
        r#"<ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="Permit">
            <AttributeAssignmentExpression AttributeId="a">{call}</AttributeAssignmentExpression>
            </ObligationExpression></ObligationExpressions>"#
    );
    let xml = policy("p", "deny-overrides", &(rule("Permit", "") + &duty));
    let pdp = load(&xml).unwrap_or_else(|error| panic!("{error}\n{call}"));
    let outcome = pdp.decide(&Request::new()).expect("within the budget");
    if outcome.decision == Decision::Indeterminate {
        return Err(outcome.status.code);
    }
    assert_eq!(outcome.decision, Decision::Permit, "{call}");
    let found = outcome.obligations[0].assignments.iter().map(|one| (one.value.data_type(), one.value.to_string()));
    Ok(sorted(found.collect()))
}

fn sorted(mut answer: Vec<(DataType, String)>) -> Vec<(DataType, String)> {
    answer.sort();
    answer
}

/// As [`ask`] gives them: each text in the form that a value is written in.
fn expected(text: &str) -> Vec<(DataType, String)> {
    let (data, texts) = values(text);
    let written = |text: &str| Value::parse(data, text).unwrap_or_else(|error| panic!("{error}")).to_string();
    sorted(texts.into_iter().map(|text| (data, written(text))).collect())
}

/// A question of the table: the function, its arguments and the answer.
pub fn rows() -> impl Iterator<Item = (&'static str, Vec<&'static str>, &'static str)> {
    TABLE.lines().filter(|line| !line.is_empty() && !line.starts_with('#')).map(|line| {
        let (call, answer) = line.split_once("->").unwrap_or_else(|| panic!("no answer in {line}"));
        let mut parts = call.split('|').map(str::trim);
        (parts.next().expect("a function"), parts.collect(), answer.trim())
    })
}

#[test]
fn each_function_answers_as_the_specification_says() {
    let mut wrong = Vec::new();
    for (name, arguments, answer) in rows() {
        let found = ask(name, &arguments);
        let right = match (answer.strip_prefix("error"), &found) {
            (None, Ok(found)) => *found == expected(answer),
            (Some(code), Err(status)) => status.uri().ends_with(code.trim()),
            _ => false,
        };
        if !right {
            wrong.push(format!("{name} {arguments:?}: expected {answer}, found {found:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Three values of a type: one, the same value in another form if it has
/// one, and another value. A.3.1 says what makes two values the same.
pub const ALIKE: [(&str, &str, [&str; 3]); 16] = [
    ("1.0", "string", ["a", "a", "A"]),
    ("1.0", "boolean", ["true", "1", "false"]),
    ("1.0", "integer", ["7", "+007", "8"]),
    ("1.0", "double", ["1.5", "15E-1", "2.5"]),
    ("1.0", "time", ["10:00:00Z", "12:00:00+02:00", "10:00:01Z"]),
    ("1.0", "date", ["2026-01-01Z", "2026-01-01+00:00", "2026-01-02Z"]),
    ("1.0", "dateTime", ["2026-01-01T10:00:00Z", "2026-01-01T12:00:00+02:00", "2026-01-01T10:00:01Z"]),
    ("3.0", "dayTimeDuration", ["P1D", "PT24H", "PT23H"]),
    ("3.0", "yearMonthDuration", ["P1Y", "P12M", "P11M"]),
    ("1.0", "anyURI", ["http://a.example/", "http://a.example/", "http://a.example"]),
    ("1.0", "x500Name", ["CN=Ada,C=US", "cn=ada, c=us", "CN=Eve,C=US"]),
    ("1.0", "rfc822Name", ["ada@example.com", "ada@EXAMPLE.com", "Ada@example.com"]),
    ("1.0", "hexBinary", ["0fb7", "0FB7", "0fb8"]),
    ("1.0", "base64Binary", ["aGk=", "aG k=", "aGo="]),
    ("2.0", "ipAddress", ["192.0.2.1", "192.0.2.1", "192.0.2.2"]),
    ("2.0", "dnsName", ["a.example", "a.example", "b.example"]),
];

/// The questions of A.3.1, A.3.10 and A.3.11 that every type has alike, and
/// their answers. `ipAddress` and `dnsName` have only the last ones.
pub fn alike(one: &str, same: &str, other: &str) -> Vec<(&'static str, Vec<String>, String)> {
    let bag = |texts: &[&str]| format!("bag TYPE {}", texts.join("; ")).trim_end().to_owned();
    let single = |text: &str| format!("TYPE {text}");
    let yes = || "true".to_owned();
    let no = || "false".to_owned();
    vec![
        ("equal", vec![single(one), single(same)], yes()),
        ("equal", vec![single(one), single(other)], no()),
        ("is-in", vec![single(one), bag(&[other, same])], yes()),
        ("is-in", vec![single(one), bag(&[other])], no()),
        ("is-in", vec![single(one), bag(&[])], no()),
        ("intersection", vec![bag(&[one, other]), bag(&[same, same])], bag(&[one])),
        ("intersection", vec![bag(&[one]), bag(&[other])], bag(&[])),
        ("at-least-one-member-of", vec![bag(&[one, other]), bag(&[same])], yes()),
        ("at-least-one-member-of", vec![bag(&[one]), bag(&[other])], no()),
        ("at-least-one-member-of", vec![bag(&[]), bag(&[one])], no()),
        ("union", vec![bag(&[one, one]), bag(&[same, other])], bag(&[one, other])),
        ("subset", vec![bag(&[one, same]), bag(&[other, same])], yes()),
        ("subset", vec![bag(&[one, other]), bag(&[same])], no()),
        ("subset", vec![bag(&[]), bag(&[one])], yes()),
        ("set-equals", vec![bag(&[one, other, one]), bag(&[other, same])], yes()),
        ("set-equals", vec![bag(&[one]), bag(&[one, other])], no()),
        ("set-equals", vec![bag(&[one, other]), bag(&[one])], no()),
        ("one-and-only", vec![bag(&[one])], single(one)),
        ("one-and-only", vec![bag(&[one, other])], "error".into()),
        ("one-and-only", vec![bag(&[])], "error".into()),
        ("bag-size", vec![bag(&[one, same, other])], "integer 3".into()),
        ("bag-size", vec![bag(&[])], "integer 0".into()),
        ("bag", vec![single(one), single(other), single(one)], bag(&[one, one, other])),
        ("bag", vec![], bag(&[])),
    ]
}

#[test]
fn every_type_has_its_equality_its_bags_and_its_sets() {
    let mut asked = BTreeSet::new();
    let mut wrong = Vec::new();
    for (version, kind, [one, same, other]) in ALIKE {
        let bags_alone = matches!(kind, "ipAddress" | "dnsName");
        for (function, arguments, answer) in alike(one, same, other) {
            if bags_alone && !matches!(function, "one-and-only" | "bag-size" | "bag") {
                continue;
            }
            let name = format!("{version}:{kind}-{function}");
            let arguments: Vec<String> = arguments.iter().map(|text| text.replace("TYPE", kind)).collect();
            let answer = answer.replace("TYPE", kind);
            // Which of two forms of one value a set keeps is left open.
            let form = |found: Answer| {
                let forms = (expected(&format!("{kind} {one}")), expected(&format!("{kind} {same}")));
                found.map(|values| {
                    sorted(
                        values
                            .into_iter()
                            .map(|one| if one == forms.1[0] { forms.0[0].clone() } else { one })
                            .collect(),
                    )
                })
            };
            let found = form(ask(&name, &arguments.iter().map(String::as_str).collect::<Vec<_>>()));
            let right = if answer == "error" { found.is_err() } else { found == Ok(expected(&answer)) };
            if !right {
                wrong.push(format!("{name} {arguments:?}: expected {answer}, found {found:?}"));
            }
            asked.insert(uri(&name));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // With the table, no function of core spec 10.2.8 is left out, but for
    // the one that is not supported and those that need content (`paths.rs`).
    let mut answers: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (name, _, answer) in rows() {
        answers.entry(uri(name)).or_default().insert(answer);
    }
    let elsewhere = [":access-permitted", ":xpath-node-count", ":xpath-node-equal", ":xpath-node-match"];
    for function in FUNCTIONS.lines().filter(|line| line.starts_with("urn:")) {
        let known = asked.contains(function) || answers.contains_key(function);
        assert_eq!(known, !elsewhere.iter().any(|name| function.ends_with(name)), "{function}");
    }
    // One that is only ever true, or only ever false, says little.
    for (function, answers) in answers {
        let (yes, no) = (answers.contains("true"), answers.contains("false"));
        assert_eq!(yes, no, "{function} has one of the two answers alone");
    }
}

/// XML Schema part 2, 3.2.9 and appendix D: a date is of the calendar.
#[test]
fn a_month_has_its_days_and_no_more() {
    let days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = |year: u32| year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    for year in [1900, 2000, 2024, 2026] {
        for (month, days) in (1..).zip(days) {
            let days = days + u32::from(month == 2 && leap(year));
            for (day, there) in [(0, false), (1, true), (days, true), (days + 1, false)] {
                let date = format!("{year}-{month:02}-{day:02}");
                assert_eq!(Value::parse(DataType::Date, &date).is_ok(), there, "{date}");
                let time = format!("{date}T00:00:00Z");
                assert_eq!(Value::parse(DataType::DateTime, &time).is_ok(), there, "{time}");
            }
        }
    }
}

/// The escapes of XML Schema part 2, appendix F, productions 24 and 37, and
/// `\$` of XPath functions 7.6.1. `\p` needs a category, and a digit after a
/// backslash refers to a group that is not there.
#[test]
fn a_pattern_has_the_escapes_of_xml_schema_alone() {
    let escaped = |character: char| match character {
        '&' => "&amp;".to_owned(),
        '<' => "&lt;".to_owned(),
        other => other.to_string(),
    };
    for character in (' '..='~').filter(|character| !matches!(character, 'p' | 'P')) {
        let known = r"nrt\|.?*+(){}-[]^$sSiIcCdDwW".contains(character);
        for pattern in [format!(r"\{}", escaped(character)), format!(r"[\{}]", escaped(character))] {
            let condition = apply(
                &uri("1.0:string-regexp-match"),
                &[&argument(&format!("string '{pattern}'")), &argument("string a")],
            );
            let loads = load(&policy("p", "deny-overrides", &rule("Permit", &condition))).is_ok();
            assert_eq!(loads, known, "{pattern}");
        }
    }
}
