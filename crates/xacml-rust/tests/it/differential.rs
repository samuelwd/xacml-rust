//! Compares every combination of the engine's indexes and parsers with evaluation
//! without an index.
//!
//! The test generates small policies and requests from a few names and values, so
//! that they often match, and also cause errors. Each policy is loaded without an
//! index over its children, with an index wherever possible, and with the default
//! setting. Each of these is combined with bags that are only searched from start
//! to end, and with bags that use an index. Each request is built in Rust. If it has
//! categories, it's also parsed as usual, where the general parser is only used if
//! the fast one can't parse it, by the general parser alone, and with the feature
//! `json` from JSON.
//!
//! Every combination must give the same answer as the plainest one, including every
//! status message. Only the number of steps can differ, and only between ways to
//! load the policy. The generated cases are the same in every run, and a failure
//! prints the case.
//!
//! `XACML_DIFFERENTIAL=<count>` sets the number of policies, and
//! `XACML_DIFFERENTIAL_FROM=<number>` the first case.

mod index;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use xacml_rust::{
    Arguments, Attribute, AttributeProvider, Attributes, BrokenReferences, Content, CustomDataType, CustomFunction,
    DataType, ExpressionType, ExpressionValue, FunctionError, InvalidValue, Limits, LookupError, MissingAttribute, Pdp,
    Request, Value,
};

use crate::support::{V1, apply, policy, set, string, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
/// The last is a custom type of this test.
const TYPES: [&str; 6] = ["string", "integer", "boolean", "anyURI", "double", "nick"];
const FLAKY: &str = "urn:example:function:flaky";
const ANY_NICK: &str = "urn:example:function:any-nick";
const TO_NICKS: &str = "urn:example:function:to-nicks";

/// A name compared without regard to ASCII case. The text `1` isn't a valid name.
#[derive(Clone)]
struct Nick(String);

impl PartialEq for Nick {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl fmt::Display for Nick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl CustomDataType for Nick {
    const IDENTIFIER: &'static str = "urn:example:data-type:nick";
    const FUNCTION_PREFIX: &'static str = "urn:example:function:nick";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        if text == "1" { Err("a number".into()) } else { Ok(Nick(text.into())) }
    }
}

type Body = fn(&Arguments<'_>) -> Result<ExpressionValue, FunctionError>;

/// The number of calls to the test's own functions that failed.
static FAILED: AtomicUsize = AtomicUsize::new(0);

/// One of the test's own functions, each of which fails for some arguments.
struct Own(&'static str, Vec<ExpressionType>, ExpressionType, Body);

impl CustomFunction for Own {
    fn identifier(&self) -> &str {
        self.0
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        self.1.clone()
    }

    fn result(&self) -> ExpressionType {
        self.2
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        let result = (self.3)(arguments);
        FAILED.fetch_add(usize::from(result.is_err()), Ordering::Relaxed);
        result
    }
}

fn own_functions() -> [Own; 3] {
    let (string, nick) = (DataType::String, DataType::of::<Nick>());
    [
        Own(FLAKY, vec![string.into(); 2], DataType::Boolean.into(), |arguments| {
            let (one, other) = (arguments.string(0)?, arguments.string(1)?);
            if ["", "a", "c", "ab"].contains(&other) {
                Err("it is not taken".into())
            } else {
                Ok((one <= other).into())
            }
        }),
        Own(ANY_NICK, vec![ExpressionType::Bag(nick)], DataType::Boolean.into(), |arguments| {
            let bag = arguments.bag(0)?;
            let first = bag.first().ok_or("no nicks")?;
            Ok((*first == Value::custom(Nick("A".into()))).into())
        }),
        Own(TO_NICKS, vec![ExpressionType::Bag(string)], ExpressionType::Bag(nick), |arguments| {
            let nick = |value: &Value| if value.to_string().len() == 1 { None } else { Some(Nick(value.to_string())) };
            let nicks: Option<Vec<Value>> =
                arguments.bag(0)?.iter().map(|value| nick(value).map(Value::custom)).collect();
            Ok(nicks.ok_or("one letter has no nick")?.into())
        }),
    ]
}

fn data_type(kind: &str) -> DataType {
    match kind {
        "nick" => DataType::of::<Nick>(),
        _ => DataType::from_uri(&format!("http://www.w3.org/2001/XMLSchema#{kind}")).unwrap(),
    }
}

fn literal(kind: &str, text: &str) -> String {
    format!(r#"<AttributeValue DataType="{}">{text}</AttributeValue>"#, data_type(kind).uri())
}

/// Returns the identifier of a function that every type has.
fn of(kind: &str, name: &str) -> String {
    match kind {
        "nick" => format!("{}-{name}", Nick::FUNCTION_PREFIX),
        _ => format!("{V1}{kind}-{name}"),
    }
}

/// Returns a condition that uses one of the test's own functions.
fn own_condition(random: &mut Random) -> String {
    let text = literal("string", text_of(random, "string"));
    match random.below(4) {
        0 => {
            let single = apply("string-one-and-only", &[&designator(random, "string")]);
            apply(FLAKY, &[&text, &single])
        }
        1 => {
            let flaky = format!(r#"<Function FunctionId="{FLAKY}"/>"#);
            let any = random.of(&["any-of", "all-of"]);
            apply(&format!("{V3}{any}"), &[&flaky, &text, &designator(random, "string")])
        }
        2 => apply(ANY_NICK, &[&bag_of(random, "nick")]),
        _ => apply(ANY_NICK, &[&apply(TO_NICKS, &[&bag_of(random, "string")])]),
    }
}

/// The SplitMix64 generator, which is small and gives the same numbers on every
/// platform.
pub struct Random {
    pub state: u64,
    /// Whether this case is of the simple kind in which an index can skip most
    /// children: with equalities, few errors, and algorithms that have a default
    /// decision.
    pub tidy: bool,
}

impl Random {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    pub fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    /// Returns true with this probability, in percent.
    pub fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn of<'a>(&mut self, choices: &[&'a str]) -> &'a str {
        choices[self.below(choices.len())]
    }

    /// Like `chance`, for something unusual. The probability is lower in a tidy
    /// case.
    fn odd(&mut self, percent: usize) -> bool {
        let percent = if self.tidy { percent.div_ceil(5) } else { percent };
        self.chance(percent)
    }

    fn some(&mut self, most: usize, mut make: impl FnMut(&mut Self) -> String) -> String {
        (0..self.below(most + 1)).map(|_| make(self)).collect()
    }
}

/// Returns one of a few texts, so that a policy and a request often have the same
/// one.
fn text_of(random: &mut Random, kind: &str) -> &'static str {
    match kind {
        // The last two are too long to be stored inline, and have the same start
        // and end. The two before them are the same text in two Unicode forms,
        // which a policy must treat as equal.
        "string" => random.of(&[
            "a",
            "b",
            "c",
            "d",
            "ab",
            "",
            "\u{e9}",
            "e\u{301}",
            "a-long-text-of-no-1-to-share",
            "a-long-text-of-no-2-to-share",
        ]),
        "integer" => random.of(&["0", "1", "2", "-1", "0", "1", "2", "99999999999999999999", "-99999999999999999999"]),
        "boolean" => random.of(&["true", "false"]),
        "anyURI" => random.of(&["u:a", "u:b", "u:c", "u:\u{e9}", "u:e\u{301}"]),
        "nick" => random.of(&["a", "A", "b", "c", " a"]),
        _ => random.of(&["0", "-0", "1.5", "NaN"]),
    }
}

/// Returns a designator. `MustBePresent` is true for about one in six, and for
/// fewer in a tidy case.
fn designator(random: &mut Random, kind: &str) -> String {
    let (category, id) = (random.of(&["c1", "c2"]), random.of(&["x", "x", "y", "z"]));
    let issuer = if random.chance(15) { r#"Issuer="i""# } else { "" };
    let must = random.odd(16);
    format!(
        r#"<AttributeDesignator Category="{category}" AttributeId="{id}" {issuer} DataType="{}" MustBePresent="{must}"/>"#,
        data_type(kind).uri()
    )
}

fn selector(random: &mut Random, kind: &str) -> String {
    let (category, path) = (random.of(&["c1", "c2"]), random.of(&["//v", "//w", "/r/v[1]"]));
    let must = random.chance(20);
    format!(
        r#"<AttributeSelector Category="{category}" Path="{path}" DataType="{}" MustBePresent="{must}"/>"#,
        data_type(kind).uri()
    )
}

fn one_match(random: &mut Random) -> String {
    let kind = random.of(&["string", "string", "string", "integer", "boolean", "anyURI", "double", "nick"]);
    let function = match kind {
        _ if !random.odd(20) => of(kind, "equal"),
        "string" => match random.below(4) {
            3 => FLAKY.to_owned(),
            0 => format!("{V3}string-starts-with"),
            1 => format!("{V3}string-equal-ignore-case"),
            _ => format!("{V1}string-regexp-match"),
        },
        "integer" => format!("{V1}integer-greater-than"),
        _ => of(kind, "equal"),
    };
    let value = literal(kind, text_of(random, kind));
    let source = if random.odd(10) { selector(random, kind) } else { designator(random, kind) };
    format!(r#"<Match MatchId="{function}">{value}{source}</Match>"#)
}

fn target(random: &mut Random, empty: usize) -> String {
    if random.chance(empty) {
        return "<Target/>".into();
    }
    let any_ofs: String = (0..1 + random.below(2))
        .map(|_| {
            let all_ofs: String = (0..1 + random.below(3))
                .map(|_| {
                    let matches: String = (0..1 + random.below(2)).map(|_| one_match(random)).collect();
                    format!("<AllOf>{matches}</AllOf>")
                })
                .collect();
            format!("<AnyOf>{all_ofs}</AnyOf>")
        })
        .collect();
    format!("<Target>{any_ofs}</Target>")
}

fn condition(random: &mut Random, depth: usize) -> String {
    if random.odd(25) {
        return own_condition(random);
    }
    // An index doesn't support doubles.
    let kind = random.of(if random.tidy { &TYPES[..4] } else { &TYPES });
    let value = literal(kind, text_of(random, kind));
    let single = |random: &mut Random| {
        let bag = if random.odd(10) { selector(random, kind) } else { designator(random, kind) };
        apply(&of(kind, "one-and-only"), &[&bag])
    };
    let kinds = if random.tidy {
        5
    } else if depth == 0 {
        9
    } else {
        16
    };
    match random.below(kinds) {
        0..4 => {
            let bag = if random.odd(10) { selector(random, kind) } else { designator(random, kind) };
            apply(&of(kind, "is-in"), &[&value, &bag])
        }
        4 | 5 => {
            let single = single(random);
            let arguments = if random.chance(50) { [&*value, &single] } else { [&*single, &value] };
            apply(&of(kind, "equal"), &arguments)
        }
        6 => {
            let (first, second) = (single(random), single(random));
            apply(&of(kind, "equal"), &[&first, &second])
        }
        7 => typed("boolean", random.of(&["true", "false"])),
        8 => format!(r#"<VariableReference VariableId="{}"/>"#, random.of(&["v0", "v1"])),
        9..12 => {
            let arguments: Vec<String> = (0..random.below(4)).map(|_| condition(random, depth - 1)).collect();
            let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
            apply(random.of(&["and", "or"]), &arguments)
        }
        12 => apply("not", &[&condition(random, depth - 1)]),
        13 | 14 => {
            let (first, second) = (bag_of(random, kind), bag_of(random, kind));
            let compare = random.of(&["subset", "set-equals", "at-least-one-member-of"]);
            apply(&of(kind, compare), &[&first, &second])
        }
        _ => {
            let equal = format!(r#"<Function FunctionId="{}"/>"#, of(kind, "equal"));
            let bag = designator(random, kind);
            apply(&format!("{V3}any-of"), &[&equal, &value, &bag])
        }
    }
}

/// Returns an expression for a bag: an attribute of the request, a list of
/// literals, or a combination of two attributes.
fn bag_of(random: &mut Random, kind: &str) -> String {
    match random.below(6) {
        0..3 => designator(random, kind),
        3 => {
            let texts: Vec<String> = (0..random.below(4)).map(|_| literal(kind, text_of(random, kind))).collect();
            apply(&of(kind, "bag"), &texts.iter().map(String::as_str).collect::<Vec<_>>())
        }
        _ => {
            let (first, second) = (designator(random, kind), designator(random, kind));
            apply(&of(kind, random.of(&["union", "intersection"])), &[&first, &second])
        }
    }
}

/// Returns an obligation, advice, both, or neither. Each occurs with a probability
/// of `percent` percent. Their value is a literal, or an attribute that can be
/// missing.
fn duties(random: &mut Random, percent: usize) -> String {
    let mut out = String::new();
    for (element, id, on) in [("Obligation", "ObligationId", "FulfillOn"), ("Advice", "AdviceId", "AppliesTo")] {
        if !random.chance(percent) {
            continue;
        }
        let effect = random.of(&["Permit", "Deny"]);
        let value = if random.chance(50) { designator(random, "string") } else { string(text_of(random, "string")) };
        let number = random.below(1000);
        out += &format!(
            r#"<{element}Expressions><{element}Expression {id}="{number}" {on}="{effect}"><AttributeAssignmentExpression AttributeId="a">{value}</AttributeAssignmentExpression></{element}Expression></{element}Expressions>"#
        );
    }
    out
}

/// Returns a rule whose target fails for some values, and whose condition an index
/// can look up. The index must not skip the rule because of its condition, since a
/// rule whose target is "Indeterminate" is "Indeterminate" itself (core spec 7.11,
/// table 4).
fn failing_rule(random: &mut Random, number: usize) -> String {
    let effect = random.of(&["Permit", "Deny"]);
    let (value, source) = (literal("string", text_of(random, "string")), designator(random, "string"));
    let kind = random.of(&TYPES[..4]);
    let condition = apply(&of(kind, "is-in"), &[&literal(kind, text_of(random, kind)), &designator(random, kind)]);
    format!(
        r#"<Rule RuleId="r{number}" Effect="{effect}"><Target><AnyOf><AllOf><Match MatchId="{FLAKY}">{value}{source}</Match></AllOf></AnyOf></Target><Condition>{condition}</Condition></Rule>"#
    )
}

fn rule(random: &mut Random, number: usize) -> String {
    if random.chance(15) {
        return failing_rule(random, number);
    }
    let effect = random.of(&["Permit", "Deny"]);
    let target = target(random, 40);
    let condition = match random.chance(if random.tidy { 97 } else { 60 }) {
        true => format!("<Condition>{}</Condition>", condition(random, 2)),
        false => String::new(),
    };
    let duties = duties(random, 15);
    format!(r#"<Rule RuleId="r{number}" Effect="{effect}">{target}{condition}{duties}</Rule>"#)
}

/// Returns the number of children: usually few, and sometimes enough for the
/// default setting to build an index.
fn how_many(random: &mut Random) -> usize {
    if random.chance(15) { 8 + random.below(16) } else { random.below(6) }
}

/// Inserts the target, and replaces the version of the algorithm's identifier.
fn finish(xml: String, kind: &str, target: &str, algorithm: (&str, &str)) -> String {
    let (version, name) = algorithm;
    let wanted = format!("urn:oasis:names:tc:xacml:{version}:{kind}-combining-algorithm:{name}");
    let defaults = if kind == "rule" { "PolicyDefaults" } else { "PolicySetDefaults" };
    let version_1 = "<XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion>";
    xml.replacen("<Target/>", &format!("<{defaults}>{version_1}</{defaults}>{target}"), 1).replacen(
        &format!("urn:oasis:names:tc:xacml:3.0:{kind}-combining-algorithm:{name}"),
        &wanted,
        1,
    )
}

const ALGORITHMS: [(&str, &str); 10] = [
    ("3.0", "deny-overrides"),
    ("3.0", "permit-overrides"),
    ("3.0", "ordered-deny-overrides"),
    ("3.0", "ordered-permit-overrides"),
    ("3.0", "deny-unless-permit"),
    ("3.0", "permit-unless-deny"),
    ("1.0", "first-applicable"),
    ("1.0", "deny-overrides"),
    ("1.1", "ordered-permit-overrides"),
    ("1.0", "only-one-applicable"),
];

fn one_policy(random: &mut Random, name: &str) -> String {
    let algorithm = ALGORITHMS[if random.tidy && random.chance(70) { 4 + random.below(2) } else { random.below(9) }];
    let empty = if random.tidy { 70 } else { 50 };
    let target = target(random, empty);
    // If one of two references to the same policy is skipped by mistake, only the
    // obligations and advice show it. This policy therefore has them more often.
    let percent = if name == "shared" {
        80
    } else if random.tidy {
        25
    } else {
        10
    };
    let variables: String = ["v0", "v1"]
        .map(|id| {
            let mut condition = condition(random, 1);
            // `v1` can refer to `v0`, but not the reverse.
            condition = condition.replace(r#"VariableId="v1""#, r#"VariableId="v0""#);
            if id == "v0" {
                condition = condition.replace(r#"<VariableReference VariableId="v0"/>"#, &typed("boolean", "true"));
            }
            format!(r#"<VariableDefinition VariableId="{id}">{condition}</VariableDefinition>"#)
        })
        .concat();
    let rules: String = (0..how_many(random)).map(|number| rule(random, number)).collect();
    let xml = policy(name, algorithm.1, &(variables + &rules + &duties(random, percent)));
    finish(xml, "rule", &target, algorithm)
}

fn one_set(random: &mut Random, name: &str, depth: usize) -> String {
    let algorithm = ALGORITHMS[random.below(10)];
    let target = target(random, 60);
    let children: String = (0..how_many(random))
        .map(|index| {
            let name = format!("{name}-{index}");
            match random.below(13) {
                0 | 12 => "<PolicyIdReference>shared</PolicyIdReference>".repeat(1 + random.below(3)),
                1 if random.chance(30) => "<PolicyIdReference>nowhere</PolicyIdReference>".into(),
                2..5 if depth > 0 => one_set(random, &name, depth - 1),
                _ => one_policy(random, &name),
            }
        })
        .collect();
    let xml = set(name, algorithm.1, &(children + &duties(random, 10)));
    finish(xml, "policy", &target, algorithm)
}

fn attribute(random: &mut Random) -> Attribute {
    let kind = random.of(&TYPES);
    let data = data_type(kind);
    // An attribute usually has few values. Sometimes it has many, like the groups
    // of a person.
    let count = if random.chance(12) { 40 } else { 1 + random.below(2) * random.below(4) };
    let mut values: Vec<Value> = (0..count).map(|_| Value::parse(data, text_of(random, kind)).unwrap()).collect();
    if kind == "string" && count == 40 {
        values.truncate(1);
        values.extend((1..60).map(|index| Value::string(&format!("other-{index}"))));
    }
    let mut attribute = Attribute::new(random.of(&["x", "x", "y", "z"]), values).unwrap();
    attribute.issuer = random.of(&["", "", "i", "j"]).chars().next().map(|issuer| issuer.to_string().into());
    attribute.include_in_result = random.chance(10);
    attribute
}

/// Returns the request as an XML document.
fn written(request: &Request, contents: &[Option<String>]) -> String {
    let escape = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
    let groups = request.groups.iter().zip(contents).map(|(group, content)| {
        let content = content.as_ref().map(|inside| format!(r#"<Content><r xmlns="">{inside}</r></Content>"#));
        let attributes = group.attributes.iter().map(|one| {
            let issuer = one.issuer.as_ref().map(|issuer| format!(r#" Issuer="{}""#, escape(issuer)));
            let value = |value: &Value| {
                format!(
                    r#"<AttributeValue DataType="{}">{}</AttributeValue>"#,
                    value.data_type().uri(),
                    escape(&value.to_string())
                )
            };
            format!(
                r#"<Attribute AttributeId="{}" IncludeInResult="{}"{}>{}</Attribute>"#,
                escape(&one.id),
                one.include_in_result,
                issuer.unwrap_or_default(),
                one.values().iter().map(value).collect::<String>()
            )
        });
        let attributes: String = attributes.collect();
        format!(r#"<Attributes Category="{}">{}{attributes}</Attributes>"#, group.category, content.unwrap_or_default())
    });
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="{}" CombinedDecision="false">{}</Request>"#,
        request.return_policy_ids,
        groups.collect::<String>()
    )
}

/// Returns the content for a request built in Rust. Content can only be parsed as
/// part of a request.
fn content_of(inside: &str) -> Arc<Content> {
    let xml = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="c"><Content><r xmlns="">{inside}</r></Content></Attributes></Request>"#
    );
    let request = Request::from_xml(&xml, &Limits::requests()).expect("the request is read");
    request.groups[0].content.clone().expect("the content")
}

/// Returns the same request in each form: built in Rust, parsed as usual (by the fast
/// parser if it can), parsed by the general parser, and with the feature `json`
/// parsed from JSON. A request without categories can't be written as a document, so
/// it's only built.
fn one_request(random: &mut Random, pdp: &Pdp) -> Vec<(&'static str, Request)> {
    let (mut request, mut contents) = (Request::new(), Vec::new());
    request.return_policy_ids = random.chance(30);
    for category in ["c1", "c2", "c1"] {
        // If the same category occurs twice, the request is for two decisions.
        if random.chance(if request.groups.len() == 2 { 10 } else { 85 }) {
            let mut group = Attributes::new(category);
            group.attributes = (0..random.below(6)).map(|_| attribute(random)).collect();
            let content = random.chance(25).then(|| {
                let content = random.some(3, |random| {
                    format!("<{0}>{1}</{0}>", random.of(&["v", "w"]), random.of(&["a", "b", "1", "true"]))
                });
                group.content = Some(content_of(&content));
                content
            });
            contents.push(content);
            request.groups.push(group);
        }
    }
    if request.groups.is_empty() {
        return vec![("built", request)];
    }
    let xml = written(&request, &contents);
    let read = pdp.request_from_xml(&xml).expect("the request is read");
    let whole = pdp.request_from_xml_whole(&xml).expect("the request is read");
    vec![
        ("built", request),
        ("read quickly", read),
        ("read whole", whole),
        #[cfg(feature = "json")]
        ("read from JSON", in_json(&xml, pdp)),
    ]
}

/// Returns the request parsed from JSON. The length of the XML selects one of the
/// many ways to write the JSON. A request with a double that the JSON Profile
/// doesn't support (3.3.4) is refused, and then the request parsed from XML is
/// returned instead.
#[cfg(feature = "json")]
fn in_json(xml: &str, pdp: &Pdp) -> Request {
    let json = pdp.compare_with_json(xml, xml.len() as u64).unwrap_or_else(|error| panic!("{error}"));
    let json = json.expect("the request can be written in JSON");
    pdp.request_from_json(&json).unwrap_or_else(|_| pdp.request_from_xml(xml).expect("the request is read"))
}

type Known = BTreeMap<(String, String, Option<String>, &'static str), Result<Vec<Value>, LookupError>>;

/// A provider that has some of the attributes, fails for some, and returns values
/// of the wrong type for some. It records what it was asked for.
#[derive(Clone, Default)]
struct Provider {
    known: Known,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Provider {
    fn new(random: &mut Random) -> Self {
        let mut known = Known::new();
        for category in ["c1", "c2"] {
            for id in ["x", "y", "z"] {
                for issuer in [None, Some("i".to_owned())] {
                    for kind in TYPES {
                        let answer = match random.below(10) {
                            0..5 => continue,
                            5..8 => Ok(attribute_of(random, kind)),
                            8 => Err("no answer".into()),
                            _ => Ok(attribute_of(random, random_other(kind))),
                        };
                        known.insert((category.into(), id.into(), issuer.clone(), kind), answer);
                    }
                }
            }
        }
        Provider { known, asked: Arc::default() }
    }
}

fn random_other(kind: &str) -> &'static str {
    if kind == "string" { "integer" } else { "string" }
}

fn attribute_of(random: &mut Random, kind: &str) -> Vec<Value> {
    let data = data_type(kind);
    (0..1 + random.below(3)).map(|_| Value::parse(data, text_of(random, kind)).unwrap()).collect()
}

impl AttributeProvider for Provider {
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        self.asked.lock().unwrap().push(format!("{wanted:?}"));
        let kind = TYPES.into_iter().find(|kind| wanted.data_type == data_type(kind));
        let issuer = wanted.issuer.as_deref().map(str::to_owned);
        let name = (wanted.category.to_string(), wanted.id.to_string(), issuer, kind.unwrap());
        self.known.get(&name).cloned().unwrap_or_else(|| Ok(Vec::new()))
    }
}

/// Returns every part of an answer except the steps, and separately the total
/// number of steps. Returns `None` if the budget was exceeded.
fn answer(pdp: &Pdp, request: &Request) -> Option<(String, u64)> {
    let mut response = pdp.respond(request).ok()?;
    let steps = response.results.iter().map(|result| result.steps).sum();
    response.results.iter_mut().for_each(|result| result.steps = 0);
    Some((format!("{:#?}", response.results), steps))
}

/// Returns the number in an environment variable, or `otherwise` if it isn't set.
pub fn number(name: &str, otherwise: u64) -> u64 {
    std::env::var(name).map_or(otherwise, |text| text.parse().expect("a number"))
}

#[test]
fn no_quick_way_changes_an_answer() {
    let (from, count) = (number("XACML_DIFFERENTIAL_FROM", 0), number("XACML_DIFFERENTIAL", 1500));
    let mut seen = Seen::new();
    std::thread::scope(|scope| {
        let parts: Vec<_> = (0..THREADS)
            .map(|at| scope.spawn(move || compare((from + at..from + count).step_by(THREADS as usize))))
            .collect();
        for part in parts {
            let found = part.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            found.into_iter().for_each(|(what, times)| *seen.entry(what).or_default() += times);
        }
    });
    let failed = FAILED.load(Ordering::Relaxed) as u64;
    println!("{seen:?}, and {failed} calls failed");
    // Checks that the generated cases cover every kind of result often enough.
    if count >= 1000 {
        for part in [
            "Permit",
            "Deny",
            "NotApplicable",
            "Indeterminate",
            "fewer steps",
            "stopped",
            "missing",
            "duties",
            "policies",
            "own function",
            "own function failed",
        ] {
            let times = seen.get(part).copied().unwrap_or(0) as u64;
            // A status only has the first of several errors, so failures of the
            // test's own functions are seen less often.
            let least = if part == "own function failed" { count / 50 } else { count * 6 / 25 };
            assert!(times > least, "only {times} times {part}: {seen:?}");
        }
        assert!(failed > count, "only {failed} calls failed");
    }
}

const THREADS: u64 = 8;

/// The number of times that each kind of result occurred.
type Seen = BTreeMap<&'static str, usize>;

fn compare(cases: impl Iterator<Item = u64>) -> Seen {
    let mut seen = Seen::new();
    for case in cases {
        // Each case has its own seed, so that it can be run alone.
        let mut random = Random { state: case.wrapping_mul(0x5851_f42d_4c95_7f2d), tidy: case % 2 == 0 };
        let root = if random.chance(30) { one_policy(&mut random, "p") } else { one_set(&mut random, "s", 2) };
        let shared = one_policy(&mut random, "shared");
        let provider = random.chance(40).then(|| Provider::new(&mut random));
        let build = |(index_from, plain_bags): (Option<usize>, bool), budget: u64| {
            let mut builder = Pdp::builder()
                .root(&*root)
                .reference(&*shared)
                .broken_references(BrokenReferences::Indeterminate)
                .data_type::<Nick>()
                .plain_bags(plain_bags)
                .budget(budget);
            if let Some(children) = index_from {
                builder = builder.index_from(children);
            }
            if let Some(provider) = &provider {
                builder = builder.attribute_provider(provider.clone());
            }
            for function in own_functions() {
                builder = builder.function(function);
            }
            builder.build().unwrap_or_else(|error| panic!("case {case}: {error}\n{root}"))
        };
        let asked = || provider.as_ref().map(|one| std::mem::take(&mut *one.asked.lock().unwrap())).unwrap_or_default();
        let plain = build((Some(usize::MAX), true), 10_000_000);
        let little = 20 + random.next() % 200;
        let ways = [
            (Some(usize::MAX), true),
            (Some(usize::MAX), false),
            (Some(1), true),
            (Some(1), false),
            (None, true),
            (None, false),
        ]
        .map(|way| (way, build(way, 10_000_000), build(way, little)));
        for _ in 0..6 {
            let requests = one_request(&mut random, &plain);
            let (expected, plain_steps) = answer(&plain, &requests[0].1).expect("within the budget");
            let plain_asked = asked();
            for ((index_from, plain_bags), pdp, short) in &ways {
                let mut taken = Vec::new();
                for (form, request) in &requests {
                    let what = || {
                        let known = provider.as_ref().map(|one| &one.known);
                        let way = format!("indexed from {index_from:?}, plain bags {plain_bags}, {form}");
                        format!("case {case}, {way}\n{root}\n{shared}\n{request:#?}\n{known:#?}")
                    };
                    let (found, steps) = answer(pdp, request).expect("within the budget");
                    assert!(found == expected, "{}\nfound: {found}\nplain: {expected}", what());
                    // The provider must not be asked for anything that the plain
                    // evaluation doesn't ask for.
                    let new = asked().into_iter().find(|one| !plain_asked.contains(one));
                    assert!(new.is_none(), "{}\nasked for {new:?}", what());
                    let stopped = answer(short, request).map(|(found, _)| found);
                    assert!(
                        stopped.as_ref().is_none_or(|found| *found == expected),
                        "{}\nwith {little} steps: {stopped:?}\nplain: {expected}",
                        what()
                    );
                    asked();
                    // The number of steps, and so the place where the budget ends
                    // an evaluation, must not depend on how the request was parsed
                    // or on the bag indexes that an earlier evaluation kept.
                    taken.push((steps, stopped.is_none()));
                    assert!(taken[0] == (steps, stopped.is_none()), "{}\nsteps: {taken:?}", what());
                }
                *seen.entry("stopped").or_default() += usize::from(taken[0].1);
                *seen.entry("fewer steps").or_default() += usize::from(taken[0].0 < plain_steps);
            }
            for decision in ["Permit", "Deny", "NotApplicable", "Indeterminate"] {
                *seen.entry(decision).or_default() += expected.matches(&format!("decision: {decision},")).count();
            }
            let own = root.contains("urn:example:function:") || shared.contains("urn:example:function:");
            *seen.entry("own function").or_default() += usize::from(own);
            for (part, text) in [
                ("missing", "code: MissingAttribute"),
                ("duties", "Duty {"),
                ("policies", "PolicyName {"),
                ("own function failed", "the function urn:example:function:"),
            ] {
                *seen.entry(part).or_default() += usize::from(expected.contains(text));
            }
        }
    }
    seen
}
