//! Tests that time and memory stay in proportion to the bytes of the documents and
//! the number of counted steps. Without the limits and counts, each shape here took
//! gigabytes of memory or minutes.
//!
//! Each shape runs in its own process, so that its memory can be measured and
//! limited. This needs Linux.
#![cfg(target_os = "linux")]

use std::process::Command;

use xacml_rust::{BudgetExceeded, InvalidValue, Limits, Pdp, Request, Response, category};

use crate::support::{STRING, V1, apply, policy, rule, set, string, subject, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
const XPATH: &str = "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression";
const X500: &str = "urn:oasis:names:tc:xacml:1.0:data-type:x500Name";
const DEFAULTS: &str =
    "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults>";

/// The policies of a shape, with the root first, and its request.
struct Shape {
    policies: Vec<String>,
    request: String,
}

/// Returns a request about a subject with this content and these attributes. `root`
/// is added to the `<Request>` tag.
fn about(root: &str, content: &str, attributes: &str) -> String {
    let subject = category::SUBJECT;
    let content = if content.is_empty() { String::new() } else { format!("<Content>{content}</Content>") };
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"{root}><Attributes Category="{subject}">{content}{attributes}</Attributes></Request>"#
    )
}

fn attribute(id: &str, values: &str) -> String {
    format!(r#"<Attribute AttributeId="{id}" IncludeInResult="false">{values}</Attribute>"#)
}

fn path(path: &str) -> String {
    format!(r#"<AttributeValue DataType="{XPATH}" XPathCategory="{}">{path}</AttributeValue>"#, category::SUBJECT)
}

fn each_node(selected: &str) -> String {
    attribute("urn:oasis:names:tc:xacml:3.0:profile:multiple:content-selector", &path(selected))
}

fn permits() -> Vec<String> {
    vec![policy("p", "deny-overrides", &rule("Permit", ""))]
}

fn denies(condition: &str) -> Vec<String> {
    vec![policy("p", "deny-overrides", &rule("Deny", condition)).replacen(
        "<Target/>",
        &(DEFAULTS.to_owned() + "<Target/>"),
        1,
    )]
}

const ONE: &str = "1999/REC-xpath-19991116";
const TWO: &str = "2007/REC-xpath20-20070123";

/// Returns a policy that denies if the path selects anything in the subject's
/// content.
fn selects(version: &str, path: &str) -> Vec<String> {
    let mut policies = denies(&finds(path));
    policies[0] = policies[0].replace(ONE, version);
    policies
}

/// Returns a condition that is true if the path selects anything in the subject's
/// content.
fn finds(path: &str) -> String {
    let (subject, path) = (category::SUBJECT, path.replace('<', "&lt;"));
    let selector =
        format!(r#"<AttributeSelector Category="{subject}" Path="{path}" DataType="{STRING}" MustBePresent="false"/>"#);
    let size = apply("string-bag-size", &[&selector]);
    apply("integer-greater-than", &[&size, &typed("integer", "0")])
}

fn many(count: usize, each: impl Fn(usize) -> String) -> String {
    (0..count).map(each).collect()
}

/// Returns zeros and ones in a pseudorandom order, so that a pattern can't take a
/// shortcut.
fn bits(count: usize) -> String {
    let mut state = 88_172_645_463_325_252_u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if state & 1 == 0 { '0' } else { '1' }
    };
    (0..count).map(|_| next()).collect()
}

const SHAPES: [&str; 55] = [
    "a long namespace over many elements",
    "many namespaces over many elements",
    "many namespaces to look through",
    "many attributes on each element",
    "a long namespace in many paths",
    "a long text compared at each node",
    "many siblings to count",
    "many paths within paths",
    "many values in many decisions",
    "one value many times that many rules wait for",
    "a large pattern over a long text",
    "many patterns from the request",
    "a pattern of many parts from the request",
    "many large patterns in a policy",
    "one large pattern many times in a policy",
    "many variables evaluated many times",
    "many slots",
    "a long text converted many times",
    "a long text compared many times",
    "a long name compared many times",
    "many messages that quote",
    "a long fault referred to many times",
    "names chosen to collide",
    "a tag of many attributes that never ends",
    "such a tag in a policy",
    "many namespaces with long names on many attributes",
    "many namespaces with the longest names",
    "large classes in patterns from the request",
    "many patterns with large classes in a policy",
    "many documents with large indexes",
    "a long version that many ask for",
    "many versions that many ask for",
    "a long name compared at each node",
    "a text to escape in many results",
    "many groups in many decisions",
    "many groups of one category in many decisions",
    "one identifier in many categories",
    "one identifier in many long categories",
    "a long identifier in many decisions",
    "many bags that are kept",
    "many bags of names that are kept",
    "a request with names of many parts",
    "a request with names of as many parts as may be",
    "a request with paths of many steps",
    "a policy with names of many parts",
    "a policy with paths of many steps",
    "names of many parts made by a policy",
    "texts made of dates and kept",
    "a predicate that counts the nodes before each",
    "a long text made longer for each node",
    "the namespaces of every element as nodes",
    "a list of numbers that is kept",
    "many expressions of operators in a policy",
    "expressions of functions in a request",
    "a text that looks like declarations under many namespaces",
];

mod nothing;
use nothing::{NOTHING_SHAPES, Word, nothing_shape};
#[cfg(feature = "json")]
mod json;
#[cfg(feature = "json")]
use json::{JSON_SHAPES, json_shape};
#[cfg(not(feature = "json"))]
const JSON_SHAPES: [&str; 0] = [];

/// Returns the extra memory in bytes that a shape can use beyond the general rule,
/// because another limit applies to it.
fn more(name: &str) -> u64 {
    match name {
        // The limit for all patterns of a policy together.
        "many large patterns in a policy" | "many patterns with large classes in a policy" => 1 << 27,
        // The limit for all indexes together.
        "many documents with large indexes" => 100_000_000,
        // The buffer of the response, which grows as text is added.
        "a text to escape in many results" | "JSON: a text to escape in many results" => 1 << 25,
        _ => 0,
    }
}

fn shape(name: &str) -> Shape {
    let on_request = |request: String| Shape { policies: permits(), request };
    let team = subject("team", false);
    let one_team = apply("string-one-and-only", &[&team]);
    let regexp = format!(r#"<Function FunctionId="{V1}string-regexp-match"/>"#);
    match name {
        "a long namespace over many elements" => {
            let content = format!("<r xmlns=\"{}\">{}</r>", "u".repeat(1000), "<a/>".repeat(190_000));
            on_request(about("", &content, ""))
        }
        "many namespaces over many elements" => {
            let namespaces = many(5000, |index| format!(" xmlns:a{index}=\"b\""));
            on_request(about("", &format!("<r{namespaces}>{}</r>", "<a xmlns=\"q\"/>".repeat(20_000)), ""))
        }
        "many namespaces to look through" => {
            let namespaces = many(5000, |index| format!(" xmlns:a{index}=\"b\""));
            on_request(about("", &format!("<r{namespaces}>{}</r>", "<a4999:a/>".repeat(60_000)), ""))
        }
        "many attributes on each element" => {
            let attributes = many(20_000, |index| format!(" a{index}=\"\""));
            on_request(about("", &format!("<r><a{attributes}/><a{attributes}/></r>"), ""))
        }
        "a long namespace in many paths" => {
            let root = format!(" xmlns:z=\"{}\"", "u".repeat(1000));
            on_request(about(&root, "", &attribute("x", &path("z:b").repeat(20_000))))
        }
        "a long text compared at each node" => {
            let content = format!("<r xmlns=\"\"><b>{}</b><w>{}</w></r>", "t".repeat(300_000), "<a/>".repeat(40_000));
            on_request(about("", &content, &each_node("//*[//*[/r/b='x']]")))
        }
        "many siblings to count" => {
            let content = format!("<r xmlns=\"\">{}{}</r>", "<a/>".repeat(90_000), "<b/>".repeat(900));
            on_request(about("", &content, &each_node("/r/b")))
        }
        "many paths within paths" => {
            let content = format!("<r xmlns=\"\">{}</r>", "<a/>".repeat(3000));
            on_request(about("", &content, &each_node(&("//*".to_owned() + &"//*".repeat(1000)))))
        }
        "many values in many decisions" => {
            let content = format!("<r xmlns=\"\">{}</r>", "<b/>".repeat(1000));
            let values = attribute("y", &string("x").repeat(5000));
            on_request(about("", &content, &(each_node("/r/b") + &values)))
        }
        "one value many times that many rules wait for" => {
            let one = rule(
                "Deny",
                &apply(
                    "and",
                    &[
                        &apply("string-is-in", &[&string("a"), &team]),
                        &apply("string-is-in", &[&string("b"), &subject("other", false)]),
                    ],
                ),
            );
            let policies = vec![policy("p", "deny-overrides", &one.repeat(4000))];
            Shape { policies, request: about("", "", &attribute("team", &string("a").repeat(10_000))) }
        }
        "a large pattern over a long text" => Shape {
            policies: denies(&apply("any-of", &[&regexp, &string("[01]*1[01]{3000}[2-9]"), &team])),
            request: about("", "", &attribute("team", &string(&bits(300_000)))),
        },
        "many patterns from the request" => Shape {
            policies: denies(&apply(&format!("{V3}any-of-any"), &[&regexp, &subject("patterns", false), &team])),
            request: about(
                "",
                "",
                &(attribute("patterns", &many(2000, |index| string(&format!("a{index}"))))
                    + &attribute("team", &many(100, |index| string(&index.to_string())))),
            ),
        },
        "a pattern of many parts from the request" => Shape {
            policies: denies(&apply(&format!("{V3}any-of-any"), &[&regexp, &subject("patterns", false), &team])),
            request: about(
                "",
                "",
                &(attribute("patterns", &many(3000, |index| string(&format!(r"\w{{10}}x{index}"))))
                    + &attribute("team", &string("0"))),
            ),
        },
        "many large patterns in a policy" => Shape {
            policies: denies(&apply(
                "or",
                &[&many(3000, |index| apply("any-of", &[&regexp, &string(&format!(r"\w{{10}}{index}")), &team]))],
            )),
            request: about("", "", ""),
        },
        "one large pattern many times in a policy" => Shape {
            policies: denies(&apply("or", &[&apply("any-of", &[&regexp, &string(r"\w{10}"), &team]).repeat(3000)])),
            request: about("", "", ""),
        },
        "many variables evaluated many times" => {
            let variables = many(20_000, |index| {
                format!(r#"<VariableDefinition VariableId="{index}">{}</VariableDefinition>"#, string(""))
            });
            let mut policies =
                vec![policy("p", "deny-overrides", &(variables + &rule("Deny", &typed("boolean", "false"))))];
            let mut below = "<PolicyIdReference>p</PolicyIdReference>".repeat(2);
            for index in 0..14 {
                policies.push(set(&format!("s{index}"), "deny-overrides", &below));
                below = format!("<PolicySetIdReference>s{index}</PolicySetIdReference>").repeat(2);
            }
            policies.insert(0, set("root", "deny-overrides", &below));
            Shape { policies, request: about("", "", "") }
        }
        "many slots" => {
            let slots = many(40_000, |index| subject(&format!("a{index}"), false));
            let union = apply("string-is-in", &[&string("x"), &apply("string-union", &[&slots])]);
            Shape { policies: denies(&union), request: about("", "", "") }
        }
        "a long text converted many times" => {
            let convert = apply(&format!("{V3}integer-from-string"), &[&one_team]);
            let one = rule("Deny", &apply("integer-equal", &[&convert, &typed("integer", "1")]));
            Shape {
                policies: vec![policy("p", "deny-overrides", &one.repeat(500))],
                request: about("", "", &attribute("team", &string(&"7a".repeat(500_000)))),
            }
        }
        "a long text compared many times" => {
            let less =
                apply("string-less-than", &[&one_team, &apply("string-one-and-only", &[&subject("other", false)])]);
            let starts = apply(&format!("{V3}string-contains"), &[&one_team, &one_team]);
            let text = "é".repeat(400_000);
            Shape {
                policies: vec![policy(
                    "p",
                    "deny-overrides",
                    &(rule("Deny", &less) + &rule("Deny", &apply("not", &[&starts]))).repeat(300),
                )],
                request: about("", "", &(attribute("team", &string(&text)) + &attribute("other", &string(&text)))),
            }
        }
        "a long name compared many times" => {
            let designator = |id: &str| {
                subject(id, false).replace(
                    "http://www.w3.org/2001/XMLSchema#string",
                    "urn:oasis:names:tc:xacml:1.0:data-type:x500Name",
                )
            };
            let equal = format!(r#"<Function FunctionId="{V1}x500Name-match"/>"#);
            let names = |last: &str| {
                many(100, |index| {
                    format!(
                        r#"<AttributeValue DataType="urn:oasis:names:tc:xacml:1.0:data-type:x500Name">CN={index}{}{last}</AttributeValue>"#,
                        ",O=x".repeat(500)
                    )
                })
            };
            Shape {
                policies: denies(&apply(&format!("{V3}any-of-any"), &[&equal, &designator("a"), &designator("b")])),
                request: about("", "", &(attribute("a", &names(",C=a")) + &attribute("b", &names(",C=b")))),
            }
        }
        "many messages that quote" => {
            // The message of each decision quotes the text.
            let convert = apply(&format!("{V3}integer-from-string"), &[&one_team]);
            let content = format!("<r xmlns=\"\">{}</r>", "<b/>".repeat(1000));
            Shape {
                policies: denies(&apply("integer-equal", &[&convert, &typed("integer", "1")])),
                request: about("", &content, &(each_node("/r/b") + &attribute("team", &string(&"7a".repeat(50_000))))),
            }
        }
        "a long fault referred to many times" => {
            let wrong =
                policy("wrong", "deny-overrides", &rule("Deny", &apply(&format!("urn:{}", "x".repeat(100_000)), &[])));
            let root = set(
                "root",
                "deny-overrides",
                &"<PolicyIdReference>wrong</PolicyIdReference><PolicyIdReference>none</PolicyIdReference>"
                    .repeat(20_000),
            );
            Shape { policies: vec![root, wrong], request: about("", "", "") }
        }
        "names chosen to collide" => {
            let mut names = colliding(40_000);
            let asked = names.split_off(20_000);
            let rules = names.iter().map(|name| rule("Deny", &apply("string-is-in", &[&string(name), &team])));
            Shape {
                policies: vec![policy("p", "deny-overrides", &rules.collect::<String>())],
                request: about("", "", &attribute("team", &asked.iter().map(|name| string(name)).collect::<String>())),
            }
        }
        #[cfg(feature = "json")]
        json if json.starts_with("JSON: ") => json_shape(json),
        nothing if NOTHING_SHAPES.contains(&nothing) => nothing_shape(nothing),
        other => later_shape(other),
    }
}

/// Returns the shapes that `shape` doesn't have.
fn later_shape(name: &str) -> Shape {
    let on_request = |request: String| Shape { policies: permits(), request };
    let team = subject("team", false);
    let regexp = format!(r#"<Function FunctionId="{V1}string-regexp-match"/>"#);
    // Characters of three bytes, none of which is next to another in Unicode, so
    // the class has many ranges.
    let class = |from: u32| (0..1300).filter_map(|at| char::from_u32(0x3400 + from + 2 * at)).collect::<String>();
    let long_name = |parts: usize| {
        let name = "a=,".repeat(parts);
        format!(r#"<AttributeValue DataType="{X500}">{}</AttributeValue>"#, name.trim_end_matches(','))
    };
    let steps = path(&format!("{}a", "a[a]/".repeat(818)));
    let selector = format!(
        r#"<AttributeSelector Category="c" Path="{}a" DataType="{STRING}" MustBePresent="false"/>"#,
        "a[a]/".repeat(818)
    );
    let referring = |to: &str, count: usize| set("root", "deny-overrides", &to.repeat(count));
    match name {
        "a tag of many attributes that never ends" => {
            on_request(format!("<Request{}", many(60_000, |index| format!(" xmlns:a{index}=''"))))
        }
        "such a tag in a policy" => Shape {
            policies: vec![format!("<Policy{}", many(60_000, |index| format!(" xmlns:a{index}=''")))],
            request: about("", "", ""),
        },
        "many namespaces with long names on many attributes" => {
            let namespaces = many(120, |index| format!(" xmlns:z{index}=\"{}{index:03}\"", "u".repeat(20_000)));
            let element = format!("<a{}/>", many(120, |index| format!(" z{index}:a=''")));
            on_request(about("", &format!("<r{namespaces}>{}</r>", element.repeat(1400)), ""))
        }
        "many namespaces with the longest names" => {
            let namespaces = many(125, |index| format!(" xmlns:z{index}=\"{}{index:03}\"", "u".repeat(1000)));
            let element = format!("<a{}/>", many(125, |index| format!(" z{index}:a=''")));
            on_request(about("", &format!("<r{namespaces}>{}</r>", element.repeat(1500)), ""))
        }
        "large classes in patterns from the request" => Shape {
            policies: denies(&apply(&format!("{V3}any-of-any"), &[&regexp, &subject("patterns", false), &team])),
            request: about(
                "",
                "",
                &(attribute("patterns", &many(200, |index| string(&format!("[{}]{{20}}{index}", class(0)))))
                    + &attribute("team", &many(200, |index| string(&index.to_string())))),
            ),
        },
        "many patterns with large classes in a policy" => Shape {
            policies: denies(&apply(
                "or",
                &[&many(1000, |index| {
                    apply("any-of", &[&regexp, &string(&format!("[{}]{{20}}{index}", class(0))), &team])
                })],
            )),
            request: about("", "", ""),
        },
        "many documents with large indexes" => {
            let one = |of: usize, index: usize| {
                let name = string(&format!("{of}-{index}"));
                format!(r#"<AllOf><Match MatchId="{V1}string-equal">{name}{team}</Match></AllOf>"#)
            };
            let large = |of: usize| {
                let target = format!("<Target><AnyOf>{}</AnyOf></Target>", many(1000, |index| one(of, index)));
                policy(&format!("p{of}"), "deny-overrides", &rule("Deny", "")).replace("<Target/>", &target)
            };
            let all = many(7, |of| format!("<PolicyIdReference>p{of}</PolicyIdReference>"));
            let sets = |index: usize| {
                let within = many(12, |at| set(&format!("s{index}-{at}"), "deny-overrides", &all));
                set(&format!("s{index}"), "deny-overrides", &within)
            };
            let policies = [referring("", 1)].into_iter().chain((0..7).map(large)).chain((0..200).map(sets));
            Shape { policies: policies.collect(), request: about("", "", "") }
        }
        "a long version that many ask for" => {
            let version = |last: &str| {
                let version = format!("Version=\"{}{last}\"", "1.".repeat(1_000_000));
                policy("p", "deny-overrides", "").replace("Version=\"1.0\"", &version)
            };
            let root = referring("<PolicyIdReference>p</PolicyIdReference>", 5000);
            Shape { policies: vec![root, version("1"), version("2")], request: about("", "", "") }
        }
        "many versions that many ask for" => {
            let version = |index| {
                policy("p", "deny-overrides", "")
                    .replace("Version=\"1.0\"", &format!("Version=\"1.1.1.1.1.1.{index}\""))
            };
            let reference = "<PolicyIdReference Version=\"1.1.1.1.1.1.0\">p</PolicyIdReference>";
            let policies = std::iter::once(referring(reference, 40_000)).chain((0..3000).map(version)).collect();
            Shape { policies, request: about("", "", "") }
        }
        "a long name compared at each node" => {
            let name = "n".repeat(3000);
            let content = format!("<r xmlns=\"\">{}</r>", format!("<{name}a/>").repeat(1300));
            on_request(about("", &content, &each_node(&format!("//*[//{name}b]"))))
        }
        "a text to escape in many results" => {
            let text = attribute("a", &string(&"&#34;".repeat(100_000))).replace("\"false\"", "\"true\"");
            let content = format!("<r xmlns=\"\">{}</r>", "<b/>".repeat(900));
            on_request(about("", &content, &(each_node("/r/b") + &text)))
        }
        "many groups in many decisions" | "many groups of one category in many decisions" => {
            let groups = match name {
                "many groups in many decisions" => many(9000, |index| format!("<Attributes Category=\"{index}\"/>")),
                _ => {
                    "<Attributes Category=\"d\"/>".repeat(1000)
                        + &many(9000, |index| format!("<Attributes Category=\"{index}\"/>"))
                }
            };
            let content = format!("<r xmlns=\"\">{}</r>", "<b/>".repeat(1000));
            on_request(about("", &content, &each_node("/r/b")).replace("</Request>", &(groups + "</Request>")))
        }
        "one identifier in many categories" | "one identifier in many long categories" => {
            let (count, long) = if name.contains("long") { (6000, 1000) } else { (60_000, 0) };
            let category = |index: usize| format!("{}{index}", "c".repeat(long));
            let asked = many(count, |index| team.replace(category::SUBJECT, &category(index)));
            let policies = denies(&apply("string-is-in", &[&string("x"), &apply("string-union", &[&asked])]));
            Shape {
                policies,
                request: about("", "", &attribute("team", &string("x")).repeat(1700))
                    .replace(category::SUBJECT, &category(count)),
            }
        }
        "a long identifier in many decisions" => {
            let content = format!("<r xmlns=\"\">{}</r>", "<b/>".repeat(1000));
            on_request(about("", &content, &(each_node("/r/b") + &attribute(&"i".repeat(1_000_000), &string("x")))))
        }
        "texts made of dates and kept" => {
            let data = STRING.replace("string", "dateTime");
            let made = apply(
                &format!("{V3}map"),
                &[&format!(r#"<Function FunctionId="{V3}string-from-dateTime"/>"#), &team.replace(STRING, &data)],
            );
            let variables =
                many(600, |index| format!(r#"<VariableDefinition VariableId="{index}">{made}</VariableDefinition>"#));
            let size = |index: usize| {
                let size = apply("string-bag-size", &[&format!(r#"<VariableReference VariableId="{index}"/>"#)]);
                rule("Deny", &apply("integer-equal", &[&size, &typed("integer", "0")]))
            };
            let value = |index: usize| typed("dateTime", &format!("2026-01-01T00:00:00.{index:09}"));
            Shape {
                policies: vec![policy("p", "deny-overrides", &(variables + &many(600, size)))],
                request: about("", "", &attribute("team", &many(2700, value))),
            }
        }
        "many bags that are kept" | "many bags of names that are kept" => {
            let data = if name.contains("names") { X500 } else { STRING };
            let kind = if name.contains("names") { "x500Name" } else { "string" };
            let team = team.replace(STRING, data);
            let other = subject("other", false).replace(STRING, data);
            let variables = many(500, |index| {
                let union = apply(&format!("{kind}-union"), &[&team, &other]);
                format!(r#"<VariableDefinition VariableId="{index}">{union}</VariableDefinition>"#)
            });
            let size = |index: usize| {
                let size =
                    apply(&format!("{kind}-bag-size"), &[&format!(r#"<VariableReference VariableId="{index}"/>"#)]);
                rule("Deny", &apply("integer-equal", &[&size, &typed("integer", "0")]))
            };
            let value = |index: usize| {
                let text = if name.contains("names") { format!("CN={index},O=a,O=b,O=c") } else { index.to_string() };
                format!(r#"<AttributeValue DataType="{data}">{text}</AttributeValue>"#)
            };
            Shape {
                policies: vec![policy("p", "deny-overrides", &(variables + &many(500, size)))],
                request: about("", "", &attribute("team", &many(8000, value))),
            }
        }
        "a request with names of many parts" => on_request(about("", "", &attribute("team", &long_name(1_300_000)))),
        "a request with names of as many parts as may be" => {
            on_request(about("", "", &attribute("team", &long_name(199_000))))
        }
        "a request with paths of many steps" => on_request(about("", "", &attribute("team", &steps.repeat(950)))),
        "a policy with names of many parts" => Shape {
            policies: denies(&apply(
                "x500Name-is-in",
                &[&long_name(1), &apply("x500Name-bag", &[&long_name(5_000_000)])],
            )),
            request: about("", "", ""),
        },
        "a policy with paths of many steps" => {
            let found = apply("string-is-in", &[&string("x"), &selector]);
            Shape { policies: denies(&apply("or", &[&found.repeat(3000)])), request: about("", "", "") }
        }
        "names of many parts made by a policy" => {
            let function = format!(r#"<Function FunctionId="{V3}x500Name-from-string"/>"#);
            let made = apply(&format!("{V3}map"), &[&function, &subject("names", false)]);
            let size = apply("x500Name-bag-size", &[&made]);
            Shape {
                policies: denies(&apply("integer-equal", &[&size, &typed("integer", "0")])),
                request: about("", "", &attribute("names", &string(&"a=,".repeat(1300)[..3899]).repeat(1000))),
            }
        }
        "a predicate that counts the nodes before each" => {
            let content = format!("<r xmlns=\"\">{}</r>", "<a/>".repeat(60_000));
            Shape {
                policies: selects(ONE, "//a[count(preceding::a[position() mod 2 = 1]) = last()]"),
                request: about("", &content, ""),
            }
        }
        "a long text made longer for each node" => {
            let content = format!("<r xmlns=\"\"><t>{}</t>{}</r>", "t".repeat(200_000), "<a/>".repeat(10_000));
            let path = "string-join(for $a in //a return translate(concat(/r/t, /r/t), 't', 'u'), 'x') = 'y'";
            Shape { policies: selects(TWO, &format!("//a[{path}]")), request: about("", &content, "") }
        }
        "the namespaces of every element as nodes" => {
            let declared = many(100, |index| format!(" xmlns:n{index}='urn:{index}'"));
            let content = format!("<r xmlns=\"\"{declared}>{}</r>", "<a/>".repeat(60_000));
            Shape { policies: selects(ONE, "//namespace::*[. = 'none']"), request: about("", &content, "") }
        }
        "a list of numbers that is kept" => Shape {
            policies: selects(TWO, "//a[reverse(1 to 1000000000) = 0]"),
            request: about("", "<a xmlns=\"\"/>", ""),
        },
        "many expressions of operators in a policy" => {
            let path = format!("a[{}1]", "1+-".repeat(1300));
            let found = apply("string-is-in", &[&string("x"), &selector.replace(&("a[a]/".repeat(818) + "a"), &path)]);
            Shape { policies: denies(&apply("or", &[&found.repeat(500)])), request: about("", "", "") }
        }
        "expressions of functions in a request" => {
            let one = path(&format!("a[{}1]", "last()*".repeat(580)));
            on_request(about("", "", &attribute("team", &one.repeat(150))).replacen(
                "><Attributes",
                &format!("><RequestDefaults><XPathVersion>http://www.w3.org/TR/{ONE}</XPathVersion></RequestDefaults><Attributes"),
                1,
            ))
        }
        "a text that looks like declarations under many namespaces" => {
            let declared = many(120, |index| format!(" xmlns:n{index}='u'"));
            on_request(about("", &format!("<r xmlns='' b='{}'{declared}/>", "xmlns:".repeat(600_000)), ""))
        }
        other => panic!("{other}"),
    }
}

/// Returns names that all have the same value in the multiplicative hash that this
/// engine once used for names. The second 8 bytes of each name cancel the effect of
/// the first 8.
fn colliding(count: usize) -> Vec<String> {
    let times = |state: u64, word: u64| (state.rotate_left(23) ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let may_be = |byte: &u8| byte.is_ascii_graphic() && !b"<>&\"'\\".contains(byte);
    let letters = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let start = times(0, 0);
    let mut found = Vec::new();
    let mut number = 0x2545_f491_4f6c_dd1d_u64;
    while found.len() < count {
        number ^= number << 13;
        number ^= number >> 7;
        number ^= number << 17;
        let first: [u8; 8] = std::array::from_fn(|at| letters[(number >> (6 * at)) as usize & 63]);
        let second = times(start, u64::from_le_bytes(first)).rotate_left(23) ^ 0xd2d2_d2d2_d2d2_d2d2;
        if second.to_le_bytes().iter().all(may_be) {
            found.push(String::from_utf8([first, second.to_le_bytes()].concat()).unwrap());
        }
    }
    found
}

/// Returns the processor time of this thread, in nanoseconds.
fn processor_time() -> u64 {
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap();
    text.split(' ').next().unwrap().parse().unwrap()
}

/// Returns the largest amount of memory that this process has used at once, in
/// bytes.
fn memory() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = text.lines().find_map(|line| line.strip_prefix("VmHWM:")).unwrap();
    line.trim().trim_end_matches(" kB").parse::<u64>().unwrap() * 1024
}

fn respond(pdp: &Pdp, request: &str) -> Result<Response, BudgetExceeded> {
    #[cfg(feature = "json")]
    if request.starts_with('{') {
        return pdp.respond_to_json(request);
    }
    pdp.respond_to_xml(request)
}

/// Returns the response in the format of the request.
fn written(response: &Response, _request: &str) -> Result<String, InvalidValue> {
    #[cfg(feature = "json")]
    if _request.starts_with('{') {
        return response.to_json();
    }
    response.to_xml()
}

/// Measures one shape. The test below runs this one in its own process.
#[test]
#[ignore = "a part of time_and_memory_keep_to_bytes_and_steps"]
fn one_shape() {
    let Ok(name) = std::env::var("XACML_SHAPE") else { return };
    let Shape { policies, request } = shape(&name);
    let bytes = policies.iter().map(String::len).sum::<usize>() + request.len();
    let (time, before) = (processor_time(), memory());
    let unresolved = xacml_rust::BrokenReferences::Indeterminate;
    let mut builder = Pdp::builder().data_type::<Word>().broken_references(unresolved);
    for (at, policy) in policies.iter().enumerate() {
        builder = if at == 0 { builder.root(policy) } else { builder.reference(policy) };
    }
    let (steps, answer) = match builder.build() {
        Ok(pdp) => match respond(&pdp, &request) {
            Ok(response) => {
                let steps = response.results.iter().map(|one| one.steps).sum::<u64>();
                let message: String = response.results[0].status.message.chars().take(60).collect();
                let written = written(&response, &request).map_or(0, |text| text.len());
                (steps, format!("{} {message}, {written} bytes", response.results[0].decision.name()))
            }
            Err(stopped) => (stopped.limit, "stopped".to_owned()),
        },
        Err(error) => (0, format!("refused: {}", error.to_string().chars().take(80).collect::<String>())),
    };
    let time = processor_time() - time;
    println!("\nMEASURED {bytes} {steps} {time} {} {}", memory() - before, answer.replace('\n', " "));
}

#[test]
fn time_and_memory_keep_to_bytes_and_steps() {
    let only = std::env::var("XACML_SHAPES").unwrap_or_default();
    let mut wrong = Vec::new();
    for name in SHAPES.into_iter().chain(NOTHING_SHAPES).chain(JSON_SHAPES).filter(|name| name.contains(&only)) {
        // Limits the process to 3,000,000 KiB of address space and 60 seconds of
        // processor time. A shape that needs more doesn't print its measurements.
        let script = r#"ulimit -v 3000000; ulimit -t 60; exec "$0" --exact costs::one_shape --ignored --nocapture"#;
        let test = std::env::current_exe().unwrap();
        let output = Command::new("sh").args(["-c", script]).arg(test).env("XACML_SHAPE", name).output().unwrap();
        let output = String::from_utf8_lossy(&output.stdout).into_owned();
        let Some(measured) = output.lines().find_map(|line| line.strip_prefix("MEASURED ")) else {
            wrong.push(format!("{name}: it did not end"));
            continue;
        };
        let mut parts = measured.splitn(5, ' ');
        let mut number = || parts.next().unwrap().parse::<u64>().unwrap();
        let (bytes, steps, time, memory) = (number(), number(), number(), number());
        let line = format!(
            "{name}: {bytes} bytes, {steps} steps, {} ms, {} KB: {}",
            time / 1_000_000,
            memory / 1024,
            parts.next().unwrap_or_default()
        );
        println!("{line}");
        // The factors allow for slower machines. Without the limits, the shapes
        // took a hundred times as long.
        let slower = if cfg!(debug_assertions) { 10 } else { 3 };
        let more = more(name);
        if memory > 20_000_000 + more + 60 * bytes + 4 * steps
            || time > slower * (50_000_000 + 4 * more + 100 * bytes + 100 * steps)
        {
            wrong.push(line);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Tests the limits that refuse the first shapes above. A request that is just
/// within each limit is accepted.
#[test]
fn a_request_may_have_what_the_limits_say() {
    let limits = Limits::requests();
    // Half of the namespaces are declared on one element, and half on the element
    // inside it.
    let element = |attributes: usize, namespaces: usize| {
        let attributes = many(attributes, |index| format!(" a{index}=\"\""));
        let declare = |from: usize, to: usize| many(to - from, |index| format!(" xmlns:n{}=\"n\"", from + index));
        let (outer, inner) = (declare(0, namespaces / 2), declare(namespaces / 2, namespaces));
        about("", &format!("<r{outer}><s{inner}><t{attributes}/></s></r>"), "")
    };
    let read = |xml: &str| Request::from_xml(xml, &limits).map(drop).map_err(|status| status.message);
    // The request itself declares a namespace too.
    assert_eq!(read(&element(1, limits.namespaces - 1)), Ok(()));
    assert!(read(&element(1, limits.namespaces)).unwrap_err().contains("namespaces"));
    assert_eq!(read(&element(limits.attributes, 0)), Ok(()));
    assert!(read(&element(limits.attributes + 1, 0)).unwrap_err().contains("attributes"));
    let nodes = |count: usize| about("", &format!("<r>{}</r>", "<a b=\"\"/>".repeat(count / 2)), "");
    assert_eq!(read(&nodes(limits.nodes as usize - 20)), Ok(()));
    assert!(read(&nodes(limits.nodes as usize)).unwrap_err().contains("node"));
}

/// There is a limit on the total size of the indexes, because an index is as large
/// as the values it's built from. One policy set that refers thousands of times to
/// a policy with many values must not use up that limit. Otherwise, every policy
/// after it would be evaluated for each request.
#[test]
fn one_set_does_not_take_the_index_from_the_others() {
    let team = subject("team", false);
    let any = |names: Vec<String>| names.iter().map(|name| apply("string-is-in", &[&string(name), &team])).collect();
    let large: String = any((0..1000).map(|index| format!("large-{index}")).collect());
    let large = policy("large", "deny-overrides", &rule("Deny", &apply("or", &[&large])));
    let hog = |id: &str| set(id, "deny-overrides", &"<PolicyIdReference>large</PolicyIdReference>".repeat(4100));
    let others = many(2000, |index| {
        let one: String = any(vec![format!("team-{index}")]);
        policy(&format!("p{index}"), "deny-overrides", &rule("Permit", &one))
    });
    let others = set("others", "deny-overrides", &others);
    let request = crate::support::request("team", &["team-7", "team-1007"]);
    let steps = |builder: xacml_rust::PdpBuilder| {
        let outcome = builder.reference(&*large).build().unwrap().decide(&request).unwrap();
        assert_eq!(outcome.decision, xacml_rust::Decision::Permit);
        outcome.steps
    };
    let alone = steps(Pdp::builder().root(&*others));
    // The large sets are in a separate document that comes first, or in the same
    // document before the others.
    let combining = xacml_rust::Combining::DenyOverrides;
    let apart = steps(Pdp::builder().root(hog("hog")).root(&*others).combine_roots(combining));
    let same = steps(Pdp::builder().root(set("root", "deny-overrides", &(hog("a") + &hog("b") + &others))));
    assert!(alone < 100, "{alone}");
    assert!(apart < alone + 30_000 && same < alone + 30_000, "{alone}, {apart} and {same} steps");
}
