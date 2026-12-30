//! Tests requests and responses in JSON (JSON Profile of XACML 3.0, version 1.1).
//! Section numbers refer to the profile. In addition, `differential.rs` and the
//! conformance suite also send each of their requests in JSON.

mod numbers;

use serde_json::Value as Json;
use xacml_rust::{
    Attribute, Attributes, CurrentTime, DataType, Decision, Limits, Pdp, Request, Response, StatusCode, Value, category,
};

use crate::support::{STRING, apply, load, policy, rule, set, string, subject, typed};

const XPATH: &str = "urn:oasis:names:tc:xacml:3.0:data-type:xpathExpression";
const VERSION: &str = r#""XPathVersion":"http://www.w3.org/TR/1999/REC-xpath-19991116""#;

fn read(json: &str) -> Result<Request, StatusCode> {
    Request::from_json(json, &Limits::requests()).map_err(|status| status.code)
}

fn message(json: &str) -> String {
    Request::from_json(json, &Limits::requests()).expect_err(json).message.to_string()
}

fn of_xml(xml: &str) -> Request {
    Request::from_xml(xml, &Limits::requests()).unwrap_or_else(|status| panic!("{}", status.message))
}

/// Returns the values of an attribute that has these members in addition to its
/// identifier.
fn values(members: &str) -> Result<Vec<Value>, StatusCode> {
    let request = read(&format!(
        r#"{{"Request":{{{VERSION},"Resource":[{{"Attribute":[{{"AttributeId":"a",{members}}}]}}]}}}}"#
    ))?;
    assert_eq!(request.groups[0].attributes.len(), 1);
    Ok(request.groups[0].attributes[0].values().to_vec())
}

/// A request with most members of the profile: categories by name and by identifier,
/// content, an XPath expression, and several decisions.
const WHOLE: &str = r#"{"Request": {
    "ReturnPolicyIdList": true,
    "CombinedDecision": false,
    "XPathVersion": "http://www.w3.org/TR/1999/REC-xpath-19991116",
    "Category": [{
        "CategoryId": "urn:example:custom",
        "Id": "custom",
        "Attribute": [{"AttributeId": "level", "Value": [1, 2]}]
    }],
    "AccessSubject": [{
        "CategoryId": "AccessSubject",
        "Id": "subject",
        "Attribute": [
            {"AttributeId": "team", "Issuer": "directory", "IncludeInResult": true, "Value": "payments"},
            {"AttributeId": "since", "DataType": "date", "Value": ["2020-01-01", "2021-01-01"]}
        ]
    }],
    "Resource": [{
        "Id": "record",
        "Content": "<?xml version=\"1.0\"?><r:record xmlns:r=\"urn:example:r\"><r:owner>\u00e9</r:owner></r:record>",
        "Attribute": [{
            "AttributeId": "urn:oasis:names:tc:xacml:3.0:content-selector",
            "DataType": "xpathExpression",
            "Value": {
                "XPathCategory": "Resource",
                "Namespaces": [
                    {"Namespace": "urn:example:default"},
                    {"Prefix": "r", "Namespace": "urn:example:r"}
                ],
                "XPath": "/r:record/r:owner"
            }
        }]
    }],
    "MultiRequests": {"RequestReference": [
        {"ReferenceId": ["custom", "subject", "record"]},
        {"ReferenceId": ["subject"]}
    ]}
}}"#;

/// The expected request is the same one, written by hand in XML.
#[test]
fn every_part_of_a_request_is_what_it_is_in_xml() {
    let xml = format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17"
            ReturnPolicyIdList="true" CombinedDecision="false">
        <RequestDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></RequestDefaults>
        <Attributes Category="urn:example:custom" xml:id="custom">
          <Attribute AttributeId="level" IncludeInResult="false">{}{}</Attribute>
        </Attributes>
        <Attributes Category="{}" xml:id="subject">
          <Attribute AttributeId="team" Issuer="directory" IncludeInResult="true">{}</Attribute>
          <Attribute AttributeId="since" IncludeInResult="false">{}{}</Attribute>
        </Attributes>
        <Attributes Category="{resource}" xml:id="record">
          <Content><r:record xmlns:r="urn:example:r"><r:owner>é</r:owner></r:record></Content>
          <Attribute AttributeId="urn:oasis:names:tc:xacml:3.0:content-selector" IncludeInResult="false"
            ><AttributeValue DataType="{XPATH}" XPathCategory="{resource}"
            xmlns:r="urn:example:r">/r:record/r:owner</AttributeValue></Attribute>
        </Attributes>
        <MultiRequests>
          <RequestReference><AttributesReference ReferenceId="custom"/><AttributesReference ReferenceId="subject"
            /><AttributesReference ReferenceId="record"/></RequestReference>
          <RequestReference><AttributesReference ReferenceId="subject"/></RequestReference>
        </MultiRequests></Request>"#,
        typed("integer", "1"),
        typed("integer", "2"),
        category::SUBJECT,
        string("payments"),
        typed("date", "2020-01-01"),
        typed("date", "2021-01-01"),
        resource = category::RESOURCE,
    );
    assert_eq!(format!("{:#?}", read(WHOLE).unwrap()), format!("{:#?}", of_xml(&xml)));
}

/// Table 7, with each name as a member and as an identifier. Tables 5 and 7 spell
/// one of the names differently.
#[test]
fn a_short_name_is_its_category() {
    for (name, uri) in [
        ("Resource", "urn:oasis:names:tc:xacml:3.0:attribute-category:resource"),
        ("Action", "urn:oasis:names:tc:xacml:3.0:attribute-category:action"),
        ("Environment", "urn:oasis:names:tc:xacml:3.0:attribute-category:environment"),
        ("AccessSubject", "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"),
        ("RecipientSubject", "urn:oasis:names:tc:xacml:1.0:subject-category:recipient-subject"),
        ("IntermediarySubject", "urn:oasis:names:tc:xacml:1.0:subject-category:intermediary-subject"),
        ("Codebase", "urn:oasis:names:tc:xacml:1.0:subject-category:codebase"),
        ("CodeBase", "urn:oasis:names:tc:xacml:1.0:subject-category:codebase"),
        ("RequestingMachine", "urn:oasis:names:tc:xacml:1.0:subject-category:requesting-machine"),
    ] {
        for request in [
            format!(r#"{{"{name}":[{{}}]}}"#),
            format!(r#"{{"{name}":[{{"CategoryId":"{name}"}}]}}"#),
            format!(r#"{{"Category":[{{"CategoryId":"{name}"}}]}}"#),
            format!(r#"{{"Category":[{{"CategoryId":"{uri}"}}]}}"#),
        ] {
            let read = read(&format!(r#"{{"Request":{request}}}"#)).unwrap();
            assert_eq!(read.groups.iter().map(|group| &*group.category).collect::<Vec<_>>(), [uri], "{request}");
        }
        // 4.2.2.2: "the value MUST be the same as the short name".
        for other in ["Subject", uri, "resource"] {
            let json = format!(r#"{{"Request":{{"{name}":[{{"CategoryId":"{other}"}}]}}}}"#);
            assert_eq!(read(&json).err(), Some(StatusCode::SyntaxError), "{json}");
        }
    }
    // Each spelling of `CodeBase` is accepted in the member with the other
    // spelling. No other name is.
    for (member, id, is_right) in [
        ("CodeBase", "Codebase", true),
        ("Codebase", "CodeBase", true),
        ("CodeBase", "codebase", false),
        ("CodeBase", "Resource", false),
        ("Resource", "Codebase", false),
    ] {
        let json = format!(r#"{{"Request":{{"{member}":[{{"CategoryId":"{id}"}}]}}}}"#);
        assert_eq!(read(&json).is_ok(), is_right, "{json}");
    }
    let request = read(r#"{"Request":{"Category":[{"CategoryId":"resource"}]}}"#).unwrap();
    assert_eq!(request.groups[0].category, "resource", "short names have an upper case");
}

/// Tests a `DataType` that is given by its identifier or by its short name, and
/// which JSON values each type accepts.
#[test]
fn a_type_that_is_given_is_the_type() {
    for (data, json, text) in [
        (DataType::Double, "5", "5"),
        (DataType::Double, r#""5""#, "5"),
        (DataType::Double, r#""1.5e3""#, "1500"),
        (DataType::Integer, "5", "5"),
        (DataType::Integer, "1e3", "1000"),
        (DataType::Integer, "-20E-1", "-2"),
        (DataType::Double, "1e3", "1000"),
        (DataType::String, "1E3", "1E3"),
        (DataType::Integer, r#"" +5 ""#, "5"),
        (DataType::Boolean, "true", "true"),
        (DataType::Boolean, r#""1""#, "true"),
        (DataType::String, "5", "5"),
        (DataType::String, "true", "true"),
        (DataType::AnyUri, r#""urn:a""#, "urn:a"),
        (DataType::HexBinary, r#""0f""#, "0F"),
        (DataType::DayTimeDuration, r#""P1D""#, "P1D"),
        (DataType::X500Name, r#""cn=a""#, "cn=a"),
    ] {
        let expected = Value::parse(data, text).unwrap();
        for name in [data.uri(), data.short_name()] {
            let read = values(&format!(r#""DataType":"{name}","Value":[{json}]"#));
            assert_eq!(read, Ok(vec![expected.clone()]), "{json} as {name}");
        }
    }
    for wrong in [
        r#""DataType":"integer","Value":5.0"#,
        r#""DataType":"integer","Value":1.0e3"#,
        r#""DataType":"integer","Value":15e-1"#,
        r#""DataType":"integer","Value":"1e3""#,
        r#""DataType":"integer","Value":true"#,
        r#""DataType":"integer","Value":[1,"a"]"#,
        r#""DataType":"boolean","Value":1"#,
        r#""DataType":"double","Value":false"#,
        r#""DataType":"date","Value":2020"#,
        r#""DataType":"date","Value":"yesterday""#,
        r#""DataType":"anyURI","Value":5"#,
        r#""DataType":"xpathExpression","Value":"/a""#,
        r#""DataType":"string","Value":{"XPath":"/a","XPathCategory":"Resource"}"#,
        r#""Value":{"XPath":"/a","XPathCategory":"Resource"}"#,
        r#""Value":["a",{"XPath":"/a","XPathCategory":"Resource"}]"#,
        r#""Value":{}"#,
        r#""Value":[]"#,
        r#""Value":[["a"]]"#,
        r#""Value":null"#,
        r#""Value":["a",null]"#,
        r#""DataType":"string""#,
        r#""DataType":null,"Value":"a""#,
        r#""DataType":5,"Value":"a""#,
    ] {
        assert_eq!(values(wrong), Err(StatusCode::SyntaxError), "{wrong}");
    }
    for unknown in ["String", "", "xs:string", "http://www.w3.org/2001/XMLSchema#String"] {
        let read = values(&format!(r#""DataType":"{unknown}","Value":"a""#));
        assert_eq!(read, Err(StatusCode::ProcessingError), "{unknown}");
    }
}

/// With its feature `arbitrary_precision`, `serde_json` represents a number as an
/// object with the first of these members. It represents a raw value as an object
/// with the second one.
#[test]
fn no_object_passes_for_a_number() {
    for name in ["$serde_json::private::Number", "$serde_json::private::RawValue"] {
        for value in ["\"1\"", "1", "\"[1]\""] {
            let object = format!(r#"{{"{name}":{value}}}"#);
            for members in [
                format!(r#""Value":{object}"#),
                format!(r#""Value":[{object}]"#),
                format!(r#""DataType":"integer","Value":{object}"#),
                format!(r#""DataType":{object},"Value":1"#),
                format!(r#""IncludeInResult":{object},"Value":1"#),
            ] {
                assert_eq!(values(&members), Err(StatusCode::SyntaxError), "{members}");
            }
            let request = format!(r#"{{"Request":{object}}}"#);
            assert_eq!(read(&request).err(), Some(StatusCode::SyntaxError));
            assert_eq!(read(&object).err(), Some(StatusCode::SyntaxError));
        }
    }
}

/// Returns a member in another form. The arguments are its name and its value.
type Rewrite = fn(&str, &str) -> String;

/// Changes one member of a document. `left` counts the members before it.
struct Change {
    left: usize,
    what: Rewrite,
}

/// Returns the document with the change applied to one of its members.
fn changed(json: &Json, change: &mut Change) -> String {
    match json {
        Json::Array(all) => {
            format!("[{}]", all.iter().map(|one| changed(one, change)).collect::<Vec<_>>().join(","))
        }
        Json::Object(all) => {
            let members = all.iter().map(|(name, value)| {
                let is_here = change.left == 0;
                change.left = change.left.wrapping_sub(1);
                let value = changed(value, change);
                if is_here { (change.what)(name, &value) } else { format!("\"{name}\":{value}") }
            });
            format!("{{{}}}", members.collect::<Vec<_>>().join(","))
        }
        other => other.to_string(),
    }
}

/// Changes every member of every object in several ways. The member occurs twice,
/// with its name written in the same way or with an escape. It has another name
/// before it or instead of its own. It has the value `null` (3.2.4), or a value of
/// another kind.
#[test]
fn a_member_comes_once_and_is_known() {
    let whole: Json = serde_json::from_str(WHOLE).unwrap();
    let mut count = 0;
    while changed(&whole, &mut Change { left: count, what: |_, _| "\"changed\":0".into() }).contains("changed") {
        count += 1;
    }
    assert_eq!(count, 38);
    let changes: [(&str, Rewrite); 7] = [
        ("twice", |name, value| format!("\"{name}\":{value},\"{name}\":{value}")),
        ("twice", |name, value| {
            let first = u32::from(name.chars().next().unwrap());
            format!("\"{name}\":{value},\"\\u{first:04x}{}\":{value}", &name[1..])
        }),
        ("unknown member \"Extra\"", |name, value| format!("\"Extra\":0,\"{name}\":{value}")),
        ("unknown member", |name, value| format!("\"{}\":{value}", name.to_lowercase())),
        ("unknown member", |name, value| format!("\"{name} \":{value}")),
        ("null", |name, _| format!("\"{name}\":null")),
        ("", |name, value| format!("\"{name}\":{}", if value.starts_with('[') { "{}" } else { "[[]]" })),
    ];
    for at in 0..count {
        for (expected, what) in changes {
            let json = changed(&whole, &mut Change { left: at, what });
            assert_eq!(read(&json).err(), Some(StatusCode::SyntaxError), "{json}");
            assert!(message(&json).contains(expected), "{}\n{json}", message(&json));
        }
    }
    // Members that are required.
    for (name, count) in [
        ("Request", 1),
        ("AttributeId", 4),
        ("Value", 4),
        ("XPathCategory", 1),
        ("XPath", 1),
        ("Namespace", 2),
        ("RequestReference", 1),
        ("XPathVersion", 1),
    ] {
        let mut refused = 0;
        for at in 0..38 {
            let mut change = Change { left: at, what: |name, _| format!("\"gone {name}\":0") };
            let json = changed(&whole, &mut change);
            if !json.contains(&format!("\"gone {name}\"")) {
                continue;
            }
            let json = json.replace(&format!("\"gone {name}\":0,"), "").replace(&format!(",\"gone {name}\":0"), "");
            let json = json.replace(&format!("\"gone {name}\":0"), "");
            assert_eq!(read(&json).err(), Some(StatusCode::SyntaxError), "{json}");
            refused += 1;
        }
        assert_eq!(refused, count, "{name}");
    }
}

/// 3.2.3: an empty array is the same as a missing one, except where the array is
/// required.
#[test]
fn empty_arrays_and_defaults() {
    let request = read(
        r#"{"Request":{"Category":[],"Action":[],"Resource":[{"Attribute":[]}],
            "AccessSubject":[{"Attribute":[{"AttributeId":"a","Value":1}]}]}}"#,
    )
    .unwrap();
    assert_eq!(request.groups.len(), 2);
    assert!(!request.return_policy_ids && !request.combined_decision && request.references.is_empty());
    let attribute = &request.groups[1].attributes[0];
    assert!(!attribute.include_in_result && attribute.issuer.is_none());
    for wrong in [
        r#"{"Request":{}}"#,
        r#"{"Request":{"Category":[]}}"#,
        r#"{"Request":{"Resource":[{}],"MultiRequests":{"RequestReference":[]}}}"#,
        r#"{"Request":{"Resource":[{}],"MultiRequests":{}}}"#,
        // Version 1.0 of the profile allowed an object in place of an array with
        // one element.
        r#"{"Request":{"Resource":{}}}"#,
        r#"{"Request":{"Resource":[{"Attribute":{"AttributeId":"a","Value":1}}]}}"#,
        r#"{"Request":{"Category":[{}]}}"#,
        r#"{"Request":[{"Resource":[{}]}]}"#,
        r#"[{"Request":{"Resource":[{}]}}]"#,
        r#"{"Request":{"Resource":[{}]}} {}"#,
        r#"{"Request":{"Resource":[{}]}"#,
        r#"{"Request":{"Resource":[{},]}}"#,
        r#"{"Request":{"Resource":[{}],}}"#,
        r#"{'Request':{"Resource":[{}]}}"#,
        "{\"Request\":{\"Resource\":[{}]/* */}}",
        "\u{feff}{\"Request\":{\"Resource\":[{}]}}",
        "",
        "null",
        "\"Request\"",
        "<Request/>",
    ] {
        assert_eq!(read(wrong).err(), Some(StatusCode::SyntaxError), "{wrong}");
    }
    // A reference to a missing category is an error only for its own decision, as
    // in XML.
    let json = r#"{"Request":{"Resource":[{"Id":"a"}],"MultiRequests":{"RequestReference":[
        {"ReferenceId":["a"]},{"ReferenceId":["b"]},{"ReferenceId":[]},{}]}}}"#;
    let response = load(&policy("p", "deny-overrides", &rule("Permit", ""))).unwrap().respond_to_json(json).unwrap();
    let decisions: Vec<_> = response.results.iter().map(|one| one.decision).collect();
    use Decision::{Indeterminate, Permit};
    assert_eq!(decisions, [Permit, Indeterminate, Indeterminate, Indeterminate]);
}

/// Every string can only have the characters that XML allows, and its escapes are
/// decoded.
#[test]
fn a_string_is_text() {
    assert_eq!(values(r#""Value":"\u00e9\ud83d\ude00\"\\\/\t\n""#), Ok(vec!["é😀\"\\/\t\n".into()]));
    // Spaces at the ends of a string are kept, and nothing is normalized.
    assert_eq!(values("\"Value\":\" a \u{a0}\"").unwrap()[0].to_string(), " a \u{a0}");
    assert_eq!(values(r#""Value":"a\r\nb""#).unwrap()[0].to_string(), "a\r\nb");
    for wrong in [r"\ud83d", r"\ude00", r"\ud83d\ud83d", r"\ud83da", r"\ude00\ud83d", r"\u0000", r"\u0001", r"\ufffe"] {
        for json in [
            format!(r#"{{"Request":{{"Resource":[{{"Attribute":[{{"AttributeId":"a","Value":"{wrong}"}}]}}]}}}}"#),
            format!(r#"{{"Request":{{"Resource":[{{"Attribute":[{{"AttributeId":"a","Value":[1,"{wrong}"]}}]}}]}}}}"#),
            format!(r#"{{"Request":{{"Resource":[{{"Attribute":[{{"AttributeId":"{wrong}","Value":"a"}}]}}]}}}}"#),
            format!(r#"{{"Request":{{"Resource":[{{"Id":"{wrong}"}}]}}}}"#),
            format!(r#"{{"Request":{{"Resource":[{{}}]}},"{wrong}":0}}"#),
            format!(r#"{{"Request":{{"Category":[{{"CategoryId":"{wrong}"}}]}}}}"#),
        ] {
            assert_eq!(read(&json).err(), Some(StatusCode::SyntaxError), "{json}");
        }
    }
    // Tests strings that need decoding next to strings that don't.
    let of = |list: &[&str]| Ok(list.iter().map(|text| (*text).into()).collect::<Vec<Value>>());
    assert_eq!(values("\"Value\": [ \"a\" ,\t\"\"\r,\n\"é 😀\" ] "), of(&["a", "", "é 😀"]));
    assert_eq!(values(r#""Value":["a","b\u0063\"","d"]"#), of(&["a", "bc\"", "d"]));
    assert_eq!(values("\"Value\":[\"a\",\"\u{FFFD}\u{F000}\",\"\u{7f}\"]"), of(&["a", "\u{FFFD}\u{F000}", "\u{7f}"]));
    assert_eq!(values(r#""Value":["1",1,"true",true]"#), of(&["1", "1", "true", "true"]));
    for wrong in ["\u{FFFE}", "\u{FFFF}", "\u{1}", "\\u001f", "\\uffff", "\\ud800"] {
        for value in [format!("\"{wrong}\""), format!("[\"a\",\"{wrong}\"]"), format!("[\"{wrong}\",\"a\"]")] {
            assert_eq!(values(&format!("\"Value\":{value}")), Err(StatusCode::SyntaxError), "{value:?}");
        }
    }
    for wrong in [
        "[]",
        "[ ]",
        "[\"a\",[\"b\"]]",
        "[\"a\",null]",
        "[\"a\",{}]",
        "[\"a\",]",
        "[\"a\" \"b\"]",
        "[\"a\"",
        "[,\"a\"]",
    ] {
        assert_eq!(values(&format!("\"Value\":{wrong}")), Err(StatusCode::SyntaxError), "{wrong}");
    }
    for wrong in [r#""a"b"#, "\"\n\"", "\"\0\"", r#""\x""#, r#""\u12""#, "\""] {
        assert_eq!(values(&format!("\"Value\":{wrong}")), Err(StatusCode::SyntaxError), "{wrong}");
    }
}

fn with_content(content: &str) -> String {
    let content = Json::from(content);
    format!(r#"{{"Request":{{"AccessSubject":[{{"Content":{content}}}]}}}}"#)
}

/// 4.2.3, with the example from the profile.
#[test]
fn content_is_xml_or_base64() {
    let condition = apply(
        "string-is-in",
        &[
            &string("Gambardella, Matthew"),
            &format!(
                r#"<AttributeSelector Category="{}" Path="/catalog/book[@id='bk101']/author/text()" DataType="{STRING}" MustBePresent="false"/>"#,
                category::SUBJECT
            ),
        ],
    );
    let version = "<PolicyDefaults><XPathVersion>http://www.w3.org/TR/1999/REC-xpath-19991116</XPathVersion></PolicyDefaults><Target/>";
    let pdp = load(&policy("p", "deny-unless-permit", &rule("Permit", &condition)).replacen("<Target/>", version, 1));
    let pdp = pdp.unwrap();
    let xml = r#"<?xml version="1.0"?><catalog><book id="bk101"><author>Gambardella, Matthew</author><title>XML Developer's Guide</title></book></catalog>"#;
    let base64 = "PD94bWwgdmVyc2lvbj0iMS4wIj8+DQo8Y2F0YWxvZz48Ym9vayBpZD0iYmsxMDEiPjxhdXRob3I+R2FtYmFyZGVsbGEsIE1hdHRoZXc8L2F1dGhvcj48dGl0bGU+WE1MIERldmVsb3BlcidzIEd1aWRlPC90aXRsZT48Z2VucmU+Q29tcHV0ZXI8L2dlbnJlPjxwcmljZT40NC45NTwvcHJpY2U+PHB1Ymxpc2hfZGF0ZT4yMDAwLTEwLTAxPC9wdWJsaXNoX2RhdGU+PGRlc2NyaXB0aW9uPkFuIGluLWRlcHRoIGxvb2sgYXQgY3JlYXRpbmcgYXBwbGljYXRpb25zIHdpdGggWE1MLjwvZGVzY3JpcHRpb24+PC9ib29rPjwvY2F0YWxvZz4=";
    let decide = |content: &str| {
        let outcome = pdp.respond_to_json(&with_content(content)).unwrap().single().unwrap();
        (outcome.decision, outcome.status.code)
    };
    assert_eq!(decide(xml), (Decision::Permit, StatusCode::Ok));
    assert_eq!(decide(base64), (Decision::Permit, StatusCode::Ok));
    assert_eq!(decide(&xml.replace("Matthew", "Mark")), (Decision::Deny, StatusCode::Ok));
    let syntax = (Decision::Indeterminate, StatusCode::SyntaxError);
    for wrong in [
        "",
        " ",
        "catalog",
        "Y2F0YWxvZw==",
        "<catalog>",
        "<a/><b/>",
        "<a/>text",
        "text<a/>",
        "&lt;a/&gt;",
        "<!DOCTYPE a><a/>",
        "<!DOCTYPE a [<!ENTITY b \"c\">]><a>&b;</a>",
        // The content must declare its own namespaces.
        "<x:a/>",
        // Base64 must be complete and in the standard form.
        &base64[..40],
        &format!("{base64}\n"),
        &base64.replace('=', ""),
    ] {
        assert_eq!(decide(wrong), syntax, "{wrong}");
    }
    // Content in Base64 is refused if it declares an encoding other than UTF-8 or
    // uses one, because it would be read as the wrong characters.
    use base64::Engine;
    let encode = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let unsupported = (Decision::Indeterminate, StatusCode::ProcessingError);
    let declared = |encoding: &str| xml.replace("?>", &format!(" {encoding}?>"));
    assert_eq!(decide(&encode(declared("encoding=\"UTF-8\"").as_bytes())), (Decision::Permit, StatusCode::Ok));
    assert_eq!(decide(&encode(declared("encoding = 'utf-8'").as_bytes())), (Decision::Permit, StatusCode::Ok));
    assert_eq!(decide(&encode(format!("\u{feff}{xml}").as_bytes())), (Decision::Permit, StatusCode::Ok));
    for other in ["encoding=\"ISO-8859-1\"", "encoding='UTF-16'", "encoding = \"\u{e9}\"", "encoding", "encoding="] {
        assert_eq!(decide(&encode(declared(other).as_bytes())), unsupported, "{other}");
    }
    // Only `<?xml` followed by white space is a declaration. This is a processing
    // instruction with another name (XML 1.0, 2.6 and 2.8).
    let styled = format!("<?xml-stylesheet href='a' encoding='UTF-16'?>{}", xml.split_once("?>").unwrap().1);
    assert_eq!(decide(&styled), (Decision::Permit, StatusCode::Ok));
    assert_eq!(decide(&encode(styled.as_bytes())), (Decision::Permit, StatusCode::Ok));
    let utf_16: Vec<u8> = format!("\u{feff}{xml}").encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(decide(&encode(&utf_16)), unsupported);
    assert_eq!(decide(&encode(b"<a>\xe9</a>")), unsupported);
    // A string is already decoded, so the encoding that it declares has no effect.
    assert_eq!(decide(&declared("encoding=\"ISO-8859-1\"")), (Decision::Permit, StatusCode::Ok));
}

/// 3.3.3.
#[test]
fn the_namespaces_of_an_xpath_are_as_in_xml() {
    let long = "u".repeat(1025);
    let value = |namespaces: &str| {
        let value = format!(r#"{{"XPathCategory":"urn:c","Namespaces":[{namespaces}],"XPath":"/a:b/xml:c"}}"#);
        values(&format!(r#""DataType":"xpathExpression","Value":{value}"#)).map(drop)
    };
    let a = r#"{"Prefix":"a","Namespace":"urn:a"}"#;
    let xml = r#"{"Prefix":"xml","Namespace":"http://www.w3.org/XML/1998/namespace"}"#;
    assert_eq!(value(a), Ok(()), "`xml` need not be declared");
    assert_eq!(value(&format!("{a},{xml}")), Ok(()));
    assert_eq!(value(&format!(r#"{a},{{"Prefix":"b","Namespace":"urn:a"}},{{"Namespace":""}}"#)), Ok(()));
    let syntax = Err(StatusCode::SyntaxError);
    // A prefix is a name without a colon (Namespaces in XML 1.0, 3 and 4).
    for prefix in ["_x", "\u{e9}", "a-b.1", "XML", "xmla"] {
        assert_eq!(value(&format!(r#"{a},{{"Prefix":"{prefix}","Namespace":"urn:b"}}"#)), Ok(()), "{prefix}");
    }
    for prefix in ["a b", " b", "1", "p:q", ":", "-a", ".a", "a/b", "b=\\\"x\\\" c", "\u{d7}"] {
        assert_eq!(value(&format!(r#"{a},{{"Prefix":"{prefix}","Namespace":"urn:b"}}"#)), syntax, "{prefix}");
    }
    for wrong in [
        a.to_owned(),
        r#"{"Namespace":"urn:a"},{"Namespace":"urn:b"}"#.into(),
        r#"{"Prefix":"","Namespace":"urn:b"}"#.into(),
        r#"{"Prefix":"b","Namespace":""}"#.into(),
        r#"{"Prefix":"b"}"#.into(),
        r#"{"Prefix":"xmlns","Namespace":"urn:b"}"#.into(),
        r#"{"Prefix":"xml","Namespace":"urn:b"}"#.into(),
        r#"{"Prefix":"b","Namespace":"http://www.w3.org/XML/1998/namespace"}"#.into(),
        r#"{"Prefix":"b","Namespace":"http://www.w3.org/2000/xmlns/"}"#.into(),
        r#"{"Namespace":"http://www.w3.org/2000/xmlns/"}"#.into(),
    ] {
        assert_eq!(value(&format!("{a},{wrong}")), syntax, "{wrong}");
    }
    // An XPath with an undeclared prefix is an error, as in XML.
    assert_eq!(value(r#"{"Prefix":"b","Namespace":"urn:a"}"#), Err(StatusCode::ProcessingError));
    assert_eq!(value(&format!(r#"{a},{{"Prefix":"b","Namespace":"{long}"}}"#)), Err(StatusCode::ProcessingError));
    // Table 5: a request with an XPath needs the version, and the version must be a
    // known one.
    let whole: String = WHOLE.lines().filter(|line| !line.contains("XPathVersion")).collect();
    assert!(message(&whole).contains("XPathVersion"));
    assert_eq!(read(&WHOLE.replace("REC-xpath-19991116", "other")).err(), Some(StatusCode::ProcessingError));
}

/// The limits have the same meaning as for a request in XML.
#[test]
fn limits_hold() {
    let with = |change: fn(&mut Limits)| {
        let mut limits = Limits::requests();
        change(&mut limits);
        move |json: &str| Request::from_json(json, &limits).map(drop).map_err(|status| status.code)
    };
    let small = r#"{"Request":{"Resource":[{"Attribute":[{"AttributeId":"a","Value":["b",1,true]}]}]}}"#;
    let limit = Err(StatusCode::ProcessingError);
    assert_eq!(small.len(), 83);
    assert_eq!(with(|limits| limits.document_bytes = 83)(small), Ok(()));
    assert_eq!(with(|limits| limits.document_bytes = 82)(small), limit);
    // The outer object, the request, an array, and an object. Then again an array
    // and an object, the identifier, and an array of three values.
    assert_eq!(with(|limits| limits.nodes = 11)(small), Ok(()));
    assert_eq!(with(|limits| limits.nodes = 10)(small), limit);
    assert_eq!(with(|limits| limits.depth = 7)(small), Ok(()));
    assert_eq!(with(|limits| limits.depth = 6)(small), limit);
    // Brackets and commas inside a string don't count.
    let quoted = small.replace("\"b\"", r#""[[[[[,,:\"{{{\\""#);
    assert_eq!(with(|limits| (limits.nodes, limits.depth) = (11, 7))(&quoted), Ok(()));

    // The nodes of contents, the parts of names, and the parts of XPaths are all
    // counted together with the JSON values.
    let content = r#"{"Request":{"Resource":[{"Content":"<a b='c'>d<e/></a>"},{"Content":"<a b='c'>d<e/></a>"}]}}"#;
    // 7 JSON values, and for each content a document, an attribute, two elements,
    // and a text.
    assert_eq!(with(|limits| limits.nodes = 17)(content), Ok(()));
    assert_eq!(with(|limits| limits.nodes = 16)(content), limit);
    let parts = |data: &str, value: &str| {
        format!(
            r#"{{"Request":{{{VERSION},"Resource":[{{"Attribute":[{{"AttributeId":"a","DataType":"{data}","Value":[{value}]}}]}}]}}}}"#
        )
    };
    let names = parts("x500Name", r#""a=,b=,c=","a=""#);
    assert_eq!(with(|limits| limits.nodes = 16)(&names), Ok(()));
    assert_eq!(with(|limits| limits.nodes = 15)(&names), limit);
    let paths = parts("xpathExpression", r#"{"XPathCategory":"Resource","XPath":"/a/b/c"}"#);
    assert_eq!(with(|limits| limits.nodes = 16)(&paths), Ok(()));
    assert_eq!(with(|limits| limits.nodes = 15)(&paths), limit);

    // A number with an exponent can be longer than its text.
    let long = small.replace("[\"b\",1,true]", "[1e7,1e4095,1e16]");
    assert_eq!(with(|limits| limits.nodes = 11 + 511 + 2)(&long), Ok(()));
    assert_eq!(with(|limits| limits.nodes = 11 + 511 + 1)(&long), limit);
    let many = small.replace("[\"b\",1,true]", &format!("[{}1]", "1e4095,".repeat(400)));
    assert_eq!(with(|_| ())(&many), limit);

    // The limits for XML also apply to content.
    let deep = |depth: usize| with_content(&("<a>".repeat(depth) + &"</a>".repeat(depth)));
    assert_eq!(with(|_| ())(&deep(100)), Ok(()));
    assert_eq!(with(|_| ())(&deep(101)), limit);
    let wide = |count: usize| {
        let attributes: String = (0..count).map(|at| format!(" a{at}=''")).collect();
        with_content(&format!("<a{attributes}/>"))
    };
    assert_eq!(with(|_| ())(&wide(128)), Ok(()));
    assert_eq!(with(|_| ())(&wide(129)), limit);
    let namespaces = |count: usize| {
        let all = (0..count).map(|at| format!(r#"{{"Prefix":"p{at}","Namespace":"urn:{at}"}}"#));
        let all = all.collect::<Vec<_>>().join(",");
        parts("xpathExpression", &format!(r#"{{"XPathCategory":"Resource","Namespaces":[{all}],"XPath":"/a"}}"#))
    };
    assert_eq!(with(|_| ())(&namespaces(128)), Ok(()));
    assert_eq!(with(|_| ())(&namespaces(129)), limit);

    // The parser isn't recursive, so a deep document can't overflow the stack.
    for piece in ["[", "{\"a\":", "{\"Request\":", "[{\"Value\":"] {
        let deep = piece.repeat(100_000);
        assert_eq!(read(&deep).err(), Some(StatusCode::ProcessingError));
        let mut limits = Limits::requests();
        limits.depth = usize::MAX;
        limits.nodes = u32::MAX;
        for json in [deep.clone(), values_of(&deep)] {
            let read = Request::from_json(&json, &limits).map(drop).map_err(|status| status.code);
            assert_eq!(read, Err(StatusCode::SyntaxError), "{piece}");
        }
    }
}

fn values_of(value: &str) -> String {
    format!(r#"{{"Request":{{"Resource":[{{"Attribute":[{{"AttributeId":"a","Value":{value}}}]}}]}}}}"#)
}

/// The parser never panics, and every text that it accepts is also valid for
/// another JSON parser.
#[test]
fn whatever_is_accepted_is_json() {
    let mut state = 1_u64;
    let mut below = |end: usize| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (state >> 33) as usize % end
    };
    let pieces =
        ["\"", "\\", "{", "}", "[", "]", ",", ":", "-0", "1e9", "null", "\\ud800", "<", "Category", "\u{1}", " ", "é"];
    let whole: Vec<char> = WHOLE.chars().collect();
    let mut accepted = 0;
    for round in 0..30_000 {
        let mut text = whole.clone();
        for _ in 0..1 + round % 3 {
            let at = below(text.len());
            let to = (at + below(4)).min(text.len());
            let piece = pieces[below(pieces.len())];
            text.splice(at..to, piece.chars().filter(|_| round % 2 == 0));
        }
        let text: String = text.into_iter().collect();
        if read(&text).is_ok() {
            accepted += 1;
            serde_json::from_str::<Json>(&text).unwrap_or_else(|error| panic!("{error}\n{text}"));
        }
    }
    assert!((500..25_000).contains(&accepted), "{accepted}");
}

/// A request that can't be read gives a response, as in XML.
#[test]
fn what_cannot_be_read_is_indeterminate() {
    let mut limits = Limits::requests();
    limits.document_bytes = 200;
    let permit = policy("p", "deny-overrides", &rule("Permit", ""));
    let pdp = Pdp::builder().root(permit).request_limits(limits).build().unwrap();
    let ask = |json: &str| {
        let outcome = pdp.respond_to_json(json).unwrap().single().unwrap();
        (outcome.decision, outcome.status.code)
    };
    let good = r#"{"Request":{"Resource":[{}]}}"#;
    assert_eq!(ask(good), (Decision::Permit, StatusCode::Ok));
    assert_eq!(ask("{"), (Decision::Indeterminate, StatusCode::SyntaxError));
    assert_eq!(ask(&(good.to_owned() + &" ".repeat(200))), (Decision::Indeterminate, StatusCode::ProcessingError));
    // The message says where the error is, and never quotes a long text in full.
    let long = "x".repeat(100_000);
    for json in [
        format!(r#"{{"{long}":1}}"#),
        format!(r#"{{"Request":"{long}"}}"#),
        values_of(&format!(r#""a","DataType":"{long}""#)),
        values_of(&format!(r#""{long}","DataType":"integer""#)),
        format!(r#"{{"Request":{{"Category":[{{"CategoryId":"{long}","Content":"{long}"}}]}}}}"#),
    ] {
        assert!(message(&json).len() < 1000, "{}", message(&json));
    }
    let twice = "{\"Request\":\n{\"Resource\":[],\"Resource\":[]}}";
    assert_eq!(
        message(twice),
        "the request was refused: Syntax error: a Request object has the member \"Resource\" twice at line 2 column 25"
    );
}

/// Compares a complete result with the members that 5.2 defines.
#[test]
fn a_response_has_every_part() {
    let designator = subject("team", false);
    let duty = |element: &str, id: &str, on: &str, rest: &str| {
        format!(
            r#"<{element}Expressions><{element}Expression {id}="tell" {on}="Permit">{rest}</{element}Expression></{element}Expressions>"#
        )
    };
    let assign = |more: &str, value: &str| {
        format!(r#"<AttributeAssignmentExpression AttributeId="x" {more}>{value}</AttributeAssignmentExpression>"#)
    };
    let duties = duty(
        "Obligation",
        "ObligationId",
        "FulfillOn",
        &[
            assign(r#"Category="Resource" Issuer="i""#, &designator),
            assign("", &typed("integer", "9007199254740993")),
            assign("", &typed("double", "15")),
            assign("", &typed("boolean", "1")),
            assign("", &typed("date", "2026-12-24")),
        ]
        .concat(),
    ) + &duty("Advice", "AdviceId", "AppliesTo", "");
    let inner = policy("urn:p", "deny-overrides", &(rule("Permit", "") + &duties));
    let pdp = load(&set("urn:s", "deny-overrides", &inner)).unwrap();
    let mut team = Attribute::new("team", vec!["a \"quoted\" \\ \u{1} é\n".into()]).unwrap();
    team.include_in_result = true;
    team.issuer = Some("i".into());
    let mut request = Request::new();
    let mut group = Attributes::new(category::SUBJECT);
    group.reference = Some("s".into());
    group.attributes.push(team);
    request.groups.push(group);
    request.return_policy_ids = true;
    let json = pdp.respond(&request).unwrap().to_json().unwrap();
    let xs = |kind: &str| format!("http://www.w3.org/2001/XMLSchema#{kind}");
    let text = r#""a \"quoted\" \\ \u0001 é\n""#;
    let expected = format!(
        r#"{{"Response":[{{"Decision":"Permit","Status":{{"StatusCode":{{"Value":"urn:oasis:names:tc:xacml:1.0:status:ok"}}}},"Obligations":[{{"Id":"tell","AttributeAssignment":[{{"AttributeId":"x","Category":"Resource","Issuer":"i","DataType":"{0}","Value":{text}}},{{"AttributeId":"x","DataType":"{1}","Value":9007199254740993}},{{"AttributeId":"x","DataType":"{2}","Value":1.5E1}},{{"AttributeId":"x","DataType":"{3}","Value":true}},{{"AttributeId":"x","DataType":"{4}","Value":"2026-12-24"}}]}}],"AssociatedAdvice":[{{"Id":"tell"}}],"Category":[{{"CategoryId":"{5}","Id":"s","Attribute":[{{"AttributeId":"team","Issuer":"i","IncludeInResult":true,"DataType":"{0}","Value":[{text}]}}]}}],"PolicyIdentifierList":{{"PolicyIdReference":[{{"Id":"urn:p","Version":"1.0"}}],"PolicySetIdReference":[{{"Id":"urn:s","Version":"1.0"}}]}}}}]}}"#,
        xs("string"),
        xs("integer"),
        xs("double"),
        xs("boolean"),
        xs("date"),
        category::SUBJECT,
    );
    assert_eq!(json, expected);
    serde_json::from_str::<Json>(&json).unwrap();
}

/// 5.2.3, together with the message.
#[test]
fn a_missing_attribute_is_named_in_json() {
    let designator = format!(
        r#"<AttributeDesignator Category="urn:c" AttributeId="urn:a" DataType="{STRING}" Issuer="i" MustBePresent="true"/>"#
    );
    let condition = apply("string-is-in", &[&string("x"), &designator]);
    let response = load(&policy("p", "deny-overrides", &rule("Permit", &condition))).unwrap().respond(&Request::new());
    let json: Json = serde_json::from_str(&response.unwrap().to_json().unwrap()).unwrap();
    let expected = format!(
        r#"{{"Decision":"Indeterminate","Status":{{"StatusMessage":"a required attribute is missing","StatusCode":{{"Value":"urn:oasis:names:tc:xacml:1.0:status:missing-attribute"}},"StatusDetail":[{{"Category":"urn:c","AttributeId":"urn:a","DataType":"{STRING}","Issuer":"i"}}]}}}}"#
    );
    assert_eq!(json["Response"][0], serde_json::from_str::<Json>(&expected).unwrap());
}

fn sent_back(request: &Request) -> Response {
    load(&policy("p", "deny-overrides", "")).unwrap().respond(request).unwrap()
}

/// Attributes that the evaluation leaves out, and one combined result for several,
/// are the same in JSON as in XML (4.2.1, and `CurrentTime::System`).
#[test]
fn a_combined_result_and_the_time_of_the_server_are_as_in_xml() {
    let json = r#"{"Request":{"CombinedDecision":true,"Resource":[{},{}],"Environment":[{"Attribute":[
        {"AttributeId":"urn:oasis:names:tc:xacml:1.0:environment:current-time","DataType":"time","Value":"01:00:00Z","IncludeInResult":true},
        {"AttributeId":"kept","Value":1,"IncludeInResult":true}]}]}}"#;
    for (time, sent) in [(CurrentTime::System, 1), (CurrentTime::RequestOrSystem, 2)] {
        let pdp = Pdp::builder().root(policy("p", "deny-overrides", &rule("Permit", ""))).current_time(time);
        let pdp = pdp.build().unwrap();
        let response: Json = serde_json::from_str(&pdp.respond_to_json(json).unwrap().to_json().unwrap()).unwrap();
        let results = response["Response"].as_array().unwrap();
        assert_eq!((results.len(), results[0]["Decision"].as_str()), (1, Some("Permit")));
        let single = pdp.respond_to_json(&json.replace("true,\"Resource\":[{},{}]", "false,\"Resource\":[{}]"));
        let single: Json = serde_json::from_str(&single.unwrap().to_json().unwrap()).unwrap();
        let attributes = &single["Response"][0]["Category"][0]["Attribute"];
        assert_eq!(attributes.as_array().map(Vec::len), Some(sent), "{attributes}");
    }
}

/// The attributes of a response have the same form as those of a request (5.2.1),
/// so they can be sent as a request again.
#[test]
fn what_is_sent_back_can_be_asked_again() {
    let mut json = WHOLE.replace("\"AttributeId\"", "\"IncludeInResult\": true, \"AttributeId\"");
    json = json.replace("\"IncludeInResult\": true, \"Value\"", "\"Value\"");
    let values = r#"[1.5, -2e-300, 1e300, 5]"#;
    json = json.replace("[1, 2]", values).replace("ReferenceId\": [\"subject\"]", "ReferenceId\": [\"custom\"]");
    let request = read(&json).unwrap();
    let response = sent_back(&request);
    let written: Json = serde_json::from_str(&response.to_json().unwrap()).unwrap();
    for (outcome, result) in response.results.iter().zip(written["Response"].as_array().unwrap()) {
        let again = format!(r#"{{"Request":{{{VERSION},"Category":{}}}}}"#, result["Category"]);
        let again = read(&again).unwrap_or_else(|code| panic!("{code:?}\n{again}"));
        assert_eq!(format!("{:?}", again.groups), format!("{:?}", outcome.attributes));
        assert!(!again.groups.is_empty());
    }
}

/// Doubles that the profile can't represent, and the maximum length of a response.
#[test]
fn what_json_cannot_hold_is_not_written() {
    let send = |value: Value| {
        let mut attribute = Attribute::new("a", vec![value]).unwrap();
        attribute.include_in_result = true;
        let mut request = Request::new();
        let mut group = Attributes::new("c");
        group.attributes.push(attribute);
        request.groups.push(group);
        sent_back(&request).to_json().map_err(|error| error.to_string())
    };
    for number in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0] {
        assert!(send(number.into()).unwrap_err().contains("JSON cannot hold"), "{number}");
    }
    for number in [0.0, f64::MIN_POSITIVE, 5e-324, f64::MAX, -1.0, 1e21, 0.1] {
        let json: Json = serde_json::from_str(&send(number.into()).unwrap()).unwrap();
        let written = &json["Response"][0]["Category"][0]["Attribute"][0]["Value"][0];
        assert_eq!(written.to_string().parse::<f64>().unwrap().to_bits(), number.to_bits());
    }
    // Each quotation mark is written as two bytes.
    assert!(send(Value::string(&"\"".repeat(8_000_000))).is_ok());
    assert!(send(Value::string(&"\"".repeat(8_400_000))).unwrap_err().contains("longer than"));
}
