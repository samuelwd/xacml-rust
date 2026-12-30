//! Requests in JSON.

use super::{Shape, many, permits};

pub const JSON_SHAPES: [&str; 13] = [
    "JSON: many values",
    "JSON: many strings in a mixed array",
    "JSON: many attributes",
    "JSON: many categories with nothing in them",
    "JSON: many references with nothing in them",
    "JSON: many paths, each in many namespaces",
    "JSON: a long namespace in many paths",
    "JSON: many contents",
    "JSON: a large content",
    "JSON: a large content in Base64",
    "JSON: names of many parts",
    "JSON: a text to escape in many results",
    "JSON: as many long exponents as may be",
];

pub fn json_shape(name: &str) -> Shape {
    use base64::Engine;
    let request = |members: &str| {
        let version = r#""XPathVersion":"http://www.w3.org/TR/1999/REC-xpath-19991116""#;
        Shape { policies: permits(), request: format!(r#"{{"Request":{{{version},{members}}}}}"#) }
    };
    let list = |count: usize, one: &str| vec![one; count].join(",");
    let attribute =
        |members: &str| request(&format!(r#""AccessSubject":[{{"Attribute":[{{"AttributeId":"team",{members}}}]}}]"#));
    let content = |content: &str| request(&format!(r#""AccessSubject":[{{"Content":"{content}"}}]"#));
    let paths = |namespaces: &str, path: &str, count: usize| {
        let one = format!(r#"{{"XPathCategory":"Resource","Namespaces":[{namespaces}],"XPath":"{path}"}}"#);
        attribute(&format!(r#""DataType":"xpathExpression","Value":[{}]"#, list(count, &one)))
    };
    match name {
        "JSON: many values" => attribute(&format!(r#""Value":[{}]"#, list(199_000, "1"))),
        "JSON: many strings in a mixed array" => attribute(&format!(r#""Value":[1,{}]"#, list(199_000, "\"\""))),
        "JSON: many attributes" => {
            let all = list(65_000, r#"{"AttributeId":"","Value":1}"#);
            request(&format!(r#""AccessSubject":[{{"Attribute":[{all}]}}]"#))
        }
        "JSON: many categories with nothing in them" => request(&format!(r#""Action":[{}]"#, list(199_000, "{}"))),
        "JSON: many references with nothing in them" => {
            request(&format!(r#""Action":[{{}}],"MultiRequests":{{"RequestReference":[{}]}}"#, list(199_000, "{}")))
        }
        "JSON: many paths, each in many namespaces" => {
            let namespaces = many(128, |at| format!(r#"{{"Prefix":"p{at}","Namespace":"u"}},"#));
            paths(namespaces.trim_end_matches(','), "p127:a", 500)
        }
        "JSON: a long namespace in many paths" => {
            let namespace = format!(r#"{{"Prefix":"z","Namespace":"{}"}}"#, "u".repeat(1000));
            paths(&namespace, &"/z:b".repeat(1000), 190)
        }
        "JSON: many contents" => {
            let all = list(39_000, r#"{"Content":"<a/>"}"#);
            request(&format!(r#""Category":[{}]"#, all.replace("{", r#"{"CategoryId":"c","#)))
        }
        "JSON: a large content" => content(&format!("<a>{}</a>", "<b c='\\u0064'/>".repeat(65_000))),
        "JSON: a large content in Base64" => {
            let xml = format!("<a>{}</a>", "<b c=''/>".repeat(65_000));
            content(&base64::engine::general_purpose::STANDARD.encode(xml))
        }
        "JSON: names of many parts" => {
            attribute(&format!(r#""DataType":"x500Name","Value":"{}""#, list(190_000, "a=")))
        }
        "JSON: a text to escape in many results" => {
            let long = r#"\""#.repeat(5_000);
            let all = list(1000, "{}");
            request(&format!(
                r#""Action":[{all}],"Resource":[{{"Attribute":[{{"AttributeId":"a","IncludeInResult":true,"Value":"{long}"}}]}}]"#
            ))
        }
        // One more value would exceed the limit on nodes.
        "JSON: as many long exponents as may be" => {
            attribute(&format!(r#""IncludeInResult":true,"Value":[{}]"#, list(390, "1e4095")))
        }
        other => panic!("{other}"),
    }
}
