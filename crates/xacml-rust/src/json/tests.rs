//! Tests that values are read the same from XML and from JSON, for every type
//! except XPath expressions.

use crate::datatype::DataType;
use crate::generate::{OWN_TYPES, TEXTS};
use crate::testing::{compare_requests, compare_with_json};
use crate::xml::{Limits, escape};

fn request(values: &[(DataType, &str)]) -> String {
    let values = values.iter().map(|(data, text)| {
        let mut escaped = String::new();
        escape(text, |piece| escaped.push_str(piece));
        format!(r#"<AttributeValue DataType="{}">{escaped}</AttributeValue>"#, data.uri())
    });
    format!(
        r#"<Request xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" ReturnPolicyIdList="false" CombinedDecision="false"><Attributes Category="c"><Attribute AttributeId="a" IncludeInResult="false">{}</Attribute></Attributes></Request>"#,
        values.collect::<String>()
    )
}

/// Tests each text of each type alone, all texts of a type together, and all
/// texts of all types together, in many ways to write them in JSON.
/// `compare_requests` fails if a value is read differently in XML and in JSON.
/// Texts that one of the formats doesn't support are only tested alone.
#[test]
fn every_value_is_the_same_in_xml_and_in_json() {
    let limits = Limits::requests();
    let mut compared = 0;
    let mut compare = |values: &[(DataType, &str)]| {
        // The numbers select a `Style`: bits 0 to 6 in all combinations, first
        // without and then with bit 8, which writes integers with an exponent.
        for way in (0..128).chain(256..384) {
            let json =
                compare_requests(&request(values), &limits, &*OWN_TYPES, way).unwrap_or_else(|error| panic!("{error}"));
            compared += u32::from(json.is_some());
        }
    };
    let mut all = Vec::new();
    for (data, texts) in *TEXTS {
        let values: Vec<_> = texts.iter().map(|text| (data, *text)).collect();
        // XML has no way to write U+0000, and JSON does not support some doubles.
        let kept = |(_, text): &(DataType, &str)| !text.contains('\0') && !["NaN", "INF", "-INF", "-0"].contains(text);
        for value in &values {
            compare(&[*value]);
        }
        let kept: Vec<_> = values.into_iter().filter(kept).collect();
        compare(&kept);
        all.extend(kept);
    }
    // Sorting by length mixes the types, so that most values are next to values
    // of other types.
    all.sort_by_key(|(_, text)| text.len());
    compare(&all);
    assert!(compared > 256 * 150, "{compared}");
}

/// Tests that a text that isn't valid for its type is rejected in both formats.
#[test]
fn a_wrong_value_is_refused_in_json_too() {
    for (data, text) in [
        (DataType::Integer, "1.0"),
        (DataType::Integer, "1e3"),
        (DataType::Integer, "1_000"),
        (DataType::Boolean, "True"),
        (DataType::Double, "infinity"),
        (DataType::Double, "0x1"),
        (DataType::Date, "2026-02-30"),
        (DataType::AnyUri, "a b"),
        (DataType::DnsName, "1.2.3.4"),
        (DataType::Rfc822Name, "nobody"),
        (DataType::X500Name, "nobody"),
    ] {
        for way in 0..128 {
            let json = compare_with_json(&request(&[(data, text)]), &Limits::requests(), way).unwrap().unwrap();
            assert!(crate::Request::from_json(&json, &Limits::requests()).is_err(), "{json}");
        }
    }
}
