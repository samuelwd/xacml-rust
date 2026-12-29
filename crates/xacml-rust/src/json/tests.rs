//! Values of every type in XML and in JSON.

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

/// Every text of every type alone, all of a type together, and all of all.
/// `compare_requests` fails when one is read as another value, in any way to
/// write it.
#[test]
fn every_value_is_the_same_in_xml_and_in_json() {
    let limits = Limits::requests();
    let mut compared = 0;
    let mut compare = |values: &[(DataType, &str)]| {
        // The last bit says how an integer is written.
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
    // One after the other of each type.
    all.sort_by_key(|(_, text)| text.len());
    compare(&all);
    assert!(compared > 256 * 150, "{compared}");
}

/// The texts that a type does not allow are refused in both.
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
