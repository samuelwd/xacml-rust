//! Tests the type of a value without a `DataType`, and numbers in every form.

use xacml_rust::{DataType, Decision, StatusCode, Value, category};

use super::{values, values_of};
use crate::support::{V1, apply, load, policy, rule, typed};

/// 3.3.1 and 3.3.2.
#[test]
fn a_type_is_inferred_as_the_profile_says() {
    let strings = |texts: &[&str]| Ok(texts.iter().map(|text| Value::string(text)).collect::<Vec<_>>());
    let integers = |numbers: &[i64]| Ok(numbers.iter().copied().map(Value::from).collect::<Vec<_>>());
    let doubles = |numbers: &[f64]| Ok(numbers.iter().copied().map(Value::from).collect::<Vec<_>>());
    for (json, expected) in [
        (r#""a""#, strings(&["a"])),
        (r#""5""#, strings(&["5"])),
        ("true", Ok(vec![true.into()])),
        ("[true, false]", Ok(vec![true.into(), false.into()])),
        ("5", integers(&[5])),
        ("[5,-7 , 0]", integers(&[5, -7, 0])),
        ("9223372036854775807", integers(&[i64::MAX])),
        ("-9223372036854775808", integers(&[i64::MIN])),
        ("9223372036854775808", Ok(vec![Value::Integer(9_223_372_036_854_775_808_u64.into())])),
        // A number with an exponent and no decimal point is an integer unless its
        // value has a fraction.
        ("5e0", integers(&[5])),
        ("5E+2", integers(&[500])),
        ("-1e3", integers(&[-1000])),
        ("50e-1", integers(&[5])),
        ("1200E-02", integers(&[12])),
        ("0e5", integers(&[0])),
        ("0e-99999999999999999999", integers(&[0])),
        ("0E99999999999999999999", integers(&[0])),
        ("[1e3, 2, 30e-1]", integers(&[1000, 2, 3])),
        ("1e+21", Ok(vec![Value::parse(DataType::Integer, "1000000000000000000000").unwrap()])),
        ("5e-1", doubles(&[0.5])),
        ("50e-2", doubles(&[0.5])),
        ("5e-99999999999999999999", doubles(&[0.0])),
        ("[1e3, 5e-1]", doubles(&[1000.0, 0.5])),
        // A number written with a decimal point is a double, even if it's whole.
        ("5.0", doubles(&[5.0])),
        ("1.5e3", doubles(&[1500.0])),
        ("1.0E3", doubles(&[1000.0])),
        ("[1e3, 1000.0]", doubles(&[1000.0, 1000.0])),
        ("-0.5", doubles(&[-0.5])),
        ("[1, 2.5]", doubles(&[1.0, 2.5])),
        ("[2.5, 1]", doubles(&[2.5, 1.0])),
        ("0.1", doubles(&[0.1])),
        // Any other mixture becomes strings, each with its text as it was written.
        (r#"[1, "a"]"#, strings(&["1", "a"])),
        (r#"["a", 1.50, true, 1E3]"#, strings(&["a", "1.50", "true", "1E3"])),
        ("[1, true]", strings(&["1", "true"])),
        ("[false, 0.0]", strings(&["false", "0.0"])),
    ] {
        assert_eq!(values(&format!(r#""Value":{json}"#)), expected, "{json}");
    }
}

/// A rule denies an integer over 500. The test sends 1,000 in each form in which a
/// client's JSON library can write it, a larger number, and a list. If an integer
/// were read as a double, the rule would find no integer, and the decision would be
/// Permit.
#[test]
fn an_exponent_hides_no_amount_from_a_rule() {
    let amounts = format!(
        r#"<AttributeDesignator Category="{}" AttributeId="a" DataType="http://www.w3.org/2001/XMLSchema#integer" MustBePresent="false"/>"#,
        category::RESOURCE
    );
    let less = format!(r#"<Function FunctionId="{V1}integer-less-than"/>"#);
    let over = apply("urn:oasis:names:tc:xacml:3.0:function:any-of", &[&less, &typed("integer", "500"), &amounts]);
    let pdp = load(&policy("p", "permit-unless-deny", &rule("Deny", &over))).unwrap();
    let decide = |value: &str| {
        let outcome = pdp.respond_to_json(&values_of(value)).unwrap().single().unwrap();
        (outcome.decision, outcome.status.code)
    };
    for amount in ["1000", "1e3", "1E3", "1e+3", "10e2", "10000e-1", "1e+21", "[1,1e3]"] {
        assert_eq!(decide(amount), (Decision::Deny, StatusCode::Ok), "{amount}");
        let typed = format!(r#"{amount},"DataType":"integer""#);
        assert_eq!(decide(&typed), (Decision::Deny, StatusCode::Ok), "{typed}");
    }
    assert_eq!(decide("5e2"), (Decision::Permit, StatusCode::Ok));
    // According to the profile, this number is a double (3.3.1, table 1).
    assert_eq!(decide("1000.0"), (Decision::Permit, StatusCode::Ok));
}

/// Numbers that the profile excludes (3.3.4), in every form, and numbers that are
/// out of range.
#[test]
fn a_number_that_cannot_be_is_an_error() {
    for number in ["-0", "-0.0", "-0e5", "-0.00E-3", "-1e-400", "1.0e400", "[1, -0]", "[\"a\", -0.0]"] {
        for data in ["", r#""DataType":"double","#] {
            assert_eq!(values(&format!(r#"{data}"Value":{number}"#)), Err(StatusCode::SyntaxError), "{data}{number}");
        }
    }
    for text in ["NaN", "INF", "-INF", "-0", "-0.0", "1e400"] {
        let read = values(&format!(r#""DataType":"double","Value":"{text}""#));
        assert_eq!(read, Err(StatusCode::SyntaxError), "{text}");
    }
    // The maximum number of digits of an integer, and one more.
    let long = "-".to_owned() + &"9".repeat(4096);
    assert_eq!(values(&format!(r#""Value":{long}"#)).unwrap()[0].to_string(), long);
    assert_eq!(values(&format!(r#""Value":{long}9"#)), Err(StatusCode::SyntaxError));
    // The same limit applies to a number with an exponent, which is refused before
    // its zeros are written out.
    assert_eq!(values(r#""Value":1e4095"#).unwrap()[0].to_string(), "1".to_owned() + &"0".repeat(4095));
    assert_eq!(values(r#""Value":-0e4096"#), Err(StatusCode::SyntaxError));
    for long in ["1e4096", "10e4095", "-1E+4096", "1e99999999", "1e999999999999", "7e99999999999999999999999"] {
        for data in ["", r#""DataType":"integer","#, r#""DataType":"double","#] {
            assert_eq!(values(&format!(r#"{data}"Value":{long}"#)), Err(StatusCode::SyntaxError), "{data}{long}");
        }
    }
    // Next to a double, the same digits are read as a double, which is out of
    // range.
    assert_eq!(values(&format!(r#""Value":[{long},0.5]"#)), Err(StatusCode::SyntaxError));
    // These are all digits of the double that is written as 0.1.
    let near = "0.1000000000000000055511151231257827021181583404541015625";
    assert_eq!(values(&format!(r#""Value":{near}"#)), Ok(vec![Value::Double(0.1)]));
    for no_number in ["01", "+1", "1.", ".5", "1e", "NaN", "Infinity", "-", "0x1", "1_0"] {
        assert_eq!(values(&format!(r#""Value":{no_number}"#)), Err(StatusCode::SyntaxError), "{no_number}");
    }
}
