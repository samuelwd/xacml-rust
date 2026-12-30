//! Tests `<Match>` (core spec 5.9 and 7.6): the arguments and result type of its
//! function.

use xacml_rust::{DataType, Decision, LoadErrorKind, Request, Value, category};

use crate::support::{V1, decide, load, policy, rule};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

/// Returns a policy that permits if the match is true.
fn matching(function: &str, data: DataType, literal: &str) -> String {
    let (uri, subject) = (data.uri(), category::SUBJECT);
    let target = format!(
        r#"<Target><AnyOf><AllOf><Match MatchId="{function}"><AttributeValue DataType="{uri}">{literal}</AttributeValue>
            <AttributeDesignator Category="{subject}" AttributeId="a" DataType="{uri}" MustBePresent="false"/>
            </Match></AllOf></AnyOf></Target>"#
    );
    policy("p", "deny-overrides", &rule("Permit", "")).replacen("<Target/>", &target, 1)
}

/// Core spec 7.6: "The attribute value specified in the matching element
/// SHALL be supplied to the MatchId function as its first argument."
#[test]
fn the_policys_value_is_the_first_argument() {
    use DataType::{Integer, String};
    for (function, data, literal, value, holds) in [
        (format!("{V3}string-starts-with"), String, "pay", "payments", true),
        (format!("{V3}string-starts-with"), String, "payments", "pay", false),
        (format!("{V3}string-contains"), String, "men", "payments", true),
        (format!("{V3}string-contains"), String, "payments", "men", false),
        (format!("{V1}string-regexp-match"), String, "p.*", "payments", true),
        (format!("{V1}string-regexp-match"), String, "payments", "p.*", false),
        (format!("{V1}integer-greater-than"), Integer, "5", "3", true),
        (format!("{V1}integer-greater-than"), Integer, "3", "5", false),
        (format!("{V1}integer-less-than-or-equal"), Integer, "3", "5", true),
        (format!("{V1}integer-less-than-or-equal"), Integer, "5", "3", false),
    ] {
        let request = Request::new().with(category::SUBJECT, "a", [Value::parse(data, value).unwrap()]);
        let expected = if holds { Decision::Permit } else { Decision::NotApplicable };
        assert_eq!(decide(&matching(&function, data, literal), &request), expected, "{function} {literal} {value}");
    }
}

/// Core spec 7.6: the function takes two arguments and returns a boolean.
#[test]
fn a_match_needs_a_function_that_gives_a_boolean() {
    assert!(load(&matching(&format!("{V1}integer-equal"), DataType::Integer, "1")).is_ok());
    for function in ["integer-add", "integer-subtract", "integer-abs"] {
        let refused = load(&matching(&format!("{V1}{function}"), DataType::Integer, "1")).err().map(|error| error.kind);
        assert_eq!(refused, Some(LoadErrorKind::Type), "{function}");
    }
}
