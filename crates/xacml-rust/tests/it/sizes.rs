//! Tests that the sizes that custom types report count toward the budget, however
//! wrong they are.

use std::fmt;

use xacml_rust::{
    Arguments, CustomDataType, CustomFunction, DataType, ExpressionType, ExpressionValue, FunctionError, InvalidValue,
    Pdp, Request, Value, category,
};

use crate::support::{STRING, apply, policy, rule, subject, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

/// A number that reports a size of `SIZE` bytes.
#[derive(PartialEq)]
struct Claims<const SIZE: usize>(usize);

impl<const SIZE: usize> fmt::Display for Claims<SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<const SIZE: usize> CustomDataType for Claims<SIZE> {
    const IDENTIFIER: &'static str = "urn:example:claims";
    const FUNCTION_PREFIX: &'static str = "urn:example:function:claims";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        text.parse().map(Claims).map_err(|_| "no number".into())
    }

    fn size(&self) -> usize {
        SIZE
    }
}

/// Returns the bag that it's called with.
struct Same(DataType);

impl CustomFunction for Same {
    fn identifier(&self) -> &str {
        "urn:example:function:same"
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        vec![ExpressionType::Bag(self.0)]
    }

    fn result(&self) -> ExpressionType {
        ExpressionType::Bag(self.0)
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        Ok(ExpressionValue::Bag(arguments.bag(0)?.to_vec()))
    }
}

/// Asserts that the budget stops every way of searching for a value or passing it
/// on.
fn stops<const SIZE: usize>() {
    let data = DataType::of::<Claims<SIZE>>();
    let own = |name: &str| format!("urn:example:function:claims-{name}");
    let bag = |name: &str| subject(name, false).replace(STRING, "urn:example:claims");
    let one = r#"<AttributeValue DataType="urn:example:claims">9</AttributeValue>"#;
    let equal = format!(r#"<Function FunctionId="{}"/>"#, own("equal"));
    let size = |bag: &str| apply("integer-equal", &[&apply(&own("bag-size"), &[bag]), &typed("integer", "0")]);
    for condition in [
        apply(&own("is-in"), &[one, &bag("few")]),
        apply(&own("is-in"), &[one, &bag("many")]),
        apply(&own("equal"), &[one, &apply(&own("one-and-only"), &[&bag("one")])]),
        apply(&format!("{V3}any-of-any"), &[&equal, &bag("many"), &bag("others")]),
        apply(&format!("{V3}any-of"), &[&equal, one, &bag("others")]),
        apply(&own("at-least-one-member-of"), &[&bag("many"), &bag("others")]),
        apply(&own("subset"), &[&bag("many"), &bag("others")]),
        apply(&own("set-equals"), &[&bag("many"), &bag("others")]),
        size(&apply(&own("intersection"), &[&bag("many"), &bag("others")])),
        size(&apply(&own("union"), &[&bag("many"), &bag("others")])),
        size(&apply("urn:example:function:same", &[&bag("few")])),
        size(&apply("urn:example:function:same", &[&bag("many")])),
    ] {
        let pdp = Pdp::builder()
            .data_type::<Claims<SIZE>>()
            .function(Same(data))
            .root(policy("p", "permit-overrides", &rule("Permit", &condition)))
            .build()
            .unwrap_or_else(|error| panic!("{condition}: {error}"));
        let values = |numbers: std::ops::Range<usize>| numbers.map(|at| Value::custom(Claims::<SIZE>(at)));
        let request = Request::new()
            .with(category::SUBJECT, "one", values(0..1))
            .with(category::SUBJECT, "few", values(0..3))
            .with(category::SUBJECT, "many", values(0..300))
            .with(category::SUBJECT, "others", values(400..700));
        assert!(pdp.decide(&request).is_err(), "{SIZE}: {condition}");
    }
}

#[test]
fn a_size_past_all_bounds_stops_the_evaluation() {
    // In 64-bit arithmetic that wraps around, 16 times the first size would be 0,
    // and 16 times the second would be 16.
    stops::<{ 1 << 60 }>();
    stops::<{ (1 << 60) + 1 }>();
    stops::<{ usize::MAX / 16 }>();
    stops::<{ usize::MAX / 2 }>();
    stops::<{ usize::MAX }>();
}
