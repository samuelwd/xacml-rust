//! Expressions that continue after a part of them found nothing. Every part of an
//! XPath must then cost steps or be skipped for each node, and so must every search
//! in an empty bag for each value. Otherwise they take time that isn't counted.

use xacml_rust::{CustomDataType, InvalidValue};

use super::{
    ONE, STRING, Shape, TWO, V1, about, apply, attribute, denies, finds, many, policy, rule, selects, set, string,
};
use crate::support::subject;

const WORD: &str = "urn:example:word";

/// A data type without an index, because there is no hash for its values.
#[derive(PartialEq)]
pub struct Word(String);

impl std::fmt::Display for Word {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(&self.0)
    }
}

impl CustomDataType for Word {
    const IDENTIFIER: &'static str = WORD;
    const FUNCTION_PREFIX: &'static str = WORD;

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        Ok(Word(text.to_owned()))
    }
}

pub const NOTHING_SHAPES: [&str; 7] = [
    "many predicates after a step to nothing",
    "many steps after a step to nothing",
    "many predicates of nothing",
    "many expressions from nothing",
    "many values in all-of-all with nothing",
    "many values in an intersection with nothing",
    "many values to find in nothing",
];

pub fn nothing_shape(name: &str) -> Shape {
    let content = format!("<r xmlns=\"\">{}</r>", "<a/>".repeat(60_000));
    // The predicate is evaluated for each `a`. It has as many parts as fit in the
    // 4,096 bytes that an XPath can have.
    let from_each = |version: &str, start: &str, part: &str| {
        let path = format!("/r/a[{start}{}]", part.repeat((4096 - 6 - start.len()) / part.len()));
        Shape { policies: selects(version, &path), request: about("", &content, "") }
    };
    match name {
        "many predicates after a step to nothing" => {
            let path = |index: usize| finds(&format!("/r/a/b{}[{index}]", "[a]".repeat(1350)));
            Shape { policies: denies(&apply("or", &[&many(40, path)])), request: about("", &content, "") }
        }
        "many steps after a step to nothing" => from_each(ONE, "b", "/a"),
        "many predicates of nothing" => from_each(ONE, "(b)", "[1]"),
        "many expressions from nothing" => from_each(TWO, "(b)", "/(a)"),
        "many values in all-of-all with nothing" => many_values(&|none| {
            let equal = format!(r#"<Function FunctionId="{V1}string-equal"/>"#);
            apply("not", &[&apply("all-of-all", &[&equal, &subject("team", false), none])])
        }),
        "many values in an intersection with nothing" => many_values(&|none| {
            let both = apply("string-intersection", &[&subject("team", false), none]);
            apply("string-is-in", &[&string("x"), &both])
        }),
        "many values to find in nothing" => {
            let shape = many_values(&|none| {
                let team = subject("team", false);
                apply("string-at-least-one-member-of", &[&team, none])
            });
            let own = |text: String| text.replace(&format!("{V1}string"), WORD).replace(STRING, WORD);
            Shape { policies: shape.policies.into_iter().map(own).collect(), request: own(shape.request) }
        }
        other => panic!("{other}"),
    }
}

/// Returns a shape whose references lead to one policy in 65,536 ways, so it's
/// evaluated that often unless the budget ends first. Its condition uses one
/// attribute with many values, and another that is missing from the request.
fn many_values(condition: &dyn Fn(&str) -> String) -> Shape {
    let one = rule("Deny", &condition(&subject("none", false)));
    let mut policies = vec![policy("p", "deny-overrides", &one)];
    let mut below = "<PolicyIdReference>p</PolicyIdReference>".repeat(16);
    for index in 0..3 {
        policies.push(set(&format!("s{index}"), "deny-overrides", &below));
        below = format!("<PolicySetIdReference>s{index}</PolicySetIdReference>").repeat(16);
    }
    policies.insert(0, set("root", "deny-overrides", &below));
    let values = many(20_000, |index| string(&index.to_string()));
    Shape { policies, request: about("", "", &attribute("team", &values)) }
}
