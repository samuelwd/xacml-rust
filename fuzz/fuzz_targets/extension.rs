//! Generates a policy and a request with a custom data type and custom functions,
//! and the same ones with `string`, and compares the answers.
//!
//! The target fails if the library panics, or if the two answers differ. It also
//! fails if a function that returns a value of the wrong type isn't treated like
//! one that fails, if an optimization gives a different answer than the plain
//! evaluation, or if a type that reports a wrong size changes an answer.
//! `fuzz/README.md` describes how to run it.

#![no_main]

mod choices;

use std::fmt;

use choices::Choices;
use xacml_rust::{
    Arguments, Attribute, Attributes, CustomDataType, CustomFunction, DataType, ExpressionType, ExpressionValue,
    FunctionError, InvalidValue, Pdp, Request, Value, category,
};

const BUDGET: u64 = 2_000_000;
/// The maximum depth of nested expressions.
const DEEPEST: usize = 4;

/// The texts of all values. Two of them are the same string (core spec 7.1.1). For
/// some texts, the custom functions fail or return a wrong type. For the others, they
/// return the text, repeat it, or tell whether it's longer than one byte.
const TEXTS: [&str; 9] = ["", "a", "é", "e\u{301}", "abc", "wrong", "failed", "of any", " b\u{fc}&<\"]]>\r\t"];

/// A text that is compared like a string. It reports a size of `SIZE` bytes, or its
/// real size if `SIZE` is 0.
struct Own<const SIZE: usize>(String);

impl<const SIZE: usize> PartialEq for Own<SIZE> {
    fn eq(&self, other: &Self) -> bool {
        Value::string(&self.0) == Value::string(&other.0)
    }
}

impl<const SIZE: usize> fmt::Display for Own<SIZE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<const SIZE: usize> CustomDataType for Own<SIZE> {
    const IDENTIFIER: &'static str = "urn:example:own";
    const FUNCTION_PREFIX: &'static str = "urn:example:function:own";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        Ok(Own(text.to_owned()))
    }

    fn size(&self) -> usize {
        if SIZE == 0 { self.0.len() } else { SIZE }
    }
}

/// The type that a policy and a request use, and how it's written.
struct Kind {
    data: DataType,
    identifier: &'static str,
    prefix: &'static str,
    make: fn(&str) -> Value,
}

const STRING: Kind = Kind {
    data: DataType::String,
    identifier: "http://www.w3.org/2001/XMLSchema#string",
    prefix: "urn:oasis:names:tc:xacml:1.0:function:string",
    make: |text| Value::string(text),
};

fn own<const SIZE: usize>() -> Kind {
    Kind {
        data: DataType::of::<Own<SIZE>>(),
        identifier: Own::<SIZE>::IDENTIFIER,
        prefix: Own::<SIZE>::FUNCTION_PREFIX,
        make: |text| Value::custom(Own::<SIZE>(text.to_owned())),
    }
}

/// A value of the type, a bag of such values, or a boolean.
#[derive(Clone, Copy, PartialEq)]
enum Of {
    One,
    Bag,
    Truth,
}

/// The custom functions: their names, their parameters, and their results.
const FUNCTIONS: [(&str, &[Of], Of); 5] = [
    ("echo", &[Of::One], Of::One),
    ("first", &[Of::Bag, Of::One], Of::One),
    ("twice", &[Of::One], Of::Bag),
    ("is-long", &[Of::One], Of::Truth),
    ("has-long", &[Of::Bag], Of::Truth),
];

struct Function {
    name: usize,
    identifier: String,
    data: DataType,
    make: fn(&str) -> Value,
    /// Whether the function returns something of the wrong type where it should
    /// fail.
    lies: bool,
}

impl CustomFunction for Function {
    fn identifier(&self) -> &str {
        &self.identifier
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        FUNCTIONS[self.name].1.iter().map(|of| self.of(*of)).collect()
    }

    fn result(&self) -> ExpressionType {
        self.of(FUNCTIONS[self.name].2)
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        let gives = FUNCTIONS[self.name].2;
        let text = match FUNCTIONS[self.name].1[0] {
            Of::Bag => arguments.bag(0)?.first().map_or_else(String::new, Value::to_string),
            _ => arguments.value(0)?.to_string(),
        };
        let one = (self.make)(&text);
        Ok(match text.as_str() {
            "failed" => return Err("no such text".into()),
            "wrong" if !self.lies => return Err("no such text".into()),
            // A bag instead of a value, or a value instead of a bag.
            "wrong" if gives == Of::Bag => one.into(),
            "wrong" => vec![one].into(),
            "of any" if !self.lies => return Err("no such text".into()),
            "of any" if gives == Of::Bag => vec![one, Value::from(1)].into(),
            "of any" => Value::from(1).into(),
            _ => match gives {
                Of::One => one.into(),
                Of::Bag => vec![one.clone(), one].into(),
                Of::Truth => (text.len() > 1).into(),
            },
        })
    }
}

impl Function {
    fn of(&self, of: Of) -> ExpressionType {
        match of {
            Of::One => ExpressionType::Value(self.data),
            Of::Bag => ExpressionType::Bag(self.data),
            Of::Truth => DataType::Boolean.into(),
        }
    }
}

fn escaped(text: &str) -> String {
    text.chars().map(|c| if c.is_alphanumeric() { c.to_string() } else { format!("&#{};", u32::from(c)) }).collect()
}

fn apply(function: &str, arguments: &[String]) -> String {
    format!(r#"<Apply FunctionId="{function}">{}</Apply>"#, arguments.concat())
}

const V1: &str = "urn:oasis:names:tc:xacml:1.0:function:";
const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";

struct Writer<'k, 'c> {
    kind: &'k Kind,
    choices: Choices<'c>,
}

impl Writer<'_, '_> {
    fn literal(&mut self) -> String {
        format!(
            r#"<AttributeValue DataType="{}">{}</AttributeValue>"#,
            self.kind.identifier,
            escaped(self.choices.one(&TEXTS))
        )
    }

    fn designator(&mut self) -> String {
        format!(
            r#"<AttributeDesignator Category="{}" AttributeId="{}" DataType="{}" MustBePresent="{}"/>"#,
            category::SUBJECT,
            self.choices.one(&["a", "b", "many", "none"]),
            self.kind.identifier,
            self.choices.below(4) == 1
        )
    }

    /// Returns the identifier of a function of the type. `name` is the end of the
    /// identifier.
    fn of_type(&self, name: &str) -> String {
        format!("{}-{name}", self.kind.prefix)
    }

    fn function(&self, identifier: &str) -> String {
        format!(r#"<Function FunctionId="{identifier}"/>"#)
    }

    /// Returns a call of a custom function with this kind of result.
    fn own(&mut self, of: Of, depth: usize) -> String {
        let of_kind = FUNCTIONS.iter().filter(|function| function.2 == of).collect::<Vec<_>>();
        let (name, takes, _) = self.choices.one(&of_kind);
        let arguments: Vec<_> = takes.iter().map(|of| self.expression(*of, depth + 1)).collect();
        apply(&format!("urn:example:function:{name}"), &arguments)
    }

    fn expression(&mut self, of: Of, depth: usize) -> String {
        let is_deep = depth >= DEEPEST;
        let below = depth + 1;
        match of {
            Of::One => match self.choices.below(if is_deep { 1 } else { 4 }) {
                0 => self.literal(),
                1 => apply(&self.of_type("one-and-only"), &[self.expression(Of::Bag, below)]),
                _ => self.own(of, depth),
            },
            Of::Bag => match self.choices.below(if is_deep { 1 } else { 7 }) {
                0 => self.designator(),
                1 => {
                    let count = self.choices.below(4);
                    let values: Vec<_> = (0..count).map(|_| self.expression(Of::One, below)).collect();
                    apply(&self.of_type("bag"), &values)
                }
                2 => apply(&self.of_type("union"), &[self.expression(Of::Bag, below), self.expression(Of::Bag, below)]),
                3 => apply(
                    &self.of_type("intersection"),
                    &[self.expression(Of::Bag, below), self.expression(Of::Bag, below)],
                ),
                4 => apply(
                    &format!("{V3}map"),
                    &[self.function("urn:example:function:echo"), self.expression(Of::Bag, below)],
                ),
                _ => self.own(of, depth),
            },
            Of::Truth if is_deep => apply(&self.of_type("equal"), &[self.literal(), self.literal()]),
            Of::Truth => match self.choices.below(12) {
                0 => apply(&self.of_type("is-in"), &[self.expression(Of::One, below), self.expression(Of::Bag, below)]),
                1 => apply(&self.of_type("equal"), &[self.expression(Of::One, below), self.expression(Of::One, below)]),
                name @ 2..=4 => {
                    let name = ["at-least-one-member-of", "subset", "set-equals"][name - 2];
                    apply(&self.of_type(name), &[self.expression(Of::Bag, below), self.expression(Of::Bag, below)])
                }
                5 => {
                    let size = apply(&self.of_type("bag-size"), &[self.expression(Of::Bag, below)]);
                    let wanted = format!(
                        r#"<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#integer">{}</AttributeValue>"#,
                        self.choices.below(4)
                    );
                    apply(&format!("{V1}integer-equal"), &[size, wanted])
                }
                name @ (6 | 7) => apply(
                    &format!("{V1}{}", ["and", "or"][name - 6]),
                    &[self.expression(of, below), self.expression(of, below)],
                ),
                8 => apply(&format!("{V1}not"), &[self.expression(of, below)]),
                9 => {
                    let name = self.choices.one(&["any-of", "all-of"]);
                    let equal = self.function(&self.of_type("equal"));
                    apply(
                        &format!("{V3}{name}"),
                        &[equal, self.expression(Of::One, below), self.expression(Of::Bag, below)],
                    )
                }
                10 => {
                    let name = self.choices.one(&["any-of-any", "all-of-any", "any-of-all", "all-of-all"]);
                    let equal = self.function(&self.of_type("equal"));
                    apply(
                        &format!("{}{name}", if name == "any-of-any" { V3 } else { V1 }),
                        &[equal, self.expression(Of::Bag, below), self.expression(Of::Bag, below)],
                    )
                }
                _ => self.own(of, depth),
            },
        }
    }

    fn target(&mut self) -> String {
        if self.choices.below(2) == 0 {
            return "<Target/>".into();
        }
        let matches: String = (0..1 + self.choices.below(3))
            .map(|_| {
                let equal = self.of_type("equal");
                format!(r#"<AllOf><Match MatchId="{equal}">{}{}</Match></AllOf>"#, self.literal(), self.designator())
            })
            .collect();
        format!("<Target><AnyOf>{matches}</AnyOf></Target>")
    }

    fn policy(&mut self) -> String {
        let combining = self.choices.one(&[
            "deny-overrides",
            "permit-overrides",
            "first-applicable",
            "deny-unless-permit",
            "permit-unless-deny",
        ]);
        let combining = match combining {
            "first-applicable" => format!("1.0:rule-combining-algorithm:{combining}"),
            _ => format!("3.0:rule-combining-algorithm:{combining}"),
        };
        let mut rules = String::new();
        for number in 0..1 + self.choices.below(4) {
            let effect = self.choices.one(&["Permit", "Deny"]);
            rules += &format!(r#"<Rule RuleId="{number}" Effect="{effect}">{}"#, self.target());
            if self.choices.below(4) > 0 {
                rules += &format!("<Condition>{}</Condition>", self.expression(Of::Truth, 0));
            }
            if self.choices.below(4) == 1 {
                rules += &format!(
                    r#"<ObligationExpressions><ObligationExpression ObligationId="o" FulfillOn="{effect}">
                    <AttributeAssignmentExpression AttributeId="v">{}</AttributeAssignmentExpression>
                    </ObligationExpression></ObligationExpressions>"#,
                    self.expression(Of::Bag, 1)
                );
            }
            rules += "</Rule>";
        }
        format!(
            r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="p" Version="1.0"
            RuleCombiningAlgId="urn:oasis:names:tc:xacml:{combining}">{}{rules}</Policy>"#,
            self.target()
        )
    }

    fn request(&mut self) -> Request {
        let mut group = Attributes::new(category::SUBJECT);
        for (id, most) in [("a", 3), ("b", 6), ("many", 50)] {
            let values = (0..self.choices.below(most)).map(|_| (self.kind.make)(self.choices.one(&TEXTS))).collect();
            group.attributes.extend(Attribute::new(id, values));
        }
        let mut request = Request::new();
        request.groups.push(group);
        request
    }
}

/// Returns the answers for the policy and request that these choices generate:
/// without optimizations, with all of them wherever possible, and with the default
/// settings. An answer is `None` if the budget was exceeded.
fn answers<const SIZE: usize>(input: &[u8], kind: &Kind, lies: bool) -> Vec<Option<String>> {
    let mut writer = Writer { kind, choices: Choices::new(input) };
    // The request is generated first, because a policy can use up all choices.
    let request = writer.request();
    let policy = writer.policy();
    let ways = [(Some(usize::MAX), true), (Some(1), false), (None, false)];
    let answer = |(index_from, plain_bags): (Option<usize>, bool)| {
        let mut builder = Pdp::builder().data_type::<Own<SIZE>>().root(&policy).budget(BUDGET).plain_bags(plain_bags);
        for (name, (identifier, ..)) in FUNCTIONS.iter().enumerate() {
            let identifier = format!("urn:example:function:{identifier}");
            builder = builder.function(Function { name, identifier, data: kind.data, make: kind.make, lies });
        }
        if let Some(children) = index_from {
            builder = builder.index_from(children);
        }
        let pdp = builder.build().unwrap_or_else(|error| panic!("{error}\n{policy}"));
        let once = pdp.decide(&request).ok()?;
        // The message isn't compared, because it can contain the name of the type.
        let duties = once.obligations.iter().flat_map(|duty| &duty.assignments).map(|one| one.value.to_string());
        Some(format!("{:?} {:?} {:?}", once.decision, once.status.code, duties.collect::<Vec<_>>()))
    };
    ways.map(answer).into()
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let plain = answers::<0>(input, &STRING, false);
    let expected = plain[0].as_ref().expect("so little takes few steps");
    for (what, answers) in [
        ("strings", plain.clone()),
        ("the type", answers::<0>(input, &own::<0>(), false)),
        ("functions that give another type", answers::<0>(input, &own::<0>(), true)),
        ("functions of strings that do", answers::<0>(input, &STRING, true)),
    ] {
        for (way, answer) in answers.iter().enumerate() {
            assert_eq!(answer.as_ref(), Some(expected), "{what}, way {way}");
        }
    }
    // A type that reports a wrong size can stop an evaluation, but must not change
    // the answer.
    for answers in [
        answers::<{ usize::MAX }>(input, &own::<{ usize::MAX }>(), false),
        answers::<{ 1 << 60 }>(input, &own::<{ 1 << 60 }>(), true),
    ] {
        for answer in answers.iter().flatten() {
            assert_eq!(answer, expected, "a wrong size");
        }
    }
});
