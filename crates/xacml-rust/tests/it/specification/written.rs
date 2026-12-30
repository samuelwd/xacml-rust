//! Generates the policies and the attributes of the requests of `specification.rs`,
//! and writes the policies as XML.

use std::fmt;

use xacml_rust::{CustomDataType, DataType, category};

use super::{
    ANY_EVEN, Algorithm, CATEGORIES, CURRENT_TIME, Designator, Duty, Expression, Given, Kind, Known, LONGER, Match,
    NAMES_OF, NOON, Nick, Policy, Target,
};
use crate::differential::Random;
use crate::support::{V1, apply, typed};

const V3: &str = "urn:oasis:names:tc:xacml:3.0:function:";
pub const COMPARISONS: [&str; 4] = ["greater-than", "greater-than-or-equal", "less-than", "less-than-or-equal"];

impl Kind {
    pub fn data_type(self) -> DataType {
        match self {
            Kind::Integer => DataType::Integer,
            Kind::Nick => DataType::of::<Nick>(),
            Kind::String => DataType::String,
        }
    }

    /// Returns the identifier of a function that every type has.
    fn function(self, name: &str) -> String {
        match self {
            Kind::Integer => format!("{V1}integer-{name}"),
            Kind::Nick => format!("{}-{name}", Nick::FUNCTION_PREFIX),
            Kind::String => format!("{V1}string-{name}"),
        }
    }
}

impl fmt::Display for Known {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Known::Integer(value) => write!(f, "{value}"),
            Known::Nick(text) | Known::String(text) => f.write_str(text),
        }
    }
}

impl Known {
    /// Returns the value as XML. Some integers are written in a form that isn't
    /// canonical.
    fn xml(self) -> String {
        let (kind, text) = match self {
            Known::Integer(value @ (1 | 3)) => (Kind::Integer, format!(" +00{value} ")),
            Known::Integer(_) => (Kind::Integer, self.to_string()),
            Known::Nick(_) => (Kind::Nick, self.to_string()),
            Known::String(_) => (Kind::String, self.to_string()),
        };
        format!(r#"<AttributeValue DataType="{}">{text}</AttributeValue>"#, kind.data_type().uri())
    }
}

impl Designator {
    fn xml(&self) -> String {
        let (category, data) = (CATEGORIES[self.category], self.kind.data_type());
        let (id, must) = (self.id, self.must_be_present);
        format!(
            r#"<AttributeDesignator Category="{category}" AttributeId="id{id}" DataType="{}" MustBePresent="{must}"/>"#,
            data.uri()
        )
    }

    /// Returns the XML for the `one-and-only` function of this designator.
    fn one(&self) -> String {
        apply(&self.kind.function("one-and-only"), &[&self.xml()])
    }
}

impl Expression {
    fn xml(&self) -> String {
        let longer = format!(r#"<Function FunctionId="{LONGER}"/>"#);
        let all_of =
            |name: &str, all: &[Expression]| apply(name, &[&all.iter().map(Expression::xml).collect::<String>()]);
        let compared = |name: &str, values: &[Known], source: &Designator| {
            let values: String = values.iter().map(|value| value.xml()).collect();
            let bag = apply(&source.kind.function("bag"), &[&values]);
            apply(&source.kind.function(name), &[&bag, &source.xml()])
        };
        match self {
            Expression::IsIn(value, source) => apply(&source.kind.function("is-in"), &[&value.xml(), &source.xml()]),
            Expression::Equal(value, source, is_first) => {
                let mut arguments = [value.xml(), source.one()];
                if *is_first {
                    arguments.reverse();
                }
                apply(&source.kind.function("equal"), &[&arguments.concat()])
            }
            Expression::Compare(comparison, source, value) => {
                apply(&source.kind.function(COMPARISONS[*comparison]), &[&source.one(), &value.xml()])
            }
            Expression::Sum(source, more, sum) => {
                apply("integer-equal", &[&apply("integer-add", &[&source.one(), &more.xml()]), &sum.xml()])
            }
            Expression::Size(source, size) => {
                let found = apply(&source.kind.function("bag-size"), &[&source.xml()]);
                apply("integer-equal", &[&found, &Known::Integer(*size).xml()])
            }
            Expression::AnyEven(source) => apply(ANY_EVEN, &[&source.xml()]),
            Expression::AnyLonger(name, source) => {
                apply(&format!("{V3}any-of"), &[&longer, &name.xml(), &source.xml()])
            }
            Expression::AllLonger(name, source) => {
                apply(&format!("{V3}all-of"), &[&longer, &name.xml(), &source.xml()])
            }
            Expression::NamesOf(name, source) => {
                apply(&Kind::Nick.function("is-in"), &[&name.xml(), &apply(NAMES_OF, &[&source.xml()])])
            }
            Expression::AtLeastOne(values, source) => compared("at-least-one-member-of", values, source),
            Expression::Subset(values, source) => compared("subset", values, source),
            Expression::IsNoon => {
                let now = format!(
                    r#"<AttributeDesignator Category="{}" AttributeId="{CURRENT_TIME}" DataType="{}" MustBePresent="false"/>"#,
                    category::ENVIRONMENT,
                    DataType::Time.uri()
                );
                apply("time-equal", &[&apply("time-one-and-only", &[&now]), &typed("time", NOON)])
            }
            Expression::And(all) => all_of("and", all),
            Expression::Or(all) => all_of("or", all),
            Expression::Not(one) => apply("not", &[&one.xml()]),
            Expression::NOf(least, all) => {
                let all: String = all.iter().map(Expression::xml).collect();
                apply("n-of", &[&Known::Integer(*least).xml(), &all])
            }
        }
    }
}

fn target_xml(target: &Target) -> String {
    let one = |one: &Match| {
        let (function, value, source) = match one {
            Match::Equal(value, source) => (source.kind.function("equal"), value, source),
            Match::Greater(value, source) => (source.kind.function("greater-than"), value, source),
            Match::Longer(value, source) => (LONGER.to_owned(), value, source),
        };
        format!(r#"<Match MatchId="{function}">{}{}</Match>"#, value.xml(), source.xml())
    };
    let all_of = |all_of: &Vec<Match>| format!("<AllOf>{}</AllOf>", all_of.iter().map(one).collect::<String>());
    let any_of = |any_of: &Vec<_>| format!("<AnyOf>{}</AnyOf>", any_of.iter().map(all_of).collect::<String>());
    format!("<Target>{}</Target>", target.iter().map(any_of).collect::<String>())
}

fn duties_xml(duties: &[Duty]) -> String {
    if duties.is_empty() {
        return String::new();
    }
    let one = |(permit, source): &Duty| {
        format!(
            r#"<ObligationExpression ObligationId="o" FulfillOn="{}"><AttributeAssignmentExpression AttributeId="a">{}</AttributeAssignmentExpression></ObligationExpression>"#,
            effect(*permit),
            source.xml()
        )
    };
    format!("<ObligationExpressions>{}</ObligationExpressions>", duties.iter().map(one).collect::<String>())
}

fn effect(permit: bool) -> &'static str {
    if permit { "Permit" } else { "Deny" }
}

impl Algorithm {
    /// Returns the version and name in the algorithm's identifier.
    fn name(self) -> (&'static str, &'static str) {
        match self {
            Algorithm::DenyOverrides => ("3.0", "deny-overrides"),
            Algorithm::PermitOverrides => ("3.0", "permit-overrides"),
            Algorithm::DenyUnlessPermit => ("3.0", "deny-unless-permit"),
            Algorithm::PermitUnlessDeny => ("3.0", "permit-unless-deny"),
            Algorithm::FirstApplicable => ("1.0", "first-applicable"),
            Algorithm::OnlyOneApplicable => ("1.0", "only-one-applicable"),
        }
    }
}

impl Policy {
    /// Returns the policy as XML. `before` is the number of rules, policies, and
    /// policy sets before this one.
    pub fn xml(&self, before: &mut usize) -> String {
        *before += 1;
        let id = *before;
        match self {
            Policy::Rule(permit, target, condition, duties) => {
                let condition = condition.as_ref().map(|one| format!("<Condition>{}</Condition>", one.xml()));
                format!(
                    r#"<Rule RuleId="r{id}" Effect="{}">{}{}{}</Rule>"#,
                    effect(*permit),
                    target_xml(target),
                    condition.unwrap_or_default(),
                    duties_xml(duties)
                )
            }
            Policy::Group { is_set, algorithm, target, children, duties } => {
                let (version, name) = algorithm.name();
                let (element, combines, of) =
                    if *is_set { ("PolicySet", "Policy", "policy") } else { ("Policy", "Rule", "rule") };
                let children: String = children.iter().map(|child| child.xml(before)).collect();
                format!(
                    r#"<{element} xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" {element}Id="p{id}" Version="1.0" {combines}CombiningAlgId="urn:oasis:names:tc:xacml:{version}:{of}-combining-algorithm:{name}">{}{children}{}</{element}>"#,
                    target_xml(target),
                    duties_xml(duties)
                )
            }
        }
    }
}

/// Returns a value from a small set, so that a policy and a request often have the
/// same one. Some integers are near the limits of 64 bits, and some are far beyond
/// them.
fn known(random: &mut Random, kind: Kind) -> Known {
    const INTEGERS: [i128; 11] = [
        0,
        1,
        2,
        3,
        2,
        1,
        18_446_744_073_709_551_616,
        18_446_744_073_709_551_617,
        -9_223_372_036_854_775_809,
        9_223_372_036_854_775_807,
        1_000_000_000_000_000_000_000_000_000_000,
    ];
    match kind {
        Kind::Integer => Known::Integer(INTEGERS[random.below(INTEGERS.len())]),
        Kind::Nick => Known::Nick(["a", "A", "bb", "Bb", "c"][random.below(5)]),
        Kind::String => Known::String(["a", "b", "1", "18446744073709551616"][random.below(4)]),
    }
}

fn kind(random: &mut Random) -> Kind {
    [Kind::Integer, Kind::Integer, Kind::Nick, Kind::String][random.below(4)]
}

fn designator(random: &mut Random, kind: Kind) -> Designator {
    Designator { category: random.below(2), id: random.below(2), kind, must_be_present: random.chance(12) }
}

fn expression(random: &mut Random, depth: usize) -> Expression {
    if depth > 0 && random.chance(45) {
        let some = |random: &mut Random| -> Vec<Expression> {
            (0..1 + random.below(3)).map(|_| expression(random, depth - 1)).collect()
        };
        return match random.below(5) {
            0 | 1 => Expression::And(some(random)),
            2 => Expression::Or(some(random)),
            3 => Expression::Not(expression(random, depth - 1).into()),
            _ => Expression::NOf(random.below(3) as i128, some(random)),
        };
    }
    let kind = kind(random);
    let source = designator(random, kind);
    let integers = Designator { kind: Kind::Integer, ..source };
    match random.below(16) {
        0..3 => Expression::IsIn(known(random, kind), source),
        3..6 => Expression::Equal(known(random, kind), source, random.chance(50)),
        6 | 7 => Expression::Compare(random.below(4), integers, known(random, Kind::Integer)),
        8 => Expression::Sum(integers, known(random, Kind::Integer), known(random, Kind::Integer)),
        9 => Expression::Size(source, random.below(3) as i128),
        10 => Expression::AnyEven(integers),
        11 => Expression::AnyLonger(known(random, Kind::Nick), integers),
        12 if random.chance(50) => Expression::AllLonger(known(random, Kind::Nick), integers),
        12 => Expression::NamesOf(known(random, Kind::Nick), integers),
        13 => Expression::AtLeastOne((0..random.below(4)).map(|_| known(random, kind)).collect(), source),
        14 => Expression::Subset((0..random.below(4)).map(|_| known(random, kind)).collect(), source),
        _ => Expression::IsNoon,
    }
}

/// Returns a match that is usually an equality, which an index can look up, and
/// often [`LONGER`], which can fail.
fn one_match(random: &mut Random) -> Match {
    let kind = kind(random);
    let source = designator(random, kind);
    let integers = Designator { kind: Kind::Integer, ..source };
    match random.below(8) {
        0 => Match::Greater(known(random, Kind::Integer), integers),
        1 | 2 => Match::Longer(known(random, Kind::Nick), integers),
        _ => Match::Equal(known(random, kind), source),
    }
}

fn target(random: &mut Random, percent: usize) -> Target {
    if !random.chance(percent) {
        return Vec::new();
    }
    let mut some = Vec::new();
    for _ in 0..1 + random.below(2) {
        let all_ofs = (0..1 + random.below(2)).map(|_| (0..1 + random.below(2)).map(|_| one_match(random)).collect());
        some.push(all_ofs.collect());
    }
    some
}

fn duties(random: &mut Random, percent: usize) -> Vec<Duty> {
    if !random.chance(percent) {
        return Vec::new();
    }
    let kind = kind(random);
    vec![(random.chance(50), designator(random, kind))]
}

fn rule(random: &mut Random) -> Policy {
    let condition = match random.below(100) {
        // An expression that an index can look up, alone or together with another
        // one.
        0..30 => {
            let kind = kind(random);
            let looked_up = Expression::IsIn(known(random, kind), designator(random, kind));
            let alone = random.chance(60);
            Some(if alone { looked_up } else { Expression::And(vec![expression(random, 1), looked_up]) })
        }
        30..75 => Some(expression(random, 2)),
        _ => None,
    };
    Policy::Rule(random.chance(50), target(random, 50), condition, duties(random, 10))
}

/// Returns a policy, or a policy set with this many levels. It often has enough
/// children for an index with the default setting.
pub fn group(random: &mut Random, depth: usize) -> Policy {
    const ALGORITHMS: [Algorithm; 6] = [
        Algorithm::DenyOverrides,
        Algorithm::PermitOverrides,
        Algorithm::DenyUnlessPermit,
        Algorithm::PermitUnlessDeny,
        Algorithm::FirstApplicable,
        Algorithm::OnlyOneApplicable,
    ];
    let is_set = depth > 0;
    let count = if random.chance(55) { 6 + random.below(6) } else { random.below(5) };
    let children = (0..count).map(|_| if is_set { group(random, depth - 1) } else { rule(random) }).collect();
    Policy::Group {
        is_set,
        algorithm: ALGORITHMS[random.below(if is_set { 6 } else { 5 })],
        target: target(random, 35),
        children,
        duties: duties(random, 6),
    }
}

/// Returns the attributes of a category. An attribute usually has one value, and
/// sometimes enough for an index over them.
pub fn given(random: &mut Random, category: usize) -> Vec<Given> {
    let one = |random: &mut Random| {
        let kind = kind(random);
        let count = match random.below(100) {
            0..70 => 1,
            70..94 => 1 + random.below(4),
            _ => 32 + random.below(20),
        };
        let values = (0..count).map(|_| known(random, kind)).collect();
        Given { category, id: random.below(2), kind, values }
    };
    (0..random.below(5)).map(|_| one(random)).collect()
}
