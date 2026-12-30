//! Compares the engine with a second evaluator, which is written only from the text
//! of the core specification, on generated policies.
//!
//! The other test with generated policies (`differential.rs`) compares the engine's
//! own ways of evaluating with each other, so it can't find a mistake that they all
//! share. The second evaluator is as plain as the text: it uses no index and keeps no
//! results. Section numbers refer to the core specification. The policies combine
//! features that are easy to get wrong together: targets and conditions that an index
//! looks up, a custom type, custom functions that fail, integers of more than 64
//! bits, obligations, the clock, and combined decisions.
//!
//! `XACML_SPECIFICATION` sets the number of policies, and
//! `XACML_SPECIFICATION_FROM` the first one.

mod written;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;

use xacml_rust::{
    Arguments, Attribute, Attributes, CurrentTime, CustomDataType, CustomFunction, DataType, Decision, ExpressionType,
    ExpressionValue, FunctionError, Integer, InvalidValue, Outcome, Pdp, Request, Value, category,
};

use crate::differential::{Random, number};

/// The categories of the designators.
const CATEGORIES: [&str; 2] = [category::RESOURCE, "urn:example:other"];
const CURRENT_TIME: &str = "urn:oasis:names:tc:xacml:1.0:environment:current-time";
/// The time that a policy compares with, and that a request can have. The test
/// assumes that it never runs in exactly this millisecond.
const NOON: &str = "12:34:56.789Z";

/// A name compared without regard to ASCII case.
struct Nick(String);

impl PartialEq for Nick {
    fn eq(&self, other: &Self) -> bool {
        self.0.eq_ignore_ascii_case(&other.0)
    }
}

impl fmt::Display for Nick {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl CustomDataType for Nick {
    const IDENTIFIER: &'static str = "urn:example:data-type:short-name";
    const FUNCTION_PREFIX: &'static str = "urn:example:function:short-name";

    fn parse(text: &str) -> Result<Self, InvalidValue> {
        Ok(Nick(text.into()))
    }
}

/// Whether any of the integers is even. Fails if any of them doesn't fit in 64 bits,
/// even if another one is even.
const ANY_EVEN: &str = "urn:example:function:any-even";
/// Whether a name has more bytes than the integer. Fails for the integer 2.
const LONGER: &str = "urn:example:function:longer-than";
/// Returns a name for each integer: `A` if the length of its text is even, and `bb`
/// otherwise.
const NAMES_OF: &str = "urn:example:function:names-of";

struct Own(&'static str);

impl CustomFunction for Own {
    fn identifier(&self) -> &str {
        self.0
    }

    fn parameters(&self) -> Vec<ExpressionType> {
        match self.0 {
            LONGER => vec![DataType::of::<Nick>().into(), DataType::Integer.into()],
            _ => vec![ExpressionType::Bag(DataType::Integer)],
        }
    }

    fn result(&self) -> ExpressionType {
        match self.0 {
            NAMES_OF => ExpressionType::Bag(DataType::of::<Nick>()),
            _ => DataType::Boolean.into(),
        }
    }

    fn call(&self, arguments: &Arguments<'_>) -> Result<ExpressionValue, FunctionError> {
        match self.0 {
            LONGER => {
                let (name, than) = (arguments.custom::<Nick>(0)?, arguments.integer(1)?);
                if than.to_i64() == Some(2) {
                    return Err("two".into());
                }
                Ok((Integer::from(name.0.len() as i64) > *than).into())
            }
            NAMES_OF => {
                let name = |value: &Value| if value.to_string().len().is_multiple_of(2) { "A" } else { "bb" };
                let names = arguments.bag(0)?.iter().map(|value| Value::custom(Nick(name(value).into())));
                Ok(names.collect::<Vec<_>>().into())
            }
            _ => {
                let mut any = false;
                for value in arguments.bag(0)? {
                    let Value::Integer(one) = value else { return Err("another type".into()) };
                    any |= one.to_i64().ok_or("too large")? % 2 == 0;
                }
                Ok(any.into())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Integer,
    Nick,
    String,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Known {
    Integer(i128),
    Nick(&'static str),
    String(&'static str),
}

impl Known {
    /// The `equal` function of the type (A.3.1).
    fn equals(self, other: Known) -> bool {
        match (self, other) {
            (Known::Nick(one), Known::Nick(other)) => one.to_lowercase() == other.to_lowercase(),
            _ => self == other,
        }
    }

    fn integer(self) -> i128 {
        let Known::Integer(value) = self else { panic!("{self:?} is no integer") };
        value
    }
}

#[derive(Debug, Clone, Copy)]
struct Designator {
    category: usize,
    id: usize,
    kind: Kind,
    must_be_present: bool,
}

#[derive(Debug, Clone)]
enum Expression {
    IsIn(Known, Designator),
    /// Uses `one-and-only`. The last field is whether the designator is the first
    /// argument.
    Equal(Known, Designator, bool),
    /// The comparison is an index in [`written::COMPARISONS`].
    Compare(usize, Designator, Known),
    /// Whether `integer-add` of the first two equals the third.
    Sum(Designator, Known, Known),
    Size(Designator, i128),
    AnyEven(Designator),
    /// `any-of` and `all-of` with [`LONGER`].
    AnyLonger(Known, Designator),
    AllLonger(Known, Designator),
    NamesOf(Known, Designator),
    AtLeastOne(Vec<Known>, Designator),
    Subset(Vec<Known>, Designator),
    IsNoon,
    And(Vec<Expression>),
    Or(Vec<Expression>),
    Not(Box<Expression>),
    NOf(i128, Vec<Expression>),
}

/// The policy's value, and then the designator for the values of the request.
#[derive(Debug, Clone, Copy)]
enum Match {
    Equal(Known, Designator),
    Greater(Known, Designator),
    Longer(Known, Designator),
}

/// `<AnyOf>`, `<AllOf>` and `<Match>` (5.6 to 5.9).
type Target = Vec<Vec<Vec<Match>>>;

/// Whether the obligation is for a Permit, and what it assigns.
type Duty = (bool, Designator);

#[derive(Debug, Clone)]
enum Policy {
    /// Whether the rule permits, its target, its condition, and its obligations.
    Rule(bool, Target, Option<Expression>, Vec<Duty>),
    Group {
        is_set: bool,
        algorithm: Algorithm,
        target: Target,
        children: Vec<Policy>,
        duties: Vec<Duty>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Algorithm {
    DenyOverrides,
    PermitOverrides,
    DenyUnlessPermit,
    PermitUnlessDeny,
    FirstApplicable,
    /// Only for policy sets.
    OnlyOneApplicable,
}

struct Given {
    category: usize,
    id: usize,
    kind: Kind,
    values: Vec<Known>,
}

/// The part of a request that one decision is about.
struct Asked<'r> {
    attributes: Vec<&'r Given>,
    /// The number of values for the current time in the request, all of which are
    /// noon.
    noons: usize,
    current_time: CurrentTime,
    /// The number of rules, policies, and policy sets that were "Indeterminate" so far.
    unknown: Cell<usize>,
}

/// `None` is "Indeterminate".
type Truth = Option<bool>;

/// Table 1 of 7.7, 7.9, and 7.10, and the functions `or` and `any-of`. The result
/// is true if any item is true. Otherwise, it's unknown if any item is unknown.
fn any(all: impl IntoIterator<Item = Truth>) -> Truth {
    let all: Vec<Truth> = all.into_iter().collect();
    if all.contains(&Some(true)) {
        Some(true)
    } else if all.contains(&None) {
        None
    } else {
        Some(false)
    }
}

fn every(all: impl IntoIterator<Item = Truth>) -> Truth {
    any(all.into_iter().map(|one| one.map(|truth| !truth))).map(|truth| !truth)
}

/// [`LONGER`].
fn is_longer(name: Known, than: Known) -> Truth {
    let Known::Nick(name) = name else { panic!("{name:?} is no name") };
    (than != Known::Integer(2)).then(|| name.len() as i128 > than.integer())
}

impl Asked<'_> {
    /// 5.29 and 7.3.5.
    fn bag(&self, wanted: &Designator) -> Option<Vec<Known>> {
        let fits = |one: &&&Given| one.category == wanted.category && one.id == wanted.id && one.kind == wanted.kind;
        let values: Vec<Known> = self.attributes.iter().filter(fits).flat_map(|one| one.values.clone()).collect();
        (!values.is_empty() || !wanted.must_be_present).then_some(values)
    }

    /// `one-and-only` (A.3.10).
    fn one(&self, wanted: &Designator) -> Option<Known> {
        match self.bag(wanted)?[..] {
            [one] => Some(one),
            _ => None,
        }
    }

    fn integers(&self, wanted: &Designator) -> Option<Vec<i128>> {
        Some(self.bag(wanted)?.into_iter().map(Known::integer).collect())
    }
}

impl Expression {
    /// A.3.
    fn value(&self, asked: &Asked<'_>) -> Truth {
        let has = |bag: &[Known], wanted: Known| bag.iter().any(|one| wanted.equals(*one));
        match self {
            Expression::IsIn(value, source) => Some(has(&asked.bag(source)?, *value)),
            Expression::Equal(value, source, _) => Some(value.equals(asked.one(source)?)),
            Expression::Compare(comparison, source, value) => {
                let (one, other) = (asked.one(source)?.integer(), value.integer());
                Some([one > other, one >= other, one < other, one <= other][*comparison])
            }
            Expression::Sum(source, more, sum) => Some(asked.one(source)?.integer() + more.integer() == sum.integer()),
            Expression::Size(source, size) => Some(asked.bag(source)?.len() as i128 == *size),
            Expression::AnyEven(source) => {
                let all = asked.integers(source)?;
                let fits = all.iter().all(|one| i64::try_from(*one).is_ok());
                fits.then(|| all.iter().any(|one| one % 2 == 0))
            }
            Expression::AnyLonger(name, source) => any(asked.bag(source)?.iter().map(|one| is_longer(*name, *one))),
            Expression::AllLonger(name, source) => every(asked.bag(source)?.iter().map(|one| is_longer(*name, *one))),
            Expression::NamesOf(name, source) => {
                let name_of = |one: &i128| if one.to_string().len().is_multiple_of(2) { "A" } else { "bb" };
                Some(asked.integers(source)?.iter().any(|one| name.equals(Known::Nick(name_of(one)))))
            }
            Expression::AtLeastOne(values, source) => {
                let bag = asked.bag(source)?;
                Some(values.iter().any(|value| has(&bag, *value)))
            }
            Expression::Subset(values, source) => {
                let bag = asked.bag(source)?;
                Some(values.iter().all(|value| has(&bag, *value)))
            }
            // 10.2.5. The server's own clock has another time.
            Expression::IsNoon if asked.current_time == CurrentTime::System => Some(false),
            Expression::IsNoon => match asked.noons {
                0 => Some(false),
                1 => Some(true),
                _ => None,
            },
            Expression::And(all) => every(all.iter().map(|one| one.value(asked))),
            Expression::Or(all) => any(all.iter().map(|one| one.value(asked))),
            Expression::Not(one) => one.value(asked).map(|truth| !truth),
            // A.3.5: it's an error if more are required than there are arguments.
            Expression::NOf(least, all) if *least > all.len() as i128 => None,
            Expression::NOf(least, all) => {
                let all: Vec<Truth> = all.iter().map(|one| one.value(asked)).collect();
                let count = |truth: Truth| all.iter().filter(|one| **one == truth).count() as i128;
                if count(Some(true)) >= *least {
                    Some(true)
                } else if count(Some(true)) + count(None) >= *least {
                    None
                } else {
                    Some(false)
                }
            }
        }
    }
}

/// 7.6 and 7.7.
fn matches(target: &Target, asked: &Asked<'_>) -> Truth {
    let one = |one: &Match| match one {
        Match::Equal(value, source) => any(asked.bag(source)?.iter().map(|other| Some(value.equals(*other)))),
        Match::Greater(value, source) => {
            any(asked.integers(source)?.iter().map(|other| Some(value.integer() > *other)))
        }
        Match::Longer(name, source) => any(asked.bag(source)?.iter().map(|other| is_longer(*name, *other))),
    };
    every(target.iter().map(|any_of| any(any_of.iter().map(|all_of| every(all_of.iter().map(one))))))
}

/// The result of a rule, policy, or policy set, with the kinds of "Indeterminate"
/// of 7.10.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Verdict {
    NotApplicable,
    /// Whether the decision is a Permit, and the number of its obligations.
    Decided(bool, usize),
    /// The decisions that were possible: "D", "P", or "DP".
    Indeterminate {
        deny: bool,
        permit: bool,
    },
}

const EITHER: Verdict = Verdict::Indeterminate { deny: true, permit: true };

fn unknown(permit: bool) -> Verdict {
    Verdict::Indeterminate { deny: !permit, permit }
}

/// 7.18: adds the obligations for this effect. If one of them can't be evaluated,
/// the decision is unknown.
fn fulfil(verdict: Verdict, duties: &[Duty], asked: &Asked<'_>) -> Verdict {
    let Verdict::Decided(permit, others) = verdict else { return verdict };
    let mine: Vec<&Duty> = duties.iter().filter(|duty| duty.0 == permit).collect();
    match mine.iter().all(|duty| asked.bag(&duty.1).is_some()) {
        true => Verdict::Decided(permit, others + mine.len()),
        false => unknown(permit),
    }
}

impl Policy {
    fn target(&self) -> &Target {
        match self {
            Policy::Rule(_, target, ..) | Policy::Group { target, .. } => target,
        }
    }

    fn verdict(&self, asked: &Asked<'_>) -> Verdict {
        let verdict = self.value(asked);
        asked.unknown.set(asked.unknown.get() + usize::from(matches!(verdict, Verdict::Indeterminate { .. })));
        verdict
    }

    /// Whether this rule or policy, or any inside it, is "Indeterminate". Unlike
    /// `value`, this also evaluates the children after the one at which an algorithm
    /// stops. It skips the children of a policy whose target doesn't match, because
    /// they aren't part of the decision.
    fn has_unknown(&self, asked: &Asked<'_>) -> bool {
        let inside = match self {
            Policy::Group { target, children, .. } if matches(target, asked) != Some(false) => &children[..],
            _ => &[],
        };
        matches!(self.verdict(asked), Verdict::Indeterminate { .. })
            || inside.iter().any(|child| child.has_unknown(asked))
    }

    /// Whether every combining algorithm in the policy goes on after a Permit. If the
    /// decision is Permit, every child that `has_unknown` evaluates was then
    /// evaluated for the decision too.
    fn tries_all_for_a_permit(&self) -> bool {
        match self {
            Policy::Rule(..) => true,
            Policy::Group { algorithm, children, .. } => {
                matches!(
                    algorithm,
                    Algorithm::DenyOverrides | Algorithm::PermitUnlessDeny | Algorithm::OnlyOneApplicable
                ) && children.iter().all(Policy::tries_all_for_a_permit)
            }
        }
    }

    fn value(&self, asked: &Asked<'_>) -> Verdict {
        match self {
            // 7.11, table 4.
            Policy::Rule(permit, target, condition, duties) => match matches(target, asked) {
                Some(false) => Verdict::NotApplicable,
                None => unknown(*permit),
                Some(true) => match condition.as_ref().map_or(Some(true), |one| one.value(asked)) {
                    Some(true) => fulfil(Verdict::Decided(*permit, 0), duties, asked),
                    Some(false) => Verdict::NotApplicable,
                    None => unknown(*permit),
                },
            },
            // 7.12 to 7.14.
            Policy::Group { algorithm, target, children, duties, .. } => match matches(target, asked) {
                Some(false) => Verdict::NotApplicable,
                Some(true) => fulfil(combined(*algorithm, children, asked), duties, asked),
                None => match combined(*algorithm, children, asked) {
                    Verdict::Decided(permit, _) => unknown(permit),
                    verdict => verdict,
                },
            },
        }
    }
}

/// Appendix C.
fn combined(algorithm: Algorithm, children: &[Policy], asked: &Asked<'_>) -> Verdict {
    match algorithm {
        Algorithm::DenyOverrides => overrides(false, children, asked),
        Algorithm::PermitOverrides => overrides(true, children, asked),
        Algorithm::DenyUnlessPermit => unless(true, children, asked),
        Algorithm::PermitUnlessDeny => unless(false, children, asked),
        // C.8. An algorithm that doesn't distinguish the kinds of "Indeterminate"
        // returns "DP" (C.1).
        Algorithm::FirstApplicable => {
            let mut verdicts = children.iter().map(|child| child.verdict(asked));
            match verdicts.find(|verdict| *verdict != Verdict::NotApplicable) {
                None => Verdict::NotApplicable,
                Some(Verdict::Indeterminate { .. }) => EITHER,
                Some(verdict) => verdict,
            }
        }
        // C.9.
        Algorithm::OnlyOneApplicable => {
            let mut only = None;
            for child in children {
                match matches(child.target(), asked) {
                    Some(false) => {}
                    Some(true) if only.is_none() => only = Some(child),
                    _ => return EITHER,
                }
            }
            match only.map(|child| child.verdict(asked)) {
                None => Verdict::NotApplicable,
                Some(Verdict::Indeterminate { .. }) => EITHER,
                Some(verdict) => verdict,
            }
        }
    }
}

/// C.2 to C.5. `winning` is whether the effect that takes precedence is Permit.
fn overrides(winning: bool, children: &[Policy], asked: &Asked<'_>) -> Verdict {
    let (mut wins, mut loses, mut either) = (false, false, false);
    let mut decided = None;
    for child in children {
        match child.verdict(asked) {
            Verdict::NotApplicable => {}
            Verdict::Decided(permit, duties) if permit == winning => return Verdict::Decided(permit, duties),
            Verdict::Decided(_, duties) => decided = Some(decided.unwrap_or(0) + duties),
            Verdict::Indeterminate { deny: true, permit: true } => either = true,
            Verdict::Indeterminate { permit, .. } if permit == winning => wins = true,
            Verdict::Indeterminate { .. } => loses = true,
        }
    }
    match decided {
        _ if either || (wins && (loses || decided.is_some())) => EITHER,
        _ if wins => unknown(winning),
        Some(duties) => Verdict::Decided(!winning, duties),
        None if loses => unknown(!winning),
        None => Verdict::NotApplicable,
    }
}

/// C.6 and C.7.
fn unless(winning: bool, children: &[Policy], asked: &Asked<'_>) -> Verdict {
    let mut others = 0;
    for child in children {
        match child.verdict(asked) {
            Verdict::Decided(permit, duties) if permit == winning => return Verdict::Decided(permit, duties),
            Verdict::Decided(_, duties) => others += duties,
            _ => {}
        }
    }
    Verdict::Decided(!winning, others)
}

/// The decision, the number of obligations, and whether a combining algorithm covered
/// an error.
type Answer = (Decision, usize, bool);

fn answer(root: &Policy, asked: &Asked<'_>) -> Answer {
    let verdict = root.verdict(asked);
    let covered = asked.unknown.get() > 0;
    match verdict {
        Verdict::NotApplicable => (Decision::NotApplicable, 0, covered),
        Verdict::Decided(true, duties) => (Decision::Permit, duties, covered),
        Verdict::Decided(false, duties) => (Decision::Deny, duties, covered),
        Verdict::Indeterminate { .. } => (Decision::Indeterminate, 0, false),
    }
}

fn found(outcome: &Outcome) -> Answer {
    (outcome.decision, outcome.obligations.len(), outcome.covered_error.is_some())
}

/// The Multiple Decision Profile, 4.
fn one_for_all(answers: &[Answer]) -> Answer {
    let is_one = answers.iter().all(|one| (one.0, one.1) == (answers[0].0, 0));
    let covered = answers.iter().any(|one| one.2);
    if is_one { (answers[0].0, 0, covered) } else { (Decision::Indeterminate, 0, false) }
}

impl Given {
    fn attribute(&self) -> Attribute {
        let values = self.values.iter().map(|value| Value::parse(self.kind.data_type(), &value.to_string()).unwrap());
        Attribute::new(format!("id{}", self.id), values.collect()).unwrap()
    }
}

/// A request for a decision on each of the `resources`.
fn request(resources: &[Vec<Given>], other: &[Given], noons: usize) -> Request {
    let mut request = Request::new();
    for (category, given) in resources.iter().map(|one| (CATEGORIES[0], &one[..])).chain([(CATEGORIES[1], other)]) {
        let mut group = Attributes::new(category);
        group.attributes = given.iter().map(Given::attribute).collect();
        request.groups.push(group);
    }
    request.with(category::ENVIRONMENT, CURRENT_TIME, vec![Value::parse(DataType::Time, NOON).unwrap(); noons])
}

/// Returns the ways to look things up: a `Pdp` with the default settings, one with
/// an index wherever possible, and one without any index.
fn ways(xml: &str, current_time: CurrentTime) -> [Pdp; 3] {
    [(None, false), (Some(1), false), (Some(usize::MAX), true)].map(|(index_from, plain_bags)| {
        let mut builder =
            Pdp::builder().root(xml).data_type::<Nick>().current_time(current_time).plain_bags(plain_bags);
        for name in [ANY_EVEN, LONGER, NAMES_OF] {
            builder = builder.function(Own(name));
        }
        if let Some(children) = index_from {
            builder = builder.index_from(children);
        }
        builder.build().unwrap_or_else(|error| panic!("{error}\n{xml}"))
    })
}

#[test]
fn the_engine_decides_as_the_specification_says() {
    let (from, count) = (number("XACML_SPECIFICATION_FROM", 0), number("XACML_SPECIFICATION", 1500));
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for case in from..from + count {
        // Each case has its own seed, so that it can be run alone.
        let mut random = Random { state: case.wrapping_mul(0x5851_f42d_4c95_7f2d), tidy: false };
        let depth = random.below(3);
        let root = written::group(&mut random, depth);
        let xml = root.xml(&mut 0);
        let current_time = if random.chance(50) { CurrentTime::System } else { CurrentTime::RequestOrSystem };
        let pdps = ways(&xml, current_time);
        for _ in 0..6 {
            let several = if random.chance(40) { 2 + random.below(2) } else { 1 };
            let resources: Vec<Vec<Given>> = (0..several).map(|_| written::given(&mut random, 0)).collect();
            let other = written::given(&mut random, 1);
            let noons = if random.chance(50) { 0 } else { 1 + random.below(5) / 4 };
            let asked = |resource| {
                let attributes = std::iter::chain(resource, &other).collect();
                Asked { attributes, noons, current_time, unknown: Cell::new(0) }
            };
            let mut expected: Vec<Answer> = resources.iter().map(|resource| answer(&root, &asked(resource))).collect();
            // Compares the covered errors with `has_unknown`, which also searches the
            // children after the one at which an algorithm stops. A covered error
            // must exist there too. If the decision is Permit and no algorithm stops
            // at a Permit, the reverse also holds.
            for (resource, (decision, _, covered)) in resources.iter().zip(&expected) {
                if *decision == Decision::Indeterminate {
                    continue;
                }
                let has_unknown = root.has_unknown(&asked(resource));
                assert!(has_unknown || !covered, "case {case}\n{xml}");
                if *decision == Decision::Permit && root.tries_all_for_a_permit() {
                    assert_eq!(has_unknown, *covered, "case {case}\n{xml}");
                    *seen.entry("covered, all tried".into()).or_default() += usize::from(*covered);
                }
                *seen.entry("never tried".into()).or_default() += usize::from(has_unknown && !covered);
            }
            let mut request = request(&resources, &other, noons);
            request.combined_decision = random.chance(40);
            if request.combined_decision {
                expected = vec![one_for_all(&expected)];
            }
            for (way, pdp) in pdps.iter().enumerate() {
                let response = pdp.respond(&request).unwrap();
                let all: Vec<Answer> = response.results.iter().map(found).collect();
                let what = || format!("case {case}, way {way}, {current_time:?}\n{xml}\n{request:#?}");
                assert!(all == expected, "found {all:?}, not {expected:?}: {}", what());
                if several == 1 {
                    let one = pdp.decide(&request).unwrap();
                    assert_eq!(found(&one), expected[0], "{}", what());
                }
            }
            for (decision, duties, covered) in expected {
                let combined = if request.combined_decision { ", combined" } else { "" };
                *seen.entry(format!("{decision:?}{combined}")).or_default() += 1;
                *seen.entry("with obligations".into()).or_default() += usize::from(duties > 0);
                *seen.entry(format!("covered{combined}")).or_default() += usize::from(covered);
            }
        }
    }
    println!("{seen:?}");
    if count >= 1000 {
        assert_eq!(seen.len(), 13, "{seen:?}");
        assert!(seen.values().all(|times| *times as u64 > count / 15), "{seen:?}");
    }
}

/// An index could skip this rule because of its condition, but its target can't be
/// evaluated. The rule is therefore "Indeterminate" whatever its condition is
/// (7.11, table 4).
#[test]
fn a_function_that_fails_in_a_target_is_not_hidden_by_an_index() {
    let source = |id| Designator { category: 0, id, kind: Kind::Integer, must_be_present: false };
    let is = |value| Some(Expression::IsIn(Known::Integer(value), source(1)));
    let fails = vec![vec![vec![Match::Longer(Known::Nick("a"), source(0))]]];
    let mut children = vec![Policy::Rule(false, fails, is(7), vec![])];
    children.extend((0..7).map(|value| Policy::Rule(true, vec![], is(value), vec![])));
    let algorithm = Algorithm::DenyOverrides;
    let policy = Policy::Group { is_set: false, algorithm, target: vec![], children, duties: vec![] };
    let given = |id, value| Given { category: 0, id, kind: Kind::Integer, values: vec![Known::Integer(value)] };
    for (longer_than, expected) in [(2, Decision::Indeterminate), (3, Decision::Permit)] {
        let request = request(&[vec![given(0, longer_than), given(1, 3)]], &[], 0);
        for pdp in ways(&policy.xml(&mut 0), CurrentTime::System) {
            let outcome = pdp.decide(&request).unwrap();
            assert_eq!(outcome.decision, expected, "{:?}", outcome.status);
        }
    }
}
