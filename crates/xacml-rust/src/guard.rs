//! Works out, when a policy is loaded, what a request must contain for a rule
//! or a policy to affect the decision. The [index](crate::policy_index) uses
//! this to skip children.
//!
//! A [`Guard`] consists of parts that each check one slot. A [`Guard::Leaf`] is
//! *quiet* for a request if the slot was found and its bag doesn't have a
//! certain value. A [`Guard::Found`] only requires that the slot was found.
//! Both can also require a number of values ([`Needs`]). [`Guard::Each`] is
//! quiet if all of its parts are, and [`Guard::Either`] is quiet if at least
//! one part is. **If the guard of a child is quiet, plain evaluation of the
//! child gives a result that is known beforehand**: "NotApplicable", or for
//! some policies a decision without obligations ([`Quiet`]). A guard that isn't
//! quiet says nothing about the result, so the child is evaluated as usual.
//!
//! Skipping a Deny by mistake would grant access, so each rule below follows
//! from core spec 7. Where the specification gives no such rule, there is no
//! guard, and the child is always evaluated:
//!
//! - **A match** (7.6) with the `equal` function of a type and a designator is
//!   "False" if the bag was found and contains no value that is equal by this
//!   function. So the leaf is the value in the slot of the designator. A slot
//!   is one category, identifier, type, and issuer (7.3.4, 7.3.5). A slot with
//!   an issuer only contains the values of that issuer. Leaves exist only for
//!   the types whose `equal` compares one text or one whole number: string,
//!   anyURI, boolean, and integer up to 64 bits. Other functions have no leaf,
//!   and neither do selectors, because their evaluation can fail (7.3.7).
//! - **A missing attribute** is an empty bag, or "Indeterminate" with
//!   `MustBePresent` (7.3.5). An "Indeterminate" must not be skipped, so such a
//!   leaf [needs](Needs) a bag that isn't empty. **If a provider** failed,
//!   returned a value of another type, or hasn't been asked yet, the slot is
//!   unsettled, and no leaf in an unsettled slot is quiet. If a request has a
//!   value that isn't valid for its type, the whole request is rejected
//!   (7.3.3).
//! - **`<AllOf>`, `<AnyOf>`, `<Target>`** (Tables 1 to 3): one "False" match
//!   makes an `<AllOf>` "False", an `<AnyOf>` is "False" if all of its
//!   `<AllOf>` are, and one "False" `<AnyOf>` makes the target "No match", even
//!   if other parts are "Indeterminate". So it's enough to look at one match in
//!   each `<AllOf>` of one `<AnyOf>`.
//! - **A rule** (Table 4) is "NotApplicable" if its target doesn't match, or if
//!   its target matches and its condition is "False". If the target is
//!   "Indeterminate", so is the rule, whatever its condition is. So a guard
//!   from the condition also requires that every slot of the target was found,
//!   and there is no such guard if the target could fail in another way. The
//!   obligations of the rule don't matter, because they're only evaluated for a
//!   decision (7.18).
//! - **A condition**: `type-is-in` with a literal and a designator (A.3.10) is
//!   treated like a match. `type-equal` with a literal and `type-one-and-only`
//!   of a designator is similar, but fails unless the bag has exactly one value
//!   (A.3.10). `and` is "False" if one argument is, and `or` if all are, even
//!   if other arguments of `and` fail (A.3.5). A variable has no guard.
//! - **A policy or policy set** (Table 7) whose target doesn't match is
//!   "NotApplicable". If all of its children are quiet, its combining algorithm
//!   gives a result that is known beforehand. If this result is
//!   "NotApplicable", so is the policy, even with an "Indeterminate" target. If
//!   the result is a decision, as with the `*-unless-*` algorithms (C.6, C.7),
//!   it's only certain if the target is empty and the policy has no obligation
//!   or advice for that decision.
//! - **Only-one-applicable** (C.9) first evaluates only the targets, so there a
//!   policy counts as quiet only if its target doesn't match.
//! - **A broken reference** (7.15) is "Indeterminate" and has no guard.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::combine::{Duties, Verdict, combine};
use crate::function::{BagFunction, Logic, Scalar};
use crate::model::{Combining, Effect, Expr, Inner, Match, Policy, PolicySet, Rule, Source, Target};
use crate::text::Text;
use crate::value::Value;

/// Maximum [size](Guard::size) of one guard. Leaves count, and so do `Found`,
/// `Each`, and `Either`, including all alternatives.
const LARGEST: usize = 1024;

/// A value in the form that an index looks up. Two keys of the same slot are
/// equal exactly if the `equal` function of their type says so. All values of a
/// slot have one type, so a boolean can be stored as a number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Key {
    /// `Text` and `Uri` hold normalized text (see [`Text::compared`]).
    Text(Text),
    Uri(Text),
    Number(i64),
}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            // All keys of a slot have the same variant, so the hash doesn't
            // need to include it.
            Key::Text(text) | Key::Uri(text) => text.hash_quickly(state),
            Key::Number(number) => number.hash(state),
        }
    }
}

impl Key {
    pub fn of(value: &Value) -> Option<Self> {
        match value {
            Value::String(text) => Some(Key::Text(text.compared().clone())),
            Value::AnyUri(text) => Some(Key::Uri(text.compared().clone())),
            // An integer of more than 64 bits has no key. It isn't equal to any
            // value that has one.
            Value::Integer(number) => number.to_i64().map(Key::Number),
            Value::Boolean(truth) => Some(Key::Number((*truth).into())),
            _ => None,
        }
    }
}

/// The number of values that a bag must have for the evaluation not to fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needs {
    /// The bag can be empty.
    Nothing,
    /// `MustBePresent`: at least one value.
    Some,
    /// `one-and-only`: exactly one value.
    One,
}

#[derive(Debug)]
pub(crate) enum Guard {
    /// Quiet if the slot was found, its bag has the needed number of values,
    /// and none of them is `key`.
    Leaf { slot: usize, needs: Needs, key: Key },
    /// Quiet if the slot was found and its bag has the needed number of values.
    /// Only used together with a leaf, in `Each`.
    Found { slot: usize, needs: Needs },
    /// Quiet if at least one of these is quiet.
    Either(Vec<Arc<Guard>>),
    /// Quiet if all of these are quiet.
    Each(Vec<Arc<Guard>>),
}

impl Guard {
    pub fn size(&self) -> usize {
        match self {
            Guard::Leaf { .. } | Guard::Found { .. } => 1,
            Guard::Either(parts) | Guard::Each(parts) => 1 + parts.iter().map(|part| part.size()).sum::<usize>(),
        }
    }

    /// Returns a guard that is quiet if at least one alternative is. Leaves out
    /// alternatives that are `None` and those that would make the guard too
    /// large. Returns `None` if no alternative is left.
    fn either(alternatives: impl IntoIterator<Item = Option<Arc<Guard>>>) -> Option<Arc<Guard>> {
        let mut size = 0;
        let mut kept: Vec<Arc<Guard>> = Vec::new();
        for alternative in alternatives.into_iter().flatten() {
            let more = alternative.size();
            if size + more < LARGEST {
                size += more;
                kept.push(alternative);
            }
        }
        match kept.len() {
            0 | 1 => kept.pop(),
            _ => Some(Arc::new(Guard::Either(kept))),
        }
    }

    /// Returns a guard that is quiet if all parts are. Returns `None` if a part
    /// is `None` or the guard would be too large.
    fn each(parts: impl IntoIterator<Item = Option<Arc<Guard>>>) -> Option<Arc<Guard>> {
        let mut size = 0;
        let mut all: Vec<Arc<Guard>> = Vec::new();
        for part in parts {
            let part = part?;
            size += part.size();
            if size >= LARGEST {
                return None;
            }
            all.push(part);
        }
        Some(if all.len() == 1 { all.remove(0) } else { Arc::new(Guard::Each(all)) })
    }
}

/// The result of a child whose guard is quiet: `None` for "NotApplicable", or
/// the decision, which has no obligations or advice.
pub(crate) type Quiet = Option<Effect>;

/// What is known about a rule, policy, or policy set before there is a request.
#[derive(Debug, Clone, Default)]
pub(crate) struct Outlook {
    /// If this guard is quiet, the target doesn't match.
    pub target: Option<Arc<Guard>>,
    /// If this guard is quiet, the child has the result beside it.
    pub whole: Option<(Arc<Guard>, Quiet)>,
}

fn leaf(literal: &Value, source: &Source, at_least: Needs) -> Option<Arc<Guard>> {
    let Source::Attribute { slot, must_be_present } = source else { return None };
    let needs = if at_least == Needs::Nothing && *must_be_present { Needs::Some } else { at_least };
    Some(Arc::new(Guard::Leaf { slot: *slot, needs, key: Key::of(literal)? }))
}

fn of_match(one: &Match) -> Option<Arc<Guard>> {
    match one.function {
        Inner::Scalar(Scalar::Equal(_)) => leaf(&one.literal, &one.source, Needs::Nothing),
        _ => None,
    }
}

fn of_target(target: &Target) -> Option<Arc<Guard>> {
    let all_of = |all_of: &Vec<Match>| Guard::either(all_of.iter().map(of_match));
    Guard::either(target.iter().map(|any_of| Guard::each(any_of.iter().map(all_of))))
}

/// Returns the guards that must all be quiet so that the target can't be
/// "Indeterminate". Returns `None` if the target could be "Indeterminate" for a
/// reason other than the bag of a slot.
fn never_unknown(target: &Target) -> Option<Vec<Arc<Guard>>> {
    let found = |one: &Match| match (one.function, &one.source) {
        (Inner::Scalar(Scalar::Equal(_)), Source::Attribute { slot, must_be_present }) => {
            let needs = if *must_be_present { Needs::Some } else { Needs::Nothing };
            Some(Arc::new(Guard::Found { slot: *slot, needs }))
        }
        _ => None,
    };
    target.iter().flatten().flatten().map(found).collect()
}

/// Returns a guard that is quiet only if the condition is "False".
fn of_condition(condition: &Expr) -> Option<Arc<Guard>> {
    match condition {
        Expr::Bag { function: BagFunction::IsIn, arguments } => match &arguments[..] {
            [Expr::Literal(literal), Expr::Request(source)] => leaf(literal, source, Needs::Nothing),
            _ => None,
        },
        Expr::Scalar { function: Scalar::Equal(_), arguments, .. } => {
            let ([Expr::Literal(literal), Expr::Bag { function: BagFunction::OneAndOnly, arguments: bag }]
            | [Expr::Bag { function: BagFunction::OneAndOnly, arguments: bag }, Expr::Literal(literal)]) =
                &arguments[..]
            else {
                return None;
            };
            let [Expr::Request(source)] = &bag[..] else { return None };
            leaf(literal, source, Needs::One)
        }
        Expr::Logic { function: Logic::And, arguments } => Guard::either(arguments.iter().map(of_condition)),
        Expr::Logic { function: Logic::Or, arguments } => Guard::each(arguments.iter().map(of_condition)),
        _ => None,
    }
}

/// Returns a guard that is quiet only if the rule is "NotApplicable".
pub(crate) fn of_rule(rule: &Rule) -> Option<Arc<Guard>> {
    let from_condition = || {
        let condition = of_condition(rule.condition.as_ref()?)?;
        let found = never_unknown(&rule.target)?;
        Guard::each([condition].into_iter().chain(found).map(Some))
    };
    Guard::either([of_target(&rule.target), from_condition()])
}

/// Returns the guard and the result of a policy or policy set whose children
/// are all quiet.
fn of_children(
    target: &Target,
    combining: Combining,
    children: &[Option<(Arc<Guard>, Quiet)>],
    has_duties: impl Fn(Effect) -> bool,
) -> Option<(Arc<Guard>, Quiet)> {
    let guard = Guard::each(children.iter().map(|child| child.as_ref().map(|(guard, _)| guard.clone())))?;
    let verdict = |index: usize| match children[index] {
        Some((_, Some(effect))) => Verdict::Decided(effect, Duties::default()),
        _ => Verdict::NotApplicable,
    };
    // Runs the real combining algorithm on the known results of the children.
    // With `OnlyOneApplicable`, a quiet child is one whose target doesn't
    // match, so no policy applies.
    let combined = match combining {
        Combining::OnlyOneApplicable => Verdict::NotApplicable,
        _ => combine(combining, (0..children.len()).map(Ok), |index| Ok(verdict(index)), |_| None).ok()?,
    };
    match combined {
        Verdict::NotApplicable => Some((guard, None)),
        Verdict::Decided(effect, _) if target.is_empty() && !has_duties(effect) => Some((guard, Some(effect))),
        _ => None,
    }
}

fn outlook(target: &Target, from_children: Option<(Arc<Guard>, Quiet)>) -> Outlook {
    let own = of_target(target);
    let whole = match (own.clone(), from_children) {
        (Some(own), Some((children, None))) => Guard::either([Some(own), Some(children)]).map(|guard| (guard, None)),
        (Some(own), _) => Some((own, None)),
        (None, from_children) => from_children,
    };
    Outlook { target: own, whole }
}

pub(crate) fn of_policy(policy: &Policy, rules: &[Option<(Arc<Guard>, Quiet)>]) -> Outlook {
    let has_duties = |effect| policy.duties.iter().any(|duty| duty.on == effect);
    outlook(&policy.target, of_children(&policy.target, policy.combining, rules, has_duties))
}

/// `children` is the result of [`for_set`].
pub(crate) fn of_set(set: &PolicySet, children: &[Option<(Arc<Guard>, Quiet)>]) -> Outlook {
    let has_duties = |effect| set.duties.iter().any(|duty| duty.on == effect);
    outlook(&set.target, of_children(&set.target, set.combining, children, has_duties))
}

/// Returns the parts of the children's outlooks that are valid for the
/// combining algorithm of their policy set.
pub(crate) fn for_set(combining: Combining, children: &[Outlook]) -> Vec<Option<(Arc<Guard>, Quiet)>> {
    let part = |child: &Outlook| match combining {
        Combining::OnlyOneApplicable => child.target.clone().map(|guard| (guard, None)),
        _ => child.whole.clone(),
    };
    children.iter().map(part).collect()
}
