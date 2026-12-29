//! What must be in a request for a rule or a policy to matter: worked out
//! when a policy is loaded, for the [index](crate::policy_index) to skip by.
//!
//! A [`Guard`] is made of leaves, each a value in a slot. It is *quiet* for a
//! request when none of its leaves is there. **What it promises: when it is
//! quiet, plain evaluation gives one result that is known beforehand**, and
//! that is "NotApplicable", or for some policies a decision with no
//! obligations ([`Quiet`]). It never promises anything else, so a guard that
//! is not quiet only means that the child is evaluated as always.
//!
//! Wrongly passing over a Deny would grant access, so each step is one that
//! core spec 7 proves. Where there is none, there is no guard, and the child
//! is always evaluated:
//!
//! - **A match** (7.6) of a type's `equal` over a designator is "False" when
//!   the bag was found and does not hold the value, by that same `equal`. So
//!   the leaf is the value in the designator's slot. A slot is one category,
//!   identifier, type and issuer (7.3.4, 7.3.5): one with an issuer holds only
//!   what that issuer says. The types are those whose `equal` is that of one
//!   text or whole number: string, anyURI, boolean, and integer up to 64
//!   bits. No other function has a leaf, and no selector, whose evaluation can fail (7.3.7).
//! - **A missing attribute** is an empty bag, or "Indeterminate" with
//!   `MustBePresent` (7.3.5), which may not be skipped: such a leaf
//!   [needs](Needs) the bag not to be empty. **A failing provider**, one not
//!   yet asked, or one that gave another type, leaves the slot unsettled, and
//!   no leaf in an unsettled slot is quiet. A value that is not valid for its
//!   type is refused with the whole request (7.3.3).
//! - **`<AllOf>`, `<AnyOf>`, `<Target>`** (Tables 1 to 3): one "False" match
//!   makes an `<AllOf>` "False", all of them an `<AnyOf>`, and one `<AnyOf>`
//!   the target "No match", whatever else is "Indeterminate". So one match of
//!   each `<AllOf>` of one `<AnyOf>` is enough.
//! - **A rule** (Table 4) whose target does not match, or matches with a
//!   "False" condition, is "NotApplicable". With an "Indeterminate" target it
//!   is not, whatever its condition: so a guard from the condition also needs
//!   every slot of the target to be found, and there is none if the target
//!   could fail in another way. Its obligations play no part (7.18).
//! - **A condition**: `type-is-in` of a literal and a designator (A.3.10) as
//!   a match; `type-equal` of a literal and `type-one-and-only` of a
//!   designator, which fails unless there is one value (A.3.10); `and` and
//!   `or` of these, which one "False", or all, make "False" even when others
//!   fail (A.3.5). A variable has no guard.
//! - **A policy or set** (Table 7) whose target does not match is
//!   "NotApplicable". If all its children are quiet, the result is what its
//!   algorithm makes of theirs. If that is "NotApplicable", so is the policy,
//!   also with an "Indeterminate" target. If it is a decision, as `*-unless-*`
//!   give (C.6, C.7), it stands only when the target is empty and the policy
//!   has no obligation or advice for it.
//! - **Only-one-applicable** (C.9) asks only for targets, so a policy counts
//!   as quiet there only when its target does not match.
//! - **A broken reference** (7.15) is "Indeterminate", and has no guard.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use crate::combine::{Duties, Verdict, combine};
use crate::function::{BagFunction, Logic, Scalar};
use crate::model::{Combining, Effect, Expr, Inner, Match, Policy, PolicySet, Rule, Source, Target};
use crate::text::Text;
use crate::value::Value;

/// The leaves one guard may have, over all its alternatives.
const LARGEST: usize = 1024;

/// A value as an index finds it: equal here exactly when its type's `equal`
/// says so. A slot has one type, so a truth value may pass for a number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Key {
    /// Both in the form to compare; see [`Text::compared`].
    Text(Text),
    Uri(Text),
    Number(i64),
}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            // A slot has one type, so nothing needs to tell these two apart.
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
            // One that does not fit has none: it is equal to no key.
            Value::Integer(number) => number.to_i64().map(Key::Number),
            Value::Boolean(truth) => Some(Key::Number((*truth).into())),
            _ => None,
        }
    }
}

/// What a bag must hold beside, or evaluation fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needs {
    /// An empty bag will do.
    Nothing,
    /// `MustBePresent`: one value at least.
    Some,
    /// `one-and-only`: one value.
    One,
}

#[derive(Debug)]
pub(crate) enum Guard {
    /// Quiet when the slot was found, holds what is needed, and not the value.
    Leaf { slot: usize, needs: Needs, key: Key },
    /// Quiet when the slot was found and holds what is needed. Only ever
    /// beside a leaf.
    Found { slot: usize, needs: Needs },
    /// Any one of these is enough.
    Either(Vec<Arc<Guard>>),
    /// All of these are needed.
    Each(Vec<Arc<Guard>>),
}

impl Guard {
    pub fn size(&self) -> usize {
        match self {
            Guard::Leaf { .. } | Guard::Found { .. } => 1,
            Guard::Either(parts) | Guard::Each(parts) => 1 + parts.iter().map(|part| part.size()).sum::<usize>(),
        }
    }

    /// As many of the alternatives as there is room for; `None` for none.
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

    /// `None` when one has no guard, or all are too many.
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

/// What a child gives when its guard is quiet: "NotApplicable", or this
/// decision with no obligations or advice.
pub(crate) type Quiet = Option<Effect>;

/// What is known of a rule, policy or set before any request.
#[derive(Debug, Clone, Default)]
pub(crate) struct Outlook {
    /// Quiet: its target does not match.
    pub target: Option<Arc<Guard>>,
    /// Quiet: its result is this one.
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

/// What a target needs so that it cannot be "Indeterminate"; `None` when it
/// could be for another reason than a slot.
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

/// Quiet: the expression is "False".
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

/// Quiet: the rule is "NotApplicable".
pub(crate) fn of_rule(rule: &Rule) -> Option<Arc<Guard>> {
    let from_condition = || {
        let condition = of_condition(rule.condition.as_ref()?)?;
        let found = never_unknown(&rule.target)?;
        Guard::each([condition].into_iter().chain(found).map(Some))
    };
    Guard::either([of_target(&rule.target), from_condition()])
}

/// What a policy or set is when all its children are quiet.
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
    // The algorithm itself says what it makes of them.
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

/// `children` as [`for_set`] gives them.
pub(crate) fn of_set(set: &PolicySet, children: &[Option<(Arc<Guard>, Quiet)>]) -> Outlook {
    let has_duties = |effect| set.duties.iter().any(|duty| duty.on == effect);
    outlook(&set.target, of_children(&set.target, set.combining, children, has_duties))
}

/// What the algorithm of a set may take of its children's outlooks.
pub(crate) fn for_set(combining: Combining, children: &[Outlook]) -> Vec<Option<(Arc<Guard>, Quiet)>> {
    let part = |child: &Outlook| match combining {
        Combining::OnlyOneApplicable => child.target.clone().map(|guard| (guard, None)),
        _ => child.whole.clone(),
    };
    children.iter().map(part).collect()
}
