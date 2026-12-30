//! The combining algorithms of appendix C, implemented like its pseudocode.

use crate::error::{BudgetExceeded, Status};
use crate::model::{Combining, Effect};
use crate::response::Duty;

/// The decisions that an "Indeterminate" could have been without the error
/// (core spec 7.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extent {
    Deny,
    Permit,
    Both,
}

impl From<Effect> for Extent {
    fn from(effect: Effect) -> Self {
        match effect {
            Effect::Permit => Extent::Permit,
            Effect::Deny => Extent::Deny,
        }
    }
}

/// The obligations and advice that are passed up with a decision (core
/// spec 7.18).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Duties {
    pub obligations: Vec<Duty>,
    pub advice: Vec<Duty>,
}

impl Duties {
    fn append(&mut self, mut other: Duties) {
        self.obligations.append(&mut other.obligations);
        self.advice.append(&mut other.advice);
    }
}

/// The result of evaluating a rule, a policy, or a policy set.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Verdict {
    Decided(Effect, Duties),
    NotApplicable,
    Indeterminate(Extent, Box<Status>),
}

/// Combines the children that `order` names, in that order. `decide` evaluates
/// one child. `effect` returns the effect of a rule, and `None` for a policy.
/// If the evaluation of a child is stopped, the whole combination stops.
pub(crate) fn combine(
    algorithm: Combining,
    order: impl Iterator<Item = Result<usize, BudgetExceeded>>,
    decide: impl Fn(usize) -> Result<Verdict, BudgetExceeded>,
    effect: impl Fn(usize) -> Option<Effect>,
) -> Result<Verdict, BudgetExceeded> {
    match algorithm {
        Combining::DenyOverrides => overrides(Effect::Deny, order, decide),
        Combining::PermitOverrides => overrides(Effect::Permit, order, decide),
        Combining::DenyUnlessPermit => unless(Effect::Permit, order, decide),
        Combining::PermitUnlessDeny => unless(Effect::Deny, order, decide),
        Combining::FirstApplicable => first_applicable(order, decide),
        Combining::LegacyDenyOverrides => legacy_overrides(Effect::Deny, order, decide, effect),
        Combining::LegacyPermitOverrides => legacy_overrides(Effect::Permit, order, decide, effect),
        // The evaluator has a separate function for this algorithm, because it
        // checks targets first.
        Combining::OnlyOneApplicable => Ok(Verdict::Indeterminate(
            Extent::Both,
            Box::new(Status::processing("only-one-applicable cannot combine rules")),
        )),
    }
}

fn opposite(effect: Effect) -> Effect {
    match effect {
        Effect::Permit => Effect::Deny,
        Effect::Deny => Effect::Permit,
    }
}

/// Deny-overrides (C.2) and permit-overrides (C.4), which mirror each other.
/// `strong` is the effect that takes precedence.
fn overrides(
    strong: Effect,
    order: impl Iterator<Item = Result<usize, BudgetExceeded>>,
    decide: impl Fn(usize) -> Result<Verdict, BudgetExceeded>,
) -> Result<Verdict, BudgetExceeded> {
    let mut weak: Option<Duties> = None;
    // The first error of each extent: strong, weak, both.
    let (mut strong_error, mut weak_error, mut both_error) = (None, None, None);
    for index in order {
        let index = index?;
        match decide(index)? {
            Verdict::Decided(effect, duties) if effect == strong => return Ok(Verdict::Decided(effect, duties)),
            Verdict::Decided(_, duties) => weak.get_or_insert_default().append(duties),
            Verdict::NotApplicable => {}
            Verdict::Indeterminate(extent, status) => {
                let first = match extent {
                    Extent::Both => &mut both_error,
                    extent if extent == Extent::from(strong) => &mut strong_error,
                    _ => &mut weak_error,
                };
                first.get_or_insert(status);
            }
        }
    }
    if let Some(status) = both_error {
        return Ok(Verdict::Indeterminate(Extent::Both, status));
    }
    if let Some(status) = strong_error {
        let extent = if weak_error.is_some() || weak.is_some() { Extent::Both } else { strong.into() };
        return Ok(Verdict::Indeterminate(extent, status));
    }
    if let Some(duties) = weak {
        return Ok(Verdict::Decided(opposite(strong), duties));
    }
    if let Some(status) = weak_error {
        return Ok(Verdict::Indeterminate(opposite(strong).into(), status));
    }
    Ok(Verdict::NotApplicable)
}

/// Deny-unless-permit (C.6) and permit-unless-deny (C.7). The result is
/// `wanted` if any child returns it. Otherwise, the result is the opposite
/// effect, even if children are `Indeterminate`.
fn unless(
    wanted: Effect,
    order: impl Iterator<Item = Result<usize, BudgetExceeded>>,
    decide: impl Fn(usize) -> Result<Verdict, BudgetExceeded>,
) -> Result<Verdict, BudgetExceeded> {
    let mut others = Duties::default();
    for index in order {
        let index = index?;
        match decide(index)? {
            Verdict::Decided(effect, duties) if effect == wanted => return Ok(Verdict::Decided(effect, duties)),
            Verdict::Decided(_, duties) => others.append(duties),
            Verdict::NotApplicable | Verdict::Indeterminate(..) => {}
        }
    }
    Ok(Verdict::Decided(opposite(wanted), others))
}

/// First-applicable (C.8). This algorithm doesn't track the extent of an error,
/// so according to C.1, algorithms that do track it treat the error as
/// "Indeterminate{DP}".
fn first_applicable(
    order: impl Iterator<Item = Result<usize, BudgetExceeded>>,
    decide: impl Fn(usize) -> Result<Verdict, BudgetExceeded>,
) -> Result<Verdict, BudgetExceeded> {
    for index in order {
        let index = index?;
        match decide(index)? {
            Verdict::NotApplicable => {}
            Verdict::Indeterminate(_, status) => return Ok(Verdict::Indeterminate(Extent::Both, status)),
            decided => return Ok(decided),
        }
    }
    Ok(Verdict::NotApplicable)
}

/// The legacy deny-overrides (C.10) and permit-overrides (C.12). For rules, the
/// two mirror each other. For policies, they don't: under deny-overrides, an
/// "Indeterminate" results in "Deny", and under permit-overrides, a "Deny"
/// takes precedence over an "Indeterminate".
fn legacy_overrides(
    strong: Effect,
    order: impl Iterator<Item = Result<usize, BudgetExceeded>>,
    decide: impl Fn(usize) -> Result<Verdict, BudgetExceeded>,
    effect_of: impl Fn(usize) -> Option<Effect>,
) -> Result<Verdict, BudgetExceeded> {
    let mut weak: Option<Duties> = None;
    let mut error = None;
    let mut strong_error = None;
    for index in order {
        let index = index?;
        match decide(index)? {
            Verdict::Decided(effect, duties) if effect == strong => return Ok(Verdict::Decided(effect, duties)),
            Verdict::Decided(_, duties) => weak.get_or_insert_default().append(duties),
            Verdict::NotApplicable => {}
            Verdict::Indeterminate(_, status) => match effect_of(index) {
                Some(effect) if effect == strong => {
                    strong_error.get_or_insert(status);
                }
                None if strong == Effect::Deny => return Ok(Verdict::Decided(Effect::Deny, Duties::default())),
                _ => {
                    error.get_or_insert(status);
                }
            },
        }
    }
    if let Some(status) = strong_error {
        return Ok(Verdict::Indeterminate(Extent::Both, status));
    }
    if let Some(duties) = weak {
        return Ok(Verdict::Decided(opposite(strong), duties));
    }
    if let Some(status) = error {
        return Ok(Verdict::Indeterminate(Extent::Both, status));
    }
    Ok(Verdict::NotApplicable)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the verdict for a letter: `P`, `D`, `N`, or one of the errors
    /// `p`, `d`, and `b` (both). The letters stand for children and for the
    /// result.
    fn verdict(letter: char) -> Verdict {
        let error = |extent| Verdict::Indeterminate(extent, Box::new(Status::processing("")));
        match letter {
            'P' => Verdict::Decided(Effect::Permit, Duties::default()),
            'D' => Verdict::Decided(Effect::Deny, Duties::default()),
            'p' => error(Extent::Permit),
            'd' => error(Extent::Deny),
            'b' => error(Extent::Both),
            _ => Verdict::NotApplicable,
        }
    }

    fn check(algorithm: Combining, rules: bool, cases: &[(&str, char)]) {
        for (children, expected) in cases {
            let children: Vec<char> = children.chars().collect();
            let effect = |index: usize| match children[index] {
                _ if !rules => None,
                'P' | 'p' => Some(Effect::Permit),
                _ => Some(Effect::Deny),
            };
            let found = combine(algorithm, (0..children.len()).map(Ok), |index| Ok(verdict(children[index])), effect);
            assert_eq!(found, Ok(verdict(*expected)), "{algorithm:?} over {children:?}");
        }
    }

    #[test]
    fn the_overrides_track_what_an_error_could_have_been() {
        let deny = [
            ("PD", 'D'),
            ("bD", 'D'),
            ("Pb", 'b'),
            ("dP", 'b'),
            ("dp", 'b'),
            ("d", 'd'),
            ("dN", 'd'),
            ("Pp", 'P'),
            ("p", 'p'),
            ("NN", 'N'),
            ("", 'N'),
        ];
        check(Combining::DenyOverrides, false, &deny);
        let permit = [
            ("DP", 'P'),
            ("bP", 'P'),
            ("Db", 'b'),
            ("pD", 'b'),
            ("pd", 'b'),
            ("p", 'p'),
            ("Dd", 'D'),
            ("d", 'd'),
            ("N", 'N'),
        ];
        check(Combining::PermitOverrides, false, &permit);
    }

    #[test]
    fn the_unless_algorithms_always_decide() {
        check(Combining::DenyUnlessPermit, false, &[("", 'D'), ("bP", 'P'), ("pN", 'D'), ("D", 'D')]);
        check(Combining::PermitUnlessDeny, false, &[("", 'P'), ("bD", 'D'), ("dN", 'P'), ("P", 'P')]);
    }

    #[test]
    fn the_first_applicable_wins_and_loses_its_extent() {
        check(Combining::FirstApplicable, false, &[("NPD", 'P'), ("NdP", 'b'), ("NN", 'N')]);
    }

    #[test]
    fn the_legacy_algorithms_differ_for_rules_and_policies() {
        check(Combining::LegacyDenyOverrides, true, &[("dP", 'b'), ("pP", 'P'), ("p", 'b'), ("dD", 'D')]);
        check(Combining::LegacyDenyOverrides, false, &[("pP", 'D'), ("P", 'P'), ("N", 'N')]);
        check(Combining::LegacyPermitOverrides, true, &[("pD", 'b'), ("dD", 'D'), ("d", 'b'), ("pP", 'P')]);
        check(Combining::LegacyPermitOverrides, false, &[("bD", 'D'), ("b", 'b'), ("bP", 'P')]);
    }

    #[test]
    fn a_stopped_evaluation_is_never_combined() {
        let stopped = BudgetExceeded { limit: 1 };
        for algorithm in [
            Combining::DenyOverrides,
            Combining::PermitOverrides,
            Combining::DenyUnlessPermit,
            Combining::PermitUnlessDeny,
            Combining::FirstApplicable,
            Combining::LegacyDenyOverrides,
            Combining::LegacyPermitOverrides,
        ] {
            assert_eq!(combine(algorithm, (0..1).map(Ok), |_| Err(stopped), |_| None), Err(stopped));
        }
    }
}
