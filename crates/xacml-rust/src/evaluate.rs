//! Evaluates a loaded policy for a request (core spec section 7).

use std::borrow::Cow;
use std::cell::{Cell, OnceCell, RefCell};
use std::sync::Arc;

use crate::apply;
use crate::bag_index::KEPT;
use crate::combine::{Duties, Extent, Verdict, combine};
use crate::context::Context;
use crate::error::{BudgetExceeded, Failure, Status, StatusCode};
use crate::extension::{Argument, Arguments, ExpressionValue, Registered};
use crate::function::{BagFunction, HigherOrder, Logic, Scalar, XPathFunction};
use crate::model::{
    Combining, DutyExpression, Effect, Expr, Inner, Match, Policy, PolicyName, PolicyNode, PolicySet, Rule, Selector,
    Source, Target,
};
use crate::policy_index::{Likely, Order, PolicyIndex};
use crate::regexp::Pattern;
use crate::response::{AttributeAssignment, Duty};
use crate::text::Text;
use crate::value::Value;
use crate::xml::escaped_length;

/// Bags up to this length are always searched one value after the other.
const SHORT_BAG: usize = 16;

/// The steps that a call of a custom function costs, in addition to the steps
/// for its arguments and its result.
const CALL: usize = 8;

/// The result of an expression: one value or a bag, borrowed where possible.
#[derive(Debug, Clone)]
enum Found<'c> {
    One(Cow<'c, Value>),
    Bag(Cow<'c, [Value]>),
}

/// The variables of the policy that is being evaluated. A variable is evaluated
/// when an expression first refers to it, and its result is then kept (core
/// spec 7.8).
struct Variables<'c> {
    definitions: &'c [Expr],
    found: Vec<OnceCell<Result<Found<'c>, Box<Status>>>>,
}

impl<'c> Variables<'c> {
    fn new(definitions: &'c [Expr]) -> Self {
        // Most policies define no variables, and an empty `Vec` allocates no
        // memory.
        Variables { definitions, found: definitions.iter().map(|_| OnceCell::new()).collect() }
    }
}

/// The result of a target, or of a part of a target (core spec 7.7).
enum Matched {
    Yes,
    No,
    Unknown(Box<Status>),
}

pub(crate) struct Evaluator<'c> {
    context: &'c Context<'c>,
    /// The custom functions. `Expr::Custom` has the index of its function.
    functions: &'c [Registered],
    /// The policies that applied. `None` if the request doesn't ask for them.
    applied: Option<RefCell<Vec<Arc<PolicyName>>>>,
    /// The error of the first rule, policy, or policy set that was evaluated to
    /// "Indeterminate". Empty if there was none.
    failed: OnceCell<Box<Status>>,
    /// The number of values that policy indexes have scanned in string and
    /// URI bags during this evaluation.
    read: Cell<usize>,
}

fn wrong_shape() -> Failure {
    Status::processing("an expression gave a bag for a value, or a value for a bag").into()
}

/// Returns `true` at the first true result. A stopped evaluation returns
/// immediately with its error. Otherwise, returns the first error if any test
/// failed, or `false` if all results were false.
fn any<T>(
    items: impl IntoIterator<Item = T>,
    mut test: impl FnMut(T) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    let mut unknown = None;
    for item in items {
        match test(item) {
            Ok(true) => return Ok(true),
            Ok(false) => {}
            Err(Failure::Stopped(stopped)) => return Err(stopped.into()),
            Err(failure) => {
                unknown.get_or_insert(failure);
            }
        }
    }
    unknown.map_or(Ok(false), Err)
}

/// Returns `false` at the first false result. A stopped evaluation returns
/// immediately with its error. Otherwise, returns the first error if any test
/// failed, or `true` if all results were true.
fn all<T>(
    items: impl IntoIterator<Item = T>,
    mut test: impl FnMut(T) -> Result<bool, Failure>,
) -> Result<bool, Failure> {
    any(items, |item| test(item).map(|holds| !holds)).map(|fails| !fails)
}

impl<'c> Evaluator<'c> {
    pub fn new(context: &'c Context<'c>, functions: &'c [Registered], list_policies: bool) -> Self {
        let applied = list_policies.then(RefCell::default);
        Evaluator { context, functions, applied, failed: OnceCell::new(), read: Cell::new(0) }
    }

    /// Returns the policies that applied, or none if the request doesn't ask
    /// for them. Also returns the error of the first rule, policy, or policy
    /// set that was evaluated to "Indeterminate", if any.
    pub fn finish(self) -> (Vec<Arc<PolicyName>>, Option<Box<Status>>) {
        (self.applied.map(RefCell::into_inner).unwrap_or_default(), self.failed.into_inner())
    }

    /// Returns the "Indeterminate" verdict of a rule, policy, or policy set,
    /// and stores its error in `failed` if it's the first. Every new error must
    /// be passed to this method, because a combining algorithm can discard the
    /// verdict. An index never skips a child that would be "Indeterminate": see
    /// [`crate::guard`].
    #[cold]
    fn unknown(&self, extent: Extent, status: Box<Status>) -> Verdict {
        self.failed.get_or_init(|| status.clone());
        Verdict::Indeterminate(extent, status)
    }

    /// Returns the children to evaluate: all of them, or those that the index
    /// doesn't skip.
    fn order<'e>(&'e self, index: Option<&'e PolicyIndex>, count: usize) -> Order<'e, 'c> {
        match index {
            Some(index) => Order::Likely(Likely::new(index, self.context, self.applied.is_some(), &self.read)),
            None => Order::All(0..count),
        }
    }

    // ---- policies ---------------------------------------------------------

    pub fn node(&self, node: &'c PolicyNode) -> Result<Verdict, BudgetExceeded> {
        self.context.budget.step()?;
        let verdict = match node {
            PolicyNode::Policy(policy) => self.policy(policy)?,
            PolicyNode::Set(set) => self.policy_set(set)?,
            PolicyNode::Broken(status) => self.unknown(Extent::Both, Box::new(status.clone())),
        };
        if let (Some(applied), Verdict::Decided(..)) = (&self.applied, &verdict) {
            let name = match node {
                PolicyNode::Policy(policy) => Some(&policy.name),
                PolicyNode::Set(set) => Some(&set.name),
                PolicyNode::Broken(_) => None,
            };
            if let Some(name) = name {
                self.context.budget.written(escaped_length(&name.id) + name.version.len())?;
                applied.borrow_mut().push(name.clone());
            }
        }
        Ok(verdict)
    }

    fn policy(&self, policy: &'c Policy) -> Result<Verdict, BudgetExceeded> {
        let matched = self.target(&policy.target)?;
        if matches!(matched, Matched::No) {
            return Ok(Verdict::NotApplicable);
        }
        // `Variables::new` creates a cell for each variable, even if it's never
        // used.
        self.context.budget.steps(policy.variables.len() / 4)?;
        let variables = Variables::new(&policy.variables);
        let combined = combine(
            policy.combining,
            self.order(policy.index.as_ref(), policy.rules.len()),
            |index| self.rule(&policy.rules[index], &variables),
            |index| Some(policy.rules[index].effect),
        )?;
        self.conclude(matched, combined, &policy.duties, &variables)
    }

    fn policy_set(&self, set: &'c PolicySet) -> Result<Verdict, BudgetExceeded> {
        let matched = self.target(&set.target)?;
        if matches!(matched, Matched::No) {
            return Ok(Verdict::NotApplicable);
        }
        let combined = if set.combining == Combining::OnlyOneApplicable {
            self.only_one_applicable(set)?
        } else {
            let order = self.order(set.index.as_ref(), set.children.len());
            combine(set.combining, order, |index| self.node(&set.children[index]), |_| None)?
        };
        self.conclude(matched, combined, &set.duties, &Variables::new(&[]))
    }

    /// Evaluates a policy set with `only-one-applicable` (core spec C.9): first
    /// the targets of the children, and then only the child whose target
    /// matches. The result is "Indeterminate" as soon as a target fails or a
    /// second one matches.
    fn only_one_applicable(&self, set: &'c PolicySet) -> Result<Verdict, BudgetExceeded> {
        let unknown = |status| Ok(self.unknown(Extent::Both, status));
        let mut selected = None;
        for index in self.order(set.index.as_ref(), set.children.len()) {
            let child = &set.children[index?];
            self.context.budget.step()?;
            let target = match child {
                PolicyNode::Policy(policy) => &policy.target,
                PolicyNode::Set(set) => &set.target,
                PolicyNode::Broken(status) => return unknown(Box::new(status.clone())),
            };
            match self.target(target)? {
                Matched::No => {}
                Matched::Unknown(status) => return unknown(status),
                Matched::Yes if selected.is_some() => {
                    return unknown(Box::new(Status::processing("more than one policy applies")));
                }
                Matched::Yes => selected = Some(child),
            }
        }
        match selected {
            Some(child) => match self.node(child)? {
                // This algorithm doesn't track the extent of an error (C.1).
                Verdict::Indeterminate(_, status) => unknown(status),
                verdict => Ok(verdict),
            },
            None => Ok(Verdict::NotApplicable),
        }
    }

    /// Adds the obligations and advice of the policy or policy set to the
    /// combined result. If the target is "Indeterminate", returns the result
    /// that Table 7 gives for it instead.
    fn conclude(
        &self,
        matched: Matched,
        combined: Verdict,
        duties: &'c [DutyExpression],
        variables: &Variables<'c>,
    ) -> Result<Verdict, BudgetExceeded> {
        if let Matched::Unknown(status) = matched {
            return Ok(match combined {
                Verdict::NotApplicable => Verdict::NotApplicable,
                Verdict::Decided(effect, _) => self.unknown(effect.into(), status),
                Verdict::Indeterminate(extent, _) => self.unknown(extent, status),
            });
        }
        match combined {
            Verdict::Decided(effect, from_below) => self.with_duties(effect, from_below, duties, variables),
            other => Ok(other),
        }
    }

    /// Evaluates a rule (core spec 7.11, Table 4).
    fn rule(&self, rule: &'c Rule, variables: &Variables<'c>) -> Result<Verdict, BudgetExceeded> {
        self.context.budget.step()?;
        let unknown = |status| Ok(self.unknown(rule.effect.into(), status));
        match self.target(&rule.target)? {
            Matched::Yes => {}
            Matched::No => return Ok(Verdict::NotApplicable),
            Matched::Unknown(status) => return unknown(status),
        }
        if let Some(condition) = &rule.condition {
            match self.truth(condition, variables) {
                Ok(true) => {}
                Ok(false) => return Ok(Verdict::NotApplicable),
                Err(failure) => return unknown(failure.status()?),
            }
        }
        self.with_duties(rule.effect, Duties::default(), &rule.duties, variables)
    }

    /// Evaluates the obligations and advice for this effect (core spec 7.18),
    /// and adds them to `duties`. If one is "Indeterminate", so is the whole
    /// rule or policy.
    fn with_duties(
        &self,
        effect: Effect,
        mut duties: Duties,
        expressions: &'c [DutyExpression],
        variables: &Variables<'c>,
    ) -> Result<Verdict, BudgetExceeded> {
        self.context.budget.steps(expressions.len() / 16)?;
        for expression in expressions.iter().filter(|expression| expression.on == effect) {
            match self.duty(expression, variables) {
                Ok(duty) if expression.is_obligation => duties.obligations.push(duty),
                Ok(duty) => duties.advice.push(duty),
                Err(failure) => return Ok(self.unknown(effect.into(), failure.status()?)),
            }
        }
        Ok(Verdict::Decided(effect, duties))
    }

    /// Evaluates one obligation or advice (core spec 5.39). Each value of a bag
    /// gives one attribute assignment, and an empty bag gives none.
    #[inline(never)]
    fn duty(&self, duty: &'c DutyExpression, variables: &Variables<'c>) -> Result<Duty, Failure> {
        self.context.budget.written(escaped_length(&duty.id))?;
        let mut assignments = Vec::with_capacity(duty.assignments.len());
        for assignment in &duty.assignments {
            let found = self.expression(&assignment.value, variables)?;
            let values = match &found {
                Found::One(value) => std::slice::from_ref(value.as_ref()),
                Found::Bag(values) => values,
            };
            // Counts the size of the output, because each value can be written
            // into every one of many results.
            let names = escaped_length(&assignment.id)
                + assignment.category.as_deref().map_or(0, escaped_length)
                + assignment.issuer.as_deref().map_or(0, escaped_length);
            for value in values {
                self.context.budget.written(names + value.written())?;
            }
            assignments.extend(values.iter().map(|value| AttributeAssignment {
                id: assignment.id.clone(),
                category: assignment.category.clone(),
                issuer: assignment.issuer.clone(),
                value: value.clone(),
            }));
        }
        Ok(Duty { id: duty.id.clone(), assignments })
    }

    // ---- targets ----------------------------------------------------------

    /// Evaluates a target (core spec 7.7, Tables 1 to 3).
    fn target(&self, target: &'c Target) -> Result<Matched, BudgetExceeded> {
        let matched = all(target, |any_of| any(any_of, |all_of| all(all_of, |one| self.one_match(one))));
        match matched {
            Ok(true) => Ok(Matched::Yes),
            Ok(false) => Ok(Matched::No),
            Err(failure) => failure.status().map(Matched::Unknown),
        }
    }

    /// Evaluates a `<Match>` (core spec 7.6), which is true if its function is
    /// true for any value of the bag.
    fn one_match(&self, one: &'c Match) -> Result<bool, Failure> {
        let budget = self.context.budget;
        budget.step()?;
        let bag = self.source(&one.source)?;
        if let Inner::Scalar(Scalar::Equal(_)) = one.function {
            return self.is_in(&one.literal, &bag, &one.source);
        }
        any(bag.iter(), |value| {
            let result = self.inner(&one.function, &[&one.literal, value], one.pattern.as_deref())?;
            apply::boolean(&result)
        })
    }

    /// Returns whether `bag`, the bag of `source`, contains the value.
    fn is_in(&self, value: &Value, bag: &[Value], source: &Source) -> Result<bool, Failure> {
        match source {
            // `Context::holds` can build an index for a bag, which is only
            // worthwhile for a long one. For a short bag, even checking whether
            // to build it would cost too much.
            Source::Attribute { slot, .. } if bag.len() > SHORT_BAG => self.context.holds(*slot, value),
            _ => apply::is_in(value, bag, self.context.budget),
        }
    }

    // ---- expressions ------------------------------------------------------

    fn source(&self, source: &'c Source) -> Result<Cow<'c, [Value]>, Failure> {
        match source {
            Source::Attribute { slot, must_be_present } => {
                let bag = self.context.bag(*slot)?;
                if bag.is_empty() && *must_be_present {
                    return Err(Status::missing(self.context.missing(*slot)).into());
                }
                Ok(Cow::Borrowed(bag))
            }
            Source::Selector(selector) => self.selector(selector).map(Cow::Owned),
        }
    }

    /// Evaluates an `<AttributeSelector>` (core spec 7.3.7).
    fn selector(&self, selector: &'c Selector) -> Result<Vec<Value>, Failure> {
        let budget = self.context.budget;
        let nothing = || {
            if selector.must_be_present {
                let message = "an attribute selector found nothing";
                return Err(Status::new(StatusCode::MissingAttribute, message).into());
            }
            Ok(Vec::new())
        };
        let Some(content) = self.context.content(&selector.category)? else { return nothing() };
        let start = match selector.context {
            None => 0,
            Some(slot) => {
                let wrong = |message: &'static str| Failure::from(Status::syntax(message));
                let [Value::XPathExpression(path)] = self.context.bag(slot)? else {
                    return Err(wrong("the context selector is not one XPath expression"));
                };
                if path.category != selector.category {
                    return Err(wrong("the context selector is of another category"));
                }
                match path.path.select(content, 0, budget)?[..] {
                    [node] => node,
                    _ => return Err(wrong("the context selector does not select one node")),
                }
            }
        };
        let nodes = selector.path.select(content, start, budget)?;
        if nodes.is_empty() {
            return nothing();
        }
        let mut values = Vec::with_capacity(nodes.len());
        for node in nodes {
            budget.steps(KEPT + content.end(node) - node)?;
            // `count_parsing` also counts the bytes that are joined here.
            let text: String = content.texts(node).collect();
            apply::count_parsing(selector.data_type, &text, budget)?;
            values.push(Value::parse(selector.data_type, &text).map_err(Status::processing)?);
        }
        Ok(values)
    }

    fn expression(&self, expression: &'c Expr, variables: &Variables<'c>) -> Result<Found<'c>, Failure> {
        self.context.budget.step()?;
        match expression {
            Expr::Literal(value) => Ok(Found::One(Cow::Borrowed(value))),
            Expr::Request(source) => self.source(source).map(Found::Bag),
            Expr::Variable(index) => {
                let found = variables.found[*index].get();
                let found = match found {
                    Some(found) => found,
                    None => {
                        let result = match self.expression(&variables.definitions[*index], variables) {
                            Ok(found) => Ok(found),
                            // A stopped evaluation isn't kept, because the whole
                            // evaluation ends here.
                            Err(failure) => Err(failure.status()?),
                        };
                        variables.found[*index].get_or_init(|| result)
                    }
                };
                if let Ok(Found::Bag(Cow::Owned(bag))) = found {
                    self.context.budget.steps(bag.len())?;
                }
                found.clone().map_err(Failure::Indeterminate)
            }
            Expr::Scalar { function, arguments, pattern } => {
                self.scalar(function, arguments, pattern.as_deref(), variables)
            }
            Expr::Logic { function, arguments } => {
                let result = self.logic(*function, arguments, variables)?;
                Ok(Found::One(Cow::Owned(Value::Boolean(result))))
            }
            Expr::Bag { function, arguments } => self.bag_function(*function, arguments, variables),
            Expr::HigherOrder { function, inner, arguments, pattern } => {
                self.higher_order(*function, inner, arguments, pattern.as_deref(), variables)
            }
            Expr::XPath { function, arguments } => {
                let values = self.all(arguments, variables)?;
                let values: Vec<&Value> = values.iter().map(Cow::as_ref).collect();
                self.xpath(*function, &values).map(|value| Found::One(Cow::Owned(value)))
            }
            Expr::Custom { function, arguments } => self.custom_function(*function, arguments, variables),
        }
    }

    fn one(&self, expression: &'c Expr, variables: &Variables<'c>) -> Result<Cow<'c, Value>, Failure> {
        match self.expression(expression, variables)? {
            Found::One(value) => Ok(value),
            Found::Bag(_) => Err(wrong_shape()),
        }
    }

    fn all(&self, expressions: &'c [Expr], variables: &Variables<'c>) -> Result<Vec<Cow<'c, Value>>, Failure> {
        expressions.iter().map(|expression| self.one(expression, variables)).collect()
    }

    fn many(&self, expression: &'c Expr, variables: &Variables<'c>) -> Result<Cow<'c, [Value]>, Failure> {
        match self.expression(expression, variables)? {
            Found::Bag(bag) => Ok(bag),
            Found::One(_) => Err(wrong_shape()),
        }
    }

    fn truth(&self, expression: &'c Expr, variables: &Variables<'c>) -> Result<bool, Failure> {
        apply::boolean(self.one(expression, variables)?.as_ref())
    }

    fn scalar(
        &self,
        function: &Scalar,
        arguments: &'c [Expr],
        pattern: Option<&Pattern>,
        variables: &Variables<'c>,
    ) -> Result<Found<'c>, Failure> {
        let result = if let [first, second] = arguments {
            // Most functions have two arguments, which need no list on the
            // heap.
            let (first, second) = (self.one(first, variables)?, self.one(second, variables)?);
            self.apply(function, &[&first, &second], pattern)
        } else {
            let values = self.all(arguments, variables)?;
            let values: Vec<&Value> = values.iter().map(Cow::as_ref).collect();
            self.apply(function, &values, pattern)
        };
        result.map(|value| Found::One(Cow::Owned(value)))
    }

    /// Applies a function to single values. `pattern` is the compiled regular
    /// expression of the first argument, or `None` if it wasn't known when the
    /// policy was loaded.
    #[inline]
    fn apply(&self, function: &Scalar, arguments: &[&Value], pattern: Option<&Pattern>) -> Result<Value, Failure> {
        let budget = self.context.budget;
        let (Scalar::RegexpMatch(_), [first, subject]) = (function, arguments) else {
            return apply::scalar(function, arguments, budget);
        };
        let subject = apply::text(subject)?;
        let matched = match pattern {
            Some(pattern) => pattern.is_match(subject, budget)?,
            None => self.context.is_match(first, subject)?,
        };
        Ok(Value::Boolean(matched))
    }

    /// Evaluates a logical function (core spec A.3.5). An argument that decides
    /// the result does so even after an "Indeterminate" argument: `or` SHALL be
    /// "True" if at least one argument is "True", and `and` SHALL be "False" if
    /// at least one is "False".
    fn logic(&self, function: Logic, arguments: &'c [Expr], variables: &Variables<'c>) -> Result<bool, Failure> {
        match (function, arguments) {
            (Logic::Or, _) => any(arguments, |argument| self.truth(argument, variables)),
            (Logic::And, _) => all(arguments, |argument| self.truth(argument, variables)),
            (Logic::Not, [argument]) => self.truth(argument, variables).map(|value| !value),
            (Logic::NOf, [wanted, rest @ ..]) => {
                let wanted = self.one(wanted, variables)?;
                let Value::Integer(wanted) = wanted.as_ref() else { return Err(wrong_shape()) };
                self.n_of(apply::check_n_of(wanted, rest.len())?, rest, variables)
            }
            _ => Err(wrong_shape()),
        }
    }

    fn n_of(&self, wanted: usize, arguments: &'c [Expr], variables: &Variables<'c>) -> Result<bool, Failure> {
        let mut found = 0;
        let mut unknown: Vec<Box<Status>> = Vec::new();
        for (index, argument) in arguments.iter().enumerate() {
            if found >= wanted || found + unknown.len() + (arguments.len() - index) < wanted {
                break;
            }
            match self.truth(argument, variables) {
                Ok(value) => found += usize::from(value),
                Err(failure) => unknown.push(failure.status()?),
            }
        }
        if found >= wanted {
            return Ok(true);
        }
        let could_reach = found + unknown.len() >= wanted;
        match unknown.into_iter().next() {
            // An error only matters if the argument could have changed the
            // result.
            Some(status) if could_reach => Err(Failure::Indeterminate(status)),
            _ => Ok(false),
        }
    }

    fn bag_function(
        &self,
        function: BagFunction,
        arguments: &'c [Expr],
        variables: &Variables<'c>,
    ) -> Result<Found<'c>, Failure> {
        let budget = self.context.budget;
        let value = |value: Value| Ok(Found::One(Cow::Owned(value)));
        match (function, arguments) {
            (BagFunction::OneAndOnly, [bag]) => {
                let single = match self.many(bag, variables)? {
                    Cow::Borrowed([value]) => Some(Cow::Borrowed(value)),
                    Cow::Owned(mut values) if values.len() == 1 => values.pop().map(Cow::Owned),
                    _ => None,
                };
                let message = "one-and-only over a bag that does not hold one value";
                single.map(Found::One).ok_or_else(|| Status::processing(message).into())
            }
            (BagFunction::Size, [bag]) => {
                let size = self.many(bag, variables)?.len();
                value(Value::Integer(size.into()))
            }
            (BagFunction::IsIn, [wanted, bag]) => {
                let (wanted, found) = (self.one(wanted, variables)?, self.many(bag, variables)?);
                value(Value::Boolean(match bag {
                    Expr::Request(source) => self.is_in(&wanted, &found, source)?,
                    _ => apply::is_in(&wanted, &found, budget)?,
                }))
            }
            (BagFunction::Of, _) => {
                budget.steps(KEPT * arguments.len())?;
                let values = arguments.iter().map(|argument| self.one(argument, variables).map(Cow::into_owned));
                Ok(Found::Bag(Cow::Owned(values.collect::<Result<_, _>>()?)))
            }
            (BagFunction::Union, _) => {
                let bags = arguments.iter().map(|argument| self.many(argument, variables));
                Ok(Found::Bag(Cow::Owned(apply::union(bags, budget)?)))
            }
            (BagFunction::Intersection, [first, second]) => {
                let (first, second) = (self.many(first, variables)?, self.many(second, variables)?);
                let second = self.kept(&arguments[1], &second);
                Ok(Found::Bag(Cow::Owned(apply::intersection(&first, second, budget)?)))
            }
            (_, [first, second]) => {
                let (first, second) = (self.many(first, variables)?, self.many(second, variables)?);
                let (first, second) = (self.kept(&arguments[0], &first), self.kept(&arguments[1], &second));
                value(Value::Boolean(apply::compare_bags(function, first, second, budget)?))
            }
            _ => Err(wrong_shape()),
        }
    }

    /// Returns the bag of an expression. If the bag comes directly from the
    /// request, it includes the search data that is kept for its slot.
    fn kept<'b>(&'b self, expression: &Expr, values: &'b [Value]) -> apply::Bag<'b> {
        let kept = match expression {
            Expr::Request(Source::Attribute { slot, .. }) => self.context.kept(*slot),
            _ => None,
        };
        apply::Bag { values, kept }
    }

    /// Applies the function of a `<Match>` or of a higher-order function. For
    /// two long bags, this method can run once for each pair of values, so it's
    /// inlined and takes `function` by reference. Copying the function with its
    /// data type into the call was slower.
    #[inline(always)]
    fn inner(&self, function: &Inner, arguments: &[&Value], pattern: Option<&Pattern>) -> Result<Value, Failure> {
        self.context.budget.steps(1 + arguments.len() / 16)?;
        match function {
            Inner::Scalar(function) => self.apply(function, arguments, pattern),
            Inner::Logic(function) => apply::logic(*function, arguments),
            Inner::XPath(function) => self.xpath(*function, arguments),
            Inner::Custom(function) => self.custom_inner(*function, arguments),
        }
    }

    /// Applies a custom function to single values. This is a separate function
    /// that is never inlined, so that `inner`, which can run for each pair of
    /// values of two long bags, stays small.
    #[inline(never)]
    fn custom_inner(&self, function: u16, arguments: &[&Value]) -> Result<Value, Failure> {
        let arguments: Vec<Argument<'_>> = arguments.iter().copied().map(Argument::One).collect();
        match self.call(function, &arguments)? {
            ExpressionValue::Value(value) => Ok(value),
            ExpressionValue::Bag(_) => Err(wrong_shape()),
        }
    }

    #[inline(never)]
    fn custom_function(
        &self,
        function: u16,
        arguments: &'c [Expr],
        variables: &Variables<'c>,
    ) -> Result<Found<'c>, Failure> {
        let found: Vec<Found<'c>> =
            arguments.iter().map(|argument| self.expression(argument, variables)).collect::<Result<_, _>>()?;
        let arguments: Vec<Argument<'_>> = found
            .iter()
            .map(|found| match found {
                Found::One(value) => Argument::One(value),
                Found::Bag(bag) => Argument::Bag(bag),
            })
            .collect();
        Ok(match self.call(function, &arguments)? {
            ExpressionValue::Value(value) => Found::One(Cow::Owned(value)),
            ExpressionValue::Bag(values) => Found::Bag(Cow::Owned(values)),
        })
    }

    /// Calls a custom function. The budget counts the call itself, and the
    /// sizes of the arguments and the result. It can't count the work that the
    /// function does with them.
    #[inline(never)]
    fn call(&self, function: u16, arguments: &[Argument<'_>]) -> Result<ExpressionValue, Failure> {
        let budget = self.context.budget;
        let function = self.functions.get(usize::from(function)).ok_or_else(wrong_shape)?;
        budget.steps(CALL + arguments.len())?;
        for argument in arguments {
            let values = match argument {
                Argument::One(value) => std::slice::from_ref(*value),
                Argument::Bag(values) => values,
            };
            budget.steps(values.len())?;
            values.iter().try_for_each(|value| budget.steps(value.size() / 16))?;
        }
        let failed = |message: Text| {
            // The message is copied into a status each time this call is
            // evaluated.
            budget.steps(message.len() / 4)?;
            Err(Status::processing(format!("the function {} failed: {message}", function.identifier)).into())
        };
        let result = match function.function.call(&Arguments(arguments)) {
            Ok(result) => result,
            Err(error) => return failed(error.into()),
        };
        let values = match &result {
            ExpressionValue::Value(value) if !function.result.bag => std::slice::from_ref(value),
            ExpressionValue::Bag(values) if function.result.bag => values,
            _ => return failed("it gave a bag for a value, or a value for a bag".into()),
        };
        budget.steps(values.len().saturating_mul(KEPT))?;
        for value in values {
            budget.steps(value.size() / 4)?;
            if value.data_type() != function.result.data {
                return failed("it gave a value of another type".into());
            }
        }
        Ok(result)
    }

    /// Evaluates a higher-order function (core spec A.3.12).
    fn higher_order(
        &self,
        function: HigherOrder,
        inner: &Inner,
        arguments: &'c [Expr],
        pattern: Option<&Pattern>,
        variables: &Variables<'c>,
    ) -> Result<Found<'c>, Failure> {
        let found: Vec<Found<'c>> =
            arguments.iter().map(|argument| self.expression(argument, variables)).collect::<Result<_, _>>()?;
        // The loader has checked the types, so a single value can be treated as
        // a bag of one value here.
        let bags: Vec<&[Value]> = found
            .iter()
            .map(|found| match found {
                Found::One(value) => std::slice::from_ref(value.as_ref()),
                Found::Bag(bag) => bag.as_ref(),
            })
            .collect();
        let test = |values: &[&Value]| apply::boolean(&self.inner(inner, values, pattern)?);
        let pair = |first: &Value, second: &Value| test(&[first, second]);
        let result = match (function, &bags[..]) {
            (HigherOrder::AnyOfAll, [first, second]) => all(*second, |second| any(*first, |first| pair(first, second))),
            (HigherOrder::AllOfAny, [first, second]) => all(*first, |first| any(*second, |second| pair(first, second))),
            // With an empty second bag, the next arm would go through the whole
            // first bag without counting any steps.
            (HigherOrder::AllOfAll, [_, []]) => Ok(true),
            (HigherOrder::AllOfAll, [first, second]) => all(*first, |first| all(*second, |second| pair(first, second))),
            (HigherOrder::AnyOf | HigherOrder::AnyOfAny, _) => any(Tuples::new(&bags), |tuple| test(&tuple)),
            (HigherOrder::AllOf, _) => all(Tuples::new(&bags), |tuple| test(&tuple)),
            (HigherOrder::Map, _) => {
                let mapped = Tuples::new(&bags).map(|tuple| {
                    self.context.budget.steps(KEPT)?;
                    self.inner(inner, &tuple, pattern)
                });
                return Ok(Found::Bag(Cow::Owned(mapped.collect::<Result<_, _>>()?)));
            }
            _ => Err(wrong_shape()),
        };
        Ok(Found::One(Cow::Owned(Value::Boolean(result?))))
    }

    /// Evaluates an XPath function (core spec A.3.15). Without a `<Content>`,
    /// no nodes are selected, so the result is 0 or "False", as the section
    /// requires.
    fn xpath(&self, function: XPathFunction, arguments: &[&Value]) -> Result<Value, Failure> {
        let budget = self.context.budget;
        let mut selected = Vec::with_capacity(2);
        for argument in arguments {
            let Value::XPathExpression(path) = argument else { return Err(wrong_shape()) };
            let content = self.context.content(&path.category)?;
            let nodes = match content {
                Some(content) => path.path.select(content, 0, budget)?,
                None => Vec::new(),
            };
            selected.push((path.category.clone(), content, nodes));
        }
        let result = match (function, &selected[..]) {
            (XPathFunction::Count, [(_, _, nodes)]) => Value::Integer(nodes.len().into()),
            // Nodes of two categories belong to two documents, so they are
            // never the same.
            (_, [(category, Some(content), first), (other, _, second)]) if category == other => {
                Value::Boolean(any(first, |&node| {
                    budget.step()?;
                    // Both lists are in document order, and the nodes below a
                    // node come directly after it. So if any node of `second`
                    // matches, the first one that isn't before `node` does.
                    let after = second.partition_point(|&other| content.place(other) < content.place(node));
                    let same = |&other: &usize| {
                        other == node || function == XPathFunction::SameOrBelow && content.has_within(node, other)
                    };
                    Ok(second.get(after).is_some_and(same))
                })?)
            }
            _ => Value::Boolean(false),
        };
        Ok(result)
    }
}

/// Iterates over every way to take one value from each bag. The last bag
/// changes fastest, like the last digit of a counter.
struct Tuples<'b> {
    bags: &'b [&'b [Value]],
    at: Vec<usize>,
    done: bool,
}

impl<'b> Tuples<'b> {
    fn new(bags: &'b [&'b [Value]]) -> Self {
        Tuples { bags, at: vec![0; bags.len()], done: bags.iter().any(|bag| bag.is_empty()) }
    }
}

impl<'b> Iterator for Tuples<'b> {
    type Item = Vec<&'b Value>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let tuple = self.bags.iter().zip(&self.at).map(|(bag, &at)| &bag[at]).collect();
        self.done = true;
        for (at, bag) in self.at.iter_mut().zip(self.bags).rev() {
            *at += 1;
            if *at < bag.len() {
                self.done = false;
                break;
            }
            *at = 0;
        }
        Some(tuple)
    }
}
