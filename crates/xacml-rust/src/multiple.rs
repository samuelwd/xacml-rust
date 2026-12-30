//! Requests for several decisions: the Multiple Decision Profile of XACML
//! 3.0, by the scope of a hierarchical resource (3.1), by nodes of the content
//! (3.2), by repeated categories (3.3) and by reference (3.4), in the order of
//! its section 5. The decisions are combined into one by section 4.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::rc::Rc;
use std::sync::Arc;

use crate::budget::Budget;
use crate::error::{BudgetExceeded, LookupError, Status, quoted};
use crate::model::{AttributeTable, PolicyName};
use crate::request::{Attribute, Attributes, Request, category};
use crate::response::{Decision, Outcome};
use crate::text::Text;
use crate::value::{Value, XPathValue};
use crate::xml::escaped_length;

/// The decisions one request may ask for, at most.
const MAX_DECISIONS: usize = 1000;

const SCOPE: &str = "urn:oasis:names:tc:xacml:2.0:resource:scope";
const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
/// The scope that asks about the resource alone.
const IMMEDIATE: &str = "Immediate";
/// The name of 2.1 in the profile, and the one that OASIS's own conformance
/// suite has in its place.
const MANY_NODES: [&str; 2] = [
    "urn:oasis:names:tc:xacml:3.0:profile:multiple:content-selector",
    "urn:oasis:names:tc:xacml:3.0:multiple:content-selector",
];
const ONE_NODE: &str = "urn:oasis:names:tc:xacml:3.0:content-selector";

/// The value of a request's `scope` attribute, passed to
/// [`ResourceHierarchy::below`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scope {
    /// `Children`: the resource and its direct children.
    Children,
    /// `Descendants`: the resource and everything below it.
    Descendants,
}

/// Resolves the children and descendants of a resource, for requests with a
/// `scope` attribute.
///
/// Set one with [`PdpBuilder::hierarchy`](crate::PdpBuilder::hierarchy).
pub trait ResourceHierarchy: Send + Sync {
    /// Returns the children or descendants of `resource`, without `resource`
    /// itself. Each must have the data type of `resource`.
    ///
    /// # Errors
    ///
    /// Return a [`LookupError`] if the lookup fails. The result for this resource
    /// is then `Indeterminate`. It also is if you return a value of another data
    /// type.
    fn below(&self, resource: &Value, scope: Scope) -> Result<Vec<Value>, LookupError>;
}

/// One group of one decision: a group of the request, with an attribute put
/// in place of another, or left out. The group itself is never copied, as one
/// request may ask for a thousand decisions about it.
#[derive(Clone)]
pub(crate) struct Part<'r> {
    pub group: &'r Attributes,
    changed: Option<Rc<Changes>>,
}

/// By the place of the attribute in its group.
type Changes = Vec<(usize, Option<Attribute>)>;

pub(crate) type Individual<'r> = Vec<Part<'r>>;

impl<'r> Part<'r> {
    pub fn whole(group: &'r Attributes) -> Self {
        Part { group, changed: None }
    }

    fn with(&self, change: impl IntoIterator<Item = (usize, Option<Attribute>)>) -> Self {
        let mut changed = self.changed.as_deref().cloned().unwrap_or_default();
        changed.extend(change);
        Part { group: self.group, changed: Some(Rc::new(changed)) }
    }

    /// The attributes as this decision has them.
    pub fn attributes(&self) -> impl Iterator<Item = &Attribute> {
        let changed = self.changed.as_deref().map_or(&[][..], Vec::as_slice);
        self.group.attributes.iter().enumerate().filter_map(move |(at, attribute)| {
            if changed.is_empty() {
                return Some(attribute);
            }
            match changed.iter().find(|change| change.0 == at) {
                Some((_, instead)) => instead.as_ref(),
                None => Some(attribute),
            }
        })
    }
}

/// A request for one decision, as the policies saw it: a part of the request that
/// was passed to [`Pdp::respond_with`](crate::Pdp::respond_with).
///
/// The [Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html)
/// calls it an Individual Decision Request.
pub struct IndividualRequest<'r>(pub(crate) Result<Individual<'r>, Status>);

impl IndividualRequest<'_> {
    /// Returns the attributes, each with its category.
    ///
    /// There are none if this part of the request is invalid, or if the request
    /// asks for more than 1,000 decisions. An attribute of a `scope` or a
    /// `multiple:content-selector` is replaced by what this decision is about.
    /// Attributes from an [`AttributeProvider`](crate::AttributeProvider) aren't
    /// included.
    pub fn attributes(&self) -> impl Iterator<Item = (&str, &Attribute)> {
        let parts = self.0.as_ref().map_or(&[][..], Vec::as_slice);
        parts.iter().flat_map(|part| part.attributes().map(|attribute| (part.group.category.as_str(), attribute)))
    }
}

impl fmt::Debug for IndividualRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.attributes()).finish()
    }
}

/// What reading through all of one decision's groups costs, the identifiers
/// too: each is looked for among those that the policies ask for.
fn length(groups: &Individual<'_>) -> usize {
    let attribute = |attribute: &Attribute| 1 + attribute.id.len() / 64;
    groups.iter().map(|part| 1 + part.group.attributes.iter().map(attribute).sum::<usize>()).sum()
}

/// The steps for so many groups of one more decision: they are copied, and
/// kept until the last decision is made.
const EACH_GROUP: usize = 4;

/// Whether a category comes twice. Nearly every request has a few groups,
/// which are quickest compared with each other.
pub(crate) fn repeats_category(groups: &[Attributes]) -> bool {
    if groups.len() <= 8 {
        return groups
            .iter()
            .enumerate()
            .any(|(index, group)| groups[..index].iter().any(|other| other.category == group.category));
    }
    let mut seen = HashSet::with_capacity(groups.len());
    !groups.iter().all(|group| seen.insert(&*group.category))
}

/// Whether a request asks for one decision and no more, by none of the ways
/// of the profile. In doubt it does not: a scope that this engine does not
/// know may be meant for more than the resource itself.
pub(crate) fn asks_for_one(request: &Request) -> bool {
    let is_one = |group: &Attributes| {
        let mut scopes = 0;
        group.attributes.iter().all(|attribute| {
            // Most names are shorter than any of these, which is quick to see.
            if attribute.id.len() < SCOPE.len() {
                return true;
            }
            match attribute.id.as_str() {
                SCOPE if group.category == category::RESOURCE => {
                    scopes += 1;
                    scopes == 1 && attribute.values() == [Value::string(IMMEDIATE)]
                }
                id => !MANY_NODES.contains(&id),
            }
        })
    };
    request.references.is_empty() && !repeats_category(&request.groups) && request.groups.iter().all(is_one)
}

/// What a request splits into: each decision it asks for, or the status of an
/// "Indeterminate" in its place.
pub(crate) type Split<'r> = Vec<Result<Individual<'r>, Status>>;

/// Splits a request into one for each decision. As section 5 of the profile
/// has it, what is wrong with one leaves the others as they are. A request
/// with one decision is read through once, which takes no steps; what each
/// further decision reads or copies does.
pub(crate) fn split<'r>(
    request: &'r Request,
    hierarchy: Option<&dyn ResourceHierarchy>,
    budget: &Budget,
) -> Result<Split<'r>, BudgetExceeded> {
    let Some(selections) = by_reference(request) else { return Ok(too_many()) };
    let Some(split) = each(selections, |_| 0, budget, |groups| by_category(&groups, budget))? else {
        return Ok(too_many());
    };
    let Some(split) = each(split, length, budget, |request| by_node(request, budget))? else {
        return Ok(too_many());
    };
    let Some(split) = each(split, length, budget, |request| by_scope(request, hierarchy, budget))? else {
        return Ok(too_many());
    };
    // Each is read through once more when it is decided.
    for request in split.iter().skip(1).flatten() {
        budget.steps(length(request))?;
    }
    Ok(split)
}

/// Splits each request further, keeping the errors in their places. Looking
/// through the first takes no steps, and through each other what `cost` says.
/// `None` when that makes too many.
fn each<'r, T>(
    requests: Vec<Result<T, Status>>,
    cost: impl Fn(&T) -> usize,
    budget: &Budget,
    mut split: impl FnMut(T) -> Result<Split<'r>, BudgetExceeded>,
) -> Result<Option<Split<'r>>, BudgetExceeded> {
    let mut out = Vec::with_capacity(requests.len());
    for (index, request) in requests.into_iter().enumerate() {
        match request {
            Ok(request) => {
                budget.steps(if index == 0 { 0 } else { cost(&request) })?;
                out.extend(split(request)?);
            }
            Err(status) => out.push(Err(status)),
        }
        if out.len() > MAX_DECISIONS {
            return Ok(None);
        }
    }
    Ok(Some(out))
}

/// Of a request for too many decisions none is made.
fn too_many<'r>() -> Split<'r> {
    vec![Err(Status::processing(format!("the request asks for more than {MAX_DECISIONS} decisions")))]
}

/// `<MultiRequests>`: each `<RequestReference>` names its groups. `None` when
/// there are too many.
fn by_reference(request: &Request) -> Option<Vec<Result<Vec<&Attributes>, Status>>> {
    if request.references.is_empty() {
        return Some(vec![Ok(request.groups.iter().collect())]);
    }
    if request.references.len() > MAX_DECISIONS {
        return None;
    }
    // `None` for a name that two groups have.
    let mut named: HashMap<&str, Option<&Attributes>> = HashMap::new();
    for group in &request.groups {
        if let Some(name) = &group.reference {
            named.entry(name).and_modify(|same| *same = None).or_insert(Some(group));
        }
    }
    let find = |wanted: &Text| {
        let found = named.get(wanted.as_str()).copied().flatten();
        found.ok_or_else(|| Status::syntax(format!("the reference {} does not name one <Attributes>", quoted(wanted))))
    };
    let one = |names: &Vec<Text>| match names.is_empty() {
        true => Err(Status::syntax("a <RequestReference> that names no <Attributes>")),
        false => names.iter().map(find).collect(),
    };
    Some(request.references.iter().map(one).collect())
}

/// A category that comes more than once: each combination of one group from
/// each category is a request.
fn by_category<'r>(groups: &[&'r Attributes], budget: &Budget) -> Result<Split<'r>, BudgetExceeded> {
    let mut categories: Vec<Vec<&'r Attributes>> = Vec::new();
    let mut places: HashMap<&str, usize> = HashMap::with_capacity(groups.len());
    for &group in groups {
        match places.entry(&group.category) {
            Entry::Occupied(place) => categories[*place.get()].push(group),
            Entry::Vacant(place) => {
                place.insert(categories.len());
                categories.push(vec![group]);
            }
        }
    }
    let whole = categories.len();
    let mut requests: Vec<Individual<'r>> = vec![Vec::with_capacity(whole)];
    for same in categories {
        if requests.len().saturating_mul(same.len()) > MAX_DECISIONS {
            return Ok(too_many());
        }
        if let [group] = same[..] {
            requests.iter_mut().for_each(|request| request.push(Part::whole(group)));
            continue;
        }
        let mut next = Vec::with_capacity(requests.len() * same.len());
        for request in &requests {
            for group in &same {
                // Each copy has room for the categories to come.
                budget.steps(1 + EACH_GROUP * whole)?;
                let mut copy = Vec::with_capacity(whole);
                copy.extend_from_slice(request);
                copy.push(Part::whole(group));
                next.push(copy);
            }
        }
        requests = next;
    }
    Ok(requests.into_iter().map(Ok).collect())
}

fn asks_for_many_nodes(attribute: &Attribute) -> bool {
    MANY_NODES.iter().any(|name| attribute.id == **name)
}

/// `multiple:content-selector`: one request for each node it selects, which
/// a `content-selector` then names.
fn by_node<'r>(request: Individual<'r>, budget: &Budget) -> Result<Split<'r>, BudgetExceeded> {
    let groups: Vec<&'r Attributes> = request.iter().map(|part| part.group).collect();
    let mut requests: Split<'r> = vec![Ok(request)];
    for (index, group) in groups.into_iter().enumerate() {
        let mut places = (0..group.attributes.len()).filter(|&at| asks_for_many_nodes(&group.attributes[at]));
        let Some(at) = places.next() else { continue };
        let wrong = |message: &'static str| Ok(vec![Err(Status::syntax(message))]);
        if places.next().is_some() {
            return wrong("a <Attributes> with more than one multiple:content-selector");
        }
        let ([Value::XPathExpression(path)], Some(content)) = (group.attributes[at].values(), &group.content) else {
            return wrong("multiple:content-selector is not one XPath expression over content");
        };
        if path.category != group.category {
            return wrong("multiple:content-selector is about the content of another category");
        }
        let nodes = match path.path.select(content, 0, budget) {
            Ok(nodes) => nodes,
            Err(failure) => return Ok(vec![Err(*failure.status()?)]),
        };
        if nodes.is_empty() {
            return wrong("multiple:content-selector selects nothing");
        }
        if nodes.len().saturating_mul(requests.len()) > MAX_DECISIONS {
            return Ok(too_many());
        }
        let mut next = Vec::with_capacity(requests.len() * nodes.len());
        for request in requests {
            let request = match request {
                Ok(request) => request,
                Err(status) => {
                    next.push(Err(status));
                    continue;
                }
            };
            for &node in &nodes {
                budget.steps(1 + EACH_GROUP * request.len())?;
                let one = match XPathValue::to_node(path, content, node, budget) {
                    Ok(one) => Value::XPathExpression(Arc::new(one)),
                    Err(failure) => {
                        next.push(Err(*failure.status()?));
                        continue;
                    }
                };
                let mut request = request.clone();
                request[index] = request[index].with([(at, instead(&group.attributes[at], ONE_NODE, one))]);
                next.push(Ok(request));
            }
        }
        requests = next;
    }
    Ok(requests)
}

/// An attribute of one value, in place of another.
fn instead(old: &Attribute, id: &str, value: Value) -> Option<Attribute> {
    let mut attribute = Attribute::new(id, vec![value])?;
    attribute.issuer.clone_from(&old.issuer);
    attribute.include_in_result = old.include_in_result;
    Some(attribute)
}

/// `resource:scope`: the same request for the resource and those below it.
fn by_scope<'r>(
    request: Individual<'r>,
    hierarchy: Option<&dyn ResourceHierarchy>,
    budget: &Budget,
) -> Result<Split<'r>, BudgetExceeded> {
    let (index, places, resources) = match scoped(&request, hierarchy) {
        Ok(Some(scoped)) => scoped,
        Ok(None) => return Ok(vec![Ok(request)]),
        Err(status) => return Ok(vec![Err(status)]),
    };
    if resources.len() > MAX_DECISIONS {
        return Ok(too_many());
    }
    let [scope_at, resource_at] = places;
    let old = &request[index].group.attributes[resource_at];
    let mut requests = Vec::with_capacity(resources.len());
    for resource in resources {
        budget.steps(1 + EACH_GROUP * request.len())?;
        // Each request is now about one resource alone.
        let changes = [(resource_at, instead(old, RESOURCE_ID, resource)), (scope_at, None)];
        let mut request = request.clone();
        request[index] = request[index].with(changes);
        requests.push(Ok(request));
    }
    Ok(requests)
}

/// Which group a scope is in, the places of the scope and of the resource it
/// is about, and all the resources it asks about.
type Scoped = (usize, [usize; 2], Vec<Value>);

fn scoped(request: &[Part<'_>], hierarchy: Option<&dyn ResourceHierarchy>) -> Result<Option<Scoped>, Status> {
    let Some(index) = request.iter().position(|part| part.group.category == category::RESOURCE) else {
        return Ok(None);
    };
    // `by_node` never changes the two attributes that this reads.
    let group = request[index].group;
    // The place of the one attribute with this name. With two of them it is
    // not plain what is asked, and to look at one alone could pass over a Deny.
    let named = |id: &str, message: &'static str| {
        let mut places = (0..group.attributes.len()).filter(|&at| group.attributes[at].id == *id);
        let first = places.next();
        if places.next().is_some() { Err(Status::syntax(message)) } else { Ok(first) }
    };
    let Some(scope_at) = named(SCOPE, "more than one resource scope")? else { return Ok(None) };
    let scope = match group.attributes[scope_at].values() {
        [Value::String(text)] => match text.as_str() {
            IMMEDIATE => return Ok(None),
            "Children" => Scope::Children,
            "Descendants" => Scope::Descendants,
            _ => return Err(Status::syntax("an unknown resource scope")),
        },
        _ => return Err(Status::syntax("a resource scope that is not one string")),
    };
    const SEVERAL: &str = "a resource scope with more than one resource-id";
    let Some(resource_at) = named(RESOURCE_ID, SEVERAL)? else {
        return Err(Status::syntax("a resource scope with no resource-id"));
    };
    let [resource] = group.attributes[resource_at].values() else { return Err(Status::syntax(SEVERAL)) };
    let hierarchy = hierarchy.ok_or_else(|| Status::processing("no resource hierarchy is configured"))?;
    let below = hierarchy
        .below(resource, scope)
        .map_err(|error| Status::processing(format!("the resource hierarchy failed: {error}")))?;
    // A policy that looks for the resource in its own type would not see it.
    if below.iter().any(|one| one.data_type() != resource.data_type()) {
        return Err(Status::processing("the resource hierarchy gave a resource of another type"));
    }
    let resources = std::iter::once(resource.clone()).chain(below).collect();
    Ok(Some((index, [scope_at, resource_at], resources)))
}

/// Section 4 of the profile, `CombinedDecision`: the one result for all the
/// decisions of a request, also when there is only one. It takes them one by
/// one, so that nothing is kept of a decision but what the result needs.
pub(crate) struct Combined {
    /// How many there were of each decision.
    counts: [(Decision, usize); 4],
    /// Whether any of them had obligations or advice.
    any_duties: bool,
    /// Why the first that is "Indeterminate" is so.
    first_error: Option<Text>,
    /// The first error that a decision doesn't show.
    covered_error: Option<Status>,
    policies: Vec<Arc<PolicyName>>,
    listed: HashSet<*const PolicyName>,
    steps: u64,
}

impl Combined {
    pub fn new() -> Self {
        Combined {
            counts: [Decision::Permit, Decision::Deny, Decision::NotApplicable, Decision::Indeterminate]
                .map(|decision| (decision, 0)),
            any_duties: false,
            first_error: None,
            covered_error: None,
            policies: Vec::new(),
            listed: HashSet::new(),
            steps: 0,
        }
    }

    pub fn add(&mut self, outcome: Outcome) {
        self.counts.iter_mut().filter(|(decision, _)| *decision == outcome.decision).for_each(|(_, count)| *count += 1);
        self.any_duties |= !(outcome.obligations.is_empty() && outcome.advice.is_empty());
        if outcome.decision == Decision::Indeterminate {
            self.first_error.get_or_insert(outcome.status.message);
        }
        self.covered_error = self.covered_error.take().or(outcome.covered_error);
        // The profile says nothing of the list, and core spec 5.48 asks for
        // "all policies which were found to be fully applicable". Each is
        // known by its place in memory, which it keeps as the list holds it.
        for policy in outcome.policies {
            if self.listed.insert(Arc::as_ptr(&policy)) {
                self.policies.push(policy);
            }
        }
        self.steps += outcome.steps;
    }

    /// The rules of section 4, in the order that they are given in. There are
    /// no `<Attributes>`, whatever asks for them.
    pub fn outcome(self) -> Outcome {
        let mut found = self.counts.iter().filter(|(_, count)| *count > 0);
        let status = match (found.next(), found.next()) {
            _ if self.any_duties => {
                Status::processing("a decision has obligations or advice, which a combined decision can't have")
            }
            (Some((Decision::Indeterminate, count)), None) => {
                let reason = self.first_error.unwrap_or_default();
                Status::processing(match count {
                    1 => reason,
                    _ => format!("all {count} decisions are Indeterminate, the first because: {reason}").into(),
                })
            }
            (Some((decision, _)), None) => {
                return Outcome {
                    decision: *decision,
                    policies: self.policies,
                    covered_error: self.covered_error,
                    steps: self.steps,
                    ..Outcome::indeterminate(Status::ok())
                };
            }
            _ => {
                let counts = self.counts.iter().filter(|(_, count)| *count > 0);
                let counts: Vec<_> = counts.map(|(decision, count)| format!("{count} {}", decision.name())).collect();
                Status::processing(format!("the decisions to combine differ: {}", counts.join(", ")))
            }
        };
        Outcome { policies: self.policies, steps: self.steps, ..Outcome::indeterminate(status) }
    }
}

/// The attributes that ask to be in the result (core spec 5.46). With
/// `counted`, writing them takes steps: a thousand results may repeat one
/// long list. A time that the clock was read in place of is left out.
pub(crate) fn included(
    groups: &[Part<'_>],
    table: &AttributeTable,
    counted: Option<&Budget>,
) -> Result<Vec<Attributes>, BudgetExceeded> {
    let count = |bytes: usize| counted.map_or(Ok(()), |budget| budget.written(bytes));
    let mut out = Vec::new();
    for part in groups {
        let mut attributes: Vec<Attribute> = Vec::new();
        for attribute in part.attributes().filter(|attribute| attribute.include_in_result) {
            if table.is_another_time(&part.group.category, &attribute.id) {
                continue;
            }
            if counted.is_some() {
                count(escaped_length(&attribute.id) + attribute.issuer.as_deref().map_or(0, escaped_length))?;
                for value in attribute.values() {
                    count(value.written())?;
                }
            }
            attributes.push(attribute.clone());
        }
        if !attributes.is_empty() {
            let group = part.group;
            if counted.is_some() {
                count(escaped_length(&group.category) + group.reference.as_deref().map_or(0, escaped_length))?;
            }
            let (category, reference) = (group.category.clone(), group.reference.clone());
            out.push(Attributes { category, reference, content: None, attributes });
        }
    }
    Ok(out)
}
