//! Requests for more than one decision, as defined in the Multiple Decision
//! Profile of XACML 3.0. A request can ask for several decisions with the scope
//! of a hierarchical resource (3.1), nodes of the content (3.2), repeated
//! categories (3.3), and references (3.4). They are handled in the order of
//! section 5. Section 4 defines how the decisions are combined into one.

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

/// Maximum number of decisions that one request can ask for.
const MAX_DECISIONS: usize = 1000;

const SCOPE: &str = "urn:oasis:names:tc:xacml:2.0:resource:scope";
const RESOURCE_ID: &str = "urn:oasis:names:tc:xacml:1.0:resource:resource-id";
/// The scope for a decision about only the resource itself.
const IMMEDIATE: &str = "Immediate";
/// The identifier in section 2.1 of the profile, and the one that OASIS's
/// conformance suite uses instead.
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

/// A category of the request, as one decision sees it. Attributes can be
/// replaced or left out. The category itself is never copied, because one
/// request can ask for a thousand decisions about it.
#[derive(Clone)]
pub(crate) struct Part<'r> {
    pub group: &'r Attributes,
    changed: Option<Rc<Changes>>,
}

/// The index of each changed attribute, and its replacement or `None` if it's
/// left out.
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

    /// Returns the attributes for this decision, with the changes applied.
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
    /// There are none if this part of the request is invalid or asks for more
    /// than 1,000 decisions. If the request has a `scope` of `Children` or
    /// `Descendants`, the `resource-id` is the resource of this decision, and
    /// there is no `scope`. A `multiple:content-selector` is replaced by a
    /// `content-selector` for one node.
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

/// Returns the cost of reading all categories of one decision. The length of
/// the identifiers counts too, because each one is looked up among those that
/// the policies use.
fn length(groups: &Individual<'_>) -> usize {
    let attribute = |attribute: &Attribute| 1 + attribute.id.len() / 64;
    groups.iter().map(|part| 1 + part.group.attributes.iter().map(attribute).sum::<usize>()).sum()
}

/// The number of steps for each category when a request is copied for one of
/// its decisions. Only references to the categories are copied. The copies are
/// kept until the last decision is made.
const EACH_GROUP: usize = 4;

/// Returns whether a category occurs more than once. Nearly every request has
/// only a few categories, and comparing them with each other is the fastest
/// way.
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

/// Returns whether a request can be evaluated without splitting it, because it
/// uses no feature of the profile except perhaps `CombinedDecision`. If this
/// isn't certain, the result is `false`: a scope that this engine doesn't know
/// could mean more than the resource itself.
pub(crate) fn asks_for_one(request: &Request) -> bool {
    let is_one = |group: &Attributes| {
        let mut scopes = 0;
        group.attributes.iter().all(|attribute| {
            // Most names are shorter than all of these, and comparing lengths
            // is fast.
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

/// The parts of a request: each decision that it asks for, or the status of the
/// `Indeterminate` result that replaces the decision.
pub(crate) type Split<'r> = Vec<Result<Individual<'r>, Status>>;

/// Splits a request into one part for each decision. As defined in section 5 of
/// the profile, an error in one part doesn't affect the others. Exceeding the
/// budget stops the whole call. Reading the request for the first decision
/// takes no steps, because a single decision reads it only once. Reading it for
/// each further decision takes steps, and so does every copy and XPath
/// expression.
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
    // Every part is read once more when its decision is made.
    for request in split.iter().skip(1).flatten() {
        budget.steps(length(request))?;
    }
    Ok(split)
}

/// Splits each request further, and keeps errors in their places. Reading the
/// first request takes no steps, and reading each other one takes the steps
/// that `cost` returns. Returns `None` if there are too many decisions.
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

/// The result for a request with too many decisions. None of the decisions is
/// made.
fn too_many<'r>() -> Split<'r> {
    vec![Err(Status::processing(format!("the request asks for more than {MAX_DECISIONS} decisions")))]
}

/// Handles `<MultiRequests>`, in which each `<RequestReference>` names its
/// `<Attributes>` elements by their `xml:id`. Returns `None` if there are too
/// many references.
fn by_reference(request: &Request) -> Option<Vec<Result<Vec<&Attributes>, Status>>> {
    if request.references.is_empty() {
        return Some(vec![Ok(request.groups.iter().collect())]);
    }
    if request.references.len() > MAX_DECISIONS {
        return None;
    }
    // The value is `None` if two `<Attributes>` have the same `xml:id`.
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

/// Handles categories that occur more than once. Each combination with one
/// group from each category is a request.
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
                // Each copy has room for the remaining categories.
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

/// Handles `multiple:content-selector`. Creates one request for each selected
/// node, with a `content-selector` attribute that refers to the node.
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

/// Creates an attribute with one value that replaces another attribute.
fn instead(old: &Attribute, id: &str, value: Value) -> Option<Attribute> {
    let mut attribute = Attribute::new(id, vec![value])?;
    attribute.issuer.clone_from(&old.issuer);
    attribute.include_in_result = old.include_in_result;
    Some(attribute)
}

/// Handles `resource:scope`. Creates the same request for the resource and for
/// each resource below it.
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
        // Each request is now only about one resource.
        let changes = [(resource_at, instead(old, RESOURCE_ID, resource)), (scope_at, None)];
        let mut request = request.clone();
        request[index] = request[index].with(changes);
        requests.push(Ok(request));
    }
    Ok(requests)
}

/// The index of the category with the scope, the indexes of the scope and of
/// the resource that it's about, and all resources that the request asks about.
type Scoped = (usize, [usize; 2], Vec<Value>);

fn scoped(request: &[Part<'_>], hierarchy: Option<&dyn ResourceHierarchy>) -> Result<Option<Scoped>, Status> {
    let Some(index) = request.iter().position(|part| part.group.category == category::RESOURCE) else {
        return Ok(None);
    };
    // `by_node` never changes the two attributes that are read here.
    let group = request[index].group;
    // Returns the index of the only attribute with this name. Two of them are
    // an error, because the request would be ambiguous. Using only one of them
    // could miss a Deny.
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
    // A policy that expects the data type of the resource would not find a
    // value of another type.
    if below.iter().any(|one| one.data_type() != resource.data_type()) {
        return Err(Status::processing("the resource hierarchy gave a resource of another type"));
    }
    let resources = std::iter::once(resource.clone()).chain(below).collect();
    Ok(Some((index, [scope_at, resource_at], resources)))
}

/// Creates the single result of `CombinedDecision` for all decisions of a
/// request, also if there is only one (section 4 of the profile). The decisions
/// are added one by one, so that only what the result needs stays in memory.
pub(crate) struct Combined {
    /// The number of results with each decision.
    counts: [(Decision, usize); 4],
    /// Whether any result has obligations or advice.
    any_duties: bool,
    /// The error message of the first `Indeterminate` result.
    first_error: Option<Text>,
    /// The first error that a combining algorithm covered in one of the
    /// decisions, if any.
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
        // The profile doesn't define this list. Core spec 5.48 asks for "all
        // policies which were found to be fully applicable". The address of a
        // policy's name identifies the policy, and stays valid because the list
        // holds a reference to the name.
        for policy in outcome.policies {
            if self.listed.insert(Arc::as_ptr(&policy)) {
                self.policies.push(policy);
            }
        }
        self.steps += outcome.steps;
    }

    /// Applies the rules of section 4 in their order. The result never has
    /// `<Attributes>`, even if the request asks for them.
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

/// Returns the attributes that the request asks to include in the result (core
/// spec 5.46). With `counted`, writing them takes steps, because a thousand
/// results can repeat one long list. If only the clock provides the current
/// time, all attributes with the current time are left out, because the
/// decision may not have used them.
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
