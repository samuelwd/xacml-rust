//! Loads policies and policy sets, and resolves their references.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use roxmltree::{Document, Node};

use crate::datatype::DataType;
use crate::error::{LoadError, LoadErrorKind, PolicyDocument, Status, quoted};
use crate::expression::{ExpressionLoader, Shared, Typed, description, effect};
use crate::extension::Extensions;
use crate::function::one;
use crate::guard::Outlook;
use crate::model::{
    AttributeTable, Combining, DutyExpression, Policy, PolicyName, PolicyNode, PolicySet, Rule, Target,
};
use crate::policy_index::Indexer;
use crate::text::Text;
use crate::value::trim;
use crate::xml::{
    Limits, attribute, defaults, elements, fail, label, name, only_attributes, required, syntax, text_only,
};
use crate::xpath::Version;

/// How to handle a `PolicyIdReference` or `PolicySetIdReference` that is circular,
/// or whose policy is missing or invalid.
///
/// A failed [`PolicyProvider`](crate::PolicyProvider) isn't a broken reference. It
/// always makes [`PdpBuilder::build`](crate::PdpBuilder::build) return a
/// [`LoadError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BrokenReferences {
    /// [`PdpBuilder::build`](crate::PdpBuilder::build) returns a
    /// [`LoadError`]. This is the default.
    #[default]
    Refuse,
    /// The policies load, and the reference evaluates to `Indeterminate`
    /// (section 7.15).
    ///
    /// `permit-unless-deny` turns `Indeterminate` into `Permit`, so a missing
    /// policy that should deny can grant access.
    Indeterminate,
}

/// A document to load, and its name in error messages.
#[derive(Clone)]
pub(crate) struct Source<'d> {
    pub document: &'d Document<'d>,
    pub from: PolicyDocument,
}

/// A policy that references can resolve to.
struct Entry<'d> {
    source: Source<'d>,
    name: PolicyName,
    state: State,
}

enum State {
    Waiting,
    Loading,
    Loaded(Loaded),
    Refused(LoadError),
}

/// A loaded policy, how deeply its policies are nested, and what is known about
/// it before a request.
#[derive(Clone)]
pub(crate) struct Loaded {
    pub node: PolicyNode,
    depth: usize,
    pub outlook: Outlook,
}

pub(crate) struct Loader<'d> {
    shared: Shared<'d>,
    broken: BrokenReferences,
    library: Vec<Entry<'d>>,
    /// The index in `library` of each version of a policy, by the ID and then
    /// by the version, oldest first. The first map is for policies, and the
    /// second for policy sets.
    versions: [HashMap<Text, BTreeMap<Vec<u64>, usize>>; 2],
    /// How deeply the policy that is being loaded is nested.
    nesting: usize,
    /// How many versions can still be compared with the version patterns of
    /// references.
    comparisons_left: usize,
    pub indexer: Indexer,
}

/// Maximum number of parts in a version or a version pattern. The specification
/// has no limit, and each reference may have to compare all parts.
const MAX_NUMBERS: usize = 16;
/// Maximum number of versions that all references of one load can compare with
/// their patterns. Each reference checks the versions from the newest to the
/// oldest and stops at the first match.
const MAX_COMPARISONS: usize = 10_000_000;

/// Parses `\d+`. `parse` alone would also accept `+1`.
fn number(text: &str) -> Option<u64> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) { text.parse().ok() } else { None }
}

/// Parses a version: `(\d+\.)*\d+` (core spec 5.12).
pub(crate) fn version_numbers(text: &str) -> Result<Vec<u64>, (LoadErrorKind, String)> {
    if text.split('.').nth(MAX_NUMBERS).is_some() {
        return Err((LoadErrorKind::Limit, format!("a version of more than {MAX_NUMBERS} numbers")));
    }
    let numbers = text.split('.').map(number).collect::<Option<_>>();
    numbers.ok_or_else(|| (LoadErrorKind::Syntax, format!("the version {}", quoted(text))))
}

/// Returns the version of a policy or policy set.
pub(crate) fn version(node: Node<'_, '_>) -> Result<Vec<u64>, LoadError> {
    version_numbers(required(node, "Version")?).map_err(|(kind, message)| fail(node, kind, message))
}

/// A version pattern: `((\d+|\*)\.)*(\d+|\*|\+)` (core spec 5.13).
struct VersionPattern {
    /// `None` stands for `*`, which matches any one number.
    parts: Vec<Option<u64>>,
    /// Whether the pattern ends with `+`, which matches one or more numbers.
    goes_on: bool,
}

impl VersionPattern {
    /// Returns `None` if the text isn't a valid pattern or has too many parts.
    fn read(text: &str) -> Option<Self> {
        if text.split('.').nth(MAX_NUMBERS).is_some() {
            return None;
        }
        let (parts, goes_on) = match text.strip_suffix('+') {
            Some("") => return Some(VersionPattern { parts: Vec::new(), goes_on: true }),
            Some(parts) => (parts.strip_suffix('.')?, true),
            None => (text, false),
        };
        let part = |part: &str| if part == "*" { Some(None) } else { number(part).map(Some) };
        Some(VersionPattern { parts: parts.split('.').map(part).collect::<Option<_>>()?, goes_on })
    }

    /// Returns `Equal` if the version matches the pattern, `Less` if the
    /// version is earlier than the pattern, and `Greater` if it's later.
    fn compare(&self, version: &[u64]) -> Ordering {
        for (number, wanted) in version.iter().zip(&self.parts) {
            match wanted {
                Some(wanted) if number != wanted => return number.cmp(wanted),
                _ => {}
            }
        }
        match version.len().cmp(&self.parts.len()) {
            Ordering::Equal if self.goes_on => Ordering::Less,
            Ordering::Greater if self.goes_on => Ordering::Equal,
            side => side,
        }
    }
}

/// The versions that a reference accepts (core spec 5.10).
pub(crate) struct Accepted {
    same: Option<VersionPattern>,
    from: Option<VersionPattern>,
    to: Option<VersionPattern>,
}

impl Accepted {
    /// Reads the version patterns of a reference. `value` returns the attribute
    /// with a name. Returns an error if a pattern isn't valid.
    pub fn read<'t>(value: impl Fn(&str) -> Option<&'t str>) -> Result<Self, String> {
        let pattern = |name: &str| {
            let Some(text) = value(name) else { return Ok(None) };
            VersionPattern::read(text).map(Some).ok_or_else(|| format!("the version pattern {}", quoted(text)))
        };
        Ok(Accepted { same: pattern("Version")?, from: pattern("EarliestVersion")?, to: pattern("LatestVersion")? })
    }

    /// "The referenced policy set MUST match all expressions."
    pub fn fits(&self, version: &[u64]) -> bool {
        let side = |pattern: &Option<VersionPattern>| pattern.as_ref().map(|pattern| pattern.compare(version));
        side(&self.same).is_none_or(Ordering::is_eq)
            && side(&self.from).is_none_or(Ordering::is_ge)
            && side(&self.to).is_none_or(Ordering::is_le)
    }
}

/// Returns the ID in a reference, and the versions that the reference accepts.
pub(crate) fn read_reference(node: Node<'_, '_>) -> Result<(Text, Accepted), LoadError> {
    only_attributes(node, &["Version", "EarliestVersion", "LatestVersion"])?;
    let id = trim(&text_only(node)?).into();
    let accepted = Accepted::read(|name| attribute(node, name)).map_err(|message| syntax(node, message))?;
    Ok((id, accepted))
}

pub(crate) fn policy_name(node: Node<'_, '_>) -> Result<PolicyName, LoadError> {
    let (is_set, id) = match name(node)? {
        "Policy" => (false, "PolicyId"),
        "PolicySet" => (true, "PolicySetId"),
        other => return Err(syntax(node, format!("<{other}> is not a policy"))),
    };
    Ok(PolicyName { is_set, id: required(node, id)?.into(), version: required(node, "Version")?.into() })
}

/// Checks `MaxDelegationDepth`, which limits delegation, meaning who can issue
/// policies under this one (core spec 5.1). Otherwise, the attribute has no
/// effect, because policies with an issuer aren't supported.
fn delegation_depth(node: Node<'_, '_>) -> Result<(), LoadError> {
    match attribute(node, "MaxDelegationDepth") {
        Some(depth) if trim(depth).parse::<u64>().is_err() => {
            Err(syntax(node, format!("the MaxDelegationDepth {depth:?}")))
        }
        _ => Ok(()),
    }
}

/// Checks that the children of a policy, policy set, or rule are in the order
/// of the schema.
struct Order {
    last: usize,
}

impl Order {
    fn check(&mut self, node: Node<'_, '_>, position: usize, may_repeat: bool) -> Result<(), LoadError> {
        if position < self.last || (position == self.last && !may_repeat) {
            return Err(syntax(node, format!("<{}> repeated or out of order", label(node))));
        }
        self.last = position;
        Ok(())
    }
}

/// The child policies of a policy set. The second value is `None` for a policy
/// in the document. For a reference, it's whether the reference is to a policy
/// set.
type Below<'d> = Vec<(Node<'d, 'd>, Option<bool>)>;

impl<'d> Loader<'d> {
    pub fn new(limits: Limits, broken: BrokenReferences, indexer: Indexer, extensions: &'d Extensions) -> Self {
        let versions = [HashMap::new(), HashMap::new()];
        let (shared, library) = (Shared::new(limits, extensions), Vec::new());
        Loader { shared, broken, library, versions, nesting: 0, comparisons_left: MAX_COMPARISONS, indexer }
    }

    pub fn finish(self) -> AttributeTable {
        self.shared.table.finish()
    }

    /// Adds a policy that references can resolve to.
    pub fn add(&mut self, source: &Source<'d>) -> Result<(), LoadError> {
        self.entry(source).map_err(|error| error.within(source.from.clone()))
    }

    fn entry(&mut self, source: &Source<'d>) -> Result<(), LoadError> {
        let root = source.document.root_element();
        let (name, version) = (policy_name(root)?, version(root)?);
        let versions = self.versions[usize::from(name.is_set)].entry(name.id.clone()).or_default();
        // Compares versions by number, because 1.0 and 01.0 are the same
        // version (5.12). If two policies had the same version, a reference to
        // it would be ambiguous.
        if versions.insert(version, self.library.len()).is_some() {
            return Err(syntax(
                root,
                format!("two policies are {} version {}", quoted(&name.id), quoted(&name.version)),
            ));
        }
        self.library.push(Entry { source: source.clone(), name, state: State::Waiting });
        Ok(())
    }

    /// Loads every policy of the library, so that errors are also found in
    /// policies that nothing refers to.
    pub fn load_library(&mut self) -> Result<(), LoadError> {
        for index in 0..self.library.len() {
            if let Err(error) = self.library_policy(index)
                && self.broken == BrokenReferences::Refuse
            {
                return Err(error);
            }
        }
        Ok(())
    }

    fn library_policy(&mut self, index: usize) -> Result<Loaded, LoadError> {
        match std::mem::replace(&mut self.library[index].state, State::Loading) {
            State::Loading => {
                let message = format!("the policy {} refers to itself", quoted(&self.library[index].name.id));
                Err(LoadError::new(LoadErrorKind::Reference, message))
            }
            State::Loaded(loaded) => {
                self.library[index].state = State::Loaded(loaded.clone());
                Ok(loaded)
            }
            State::Refused(error) => {
                self.library[index].state = State::Refused(error.clone());
                Err(error)
            }
            State::Waiting => {
                let document = self.library[index].source.document;
                let nesting = self.nesting;
                let mut loaded = self.document(document);
                // Changes the error in place to save stack space. This function
                // is part of a deep recursion.
                if let Err(error) = &mut loaded {
                    error.document.get_or_insert_with(|| self.library[index].source.from.clone());
                }
                self.nesting = nesting;
                self.library[index].state = match &loaded {
                    Ok(loaded) => State::Loaded(loaded.clone()),
                    Err(error) => State::Refused(error.clone()),
                };
                loaded
            }
        }
    }

    /// Loads the policy or policy set in a document.
    pub fn document(&mut self, document: &'d Document<'d>) -> Result<Loaded, LoadError> {
        let outer = self.indexer.enter(document.input_text().len());
        let parts = self.shared.namespaces.put_parts(None);
        let loaded = self.policy_node(document.root_element(), None);
        self.shared.namespaces.put_parts(parts);
        self.indexer.leave(outer);
        loaded
    }

    /// Loads a `<Policy>` or `<PolicySet>`.
    fn policy_node(&mut self, node: Node<'d, 'd>, xpath: Option<Version>) -> Result<Loaded, LoadError> {
        self.nesting += 1;
        let limit = self.shared.limits.expression_depth;
        let too_deep = || fail(node, LoadErrorKind::Limit, format!("policies nested deeper than {limit}"));
        if self.nesting > limit {
            return Err(too_deep());
        }
        let loaded = match name(node)? {
            "Policy" => {
                let mut policy = self.policy(node, xpath)?;
                let outlook = self.indexer.policy(&mut policy, node.range().len());
                Loaded { node: PolicyNode::Policy(Arc::new(policy)), depth: 1, outlook }
            }
            "PolicySet" => self.policy_set(node, xpath)?,
            other => return Err(syntax(node, format!("<{other}> is not a policy"))),
        };
        if loaded.depth > limit {
            return Err(too_deep());
        }
        self.nesting -= 1;
        Ok(loaded)
    }

    fn policy(&mut self, node: Node<'d, 'd>, outer_xpath: Option<Version>) -> Result<Policy, LoadError> {
        only_attributes(node, &["PolicyId", "Version", "RuleCombiningAlgId", "MaxDelegationDepth"])?;
        delegation_depth(node)?;
        let policy = policy_name(node)?;
        version(node)?;
        let algorithm = required(node, "RuleCombiningAlgId")?;
        let combining = Combining::from_uri(algorithm, "rule").ok_or_else(|| unknown_algorithm(node, algorithm))?;
        let mut loader = ExpressionLoader::new(&mut self.shared, outer_xpath);
        let children = elements(node)?;
        for &child in &children {
            match name(child)? {
                "PolicyDefaults" => loader.xpath = defaults(child)?.or(loader.xpath),
                "VariableDefinition" => loader.declare(child)?,
                _ => {}
            }
        }
        loader.load_variables(node)?;

        let mut order = Order { last: 0 };
        let mut target = None;
        let mut rules = Vec::new();
        let mut duties = Vec::new();
        for child in children {
            match name(child)? {
                "Description" => {
                    order.check(child, 1, false)?;
                    description(child)?;
                }
                "PolicyDefaults" => order.check(child, 2, false)?,
                "Target" => {
                    order.check(child, 3, false)?;
                    target = Some(loader.target(child)?);
                }
                "VariableDefinition" => order.check(child, 4, true)?,
                "Rule" => {
                    order.check(child, 4, true)?;
                    rules.push(rule(&mut loader, child)?);
                }
                "ObligationExpressions" => {
                    order.check(child, 5, false)?;
                    loader.duties(child, &mut duties)?;
                }
                "AdviceExpressions" => {
                    order.check(child, 6, false)?;
                    loader.duties(child, &mut duties)?;
                }
                other => return Err(unknown_part(child, other)),
            }
        }
        let target = target.ok_or_else(|| syntax(node, "a <Policy> with no <Target>"))?;
        let variables = loader.take_variables();
        Ok(Policy { name: Arc::new(policy), target, combining, variables, rules, duties, index: None })
    }

    /// Loads a policy set and all policies in it. This function calls itself
    /// for nested policy sets, so everything that needs much stack space is in
    /// separate functions, which return before the recursion continues.
    fn policy_set(&mut self, node: Node<'d, 'd>, outer_xpath: Option<Version>) -> Result<Loaded, LoadError> {
        let (mut set, xpath, below) = self.set_alone(node, outer_xpath)?;
        let mut outlooks = Vec::with_capacity(below.len());
        let mut depth = 1;
        for (child, reference) in below {
            let loaded = match reference {
                Some(is_set) => self.reference(child, is_set)?,
                None => self.policy_node(child, xpath)?,
            };
            depth = depth.max(loaded.depth + 1);
            set.children.push(loaded.node);
            outlooks.push(loaded.outlook);
        }
        let outlook = self.indexer.set(&mut set, &outlooks, node.range().len());
        Ok(Loaded { node: PolicyNode::Set(Arc::new(set)), depth, outlook })
    }

    /// Loads a policy set without its child policies. Returns the set, the
    /// XPath version declared for the child policies, and the elements of the
    /// child policies.
    fn set_alone(
        &mut self,
        node: Node<'d, 'd>,
        outer_xpath: Option<Version>,
    ) -> Result<(PolicySet, Option<Version>, Below<'d>), LoadError> {
        only_attributes(node, &["PolicySetId", "Version", "PolicyCombiningAlgId", "MaxDelegationDepth"])?;
        delegation_depth(node)?;
        let set = policy_name(node)?;
        version(node)?;
        let algorithm = required(node, "PolicyCombiningAlgId")?;
        let combining = Combining::from_uri(algorithm, "policy").ok_or_else(|| unknown_algorithm(node, algorithm))?;
        let mut order = Order { last: 0 };
        let mut xpath = outer_xpath;
        let mut target: Option<Target> = None;
        let mut below = Vec::new();
        let mut duties: Vec<DutyExpression> = Vec::new();
        for child in elements(node)? {
            let child_name = name(child)?;
            match child_name {
                "Description" => {
                    order.check(child, 1, false)?;
                    description(child)?;
                }
                "PolicySetDefaults" => {
                    order.check(child, 2, false)?;
                    xpath = defaults(child)?.or(xpath);
                }
                "Target" => {
                    order.check(child, 3, false)?;
                    let mut loader = ExpressionLoader::new(&mut self.shared, xpath);
                    target = Some(loader.target(child)?);
                }
                "Policy" | "PolicySet" | "PolicyIdReference" | "PolicySetIdReference" => {
                    order.check(child, 4, true)?;
                    below.push((
                        child,
                        child_name.ends_with("Reference").then_some(child_name == "PolicySetIdReference"),
                    ));
                }
                "ObligationExpressions" | "AdviceExpressions" => {
                    order.check(child, if child_name == "ObligationExpressions" { 5 } else { 6 }, false)?;
                    let mut loader = ExpressionLoader::new(&mut self.shared, xpath);
                    loader.duties(child, &mut duties)?;
                }
                other => return Err(unknown_part(child, other)),
            }
        }
        let target = target.ok_or_else(|| syntax(node, "a <PolicySet> with no <Target>"))?;
        let children = Vec::with_capacity(below.len());
        let set = PolicySet { name: Arc::new(set), target, combining, children, duties, index: None };
        Ok((set, xpath, below))
    }

    /// Resolves a reference to the newest version that it accepts (5.10, 5.13).
    fn reference(&mut self, node: Node<'_, '_>, is_set: bool) -> Result<Loaded, LoadError> {
        let loaded = match self.find(node, is_set)? {
            Ok(index) => self.library_policy(index),
            Err(error) => Err(error),
        };
        match (loaded, self.broken) {
            (Ok(loaded), _) => Ok(loaded),
            (Err(error), BrokenReferences::Refuse) => Err(error),
            (Err(error), BrokenReferences::Indeterminate) => Ok(broken(&error)),
        }
    }

    /// Returns the index in `library` of the policy that a reference resolves
    /// to. The outer error means that the reference itself is invalid or a
    /// limit was exceeded. The inner error means that no policy matches the
    /// reference.
    fn find(&mut self, node: Node<'_, '_>, is_set: bool) -> Result<Result<usize, LoadError>, LoadError> {
        let (id, accepted) = read_reference(node)?;
        let versions = self.versions[usize::from(is_set)].get(&id).into_iter().flatten();
        let mut compared = 0;
        let best = versions
            .rev()
            .take(self.comparisons_left)
            .inspect(|_| compared += 1)
            .find(|(version, _)| accepted.fits(version));
        self.comparisons_left -= compared;
        if best.is_none() && self.comparisons_left == 0 {
            return Err(fail(node, LoadErrorKind::Limit, "the references have too many versions to choose from"));
        }
        if let Some((_, &index)) = best {
            return Ok(Ok(index));
        }
        let message = if compared == 0 {
            format!("no policy fits the reference to {}", quoted(&id))
        } else {
            format!("no version of {} that was loaded fits the reference to it", quoted(&id))
        };
        // `fail` searches the document for the line number. With
        // `Indeterminate`, very many references can be broken, so the line is
        // left out.
        Ok(Err(match self.broken {
            BrokenReferences::Refuse => fail(node, LoadErrorKind::Reference, message),
            BrokenReferences::Indeterminate => LoadError::new(LoadErrorKind::Reference, message),
        }))
    }
}

/// Returns the replacement for a policy that a reference can't resolve to. Its
/// outlook is empty, so an index never skips it.
fn broken(error: &LoadError) -> Loaded {
    let status = Status::processing(format!("a policy reference does not resolve: {error}"));
    Loaded { node: PolicyNode::Broken(status), depth: 1, outlook: Outlook::default() }
}

fn unknown_algorithm(node: Node<'_, '_>, uri: &str) -> LoadError {
    fail(node, LoadErrorKind::Unsupported, format!("the combining algorithm {uri:?} is not known"))
}

/// Returns the error for an unexpected element. For elements of the schema that
/// this engine doesn't support, the error says so: `<PolicyIssuer>` belongs to
/// the delegation profile, and no standard algorithm uses combiner parameters.
fn unknown_part(node: Node<'_, '_>, found: &str) -> LoadError {
    let known = ["PolicyIssuer", "CombinerParameters", "RuleCombinerParameters", "PolicyCombinerParameters"];
    if known.contains(&found) || found == "PolicySetCombinerParameters" {
        return fail(node, LoadErrorKind::Unsupported, format!("<{found}> is not supported"));
    }
    syntax(node, format!("<{found}> does not belong here"))
}

fn rule<'a, 'i>(loader: &mut ExpressionLoader<'_, 'a, 'i>, node: Node<'a, 'i>) -> Result<Rule, LoadError> {
    only_attributes(node, &["RuleId", "Effect"])?;
    required(node, "RuleId")?;
    let mut rule = Rule { effect: effect(node, "Effect")?, target: Vec::new(), condition: None, duties: Vec::new() };
    let mut order = Order { last: 0 };
    for child in elements(node)? {
        match name(child)? {
            "Description" => {
                order.check(child, 1, false)?;
                description(child)?;
            }
            "Target" => {
                order.check(child, 2, false)?;
                rule.target = loader.target(child)?;
            }
            "Condition" => {
                order.check(child, 3, false)?;
                only_attributes(child, &[])?;
                let [expression] = elements(child)?[..] else {
                    return Err(syntax(child, "a <Condition> must hold one expression"));
                };
                let Typed { expr, result, .. } = loader.expression(expression)?;
                if result != one(DataType::Boolean) {
                    return Err(fail(child, LoadErrorKind::Type, format!("a condition that is a {result}")));
                }
                rule.condition = Some(expr);
            }
            "ObligationExpressions" => {
                order.check(child, 4, false)?;
                loader.duties(child, &mut rule.duties)?;
            }
            "AdviceExpressions" => {
                order.check(child, 5, false)?;
                loader.duties(child, &mut rule.duties)?;
            }
            other => return Err(syntax(child, format!("<{other}> does not belong in a rule"))),
        }
    }
    Ok(rule)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_patterns_match_as_the_specification_says() {
        let compare = |version: &[u64], text: &str| VersionPattern::read(text).map(|pattern| pattern.compare(version));
        for pattern in ["1.2.3", "1.*.3", "1.2.*", "1.+", "1.2.+", "+", "01.2.3", "*.*.*", "*.+"] {
            assert_eq!(compare(&[1, 2, 3], pattern), Some(Ordering::Equal), "{pattern}");
        }
        for (version, pattern, side) in [
            (&[1, 2][..], "1.2.3", Ordering::Less),
            (&[1, 2, 3, 4], "1.2.3", Ordering::Greater),
            (&[2, 0], "1.+", Ordering::Greater),
            (&[1], "1.+", Ordering::Less),
            (&[1, 2, 3], "1.2.3.+", Ordering::Less),
            (&[1], "*.*", Ordering::Less),
            (&[1, 9], "1.10", Ordering::Less),
        ] {
            assert_eq!(compare(version, pattern), Some(side), "{version:?} {pattern}");
        }
        let numbers = |count: usize| ["1"].repeat(count).join(".");
        assert_eq!(compare(&[1; MAX_NUMBERS], &numbers(MAX_NUMBERS)), Some(Ordering::Equal));
        assert_eq!(compare(&[1; MAX_NUMBERS], &numbers(MAX_NUMBERS + 1)), None);
        for wrong in ["a", "", "1.", ".1", "+1.5", "1.+.x", "1.+.2", "1+", "**", "1..2", "-1", " 1", "+.+", "1.2 "] {
            assert_eq!(compare(&[1, 5], wrong), None, "{wrong:?}");
        }
    }

    /// The limits for attributes and variables apply to all documents of a load
    /// together.
    #[test]
    fn a_load_has_one_limit_for_all_its_documents() {
        let document = |id: &str| {
            let boolean = "http://www.w3.org/2001/XMLSchema#boolean";
            let variable = |name: &str| {
                format!(
                    r#"<VariableDefinition VariableId="{name}"><Apply
                    FunctionId="urn:oasis:names:tc:xacml:1.0:function:boolean-one-and-only"><AttributeDesignator
                    Category="c" AttributeId="{id}-{name}" DataType="{boolean}" MustBePresent="true"/></Apply>
                    </VariableDefinition>"#
                )
            };
            format!(
                r#"<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="{id}" Version="1.0"
                RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-overrides"><Target/>
                {}{}</Policy>"#,
                variable("one"),
                variable("two")
            )
        };
        let (first, second) = (document("first"), document("second"));
        let (first, second) =
            (roxmltree::Document::parse(&first).unwrap(), roxmltree::Document::parse(&second).unwrap());
        let load = |slots: usize, variables: usize| {
            let none = Extensions::default();
            let mut loader = Loader::new(Limits::policies(), BrokenReferences::Refuse, Indexer::new(1, []), &none);
            (loader.shared.most_slots, loader.shared.variables_left) = (slots, variables);
            assert!(loader.document(&first).is_ok());
            loader.document(&second).map(drop).map_err(|error| error.kind)
        };
        assert_eq!(load(4, 4), Ok(()));
        assert_eq!(load(3, 4), Err(LoadErrorKind::Limit));
        assert_eq!(load(4, 3), Err(LoadErrorKind::Limit));
    }
}
