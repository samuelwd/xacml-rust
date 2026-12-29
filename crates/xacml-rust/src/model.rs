//! A policy in the form it is evaluated in: names looked up, functions
//! resolved, types checked. Nothing here changes once it is loaded, so one
//! loaded policy serves any number of threads.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;

use crate::datatype::DataType;
use crate::error::{MissingAttribute, Status};
use crate::function::{BagFunction, HigherOrder, Logic, Scalar, XPathFunction};
use crate::places::TextMap;
use crate::policy_index::PolicyIndex;
use crate::regexp::Pattern;
use crate::text::Text;
use crate::value::Value;
use crate::xpath::XPath;

/// The effect of a rule (section 5.22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// `Permit`
    Permit,
    /// `Deny`
    Deny,
}

/// A combining algorithm (appendix C).
///
/// The `ordered-` algorithms of XACML map to the same variants, because rules and
/// policies are always evaluated in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Combining {
    /// `deny-overrides`: `Deny` takes precedence over `Permit` (section C.2).
    DenyOverrides,
    /// `permit-overrides`: `Permit` takes precedence over `Deny` (section C.4).
    PermitOverrides,
    /// `deny-unless-permit`: `Permit` if any result is `Permit`, otherwise `Deny`
    /// (section C.6).
    DenyUnlessPermit,
    /// `permit-unless-deny`: `Deny` if any result is `Deny`, otherwise `Permit`
    /// (section C.7).
    ///
    /// An `Indeterminate` result also becomes `Permit`, so an error can grant
    /// access.
    PermitUnlessDeny,
    /// `first-applicable`: the first result other than `NotApplicable` (section
    /// C.8).
    FirstApplicable,
    /// `only-one-applicable`: the result of the only policy whose target matches,
    /// or `Indeterminate` if more than one matches (section C.9). For policies
    /// only, not rules.
    OnlyOneApplicable,
    /// `deny-overrides` of XACML 1.x (section C.10).
    LegacyDenyOverrides,
    /// `permit-overrides` of XACML 1.x (section C.12).
    LegacyPermitOverrides,
}

impl Combining {
    /// Reads an identifier of B.9; `kind` is `rule` or `policy`.
    pub(crate) fn from_uri(uri: &str, kind: &str) -> Option<Self> {
        let rest = uri.strip_prefix("urn:oasis:names:tc:xacml:")?;
        let (version, rest) = rest.split_once(':')?;
        let name = rest.strip_prefix(kind)?.strip_prefix("-combining-algorithm:")?;
        match (version, name) {
            ("3.0", "deny-overrides" | "ordered-deny-overrides") => Some(Combining::DenyOverrides),
            ("3.0", "permit-overrides" | "ordered-permit-overrides") => Some(Combining::PermitOverrides),
            ("3.0", "deny-unless-permit") => Some(Combining::DenyUnlessPermit),
            ("3.0", "permit-unless-deny") => Some(Combining::PermitUnlessDeny),
            ("1.0", "first-applicable") => Some(Combining::FirstApplicable),
            ("1.0", "only-one-applicable") if kind == "policy" => Some(Combining::OnlyOneApplicable),
            ("1.0", "deny-overrides") | ("1.1", "ordered-deny-overrides") => Some(Combining::LegacyDenyOverrides),
            ("1.0", "permit-overrides") | ("1.1", "ordered-permit-overrides") => Some(Combining::LegacyPermitOverrides),
            _ => None,
        }
    }
}

/// A function as another function's argument, or a match's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Inner {
    Scalar(Scalar),
    Logic(Logic),
    XPath(XPathFunction),
    /// By its place in the PDP's list.
    Custom(u16),
}

/// Where a match or an expression finds a bag of the request's values.
#[derive(Debug)]
pub(crate) enum Source {
    Attribute { slot: usize, must_be_present: bool },
    Selector(Box<Selector>),
}

/// An `<AttributeSelector>` (core spec 5.30).
#[derive(Debug)]
pub(crate) struct Selector {
    pub category: Text,
    pub path: XPath,
    pub data_type: DataType,
    pub must_be_present: bool,
    /// The slot of the attribute that gives the context node.
    pub context: Option<usize>,
}

#[derive(Debug)]
pub(crate) struct Match {
    pub function: Inner,
    pub literal: Value,
    pub source: Source,
    pub pattern: Option<Arc<Pattern>>,
}

pub(crate) type AllOf = Vec<Match>;
pub(crate) type AnyOf = Vec<AllOf>;
/// An empty target matches every request (core spec 5.6).
pub(crate) type Target = Vec<AnyOf>;

#[derive(Debug)]
pub(crate) enum Expr {
    Literal(Value),
    Request(Source),
    Variable(usize),
    Scalar { function: Scalar, arguments: Vec<Expr>, pattern: Option<Arc<Pattern>> },
    Logic { function: Logic, arguments: Vec<Expr> },
    Bag { function: BagFunction, arguments: Vec<Expr> },
    HigherOrder { function: HigherOrder, inner: Inner, arguments: Vec<Expr>, pattern: Option<Arc<Pattern>> },
    XPath { function: XPathFunction, arguments: Vec<Expr> },
    Custom { function: u16, arguments: Vec<Expr> },
}

// An evaluation goes from one of these to the next: a data type or function of
// the program's own must not make that slower.
const _: () = assert!(size_of::<Expr>() == 40 && size_of::<Inner>() <= 8 && size_of::<Scalar>() <= 8);

#[derive(Debug)]
pub(crate) struct Assignment {
    pub id: Text,
    pub category: Option<Text>,
    pub issuer: Option<Text>,
    pub value: Expr,
}

/// An obligation or advice expression (core spec 5.39, 5.40).
#[derive(Debug)]
pub(crate) struct DutyExpression {
    pub id: Text,
    pub is_obligation: bool,
    pub on: Effect,
    pub assignments: Vec<Assignment>,
}

#[derive(Debug)]
pub(crate) struct Rule {
    pub effect: Effect,
    pub target: Target,
    pub condition: Option<Expr>,
    pub duties: Vec<DutyExpression>,
}

#[derive(Debug)]
pub(crate) struct Policy {
    pub name: Arc<PolicyName>,
    pub target: Target,
    pub combining: Combining,
    pub variables: Vec<Expr>,
    pub rules: Vec<Rule>,
    pub duties: Vec<DutyExpression>,
    /// Finds the rules a request can matter to, when there are many.
    pub index: Option<PolicyIndex>,
}

#[derive(Debug)]
pub(crate) struct PolicySet {
    pub name: Arc<PolicyName>,
    pub target: Target,
    pub combining: Combining,
    pub children: Vec<PolicyNode>,
    pub duties: Vec<DutyExpression>,
    /// As a policy's, for the children.
    pub index: Option<PolicyIndex>,
}

/// The identifier and version of a policy or policy set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct PolicyName {
    /// `true` for a `<PolicySet>`, `false` for a `<Policy>`.
    pub is_set: bool,
    /// The `PolicyId` or `PolicySetId`.
    pub id: Text,
    /// The `Version`.
    pub version: Text,
}

/// A policy may be referred to from several places, so it is shared.
#[derive(Debug, Clone)]
pub(crate) enum PolicyNode {
    Policy(Arc<Policy>),
    Set(Arc<PolicySet>),
    /// A reference that leads nowhere (core spec 7.15).
    Broken(Status),
}

/// The environment attributes the engine supplies (core spec 7.3.6, B.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Clock {
    Time,
    Date,
    DateTime,
}

#[derive(Debug)]
pub(crate) struct Slot {
    pub attribute: Arc<MissingAttribute>,
    pub clock: Option<Clock>,
    /// Whether neither the request nor the provider is asked.
    pub clock_alone: bool,
}

/// A quick hash for what policies name. Each map has numbers of its own that
/// nobody knows, so that the author of a policy cannot choose names which
/// collide, and so make finding any of them slow.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NameHasher {
    state: u64,
    secret: u64,
}

/// Gives a map's hashers its numbers.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NameHashes(NameHasher);

impl Default for NameHashes {
    fn default() -> Self {
        let random = RandomState::new();
        NameHashes(NameHasher { state: random.hash_one(0), secret: random.hash_one(1) | 1 })
    }
}

impl BuildHasher for NameHashes {
    type Hasher = NameHasher;

    #[inline]
    fn build_hasher(&self) -> NameHasher {
        self.0
    }
}

impl Hasher for NameHasher {
    fn write(&mut self, bytes: &[u8]) {
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            self.write_u64(u64::from_le_bytes(*word));
        }
        if !rest.is_empty() {
            let mut last = [0; 8];
            last[..rest.len()].copy_from_slice(rest);
            self.write_u64(u64::from_le_bytes(last));
        }
    }

    fn write_u8(&mut self, byte: u8) {
        self.write_u64(byte.into());
    }

    fn write_u32(&mut self, number: u32) {
        self.write_u64(number.into());
    }

    /// Half of the number stands where the secret does for a smaller one, and
    /// is not known to who chose it: the secret is in it.
    #[inline]
    fn write_u128(&mut self, number: u128) {
        let (low, high) = (number as u64, (number >> 64) as u64);
        let product = u128::from(self.state ^ low) * u128::from(self.secret ^ high);
        self.state = product as u64 ^ (product >> 64) as u64;
    }

    #[inline]
    fn write_u64(&mut self, number: u64) {
        // Both halves of the product, for its low bits alone would only know
        // of the low bits of the number.
        let product = u128::from(self.state ^ number) * u128::from(self.secret);
        self.state = product as u64 ^ (product >> 64) as u64;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }
}

pub(crate) type NameMap<K, V> = HashMap<K, V, NameHashes>;

/// Every attribute the policies ask for, each with a number: its slot. A
/// request's attributes are sorted into slots once, and the policies then
/// find them by number.
#[derive(Debug, Default)]
pub(crate) struct AttributeTable {
    slots: Vec<Slot>,
    by_id: TextMap<Vec<Wanted>>,
    /// The slot of each attribute, while the policies are loaded.
    known: HashMap<Arc<MissingAttribute>, usize>,
    /// Whether the current time comes from the machine's clock alone.
    clock_alone: bool,
}

/// What the policies ask of the attributes with one `AttributeId`.
#[derive(Debug)]
pub(crate) struct Wanted {
    category: Text,
    data_type: DataType,
    issuer: Option<Text>,
    pub slot: usize,
}

impl Wanted {
    /// Whether an attribute with the right `AttributeId` belongs in the slot.
    /// One that names no issuer takes the attribute from any.
    pub fn fits(&self, category: &Text, data_type: DataType, issuer: Option<&Text>) -> bool {
        self.data_type == data_type
            && self.category == *category
            // Core spec 7.3.4: by identifier equality, but the issuer by
            // `string-equal`.
            && self.issuer.as_ref().is_none_or(|wanted| issuer.is_some_and(|issuer| wanted.same(issuer)))
    }
}

const ENVIRONMENT: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";

/// The attributes of the current time (core spec B.7).
const CURRENT: [(&str, Clock); 3] = [
    ("urn:oasis:names:tc:xacml:1.0:environment:current-time", Clock::Time),
    ("urn:oasis:names:tc:xacml:1.0:environment:current-date", Clock::Date),
    ("urn:oasis:names:tc:xacml:1.0:environment:current-dateTime", Clock::DateTime),
];

/// Which part of the current time an attribute is, whatever its type.
fn current(category: &Text, id: &Text) -> Option<Clock> {
    if *category != *ENVIRONMENT {
        return None;
    }
    CURRENT.iter().find(|(name, _)| *id == **name).map(|(_, clock)| *clock)
}

fn clock_of(attribute: &MissingAttribute) -> Option<Clock> {
    let clock = current(&attribute.category, &attribute.id)?;
    let data_type = match clock {
        Clock::Time => DataType::Time,
        Clock::Date => DataType::Date,
        Clock::DateTime => DataType::DateTime,
    };
    (attribute.issuer.is_none() && attribute.data_type == data_type).then_some(clock)
}

impl AttributeTable {
    pub fn slot(&mut self, category: &str, id: &str, data_type: DataType, issuer: Option<&str>) -> usize {
        let attribute =
            MissingAttribute { category: category.into(), id: id.into(), data_type, issuer: issuer.map(Text::from) };
        if let Some(slot) = self.known.get(&attribute) {
            return *slot;
        }
        let slot = self.slots.len();
        let (category, issuer) = (attribute.category.clone(), attribute.issuer.clone());
        self.by_id.entry(&attribute.id).push(Wanted { category, data_type, issuer, slot });
        let attribute = Arc::new(attribute);
        self.known.insert(attribute.clone(), slot);
        self.slots.push(Slot { clock: clock_of(&attribute), attribute, clock_alone: false });
        slot
    }

    /// Frees what only loading needs.
    pub fn finish(mut self) -> Self {
        self.known = HashMap::new();
        self
    }

    /// Has the current time come from the machine's clock alone, for every
    /// designator that names no issuer. No attribute of a request fits their
    /// slots from then on, so a decision does no more than before.
    pub fn use_the_clock_alone(&mut self) {
        self.clock_alone = true;
        for (id, _) in CURRENT {
            self.by_id.entry(&id.into()).retain(|wanted| wanted.category != *ENVIRONMENT || wanted.issuer.is_some());
        }
        for slot in &mut self.slots {
            let MissingAttribute { category, id, issuer, .. } = &*slot.attribute;
            slot.clock_alone = issuer.is_none() && current(category, id).is_some();
        }
    }

    /// Whether an attribute of a request says a time that a decision did not
    /// go by, or may not have.
    pub fn is_another_time(&self, category: &Text, id: &Text) -> bool {
        self.clock_alone && current(category, id).is_some()
    }

    /// The slots that ask for an attribute with this `AttributeId`.
    #[inline]
    pub fn by_id(&self, id: &Text) -> &[Wanted] {
        self.by_id.get(id).map_or(&[], Vec::as_slice)
    }

    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every identifier of core spec B.9, for rules and for policies.
    #[test]
    fn each_combining_algorithm_has_its_identifiers() {
        let of = |version: &str, kind: &str, name: &str| {
            Combining::from_uri(&format!("urn:oasis:names:tc:xacml:{version}:{kind}-combining-algorithm:{name}"), kind)
        };
        for kind in ["rule", "policy"] {
            for (version, name, expected) in [
                ("3.0", "deny-overrides", Combining::DenyOverrides),
                ("3.0", "ordered-deny-overrides", Combining::DenyOverrides),
                ("3.0", "permit-overrides", Combining::PermitOverrides),
                ("3.0", "ordered-permit-overrides", Combining::PermitOverrides),
                ("3.0", "deny-unless-permit", Combining::DenyUnlessPermit),
                ("3.0", "permit-unless-deny", Combining::PermitUnlessDeny),
                ("1.0", "first-applicable", Combining::FirstApplicable),
                ("1.0", "deny-overrides", Combining::LegacyDenyOverrides),
                ("1.1", "ordered-deny-overrides", Combining::LegacyDenyOverrides),
                ("1.0", "permit-overrides", Combining::LegacyPermitOverrides),
                ("1.1", "ordered-permit-overrides", Combining::LegacyPermitOverrides),
            ] {
                assert_eq!(of(version, kind, name), Some(expected), "{version} {kind} {name}");
            }
            assert_eq!(of("3.0", kind, "first-applicable"), None);
        }
        assert_eq!(of("1.0", "policy", "only-one-applicable"), Some(Combining::OnlyOneApplicable));
        assert_eq!(of("1.0", "rule", "only-one-applicable"), None);
        let of_policies = "urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides";
        assert_eq!(Combining::from_uri(of_policies, "rule"), None);
    }
}
