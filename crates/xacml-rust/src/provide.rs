//! Fetches policies from a provider during a load.
//!
//! All policies are fetched before any policy is loaded. The roots are then
//! treated like those that were added with `root`, and the other policies like
//! those that were added with `reference`. References therefore work in the
//! same way for both, and circular references are found in the same way.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::fmt;

use roxmltree::{Document, Node};

use crate::error::{InvalidValue, LoadError, LoadErrorKind, LookupError, PolicyDocument, quoted};
use crate::load::{Accepted, Source, policy_name, read_reference, version, version_numbers};
use crate::text::Text;
use crate::xml::{Limits, attribute, fail, label, name, parse};

/// Maximum number of policies in one build that a provider returns as roots or
/// is asked for, together. A request for a policy counts even if the provider
/// doesn't have it.
pub(crate) const MOST_ASKED: usize = 10_000;
/// Maximum size in bytes of all documents that a provider returns in one build.
pub(crate) const MOST_BYTES: usize = 256 << 20;

/// Supplies policies while they load, for example from a database or a policy
/// administration point (PAP).
///
/// Set one with [`PdpBuilder::policy_provider`](crate::PdpBuilder::policy_provider).
/// [`PolicyFolder`](crate::PolicyFolder) reads files.
///
/// [`PdpBuilder::build`](crate::PdpBuilder::build) calls
/// [`roots`](PolicyProvider::roots) once, and then
/// [`policy`](PolicyProvider::policy) once for each different reference in the
/// loaded documents, including the documents that `policy` returned. It doesn't
/// ask for a policy whose ID was added with
/// [`PdpBuilder::reference`](crate::PdpBuilder::reference). All policies are
/// checked in the same way as those. An evaluation never calls the provider.
///
/// The calls block the build, and their time isn't limited. Set a timeout in your
/// implementation.
///
/// # Examples
///
/// ```
/// use std::collections::HashMap;
/// use xacml_rust::{LookupError, Pdp, PolicyProvider, PolicyReference, ProvidedPolicy};
///
/// /// The `<Policy>` documents, by `PolicyId` and `Version`.
/// struct Store(HashMap<String, HashMap<String, String>>);
///
/// impl PolicyProvider for Store {
///     fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
///         let Some(versions) = self.0.get(wanted.id.as_str()).filter(|_| !wanted.is_set) else {
///             return Ok(None);
///         };
///         let newest = wanted.newest(versions.keys().map(String::as_str))?;
///         Ok(newest.map(|version| versions[version].clone().into()))
///     }
/// }
///
/// let team = include_str!("../tests/data/team.xml").to_string();
/// let versions = HashMap::from([("1.0".to_string(), team)]);
/// let store = Store(HashMap::from([("urn:example:team-policy".to_string(), versions)]));
/// let root = r#"
/// <PolicySet xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicySetId="all" Version="1.0"
///     PolicyCombiningAlgId="urn:oasis:names:tc:xacml:3.0:policy-combining-algorithm:deny-overrides">
///   <Target/>
///   <PolicyIdReference>urn:example:team-policy</PolicyIdReference>
/// </PolicySet>"#;
/// let pdp = Pdp::builder().root(root).policy_provider(store).build()?;
/// # Ok::<(), xacml_rust::LoadError>(())
/// ```
pub trait PolicyProvider: Send + Sync {
    /// Returns the newest policy that matches a reference, or `None` if there
    /// isn't one.
    ///
    /// Use [`PolicyReference::newest`] to select the version. Two calls in one
    /// build must not return different documents with the same ID and version.
    ///
    /// # Errors
    ///
    /// Return a [`LookupError`] if the lookup fails. The build then fails with
    /// [`LoadErrorKind::Provider`], also with
    /// [`BrokenReferences::Indeterminate`](crate::BrokenReferences::Indeterminate),
    /// which applies only to `None`.
    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError>;

    /// Returns the policies to evaluate, in addition to those added with
    /// [`PdpBuilder::root`](crate::PdpBuilder::root).
    ///
    /// The default implementation returns none.
    ///
    /// This is the first call in each build, also if there are no roots. To read
    /// all policies of a build from the same state of a database, take a snapshot
    /// here.
    ///
    /// `limits` is the setting of [`PdpBuilder::limits`](crate::PdpBuilder::limits).
    /// A longer document than [`Limits::document_bytes`] fails the build, so don't
    /// read it whole.
    ///
    /// # Errors
    ///
    /// Return a [`LookupError`] if the lookup fails. The build then fails with
    /// [`LoadErrorKind::Provider`].
    fn roots(&self, limits: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        let _ = limits;
        Ok(Vec::new())
    }
}

/// A `PolicyIdReference` or `PolicySetIdReference` to resolve (sections 5.10 and
/// 5.11).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PolicyReference {
    /// `true` for a `PolicySetIdReference`, `false` for a `PolicyIdReference`. A
    /// `<Policy>` and a `<PolicySet>` can have the same ID.
    pub is_set: bool,
    /// The `PolicyId` or `PolicySetId`.
    pub id: Text,
    /// The `Version` pattern.
    pub version: Option<Text>,
    /// The `EarliestVersion` pattern.
    pub earliest_version: Option<Text>,
    /// The `LatestVersion` pattern.
    pub latest_version: Option<Text>,
}

impl PolicyReference {
    /// Creates a reference to any version: a `PolicySetIdReference` if `is_set`
    /// is `true`, or else a `PolicyIdReference`. A `Pdp` creates the references
    /// that it passes to a [`PolicyProvider`], so this is for your own tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use xacml_rust::PolicyReference;
    ///
    /// let mut reference = PolicyReference::new(false, "urn:example:policy");
    /// assert_eq!(reference.newest(["1.9", "1.10"])?, Some("1.10"));
    /// reference.version = Some("1.9".into());
    /// assert_eq!(reference.newest(["1.9", "1.10"])?, Some("1.9"));
    /// # Ok::<(), xacml_rust::InvalidValue>(())
    /// ```
    pub fn new(is_set: bool, id: impl Into<Text>) -> Self {
        PolicyReference { is_set, id: id.into(), version: None, earliest_version: None, latest_version: None }
    }

    /// Returns the newest of the versions that match the reference (section 5.13),
    /// or `None` if none matches.
    ///
    /// Versions are compared by number: 1.10 is newer than 1.9.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidValue`] if one of the versions is invalid, or if the
    /// newest match is in the list twice (`1.0` and `01.0` are equal).
    pub fn newest<'v>(&self, versions: impl IntoIterator<Item = &'v str>) -> Result<Option<&'v str>, InvalidValue> {
        let accepted = self.accepted()?;
        let mut newest: Option<(Vec<u64>, &str)> = None;
        let mut twice = false;
        for text in versions {
            let version = version_numbers(text).map_err(|(_, message)| InvalidValue::new(message))?;
            if !accepted.fits(&version) {
                continue;
            }
            match &newest {
                Some((known, _)) if *known > version => {}
                Some((known, _)) if *known == version => twice = true,
                _ => (newest, twice) = (Some((version, text)), false),
            }
        }
        match newest {
            Some((_, text)) if twice => {
                Err(InvalidValue::new(format!("version {} of {} twice", quoted(text), quoted(&self.id))))
            }
            newest => Ok(newest.map(|(_, text)| text)),
        }
    }

    pub(crate) fn accepted(&self) -> Result<Accepted, InvalidValue> {
        let accepted = Accepted::read(|name| match name {
            "Version" => self.version.as_deref(),
            "EarliestVersion" => self.earliest_version.as_deref(),
            _ => self.latest_version.as_deref(),
        });
        accepted.map_err(InvalidValue::new)
    }

    fn read(node: Node<'_, '_>, is_set: bool, id: Text) -> Self {
        let version = |name: &str| attribute(node, name).map(Text::from);
        PolicyReference {
            is_set,
            id,
            version: version("Version"),
            earliest_version: version("EarliestVersion"),
            latest_version: version("LatestVersion"),
        }
    }

    /// Returns the name that errors use for a document without a source. The ID
    /// is shortened, because it can have any length.
    fn describe(&self) -> Text {
        const LONGEST: usize = 100;
        let id: String = self.id.chars().take(LONGEST).collect();
        format!("{} {id}", kind(self.is_set)).into()
    }
}

fn kind(is_set: bool) -> &'static str {
    if is_set { "PolicySet" } else { "Policy" }
}

/// The text for messages, which includes the version patterns.
impl fmt::Display for PolicyReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", kind(self.is_set), quoted(&self.id))?;
        let patterns = [
            ("Version", &self.version),
            ("EarliestVersion", &self.earliest_version),
            ("LatestVersion", &self.latest_version),
        ];
        for (name, pattern) in patterns {
            if let Some(pattern) = pattern {
                write!(f, " {name}={}", quoted(pattern))?;
            }
        }
        Ok(())
    }
}

/// A policy document that a [`PolicyProvider`] returns.
///
/// Create one from the XML with `into()`, or with [`ProvidedPolicy::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvidedPolicy {
    xml: String,
    source: Option<Text>,
}

impl ProvidedPolicy {
    /// Creates a policy from a `<Policy>` or `<PolicySet>` document.
    pub fn new(xml: impl Into<String>) -> Self {
        ProvidedPolicy { xml: xml.into(), source: None }
    }

    /// Returns the document.
    pub fn xml(&self) -> &str {
        &self.xml
    }

    /// Sets what a [`LoadError`] calls the document, for example a path or the key
    /// of a row. See [`PolicyDocument::Provided`].
    #[must_use]
    pub fn with_source(mut self, source: impl Into<Text>) -> Self {
        self.source = Some(source.into());
        self
    }
}

impl From<String> for ProvidedPolicy {
    fn from(xml: String) -> Self {
        Self::new(xml)
    }
}

impl From<&str> for ProvidedPolicy {
    fn from(xml: &str) -> Self {
        Self::new(xml)
    }
}

/// Holds the fetched texts and the parsed documents. Each cell is filled once.
pub(crate) type Shelves<'d, 't> = (&'t [OnceCell<ProvidedPolicy>], &'d [OnceCell<Document<'t>>]);

struct Fetched<'d, 't> {
    limits: &'d Limits,
    shelves: Shelves<'d, 't>,
    /// The number of documents that are stored, each with its text and its
    /// parsed form.
    count: usize,
    asked: usize,
    bytes_left: usize,
}

impl<'d, 't: 'd> Fetched<'d, 't> {
    /// Counts a root, or a reference that the provider is asked for.
    fn ask(&mut self) -> Result<(), LoadError> {
        self.asked += 1;
        if self.asked > MOST_ASKED {
            let message = format!("more than {MOST_ASKED} policies from the policy provider");
            return Err(LoadError::new(LoadErrorKind::Limit, message));
        }
        Ok(())
    }

    /// Stores a document and parses it. Errors use the source that the provider
    /// gave for the document, or else `name`.
    fn put(&mut self, policy: ProvidedPolicy, name: impl FnOnce() -> Text) -> Result<Source<'d>, LoadError> {
        let from = PolicyDocument::Provided(policy.source.clone().unwrap_or_else(name));
        let Some(left) = self.bytes_left.checked_sub(policy.xml.len()) else {
            let message = format!("more than {MOST_BYTES} bytes of policies from the policy provider");
            return Err(LoadError::new(LoadErrorKind::Limit, message).within(from));
        };
        self.bytes_left = left;
        // There is one cell for each policy that can be asked for, so this one
        // is free.
        let (texts, documents) = self.shelves;
        let text = &texts[self.count].get_or_init(|| policy).xml;
        let document = parse(text, self.limits).map_err(|error| error.within(from.clone()))?;
        let document = documents[self.count].get_or_init(|| document);
        self.count += 1;
        Ok(Source { document, from })
    }
}

fn failed(error: &LookupError) -> String {
    format!("the policy provider failed: {error}")
}

/// Adds the roots of the provider. Also adds to the library every policy that a
/// document refers to and that the library doesn't have (core spec 5.10, 5.11).
///
/// Every failure of the provider is an error. It's then unknown whether a
/// policy exists, so the reference must not be treated as one that can't be
/// resolved (7.15).
pub(crate) fn gather<'d, 't: 'd>(
    provider: &dyn PolicyProvider,
    limits: &'d Limits,
    shelves: Shelves<'d, 't>,
    roots: &mut Vec<Source<'d>>,
    library: &mut Vec<Source<'d>>,
) -> Result<(), LoadError> {
    let mut fetched = Fetched { limits, shelves, count: 0, asked: 0, bytes_left: MOST_BYTES };
    // An ID that was added with `reference` only resolves to those documents.
    // Otherwise, the provider could replace one of them with a newer version.
    let mut given = HashSet::new();
    for source in &*library {
        let name = policy_name(source.document.root_element()).map_err(|error| error.within(source.from.clone()))?;
        given.insert((name.is_set, name.id));
    }
    let provided = provider.roots(limits).map_err(|error| LoadError::new(LoadErrorKind::Provider, failed(&error)))?;
    for (root, number) in provided.into_iter().zip(1..) {
        fetched.ask()?;
        roots.push(fetched.put(root, || format!("provided root {number}").into())?);
    }

    let mut asked: HashSet<PolicyReference> = HashSet::new();
    // The index in the library of each policy from the provider. The key has
    // the version as numbers, because 1.0 and 01.0 are the same version (5.12).
    let mut known: HashMap<(bool, Text, Vec<u64>), usize> = HashMap::new();
    let mut to_read: Vec<Source<'d>> = roots.iter().chain(&*library).cloned().collect();
    let mut at = 0;
    while let Some(source) = to_read.get(at).cloned() {
        at += 1;
        // If a reference is invalid, the document is refused later, so its
        // remaining references aren't needed.
        for node in source.document.descendants().filter(Node::is_element) {
            let is_set = match label(node) {
                "PolicyIdReference" => false,
                "PolicySetIdReference" => true,
                _ => continue,
            };
            let Ok((id, accepted)) = name(node).and_then(|_| read_reference(node)) else { break };
            if given.contains(&(is_set, id.clone())) {
                continue;
            }
            let wanted = PolicyReference::read(node, is_set, id);
            if asked.contains(&wanted) {
                continue;
            }
            fetched.ask().map_err(|error| error.within(source.from.clone()))?;
            let answer = provider.policy(&wanted).map_err(|error| {
                let message = format!("{}, for {wanted}", failed(&error));
                fail(node, LoadErrorKind::Provider, message).within(source.from.clone())
            })?;
            if let Some(policy) = answer {
                let policy = fetched.put(policy, || wanted.describe())?;
                let within = |error: LoadError| error.within(policy.from.clone());
                let root = policy.document.root_element();
                let (name, version) = (policy_name(root).map_err(within)?, version(root).map_err(within)?);
                if (name.is_set, &name.id) != (is_set, &wanted.id) || !accepted.fits(&version) {
                    let found = format!("{} {} version {}", kind(name.is_set), quoted(&name.id), quoted(&name.version));
                    let message = format!("the policy provider returned the {found} for the reference to {wanted}");
                    return Err(within(LoadError::new(LoadErrorKind::Provider, message)));
                }
                let next = library.len();
                let before = *known.entry((is_set, name.id, version)).or_insert(next);
                if before == next {
                    library.push(policy.clone());
                    to_read.push(policy);
                } else if library[before].document.input_text() != policy.document.input_text() {
                    let message = format!("the policy provider returned two different documents for {wanted}");
                    return Err(within(LoadError::new(LoadErrorKind::Provider, message)));
                }
            }
            asked.insert(wanted);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests the limit for all documents together with a small limit, because
    /// the real one would need very long documents.
    #[test]
    fn all_documents_have_one_limit_of_bytes() {
        let limits = Limits::policies();
        let texts: Vec<_> = (0..3).map(|_| OnceCell::new()).collect();
        let documents: Vec<_> = (0..3).map(|_| OnceCell::new()).collect();
        let shelves = (&*texts, &*documents);
        let mut fetched = Fetched { limits: &limits, shelves, count: 0, asked: 0, bytes_left: 9 };
        let mut put = |xml: &str| fetched.put(xml.into(), || "it".into()).map(drop);
        assert_eq!(put("<a/>"), Ok(()));
        assert_eq!(put("<ab/>"), Ok(()));
        let error = put("<a/>").unwrap_err();
        assert_eq!((error.kind, error.document), (LoadErrorKind::Limit, Some(PolicyDocument::Provided("it".into()))));
    }
}
