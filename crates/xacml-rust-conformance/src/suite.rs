//! Finds the suite's cases, and sets up the engine as the suite's instructions
//! require: the policy repository, the external attribute, and the resources.

use std::fs;
use std::path::Path;

use roxmltree::Document;

use xacml_rust::{
    AttributeProvider, BrokenReferences, Combining, DataType, LoadError, LookupError, MissingAttribute, Pdp,
    PdpBuilder, PolicyProvider, PolicyReference, ProvidedPolicy, ResourceHierarchy, Scope, Value,
};

use crate::answer::{attribute, is_xacml};

/// A conformance case, with the contents of its files.
#[derive(Debug, Clone)]
pub struct Case {
    /// The name of the case, which its file names start with.
    pub id: String,
    /// The request, from `<id>Request.xml`.
    pub request: String,
    /// The expected answer, from `<id>Response.xml`.
    pub response: String,
    /// The policy from `<id>Policy.xml`, or the root policies of a case that
    /// has a folder of policies.
    pub roots: Vec<String>,
    /// The policies that the root policies can refer to.
    pub references: Vec<String>,
    /// Whether the case has special instructions, in `<id>Special.txt`.
    pub has_special_instructions: bool,
    /// The attribute in `PIP.txt`, which the request doesn't hold.
    external: Option<External>,
}

#[derive(Debug, Clone)]
struct External {
    category: String,
    id: String,
    data_type: DataType,
    value: String,
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// Reads the files that a `Repository.properties` file lists under a key.
fn listed(properties: &str, key: &str, folder: &Path) -> Result<Vec<String>, String> {
    let line = properties.lines().find_map(|line| line.trim().strip_prefix(key)?.trim_start().strip_prefix('='));
    let names = line.unwrap_or_default().split(',').map(str::trim).filter(|name| !name.is_empty());
    names.map(|name| read(&folder.join(name))).collect()
}

fn external(folder: &Path) -> Result<Option<External>, String> {
    let path = folder.join("PIP.txt");
    if !path.exists() {
        return Ok(None);
    }
    let text = read(&path)?;
    let [category, id, data_type, value] = text.trim().split('|').collect::<Vec<_>>()[..] else {
        return Err("PIP.txt is not one row of four fields".into());
    };
    let data_type = DataType::from_uri(data_type).ok_or("PIP.txt has an unknown data type")?;
    Ok(Some(External { category: category.into(), id: id.into(), data_type, value: value.into() }))
}

/// Reads every case in a folder. Each `<id>Request.xml` file is a case.
///
/// # Errors
///
/// Returns a message if a file is missing or can't be read.
pub fn cases(folder: &Path) -> Result<Vec<Case>, String> {
    let entries = fs::read_dir(folder).map_err(|error| format!("{}: {error}", folder.display()))?;
    let mut ids = Vec::new();
    for entry in entries {
        let name = entry.map_err(|error| error.to_string())?.file_name();
        ids.extend(name.to_str().and_then(|name| name.strip_suffix("Request.xml")).map(str::to_owned));
    }
    ids.sort();
    if ids.is_empty() {
        return Err(format!("{} holds no case", folder.display()));
    }
    let external = external(folder)?;
    ids.into_iter()
        .map(|id| {
            let file = |kind: &str| folder.join(format!("{id}{kind}"));
            let repository = file("Repository.properties");
            let properties = if repository.exists() { read(&repository)? } else { String::new() };
            let mut roots = listed(&properties, "xacml.rootPolicies", folder)?;
            if roots.is_empty() {
                roots.push(read(&file("Policy.xml"))?);
            }
            Ok(Case {
                request: read(&file("Request.xml"))?,
                response: read(&file("Response.xml"))?,
                roots,
                references: listed(&properties, "xacml.referencedPolicies", folder)?,
                has_special_instructions: file("Special.txt").exists(),
                external: external.clone(),
                id,
            })
        })
        .collect()
}

/// Builds the PDP for a case. Passes `plain_bags` to the builder and calls
/// [`xacml_rust::PdpBuilder::index_from`] only when `index_from` is `Some`.
pub(crate) fn pdp(case: &Case, index_from: Option<usize>, plain_bags: bool) -> Result<Pdp, LoadError> {
    let builder = case.references.iter().fold(builder(case, plain_bags), PdpBuilder::reference);
    match index_from {
        Some(children) => builder.index_from(children).build(),
        None => builder.build(),
    }
}

/// Builds the PDP for a case with a provider for the policies that the root
/// policies refer to, like the repository that `IIE001Special.txt` describes.
///
/// # Errors
///
/// Returns the error of [`PdpBuilder::build`].
pub fn pdp_from(case: &Case, repository: impl PolicyProvider + 'static) -> Result<Pdp, LoadError> {
    builder(case, false).policy_provider(repository).build()
}

fn builder(case: &Case, plain_bags: bool) -> PdpBuilder {
    // IID029 and IID030 say that several policies "may be considered" for a
    // request. `OnlyOneApplicable`, which finds the one policy that applies,
    // fits that description.
    let mut builder = Pdp::builder()
        .combine_roots(Combining::OnlyOneApplicable)
        // The second option in IIE003Special.txt, and core spec 7.15.
        .broken_references(BrokenReferences::Indeterminate)
        .plain_bags(plain_bags)
        .hierarchy(SuiteResources);
    for root in &case.roots {
        builder = builder.root(root);
    }
    if let Some(external) = &case.external {
        builder = builder.attribute_provider(external.clone());
    }
    builder
}

/// The policies that a case refers to, in memory.
pub(crate) struct Repository(pub Vec<String>);

impl PolicyProvider for Repository {
    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        let (element, name) = if wanted.is_set { ("PolicySet", "PolicySetId") } else { ("Policy", "PolicyId") };
        let mut versions = Vec::new();
        for xml in &self.0 {
            let document = Document::parse(xml).map_err(|error| error.to_string())?;
            let root = document.root_element();
            if is_xacml(root, element) && attribute(root, name) == Some(wanted.id.as_str()) {
                versions.push((attribute(root, "Version").unwrap_or_default().to_owned(), xml));
            }
        }
        let newest = wanted.newest(versions.iter().map(|(version, _)| version.as_str()))?;
        Ok(versions.iter().find(|(version, _)| Some(version.as_str()) == newest).map(|(_, xml)| xml.as_str().into()))
    }
}

impl AttributeProvider for External {
    fn values(&self, wanted: &MissingAttribute) -> Result<Vec<Value>, LookupError> {
        let same = *wanted.category == *self.category && *wanted.id == *self.id && wanted.data_type == self.data_type;
        if same && wanted.issuer.is_none() { Ok(vec![Value::parse(self.data_type, &self.value)?]) } else { Ok(vec![]) }
    }
}

/// The resources of `IIICSpecial.txt`, each with its parent.
struct SuiteResources;

const RESOURCES: [(&str, &str); 6] = [
    ("urn:root:child1", "urn:root"),
    ("urn:root:child2", "urn:root"),
    ("urn:root:child1:descendant1", "urn:root:child1"),
    ("urn:root:child1:descendant2", "urn:root:child1"),
    ("urn:root:child2:descendant1", "urn:root:child2"),
    ("urn:root:child2:descendant2", "urn:root:child2"),
];

impl ResourceHierarchy for SuiteResources {
    fn below(&self, resource: &Value, scope: Scope) -> Result<Vec<Value>, LookupError> {
        let Value::AnyUri(resource) = resource else { return Err("a resource that is not a URI".into()) };
        let mut found = vec![resource.to_string()];
        let mut next = 0;
        while next < found.len() {
            let parent = found[next].clone();
            found.extend(RESOURCES.iter().filter(|entry| entry.1 == parent.as_str()).map(|entry| entry.0.to_owned()));
            next += 1;
            if scope == Scope::Children {
                break;
            }
        }
        Ok(found[1..].iter().map(|id| Value::uri(id)).collect())
    }
}
