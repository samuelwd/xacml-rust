//! Provides the policies: from a folder, and from files that the settings name.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use aws_lc_rs::digest::{Context, SHA256, SHA256_OUTPUT_LEN, digest};
use roxmltree::{Document, ParsingOptions};
use xacml_rust::{Limits, LookupError, PolicyFolder, PolicyProvider, PolicyReference, ProvidedPolicy};

use crate::config::Config;
use crate::files;

/// The namespace of XACML 3.0 (core spec, section 5).
const XACML: &str = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";

/// What the last load read.
#[derive(Default)]
pub(crate) struct Taken {
    /// A hash of each root, in the order in which they're combined.
    pub roots: Vec<[u8; SHA256_OUTPUT_LEN]>,
    /// A hash of each policy that others refer to.
    pub references: Vec<[u8; SHA256_OUTPUT_LEN]>,
    /// The ID of the root, if there is only one and the settings name no combining algorithm.
    pub root: Option<String>,
}

impl Taken {
    /// Returns a name for the whole set of policies. It's the same on every server with the same
    /// root policies in the same order and the same references. The paths of the files matter only
    /// because they determine the order of the roots.
    pub fn revision(&self) -> String {
        let mut references = self.references.clone();
        // A reference counts once, regardless of how many policies refer to it and in which
        // order.
        references.sort_unstable();
        references.dedup();
        let mut hash = Context::new(&SHA256);
        for (kind, all) in [(b"root", &self.roots), (b"refs", &references)] {
            for one in all {
                hash.update(kind);
                hash.update(one);
            }
        }
        hash.finish().as_ref().iter().fold("sha256:".into(), |text, byte| text + &format!("{byte:02x}"))
    }
}

fn hash(policy: &ProvidedPolicy) -> [u8; SHA256_OUTPUT_LEN] {
    let mut hash = [0; SHA256_OUTPUT_LEN];
    hash.copy_from_slice(digest(&SHA256, policy.xml().as_bytes()).as_ref());
    hash
}

/// The policies that the settings name. Each load reads them again.
pub(crate) struct Policies {
    folder: Option<PolicyFolder>,
    roots: Vec<PathBuf>,
    references: Vec<PathBuf>,
    /// The content of the files in `references`. `roots` reads them, and `policy` uses them.
    read: Mutex<Vec<Reference>>,
    combines: bool,
    taken: Arc<Mutex<Taken>>,
}

struct Reference {
    is_set: bool,
    id: String,
    version: String,
    policy: ProvidedPolicy,
}

impl Policies {
    pub fn new(config: &Config, taken: Arc<Mutex<Taken>>) -> Self {
        Policies {
            folder: config.folder.as_ref().map(PolicyFolder::new),
            roots: config.roots.clone(),
            references: config.references.clone(),
            read: Mutex::default(),
            combines: config.combine.is_some(),
            taken,
        }
    }
}

fn read(path: &Path, limits: &Limits) -> Result<(String, String), LookupError> {
    let text = files::read(path, limits.document_bytes).map_err(|failure| LookupError::new(failure.to_string()))?;
    Ok((text, path.display().to_string()))
}

/// Returns whether a document is a `<PolicySet>` and not a `<Policy>`, its ID, and its version.
/// `None` if one of these is missing.
#[expect(clippy::disallowed_methods, reason = "each names the namespace, or that there's none")]
fn name(document: &Document<'_>) -> Option<(bool, String, String)> {
    let root = document.root_element();
    let is_set = root.has_tag_name((XACML, "PolicySet"));
    if !is_set && !root.has_tag_name((XACML, "Policy")) {
        return None;
    }
    let attribute = |name: &str| {
        let own = root.attributes().find(|one| one.namespace().is_none() && one.name() == name);
        own.map(|one| one.value().to_owned())
    };
    Some((is_set, attribute(if is_set { "PolicySetId" } else { "PolicyId" })?, attribute("Version")?))
}

/// Like [`name`], for a text. The library checks the rest of the document when it's used.
fn name_of(text: &str, limits: &Limits) -> Option<(bool, String, String)> {
    let options = ParsingOptions { nodes_limit: limits.nodes, ..ParsingOptions::default() };
    Document::parse_with_options(text, options).ok().and_then(|document| name(&document))
}

impl Reference {
    fn read(path: &Path, limits: &Limits) -> Result<Self, LookupError> {
        let (text, source) = read(path, limits)?;
        let (is_set, id, version) = name_of(&text, limits)
            .ok_or_else(|| LookupError::new(format!("{path:?}: not a policy with an ID and a version")))?;
        Ok(Reference { is_set, id, version, policy: ProvidedPolicy::new(text).with_source(source) })
    }
}

impl PolicyProvider for Policies {
    /// Returns the named files, followed by those of the folder.
    fn roots(&self, limits: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        let mut roots = Vec::new();
        for path in &self.roots {
            let (text, source) = read(path, limits)?;
            roots.push(ProvidedPolicy::new(text).with_source(source));
        }
        let references: Result<_, _> = self.references.iter().map(|path| Reference::read(path, limits)).collect();
        *self.read.lock().unwrap_or_else(PoisonError::into_inner) = references?;
        if let Some(folder) = &self.folder {
            roots.extend(folder.roots(limits)?);
        }
        let root = match &roots[..] {
            [one] if !self.combines => name_of(one.xml(), limits).map(|(_, id, _)| id),
            _ => None,
        };
        *self.taken.lock().unwrap_or_else(PoisonError::into_inner) =
            Taken { roots: roots.iter().map(hash).collect(), references: Vec::new(), root };
        Ok(roots)
    }

    /// Returns the newest matching named policy, then tries the folder if none matches.
    /// Returns `Ok(None)` if neither source has a match.
    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        let named = {
            let read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
            let fits = |one: &&Reference| one.is_set == wanted.is_set && *one.id == *wanted.id;
            let newest = wanted.newest(read.iter().filter(fits).map(|one| one.version.as_str()))?;
            newest
                .and_then(|version| read.iter().filter(fits).find(|one| one.version == version))
                .map(|one| &one.policy)
                .cloned()
        };
        let policy = match (named, &self.folder) {
            (None, Some(folder)) => folder.policy(wanted)?,
            (named, _) => named,
        };
        self.taken.lock().unwrap_or_else(PoisonError::into_inner).references.extend(policy.iter().map(hash));
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revision_is_the_same_however_often_and_in_whatever_order_policies_are_referred_to() {
        let of = |roots: &[u8], references: &[u8]| {
            let hashes = |all: &[u8]| all.iter().map(|one| [*one; SHA256_OUTPUT_LEN]).collect();
            Taken { roots: hashes(roots), references: hashes(references), root: None }.revision()
        };
        assert_eq!(of(&[1], &[2, 3]), of(&[1], &[3, 2, 3]));
        // The order of the roots can change the decision, and a policy counts differently as a
        // root and as a reference.
        assert_ne!(of(&[1, 2], &[]), of(&[2, 1], &[]));
        assert_ne!(of(&[1, 2], &[]), of(&[1], &[2]));
    }
}
