//! A policy provider that reads a folder.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use crate::error::LookupError;
use crate::load::{policy_name, version};
use crate::provide::{MOST_ASKED, MOST_BYTES, PolicyProvider, PolicyReference, ProvidedPolicy};
use crate::text::Text;
use crate::xml::{Limits, parse};

/// The folder within the folder, for what references name.
const REFERENCES: &str = "references";
/// How often the folder is read when its files change meanwhile.
const TRIES: usize = 5;

/// A [`PolicyProvider`] that reads policies from a folder.
///
/// | Files | Use |
/// |---|---|
/// | `<folder>/*.xml` | Root policies, in the order of their names |
/// | `<folder>/references/*.xml` | Policies for `PolicyIdReference` and `PolicySetIdReference` |
///
/// Each file is one `<Policy>` or `<PolicySet>`. Both parts are optional. If there
/// are several roots, set
/// [`PdpBuilder::combine_roots`](crate::PdpBuilder::combine_roots).
///
/// References resolve by the ID and version in the documents. File names don't
/// matter for them. As with
/// [`PdpBuilder::reference`](crate::PdpBuilder::reference), references don't resolve
/// to root policies.
///
/// Names that start with a dot are ignored. Everything else must be a policy,
/// because a policy with a misspelled file name would otherwise not apply. Loading
/// fails with [`LoadErrorKind::Provider`](crate::LoadErrorKind::Provider), and the
/// message has the path, for:
///
/// - A name that doesn't end in `.xml`, including other folders
/// - A file that can't be read, isn't a regular file, isn't UTF-8, or is longer
///   than [`Limits::document_bytes`]
/// - A symbolic link to a file outside the folder. Links within the folder work,
///   and the folder itself can be a link.
/// - A file that is replaced by a link, a pipe, or a device while the folder is
///   read. Loading doesn't wait for a pipe or device.
/// - Two files in `references` that have the same ID and version
/// - A file in `references` without a valid ID and version
/// - More than 10,000 files, or 256 MiB in all files together
///
/// A file in `references` that nothing refers to isn't checked any further.
///
/// Every build and every [`ReloadablePdp::reload`](crate::ReloadablePdp::reload)
/// reads the folder again. The text of the files in `references` stays in memory
/// until then.
///
/// # Updating files
///
/// A mounted Kubernetes ConfigMap works: its files are links into a folder that is
/// replaced as a whole, so a build has either all old files or all new ones. To get
/// the same with your own files, write them to a new folder, make `folder` a
/// symbolic link, and point it to the new folder.
///
/// If a file or link changes while the folder is read, it's read again, up to 5
/// times. If you change several files one after the other, reload when you're done.
/// A reload before that can load some old and some new files.
///
/// > **Warning:** Whoever can write to the folder controls access.
///
/// # Examples
///
/// ```
/// use xacml_rust::{Pdp, PolicyFolder};
///
/// # let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/policies");
/// // policies/all.xml refers to the policy in policies/references/team.xml.
/// let pdp = Pdp::builder().policy_provider(PolicyFolder::new(folder)).build()?;
/// # Ok::<(), xacml_rust::LoadError>(())
/// ```
pub struct PolicyFolder {
    folder: PathBuf,
    /// What the last call to `roots` read, for the calls to `policy` after it.
    read: Mutex<Option<References>>,
}

impl PolicyFolder {
    /// Creates a provider for a folder. The folder isn't read until the policies
    /// are built.
    pub fn new(folder: impl Into<PathBuf>) -> Self {
        PolicyFolder { folder: folder.into(), read: Mutex::new(None) }
    }

    /// Reads all files, as they are at one time. What is there is listed before and
    /// after: a folder that was replaced in between, as Kubernetes does, shows in
    /// where the links lead, and a file in its length and time.
    fn read(&self, limits: &Limits, mut midway: impl FnMut()) -> Result<Read, LookupError> {
        let mut result = Err(failure(&self.folder, "its files kept changing while they were read"));
        for _ in 0..TRIES {
            let files = match Files::list(&self.folder) {
                Ok(files) => files,
                // The folder that a link led to may just have gone.
                Err(error) => {
                    result = Err(error);
                    continue;
                }
            };
            midway();
            let read = files.read(limits);
            if Files::list(&self.folder).is_ok_and(|after| after == files) {
                return read;
            }
            result = Err(failure(&self.folder, "its files kept changing while they were read"));
        }
        result
    }
}

impl fmt::Debug for PolicyFolder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PolicyFolder").field(&self.folder).finish()
    }
}

/// The policies for references, by kind and identifier, and then by version, the
/// oldest first.
type References = HashMap<(bool, Text), BTreeMap<Vec<u64>, ProvidedPolicy>>;
/// The roots, and the policies for references.
type Read = (Vec<ProvidedPolicy>, References);

fn failure(path: &Path, what: impl fmt::Display) -> LookupError {
    LookupError::new(format!("{path:?}: {what}"))
}

/// A folder: the path that errors have, and where it is.
struct Folder {
    path: PathBuf,
    real: PathBuf,
}

#[derive(PartialEq, Eq)]
struct Policy {
    path: PathBuf,
    real: PathBuf,
    file: Regular,
}

/// Which regular file it is, and in what state.
#[derive(PartialEq, Eq)]
struct Regular {
    /// The device and the number of the file there.
    #[cfg(unix)]
    number: (u64, u64),
    length: u64,
    /// `None` where the system does not tell.
    modified: Option<SystemTime>,
}

impl Regular {
    /// `None` for whatever else is no regular file, a link too.
    fn of(data: &fs::Metadata) -> Option<Self> {
        data.is_file().then(|| Regular {
            #[cfg(unix)]
            number: (data.dev(), data.ino()),
            length: data.len(),
            modified: data.modified().ok(),
        })
    }
}

impl Folder {
    /// Follows the links of something in this folder. What they lead to must be in
    /// the whole policy folder.
    fn find(&self, name: &OsStr, whole: &Path) -> Result<Folder, LookupError> {
        let path = self.path.join(name);
        let real = fs::canonicalize(self.real.join(name)).map_err(|error| failure(&path, error))?;
        if !real.starts_with(whole) {
            return Err(failure(&path, "a link to a place outside the policy folder"));
        }
        Ok(Folder { path, real })
    }

    fn policy(self) -> Result<Policy, LookupError> {
        let Folder { path, real } = self;
        // All links were followed, so one that is there now is new.
        let data = fs::symlink_metadata(&real).map_err(|error| failure(&path, error))?;
        let file = Regular::of(&data).ok_or_else(|| failure(&path, "not a regular file"))?;
        Ok(Policy { path, real, file })
    }
}

impl Policy {
    /// Reads the file that was listed, and no more of it than one byte over the
    /// limit. Whatever is in its place by now is not read, and not waited for: a
    /// pipe has no end until its writer comes, and a device may never have one.
    fn read(&self, most: usize) -> Result<String, LookupError> {
        let fail = |error| failure(&self.path, error);
        let mut options = File::options();
        options.read(true);
        #[cfg(unix)]
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = options.open(&self.real).map_err(fail)?;
        if Regular::of(&file.metadata().map_err(fail)?).as_ref() != Some(&self.file) {
            return Err(failure(&self.path, "another file took its place while the folder was read"));
        }
        let mut bytes = Vec::new();
        file.take((most as u64).saturating_add(1)).read_to_end(&mut bytes).map_err(fail)?;
        if bytes.len() > most {
            return Err(failure(&self.path, format_args!("over the limit of {most} bytes")));
        }
        String::from_utf8(bytes).map_err(|_| failure(&self.path, "not UTF-8"))
    }

    fn provide(&self, xml: String) -> ProvidedPolicy {
        ProvidedPolicy::new(xml).with_source(self.path.display().to_string())
    }
}

/// What is in the policy folder, each part by name.
#[derive(Default, PartialEq, Eq)]
struct Files {
    roots: Vec<Policy>,
    references: Vec<Policy>,
}

impl Files {
    fn list(folder: &Path) -> Result<Self, LookupError> {
        let whole = fs::canonicalize(folder).map_err(|error| failure(folder, error))?;
        // All goes by where the folder is now, so that a link to it may change.
        let folder = Folder { path: folder.to_owned(), real: whole.clone() };
        let mut files = Files::default();
        let mut inner = None;
        files.roots = policies_in(&folder, &whole, MOST_ASKED, Some(&mut inner))?;
        if let Some(inner) = inner {
            files.references = policies_in(&inner, &whole, MOST_ASKED - files.roots.len(), None)?;
        }
        Ok(files)
    }

    fn read(&self, limits: &Limits) -> Result<Read, LookupError> {
        let mut left = MOST_BYTES;
        let mut read = |file: &Policy| {
            let text = file.read(limits.document_bytes)?;
            let after = left.checked_sub(text.len());
            left =
                after.ok_or_else(|| failure(&file.path, format_args!("more than {MOST_BYTES} bytes in all files")))?;
            Ok::<_, LookupError>(text)
        };
        let roots = self.roots.iter().map(|file| Ok(file.provide(read(file)?))).collect::<Result<_, LookupError>>()?;
        let mut references: References = HashMap::new();
        // For the message when a version is there twice.
        let mut paths: HashMap<_, &Path> = HashMap::new();
        for file in &self.references {
            let text = read(file)?;
            let named = parse(&text, limits).and_then(|document| {
                let root = document.root_element();
                Ok((policy_name(root)?, version(root)?))
            });
            let (name, version) = named.map_err(|error| failure(&file.path, error))?;
            let id = (name.is_set, name.id);
            if let Some(other) = paths.insert((id.clone(), version.clone()), &file.path) {
                return Err(failure(&file.path, format_args!("the same ID and version as {other:?}")));
            }
            references.entry(id).or_default().insert(version, file.provide(text));
        }
        Ok((roots, references))
    }
}

/// The policies of one folder, at most so many. `references` is for the folder
/// of that name, where there may be one.
fn policies_in(
    folder: &Folder,
    whole: &Path,
    most: usize,
    mut references: Option<&mut Option<Folder>>,
) -> Result<Vec<Policy>, LookupError> {
    let mut files = Vec::new();
    let fail = |error| failure(&folder.path, error);
    for entry in fs::read_dir(&folder.real).map_err(fail)? {
        let name = entry.map_err(fail)?.file_name();
        if name.as_encoded_bytes().starts_with(b".") {
            continue;
        }
        if name == REFERENCES
            && let Some(references) = &mut references
        {
            **references = Some(folder.find(&name, whole)?);
            continue;
        }
        if !name.as_encoded_bytes().ends_with(b".xml") {
            let folders = if references.is_some() { " and the folder `references`" } else { "" };
            return Err(failure(&folder.path.join(name), format_args!("only .xml files{folders} can be here")));
        }
        if files.len() == most {
            return Err(failure(&folder.path, format_args!("more than {MOST_ASKED} files")));
        }
        files.push(folder.find(&name, whole)?.policy()?);
    }
    files.sort_by(|one: &Policy, other| one.path.cmp(&other.path));
    Ok(files)
}

impl PolicyProvider for PolicyFolder {
    fn roots(&self, limits: &Limits) -> Result<Vec<ProvidedPolicy>, LookupError> {
        let (roots, references) = self.read(limits, || ())?;
        *self.read.lock().unwrap_or_else(PoisonError::into_inner) = Some(references);
        Ok(roots)
    }

    fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
        let accepted = wanted.accepted()?;
        let read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        // Only a provider around this one can leave it out, and what an earlier
        // build has read may no longer be there.
        let references = read.as_ref().ok_or("PolicyFolder::roots must be called first in each build")?;
        let versions = references.get(&(wanted.is_set, wanted.id.clone()));
        let mut newest_first = versions.into_iter().flatten().rev();
        Ok(newest_first.find(|(version, _)| accepted.fits(version)).map(|(_, policy)| policy.clone()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    /// Puts a version in place as Kubernetes does with a ConfigMap: a new folder,
    /// a link to it that takes the place of the old one, and then the old folder
    /// goes.
    fn publish(folder: &Path, version: usize) {
        let new = folder.join(format!("..{version}"));
        fs::create_dir_all(&new).unwrap();
        for name in ["a", "b"] {
            let xml = format!(r#"<Policy PolicyId="{name}" Version="{version}"/>"#);
            fs::write(new.join(format!("{name}.xml")), xml).unwrap();
        }
        symlink(format!("..{version}"), folder.join("..data_tmp")).unwrap();
        fs::rename(folder.join("..data_tmp"), folder.join("..data")).unwrap();
        let _ = fs::remove_dir_all(folder.join(format!("..{}", version - 1)));
    }

    /// Whenever the files change, those that are read are of one version.
    #[test]
    fn a_volume_that_changes_midway_is_read_again() {
        let folder = std::env::temp_dir().join(format!("xacml-rust-volume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir(&folder).unwrap();
        publish(&folder, 1);
        for name in ["a.xml", "b.xml"] {
            symlink(format!("..data/{name}"), folder.join(name)).unwrap();
        }
        let policies = PolicyFolder::new(&folder);
        let limits = Limits::policies();
        let mut version = 1;
        for changes in 0..=TRIES {
            let mut left = changes;
            let read = policies.read(&limits, || {
                if left > 0 {
                    (left, version) = (left - 1, version + 1);
                    publish(&folder, version);
                }
            });
            let has = |xml: &str| xml.contains(&format!(r#"Version="{version}""#));
            match read {
                Ok((roots, _)) if changes < TRIES => {
                    let texts: Vec<_> = roots.iter().map(ProvidedPolicy::xml).collect();
                    assert!(texts.len() == 2 && texts.into_iter().all(has), "{roots:?}");
                }
                Err(error) if changes == TRIES => assert!(error.to_string().contains("kept changing"), "{error}"),
                other => panic!("after {changes} changes: {:?}", other.map(|(roots, _)| roots)),
            }
        }
        // A file that is written in place shows in its length or time.
        let mut times = 0;
        let read = policies.read(&limits, || {
            times += 1;
            if times == 1 {
                fs::write(folder.join("a.xml"), "changed").unwrap();
            }
        });
        assert_eq!((read.unwrap().0[0].xml(), times), ("changed", 2));
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Runs this on a thread of its own, for it may wait for ever.
    fn in_time<T: Send + 'static>(what: impl FnOnce() -> T + Send + 'static) -> T {
        let (give, take) = std::sync::mpsc::channel();
        std::thread::spawn(move || give.send(what()));
        take.recv_timeout(std::time::Duration::from_secs(60)).expect("it does not wait")
    }

    /// What takes the place of a file, and how it is put there.
    type Place<'a> = (&'a str, Box<dyn Fn() + 'a>);

    /// Whatever takes the place of a file after it was listed is not read,
    /// though the file is back before anyone looks again.
    #[test]
    fn what_takes_the_place_of_a_file_is_not_read() {
        let base = std::env::temp_dir().join(format!("xacml-rust-place-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let folder = base.join("policies");
        fs::create_dir_all(folder.join("references")).unwrap();
        let pipe = |path: &Path| assert!(std::process::Command::new("mkfifo").arg(path).status().unwrap().success());
        let xml = |id: &str| format!(r#"<Policy xmlns="{}" PolicyId="{id}" Version="1.0"/>"#, crate::xml::XACML);
        fs::write(base.join("outside.xml"), xml("o")).unwrap();
        fs::write(folder.join(".inside"), xml("i")).unwrap();
        pipe(&base.join("pipe"));
        for name in ["a.xml", "references/a.xml"] {
            let file = folder.join(name);
            let place: [Place<'_>; 8] = [
                ("a link outside", Box::new(|| symlink(base.join("outside.xml"), &file).unwrap())),
                ("a link inside", Box::new(|| symlink(folder.join(".inside"), &file).unwrap())),
                ("a link to a pipe", Box::new(|| symlink(base.join("pipe"), &file).unwrap())),
                ("a link to a device", Box::new(|| symlink("/dev/zero", &file).unwrap())),
                ("a link to itself", Box::new(|| symlink(&file, &file).unwrap())),
                ("another file", Box::new(|| fs::hard_link(folder.join(".inside"), &file).unwrap())),
                ("a pipe", Box::new(|| pipe(&file))),
                ("a folder", Box::new(|| fs::create_dir(&file).unwrap())),
            ];
            for (what, put) in &place {
                fs::write(&file, xml("a")).unwrap();
                let time = fs::metadata(&file).unwrap().modified().unwrap();
                // Of one length and time, so that only the file itself differs.
                File::options().write(true).open(folder.join(".inside")).unwrap().set_modified(time).unwrap();
                let files = Files::list(&folder).unwrap();
                fs::rename(&file, folder.join(".kept")).unwrap();
                put();
                let error = in_time(move || files.read(&Limits::policies()).map(drop)).expect_err(what).to_string();
                let is_told = ["took its place", "symbolic links"].iter().any(|part| error.contains(part));
                assert!(error.contains("a.xml") && is_told, "{what}: {error}");
                // To load what is there now ends too.
                let policies = PolicyFolder::new(&folder);
                let read = in_time(move || policies.read(&Limits::policies(), || ()).map(drop));
                assert_eq!(read.is_ok(), matches!(*what, "a link inside" | "another file"), "{what}: {read:?}");
                if file.is_dir() {
                    fs::remove_dir(&file).unwrap();
                }
                fs::rename(folder.join(".kept"), &file).unwrap();
                Files::list(&folder).unwrap().read(&Limits::policies()).expect(what);
            }
            fs::remove_file(&file).unwrap();
        }
        fs::remove_dir_all(&base).unwrap();
    }
}
