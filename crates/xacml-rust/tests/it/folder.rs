//! Tests policies that are loaded from the files of a folder.

use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::thread;

use xacml_rust::{
    BrokenReferences, Combining, Decision, Limits, LoadError, LoadErrorKind, LookupError, Pdp, PdpBuilder,
    PolicyDocument, PolicyFolder, PolicyProvider, PolicyReference, ProvidedPolicy, ReloadablePdp, Request,
};

use crate::support::{policy, rule, set, string};

/// Creates a new policy folder, with an empty folder `references` in it.
fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("folders").join(name);
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(folder.join("references")).expect("a folder");
    folder
}

fn write(folder: &Path, name: &str, text: impl AsRef<[u8]>) {
    fs::write(folder.join(name), text).expect("a file");
}

fn from(folder: &Path) -> PdpBuilder {
    Pdp::builder().policy_provider(PolicyFolder::new(folder)).combine_roots(Combining::FirstApplicable)
}

fn decision(builder: PdpBuilder) -> Decision {
    let pdp = builder.build().unwrap_or_else(|error| panic!("{error}"));
    pdp.decide(&Request::new()).unwrap().decision
}

fn fault(builder: PdpBuilder) -> LoadError {
    builder.build().err().expect("a load error")
}

/// Asserts that the build fails with an error that names this file, even if broken
/// references are allowed.
fn refuses(folder: &Path, name: &str, what: &str) {
    for broken in [BrokenReferences::Refuse, BrokenReferences::Indeterminate] {
        let error = fault(from(folder).broken_references(broken));
        assert_eq!(error.kind, LoadErrorKind::Provider, "{error}");
        let path = format!("{:?}", folder.join(name));
        assert!(error.message.contains(&path) && error.message.contains(what), "{error}");
    }
}

fn with_effect(id: &str, effect: &str) -> String {
    policy(id, "deny-overrides", &rule(effect, ""))
}

fn refers(to: &str) -> String {
    set("s", "deny-overrides", &format!("<PolicyIdReference>{to}</PolicyIdReference>"))
}

#[test]
fn roots_go_by_the_order_of_names_and_references_by_identifier() {
    let folder = folder("order");
    write(&folder, "10.xml", with_effect("a", "Deny"));
    write(&folder, "9.xml", with_effect("a", "Permit"));
    assert_eq!(decision(from(&folder)), Decision::Deny);
    write(&folder, "00.xml", refers("p"));
    write(&folder, "references/z.xml", with_effect("p", "Permit"));
    write(&folder, "references/p.xml", with_effect("other", "Deny"));
    write(&folder, "references/set.xml", set("p", "deny-overrides", ""));
    assert_eq!(decision(from(&folder)), Decision::Permit);
    write(&folder, "references/new.xml", with_effect("p", "Deny").replace("1.0", "1.10"));
    write(&folder, "references/old.xml", with_effect("p", "Permit").replace("1.0", "1.9"));
    assert_eq!(decision(from(&folder)), Decision::Deny);
    // A reference never leads to a root policy.
    write(&folder, "00.xml", refers("a"));
    assert_eq!(fault(from(&folder)).kind, LoadErrorKind::Reference);
    // The root can come from elsewhere, and the folder doesn't need a `references`
    // folder.
    for name in ["00.xml", "9.xml", "10.xml"] {
        fs::remove_file(folder.join(name)).unwrap();
    }
    assert_eq!(decision(from(&folder).root(refers("p"))), Decision::Deny);
    fs::remove_dir_all(folder.join("references")).unwrap();
    assert_eq!(decision(from(&folder).root(with_effect("a", "Permit"))), Decision::Permit);
}

#[test]
fn every_name_counts_but_hidden_ones() {
    let folder = folder("names");
    write(&folder, "root.xml", refers("p"));
    write(&folder, "references/p.xml", with_effect("p", "Permit"));
    for hidden in [".gitkeep", ".root.xml.swp", "references/.p.xml"] {
        write(&folder, hidden, "<");
    }
    assert_eq!(decision(from(&folder)), Decision::Permit);
    for name in ["deny.xm", "deny.XML", "deny", "deny.xml~", "references/deny.xml.bak", "references/README.md"] {
        write(&folder, name, with_effect("d", "Deny"));
        refuses(&folder, name, "only .xml files");
        fs::remove_file(folder.join(name)).unwrap();
    }
    for name in ["more", "references/references"] {
        fs::create_dir(folder.join(name)).unwrap();
        refuses(&folder, name, "only .xml files");
        fs::remove_dir(folder.join(name)).unwrap();
    }
    fs::create_dir(folder.join("references/d.xml")).unwrap();
    refuses(&folder, "references/d.xml", "not a regular file");
    fs::remove_dir_all(&folder).unwrap();
    let error = fault(from(&folder));
    assert_eq!(error.kind, LoadErrorKind::Provider);
    assert!(error.message.contains(&format!("{folder:?}: No such file")), "{error}");
}

/// Publishes a version as Kubernetes does for a ConfigMap: creates a new folder,
/// replaces the link to the old folder with a link to the new one, and then deletes
/// the old folder.
fn publish(volume: &Path, version: u64, effect: &str) {
    let new = volume.join(format!("..2026_{version}"));
    fs::create_dir_all(new.join("references")).unwrap();
    let numbered = |xml: String| xml.replace("1.0", &version.to_string());
    write(
        &new,
        "root.xml",
        numbered(refers("p").replace("</PolicySet>", "<PolicyIdReference>q</PolicyIdReference></PolicySet>")),
    );
    write(&new, "references/p.xml", numbered(with_effect("p", effect)));
    write(&new, "references/q.xml", numbered(with_effect("q", effect)));
    symlink(format!("..2026_{version}"), volume.join("..data_tmp")).unwrap();
    fs::rename(volume.join("..data_tmp"), volume.join("..data")).unwrap();
    let _ = fs::remove_dir_all(volume.join(format!("..2026_{}", version - 1)));
}

fn volume(name: &str) -> PathBuf {
    let volume = folder(name);
    fs::remove_dir_all(volume.join("references")).unwrap();
    publish(&volume, 1, "Permit");
    symlink("..data/root.xml", volume.join("root.xml")).unwrap();
    symlink("..data/references", volume.join("references")).unwrap();
    volume
}

#[test]
fn a_mounted_config_map_is_read_once_and_reloaded() {
    let volume = volume("volume");
    let pdp = ReloadablePdp::new(Pdp::builder().policy_provider(PolicyFolder::new(&volume))).unwrap();
    let decide = || pdp.current().decide(&Request::new()).unwrap().decision;
    assert_eq!(decide(), Decision::Permit, "with one root, and not three");
    publish(&volume, 2, "Deny");
    assert_eq!(decide(), Decision::Permit);
    pdp.reload().unwrap();
    assert_eq!(decide(), Decision::Deny);
    // The folder itself can also be a link.
    let link = folder("to-volume").join("link");
    symlink(&volume, &link).unwrap();
    assert_eq!(decision(from(&link)), Decision::Deny);
}

/// All policies of a load have the same version, even if the volume changes during
/// the load.
#[test]
fn a_config_map_may_change_during_a_load() {
    let volume = volume("changing");
    let (loads, done) = (AtomicU64::new(0), AtomicBool::new(false));
    thread::scope(|scope| {
        scope.spawn(|| {
            let mut version = 1;
            while !done.load(SeqCst) {
                version += 1;
                publish(&volume, version, "Permit");
                // The volume changes far more often than in Kubernetes. At every
                // third version, the thread waits for a load to end, so that some
                // loads succeed.
                let before = loads.load(SeqCst);
                while loads.load(SeqCst) == before && version % 3 == 0 && !done.load(SeqCst) {
                    thread::yield_now();
                }
            }
        });
        let mut loaded = 0;
        while loaded < 200 {
            match from(&volume).build() {
                Ok(pdp) => {
                    let mut request = Request::new();
                    request.return_policy_ids = true;
                    let names = pdp.decide(&request).unwrap().policies;
                    assert_eq!(names.len(), 3);
                    assert!(names.iter().all(|name| name.version == names[0].version), "{names:?}");
                    loaded += 1;
                }
                Err(error) => {
                    let changed = ["kept changing", "No such file"].iter().any(|text| error.message.contains(text));
                    assert!(changed, "{error}");
                }
            }
            loads.fetch_add(1, SeqCst);
        }
        done.store(true, SeqCst);
    });
}

#[test]
fn links_stay_within_the_folder() {
    let outside = folder("outside");
    write(&outside, "p.xml", with_effect("p", "Permit"));
    let folder = folder("links");
    write(&folder, "root.xml", refers("p"));
    write(&folder, "references/p.xml", with_effect("p", "Permit"));
    for (name, to) in [
        ("other.xml", outside.join("p.xml")),
        ("references/other.xml", outside.join("p.xml")),
        ("references/other.xml", "../../outside/p.xml".into()),
        // The name of this folder starts with the name of the policy folder.
        ("references/other.xml", "../../links-beside/p.xml".into()),
    ] {
        fs::create_dir_all(folder.with_file_name("links-beside")).unwrap();
        write(&folder.with_file_name("links-beside"), "p.xml", with_effect("q", "Permit"));
        symlink(&to, folder.join(name)).unwrap();
        refuses(&folder, name, "outside the policy folder");
        fs::remove_file(folder.join(name)).unwrap();
    }
    for (name, to) in [("references/a.xml", "nowhere.xml"), ("references/a.xml", "a.xml")] {
        symlink(to, folder.join(name)).unwrap();
        refuses(&folder, name, "");
        fs::remove_file(folder.join(name)).unwrap();
    }
    fs::remove_dir_all(folder.join("references")).unwrap();
    symlink(outside.join("references"), folder.join("references")).unwrap();
    refuses(&folder, "references", "outside the policy folder");
}

/// Another process can repeatedly replace a file with a link to a file outside the
/// folder, or with a pipe, and then put the file back.
#[test]
fn a_file_may_be_exchanged_during_a_load() {
    let outside = folder("exchanged-outside");
    write(&outside, "a.xml", with_effect("a", "Permit"));
    let folder = folder("exchanged");
    write(&folder, "a.xml", with_effect("a", "Deny"));
    let pdp = ReloadablePdp::new(from(&folder)).unwrap();
    let done = AtomicBool::new(false);
    thread::scope(|scope| {
        scope.spawn(|| {
            let (file, kept, new) = (folder.join("a.xml"), folder.join(".kept"), folder.join(".new"));
            for turn in 0.. {
                if done.load(SeqCst) {
                    break;
                }
                fs::rename(&file, &kept).unwrap();
                if turn % 50 == 0 {
                    assert!(Command::new("mkfifo").arg(&new).status().unwrap().success());
                    fs::rename(&new, &file).unwrap();
                } else {
                    symlink(outside.join("a.xml"), &file).unwrap();
                }
                fs::rename(&kept, &file).unwrap();
            }
        });
        let start = std::time::Instant::now();
        let mut loaded = 0;
        while start.elapsed().as_secs() < 2 || loaded == 0 {
            loaded += usize::from(pdp.reload().is_ok());
            let decision = pdp.current().decide(&Request::new()).unwrap().decision;
            if decision != Decision::Deny {
                done.store(true, SeqCst);
            }
            assert_eq!(decision, Decision::Deny, "after {loaded} loads");
        }
        done.store(true, SeqCst);
    });
    // If a pipe stays in place, each reload fails and doesn't wait for a writer.
    fs::remove_file(folder.join("a.xml")).unwrap();
    assert!(Command::new("mkfifo").arg(folder.join("a.xml")).status().unwrap().success());
    for _ in 0..3 {
        assert!(pdp.reload().unwrap_err().message.contains("not a regular file"));
    }
    fs::remove_file(folder.join("a.xml")).unwrap();
    write(&folder, "a.xml", with_effect("a", "Permit"));
    pdp.reload().unwrap();
    assert_eq!(pdp.current().decide(&Request::new()).unwrap().decision, Decision::Permit);
}

#[test]
fn a_file_that_cannot_be_used_is_an_error() {
    let folder = folder("faults");
    write(&folder, "root.xml", refers("p"));
    write(&folder, "references/p.xml", with_effect("p", "Permit"));
    let name = "references/q.xml";
    let clean = || {
        let _ = fs::remove_file(folder.join(name));
    };
    for (text, what) in [
        (&b""[..], "Xml error"),
        (b"<Policy", "Xml error"),
        (b"<Policy/>", "in no namespace"),
        (b"\xff\xfe<\0", "not UTF-8"),
        (with_effect("p", "Deny").as_bytes(), "the same ID and version as"),
        (with_effect("p", "Deny").replace("1.0", "01.0").as_bytes(), "the same ID and version as"),
        (with_effect("q", "Deny").replace("1.0", "x").as_bytes(), "the version \"x\""),
    ] {
        write(&folder, name, text);
        refuses(&folder, name, what);
        clean();
    }
    write(&folder, name, with_effect("q", "Deny"));
    fs::set_permissions(folder.join(name), fs::Permissions::from_mode(0o000)).unwrap();
    // The user root can read the file despite its permissions. The check is then
    // skipped.
    if File::open(folder.join(name)).is_err() {
        refuses(&folder, name, "Permission denied");
    }
    clean();
    // Opening the pipe would wait for a writer.
    assert!(Command::new("mkfifo").arg(folder.join(name)).status().unwrap().success());
    refuses(&folder, name, "not a regular file");
    clean();
    // Every file must be valid XML with an ID and a version, as above. Any other
    // error in a policy is only reported if something refers to the policy, and
    // names its file.
    let faulty = |id: &str| policy(id, "deny-overrides", &format!("\n{}", rule("Permit", &string("x"))));
    write(&folder, name, faulty("q"));
    assert_eq!(decision(from(&folder)), Decision::Permit);
    write(&folder, "root.xml", refers("q"));
    let error = fault(from(&folder));
    let path = folder.join(name).display().to_string();
    assert_eq!((error.kind, error.line), (LoadErrorKind::Type, Some(4)));
    assert_eq!(error.document, Some(PolicyDocument::Provided(path.into())));
    write(&folder, "root.xml", faulty("root"));
    let path = folder.join("root.xml").display().to_string();
    assert_eq!(fault(from(&folder)).document, Some(PolicyDocument::Provided(path.into())));
}

#[test]
fn a_file_over_the_limit_is_not_read_whole() {
    let folder = folder("long");
    write(&folder, "root.xml", with_effect("a", "Permit"));
    let length = fs::metadata(folder.join("root.xml")).unwrap().len();
    let limited = |bytes: u64| {
        let mut limits = Limits::policies();
        limits.document_bytes = usize::try_from(bytes).unwrap();
        from(&folder).limits(limits)
    };
    assert_eq!(decision(limited(length)), Decision::Permit);
    let error = fault(limited(length - 1));
    assert!(error.message.contains(&format!("root.xml\": over the limit of {} bytes", length - 1)), "{error}");
    // The file has 1 TiB of zeros that take no space on the disk.
    for name in ["huge.xml", "references/huge.xml"] {
        File::create(folder.join(name)).unwrap().set_len(1 << 40).unwrap();
        refuses(&folder, name, "over the limit of 16777216 bytes");
        fs::remove_file(folder.join(name)).unwrap();
    }
}

/// The ID of a reference is only looked up. It never becomes part of a path.
#[test]
fn an_identifier_is_no_path() {
    let folder = folder("identifiers");
    write(&folder, "secret.xml", with_effect("secret", "Permit"));
    write(&folder, "references/p.xml", with_effect("p", "Permit"));
    let absolute = folder.join("secret.xml").display().to_string();
    for id in ["../secret.xml", "../secret", "p.xml", "./p.xml", "references/p.xml", &absolute] {
        let error = fault(from(&folder).root(refers(id)));
        assert_eq!(error.kind, LoadErrorKind::Reference, "{error}");
        assert!(error.message.contains("no policy fits"), "{error}");
    }
    write(&folder, "references/up.xml", with_effect("../p", "Permit"));
    assert_eq!(decision(from(&folder).root(refers("../p"))), Decision::Permit);
}

#[test]
fn a_folder_has_a_limit_of_files() {
    let folder = folder("many");
    let link = |at: usize| folder.join(format!("references/{at}.xml"));
    write(&folder, "root.xml", with_effect("a", "Permit"));
    write(&folder, "references/p.xml", with_effect("p", "Permit"));
    for at in 0..10_000 {
        symlink("p.xml", link(at)).unwrap();
    }
    refuses(&folder, "references", "more than 10000 files");
    fs::remove_dir_all(&folder).unwrap();
}

/// If another provider wraps the folder and doesn't forward `roots`, the folder has
/// read no policies. It returns an error, and doesn't report the policy as missing.
#[test]
fn a_folder_is_not_asked_before_it_is_read() {
    struct Around(PolicyFolder);
    impl PolicyProvider for Around {
        fn policy(&self, wanted: &PolicyReference) -> Result<Option<ProvidedPolicy>, LookupError> {
            self.0.policy(wanted)
        }
    }
    let folder = folder("around");
    write(&folder, "references/p.xml", with_effect("p", "Permit"));
    let error = fault(Pdp::builder().root(refers("p")).policy_provider(Around(PolicyFolder::new(folder))));
    assert!(error.message.contains("PolicyFolder::roots must be called first"), "{error}");
}
