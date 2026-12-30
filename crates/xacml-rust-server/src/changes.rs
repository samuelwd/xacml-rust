//! Detects changed files by checking them at intervals. This also works for network
//! folders and for the links in a Kubernetes volume.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::time::{sleep, timeout};

use crate::config::Config;
use crate::events::Event;
use crate::load::{Failure, FailureKind, Part};
use crate::loads::{LONGEST, Loads};
use crate::server::Server;

/// The canonical path, file length, and modification time if available. `None` means
/// the path couldn't be resolved or its metadata couldn't be read. For folders, keep
/// only the path because unrelated files can change the folder's modification time.
type Stamp = Option<(PathBuf, Option<(u64, Option<SystemTime>)>)>;

/// The state of all files of a part at one time.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Seen(Vec<(PathBuf, Stamp)>);

impl Seen {
    pub fn now(config: &Config, part: Part) -> Self {
        let tls = config.tls.iter();
        let paths = match part {
            Part::Tokens => config.tokens.iter().cloned().collect(),
            Part::ServerCertificate => tls.flat_map(|tls| [&tls.certificate, &tls.key]).cloned().collect(),
            Part::ClientCa => tls.flat_map(|tls| &tls.client_ca).cloned().collect(),
            Part::Policies => Self::policies(config),
        };
        Seen(paths.into_iter().map(|path| (path.clone(), stamp(&path))).collect())
    }

    fn policies(config: &Config) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(folder) = &config.folder {
            paths.push(folder.clone());
            for folder in [folder.clone(), folder.join("references")] {
                let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
                let named = entries.filter(|entry| !entry.file_name().as_encoded_bytes().starts_with(b"."));
                paths.extend(named.map(|entry| entry.path()));
            }
            paths.sort();
        }
        paths.extend(config.roots.iter().chain(&config.references).cloned());
        paths
    }
}

fn stamp(path: &Path) -> Stamp {
    // Kubernetes replaces a volume as a whole: a link then leads to another place.
    let real = path.canonicalize().ok()?;
    let data = real.metadata().ok()?;
    let of_file = (!data.is_dir()).then(|| (data.len(), data.modified().ok()));
    Some((real, of_file))
}

/// After this many checks in a row that each found a new change, the files are loaded as
/// they are. Otherwise, someone who keeps changing a file could prevent a new `Deny`
/// from taking effect.
const MOST_RESTLESS: u32 = 5;
/// The maximum delay before a failed load is tried again, in checks that find no change.
const LONGEST_WAIT: u32 = 60;

/// The reason for a load.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    Changed,
    /// The files changed, and changed again at each check.
    Restless,
    /// The last load failed. The cause may be gone.
    Failed,
}

/// Decides after each check whether to load.
struct Watch<S> {
    /// The state of the files at the last load, and at the last check.
    loaded: S,
    last: S,
    /// The number of checks in a row that found a state other than `loaded`.
    changed: u32,
    /// `waited` counts checks matching `loaded` since the last load attempt. `wait`
    /// is the number of such checks required before retrying a failed load.
    waited: u32,
    wait: u32,
}

impl<S: Clone + PartialEq> Watch<S> {
    fn new(loaded: S) -> Self {
        Watch { last: loaded.clone(), loaded, changed: 0, waited: 0, wait: 1 }
    }

    /// Takes the state of the files from a new check, and returns the reason if the files must be
    /// loaded now. A change is loaded when two checks in a row find the same state, so that files
    /// that are still being written aren't loaded. After `MOST_RESTLESS` checks in a row that find
    /// a change, the files are loaded even if they keep changing.
    fn look(&mut self, now: S, has_failed: bool) -> Option<Reason> {
        let reason = if now != self.loaded {
            self.changed += 1;
            match now == self.last {
                true => Some(Reason::Changed),
                false if self.changed >= MOST_RESTLESS => Some(Reason::Restless),
                false => None,
            }
        } else {
            self.changed = 0;
            self.waited += 1;
            (has_failed && self.waited >= self.wait).then_some(Reason::Failed)
        };
        if let Some(reason) = reason {
            self.wait = if reason == Reason::Failed { (self.wait * 2).min(LONGEST_WAIT) } else { 1 };
            (self.changed, self.waited) = (0, 0);
            self.loaded = now.clone();
        }
        self.last = now;
        reason
    }
}

/// Reloads a part after each change since `loaded`, and tries again after a load that
/// failed.
pub(crate) async fn watch(server: Arc<Server>, loads: Arc<Loads>, loaded: Seen, every: Duration) {
    let part = loads.part;
    let mut watch = Watch::new(loaded);
    loop {
        sleep(every).await;
        let looking = Arc::clone(&server);
        let mut look = tokio::task::spawn_blocking(move || Seen::now(&looking.config, part));
        let now = match timeout(LONGEST, &mut look).await {
            Ok(now) => now,
            Err(_) => {
                // Changes can't be detected while the storage doesn't answer, so this
                // counts as a failed load. The check continues, and the next load shows
                // whether the storage works again.
                loads.record(false);
                let failure =
                    Failure::new(FailureKind::Timeout, "the files can't be compared, as the storage doesn't answer");
                server.events.report(&Event::LoadFailed(part, &failure));
                look.await
            }
        };
        let Ok(now) = now else { continue };
        let has_failed = loads.history().failed_at.is_some();
        let Some(reason) = watch.look(now, has_failed) else { continue };
        if reason == Reason::Restless {
            server.events.report(&Event::Restless(part));
        }
        // The load reports its own errors.
        let _ = Arc::clone(&server).load(Arc::clone(&loads)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::config::{Command, read};

    /// Returns the numbers of the checks after which the files are loaded, with the
    /// reasons.
    fn loads(looks: impl IntoIterator<Item = (u32, bool)>) -> Vec<(u32, Reason)> {
        let mut watch = Watch::new(0);
        let looks = (1..).zip(looks);
        looks.filter_map(|(at, (now, has_failed))| Some((at, watch.look(now, has_failed)?))).collect()
    }

    /// Each part watches only its own files. A new file is detected by its path, length,
    /// or time.
    #[test]
    fn each_part_sees_its_own_files() {
        let folder = std::env::temp_dir().join(format!("xacml-server-changes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("policies/references")).unwrap();
        let path = |name: &str| folder.join(name);
        let then = SystemTime::now() - Duration::from_secs(1000);
        let write = |name: &str, text: &str, time: SystemTime| {
            std::fs::write(path(name), text).unwrap();
            std::fs::File::options().write(true).open(path(name)).unwrap().set_modified(time).unwrap();
        };
        let own = [
            (Part::Tokens, "tokens"),
            (Part::ServerCertificate, "cert"),
            (Part::ServerCertificate, "key"),
            (Part::ClientCa, "ca"),
            (Part::Policies, "policies/a.xml"),
            (Part::Policies, "policies/references/b.xml"),
            (Part::Policies, "root"),
            (Part::Policies, "reference"),
        ];
        for (_, name) in own {
            write(name, "1", then);
        }
        let settings = [
            ("policies", "policies"),
            ("policy", "root"),
            ("reference", "reference"),
            ("tls-cert", "cert"),
            ("tls-key", "key"),
            ("client-ca", "ca"),
            ("tokens", "tokens"),
        ];
        let arguments = settings.map(|(setting, name)| format!("--{setting}={}", path(name).display()));
        let Ok(Command::Run(config)) = read(arguments.into_iter().map(Into::into), std::iter::empty()) else {
            panic!("the settings are right")
        };
        let look = || Part::ALL.map(|part| (part, Seen::now(&config, part)));
        let changed = |before: &[(Part, Seen)]| -> Vec<Part> {
            before.iter().zip(look()).filter(|(before, now)| *before != now).map(|(before, _)| before.0).collect()
        };
        for (part, name) in own {
            let before = look();
            write(name, "2", then + Duration::from_secs(1));
            assert_eq!(changed(&before), [part], "{name}, by its time");
            let before = look();
            write(name, "22", then + Duration::from_secs(1));
            assert_eq!(changed(&before), [part], "{name}, by its length");
            let before = look();
            std::fs::remove_file(path(name)).unwrap();
            assert_eq!(changed(&before), [part], "{name}, as it's gone");
            // Two files with the same length and time, and a link that moves from one to
            // the other.
            write("one", "1", then);
            write("other", "2", then);
            symlink(path("one"), path(name)).unwrap();
            let before = look();
            std::fs::remove_file(path(name)).unwrap();
            symlink(path("other"), path(name)).unwrap();
            assert_eq!(changed(&before), [part], "{name}, by its place");
        }
        let before = look();
        write("policies/.note", "1", then);
        assert_eq!(changed(&before), []);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_change_is_loaded_when_it_rests() {
        assert_eq!(loads([0, 1, 1, 1, 1].map(|now| (now, false))), [(3, Reason::Changed)]);
        assert_eq!(loads([1, 2, 3, 3, 4, 0, 0].map(|now| (now, false))), [(4, Reason::Changed), (7, Reason::Changed)]);
        // A change that is undone before the next check isn't loaded.
        assert_eq!(loads([1, 0, 1, 0].map(|now| (now, false))), []);
    }

    #[test]
    fn what_never_rests_is_loaded_too() {
        assert_eq!(loads((1..=11).map(|now| (now, false))), [(5, Reason::Restless), (10, Reason::Restless)]);
    }

    #[test]
    fn a_failed_load_is_tried_again() {
        let at: Vec<u32> = loads((0..300).map(|_| (0, true))).into_iter().map(|(at, _)| at).collect();
        assert_eq!(at, [1, 3, 7, 15, 31, 63, 123, 183, 243]);
        // A change is loaded before the next attempt is due, and resets the wait.
        let looks = [(0, true), (0, true), (0, true), (1, true), (1, true), (1, true), (1, false), (1, false)];
        let failed = Reason::Failed;
        assert_eq!(loads(looks), [(1, failed), (3, failed), (5, Reason::Changed), (6, failed)]);
    }
}
