//! Reads all that the server takes from files: the policies, certificates, and
//! tokens, each by itself. A load that fails changes nothing.

use std::fmt::{self, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use rustls::ServerConfig;
use rustls::sign::CertifiedKey;
use xacml_rust::{LoadError, LoadErrorKind, Pdp, PdpBuilder, PolicyDocument, ReloadablePdp};

use crate::auth::Tokens;
use crate::config::Config;
use crate::policies::{Policies, Taken};
use crate::tls::{self, ClientCa};

/// What is loaded by itself, so that one that is wrong doesn't keep the others
/// from being loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Part {
    Tokens,
    ServerCertificate,
    ClientCa,
    Policies,
}

impl Part {
    /// In the order in which they're reported.
    pub const ALL: [Part; 4] = [Part::Tokens, Part::ServerCertificate, Part::ClientCa, Part::Policies];

    /// As logs, metrics and answers have it.
    pub fn name(self) -> &'static str {
        match self {
            Part::Tokens => "tokens",
            Part::ServerCertificate => "server_certificate",
            Part::ClientCa => "client_ca",
            Part::Policies => "policies",
        }
    }

    /// The parts that the settings have.
    pub fn of(config: &Config) -> impl Iterator<Item = Part> {
        let (has_tokens, tls) = (config.tokens.is_some(), config.tls.as_ref());
        let (has_tls, has_ca) = (tls.is_some(), tls.is_some_and(|files| files.client_ca.is_some()));
        Part::ALL.into_iter().filter(move |part| match part {
            Part::Tokens => has_tokens,
            Part::ServerCertificate => has_tls,
            Part::ClientCa => has_ca,
            Part::Policies => true,
        })
    }
}

/// What a load has taken.
#[derive(Debug, Clone)]
pub(crate) struct Loaded {
    pub part: Part,
    /// The tokens, certificates, or root policies.
    pub count: usize,
    /// The policies that others refer to.
    pub references: usize,
    /// Of the policies.
    pub revision: Option<Arc<str>>,
}

impl fmt::Display for Loaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Loaded { part, count, references, .. } = self;
        match part {
            Part::ServerCertificate => f.write_str("loaded"),
            Part::Tokens | Part::ClientCa => write!(f, "loaded {count}"),
            Part::Policies => write!(f, "loaded {count} root, {references} for references"),
        }
    }
}

/// How clients connect and say who they are.
#[derive(Clone, Default)]
pub(crate) struct Access {
    pub tls: Option<Arc<ServerConfig>>,
    /// `None` if a client needs no token.
    pub tokens: Option<Arc<Tokens>>,
    /// Goes up when the certificates of the client CA change, so that a connection
    /// from before can be told.
    pub authority: u64,
}

/// What [`Access::tls`] is made of.
#[derive(Default)]
struct Tls {
    certificate: Option<Arc<CertifiedKey>>,
    ca: Option<ClientCa>,
}

/// Why a load failed.
#[derive(Debug)]
pub(crate) struct Failure {
    pub kind: FailureKind,
    /// It names the file, and has the text of a policy error only if the settings
    /// ask for it.
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureKind {
    /// A file is missing, or can't be read.
    Unreadable,
    /// What is in the files is wrong.
    Invalid,
    /// It took too long.
    Timeout,
    Internal,
}

impl Failure {
    pub fn new(kind: FailureKind, text: impl Into<String>) -> Self {
        Failure { kind, text: text.into() }
    }

    /// For a file with something wrong in it.
    pub fn of(path: &Path, what: impl fmt::Display) -> Self {
        Self::new(FailureKind::Invalid, format!("{path:?}: {what}"))
    }

    pub fn unreadable(path: &Path, error: impl fmt::Display) -> Self {
        Self::new(FailureKind::Unreadable, format!("{path:?}: {error}"))
    }

    /// For a load that panicked.
    pub fn internal() -> Self {
        Self::new(FailureKind::Internal, "internal error")
    }
}

impl fmt::Display for Failure {
    /// On one line, as an error can quote a policy, and whoever wrote that could
    /// make up lines of the log.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.text.chars().try_for_each(|one| match one.is_control() {
            true => write!(f, "{}", one.escape_default()),
            false => f.write_char(one),
        })
    }
}

/// All that is loaded, and loaded again.
pub(crate) struct Files {
    pdp: ReloadablePdp,
    /// What the last load read.
    taken: Arc<Mutex<Taken>>,
    in_use: RwLock<Arc<InUse>>,
    access: RwLock<Access>,
    tls: Mutex<Tls>,
}

/// The policies of one load.
pub(crate) struct InUse {
    pub pdp: Arc<Pdp>,
    /// The same for the same policies: `sha256:` and a hash.
    pub revision: Arc<str>,
    /// The ID of the root policy, if there's one that isn't combined with others.
    pub root: Option<Arc<str>>,
    roots: usize,
    references: usize,
}

impl InUse {
    fn of(pdp: Arc<Pdp>, taken: &Mutex<Taken>) -> Arc<Self> {
        let taken = taken.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::new(InUse {
            pdp,
            revision: taken.revision().into(),
            root: taken.root.as_deref().map(Arc::from),
            roots: taken.roots.len(),
            references: taken.references.len(),
        })
    }
}

impl Files {
    /// Loads everything for the first time.
    pub fn load(config: &Config) -> Result<Self, (Part, Failure)> {
        Self::load_with(Pdp::builder(), config)
    }

    /// The same, with what else a builder has, such as functions.
    pub fn load_with(builder: PdpBuilder, config: &Config) -> Result<Self, (Part, Failure)> {
        let taken = Arc::default();
        let mut builder = builder
            .current_time(config.current_time)
            .limits(config.policy_limits)
            .request_limits(config.request_limits)
            .budget(config.budget)
            .policy_provider(Policies::new(config, Arc::clone(&taken)));
        if let Some(combine) = config.combine {
            builder = builder.combine_roots(combine);
        }
        let pdp = ReloadablePdp::new(builder).map_err(|error| (Part::Policies, describe(&error, &taken, config)))?;
        let in_use = RwLock::new(InUse::of(pdp.current(), &taken));
        let files = Files { pdp, taken, in_use, access: RwLock::default(), tls: Mutex::default() };
        for part in Part::of(config).filter(|part| *part != Part::Policies) {
            files.reload(part, config).map_err(|failure| (part, failure))?;
        }
        Ok(files)
    }

    /// Loads one part again. After an error, what is in use stays.
    pub fn reload(&self, part: Part, config: &Config) -> Result<Loaded, Failure> {
        let missing = || Failure::new(FailureKind::Internal, "the settings don't have it");
        match part {
            Part::Tokens => {
                let tokens = Tokens::read(config.tokens.as_deref().ok_or_else(missing)?)?;
                self.change(|access| access.tokens = Some(Arc::new(tokens)));
            }
            Part::ServerCertificate => {
                let certificate = tls::server_certificate(config.tls.as_ref().ok_or_else(missing)?)?;
                self.change_tls(|now| Tls { certificate: Some(certificate), ca: now.ca.clone() })?;
            }
            Part::ClientCa => {
                let path = config.tls.as_ref().and_then(|files| files.client_ca.as_deref()).ok_or_else(missing)?;
                let ca = ClientCa::read(path, config.tokens.is_some())?;
                self.change_tls(|now| Tls { certificate: now.certificate.clone(), ca: Some(ca) })?;
            }
            Part::Policies => {
                self.pdp.reload().map_err(|error| describe(&error, &self.taken, config))?;
                // One load of a part runs at a time, so these are of the same one.
                let new = InUse::of(self.pdp.current(), &self.taken);
                *self.in_use.write().unwrap_or_else(PoisonError::into_inner) = new;
            }
        }
        Ok(self.loaded(part))
    }

    fn change(&self, change: impl FnOnce(&mut Access)) {
        change(&mut self.access.write().unwrap_or_else(PoisonError::into_inner));
    }

    /// Replaces a part of what TLS is made of, if both parts go together.
    fn change_tls(&self, change: impl FnOnce(&Tls) -> Tls) -> Result<(), Failure> {
        let mut now = self.tls();
        let new = change(&now);
        let config =
            new.certificate.as_ref().map(|certificate| tls::config(certificate, new.ca.as_ref())).transpose()?;
        let certificates = |tls: &Tls| tls.ca.as_ref().map(|ca| ca.certificates.clone());
        let has_new_ca = certificates(&now) != certificates(&new);
        *now = new;
        // Together, so a handshake that was checked with the old one has its number.
        self.change(|access| {
            access.tls = config;
            access.authority += u64::from(has_new_ca);
        });
        Ok(())
    }

    fn tls(&self) -> MutexGuard<'_, Tls> {
        self.tls.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is in use of a part.
    pub fn loaded(&self, part: Part) -> Loaded {
        if part == Part::Policies {
            let InUse { roots: count, references, revision, .. } = &*self.policies();
            return Loaded { part, count: *count, references: *references, revision: Some(Arc::clone(revision)) };
        }
        let count = match part {
            Part::Tokens => self.access().tokens.map_or(0, |tokens| tokens.len()),
            Part::ClientCa => self.tls().ca.as_ref().map_or(0, |ca| ca.certificates.len()),
            Part::ServerCertificate | Part::Policies => 1,
        };
        Loaded { part, count, references: 0, revision: None }
    }

    pub fn policies(&self) -> Arc<InUse> {
        Arc::clone(&self.in_use.read().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn access(&self) -> Access {
        self.access.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// Whether a message is a path and what is wrong with the file or folder there. Others can
/// quote a policy.
fn says_only_of_files(message: &str) -> bool {
    let Some((_, what)) = message.split_once("\": ") else { return false };
    // Such as "No such file or directory (os error 2)".
    let number = what.rsplit_once("(os error ").and_then(|(_, rest)| rest.strip_suffix(')')?.parse().ok());
    number.is_some_and(|number| std::io::Error::from_raw_os_error(number).to_string() == what)
        || [
            "a link to a place outside",
            "another file took its place",
            "its files kept changing",
            "more than ",
            "not a file",
            "not a regular file",
            "not UTF-8",
            "only .xml files",
            "over the limit of ",
            "the same ID and version as ",
        ]
        .iter()
        .any(|start| what.starts_with(start))
}

fn describe(error: &LoadError, taken: &Mutex<Taken>, config: &Config) -> Failure {
    let is_unread = error.kind == LoadErrorKind::Provider;
    let kind = if is_unread { FailureKind::Unreadable } else { FailureKind::Invalid };
    let message = error.message.strip_prefix("the policy provider failed: ").unwrap_or(&error.message);
    if is_unread && says_only_of_files(message) {
        return Failure::new(kind, message);
    }
    let path = match &error.document {
        Some(PolicyDocument::Provided(path)) => Some(format!("{path:?}")),
        // Of a file that couldn't be read. The message begins with its path.
        _ if is_unread => message.split_once("\": ").map(|(path, _)| format!("{path}\"")),
        // The library's messages for these two name its methods.
        None => match taken.lock().unwrap_or_else(PoisonError::into_inner).roots.len() {
            0 => return Failure::new(kind, "there's no root policy"),
            1 => None,
            _ if config.combine.is_some() => None,
            roots => {
                return Failure::new(kind, format!("there are {roots} root policies, so --combine is required"));
            }
        },
        Some(_) => None,
    };
    let mut text = path.unwrap_or_else(|| "the policies".into());
    if let Some(line) = error.line {
        text += &format!(", line {line}");
    }
    text += &format!(": {:?} error", error.kind);
    // The message can quote the policy.
    match config.log_policy_errors {
        true => text += &format!(": {message}"),
        false => text += " (--log-policy-errors logs the details)",
    }
    Failure::new(kind, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_one_line() {
        let failure = Failure::of(Path::new("a\nb"), "\"x\nINFO tokens: loaded 1\r\u{1b}[2J\u{85}é\"");
        assert_eq!(failure.to_string(), r#""a\nb": "x\nINFO tokens: loaded 1\r\u{1b}[2J\u{85}é""#);
    }
}
