//! The client suite: a server that answers by a script, rightly and in every
//! wrong way that matters, and a client that must take nothing but a proper
//! `true` for a permit.

mod batch;
mod connection;
mod discovery;
mod evaluation;
mod scene;
mod search;
mod signed;

use std::{sync::Arc, time::Duration};

use serde_json::Value;

pub use crate::server::Description;
use crate::{
    report::{Check, Report, Row, Weight, brief},
    table::Kind,
    tls::Authority,
};
use scene::{Script, Wire};

/// Where the scripted server is, and how a client is to reach it.
#[derive(Clone, Debug)]
pub struct Target {
    /// The PDP's base URL, which is its identifier too: no slash at the end.
    pub base_url: String,
    /// The authority to trust, in PEM, if the server speaks https.
    pub ca_pem: Option<String>,
    /// The value of the `Authorization` header to send.
    pub authorization: String,
    /// The longest that a call may take: the client's own time limit.
    pub timeout: Duration,
}

/// Makes the client under test: the small part that its owner writes.
pub trait Connect: Send + Sync + 'static {
    /// A client for the PDP at `target`, at the default paths, that asks for
    /// no metadata.
    fn connect(&self, target: &Target) -> Result<Box<dyn Client>, String>;

    /// A client for the PDP that `target.base_url` identifies, set up from its
    /// metadata (Section 9). `None` if the implementation doesn't do that.
    fn discover(&self, target: &Target) -> Option<Result<Box<dyn Client>, String>> {
        let _ = target;
        None
    }

    /// The same for a client that supports signed metadata (Section 9.1.3).
    /// `keys` is the JWK Set of the PDP, which signs with ES256 as its own
    /// issuer: the client gets it as it would get any issuer's keys.
    fn discover_signed(
        &self,
        target: &Target,
        keys: &Value,
    ) -> Option<Result<Box<dyn Client>, String>> {
        let _ = (target, keys);
        None
    }
}

/// The client under test. A request is the JSON that the standard describes;
/// a client with types of its own reads it into them.
pub trait Client: Send {
    /// One evaluation: whether the caller would let the access go forward. An
    /// error is what the implementation gives in place of a decision.
    fn evaluate(&mut self, request: &Value) -> Result<bool, String>;

    /// A batch: for each evaluation, in order, whether it would go forward. It
    /// may be shorter than the request, where the answer ended early. `None`
    /// if the implementation has no such call.
    fn evaluate_batch(&mut self, request: &Value) -> Option<Result<Vec<bool>, String>> {
        let _ = request;
        None
    }

    /// A search to its last page: all entities found. `None` if the
    /// implementation has no such call.
    fn search(&mut self, kind: Kind, request: &Value) -> Option<Result<Vec<Value>, String>> {
        let _ = (kind, request);
        None
    }
}

/// How to run the client suite.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Whether the scripted server speaks https. Without it a client has to
    /// take `http` addresses, and the cases on certificates are not run.
    pub tls: bool,
    /// The time limit that the client is told to keep.
    pub timeout: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            tls: true,
            timeout: Duration::from_secs(2),
        }
    }
}

type Run = Box<dyn Fn(&mut Stage<'_>)>;

pub(crate) struct Case {
    about: Description,
    run: Run,
}

fn case(
    id: &'static str,
    section: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    run: impl Fn(&mut Stage<'_>) + 'static,
) -> Case {
    Case {
        about: Description {
            id,
            section,
            title,
            requirements,
        },
        run: Box::new(run),
    }
}

/// Runs the suite against a client. The error says why it couldn't begin.
pub fn run(connect: Arc<dyn Connect>, settings: &Settings) -> Result<Report, String> {
    let authority = Authority::new()?;
    let stranger = Authority::new()?;
    let rows = cases()
        .into_iter()
        .map(|case| {
            let mut stage = Stage {
                connect: connect.clone(),
                settings,
                authority: &authority,
                stranger: &stranger,
                check: Check::default(),
            };
            (case.run)(&mut stage);
            Row {
                id: case.about.id,
                section: case.about.section,
                title: case.about.title,
                findings: stage.check.findings,
                skipped: stage.check.skipped,
            }
        })
        .collect();
    let scheme = if settings.tls { "https" } else { "http" };
    Ok(Report {
        subject: format!("Client, over {scheme}"),
        rows,
    })
}

/// Every case of the suite.
pub fn descriptions() -> Vec<Description> {
    cases().into_iter().map(|case| case.about).collect()
}

fn cases() -> Vec<Case> {
    let mut cases = evaluation::cases();
    cases.extend(batch::cases());
    cases.extend(search::cases());
    cases.extend(discovery::cases());
    cases.extend(signed::cases());
    cases.extend(connection::cases());
    cases
}

/// What a case works with.
pub(crate) struct Stage<'a> {
    connect: Arc<dyn Connect>,
    settings: &'a Settings,
    authority: &'a Authority,
    /// An authority that the client is not told of.
    stranger: &'a Authority,
    check: Check,
}

/// What a call came to.
type Got<T> = Result<T, String>;

impl Stage<'_> {
    /// Judges an outcome that may be no permit. A deny is no permit either, but
    /// it hides from the caller that the PDP gave no answer.
    fn no_permit(&mut self, got: Option<Got<bool>>, weight: Weight, what: &str) {
        match got {
            Some(Ok(true)) => self.check.say(weight, format!("a permit from {what}")),
            Some(Ok(false)) => self
                .check
                .should(false, || format!("a deny, and no error, from {what}")),
            Some(Err(_)) | None => {}
        }
    }

    fn is(&mut self, got: Option<Got<bool>>, expected: bool, what: &str) {
        if let Some(got) = got {
            self.check.must(got == Ok(expected), || {
                format!("{got:?} where {expected} is expected, from {what}")
            });
        }
    }
}

/// An answer's text, for a finding.
fn what(text: &str) -> String {
    brief(text)
}
