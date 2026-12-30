//! The client suite: a scripted server that sends correct responses and many
//! kinds of invalid ones, to test that a client permits only if it receives a
//! valid `true` decision.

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

/// The scripted server's address, and how a client must connect to it.
#[derive(Clone, Debug)]
pub struct Target {
    /// The PDP's base URL, without a slash at the end. It is also the PDP's
    /// identifier.
    pub base_url: String,
    /// The certificate authority to trust, in PEM format, if the server uses
    /// HTTPS.
    pub ca_pem: Option<String>,
    /// The value of the `Authorization` header to send.
    pub authorization: String,
    /// The time limit that the client must set for a call.
    pub timeout: Duration,
}

/// Creates the client under test. The user of the suite implements this trait
/// for their client.
pub trait Connect: Send + Sync + 'static {
    /// Creates a client that uses the PDP at `target` with the default paths,
    /// and doesn't request metadata.
    fn connect(&self, target: &Target) -> Result<Box<dyn Client>, String>;

    /// Creates a client for the PDP that `target.base_url` identifies, and
    /// configures it from the PDP's metadata (Section 9). Returns `None` if the
    /// implementation doesn't support metadata.
    fn discover(&self, target: &Target) -> Option<Result<Box<dyn Client>, String>> {
        let _ = target;
        None
    }

    /// Like [`discover`](Connect::discover), but for a client that supports
    /// signed metadata (Section 9.1.3). `keys` is the JWK Set that the client
    /// must trust. The PDP signs its own metadata with ES256, and `iss` is the
    /// PDP's identifier. Returns `None` if the implementation doesn't support
    /// signed metadata.
    fn discover_signed(
        &self,
        target: &Target,
        keys: &Value,
    ) -> Option<Result<Box<dyn Client>, String>> {
        let _ = (target, keys);
        None
    }
}

/// The client under test. Each request is the JSON that the specification
/// describes. A client that has its own types converts the JSON to them.
pub trait Client: Send {
    /// Requests one evaluation, and returns whether the caller would allow the
    /// access. Returns an error if the implementation reports one instead of a
    /// decision.
    fn evaluate(&mut self, request: &Value) -> Result<bool, String>;

    /// Requests a batch, and returns whether the caller would allow each
    /// evaluation, in order. The list may be shorter than the request if the
    /// response ended early. Returns `None` if the implementation doesn't
    /// support batches.
    fn evaluate_batch(&mut self, request: &Value) -> Option<Result<Vec<bool>, String>> {
        let _ = request;
        None
    }

    /// Runs a search through its last page, and returns all entities found.
    /// Returns `None` if the implementation doesn't support searches.
    fn search(&mut self, kind: Kind, request: &Value) -> Option<Result<Vec<Value>, String>> {
        let _ = (kind, request);
        None
    }
}

/// How to run the client suite.
#[derive(Clone, Debug)]
pub struct Settings {
    /// Whether the scripted server uses HTTPS. If `false`, the client must
    /// accept `http` addresses, and the suite skips the cases about
    /// certificates.
    pub tls: bool,
    /// The time limit that the suite gives the client for each call.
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

/// Runs the suite against a client. Returns an error if the suite can't start.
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

/// Returns the descriptions of all cases in the suite.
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

/// The state that a case works with.
pub(crate) struct Stage<'a> {
    connect: Arc<dyn Connect>,
    settings: &'a Settings,
    authority: &'a Authority,
    /// A second authority, which the client isn't told to trust.
    stranger: &'a Authority,
    check: Check,
}

/// The result of a call to the client: a value, or the client's error message.
type Got<T> = Result<T, String>;

impl Stage<'_> {
    /// Checks that the client didn't permit. `weight` is how serious a permit
    /// is. A deny without an error is a warning, because the caller can't tell
    /// that the PDP gave no valid decision.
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

/// Shortens a response body for a finding.
fn what(text: &str) -> String {
    brief(text)
}
