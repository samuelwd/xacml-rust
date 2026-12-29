//! The record of an authorization decision.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::catalog::{Category, EventType, Field, Severity};
use crate::{Event, Outcome, Party, Text};

/// What was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Effect {
    /// Allowed.
    Permit,
    /// Refused.
    Deny,
    /// No policy applies (XACML's `NotApplicable`).
    NotApplicable,
    /// The evaluation failed (XACML's `Indeterminate`, an evaluation error in Rego).
    Indeterminate,
    /// The rule has no value (Rego's undefined).
    Undefined,
    /// A value that is neither yes nor no, for example a list of roles.
    Other,
}

impl Effect {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Effect::Permit => "permit",
            Effect::Deny => "deny",
            Effect::NotApplicable => "not_applicable",
            Effect::Indeterminate => "indeterminate",
            Effect::Undefined => "undefined",
            Effect::Other => "other",
        }
    }
}

/// Data of a request that only some configurations write: the input of a Rego
/// query, the attributes of an XACML request.
///
/// The logger calls [`to_json`](Document::to_json) on its own thread, and only if
/// the operator lists a path in it. If it panics, the record is written without the
/// data, and names it in `cut`. Implement it for a type that is cheap to
/// clone or to share, so that the decision path copies nothing.
pub trait Document: Send + Sync {
    /// The data as JSON.
    fn to_json(&self) -> Value;

    /// Roughly the bytes that it holds in memory, for the limit on what waits.
    fn size(&self) -> usize;
}

impl Document for Value {
    fn to_json(&self) -> Value {
        self.clone()
    }

    fn size(&self) -> usize {
        crate::event::value_weight(self)
    }
}

/// An authorization decision, for [`Event::decision`].
#[derive(Clone)]
#[must_use = "a decision is written as part of an event"]
pub struct Decision {
    pub(crate) effect: Effect,
    pub(crate) subject: Option<Party>,
    pub(crate) action: Option<Text>,
    pub(crate) resource: Option<Party>,
    pub(crate) path: Option<Text>,
    pub(crate) policies: Vec<(Text, Option<Text>)>,
    pub(crate) revisions: Vec<(Text, Text)>,
    pub(crate) reasons: Vec<Text>,
    pub(crate) obligations: Vec<Text>,
    pub(crate) duration: Option<Duration>,
    pub(crate) steps: Option<u64>,
    pub(crate) input: Option<Arc<dyn Document>>,
    pub(crate) result: Option<Arc<dyn Document>>,
    /// Places that the application took out or replaced, and how many more there were.
    pub(crate) erased: (Vec<Text>, usize),
    pub(crate) masked: (Vec<Text>, usize),
    /// Places of which some were left out, as there were too many.
    pub(crate) over: Vec<&'static str>,
}

/// The most policies, revisions, reasons, and obligations in a record.
const MOST: usize = 32;
/// The longest place that a record names.
const LONGEST_PLACE: usize = 1024;

fn push<T>(list: &mut Vec<T>, item: T, over: &mut Vec<&'static str>, place: &'static str) {
    crate::event::push(list, item, MOST, over, place);
}

fn remember(places: &mut (Vec<Text>, usize), place: Text) {
    if places.0.len() < MOST && place.len() <= LONGEST_PLACE {
        places.0.push(place);
    } else {
        places.1 += 1;
    }
}

impl Decision {
    /// A decision with this effect.
    pub fn new(effect: Effect) -> Self {
        Decision {
            effect,
            subject: None,
            action: None,
            resource: None,
            path: None,
            policies: Vec::new(),
            revisions: Vec::new(),
            reasons: Vec::new(),
            obligations: Vec::new(),
            duration: None,
            steps: None,
            input: None,
            result: None,
            erased: (Vec::new(), 0),
            masked: (Vec::new(), 0),
            over: Vec::new(),
        }
    }

    /// Sets who wants to do it. Written only if the operator lists
    /// `/decision/subject` or a path below it.
    pub fn subject(mut self, subject: Party) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Sets what they want to do. Written only if the operator lists
    /// `/decision/action`.
    pub fn action(mut self, action: impl Into<Text>) -> Self {
        self.action = Some(action.into());
        self
    }

    /// Sets what they want to do it to. Written only if the operator lists
    /// `/decision/resource` or a path below it.
    pub fn resource(mut self, resource: Party) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Sets what was asked: the path of a rule in Rego (`app/authz/allow`), or
    /// the ID of the root policy.
    pub fn path(mut self, path: impl Into<Text>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// Adds a policy that led to the decision, with its version. A record keeps
    /// the first 32 of these, and of revisions, reasons, and obligations, and names
    /// the list in its `cut` if there were more.
    pub fn policy(mut self, id: impl Into<Text>, version: Option<Text>) -> Self {
        push(
            &mut self.policies,
            (id.into(), version),
            &mut self.over,
            "/decision/policies",
        );
        self
    }

    /// Adds the revision of a set of policies that was loaded, such as a bundle.
    pub fn revision(mut self, name: impl Into<Text>, revision: impl Into<Text>) -> Self {
        push(
            &mut self.revisions,
            (name.into(), revision.into()),
            &mut self.over,
            "/decision/revisions",
        );
        self
    }

    /// Adds a reason as a code, for example the status code of an XACML result.
    pub fn reason(mut self, code: impl Into<Text>) -> Self {
        push(
            &mut self.reasons,
            code.into(),
            &mut self.over,
            "/decision/reasons",
        );
        self
    }

    /// Adds the ID of an obligation that came with the decision: whoever enforces it has to
    /// fulfill it. Advice, which they may ignore, goes into the detail `advice` of
    /// [`DECIDED`].
    pub fn obligation(mut self, id: impl Into<Text>) -> Self {
        push(
            &mut self.obligations,
            id.into(),
            &mut self.over,
            "/decision/obligations",
        );
        self
    }

    /// Sets how long the evaluation took.
    pub fn duration(mut self, duration: Duration) -> Self {
        self.duration = Some(duration);
        self
    }

    /// Sets the steps of the evaluation.
    pub fn steps(mut self, steps: u64) -> Self {
        self.steps = Some(steps);
        self
    }

    /// Sets the input of a query or the attributes of a request. Written only
    /// where the operator lists `/decision/input` or a path below it.
    pub fn input(mut self, input: Arc<dyn Document>) -> Self {
        self.input = Some(input);
        self
    }

    /// Sets the whole result, if the effect doesn't say it all. Written only
    /// where the operator lists `/decision/result` or a path below it.
    pub fn result(mut self, result: Arc<dyn Document>) -> Self {
        self.result = Some(result);
        self
    }

    /// Names a place in the input or the result that the application took out before it gave
    /// them to the log, such as `/decision/input/user/email`: a JSON Pointer (RFC 6901) into
    /// the record, never the value. The record has it in `withheld`, and OPA's event in
    /// `erased`.
    ///
    /// A place is named only if the operator's settings allow what is there. Otherwise
    /// `withheld` has `/decision/input` or `/decision/result`. A decision keeps 32 places, and
    /// counts the others and each text that isn't such a place.
    pub fn erased(mut self, place: impl Into<Text>) -> Self {
        remember(&mut self.erased, place.into());
        self
    }

    /// Names a place whose value the application replaced. As [`erased`](Self::erased), but
    /// in `masked`.
    pub fn masked(mut self, place: impl Into<Text>) -> Self {
        remember(&mut self.masked, place.into());
        self
    }

    pub(crate) fn weight(&self) -> usize {
        let party = |party: &Option<Party>| party.as_ref().map_or(0, Party::weight);
        let text = |text: &Option<Text>| text.as_ref().map_or(0, Text::len);
        let document = |document: &Option<Arc<dyn Document>>| {
            document.as_ref().map_or(0, |document| document.size())
        };
        size_of::<Decision>()
            + party(&self.subject)
            + party(&self.resource)
            + text(&self.action)
            + text(&self.path)
            + self
                .policies
                .iter()
                .map(|(id, version)| 48 + id.len() + text(version))
                .sum::<usize>()
            + self
                .revisions
                .iter()
                .map(|(name, revision)| 48 + name.len() + revision.len())
                .sum::<usize>()
            + self
                .reasons
                .iter()
                .chain(&self.obligations)
                .chain(&self.erased.0)
                .chain(&self.masked.0)
                .map(|code| 24 + code.len())
                .sum::<usize>()
            + document(&self.input)
            + document(&self.result)
    }
}

impl fmt::Debug for Decision {
    /// The effect alone: the rest hasn't been through the privacy settings.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decision")
            .field("effect", &self.effect)
            .finish_non_exhaustive()
    }
}

impl Event {
    /// An authorization decision, of the type [`DECIDED`]. The outcome is
    /// [`Outcome::Failure`] for [`Effect::Indeterminate`] and otherwise
    /// [`Outcome::Success`], as a refusal is a decision that was made.
    ///
    /// ```
    /// use audit_log::{Decision, Effect, Event, Party};
    ///
    /// let event = Event::decision(
    ///     Decision::new(Effect::Deny).path("app/authz/allow").policy("payments-read", Some("1.0".into())),
    /// )
    /// .actor(Party::new("certificate", "CN=billing".to_owned()))
    /// .detail("decision_id", "7f3a")
    /// .detail("answer", false);
    /// ```
    pub fn decision(decision: Decision) -> Self {
        let outcome = if decision.effect == Effect::Indeterminate {
            Outcome::Failure
        } else {
            Outcome::Success
        };
        let mut event = Event::new(DECIDED).outcome(outcome);
        event.decision = Some(Box::new(decision));
        event
    }
}

/// The type of [`Event::decision`]. Details:
///
/// - `decision_id`: the ID that the server gave its answer. All records of a batch have it.
/// - `index`: the place in the batch, from 0.
/// - `answer`: `true` or `false`, what the caller was told. It can differ from the effect: a
///   permit with an obligation that the answer can't express is answered `false`. The formats
///   for a SIEM say `allowed` or `denied` by it, if it's there.
/// - `advice`: the IDs of the advice that came with the decision, 32 at most.
pub const DECIDED: &str = "access.request.decide";
/// The server started. Details: `version`, `settings`.
pub const STARTED: &str = "server.process.start";
/// The server stopped.
pub const STOPPED: &str = "server.process.stop";
/// Policies were loaded, or a load failed (with [`Outcome::Failure`] and a
/// reason). Details: `policies`, `revision`, `source`.
pub const LOADED: &str = "policy.set.load";
/// Someone changed a policy through the server. Details: `revision`.
pub const POLICY_CHANGED: &str = "policy.document.update";
/// Someone deleted a policy through the server.
pub const POLICY_DELETED: &str = "policy.document.delete";
/// Someone changed the data that policies use. Details: `path`.
pub const DATA_CHANGED: &str = "policy.data.update";
/// A caller was refused before any decision. Use [`Event::repeats`].
pub const CALLER_REFUSED: &str = "access.caller.refuse";

/// The types of events of a server that makes decisions, for its catalog: one
/// for each constant in this crate, such as [`DECIDED`] and [`LOADED`].
#[must_use]
pub fn decision_server_events() -> Vec<EventType> {
    vec![
        EventType::new(DECIDED, "Access decided")
            .category(Category::Access)
            .field(Field::text("decision_id", 256))
            .field(Field::integer("index"))
            .field(Field::flag("answer"))
            .field(Field::texts("advice", MOST, 1024)),
        EventType::new(STARTED, "Server started")
            .category(Category::Start)
            .field(Field::text("version", 64))
            .field(Field::text("settings", 512)),
        EventType::new(STOPPED, "Server stopped").category(Category::Stop),
        EventType::new(LOADED, "Policies loaded")
            .category(Category::Update)
            .field(Field::integer("policies"))
            .field(Field::text("revision", 256))
            .field(Field::text("source", 512)),
        EventType::new(POLICY_CHANGED, "Policy changed")
            .category(Category::Update)
            .severity(Severity::Low)
            .field(Field::text("revision", 256)),
        EventType::new(POLICY_DELETED, "Policy deleted")
            .category(Category::Delete)
            .severity(Severity::Low),
        EventType::new(DATA_CHANGED, "Policy data changed")
            .category(Category::Update)
            .severity(Severity::Low)
            .field(Field::text("path", 512)),
        EventType::new(CALLER_REFUSED, "Caller refused")
            .category(Category::Access)
            .severity(Severity::Low),
    ]
}
