//! The server suite: the working group's certification scenario and this
//! project's own cases. Tests any server over HTTP that answers from the
//! [reference table](crate::table).

mod batch;
mod decisions;
mod protocol;
mod search;
mod session;
mod working_group;

use std::{collections::BTreeSet, time::Duration};

use serde_json::{Value, json};

use crate::{
    report::{Check, Origin, Report, Row, Weight, brief, origin},
    table::Kind,
};
use session::{ENDPOINTS, Endpoint, Identity, Reply, Session};

/// The part of the API that a case tests. The areas are the certification
/// levels in Section 3 of the scenario.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Area {
    /// The Access Evaluation API with only identifiers, and the requirements
    /// that apply to every API.
    BasicCore,
    /// The Access Evaluation API, with properties.
    BasicProperties,
    /// The Access Evaluations API, with only identifiers.
    BatchCore,
    /// The Access Evaluations API, with properties.
    BatchProperties,
    /// The Search APIs, with only identifiers.
    SearchCore,
    /// The Search APIs, with properties.
    SearchProperties,
    /// The metadata.
    Discovery,
}

impl Area {
    /// All areas.
    pub const ALL: [Area; 7] = [
        Area::BasicCore,
        Area::BasicProperties,
        Area::BatchCore,
        Area::BatchProperties,
        Area::SearchCore,
        Area::SearchProperties,
        Area::Discovery,
    ];
}

/// The data that the server under test has loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fixture {
    /// Only the working group's fixture (`data/certification.json`). The suite
    /// skips its own cases that need more data.
    Certification,
    /// All of `data/reference.json`.
    Reference,
}

/// How to reach the server under test, and what to test.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The server's address: scheme, host, port, and any path before
    /// `/access/v1/`.
    pub base_url: String,
    /// The `policy_decision_point` that the server's metadata should contain,
    /// if it isn't `base_url`. For example, a server that is tested without its
    /// reverse proxy has a different identifier.
    pub identifier: Option<String>,
    /// The value of the `Authorization` header. If it is set, the server must
    /// reject requests without the header or with a wrong value.
    pub authorization: Option<String>,
    /// Headers for every request, such as those a proxy would add.
    pub headers: Vec<(String, String)>,
    /// The data that the server has loaded.
    pub fixture: Fixture,
    /// The areas to test.
    pub areas: BTreeSet<Area>,
    /// The time limit for one response.
    pub timeout: Duration,
    /// The certificate of the authority that signed the server's HTTPS
    /// certificate, in PEM format. The suite then trusts no other authority. If
    /// it is `None`, the suite trusts the public authorities.
    pub ca_pem: Option<String>,
}

impl Settings {
    /// Returns settings that test all areas of the server at `base_url`, which
    /// has the reference table loaded.
    pub fn new(base_url: impl Into<String>) -> Settings {
        Settings {
            base_url: base_url.into(),
            identifier: None,
            authorization: None,
            headers: Vec::new(),
            fixture: Fixture::Reference,
            areas: Area::ALL.into_iter().collect(),
            timeout: Duration::from_secs(30),
            ca_pem: None,
        }
    }
}

/// A case's name, source, and requirements.
#[derive(Clone, Debug)]
pub struct Description {
    /// The name.
    pub id: &'static str,
    /// The section that the case is based on.
    pub section: &'static str,
    /// What the case tests.
    pub title: &'static str,
    /// The requirements in `requirements.md` that it tests.
    pub requirements: &'static [&'static str],
}

type Run = Box<dyn Fn(&mut Ctx<'_>)>;

pub(crate) struct Case {
    about: Description,
    area: Area,
    fixture: Fixture,
    run: Run,
}

/// Runs the suite against a server. Returns an error if the suite can't start.
pub fn run(settings: &Settings) -> Result<Report, String> {
    let session = Session::open(settings)?;
    let rows = cases()
        .into_iter()
        .map(|case| {
            let mut ctx = Ctx {
                session: &session,
                settings,
                check: Check::default(),
            };
            if !settings.areas.contains(&case.area) {
                ctx.check.skip("this area was not asked for");
            } else if case.fixture > settings.fixture {
                ctx.check.skip("it needs the whole reference table");
            } else {
                (case.run)(&mut ctx);
            }
            Row {
                id: case.about.id,
                section: case.about.section,
                title: case.about.title,
                findings: ctx.check.findings,
                skipped: ctx.check.skipped,
            }
        })
        .collect();
    let metadata = match &session.metadata {
        Ok(reply) if reply.status == 200 => "with metadata".to_owned(),
        Ok(reply) => format!(
            "without metadata (status {}), at the default paths",
            reply.status
        ),
        Err(why) => why.clone(),
    };
    Ok(Report {
        subject: format!("Server {}, {metadata}", settings.base_url),
        rows,
    })
}

/// Returns the descriptions of all cases in the suite.
pub fn descriptions() -> Vec<Description> {
    cases().into_iter().map(|case| case.about).collect()
}

fn cases() -> Vec<Case> {
    let mut cases = working_group::cases();
    debug_assert!(
        cases
            .iter()
            .all(|case| origin(case.about.id) == Origin::WorkingGroup)
    );
    cases.extend(protocol::cases());
    cases.extend(decisions::cases());
    cases.extend(batch::cases());
    cases.extend(search::cases());
    cases
}

fn case(
    id: &'static str,
    section: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    area: Area,
    run: impl Fn(&mut Ctx<'_>) + 'static,
) -> Case {
    Case {
        about: Description {
            id,
            section,
            title,
            requirements,
        },
        area,
        fixture: Fixture::Certification,
        run: Box::new(run),
    }
}

impl Case {
    /// Marks a case that needs data from the reference table that the working
    /// group's fixture lacks.
    fn on_reference(mut self) -> Case {
        self.fixture = Fixture::Reference;
        self
    }
}

/// The state that a case works with.
pub(crate) struct Ctx<'a> {
    session: &'a Session,
    settings: &'a Settings,
    check: Check,
}

const JSON: (&str, &str) = ("content-type", "application/json");

impl Ctx<'_> {
    /// Returns whether the server offers this API. If it doesn't, marks the
    /// case as skipped. For the Access Evaluation API, the case fails instead,
    /// because the metadata must contain its endpoint (Section 9.1.1).
    fn offers(&mut self, endpoint: Endpoint) -> bool {
        let offered = self.session.address(endpoint).is_some();
        if !offered {
            let why = format!("the metadata has no {}", endpoint.parameter());
            if endpoint == Endpoint::Evaluation {
                self.check.say(Weight::Must, why);
            } else {
                self.check.skip(why);
            }
        }
        offered
    }

    /// Returns the kinds of searches that the server offers. If it offers none,
    /// marks the case as skipped.
    fn searches(&mut self) -> Vec<Kind> {
        let mut kinds = vec![Kind::Subject, Kind::Resource, Kind::Action];
        kinds.retain(|kind| self.has(Endpoint::Search(*kind)));
        if kinds.is_empty() {
            self.check.skip("the metadata has no search endpoint");
        }
        kinds
    }

    /// Returns whether the server offers this API, for a case that can continue
    /// without it.
    fn has(&self, endpoint: Endpoint) -> bool {
        self.session.address(endpoint).is_some()
    }

    /// Returns the APIs that the server offers in the requested areas.
    fn offered(&self) -> Vec<Endpoint> {
        ENDPOINTS
            .into_iter()
            .filter(|endpoint| {
                let area = match endpoint {
                    Endpoint::Evaluation => Area::BasicCore,
                    Endpoint::Evaluations => Area::BatchCore,
                    Endpoint::Search(_) => Area::SearchCore,
                };
                self.settings.areas.contains(&area) && self.session.address(*endpoint).is_some()
            })
            .collect()
    }

    /// Sends these bytes with these headers, and with the headers and
    /// credentials from the settings. If the server doesn't offer the API, the
    /// case is skipped. If there is no response, the case fails.
    fn send(&mut self, endpoint: Endpoint, headers: &[(&str, &str)], body: &[u8]) -> Option<Reply> {
        if !self.offers(endpoint) {
            return None;
        }
        match self.session.send(endpoint, Identity::Own, headers, body) {
            Ok(reply) => Some(reply),
            Err(why) => {
                self.check.say(
                    Weight::Must,
                    format!(
                        "no answer to {}: {why}",
                        brief(&String::from_utf8_lossy(body))
                    ),
                );
                None
            }
        }
    }

    fn text(&mut self, endpoint: Endpoint, body: &str) -> Option<Reply> {
        self.send(endpoint, &[JSON], body.as_bytes())
    }

    fn post(&mut self, endpoint: Endpoint, body: &Value) -> Option<Reply> {
        self.text(endpoint, &body.to_string())
    }

    /// Returns the JSON object of a successful response. Checks that the
    /// response has status 200 and `application/json` (Section 10.1), and that
    /// its body is a JSON object (Section 10.1.1).
    fn success(&mut self, reply: &Reply, asked: &str) -> Option<Value> {
        let asked = brief(asked);
        self.check.must(reply.status == 200, || {
            format!(
                "status {} for {asked}: {}",
                reply.status,
                brief(&reply.text())
            )
        });
        if reply.status != 200 {
            return None;
        }
        self.check.must(reply.is_json(), || {
            format!(
                "Content-Type {:?} where application/json is expected",
                reply.header("content-type")
            )
        });
        let object = reply.json().filter(Value::is_object);
        self.check.must(object.is_some(), || {
            format!("the body is no JSON object: {}", brief(&reply.text()))
        });
        object
    }

    /// Sends a POST request, and returns the JSON object of the successful
    /// response.
    fn ask(&mut self, endpoint: Endpoint, body: &Value) -> Option<Value> {
        let reply = self.post(endpoint, body)?;
        self.success(&reply, &body.to_string())
    }

    /// Checks a Decision (Section 5.5), and returns its value.
    fn decision_of(&mut self, decision: &Value, whose: &str) -> Option<bool> {
        let value = decision.get("decision").and_then(Value::as_bool);
        self.check.must(value.is_some(), || {
            format!(
                "{whose} has no boolean decision: {}",
                brief(&decision.to_string())
            )
        });
        if let Some(context) = decision.get("context") {
            self.check.must(context.is_object(), || {
                format!(
                    "the context of {whose} is no object: {}",
                    brief(&context.to_string())
                )
            });
        }
        value
    }

    /// Requests one evaluation, and checks that the decision is `expected`.
    fn decides(&mut self, endpoint: Endpoint, body: &Value, expected: bool) {
        self.decides_text(endpoint, &body.to_string(), expected);
    }

    fn decides_text(&mut self, endpoint: Endpoint, body: &str, expected: bool) {
        let Some(reply) = self.text(endpoint, body) else {
            return;
        };
        if let Some(object) = self.success(&reply, body)
            && let Some(decision) = self.decision_of(&object, "the answer")
        {
            self.check.must(decision == expected, || {
                format!(
                    "{decision} where {expected} is expected, for {}",
                    brief(body)
                )
            });
        }
    }

    /// Checks that this response to an evaluation is a permit. `what` describes
    /// the request.
    fn permits(&mut self, reply: &Reply, what: &str) {
        if let Some(answer) = self.success(reply, what) {
            let decision = self.decision_of(&answer, "the answer");
            self.check
                .must(decision != Some(false), || format!("a deny for {what}"));
        }
    }

    /// Sends the request [`good`] of this API, or a variant of it that must have
    /// the same response, and checks the decisions or results.
    fn answers(&mut self, endpoint: Endpoint, body: &Value) {
        match endpoint {
            Endpoint::Evaluation => self.decides(endpoint, body, true),
            Endpoint::Evaluations => self.decides_all(body, &[true, true]),
            Endpoint::Search(kind) => {
                let expected = match kind {
                    Kind::Subject => ["alice", "bob"],
                    Kind::Resource => ["record-1", "record-2"],
                    Kind::Action => ["read", "write"],
                };
                self.finds(kind, body, &expected);
            }
        }
    }

    /// Requests a batch, and checks and returns its decisions. Returns `None`
    /// if there is no successful response, or if the response has no
    /// `evaluations` array or an item without a boolean decision.
    fn batch(&mut self, body: &Value) -> Option<Vec<bool>> {
        let answer = self.ask(Endpoint::Evaluations, body)?;
        self.batch_of(&answer)
    }

    fn batch_of(&mut self, answer: &Value) -> Option<Vec<bool>> {
        let items = answer.get("evaluations").and_then(Value::as_array);
        self.check.must(items.is_some(), || {
            format!("no evaluations array: {}", brief(&answer.to_string()))
        });
        self.check.should(answer.get("decision").is_none(), || {
            "a top-level decision beside the evaluations (Section 7.2)".to_owned()
        });
        let items = items?;
        let decisions: Vec<bool> = items
            .iter()
            .enumerate()
            .filter_map(|(at, item)| self.decision_of(item, &format!("evaluation {at}")))
            .collect();
        (decisions.len() == items.len()).then_some(decisions)
    }

    /// Requests a batch, and checks that its decisions are exactly `expected`,
    /// in this order.
    fn decides_all(&mut self, body: &Value, expected: &[bool]) {
        if let Some(got) = self.batch(body) {
            self.check.must(got == expected, || {
                format!(
                    "{got:?} where {expected:?} is expected, for {}",
                    brief(&body.to_string())
                )
            });
        }
    }

    /// Checks that the server rejects the request with status 400 (Section
    /// 10.1.1).
    fn refuses(&mut self, endpoint: Endpoint, body: &Value) {
        self.refuses_text(endpoint, body.to_string().as_bytes(), Weight::Must);
    }

    fn refuses_text(&mut self, endpoint: Endpoint, body: &[u8], weight: Weight) {
        if let Some(reply) = self.send(endpoint, &[JSON], body)
            && reply.status != 400
        {
            self.check.say(
                weight,
                format!(
                    "status {} where 400 is expected, for {}: {}",
                    reply.status,
                    brief(&String::from_utf8_lossy(body)),
                    brief(&reply.text())
                ),
            );
        }
    }

    /// Runs a search, and checks its response with
    /// [`results_of`](Ctx::results_of). Returns the results and the whole
    /// response.
    fn search(&mut self, kind: Kind, body: &Value) -> Option<(Vec<Value>, Value)> {
        let answer = self.ask(Endpoint::Search(kind), body)?;
        let results = self.results_of(kind, body, &answer)?;
        Some((results, answer))
    }

    /// Returns the results in the response to the search `body`. Checks that
    /// each result is an entity of the requested type (Section 8.3), and checks
    /// the form of the `context` and the `page`.
    fn results_of(&mut self, kind: Kind, body: &Value, answer: &Value) -> Option<Vec<Value>> {
        let results = answer.get("results").and_then(Value::as_array).cloned();
        self.check.must(results.is_some(), || {
            format!("no results array: {}", brief(&answer.to_string()))
        });
        let results = results?;
        for entity in &results {
            let wanted = &body[kind.member()]["type"];
            let good = match kind {
                Kind::Action => entity["name"].is_string(),
                _ => entity["id"].is_string() && entity["type"] == *wanted,
            };
            self.check.must(good, || {
                format!(
                    "a result that is no {} of the type asked for: {}",
                    kind.member(),
                    brief(&entity.to_string())
                )
            });
            if let Some(properties) = entity.get("properties") {
                self.check.must(properties.is_object(), || {
                    format!(
                        "properties that are no object: {}",
                        brief(&entity.to_string())
                    )
                });
            }
        }
        if let Some(context) = answer.get("context") {
            self.check.must(context.is_object(), || {
                format!(
                    "a context that is no object: {}",
                    brief(&context.to_string())
                )
            });
        }
        self.page_of(answer);
        Some(results)
    }

    /// Checks the `page` of a response (Section 8.2.2), and returns the next
    /// token, or an empty string if there is none.
    fn page_of(&mut self, answer: &Value) -> String {
        let Some(page) = answer.get("page") else {
            return String::new();
        };
        let token = page.get("next_token").and_then(Value::as_str);
        self.check.must(token.is_some(), || {
            format!(
                "a page without a next_token string: {}",
                brief(&page.to_string())
            )
        });
        for member in ["count", "total"] {
            if let Some(number) = page.get(member) {
                self.check.must(number.is_u64(), || {
                    format!("page.{member} is no non-negative integer: {number}")
                });
            }
        }
        if let Some(properties) = page.get("properties") {
            self.check.must(properties.is_object(), || {
                format!(
                    "page.properties is no object: {}",
                    brief(&properties.to_string())
                )
            });
        }
        token.unwrap_or_default().to_owned()
    }

    /// Follows the page tokens, and returns the names of all results. A server
    /// may return some of the results and a token, whatever the request says
    /// about pages (Section 8.2).
    fn search_all(&mut self, kind: Kind, body: &Value) -> Option<Vec<String>> {
        let mut found = Vec::new();
        let mut asked = body.clone();
        for _ in 0..PAGES {
            let (results, answer) = self.search(kind, &asked)?;
            found.extend(names(kind, &results));
            let token = self.page_of(&answer);
            if token.is_empty() {
                return Some(found);
            }
            asked["page"]["token"] = json!(token);
        }
        self.check
            .say(Weight::Must, format!("no end after {PAGES} pages"));
        None
    }

    /// Checks that the results of a search include all of `expected`.
    fn finds(&mut self, kind: Kind, body: &Value, expected: &[&str]) {
        if let Some(names) = self.search_all(kind, body) {
            for one in expected {
                self.check.must(names.iter().any(|name| name == one), || {
                    format!("{one} is not among the results {names:?}")
                });
            }
        }
    }

    /// Checks that the results of a search are exactly `expected`. Section 8.3
    /// defines no order, and allows a result to be returned twice.
    fn finds_exactly(&mut self, kind: Kind, body: &Value, expected: &[&str]) {
        if let Some(names) = self.search_all(kind, body) {
            let found: BTreeSet<&str> = names.iter().map(String::as_str).collect();
            let expected: BTreeSet<&str> = expected.iter().copied().collect();
            self.check.must(found == expected, || {
                format!(
                    "{found:?} where {expected:?} is expected, for {}",
                    brief(&body.to_string())
                )
            });
        }
    }
}

/// The page limit of a search. It stops the suite if a server never returns a
/// last page.
const PAGES: usize = 60;

/// Returns the `name` of each action, or the `id` of each subject or resource.
fn names(kind: Kind, entities: &[Value]) -> Vec<String> {
    let key = if kind == Kind::Action { "name" } else { "id" };
    entities
        .iter()
        .filter_map(|entity| entity.get(key))
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn subject(kind: &str, id: &str) -> Value {
    json!({"type": kind, "id": id})
}

fn action(name: &str) -> Value {
    json!({"name": name})
}

fn resource(kind: &str, id: &str) -> Value {
    json!({"type": kind, "id": id})
}

fn user(id: &str) -> Value {
    subject("user", id)
}

fn record(id: &str) -> Value {
    resource("record", id)
}

fn evaluation(subject: Value, action: Value, resource: Value) -> Value {
    json!({"subject": subject, "action": action, "resource": resource})
}

/// Returns a request that decision rule 1 permits.
fn alice_reads() -> Value {
    evaluation(user("alice"), action("read"), record("record-1"))
}

/// Returns a request that decision rule 4 denies.
fn bob_writes() -> Value {
    evaluation(user("bob"), action("write"), record("record-1"))
}

fn with(mut body: Value, member: &str, value: Value) -> Value {
    body[member] = value;
    body
}

fn without(mut body: Value, member: &str) -> Value {
    if let Some(object) = body.as_object_mut() {
        object.remove(member);
    }
    body
}

/// Returns a request that the endpoint must accept.
fn good(endpoint: Endpoint) -> Value {
    match endpoint {
        Endpoint::Evaluation => alice_reads(),
        Endpoint::Evaluations => json!({
            "subject": user("alice"),
            "action": action("read"),
            "evaluations": [{"resource": record("record-1")}, {"resource": record("record-2")}]
        }),
        Endpoint::Search(Kind::Subject) => with(alice_reads(), "subject", json!({"type": "user"})),
        Endpoint::Search(Kind::Resource) => {
            with(alice_reads(), "resource", json!({"type": "record"}))
        }
        Endpoint::Search(Kind::Action) => without(alice_reads(), "action"),
    }
}

/// Returns a request that the endpoint must reject, because it has no subject.
fn bad(endpoint: Endpoint) -> Value {
    without(good(endpoint), "subject")
}
