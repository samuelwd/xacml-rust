//! The working group's certification scenario
//! (`certification/authorization-api-1_0-scenario.md` in github.com/openid/authzen),
//! section by section. Each case is named after an anchor in the scenario. A word
//! after a dot distinguishes the requests of one section.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{
    Area, Case, Ctx, ENDPOINTS, Endpoint, JSON, action, alice_reads, bad, bob_writes, case,
    evaluation, good, names, record, user, with, without,
};
use crate::{report::Weight, table::Kind};

const ONE: Endpoint = Endpoint::Evaluation;
const MANY: Endpoint = Endpoint::Evaluations;

fn archived() -> Value {
    json!({"type": "record", "id": "record-2", "properties": {"status": "archived"}})
}

fn admin() -> Value {
    json!({"type": "user", "id": "bob", "properties": {"role": "admin"}})
}

fn context() -> Value {
    json!({"time": "2025-06-27T18:03-07:00", "ip": "192.168.1.1"})
}

fn delete(soft: bool) -> Value {
    json!({"name": "delete", "properties": {"soft": soft}})
}

pub(super) fn cases() -> Vec<Case> {
    let mut cases = basic();
    cases.extend(batch());
    cases.extend(search());
    cases.extend(transport_and_discovery());
    cases
}

/// Returns a case that sends one evaluation and expects this decision.
fn decides(
    id: &'static str,
    section: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    area: Area,
    body: Value,
    expected: bool,
) -> Case {
    case(id, section, title, requirements, area, move |ctx| {
        ctx.decides(ONE, &body, expected);
    })
}

/// Returns a case that sends one request and expects a rejection.
fn refuses(
    id: &'static str,
    section: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    (area, endpoint): (Area, Endpoint),
    body: Value,
) -> Case {
    case(id, section, title, requirements, area, move |ctx| {
        ctx.refuses(endpoint, &body);
    })
}

fn basic() -> Vec<Case> {
    use Area::{BasicCore as Core, BasicProperties as Properties};
    let core = (Core, ONE);
    vec![
        decides(
            "c-2-2-1",
            "5.2.1",
            "alice may read record-1",
            &["N14", "R12"],
            Core,
            alice_reads(),
            true,
        ),
        decides(
            "c-2-2-2",
            "5.2.2",
            "bob may not write record-1",
            &["N14", "R12"],
            Core,
            bob_writes(),
            false,
        ),
        decides(
            "c-2-2-3",
            "5.2.3",
            "a context is accepted and changes nothing",
            &["N13", "N14"],
            Core,
            with(alice_reads(), "context", context()),
            true,
        ),
        decides(
            "c-2-2-4",
            "5.2.4",
            "the resource's properties count",
            &["N13", "N14"],
            Properties,
            evaluation(user("alice"), action("write"), archived()),
            false,
        ),
        decides(
            "c-2-2-5",
            "5.2.5",
            "the subject's properties count",
            &["N13", "N14"],
            Properties,
            evaluation(admin(), action("write"), archived()),
            true,
        ),
        decides(
            "c-2-2-6",
            "5.2.6",
            "the action's properties count, to permit",
            &["N13", "N14"],
            Properties,
            evaluation(user("alice"), delete(true), record("record-1")),
            true,
        ),
        decides(
            "c-2-2-7",
            "5.2.7",
            "the action's properties count, to deny",
            &["N13", "N14"],
            Properties,
            evaluation(user("alice"), delete(false), record("record-1")),
            false,
        ),
        decides(
            "c-2-2-8",
            "5.2.8",
            "other properties are accepted",
            &["N13", "R73"],
            Core,
            json!({
                "subject": {"type": "user", "id": "alice", "properties": {"department": "Sales", "role": "manager"}},
                "action": {"name": "read", "properties": {"method": "GET"}},
                "resource": {"type": "record", "id": "record-1", "properties": {"status": "active", "owner": "bob"}}
            }),
            true,
        ),
        decides(
            "c-2-2-9",
            "5.2.9",
            "unknown members are ignored",
            &["R73"],
            Core,
            with(
                with(alice_reads(), "foo", json!("bar")),
                "futureField",
                json!({"nested": true}),
            ),
            true,
        ),
        case(
            "c-2-3-1",
            "5.3.1",
            "the answer has a boolean decision",
            &["R11", "R12", "R70", "N11"],
            Core,
            |ctx| {
                for body in [alice_reads(), bob_writes()] {
                    if let Some(answer) = ctx.ask(ONE, &body) {
                        ctx.decision_of(&answer, "the answer");
                    }
                }
            },
        ),
        case(
            "c-2-3-2",
            "5.3.2",
            "a context in the answer is an object",
            &["N13"],
            Core,
            |ctx| {
                if let Some(answer) = ctx.ask(ONE, &bob_writes())
                    && let Some(context) = answer.get("context")
                {
                    ctx.check
                        .must(context.is_object(), || format!("the context is {context}"));
                }
            },
        ),
        refuses(
            "c-2-4-1.subject",
            "5.4.1",
            "no subject",
            &["R14", "R72"],
            core,
            without(alice_reads(), "subject"),
        ),
        refuses(
            "c-2-4-1.action",
            "5.4.1",
            "no action",
            &["R15", "R72"],
            core,
            without(alice_reads(), "action"),
        ),
        refuses(
            "c-2-4-1.resource",
            "5.4.1",
            "no resource",
            &["R16", "R72"],
            core,
            without(alice_reads(), "resource"),
        ),
        refuses(
            "c-2-4-2.subject-type",
            "5.4.2",
            "a subject without type",
            &["R4", "R5", "R72"],
            core,
            with(alice_reads(), "subject", json!({"id": "alice"})),
        ),
        refuses(
            "c-2-4-2.subject-id",
            "5.4.2",
            "a subject without id",
            &["R4", "R6", "R72"],
            core,
            with(alice_reads(), "subject", json!({"type": "user"})),
        ),
        refuses(
            "c-2-4-2.action-name",
            "5.4.2",
            "an action without name",
            &["R9", "R10", "R72"],
            core,
            with(alice_reads(), "action", json!({})),
        ),
        refuses(
            "c-2-4-2.resource-type",
            "5.4.2",
            "a resource without type",
            &["R7", "R72"],
            core,
            with(alice_reads(), "resource", json!({"id": "record-1"})),
        ),
        refuses(
            "c-2-4-2.resource-id",
            "5.4.2",
            "a resource without id",
            &["R8", "R72"],
            core,
            with(alice_reads(), "resource", json!({"type": "record"})),
        ),
        case(
            "c-2-4-3",
            "5.4.3",
            "a body that is not said to be JSON",
            &["R66", "N12"],
            Core,
            |ctx| {
                for kind in ["text/plain", "application/x-www-form-urlencoded"] {
                    refused_type(ctx, kind);
                }
            },
        ),
        case(
            "c-2-4-4",
            "5.4.4",
            "a body that is not JSON",
            &["R67", "N12"],
            Core,
            |ctx| {
                ctx.refuses_text(ONE, b"{\"subject\": {\"type\": \"user\"", Weight::Must);
            },
        ),
        case(
            "c-2-4-5",
            "5.4.5",
            "an empty body",
            &["R67", "N12"],
            Core,
            |ctx| {
                ctx.refuses_text(ONE, b"", Weight::Must);
            },
        ),
        refuses(
            "c-2-4-6.subject",
            "5.4.6",
            "a subject that is a string",
            &["R4", "R67"],
            core,
            with(alice_reads(), "subject", json!("alice")),
        ),
        refuses(
            "c-2-4-6.action-name",
            "5.4.6",
            "an action's name that is a number",
            &["R9", "R67"],
            core,
            with(alice_reads(), "action", json!({"name": 123})),
        ),
        case(
            "c-2-5-1",
            "5.5.1",
            "X-Request-ID comes back, with a decision and with a refusal",
            &["R75", "R76", "R77", "R78"],
            Core,
            |ctx| {
                for body in [alice_reads(), bob_writes(), bad(ONE)] {
                    echoes(ctx, ONE, &body);
                }
            },
        ),
        case(
            "c-2-5-2",
            "5.5.2",
            "a request without X-Request-ID is answered",
            &["R75"],
            Core,
            |ctx| {
                ctx.decides(ONE, &alice_reads(), true);
            },
        ),
        case(
            "c-2-6",
            "5.6",
            "the same request has the same decision, each time",
            &["N14"],
            Core,
            |ctx| {
                for _ in 0..5 {
                    ctx.decides(ONE, &alice_reads(), true);
                    ctx.decides(ONE, &bob_writes(), false);
                }
            },
        ),
    ]
}

/// Checks that the server rejects a body with this media type with status 400 or 415
/// (Section 5.4.3 of the scenario).
pub(super) fn refused_type(ctx: &mut Ctx<'_>, kind: &str) {
    let body = alice_reads().to_string();
    if let Some(reply) = ctx.send(ONE, &[("content-type", kind)], body.as_bytes()) {
        ctx.check.must([400, 415].contains(&reply.status), || {
            format!(
                "status {} where 400 or 415 is expected, for a body of {kind}",
                reply.status
            )
        });
    }
}

/// Checks that the server returns the request identifier unchanged.
pub(super) fn echoes(ctx: &mut Ctx<'_>, endpoint: Endpoint, body: &Value) {
    let id = ctx.session.fresh_id();
    let sent = [JSON, ("x-request-id", id.as_str())];
    if let Some(reply) = ctx.send(endpoint, &sent, body.to_string().as_bytes()) {
        let got = reply.header("x-request-id");
        ctx.check.must(got == Some(id.as_str()), || {
            format!(
                "X-Request-ID {got:?} where {id:?} is expected, with status {} at {}",
                reply.status,
                endpoint.path()
            )
        });
    }
}

fn batch() -> Vec<Case> {
    use Area::{BatchCore as Core, BatchProperties as Properties};
    let core = (Core, MANY);
    let two = || {
        json!({
            "subject": user("alice"),
            "action": action("read"),
            "evaluations": [{"resource": record("record-1")}, {"resource": record("record-2")}]
        })
    };
    let actions = || {
        json!({
            "subject": user("bob"),
            "resource": record("record-1"),
            "evaluations": [{"action": action("read")}, {"action": action("write")}]
        })
    };
    let active = json!({"type": "record", "id": "record-1", "properties": {"status": "active"}});
    let (first, second) = (active.clone(), active);
    vec![
        case(
            "c-3-2-1",
            "6.2.1",
            "a batch of two resources",
            &["N4", "N6"],
            Core,
            move |ctx| {
                ctx.decides_all(&two(), &[true, true]);
            },
        ),
        case(
            "c-3-2-2",
            "6.2.2",
            "a batch of two actions, each with its decision",
            &["N4", "N6", "N14"],
            Core,
            move |ctx| {
                ctx.decides_all(&actions(), &[true, false]);
            },
        ),
        case(
            "c-3-2-3",
            "6.2.3",
            "each evaluation's resource properties count",
            &["N4", "N13"],
            Properties,
            move |ctx| {
                ctx.decides_all(
                    &json!({"subject": user("alice"), "action": action("write"),
                    "evaluations": [{"resource": first}, {"resource": archived()}]}),
                    &[true, false],
                );
            },
        ),
        case(
            "c-3-2-4",
            "6.2.4",
            "each evaluation's subject properties count",
            &["N4", "N13"],
            Properties,
            |ctx| {
                ctx.decides_all(
                    &json!({"action": action("write"), "resource": archived(),
                    "evaluations": [{"subject": user("alice")}, {"subject": admin()}]}),
                    &[false, true],
                );
            },
        ),
        case(
            "c-3-2-5",
            "6.2.5",
            "a batch without defaults",
            &["N4", "N6", "N14"],
            Core,
            |ctx| {
                ctx.decides_all(
                    &json!({"evaluations": [alice_reads(), bob_writes()]}),
                    &[true, false],
                );
            },
        ),
        case(
            "c-3-2-6",
            "6.2.6",
            "a context inherited, and one given",
            &["N4"],
            Core,
            |ctx| {
                let body = json!({
                    "subject": user("alice"),
                    "action": action("read"),
                    "context": {"time": "2025-06-27T18:03-07:00"},
                    "evaluations": [
                        {"resource": record("record-1")},
                        {"resource": record("record-2"),
                            "context": {"time": "2025-06-27T19:00-07:00", "source": "batch-override"}}
                    ]
                });
                ctx.decides_all(&body, &[true, true]);
            },
        ),
        case(
            "c-3-2-7",
            "6.2.7",
            "all defaults inherited, and one replaced whole",
            &["N4", "R17"],
            Properties,
            move |ctx| {
                ctx.decides_all(
                    &json!({"subject": user("alice"), "action": action("write"), "resource": second,
                    "evaluations": [{}, {"resource": archived()}]}),
                    &[true, false],
                );
            },
        ),
        case(
            "c-3-3-1",
            "6.3.1",
            "as many decisions as evaluations",
            &["N6"],
            Core,
            |ctx| {
                for count in [1, 2, 3, 7] {
                    let items = vec![alice_reads(); count];
                    let got = ctx.batch(&json!({"evaluations": items}));
                    ctx.check
                        .must(got.as_ref().is_none_or(|got| got.len() == count), || {
                            format!(
                                "{:?} decisions for {count} evaluations",
                                got.map(|got| got.len())
                            )
                        });
                }
            },
        ),
        case(
            "c-3-3-2",
            "6.3.2",
            "decisions in the order of the evaluations",
            &["N6"],
            Core,
            |ctx| {
                let (yes, no) = (alice_reads(), bob_writes());
                ctx.decides_all(
                    &json!({"evaluations": [yes, no, no]}),
                    &[true, false, false],
                );
                ctx.decides_all(
                    &json!({"evaluations": [no, yes, yes]}),
                    &[false, true, true],
                );
            },
        ),
        case(
            "c-3-3-3",
            "6.3.3",
            "each evaluation has a boolean decision",
            &["R12", "N6"],
            Core,
            |ctx| {
                ctx.batch(&good(MANY));
            },
        ),
        case(
            "c-3-3-4",
            "6.3.4",
            "no top-level decision beside the evaluations",
            &["R18"],
            Core,
            |ctx| {
                ctx.batch(&good(MANY));
            },
        ),
        refuses(
            "c-3-4-1",
            "6.4.1",
            "an evaluation with an incomplete resource",
            &["R8", "R72"],
            core,
            json!({
                "subject": user("alice"), "action": action("read"), "resource": record("record-1"),
                "options": {"evaluations_semantic": "execute_all"},
                "evaluations": [{}, {"resource": {"type": "record"}}]
            }),
        ),
        case(
            "c-3-4-2",
            "6.4.2",
            "no evaluations: a single decision",
            &["N2"],
            Core,
            |ctx| {
                ctx.decides(MANY, &alice_reads(), true);
            },
        ),
        case(
            "c-3-4-3",
            "6.4.3",
            "empty evaluations: a single decision",
            &["N2"],
            Core,
            |ctx| {
                ctx.decides(MANY, &with(alice_reads(), "evaluations", json!([])), true);
            },
        ),
        refuses(
            "c-3-4-4",
            "6.4.4",
            "an evaluation without a resource, and no default",
            &["R17", "R72"],
            core,
            json!({
                "subject": user("alice"), "action": action("read"),
                "options": {"evaluations_semantic": "execute_all"},
                "evaluations": [{"resource": record("record-1")}, {}]
            }),
        ),
        case(
            "c-3-5-1",
            "6.5.1",
            "for information: the semantics that end early",
            &["N5"],
            Core,
            |ctx| {
                for semantic in ["deny_on_first_deny", "permit_on_first_permit"] {
                    let body = with(
                        json!({"evaluations": [alice_reads(), bob_writes(), alice_reads()]}),
                        "options",
                        json!({"evaluations_semantic": semantic}),
                    );
                    if let Some(reply) = ctx.post(MANY, &body) {
                        let count = reply
                            .json()
                            .and_then(|answer| answer["evaluations"].as_array().map(Vec::len));
                        ctx.check.note(match count {
                            Some(count) => {
                                format!("{semantic} is answered with {count} of 3 decisions")
                            }
                            None => format!("{semantic} is answered with status {}", reply.status),
                        });
                    }
                }
            },
        ),
        refuses(
            "c-3-5-2",
            "6.5.2",
            "a semantic that no one defines",
            &["N5", "R67"],
            core,
            json!({
                "subject": user("alice"), "action": action("read"),
                "options": {"evaluations_semantic": "first_applicable"},
                "evaluations": [{"resource": record("record-1")}, {"resource": record("record-2")}]
            }),
        ),
    ]
}

fn search() -> Vec<Case> {
    use Area::{SearchCore as Core, SearchProperties as Properties};
    use Kind::{Action, Resource, Subject};
    let who = || good(Endpoint::Search(Subject));
    let which = || good(Endpoint::Search(Resource));
    let what = || good(Endpoint::Search(Action));
    let at = |kind| (Core, Endpoint::Search(kind));
    let limited = move || with(who(), "page", json!({"limit": 1}));
    let mut cases = vec![
        case(
            "c-4-2-1",
            "7.2.1",
            "who can read record-1",
            &["R33", "R34"],
            Core,
            move |ctx| {
                ctx.finds(Subject, &who(), &["alice", "bob"]);
            },
        ),
        case(
            "c-4-2-2",
            "7.2.2",
            "the same with a context",
            &["R33", "N13"],
            Core,
            move |ctx| {
                ctx.finds(
                    Subject,
                    &with(who(), "context", context()),
                    &["alice", "bob"],
                );
            },
        ),
        case(
            "c-4-2-3",
            "7.2.3",
            "a subject's id is ignored",
            &["R37"],
            Core,
            move |ctx| {
                same_with_id(ctx, Subject, &who(), user("alice"));
            },
        ),
        case(
            "c-4-2-4",
            "7.2.4",
            "who can write an archived record",
            &["R33", "N13"],
            Properties,
            |ctx| {
                ctx.finds(
                    Subject,
                    &evaluation(json!({"type": "user"}), action("write"), archived()),
                    &["bob"],
                );
            },
        ),
        case(
            "c-4-3-1",
            "7.3.1",
            "what alice can read",
            &["R33", "R34"],
            Core,
            move |ctx| {
                ctx.finds(Resource, &which(), &["record-1", "record-2"]);
            },
        ),
        case(
            "c-4-3-2",
            "7.3.2",
            "the same with a context",
            &["R33", "N13"],
            Core,
            move |ctx| {
                ctx.finds(
                    Resource,
                    &with(which(), "context", context()),
                    &["record-1", "record-2"],
                );
            },
        ),
        case(
            "c-4-3-3",
            "7.3.3",
            "a resource's id is ignored",
            &["R44"],
            Core,
            move |ctx| {
                same_with_id(ctx, Resource, &which(), record("record-1"));
            },
        ),
        case(
            "c-4-3-4",
            "7.3.4",
            "what an admin can write",
            &["R33", "N13"],
            Properties,
            |ctx| {
                ctx.finds(
                    Resource,
                    &evaluation(admin(), action("write"), json!({"type": "record"})),
                    &["record-2"],
                );
            },
        ),
        case(
            "c-4-4-1",
            "7.4.1",
            "what alice can do with record-1",
            &["R33", "R34"],
            Core,
            move |ctx| {
                ctx.finds(Action, &what(), &["read", "write"]);
            },
        ),
        case(
            "c-4-4-2",
            "7.4.2",
            "the same with a context",
            &["R33", "N13"],
            Core,
            move |ctx| {
                ctx.finds(
                    Action,
                    &with(what(), "context", context()),
                    &["read", "write"],
                );
            },
        ),
        case(
            "c-4-4-3",
            "7.4.3",
            "what an admin can do with an archived record",
            &["R33", "N13"],
            Properties,
            |ctx| {
                ctx.finds(
                    Action,
                    &json!({"subject": admin(), "resource": archived()}),
                    &["write"],
                );
            },
        ),
        case(
            "c-4-5-1",
            "7.5.1",
            "a limit is accepted",
            &["N8", "R30"],
            Core,
            move |ctx| {
                ctx.search(Subject, &limited());
            },
        ),
        case(
            "c-4-5-2",
            "7.5.2",
            "a token is accepted",
            &["R30", "N8"],
            Core,
            move |ctx| {
                let Some((_, answer)) = ctx.search(Subject, &limited()) else {
                    return;
                };
                let token = ctx.page_of(&answer);
                if token.is_empty() {
                    ctx.check.skip("the first answer holds everything");
                    return;
                }
                let next = with(who(), "page", json!({"limit": 1, "token": token}));
                if let Some((_, answer)) = ctx.search(Subject, &next) {
                    ctx.check
                        .must(answer.get("page").is_some(), || "no page object".to_owned());
                }
            },
        ),
        case(
            "c-4-5-3",
            "7.5.3",
            "the form of an answer's page",
            &["R30"],
            Core,
            move |ctx| {
                // `Ctx::search` checks the type of each member of a page.
                for body in [who(), limited()] {
                    ctx.search(Subject, &body);
                }
            },
        ),
        case(
            "c-4-5-4",
            "7.5.4",
            "everything in one answer, or a token",
            &["R21", "R29"],
            Core,
            move |ctx| {
                if let Some((results, answer)) = ctx.search(Subject, &limited())
                    && ctx.page_of(&answer).is_empty()
                {
                    let names = names(Subject, &results);
                    ctx.check.must(
                        ["alice", "bob"]
                            .iter()
                            .all(|one| names.iter().any(|name| name == one)),
                        || format!("{names:?} without a token, though there are more"),
                    );
                }
            },
        ),
    ];
    let nobody = || user("nonexistent-user");
    cases.extend([
        empty(
            "c-4-6-1.action",
            "7.6.1",
            "actions of an unknown subject",
            Action,
            with(what(), "subject", nobody()),
        ),
        empty(
            "c-4-6-1.resource",
            "7.6.1",
            "resources of an unknown subject",
            Resource,
            with(which(), "subject", nobody()),
        ),
        empty(
            "c-4-6-1.subject",
            "7.6.1",
            "subjects for an unknown resource",
            Subject,
            with(who(), "resource", record("nonexistent-record")),
        ),
        empty(
            "c-4-6-2.subject",
            "7.6.2",
            "subjects of an unknown type",
            Subject,
            with(who(), "subject", json!({"type": "spaceship"})),
        ),
        empty(
            "c-4-6-2.resource",
            "7.6.2",
            "resources of an unknown type",
            Resource,
            with(which(), "resource", json!({"type": "spaceship"})),
        ),
        empty(
            "c-4-6-2.action",
            "7.6.2",
            "actions on an unknown type",
            Action,
            with(
                what(),
                "resource",
                json!({"type": "spaceship", "id": "one"}),
            ),
        ),
        refuses(
            "c-4-7-1.subject",
            "7.7.1",
            "a subject search without action",
            &["R38", "R72"],
            at(Subject),
            without(who(), "action"),
        ),
        refuses(
            "c-4-7-1.resource",
            "7.7.1",
            "a resource search without subject",
            &["R40", "R72"],
            at(Resource),
            without(which(), "subject"),
        ),
        refuses(
            "c-4-7-1.action",
            "7.7.1",
            "an action search without resource",
            &["R46", "R72"],
            at(Action),
            without(what(), "resource"),
        ),
        refuses(
            "c-4-7-2.subject",
            "7.7.2",
            "a subject search on a resource without id",
            &["R8", "R39", "R72"],
            at(Subject),
            with(who(), "resource", json!({"type": "record"})),
        ),
        refuses(
            "c-4-7-2.resource",
            "7.7.2",
            "a resource search for a subject without id",
            &["R6", "R40", "R72"],
            at(Resource),
            with(which(), "subject", json!({"type": "user"})),
        ),
        refuses(
            "c-4-7-2.action",
            "7.7.2",
            "an action search for a subject without id",
            &["R6", "R45", "R72"],
            at(Action),
            with(what(), "subject", json!({"type": "user"})),
        ),
    ]);
    cases
}

/// Checks that a search ignores the `id` in the request, so that the results are the
/// same without it (Sections 7.2.3 and 7.3.3 of the scenario).
fn same_with_id(ctx: &mut Ctx<'_>, kind: Kind, plain: &Value, given: Value) {
    let request = with(plain.clone(), kind.member(), given);
    let Some(without) = ctx.search_all(kind, plain) else {
        return;
    };
    let Some(with) = ctx.search_all(kind, &request) else {
        return;
    };
    let set = |names: Vec<String>| names.into_iter().collect::<BTreeSet<_>>();
    let (without, with) = (set(without), set(with));
    ctx.check.must(with == without, || {
        format!("{with:?} with an id, {without:?} without")
    });
    let least: &[&str] = if kind == Kind::Subject {
        &["alice", "bob"]
    } else {
        &["record-1"]
    };
    ctx.check.must(
        least.iter().all(|one| with.iter().any(|name| name == one)),
        || format!("{with:?} does not hold all of {least:?}"),
    );
}

/// Returns a case that expects a valid response, whatever results it contains
/// (Section 7.6 of the scenario).
fn empty(
    id: &'static str,
    section: &'static str,
    title: &'static str,
    kind: Kind,
    body: Value,
) -> Case {
    case(id, section, title, &["R33"], Area::SearchCore, move |ctx| {
        ctx.search(kind, &body);
    })
}

fn transport_and_discovery() -> Vec<Case> {
    use Area::{BasicCore as Core, Discovery};
    vec![
        case(
            "c-5-1",
            "8 (1)",
            "https, with application/json",
            &["R65", "R66", "R79"],
            Core,
            |ctx| {
                for endpoint in ctx.offered() {
                    ctx.answers(endpoint, &good(endpoint));
                }
                if ctx.settings.base_url.starts_with("http://") {
                    ctx.check
                        .note("tested over plain http: the server's TLS was not");
                }
            },
        ),
        case(
            "c-5-2",
            "8 (2)",
            "every success is 200 with application/json",
            &["N11", "R70"],
            Core,
            |ctx| {
                for endpoint in ctx.offered() {
                    ctx.answers(endpoint, &good(endpoint));
                }
            },
        ),
        case(
            "c-5-3",
            "8 (3)",
            "every API refuses a request without subject",
            &["R14", "R35", "R40", "R45", "R72"],
            Core,
            |ctx| {
                for endpoint in ctx.offered() {
                    ctx.refuses(endpoint, &bad(endpoint));
                }
            },
        ),
        case(
            "c-5-4",
            "8 (4)",
            "every API gives X-Request-ID back",
            &["R76", "R77", "R78"],
            Core,
            |ctx| {
                for endpoint in ctx.offered() {
                    echoes(ctx, endpoint, &good(endpoint));
                }
            },
        ),
        case(
            "c-5-5",
            "8 (5)",
            "every API ignores unknown members",
            &["R73"],
            Core,
            |ctx| {
                for endpoint in ctx.offered() {
                    let body = with(good(endpoint), "futureField", json!({"nested": [1, null]}));
                    ctx.answers(endpoint, &body);
                }
            },
        ),
        case(
            "c-6-2",
            "9.2",
            "metadata: 200, application/json, an object",
            &["R47", "R55", "R57", "R58"],
            Discovery,
            |ctx| {
                metadata(ctx);
            },
        ),
        case(
            "c-6-3",
            "9.3",
            "metadata: the identifier and the evaluation endpoint",
            &["R48", "R49", "R61"],
            Discovery,
            |ctx| {
                let Some(metadata) = metadata(ctx) else {
                    return;
                };
                let named = &metadata["policy_decision_point"];
                let expected = &ctx.session.identifier;
                ctx.check.must(named.as_str() == Some(expected), || {
                    format!("policy_decision_point {named} where {expected} is expected")
                });
                let https = |url: &Value| {
                    url.as_str()
                        .is_some_and(|url| url.starts_with("https://") && url.len() > 8)
                };
                ctx.check.must(https(named) && !named.to_string().contains(['?', '#']), || {
                format!("policy_decision_point {named} is no https URL without query and fragment")
            });
                let endpoint = &metadata["access_evaluation_endpoint"];
                ctx.check.must(https(endpoint), || {
                    format!("access_evaluation_endpoint {endpoint} is no https URL")
                });
            },
        ),
        case(
            "c-6-4",
            "9.4, 9.5",
            "metadata: the optional members",
            &["N9", "R58"],
            Discovery,
            |ctx| {
                let Some(metadata) = metadata(ctx) else {
                    return;
                };
                for endpoint in ENDPOINTS {
                    if let Some(url) = metadata.get(endpoint.parameter()) {
                        ctx.check.must(
                            url.as_str().is_some_and(|url| url.starts_with("https://")),
                            || format!("{} {url} is no https URL", endpoint.parameter()),
                        );
                    }
                }
                if let Some(capabilities) = metadata.get("capabilities") {
                    let strings = capabilities
                        .as_array()
                        .is_some_and(|all| all.iter().all(Value::is_string));
                    ctx.check.must(strings, || {
                        format!("capabilities {capabilities} is no array of strings")
                    });
                }
            },
        ),
        case(
            "c-6-6",
            "9.6",
            "the metadata is there",
            &["R47", "R55", "R56"],
            Discovery,
            |ctx| match ctx.session.unpublished() {
                // Section 9 only recommends metadata.
                Some(status) => ctx.check.should(false, || {
                    format!("no metadata (status {status}), so the APIs are at the default paths")
                }),
                None => {
                    metadata(ctx);
                }
            },
        ),
    ]
}

/// Returns the metadata after checking the form of its response. If the server has
/// no metadata, marks the case as skipped. Only the case `c-6-6` warns about missing
/// metadata.
pub(super) fn metadata(ctx: &mut Ctx<'_>) -> Option<Value> {
    if let Some(status) = ctx.session.unpublished() {
        ctx.check
            .skip(format!("the server has no metadata (status {status})"));
        return None;
    }
    match ctx.session.metadata.clone() {
        Ok(reply) => ctx.success(&reply, "the metadata"),
        Err(why) => {
            ctx.check.say(Weight::Must, format!("no metadata: {why}"));
            None
        }
    }
}
