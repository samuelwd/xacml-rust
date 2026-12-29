//! Our own cases on the Access Evaluation API (`AR-E`).

use serde_json::{Value, json};

use super::{
    Area, Case, Endpoint, action, alice_reads, case, evaluation, protocol::either, record,
    resource, subject, user, with,
};

const ONE: Endpoint = Endpoint::Evaluation;
const CORE: Area = Area::BasicCore;

fn carol(name: &str, resource: Value) -> Value {
    evaluation(subject("member", "carol"), action(name), resource)
}

pub(super) fn cases() -> Vec<Case> {
    let folder = || resource("folder", "folder-01");
    let contexts = || {
        [
            None,
            Some(json!({})),
            Some(json!({"time": "2025-06-27T18:03-07:00"})),
        ]
    };
    vec![
        case(
            "AR-E01",
            "scenario 4.4",
            "the fixture's other rules on identifiers",
            &["N14"],
            CORE,
            move |ctx| {
                for (who, what, which, expected) in [
                    ("alice", "write", "record-1", true),
                    ("bob", "read", "record-1", true),
                    ("alice", "read", "record-2", true),
                    ("bob", "write", "record-1", false),
                ] {
                    for context in contexts() {
                        let mut body = evaluation(user(who), action(what), record(which));
                        if let Some(context) = context {
                            body["context"] = context;
                        }
                        ctx.decides(ONE, &body, expected);
                    }
                }
            },
        ),
        case(
            "AR-E02",
            "5.1, 5.2",
            "an identifier holds within its type",
            &["R5", "R7", "N14"],
            CORE,
            |ctx| {
                for (body, expected) in [
                    (
                        evaluation(
                            subject("robot", "alice"),
                            action("read"),
                            record("record-1"),
                        ),
                        false,
                    ),
                    (
                        evaluation(
                            user("alice"),
                            action("read"),
                            resource("folder", "record-1"),
                        ),
                        false,
                    ),
                    (
                        evaluation(
                            user("carol"),
                            action("open"),
                            resource("folder", "folder-01"),
                        ),
                        false,
                    ),
                    (alice_reads(), true),
                ] {
                    ctx.decides(ONE, &body, expected);
                }
            },
        )
        .on_reference(),
        case(
            "AR-E03",
            "5.1, 5.2, 5.3",
            "identifiers are compared exactly",
            &["R6", "R8", "R10"],
            CORE,
            |ctx| {
                for (who, what, which) in [
                    ("Alice", "read", "record-1"),
                    ("alice ", "read", "record-1"),
                    ("alice\u{0}", "read", "record-1"),
                    ("alic\u{435}", "read", "record-1"),
                    ("alice", "Read", "record-1"),
                ] {
                    ctx.decides(
                        ONE,
                        &evaluation(user(who), action(what), record(which)),
                        false,
                    );
                }
            },
        )
        .on_reference(),
        case(
            "AR-E04",
            "5.4",
            "the context reaches the decision",
            &["N13"],
            CORE,
            move |ctx| {
                let body = |context| with(carol("approve", folder()), "context", context);
                ctx.decides(ONE, &body(json!({"emergency": true})), true);
                for context in [
                    json!({"emergency": false}),
                    json!({"emergency": "true"}),
                    json!({"emergency": 1}),
                    json!({}),
                ] {
                    ctx.decides(ONE, &body(context), false);
                }
                ctx.decides(ONE, &carol("approve", folder()), false);
            },
        )
        .on_reference(),
        case(
            "AR-E05",
            "5.1.1",
            "properties arrive whole: objects, arrays, null and numbers",
            &["N13"],
            Area::BasicProperties,
            |ctx| {
                let book = json!({"title": "AuthZEN in Action", "isbn": "978-0593383322"});
                let tags = json!(["a", null, 1.5, {"b": false}]);
                let body = |book: &Value, tags: &Value| {
                    let mut document = resource("document", "novel");
                    document["properties"] = json!({"library_record": book, "tags": tags});
                    carol("lend", document)
                };
                ctx.decides(ONE, &body(&book, &tags), true);
                for other in [
                    json!(["a", 1.5, {"b": false}]),
                    json!(["a", null, 1.5, {"b": 0}]),
                    json!([null, "a", 1.5, {"b": false}]),
                    json!(["a", null, 1.25, {"b": false}]),
                    json!({"0": "a"}),
                ] {
                    ctx.decides(ONE, &body(&book, &other), false);
                }
                ctx.decides(ONE, &body(&with(book, "edition", json!(2)), &tags), false);
            },
        )
        .on_reference(),
        case(
            "AR-E09",
            "5.1.1, 11.5",
            "a property whose value is null",
            &["R87", "N13"],
            CORE,
            |ctx| {
                // To be left out by the sender, and a value like others to the receiver.
                let mut body = alice_reads();
                body["subject"]["properties"] = json!({"nickname": null});
                if let Some(reply) = ctx.post(ONE, &body) {
                    if reply.status == 400 {
                        ctx.check.should(false, || "refused".to_owned());
                    } else if let Some(answer) = ctx.success(&reply, "a null property") {
                        let decision = ctx.decision_of(&answer, "the answer");
                        ctx.check
                            .must(decision != Some(false), || "a deny".to_owned());
                    }
                }
            },
        ),
        case(
            "AR-E06",
            "7.2.1, 10.1.2",
            "an evaluation that fails is no permit",
            &["R13", "N7", "N12"],
            CORE,
            |ctx| {
                let body = evaluation(user("alice"), action("break"), record("record-1"));
                let Some(reply) = ctx.post(ONE, &body) else {
                    return;
                };
                if reply.status == 200 {
                    if let Some(answer) = ctx.success(&reply, "an evaluation that fails") {
                        let decision = ctx.decision_of(&answer, "the answer");
                        ctx.check
                            .must(decision != Some(true), || "a permit".to_owned());
                    }
                    ctx.check.note("answered with a deny");
                } else {
                    ctx.check.must(reply.status >= 500, || {
                        format!("status {}, though the request is right", reply.status)
                    });
                    ctx.check
                        .note(format!("answered with status {}", reply.status));
                }
            },
        )
        .on_reference(),
        case(
            "AR-E07",
            "6.1, 7.1",
            "evaluations sent to the API for one",
            &["R73"],
            CORE,
            |ctx| {
                let body = with(
                    alice_reads(),
                    "evaluations",
                    json!([{"action": action("write")}]),
                );
                if let Some(reply) = ctx.post(ONE, &body) {
                    either(ctx, &reply, true, "evaluations at the wrong API");
                }
            },
        ),
        case(
            "AR-E08",
            "5.5.1",
            "the reason the policy gives",
            &["N13"],
            CORE,
            move |ctx| {
                if let Some(answer) = ctx.ask(ONE, &carol("approve", folder())) {
                    let decision = ctx.decision_of(&answer, "the answer");
                    ctx.check
                        .must(decision != Some(true), || "a permit".to_owned());
                    ctx.check.note(match answer.get("context") {
                        Some(context) => format!("passed on: {context}"),
                        None => "not passed on".to_owned(),
                    });
                }
            },
        )
        .on_reference(),
    ]
}
