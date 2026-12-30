//! This project's own cases for the Access Evaluations API (`AR-B`).

use serde_json::{Value, json};

use super::{
    Area, Case, Ctx, Endpoint, action, alice_reads, bob_writes, case, evaluation,
    protocol::{either, harmless},
    record, resource, subject, user, with, without,
};
use crate::report::{Weight, brief};

const MANY: Endpoint = Endpoint::Evaluations;
const CORE: Area = Area::BatchCore;

/// Returns a batch without defaults.
fn all(items: Value) -> Value {
    json!({ "evaluations": items })
}

fn under(semantic: Value, items: Value) -> Value {
    with(
        all(items),
        "options",
        json!({ "evaluations_semantic": semantic }),
    )
}

fn fails() -> Value {
    evaluation(user("alice"), action("break"), record("record-1"))
}

pub(super) fn cases() -> Vec<Case> {
    let mut cases = defaults();
    cases.extend(order_and_options());
    cases.extend(semantics());
    cases.extend(refusals());
    cases
}

fn defaults() -> Vec<Case> {
    vec![
        case("AR-B01", "7.1.1", "each member's default is used, and overridden", &["N4", "R17"], CORE, |ctx| {
            let base = |member: &str, default: Value, items: Value| {
                let mut body = with(alice_reads(), "evaluations", items);
                body[member] = default;
                body
            };
            for body in [
                base("subject", user("bob"), json!([{"action": action("write")}, {"action": action("write"), "subject": user("alice")}])),
                base("action", action("write"), json!([{"subject": user("bob")}, {"subject": user("bob"), "action": action("read")}])),
                base("resource", json!({"type": "nothing", "id": "record-1"}), json!([{}, {"resource": record("record-1")}])),
            ] {
                ctx.decides_all(&body, &[false, true]);
            }
        })
        .on_reference(),
        case("AR-B02", "7.1.1", "a member that is given replaces the default whole", &["N4"], Area::BatchProperties, |ctx| {
            let archived = json!({"type": "record", "id": "record-1", "properties": {"status": "archived"}});
            // If the default's properties were kept, the second evaluation would
            // be denied.
            ctx.decides_all(
                &json!({"subject": user("alice"), "action": action("write"), "resource": archived,
                    "evaluations": [{}, {"resource": record("record-1")}]}),
                &[false, true],
            );
            let admin = json!({"type": "user", "id": "alice", "properties": {"role": "admin"}});
            // If the default's role were kept, the second evaluation would be
            // permitted.
            ctx.decides_all(
                &json!({"subject": admin, "action": action("write"),
                    "resource": {"type": "record", "id": "record-2", "properties": {"status": "archived"}},
                    "evaluations": [{}, {"subject": user("alice")}]}),
                &[true, false],
            );
        }),
        case("AR-B03", "7.1.1", "the default context is used, and replaced whole", &["N4"], CORE, |ctx| {
            ctx.decides_all(
                &json!({"subject": subject("member", "carol"), "action": action("approve"), "resource": resource("folder", "folder-01"),
                    "context": {"emergency": true},
                    "evaluations": [{}, {"context": {}}, {"context": {"time": "now"}}, {"context": {"emergency": true}}, {}]}),
                &[true, false, false, true, true],
            );
        })
        .on_reference(),
        // The specification leaves this open. A server may reject the null,
        // treat the member as absent, or deny the evaluation because it can't be
        // evaluated.
        case("AR-B04", "7.1.1, 11.5", "null in place of a member that has a default", &["N4", "R87"], CORE, |ctx| {
            for member in ["subject", "action", "resource", "context"] {
                let mut item = json!({});
                item[member] = json!(null);
                let body = with(with(alice_reads(), "context", json!({})), "evaluations", json!([item]));
                if let Some(reply) = ctx.post(MANY, &body) {
                    if reply.status == 400 {
                        ctx.check.note(format!("{member}: refused"));
                    } else if let Some(answer) = ctx.success(&reply, "null") {
                        let got = ctx.batch_of(&answer);
                        match got.as_deref() {
                            Some([true]) => ctx.check.note(format!("{member}: the default is used")),
                            Some([false]) => ctx.check.note(format!("{member}: the evaluation is denied")),
                            Some(other) => ctx.check.say(Weight::Must, format!("{other:?} for {member}, which is one evaluation")),
                            // `batch_of` has already reported the fault.
                            None => {}
                        }
                    }
                }
            }
        }),
        case("AR-B05", "7.1.1", "an incomplete default that no evaluation uses", &["R17", "R72"], CORE, |ctx| {
            let body = with(all(json!([alice_reads(), bob_writes()])), "resource", json!({"type": "record"}));
            let Some(reply) = ctx.post(MANY, &body) else { return };
            if reply.status == 400 {
                ctx.check.note("refused");
            } else if let Some(answer) = ctx.success(&reply, "an incomplete default") {
                let got = ctx.batch_of(&answer);
                ctx.check.must(got.as_ref().is_none_or(|got| *got == [true, false]), || format!("{got:?}"));
                ctx.check.note("accepted");
            }
        }),
    ]
}

fn order_and_options() -> Vec<Case> {
    vec![
        case(
            "AR-B06",
            "7.2",
            "a hundred evaluations, each in its place",
            &["N6"],
            CORE,
            |ctx| {
                let yes = |at: usize| at.is_multiple_of(3) || at.is_multiple_of(7);
                let items: Vec<Value> = (0..100)
                    .map(|at| if yes(at) { alice_reads() } else { bob_writes() })
                    .collect();
                let expected: Vec<bool> = (0..100).map(yes).collect();
                ctx.decides_all(&all(json!(items)), &expected);
            },
        ),
        case(
            "AR-B07",
            "7.1",
            "an array of one is a batch",
            &["N2", "N6"],
            CORE,
            |ctx| {
                ctx.decides_all(&all(json!([bob_writes()])), &[false]);
                ctx.decides_all(
                    &with(bob_writes(), "evaluations", json!([alice_reads()])),
                    &[true],
                );
            },
        ),
        case(
            "AR-B08",
            "10.1.1",
            "unknown members of an evaluation are ignored",
            &["R73"],
            CORE,
            |ctx| {
                let mut one = alice_reads();
                one["evaluations"] = json!([bob_writes()]);
                one["options"] = json!({"evaluations_semantic": "no such semantic"});
                one["decision"] = json!(false);
                ctx.decides_all(&all(json!([one, bob_writes()])), &[true, false]);
            },
        ),
        case(
            "AR-B09",
            "7.1.2",
            "options that say nothing on semantics",
            &["N5", "R73"],
            CORE,
            |ctx| {
                for options in [
                    json!({}),
                    json!({"another_option": "value"}),
                    json!({"Evaluations_Semantic": "deny_on_first_deny"}),
                ] {
                    let body = with(
                        all(json!([bob_writes(), alice_reads(), bob_writes()])),
                        "options",
                        options,
                    );
                    ctx.decides_all(&body, &[false, true, false]);
                }
            },
        ),
        case(
            "AR-B10",
            "7.1",
            "options without evaluations: a single decision",
            &["N2"],
            CORE,
            |ctx| {
                for semantic in [
                    "execute_all",
                    "deny_on_first_deny",
                    "permit_on_first_permit",
                ] {
                    let body = with(
                        alice_reads(),
                        "options",
                        json!({"evaluations_semantic": semantic}),
                    );
                    if let Some(reply) = ctx.post(MANY, &body) {
                        if semantic == "execute_all" {
                            ctx.permits(&reply, semantic);
                        } else {
                            either(ctx, &reply, true, semantic);
                        }
                    }
                }
            },
        ),
        case(
            "AR-B11",
            "11.7",
            "ten thousand evaluations do no harm",
            &["R88"],
            CORE,
            |ctx| {
                let items = vec![json!({}); 10_000];
                let body = with(alice_reads(), "evaluations", json!(items)).to_string();
                // A server may reject the batch, but Section 7.2 doesn't allow a
                // success that lacks some of the decisions.
                if let Some(reply) = harmless(ctx, "10,000 evaluations", MANY, &body)
                    && let Some(answer) = ctx.success(&reply, "10,000 evaluations")
                    && let Some(got) = ctx.batch_of(&answer)
                {
                    let permits = got.iter().filter(|decision| **decision).count();
                    ctx.check
                        .must((got.len(), permits) == (10_000, 10_000), || {
                            format!(
                                "{} decisions and {permits} permits for 10,000 permits",
                                got.len()
                            )
                        });
                }
            },
        ),
    ]
}

/// Tests a semantic that ends the batch early (Section 7.1.2.1). The response
/// may end with the deciding evaluation, as in the examples of the
/// specification. If it also contains later evaluations, the case gets a
/// warning. A server that doesn't support the semantic must return 400, which
/// is a warning too.
fn ends(ctx: &mut Ctx<'_>, semantic: &str, items: &Value, whole: &[bool]) {
    let stop = semantic == "permit_on_first_permit";
    let short = whole
        .iter()
        .position(|one| *one == stop)
        .map_or(whole, |at| &whole[..=at]);
    let Some(reply) = ctx.post(MANY, &under(json!(semantic), items.clone())) else {
        return;
    };
    if reply.status == 400 {
        ctx.check.should(false, || {
            format!("{semantic} is not supported: {}", brief(&reply.text()))
        });
        return;
    }
    let Some(answer) = ctx.success(&reply, semantic) else {
        return;
    };
    let Some(got) = ctx.batch_of(&answer) else {
        return;
    };
    ctx.check.must(got == short || got == whole, || {
        format!("{got:?}, neither {short:?} nor {whole:?}")
    });
    if short != whole {
        ctx.check.should(got == short, || {
            "goes on after the deciding evaluation".to_owned()
        });
    }
}

fn semantics() -> Vec<Case> {
    vec![
        case(
            "AR-B12",
            "7.1.2.1",
            "execute_all, said and unsaid, is the same",
            &["N5"],
            CORE,
            |ctx| {
                let items = json!([bob_writes(), alice_reads(), bob_writes(), alice_reads()]);
                ctx.decides_all(
                    &under(json!("execute_all"), items.clone()),
                    &[false, true, false, true],
                );
                ctx.decides_all(&all(items), &[false, true, false, true]);
            },
        ),
        case(
            "AR-B13",
            "7.1.2.1",
            "deny_on_first_deny",
            &["N5"],
            CORE,
            |ctx| {
                for (items, whole) in [
                    (
                        json!([alice_reads(), bob_writes(), alice_reads()]),
                        [true, false, true],
                    ),
                    (
                        json!([bob_writes(), alice_reads(), alice_reads()]),
                        [false, true, true],
                    ),
                    (
                        json!([alice_reads(), alice_reads(), alice_reads()]),
                        [true, true, true],
                    ),
                    (
                        json!([alice_reads(), alice_reads(), bob_writes()]),
                        [true, true, false],
                    ),
                ] {
                    ends(ctx, "deny_on_first_deny", &items, &whole);
                }
            },
        ),
        case(
            "AR-B14",
            "7.1.2.1",
            "permit_on_first_permit",
            &["N5"],
            CORE,
            |ctx| {
                for (items, whole) in [
                    (
                        json!([bob_writes(), alice_reads(), bob_writes()]),
                        [false, true, false],
                    ),
                    (
                        json!([alice_reads(), bob_writes(), bob_writes()]),
                        [true, false, false],
                    ),
                    (
                        json!([bob_writes(), bob_writes(), bob_writes()]),
                        [false, false, false],
                    ),
                    (
                        json!([bob_writes(), bob_writes(), alice_reads()]),
                        [false, false, true],
                    ),
                ] {
                    ends(ctx, "permit_on_first_permit", &items, &whole);
                }
            },
        ),
        case(
            "AR-B15",
            "7.2.1",
            "one evaluation fails: it is a deny, and the others stand",
            &["R13", "N7"],
            CORE,
            |ctx| {
                let body = all(json!([alice_reads(), fails(), alice_reads(), bob_writes()]));
                let Some(reply) = ctx.post(MANY, &body) else {
                    return;
                };
                if reply.status >= 500 {
                    ctx.check.should(false, || {
                        format!("status {} for the whole batch", reply.status)
                    });
                } else if let Some(answer) = ctx.success(&reply, "a batch with a failure") {
                    let got = ctx.batch_of(&answer);
                    ctx.check.must(
                        got.as_ref()
                            .is_none_or(|got| *got == [true, false, true, false]),
                        || format!("{got:?}"),
                    );
                }
            },
        )
        .on_reference(),
        case(
            "AR-B16",
            "7.1.2.1",
            "a failure ends deny_on_first_deny, and not the other",
            &["R13", "N5", "N7"],
            CORE,
            |ctx| {
                ends(
                    ctx,
                    "deny_on_first_deny",
                    &json!([alice_reads(), fails(), alice_reads()]),
                    &[true, false, true],
                );
                ends(
                    ctx,
                    "permit_on_first_permit",
                    &json!([fails(), alice_reads(), bob_writes()]),
                    &[false, true, false],
                );
            },
        )
        .on_reference(),
        case(
            "AR-B17",
            "7.1.2.1",
            "a semantic is spelled exactly",
            &["N5", "R67"],
            CORE,
            |ctx| {
                for semantic in [
                    "Execute_All",
                    "EXECUTE_ALL",
                    "execute-all",
                    "execute_all ",
                    "deny_on_first_permit",
                ] {
                    ctx.refuses(MANY, &under(json!(semantic), json!([alice_reads()])));
                }
                for semantic in [
                    json!(1),
                    json!(true),
                    json!(["execute_all"]),
                    json!({"execute_all": true}),
                ] {
                    ctx.refuses(MANY, &under(semantic, json!([alice_reads()])));
                }
                if let Some(reply) = ctx.post(MANY, &under(json!(""), json!([alice_reads()]))) {
                    ctx.check.should(reply.status == 400, || {
                        format!(
                            "status {} where 400 is expected, for an empty string",
                            reply.status
                        )
                    });
                }
            },
        ),
        case(
            "AR-B18",
            "7.1.2.1",
            "an unknown semantic without evaluations",
            &["N2", "N5"],
            CORE,
            |ctx| {
                let body = with(
                    alice_reads(),
                    "options",
                    json!({"evaluations_semantic": "first_applicable"}),
                );
                if let Some(reply) = ctx.post(MANY, &body) {
                    either(ctx, &reply, true, "an unknown semantic");
                }
            },
        ),
    ]
}

fn refusals() -> Vec<Case> {
    vec![
        case(
            "AR-B19",
            "7.1.1",
            "an evaluation that lacks a member with no default",
            &["R17", "R72"],
            CORE,
            |ctx| {
                for member in ["subject", "action", "resource"] {
                    let lacking = without(alice_reads(), member);
                    for items in [
                        json!([lacking]),
                        json!([lacking, alice_reads()]),
                        json!([alice_reads(), bob_writes(), lacking]),
                    ] {
                        ctx.refuses(MANY, &all(items));
                    }
                }
            },
        ),
        case(
            "AR-B20",
            "10.1.1",
            "an evaluation with an incomplete member, whatever the default",
            &["R5", "R6", "R7", "R8", "R10", "R72"],
            CORE,
            |ctx| {
                for (member, part) in [
                    ("subject", json!({"type": "user"})),
                    ("subject", json!({"id": "alice"})),
                    ("action", json!({})),
                    ("resource", json!({"id": "record-1"})),
                ] {
                    let mut item = json!({});
                    item[member] = part;
                    ctx.refuses(MANY, &with(alice_reads(), "evaluations", json!([{}, item])));
                }
            },
        ),
        case(
            "AR-B21",
            "10.1.1",
            "an incomplete evaluation under the other semantics",
            &["N5", "R72"],
            CORE,
            |ctx| {
                // A server that doesn't support the semantic returns 400 too.
                let lacking = without(alice_reads(), "resource");
                for (semantic, first) in [
                    ("deny_on_first_deny", bob_writes()),
                    ("permit_on_first_permit", alice_reads()),
                ] {
                    ctx.refuses(MANY, &under(json!(semantic), json!([first, lacking])));
                }
            },
        ),
        case(
            "AR-B22",
            "7.1",
            "no evaluations, and no whole request either",
            &["N2", "R72"],
            CORE,
            |ctx| {
                for member in ["subject", "action", "resource"] {
                    let lacking = without(alice_reads(), member);
                    ctx.refuses(MANY, &lacking);
                    ctx.refuses(MANY, &with(lacking, "evaluations", json!([])));
                }
                ctx.refuses(MANY, &json!({}));
            },
        ),
        case(
            "AR-B23",
            "7.1",
            "evaluations, their items and options of the wrong type",
            &["R67"],
            CORE,
            |ctx| {
                for value in [
                    json!({}),
                    json!({"0": alice_reads()}),
                    json!("[]"),
                    json!(1),
                    json!(true),
                ] {
                    ctx.refuses(MANY, &with(alice_reads(), "evaluations", value));
                }
                for item in [json!(null), json!([]), json!("x"), json!(1), json!(true)] {
                    ctx.refuses(MANY, &with(alice_reads(), "evaluations", json!([{}, item])));
                }
                for options in [json!([]), json!("execute_all"), json!(1), json!(true)] {
                    ctx.refuses(MANY, &with(all(json!([alice_reads()])), "options", options));
                }
            },
        ),
        case(
            "AR-B24",
            "10.1.1",
            "a wrong type inside an evaluation",
            &["R67"],
            CORE,
            |ctx| {
                for (path, value) in [
                    ("/subject", json!("alice")),
                    ("/subject/id", json!(1)),
                    ("/action/name", json!(null)),
                    ("/resource/type", json!(["record"])),
                    ("/context", json!("now")),
                ] {
                    let mut item = with(alice_reads(), "context", json!({}));
                    if let Some(place) = item.pointer_mut(path) {
                        *place = value;
                    }
                    ctx.refuses(MANY, &all(json!([alice_reads(), item])));
                }
            },
        ),
        case(
            "AR-B25",
            "11.5",
            "a member twice inside an evaluation",
            &["R86"],
            CORE,
            |ctx| {
                let text = format!(
                    r#"{{"evaluations":[{{"subject":{},"subject":{},"action":{},"resource":{}}}]}}"#,
                    user("bob"),
                    user("alice"),
                    action("write"),
                    record("record-1")
                );
                ctx.refuses_text(MANY, text.as_bytes(), Weight::Should);
                let text = format!(
                    r#"{{"evaluations":[{}],"evaluations":[{}]}}"#,
                    bob_writes(),
                    alice_reads()
                );
                ctx.refuses_text(MANY, text.as_bytes(), Weight::Should);
            },
        ),
    ]
}
