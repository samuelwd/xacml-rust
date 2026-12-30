//! This project's own cases for the requirements that apply to every API: the HTTPS binding
//! (`AR-T`), JSON (`AR-J`), the types of members (`AR-F`), and authentication (`AR-A`).

use std::thread;

use serde_json::{Value, json};

use super::{
    Area, Case, Ctx, Endpoint, Fixture, Identity, JSON, Reply, action, alice_reads, bad,
    bob_writes, case, evaluation, good, record, resource, subject, user, with, without,
    working_group::{echoes, refused_type},
};
use crate::report::{Weight, brief};

const ONE: Endpoint = Endpoint::Evaluation;
const CORE: Area = Area::BasicCore;

pub(super) fn cases() -> Vec<Case> {
    let mut cases = transport();
    cases.extend(json_texts());
    cases.extend(fields());
    cases.extend(identity());
    cases
}

fn transport() -> Vec<Case> {
    vec![
        case(
            "AR-T01",
            "10.1",
            "application/json with a parameter, and in capitals",
            &["R66"],
            CORE,
            |ctx| {
                // RFC 9110, Section 8.3.1: the type and subtype are case-insensitive, and a media
                // type may have parameters.
                for kind in ["application/json; charset=utf-8", "Application/JSON"] {
                    let body = alice_reads().to_string();
                    if let Some(reply) = ctx.send(ONE, &[("content-type", kind)], body.as_bytes()) {
                        if reply.status == 200 {
                            ctx.permits(&reply, kind);
                        } else {
                            ctx.check
                                .should(false, || format!("status {} for {kind}", reply.status));
                        }
                    }
                }
            },
        ),
        case(
            "AR-T02",
            "10.1",
            "a request without Content-Type",
            &["R66"],
            CORE,
            |ctx| {
                let body = alice_reads().to_string();
                if let Some(reply) = ctx.send(ONE, &[], body.as_bytes()) {
                    ctx.check.must([400, 415].contains(&reply.status), || {
                        format!("status {} where 400 or 415 is expected", reply.status)
                    });
                }
            },
        ),
        case(
            "AR-T03",
            "10.1",
            "media types that only look like application/json",
            &["R66"],
            CORE,
            |ctx| {
                for kind in [
                    "application/jsonp",
                    "text/json",
                    "application/json-patch+json",
                    "application/xml, application/json",
                ] {
                    refused_type(ctx, kind);
                }
            },
        ),
        case(
            "AR-T04",
            "10.1",
            "a GET or a PUT is no request of this interface",
            &["N10"],
            CORE,
            |ctx| {
                let body = alice_reads().to_string();
                for endpoint in ctx.offered() {
                    for (method, put) in [("GET", None), ("PUT", Some(body.as_bytes()))] {
                        // The specification only says which method a client must use, and not how a
                        // server handles another method. So any response other than a rejection is
                        // only a warning.
                        match ctx.session.other_method(endpoint, put) {
                            Ok(reply) => {
                                ctx.check
                                    .should([400, 405, 501].contains(&reply.status), || {
                                        format!(
                                            "status {} for {method} {}",
                                            reply.status,
                                            endpoint.path()
                                        )
                                    })
                            }
                            Err(why) => ctx
                                .check
                                .should(false, || format!("no answer to {method}: {why}")),
                        }
                    }
                }
            },
        ),
        case(
            "AR-T05",
            "10.1.3",
            "an identifier is an arbitrary string",
            &["R76", "R78"],
            CORE,
            |ctx| {
                let long = "x".repeat(1000);
                for id in [
                    "a b  c",
                    "\"quoted\"; a=1, b=2",
                    "{\"not\": \"json\"}",
                    "%00%0d%0a",
                    "0",
                    &long,
                ] {
                    let body = alice_reads().to_string();
                    if let Some(reply) =
                        ctx.send(ONE, &[JSON, ("x-request-id", id)], body.as_bytes())
                    {
                        ctx.check
                            .must(reply.header("x-request-id") == Some(id), || {
                                format!(
                                    "{:?} came back for {:?}",
                                    reply.header("x-request-id").map(brief),
                                    brief(id)
                                )
                            });
                    }
                }
            },
        ),
        case(
            "AR-T06",
            "10.1.3",
            "every API gives the identifier back with a refusal",
            &["R76", "R78"],
            CORE,
            |ctx| {
                for endpoint in ctx.offered() {
                    echoes(ctx, endpoint, &bad(endpoint));
                }
            },
        ),
        case(
            "AR-T07",
            "10.1.3",
            "requests at once keep their identifiers and decisions apart",
            &["R78", "N14"],
            CORE,
            |ctx| {
                let session = ctx.session;
                let faults: Vec<String> = thread::scope(|scope| {
                    let runs: Vec<_> = (0..8)
                        .map(|worker| {
                            scope.spawn(move || {
                                (0..12)
                                    .filter_map(|turn| one_of_many(session, worker + turn))
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    let panicked = |_| vec!["a thread of the suite panicked".to_owned()];
                    runs.into_iter()
                        .flat_map(|run| run.join().unwrap_or_else(panicked))
                        .collect()
                });
                for fault in faults {
                    ctx.check.say(Weight::Must, fault);
                }
            },
        ),
        case(
            "AR-T09",
            "10.1",
            "a request in chunks",
            &["N10"],
            CORE,
            |ctx| {
                // RFC 9112, Section 7.1: a recipient must be able to read chunked bodies.
                let body = alice_reads().to_string();
                match ctx.session.in_chunks(ONE, body.as_bytes()) {
                    Ok(reply) if reply.status == 200 => {
                        ctx.permits(&reply, "a request in chunks");
                    }
                    Ok(reply) => ctx.check.should(false, || {
                        format!("status {} for a request in chunks", reply.status)
                    }),
                    Err(why) => ctx.check.should(false, || format!("no answer: {why}")),
                }
            },
        ),
        case(
            "AR-T10",
            "10.1",
            "requests on one connection, some of them refused",
            &["R72", "N10"],
            CORE,
            |ctx| {
                let (yes, no) = (alice_reads().to_string(), bob_writes().to_string());
                let bodies = [&*yes, "{", &no, "{}", &yes, "", &no, "[]", &yes];
                let bytes = bodies.map(str::as_bytes);
                match ctx.session.in_a_row(ONE, &bytes) {
                    Err(why) => ctx.check.should(false, || format!("no answer: {why}")),
                    Ok(replies) => {
                        for (body, reply) in bodies.iter().zip(replies) {
                            let got = reply.json().and_then(|answer| answer["decision"].as_bool());
                            let right = if *body == yes {
                                reply.status == 200 && got == Some(true)
                            } else if *body == no {
                                reply.status == 200 && got == Some(false)
                            } else {
                                reply.status == 400
                            };
                            ctx.check.must(right, || {
                                format!("status {}, {got:?}, for {body:?}", reply.status)
                            });
                        }
                    }
                }
            },
        ),
        case(
            "AR-T11",
            "11.7",
            "a hundred requests that never end hold up no other",
            &["R88"],
            CORE,
            |ctx| {
                let Some(held) = ctx.session.stalled(ONE, 100) else {
                    ctx.check
                        .skip("only on an http address that takes a hundred connections");
                    return;
                };
                let begun = std::time::Instant::now();
                match ctx.session.send(
                    ONE,
                    Identity::Own,
                    &[JSON],
                    alice_reads().to_string().as_bytes(),
                ) {
                    Ok(reply) => {
                        let took = begun.elapsed();
                        if reply.status == 200 {
                            ctx.permits(&reply, "a request beside them");
                        } else {
                            ctx.check
                                .should(false, || format!("status {} beside them", reply.status));
                        }
                        ctx.check
                            .should(took.as_secs() < 5, || format!("{took:?} beside them"));
                    }
                    Err(why) => ctx
                        .check
                        .should(false, || format!("no answer beside them: {why}")),
                }
                drop(held);
            },
        ),
        case(
            "AR-T08",
            "10.1.2",
            "a refusal has a message, and no decision",
            &["N12"],
            CORE,
            |ctx| {
                for endpoint in ctx.offered() {
                    let Some(reply) = ctx.post(endpoint, &bad(endpoint)) else {
                        continue;
                    };
                    let form = match reply.json() {
                        _ if reply.body.is_empty() => {
                            ctx.check.should(false, || {
                                format!("status {} without a message", reply.status)
                            });
                            continue;
                        }
                        Some(Value::String(_)) => "a JSON string",
                        Some(Value::Object(object)) => {
                            ctx.check.must(!object.contains_key("decision"), || {
                                format!("a decision in a refusal: {}", brief(&reply.text()))
                            });
                            "a JSON object"
                        }
                        Some(_) => "other JSON",
                        None => "a plain text",
                    };
                    ctx.check.note(format!("the message is {form}"));
                }
            },
        ),
    ]
}

/// Sends one of several concurrent requests. Returns what is wrong with its response, or `None` if
/// the response is correct.
fn one_of_many(session: &super::Session, turn: usize) -> Option<String> {
    let (body, expected) = if turn.is_multiple_of(2) {
        (alice_reads(), true)
    } else {
        (bob_writes(), false)
    };
    let id = session.fresh_id();
    let sent = [JSON, ("x-request-id", id.as_str())];
    let reply = match session.send(ONE, Identity::Own, &sent, body.to_string().as_bytes()) {
        Ok(reply) => reply,
        Err(why) => return Some(format!("no answer: {why}")),
    };
    if reply.header("x-request-id") != Some(id.as_str()) {
        return Some("another request's identifier, or none".to_owned());
    }
    let decision = reply.json().and_then(|answer| answer["decision"].as_bool());
    (reply.status != 200 || decision != Some(expected)).then(|| {
        format!(
            "status {}, {decision:?} where {expected} is expected",
            reply.status
        )
    })
}

/// Returns a request with its members in this order, for JSON that `json!` can't create.
fn members(subject: &str, action: &str, resource: &str) -> String {
    format!("{{\"subject\":{subject},\"action\":{action},\"resource\":{resource}}}")
}

const ALICE: &str = r#"{"type":"user","id":"alice"}"#;
const BOB: &str = r#"{"type":"user","id":"bob"}"#;
const READ: &str = r#"{"name":"read"}"#;
const WRITE: &str = r#"{"name":"write"}"#;
const FIRST: &str = r#"{"type":"record","id":"record-1"}"#;

fn json_texts() -> Vec<Case> {
    vec![
        case(
            "AR-J01",
            "10.1.1",
            "members in any order",
            &["R74"],
            CORE,
            |ctx| {
                for text in [
                    r#"{"resource":{"id":"record-1","type":"record"},"action":{"name":"read"},"subject":{"id":"alice","type":"user"}}"#,
                    r#"{"action":{"name":"read"},"subject":{"id":"alice","type":"user"},"resource":{"type":"record","id":"record-1"}}"#,
                ] {
                    ctx.decides_text(ONE, text, true);
                }
            },
        ),
        case(
            "AR-J02",
            "10.1.1",
            "unknown members are ignored wherever they are",
            &["R73"],
            CORE,
            |ctx| {
                for value in [
                    json!("x"),
                    json!(null),
                    json!({"subject": user("bob")}),
                    json!([[], {}]),
                ] {
                    let mut body = alice_reads();
                    body["zzz"] = value.clone();
                    body["subject"]["zzz"] = value.clone();
                    body["action"]["zzz"] = value.clone();
                    body["resource"]["zzz"] = value;
                    // These members are known in other places, but not here.
                    body["subject"]["name"] = json!("bob");
                    body["action"]["id"] = json!("write");
                    body["decision"] = json!(false);
                    ctx.decides(ONE, &body, true);
                }
                if ctx.settings.fixture == Fixture::Reference {
                    // The server's data says that record-2 is archived. A server that
                    // also compares the unknown `name` doesn't find record-2, and
                    // permits the request.
                    let mut body = evaluation(user("alice"), action("write"), record("record-2"));
                    ctx.decides(ONE, &body, false);
                    body["resource"]["name"] = json!("x");
                    ctx.decides(ONE, &body, false);
                }
            },
        ),
        case(
            "AR-J03",
            "10.1.1",
            "a member's name is compared exactly",
            &["R72", "R73"],
            CORE,
            |ctx| {
                for text in [
                    members(ALICE, READ, FIRST).replace("\"subject\"", "\"Subject\""),
                    members(ALICE, READ, FIRST).replace("\"id\":\"alice\"", "\"ID\":\"alice\""),
                    members(ALICE, READ, FIRST).replace("\"name\"", "\"Name\""),
                    members(ALICE, READ, FIRST).replace("\"resource\"", "\"RESOURCE\""),
                ] {
                    ctx.refuses_text(ONE, text.as_bytes(), Weight::Must);
                }
            },
        ),
        case(
            "AR-J04",
            "10.1.1",
            "a member in other letters replaces nothing",
            &["R73"],
            CORE,
            |ctx| {
                // bob isn't allowed to write record-1, but alice is.
                for text in [
                    format!(
                        r#"{{"subject":{BOB},"SUBJECT":{ALICE},"action":{WRITE},"resource":{FIRST}}}"#
                    ),
                    format!(
                        r#"{{"Subject":{ALICE},"subject":{BOB},"action":{WRITE},"resource":{FIRST}}}"#
                    ),
                    members(r#"{"type":"user","id":"bob","Id":"alice"}"#, WRITE, FIRST),
                ] {
                    ctx.decides_text(ONE, &text, false);
                }
            },
        ),
        case(
            "AR-J05",
            "11.5",
            "the same member twice is refused",
            &["R86"],
            CORE,
            |ctx| {
                for text in [
                    format!(
                        r#"{{"subject":{BOB},"subject":{ALICE},"action":{WRITE},"resource":{FIRST}}}"#
                    ),
                    format!(
                        r#"{{"subject":{ALICE},"subject":{BOB},"action":{WRITE},"resource":{FIRST}}}"#
                    ),
                    members(r#"{"type":"user","id":"bob","id":"alice"}"#, WRITE, FIRST),
                    // The names are the same after unescaping (RFC 7493, Section 2.3).
                    members(
                        r#"{"type":"user","id":"bob","\u0069d":"alice"}"#,
                        WRITE,
                        FIRST,
                    ),
                    members(
                        r#"{"type":"user","id":"alice","properties":{"role":"a","role":"admin"}}"#,
                        READ,
                        FIRST,
                    ),
                ] {
                    ctx.refuses_text(ONE, text.as_bytes(), Weight::Should);
                }
            },
        ),
        case(
            "AR-J06",
            "11.5",
            "half a surrogate pair is refused",
            &["R84"],
            CORE,
            |ctx| {
                for id in [r"alice\ud800", r"\udc00alice", r"\ud800\ud800"] {
                    let text = members(&format!(r#"{{"type":"user","id":"{id}"}}"#), READ, FIRST);
                    ctx.refuses_text(ONE, text.as_bytes(), Weight::Should);
                }
            },
        ),
        case(
            "AR-J07",
            "11.5",
            "a body that is not UTF-8 is refused",
            &["R84"],
            CORE,
            |ctx| {
                let text = members(r#"{"type":"user","id":"al?ice"}"#, READ, FIRST);
                let broken: Vec<u8> = text
                    .bytes()
                    .map(|byte| if byte == b'?' { 0xff } else { byte })
                    .collect();
                ctx.refuses_text(ONE, &broken, Weight::Should);
                let wide: Vec<u8> = alice_reads()
                    .to_string()
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                ctx.refuses_text(ONE, &wide, Weight::Should);
            },
        ),
        case(
            "AR-J08",
            "10.1.1",
            "texts that are nearly JSON are refused",
            &["R67", "R70"],
            CORE,
            |ctx| {
                let good = members(ALICE, READ, FIRST);
                for text in [
                    format!("{good}x"),
                    format!("{good}{good}"),
                    format!("{good},"),
                    good.replace(r#""id":"alice""#, r#""id":"alice","#),
                    good.replace('"', "'"),
                    format!("/* a comment */{good}"),
                    good.replace(READ, r#"{"name":"read","properties":{"n":NaN}}"#),
                    good.replace(READ, r#"{"name":"read","properties":{"n":01}}"#),
                    good.replace(READ, r#"{"name":"read","properties":{"n":True}}"#),
                    good.replace("alice", "ali\nce"),
                ] {
                    ctx.refuses_text(ONE, text.as_bytes(), Weight::Must);
                }
            },
        ),
        case(
            "AR-J09",
            "10.1.1",
            "a body must be an object",
            &["R70"],
            CORE,
            |ctx| {
                for endpoint in ctx.offered() {
                    let whole = good(endpoint).to_string();
                    for text in [
                        format!("[{whole}]"),
                        "null".into(),
                        "true".into(),
                        "7".into(),
                        "\"subject\"".into(),
                        "[]".into(),
                    ] {
                        ctx.refuses_text(endpoint, text.as_bytes(), Weight::Must);
                    }
                }
            },
        ),
        case(
            "AR-J10",
            "10.1.1",
            "escapes and white space change nothing",
            &["R70"],
            CORE,
            |ctx| {
                for text in [
                    members(
                        r#"{"type":"user","id":"\u0061lice"}"#,
                        READ,
                        r#"{"type":"record","id":"record\u002d1"}"#,
                    ),
                    format!(r#"{{"\u0073ubject":{ALICE},"action":{READ},"resource":{FIRST}}}"#),
                    members(ALICE, READ, FIRST)
                        .replace(':', " :\r\n\t ")
                        .replace(',', "\n,\n"),
                    format!(" \n{}\r\n ", members(ALICE, READ, FIRST)),
                ] {
                    ctx.decides_text(ONE, &text, true);
                }
            },
        ),
        case(
            "AR-J11",
            "11.5",
            "a number outside double precision",
            &["R85"],
            CORE,
            |ctx| {
                for number in [
                    "1e400",
                    "-1e400",
                    "123456789012345678901234567890",
                    "1e-400",
                ] {
                    let text = members(
                        ALICE,
                        &format!(r#"{{"name":"read","properties":{{"n":{number}}}}}"#),
                        FIRST,
                    );
                    if let Some(reply) = ctx.text(ONE, &text) {
                        either(ctx, &reply, true, number);
                    }
                }
            },
        ),
        case(
            "AR-J12",
            "11.5",
            "null where an object may be left out",
            &["R87"],
            CORE,
            |ctx| {
                let mut bodies = vec![with(alice_reads(), "context", json!(null))];
                for member in ["subject", "action", "resource"] {
                    let mut body = alice_reads();
                    body[member]["properties"] = json!(null);
                    bodies.push(body);
                }
                for body in bodies {
                    if let Some(reply) = ctx.post(ONE, &body) {
                        either(ctx, &reply, true, "null in place of an object");
                    }
                }
            },
        ),
        case(
            "AR-J13",
            "10.1.1",
            "identifiers outside ASCII, as they are and escaped",
            &["R70", "R84"],
            CORE,
            |ctx| {
                for id in ["用户-ø-🦀", r"\u7528\u6237-\u00f8-\ud83e\udd80"] {
                    for (folder, expected) in [("folder-01", true), ("folder-02", false)] {
                        let text = members(
                            &format!(r#"{{"type":"member","id":"{id}"}}"#),
                            r#"{"name":"open"}"#,
                            &format!(r#"{{"type":"folder","id":"{folder}"}}"#),
                        );
                        ctx.decides_text(ONE, &text, expected);
                    }
                }
            },
        )
        .on_reference(),
        case(
            "AR-J14",
            "11.7",
            "very deep nesting does no harm",
            &["R88"],
            CORE,
            |ctx| {
                for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
                    let value = format!("{}1{}", open.repeat(100_000), close.repeat(100_000));
                    let body = members(
                        ALICE,
                        &format!(r#"{{"name":"read","properties":{{"n":{value}}}}}"#),
                        FIRST,
                    );
                    if let Some(reply) = harmless(ctx, "100,000 levels", ONE, &body) {
                        ctx.permits(&reply, "100,000 levels");
                    }
                }
            },
        ),
        case(
            "AR-J15",
            "11.7",
            "a very large body does no harm",
            &["R88"],
            CORE,
            |ctx| {
                let body = members(
                    ALICE,
                    READ,
                    &format!(
                        r#"{{"type":"record","id":"record-1","properties":{{"n":"{}"}}}}"#,
                        "x".repeat(16 << 20)
                    ),
                );
                if let Some(reply) = harmless(ctx, "16 MiB", ONE, &body) {
                    ctx.permits(&reply, "16 MiB");
                }
            },
        ),
    ]
}

/// Checks a response for which the specification allows two outcomes: the correct decision, or a
/// rejection with status 400.
pub(super) fn either(ctx: &mut Ctx<'_>, reply: &Reply, expected: bool, what: &str) {
    if reply.status == 400 {
        ctx.check.note(format!("{what}: refused"));
        return;
    }
    if let Some(answer) = ctx.success(reply, what) {
        let decision = ctx.decision_of(&answer, "the answer");
        ctx.check
            .must(decision.is_none_or(|got| got == expected), || {
                format!("{decision:?} for {what}")
            });
        ctx.check.note(format!("{what}: accepted"));
    }
}

/// Section 11.7: checks that the server still answers the next request, whatever its response to
/// this one is. Returns the response if its status is 200, so that the caller can check it.
pub(super) fn harmless(
    ctx: &mut Ctx<'_>,
    what: &str,
    endpoint: Endpoint,
    body: &str,
) -> Option<Reply> {
    if !ctx.offers(endpoint) {
        return None;
    }
    // A server may close the connection instead of reading the whole body.
    let sent = ctx
        .session
        .send(endpoint, Identity::Own, &[JSON], body.as_bytes());
    match &sent {
        Ok(reply) => {
            ctx.check.should(reply.status < 500, || {
                format!("status {} for {what}", reply.status)
            });
            ctx.check.note(format!("{what}: status {}", reply.status));
        }
        Err(why) => ctx.check.note(format!("{what}: {}", brief(why))),
    }
    ctx.decides(ONE, &alice_reads(), true);
    sent.ok().filter(|reply| reply.status == 200)
}

/// Returns a value of each JSON type except `right` and null.
fn wrong(right: &str) -> Vec<Value> {
    [
        ("string", json!("alice")),
        ("number", json!(1)),
        ("boolean", json!(true)),
        ("array", json!(["alice"])),
        ("object", json!({"id": "alice"})),
    ]
    .into_iter()
    .filter(|(kind, _)| *kind != right)
    .map(|(_, value)| value)
    .collect()
}

fn wrong_kinds(
    id: &'static str,
    section: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    path: &'static str,
    right: &'static str,
) -> Case {
    case(id, section, title, requirements, CORE, move |ctx| {
        let mut values = wrong(right);
        if !path.ends_with("properties") && path != "/context" {
            // A null is wrong here because the member is required. AR-J12 tests null for the
            // optional members.
            values.push(json!(null));
        }
        for value in values {
            let mut body = with(alice_reads(), "context", json!({}));
            for member in ["subject", "action", "resource"] {
                body[member]["properties"] = json!({});
            }
            if let Some(place) = body.pointer_mut(path) {
                *place = value;
            }
            ctx.refuses(ONE, &body);
        }
    })
}

fn fields() -> Vec<Case> {
    vec![
        wrong_kinds(
            "AR-F01",
            "5.1",
            "a subject that is no object",
            &["R14", "R67"],
            "/subject",
            "object",
        ),
        wrong_kinds(
            "AR-F02",
            "5.3",
            "an action that is no object",
            &["R15", "R67"],
            "/action",
            "object",
        ),
        wrong_kinds(
            "AR-F03",
            "5.2",
            "a resource that is no object",
            &["R16", "R67"],
            "/resource",
            "object",
        ),
        wrong_kinds(
            "AR-F04",
            "5.4",
            "a context that is no object",
            &["N13", "R67"],
            "/context",
            "object",
        ),
        wrong_kinds(
            "AR-F05",
            "5.1",
            "a subject's type that is no string",
            &["R4", "R5", "R67"],
            "/subject/type",
            "string",
        ),
        wrong_kinds(
            "AR-F06",
            "5.1",
            "a subject's id that is no string",
            &["R4", "R6", "R67"],
            "/subject/id",
            "string",
        ),
        wrong_kinds(
            "AR-F07",
            "5.3",
            "an action's name that is no string",
            &["R9", "R10", "R67"],
            "/action/name",
            "string",
        ),
        wrong_kinds(
            "AR-F08",
            "5.2",
            "a resource's type that is no string",
            &["R7", "R67"],
            "/resource/type",
            "string",
        ),
        wrong_kinds(
            "AR-F09",
            "5.2",
            "a resource's id that is no string",
            &["R8", "R67"],
            "/resource/id",
            "string",
        ),
        wrong_kinds(
            "AR-F10",
            "5.1",
            "a subject's properties that are no object",
            &["N13", "R67"],
            "/subject/properties",
            "object",
        ),
        wrong_kinds(
            "AR-F11",
            "5.3",
            "an action's properties that are no object",
            &["N13", "R67"],
            "/action/properties",
            "object",
        ),
        wrong_kinds(
            "AR-F12",
            "5.2",
            "a resource's properties that are no object",
            &["N13", "R67"],
            "/resource/properties",
            "object",
        ),
        case(
            "AR-F13",
            "5.1, 5.2, 5.3",
            "identifiers that are empty strings",
            &["R5", "R6", "R7", "R8", "R10"],
            CORE,
            |ctx| {
                // Empty strings are valid strings, so the members aren't missing. But no rule
                // permits access for them.
                let write = || action("write");
                for body in [
                    evaluation(user(""), write(), record("record-1")),
                    evaluation(subject("", "alice"), write(), record("record-1")),
                    evaluation(user("alice"), action(""), record("record-1")),
                    evaluation(user("alice"), write(), resource("", "record-1")),
                    evaluation(user("bob"), write(), record("")),
                ] {
                    if let Some(reply) = ctx.post(ONE, &body) {
                        either(ctx, &reply, false, "an empty string");
                    }
                }
            },
        )
        .on_reference(),
    ]
}

fn identity() -> Vec<Case> {
    let each = |ctx: &mut Ctx<'_>, identity: Identity, look: fn(&mut Ctx<'_>, &Reply)| {
        if ctx.settings.authorization.is_none() {
            ctx.check.skip("no credentials were given for this run");
            return;
        }
        for endpoint in ctx.offered() {
            let sent = [JSON, ("x-request-id", "who-asks")];
            let body = good(endpoint).to_string();
            match ctx.session.send(endpoint, identity, &sent, body.as_bytes()) {
                Ok(reply) => look(ctx, &reply),
                Err(why) => ctx.check.say(Weight::Must, format!("no answer: {why}")),
            }
        }
    };
    let refused = |ctx: &mut Ctx<'_>, reply: &Reply| {
        ctx.check.must(reply.status == 401, || {
            format!("status {} where 401 is expected", reply.status)
        });
    };
    vec![
        case(
            "AR-A01",
            "11.3",
            "a request without credentials has 401",
            &["R80", "R81"],
            CORE,
            move |ctx| {
                each(ctx, Identity::Nobody, refused);
            },
        ),
        case(
            "AR-A02",
            "11.3",
            "a request with wrong credentials has 401",
            &["R81"],
            CORE,
            move |ctx| {
                each(ctx, Identity::Wrong, refused);
            },
        ),
        case(
            "AR-A03",
            "11.3",
            "a 401 names the scheme in WWW-Authenticate",
            &["R82"],
            CORE,
            move |ctx| {
                each(ctx, Identity::Nobody, |ctx, reply| {
                    let challenge = reply.header("www-authenticate");
                    ctx.check.should(
                        challenge.is_some_and(|value| !value.trim().is_empty()),
                        || format!("WWW-Authenticate {challenge:?}"),
                    );
                });
            },
        ),
        case(
            "AR-A04",
            "10.1.3",
            "a 401 has the request's identifier",
            &["R76", "R78"],
            CORE,
            move |ctx| {
                each(ctx, Identity::Nobody, |ctx, reply| {
                    let got = reply.header("x-request-id");
                    ctx.check
                        .must(got == Some("who-asks"), || format!("X-Request-ID {got:?}"));
                });
            },
        ),
        case(
            "AR-A05",
            "11.3",
            "an incomplete request without credentials has 401 too",
            &["R81"],
            CORE,
            move |ctx| {
                if ctx.settings.authorization.is_none() {
                    ctx.check.skip("no credentials were given for this run");
                    return;
                }
                let body = without(alice_reads(), "subject").to_string();
                let sent = ctx
                    .session
                    .send(ONE, Identity::Nobody, &[JSON], body.as_bytes());
                match sent {
                    Ok(reply) => refused(ctx, &reply),
                    Err(why) => ctx.check.say(Weight::Must, format!("no answer: {why}")),
                }
            },
        ),
    ]
}
