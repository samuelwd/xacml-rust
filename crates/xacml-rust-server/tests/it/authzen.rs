//! Tests the AuthZEN Authorization API.

use std::fs::write;
use std::io::Write as _;
use std::time::Duration;

use authzen_rust_conformance::report::Verdict;
use authzen_rust_conformance::server::{self as suite, Settings};
use serde_json::{Value, json};

use crate::support::{
    Answer, JSON, Server, XACML, connect, exchange, folder, folder_with, message, permits, policy, run, slow_policy,
    until, with_string,
};

const ONE: &str = "/access/v1/evaluation";
const MANY: &str = "/access/v1/evaluations";
const TOKEN: &str = "first-0123456789abcdef0123456789abcdef";

const SUBJECT: &str = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
const RESOURCE: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
const ACTION: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
const ENVIRONMENT: &str = "urn:oasis:names:tc:xacml:3.0:attribute-category:environment";

fn post(server: &Server, path: &str, headers: &[(&str, &str)], body: &Value) -> Answer {
    let mut all = vec![("Content-Type", "application/json")];
    all.extend(headers);
    exchange(&mut server.connect(), &message("POST", path, &all, body.to_string().as_bytes())).expect("an answer")
}

fn json_of(answer: &Answer) -> Value {
    serde_json::from_str(&answer.body).expect("JSON")
}

fn reads(id: &str) -> Value {
    json!({
        "subject": {"type": "user", "id": id},
        "action": {"name": "read"},
        "resource": {"type": "record", "id": "7"},
    })
}

fn with_numbers(count: usize) -> Value {
    json!({"type": "user", "id": "alice", "properties": {"n": vec![7; count]}})
}

// Functions for the policies of the conformance suite's table. Each returns the XML
// of an expression.

fn apply(function: &str, arguments: &[String]) -> String {
    format!("<Apply FunctionId=\"urn:oasis:names:tc:xacml:{function}\">{}</Apply>", arguments.concat())
}

fn designator(category: &str, id: &str, data_type: &str) -> String {
    format!(
        "<AttributeDesignator Category=\"{category}\" AttributeId=\"{id}\" MustBePresent=\"false\" \
         DataType=\"http://www.w3.org/2001/XMLSchema#{data_type}\"/>"
    )
}

/// Returns an expression that is true if the attribute has this value, possibly among
/// others.
fn is(category: &str, id: &str, value: &str) -> String {
    equals(category, id, "string", value)
}

fn equals(category: &str, id: &str, data_type: &str, value: &str) -> String {
    let function = format!("<Function FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:{data_type}-equal\"/>");
    let value =
        format!("<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#{data_type}\">{value}</AttributeValue>");
    apply("3.0:function:any-of", &[function, value, designator(category, id, data_type)])
}

fn is_absent(category: &str, id: &str) -> String {
    let size = apply("1.0:function:string-bag-size", &[designator(category, id, "string")]);
    let none = "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue>";
    apply("1.0:function:integer-equal", &[size, none.into()])
}

fn and(all: &[String]) -> String {
    apply("1.0:function:and", all)
}

fn or(all: &[String]) -> String {
    apply("1.0:function:or", all)
}

/// Returns the rules of the suite's `data/reference.json`, in the same order. Where
/// the suite's table supplies an attribute for an entity, a rule here recognizes the
/// entity by its ID.
fn reference_policy() -> String {
    let subject = |r#type: &str, id: &str| and(&[is(SUBJECT, "type", r#type), is(SUBJECT, "id", id)]);
    let resource = |r#type: &str| is(RESOURCE, "type", r#type);
    let action = |name: &str| is(ACTION, "name", name);
    let is_admin = or(&[is(SUBJECT, "role", "admin"), and(&[subject("user", "bob"), is_absent(SUBJECT, "role")])]);
    let is_archived = or(&[
        is(RESOURCE, "status", "archived"),
        and(&[is(RESOURCE, "id", "record-2"), is_absent(RESOURCE, "status")]),
    ]);
    // The missing attribute gives an empty bag, so `string-one-and-only` fails.
    let fails = apply("1.0:function:string-one-and-only", &[designator(ACTION, "nothing", "string")]);
    let fails = apply("1.0:function:string-equal", &[fails.clone(), fails]);
    let rules = [
        ("Permit", and(&[subject("user", "alice"), action("read"), resource("record")])),
        ("Permit", and(&[subject("user", "bob"), action("read"), resource("record")])),
        ("Permit", and(&[is_admin, action("write"), resource("record"), is_archived.clone()])),
        ("Deny", and(&[action("write"), resource("record"), is_archived])),
        ("Permit", and(&[subject("user", "alice"), action("write"), resource("record")])),
        (
            "Permit",
            and(&[
                subject("user", "alice"),
                action("delete"),
                equals(ACTION, "soft", "boolean", "true"),
                resource("record"),
                is(RESOURCE, "id", "record-1"),
            ]),
        ),
        ("Permit", and(&[subject("member", "carol"), action("open"), resource("folder")])),
        (
            "Permit",
            and(&[subject("member", "dave"), action("open"), resource("folder"), is(RESOURCE, "id", "folder-07")]),
        ),
        (
            "Permit",
            and(&[subject("member", "用户-ø-🦀"), action("open"), resource("folder"), is(RESOURCE, "id", "folder-01")]),
        ),
        (
            "Permit",
            and(&[
                subject("member", "carol"),
                action("approve"),
                resource("folder"),
                equals(ENVIRONMENT, "emergency", "boolean", "true"),
            ]),
        ),
        (
            "Permit",
            and(&[
                subject("member", "carol"),
                action("lend"),
                resource("document"),
                is(RESOURCE, "library_record", r#"{"isbn":"978-0593383322","title":"AuthZEN in Action"}"#),
                is(RESOURCE, "tags", r#"["a",null,1.5,{"b":false}]"#),
            ]),
        ),
        ("Permit", and(&[action("break"), fails])),
    ];
    let rule = |(at, (effect, condition)): (usize, (&str, String))| {
        format!("<Rule RuleId=\"{at}\" Effect=\"{effect}\"><Condition>{condition}</Condition></Rule>")
    };
    let rules: String = rules.into_iter().enumerate().map(rule).collect();
    format!(
        "<Policy xmlns=\"{XACML}\" PolicyId=\"reference\" Version=\"1.0\" \
         RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\">\
         <Target/>{rules}<Rule RuleId=\"rest\" Effect=\"Deny\"/></Policy>"
    )
}

#[test]
fn the_conformance_suite_passes() {
    let folder = folder_with(&reference_policy());
    let file = folder.parent().expect("a folder").join("authzen-tokens");
    write(&file, format!("suite {TOKEN}")).expect("a file");
    let tokens = file.to_str().expect("a name");
    // The identifier would normally be the server's address, but that isn't known
    // before the server listens. So the test sets a fixed one.
    let server =
        Server::start(&folder, &["--authzen", "--authzen-identifier", "https://pdp.example.com", "--tokens", tokens]);
    let mut settings = Settings::new(format!("http://{}", server.address));
    settings.identifier = Some("https://pdp.example.com".into());
    settings.authorization = Some(format!("Bearer {TOKEN}"));
    let report = suite::run(&settings).expect("the suite runs");
    assert!(report.passed(true), "{report}");
    // The server has no search API, and doesn't sign its metadata.
    let expected = |why: &str| {
        ["the metadata is not signed", "the metadata has no search endpoint"].contains(&why)
            || why.starts_with("the metadata has no search_") && why.ends_with("_endpoint")
    };
    let skipped = report.having(Verdict::Skip).filter_map(|row| row.skipped.as_deref());
    assert_eq!(skipped.filter(|why| !expected(why)).collect::<Vec<_>>(), Vec::<&str>::new());
    let ran = report.rows.iter().filter(|row| row.verdict() == Verdict::Pass).count();
    assert!(ran >= 134, "{ran} cases: {report}");
}

#[test]
fn it_is_off_unless_a_setting_turns_it_on() {
    let folder = folder_with(&permits());
    let server = Server::start(&folder, &[]);
    for path in [ONE, MANY, "/.well-known/authzen-configuration"] {
        assert_eq!(post(&server, path, &[], &reads("alice")).status, 404, "{path}");
        assert_eq!(server.ask(server.address, "GET", path, &[]).status, 404, "{path}");
    }
    let server = Server::start(&folder, &["--authzen"]);
    let answer = post(&server, ONE, &[], &reads("alice"));
    assert_eq!((answer.status, json_of(&answer)), (200, json!({"decision": true})), "{answer:?}");
    // The API isn't on the admin listener either, and without an identifier there's
    // no metadata.
    let body = reads("alice").to_string();
    let message = message("POST", ONE, &[("Content-Type", "application/json")], body.as_bytes());
    assert_eq!(exchange(&mut connect(server.admin), &message).expect("an answer").status, 404);
    let path = "/.well-known/authzen-configuration";
    assert_eq!(server.ask(server.address, "GET", path, &[]).status, 404);
}

#[test]
fn the_identifier_sets_the_paths_and_the_metadata() {
    let folder = folder_with(&permits());
    let server = Server::start(&folder, &["--authzen", "--authzen-identifier", "https://pdp.example.com/shop"]);
    let answer = server.ask(server.address, "GET", "/.well-known/authzen-configuration/shop", &[]);
    assert_eq!((answer.status, answer.header("connection")), (200, Some("close")));
    let expected = json!({
        "policy_decision_point": "https://pdp.example.com/shop",
        "access_evaluation_endpoint": "https://pdp.example.com/shop/access/v1/evaluation",
        "access_evaluations_endpoint": "https://pdp.example.com/shop/access/v1/evaluations",
    });
    assert_eq!(json_of(&answer), expected);
    assert_eq!(post(&server, &format!("/shop{ONE}"), &[], &reads("alice")).status, 200);
    assert_eq!(post(&server, ONE, &[], &reads("alice")).status, 404);
}

/// Every answer has the `X-Request-ID` of its request, and no refusal has a decision.
#[test]
fn it_has_the_checks_of_the_pdp() {
    let file = folder().join("tokens");
    write(&file, format!("app {TOKEN}")).expect("a file");
    let tokens = file.to_str().expect("a name");
    let limits = ["--request-limits", "document_bytes=1000", "--body-timeout", "1"];
    let arguments = [&["--authzen", "--tokens", tokens, "--log-level", "debug"], &limits[..]].concat();
    let server = Server::start(&folder_with(&permits()), &arguments);
    let bearer = format!("Bearer {TOKEN}");
    let (known, id) = (("Authorization", bearer.as_str()), ("X-Request-ID", "request-1"));
    let good = post(&server, ONE, &[known, id], &reads("alice"));
    assert_eq!((good.status, good.header("x-request-id")), (200, Some("request-1")));
    assert_eq!(good.header("cache-control"), Some("no-store"));
    assert!(good.header("connection").is_none(), "{good:?}");
    let decision = good.header("decision-id").expect("an ID");
    server.wait_for_log(decision);
    let log = server.log();
    let line = log.lines().find(|line| line.contains(decision)).expect("a line");
    for part in ["client=token \"app\"", "decisions=\"Permit ok\"", "authzen_decision=true", "request_id=\"request-1\""]
    {
        assert!(line.contains(part), "{line}");
    }

    let large = json!({"subject": "a".repeat(1000)});
    let other_host = [known, id, ("Host", "pdp.invalid")];
    for (status, closes, answer) in [
        (401, true, post(&server, ONE, &[id], &reads("alice"))),
        (401, true, post(&server, MANY, &[id, ("Authorization", "Bearer x")], &reads("alice"))),
        (413, true, post(&server, ONE, &[known, id], &large)),
        (400, false, post(&server, ONE, &[known, id], &json!({}))),
        (415, false, post(&server, ONE, &[known, id, ("Content-Type", JSON)], &reads("alice"))),
        (405, true, server.ask(server.address, "GET", ONE, &[known, id])),
        (403, true, post(&server, ONE, &[known, id, ("Origin", "https://example.com")], &reads("alice"))),
        (400, true, post(&server, ONE, &other_host, &reads("alice"))),
    ] {
        assert_eq!((answer.status, answer.header("x-request-id")), (status, Some("request-1")), "{answer:?}");
        assert_eq!(answer.header("connection") == Some("close"), closes, "{answer:?}");
        assert!(!answer.body.contains("\"decision\""), "{answer:?}");
    }
    let refused = post(&server, ONE, &[], &reads("alice"));
    assert_eq!(refused.header("www-authenticate"), Some("Bearer"));
    assert_eq!(json_of(&refused)["code"], json!("unauthorized"));
    // The rest of the body never comes, so the request fails after the time of
    // `--body-timeout`.
    let mut slow = server.connect();
    let mut message = message("POST", ONE, &[known, id, ("Content-Type", "application/json")], &[b' '; 100]);
    message.truncate(message.len() - 50);
    let answer = exchange(&mut slow, &message).expect("an answer");
    assert_eq!((answer.status, answer.header("connection")), (408, Some("close")));
    // An unauthenticated client is refused before it sends its body.
    let start = b"POST /access/v1/evaluation HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n";
    assert_eq!(exchange(&mut server.connect(), start).expect("an answer").status, 401);
}

#[test]
fn obligations_make_a_permit_a_deny_unless_they_are_wanted() {
    let duty = "<ObligationExpressions><ObligationExpression ObligationId=\"log\" FulfillOn=\"Permit\"/>\
        </ObligationExpressions>";
    let folder = folder_with(&policy("logged", "Permit", duty));
    let context = json!({"xacml.decision": "Permit", "xacml.obligations": [{"Id": "log"}]});
    for (arguments, decision) in [
        (&["--authzen"][..], false),
        (&["--authzen", "--authzen-obligations", "deny"], false),
        (&["--authzen", "--authzen-obligations", "context"], true),
    ] {
        let server = Server::start(&folder, arguments);
        let expected = json!({"decision": decision, "context": context});
        assert_eq!(json_of(&post(&server, ONE, &[], &reads("alice"))), expected, "{arguments:?}");
        let many = json!({"evaluations": [reads("alice")]});
        assert_eq!(json_of(&post(&server, MANY, &[], &many)), json!({ "evaluations": [expected] }));
    }
}

/// If a valid AuthZEN request can't be mapped to XACML, the AuthZEN decision is
/// `false` and the XACML decision in the context is `Indeterminate`.
#[test]
fn a_property_cannot_change_the_subject() {
    let server = Server::start(&folder_with(&permits()), &["--authzen"]);
    let mut body = reads("alice");
    body["subject"]["properties"] = json!({"id": "admin"});
    let answer = post(&server, ONE, &[], &body);
    let decision = json_of(&answer);
    assert_eq!((answer.status, &decision["decision"]), (200, &json!(false)));
    assert_eq!(decision["context"]["xacml.decision"], json!("Indeterminate"));
    let message = decision["context"]["xacml.status"]["StatusMessage"].as_str().expect("a message");
    assert!(message.contains("two members are the attribute \"id\""), "{message}");
    assert_eq!(server.metric("xacml_decisions_total{decision=\"Indeterminate\"}"), 1);
}

/// With `n` equal integers, `slow_policy` takes about 4 `n`² steps.
#[test]
fn the_evaluations_of_a_request_share_its_limits() {
    let folder = folder_with(&slow_policy());
    let server = Server::start(&folder, &["--authzen", "--budget", "300000"]);
    let request = |count: usize, evaluations: usize| {
        let item = json!({"resource": {"type": "record", "id": "7"}});
        json!({"subject": with_numbers(count), "action": {"name": "read"}, "evaluations": vec![item; evaluations]})
    };
    let decisions = |body: &Value| -> Vec<bool> {
        let answer = post(&server, MANY, &[], body);
        assert_eq!(answer.status, 200, "{answer:?}");
        let all = json_of(&answer);
        let all = all["evaluations"].as_array().expect("a list").iter();
        all.map(|one| one["decision"].as_bool().expect("a decision")).collect()
    };
    // Each evaluation takes more than a third of the budget by itself.
    let all = decisions(&request(180, 20));
    let permitted = all.iter().filter(|permitted| **permitted).count();
    assert!((1..=3).contains(&permitted) && all[..permitted].iter().all(|one| *one), "{all:?}");
    // Mapping a large entity that all evaluations share also counts.
    let mut large = request(0, 1000);
    large["subject"]["properties"] = json!({"p": "a".repeat(100_000)});
    let all = decisions(&large);
    assert_eq!(all.len(), 1000);
    assert!((1..200).contains(&all.iter().filter(|permitted| **permitted).count()));
    // A mapping that fails also takes steps, and no mapping is made when no steps are
    // left.
    let members: serde_json::Map<_, _> = (0..10_000).map(|at| (format!("a{at}"), json!(0))).collect();
    let mut failing = request(0, 100);
    failing["subject"]["properties"] = Value::Object(members);
    failing["subject"]["properties"]["z"] = json!("\u{0}");
    let answer = json_of(&post(&server, MANY, &[], &failing));
    let reasons = answer["evaluations"].as_array().expect("a list").iter();
    let reasons = reasons.map(|one| one["context"]["xacml.status"]["StatusMessage"].as_str().expect("a message"));
    let mapped = reasons.filter(|reason| reason.contains("can't be in a string")).count();
    // The 10,000 numeric properties alone cost 160,000 steps per mapping, so two
    // attempts exhaust the 300,000-step budget.
    assert_eq!(mapped, 2, "{answer}");
    // An evaluation that was stopped leaves no steps for those after it.
    let small = json!({"type": "user", "id": "bob"});
    let mut stopped = request(400, 3);
    stopped["evaluations"][1]["subject"] = small.clone();
    stopped["evaluations"][2]["subject"] = small;
    assert_eq!(decisions(&stopped), [false; 3]);
    // The next request has its own budget.
    assert_eq!(decisions(&request(1, 2)), [true, true]);
    let answer = post(&server, MANY, &[], &request(1, 1001));
    assert_eq!(answer.status, 400, "{answer:?}");
}

#[test]
fn a_response_has_its_limit() {
    let duty = format!(
        "<ObligationExpressions><ObligationExpression ObligationId=\"{}\" FulfillOn=\"Permit\"/>\
         </ObligationExpressions>",
        "o".repeat(1000)
    );
    let folder = folder_with(&policy("logged", "Permit", &duty));
    let arguments = ["--authzen", "--authzen-obligations", "context", "--response-bytes", "2500"];
    let server = Server::start(&folder, &arguments);
    let answer = json_of(&post(&server, MANY, &[], &json!({"evaluations": vec![reads("alice"); 4]})));
    let all: Vec<_> = answer["evaluations"].as_array().expect("a list").iter().map(|one| &one["decision"]).collect();
    // An obligation is never left out of a permit. A decision that doesn't fit
    // becomes `Indeterminate` instead.
    assert_eq!(all, [true, true, false, false]);
    assert_eq!(answer["evaluations"][2]["context"]["xacml.decision"], json!("Indeterminate"));
}

/// A request takes one thread and one place, regardless of the number of its
/// evaluations.
#[test]
fn requests_wait_for_their_turn_and_are_refused_when_the_queue_is_full() {
    let folder = folder_with(&slow_policy());
    let arguments = ["--authzen", "--threads", "1", "--queue", "0", "--budget", "1000000000000"];
    let server = Server::start(&folder, &arguments);
    let slow = json!({
        "subject": with_numbers(20_000),
        "action": {"name": "read"},
        "resource": {"type": "record", "id": "7"},
    });
    let slow = message("POST", ONE, &[("Content-Type", "application/json")], slow.to_string().as_bytes());
    let mut clients = Vec::new();
    let refused = until("the queue is full", || {
        // The previous slow request was refused if it arrived while the check below
        // was running, so each round sends another.
        clients.push(server.connect());
        clients.last_mut()?.write_all(&slow).expect("it's sent");
        std::thread::sleep(Duration::from_millis(50));
        let answer = post(&server, MANY, &[("X-Request-ID", "a")], &json!({"evaluations": [reads("alice")]}));
        (answer.status == 503).then_some(answer)
    });
    assert_eq!((refused.header("retry-after"), refused.header("x-request-id")), (Some("1"), Some("a")));
    assert_eq!(json_of(&refused), json!({"code": "unavailable", "error": "too many requests are waiting"}));
    assert_eq!(server.decide(&with_string("a", false)).status, 503);
    // The evaluation still runs after the client disconnects, and keeps its thread.
    drop(clients);
    assert_eq!(server.decide(&with_string("a", false)).status, 503);
}

#[test]
fn wrong_settings_are_named() {
    let folder = folder_with(&permits());
    let folder = folder.to_str().expect("a name");
    for (arguments, text) in [
        (&["--authzen-identifier", "https://pdp.example.com"][..], "need authzen"),
        (&["--authzen-obligations", "context"], "need authzen"),
        (&["--authzen", "--authzen-obligations", "ignore"], "must be deny or context"),
        (&["--authzen", "--authzen-identifier", "http://pdp.example.com"], "authzen-identifier: "),
        (&["--authzen", "--authzen-identifier", "https://pdp.example.com?a"], "authzen-identifier: "),
        (&["--authzen", "--authzen-identifier", ""], "authzen-identifier is empty"),
    ] {
        let output = run(&[&["--policies", folder], arguments].concat(), &[]);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.code() == Some(2) && error.contains(text), "{arguments:?}: {error}");
    }
}
