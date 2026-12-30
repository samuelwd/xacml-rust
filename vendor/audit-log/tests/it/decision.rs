//! Tests how decisions are written, by comparison with OPA's own lines and with OCSF's
//! schema.

use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "ocsf")]
use audit_log::{DATA_CHANGED, DECIDED, LOADED, Outcome, POLICY_CHANGED, STOPPED};
use audit_log::{
    Decision, Destination, Effect, Event, Format, Party, Privacy, STARTED, Service,
    decision_server_events,
};
use serde_json::{Value, json};

use crate::common::{Gate, LONG};

/// Writes events in a format and reads the lines back.
fn written(
    privacy: Privacy,
    format: Format,
    events: impl IntoIterator<Item = Event>,
) -> Vec<Value> {
    write(privacy, format, events).records()
}

fn write(privacy: Privacy, format: Format, events: impl IntoIterator<Item = Event>) -> Gate {
    let gate = Gate::default();
    let service = Service::new("pdp", "1.22.2")
        .instance("one")
        .label("app", "example")
        .host("node-1");
    let log = audit_log::AuditLog::builder(service)
        .catalog(audit_log::Catalog::new(decision_server_events()).unwrap())
        .privacy(privacy)
        .to(Destination::writer(gate.clone()).format(format))
        .start()
        .unwrap();
    for event in events {
        let known = !format!("{event:?}").contains("no.such.type");
        assert_eq!(log.logger().record(event).is_ok(), known);
    }
    assert_eq!(log.shutdown(LONG).records, 0);
    gate
}

/// Creates the event for a decision that OPA logged.
fn decided(opa: &Value) -> Event {
    let effect = match &opa["result"] {
        Value::Bool(true) => Effect::Permit,
        Value::Bool(false) => Effect::Deny,
        Value::Null => Effect::Undefined,
        _ => Effect::Other,
    };
    let nanos = opa["metrics"]["timer_rego_query_eval_ns"].as_u64().unwrap();
    let mut decision = Decision::new(effect)
        .path(opa["path"].as_str().unwrap().to_owned())
        .duration(Duration::from_nanos(nanos));
    if let Some(result) = opa.get("result") {
        decision = decision.result(Arc::new(result.clone()));
    }
    let mut input = opa.get("input").cloned();
    // OPA's mask removed these values from the recorded input.
    match opa["req_id"].as_u64().unwrap() {
        5 => {
            input = Some(json!({"user": "alice", "password": "hunter2", "email": "a@example.com"}))
        }
        6 => input = Some(json!({"user": "alice", "hide": true})),
        _ => {}
    }
    if let Some(input) = input {
        decision = decision.input(Arc::new(input));
    }
    Event::decision(decision).address(opa["requested_by"].as_str().unwrap().to_owned())
}

/// Checks the form of the values that differ between two programs, and removes them.
fn comparable(mut event: Value) -> Value {
    let object = event.as_object_mut().unwrap();
    let id = object.remove("decision_id").unwrap();
    let id = id.as_str().unwrap().to_owned();
    let dashes: Vec<_> = id
        .char_indices()
        .filter(|(_, c)| *c == '-')
        .map(|(at, _)| at)
        .collect();
    assert!(id.len() == 36 && dashes == [8, 13, 18, 23], "{id}");
    object.remove("timestamp");
    if let Some(time) = object.remove("time") {
        let time = time.as_str().unwrap();
        assert!(time.starts_with("20"), "{time}");
    }
    // This is the number of the request in one OPA process.
    object.remove("req_id");
    object["labels"]
        .as_object_mut()
        .unwrap()
        .remove("id")
        .unwrap();
    // This crate writes only one of OPA's timers, the one for the evaluation.
    object["metrics"]
        .as_object_mut()
        .unwrap()
        .retain(|name, _| name == "timer_rego_query_eval_ns");
    event
}

#[test]
fn the_same_lines_as_opa() {
    let recorded = include_str!("../fixtures/opa/console.jsonl");
    let console: Vec<Value> = recorded
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let uploads: Value =
        serde_json::from_str(include_str!("../fixtures/opa/uploads.json")).unwrap();
    let uploaded = uploads[0]["events"].as_array().unwrap().clone();
    assert_eq!((console.len(), uploaded.len()), (7, 7));

    // OPA's policy masks depending on the input, and the settings here depending on the
    // path. For the decision whose whole input OPA erased, the input is therefore not
    // compared.
    let rules = || {
        let rules = Privacy::new()
            .allow("/decision/result")
            .unwrap()
            .allow("/address")
            .unwrap();
        rules.allow("/decision/input").unwrap()
    };
    for (format, opa) in [(Format::OpaConsole, console), (Format::Opa, uploaded)] {
        let ours = written(rules(), format, opa.iter().map(decided));
        for (ours, opa) in ours.into_iter().zip(opa) {
            let number = opa["req_id"].as_u64().unwrap();
            let (mut ours, mut opa) = (comparable(ours), comparable(opa));
            if number == 5 {
                // OPA's policy erases the password and masks the email address. This crate
                // masks the password because of its name, without a setting.
                assert_eq!(
                    (&opa["erased"], &opa["masked"]),
                    (&json!(["/input/password"]), &json!(["/input/email"]))
                );
                assert_eq!(ours["masked"], json!(["/input/password"]));
                assert_eq!(
                    ours["input"],
                    json!({"user": "alice", "email": "a@example.com", "password": "[secret]"})
                );
                for event in [&mut ours, &mut opa] {
                    let event = event.as_object_mut().unwrap();
                    for name in ["input", "masked", "erased"] {
                        event.remove(name);
                    }
                }
            }
            if number == 6 {
                ours.as_object_mut().unwrap().remove("input");
                opa.as_object_mut().unwrap().remove("erased");
            }
            assert_eq!(ours, opa, "decision {number}");
        }
    }
}

#[test]
fn masked_and_erased_as_in_opa() {
    let input = json!({"user": "alice", "email": "a@example.com"});
    let rules = Privacy::new()
        .allow("/decision/input")
        .unwrap()
        .mask("/decision/input/email")
        .unwrap();
    let event = Event::decision(Decision::new(Effect::Deny).input(Arc::new(input)));
    let line = written(rules, Format::Opa, [event]).remove(0);
    assert_eq!(line["masked"], json!(["/input/email"]));
    assert_eq!(line["input"]["user"], "alice");
    assert_ne!(line["input"]["email"], "a@example.com");

    // Without a setting, the input is left out, and the line says so.
    let event = Event::decision(Decision::new(Effect::Deny).input(Arc::new(json!({"a": 1}))));
    let line = written(Privacy::new(), Format::Opa, [event]).remove(0);
    assert_eq!(
        (line.get("input"), &line["erased"]),
        (None, &json!(["/input"]))
    );
}

#[test]
fn opa_s_line_has_what_opa_has_no_member_for() {
    let event = Event::decision(Decision::new(Effect::Deny).input(Arc::new(json!({"a": 1}))))
        .actor(Party::new("app", "billing"))
        .address("10.0.0.1")
        .target(Party::new("door", "a"))
        .target(Party::new("door", "b"))
        .reason("closed");
    let rules = || Privacy::new().mask("/reason").unwrap();
    let line = written(rules(), Format::Opa, [event.clone()]).remove(0);
    assert_eq!(line["requested_by"], "10.0.0.1");
    assert_eq!(line["erased"], json!(["/input"]));
    assert_eq!(
        line["audit_log"],
        json!({
            "actor": {"kind": "app", "id": "billing"},
            "targets": [{"kind": "door", "id": "a"}, {"kind": "door", "id": "b"}],
            "reason": "[masked]",
            "masked": ["/reason"],
        })
    );
    // `audit_log` is only written if it has members.
    let line = written(
        rules(),
        Format::Opa,
        [Event::decision(Decision::new(Effect::Deny))],
    );
    assert_eq!(line[0].get("audit_log"), None);
}

#[cfg(all(feature = "cef", feature = "leef"))]
#[test]
fn a_withheld_subject_leaves_the_user_empty() {
    let event = || {
        Event::decision(Decision::new(Effect::Deny).subject(Party::new("user", "alice")))
            .actor(Party::new("app", "billing"))
            .target(Party::new("door", "harmless"))
            .target(Party::new("door", "victim"))
    };
    let line = |rules, format| write(rules, format, [event()]).text();
    let cef = line(Privacy::new(), Format::Cef);
    assert!(
        !cef.contains(" suid=") && cef.contains(" cs6=app/billing"),
        "{cef}"
    );
    assert!(
        cef.contains("flexString1Label=targets flexString1=door/harmless,door/victim"),
        "{cef}"
    );
    assert!(
        cef.contains(r#"flexString2Label=leftOut flexString2={"withheld":["/decision/subject"]}"#),
        "{cef}"
    );
    let leef = line(Privacy::new(), Format::Leef);
    assert!(
        !leef.contains("\tusrName=") && leef.contains("\tcaller=app/billing"),
        "{leef}"
    );
    assert!(
        leef.contains("\ttargets=door/harmless,door/victim\t")
            && leef.contains(r#"leftOut={"withheld":["/decision/subject"]}"#),
        "{leef}"
    );
    let allowed = || Privacy::new().allow("/decision/subject").unwrap();
    assert!(line(allowed(), Format::Cef).contains(" suid=alice "));
    assert!(line(allowed(), Format::Leef).contains("\tusrName=alice\t"));
}

/// Returns a decision from a batch, with all details that a server adds to a decision.
fn answered(effect: Effect, answer: bool) -> Event {
    Event::decision(Decision::new(effect).obligation("log"))
        .detail("decision_id", "7f3a")
        .detail("index", 0)
        .detail("answer", answer)
        .detail("advice", vec!["tell", "ask"])
}

fn answer_details() -> Value {
    json!({"decision_id": "7f3a", "index": 0, "answer": false, "advice": ["tell", "ask"]})
}

#[test]
fn json_has_what_the_caller_was_told() {
    let event = answered(Effect::Permit, false);
    let record = written(Privacy::new(), Format::Json, [event]).remove(0);
    assert_eq!(record["details"], answer_details());
    let decision = json!({"effect": "permit", "obligations": ["log"]});
    assert_eq!(record["decision"], decision);
    assert_eq!(record.get("undeclared"), None);

    let event = Event::decision(Decision::new(Effect::Deny));
    let many: Vec<_> = (0..33).map(|number| number.to_string()).collect();
    let event = event.detail("advice", many);
    let record = written(Privacy::new(), Format::Json, [event]).remove(0);
    assert_eq!(record["details"]["advice"].as_array().unwrap().len(), 32);
    assert_eq!(record["cut"], json!(["/details/advice"]));
}

#[test]
fn opa_has_the_answer_beside_its_result() {
    let event = answered(Effect::Permit, false);
    let line = written(Privacy::new(), Format::Opa, [event]).remove(0);
    assert_eq!(line["result"], true);
    assert_eq!(line["audit_log"]["details"], answer_details());
}

#[test]
fn opa_has_the_id_that_the_caller_got() {
    let batch = || {
        [
            answered(Effect::Permit, true),
            answered(Effect::Deny, false),
        ]
    };
    let lines = written(Privacy::new(), Format::Opa, batch());
    let ids = [&lines[0], &lines[1]].map(|line| &line["audit_log"]["id"]);
    assert!(ids[0].is_string() && ids[1].is_string() && ids[0] != ids[1]);
    assert!(lines.iter().all(|line| line["decision_id"] == "7f3a"));
    // A masked or cut ID isn't used as the `decision_id`.
    let masked = Privacy::new().mask("/details/decision_id").unwrap();
    let lines = written(masked, Format::Opa, batch());
    assert_ne!(lines[0]["decision_id"], lines[1]["decision_id"]);
    let long = Event::decision(Decision::new(Effect::Deny));
    let long = long.detail("decision_id", "x".repeat(300));
    let line = written(Privacy::new(), Format::Opa, [long]).remove(0);
    assert_eq!(line["decision_id"].as_str().unwrap().len(), 36);
}

#[test]
fn what_the_application_took_out_is_named() {
    let event = || {
        let decision = Decision::new(Effect::Deny)
            .input(Arc::new(json!({"user": {"phone": "x"}})))
            .erased("/decision/input/user/eve@example.com")
            .erased("/decision/result/a~1b")
            .masked("/decision/input/user/phone");
        Event::decision(decision)
    };
    let notes = |privacy, name: &str| {
        let record = written(privacy, Format::Json, [event()]).remove(0);
        record.get(name).cloned().unwrap_or_default()
    };
    let documents = json!(["/decision/input", "/decision/result"]);
    // A member's name can be confidential too, so only the whole document is listed.
    assert_eq!(notes(Privacy::new(), "withheld"), documents);
    assert_eq!(notes(Privacy::new(), "masked"), Value::Null);
    let elsewhere = || Privacy::new().allow("/decision/input/action").unwrap();
    assert_eq!(notes(elsewhere(), "withheld"), documents);

    let allowed = || {
        let rules = Privacy::new().allow("/decision/input").unwrap();
        rules.allow("/decision/result").unwrap()
    };
    let withheld = json!([
        "/decision/input/user/eve@example.com",
        "/decision/result/a~1b"
    ]);
    assert_eq!(notes(allowed(), "withheld"), withheld);
    let masked = json!(["/decision/input/user/phone"]);
    assert_eq!(notes(allowed(), "masked"), masked);
    let line = written(allowed(), Format::Opa, [event()]).remove(0);
    let erased = json!(["/input/user/eve@example.com", "/result/a~1b"]);
    assert_eq!(line["erased"], erased);
    assert_eq!(line["masked"], json!(["/input/user/phone"]));
    // If the operator masks the parent, the place isn't listed either.
    let rules = allowed().mask("/decision/input/user").unwrap();
    assert_eq!(notes(rules, "masked"), json!(["/decision/input/user"]));
}

#[test]
fn a_place_that_cannot_be_named_is_counted() {
    let allowed = || Privacy::new().allow("/decision/input").unwrap();
    let withheld = |decision: Decision| {
        let line = written(allowed(), Format::Json, [Event::decision(decision)]).remove(0);
        line["withheld"].clone()
    };
    let mut decision = Decision::new(Effect::Deny);
    for place in ["", "input", "/input/a", "/decision/subject/id", "/reason"] {
        decision = decision.erased(place);
    }
    let decision = decision
        .erased(format!("/decision/input/{}", "x".repeat(2000)))
        .erased(format!("/decision/input/{}", "x".repeat(300)))
        .erased("/decision/input/Bearer 0123456789abcdef0123456789")
        .erased("/decision/input/a");
    assert_eq!(withheld(decision), json!(["/decision/input/a", "8 more"]));

    let many = (0..40).fold(Decision::new(Effect::Deny), |decision, number| {
        decision.erased(format!("/decision/input/{number}"))
    });
    let withheld = withheld(many);
    assert_eq!(withheld.as_array().unwrap().len(), 33);
    assert_eq!(withheld[32], "8 more");
}

#[test]
fn a_record_that_is_cut_still_has_the_answer() {
    let gate = Gate::default();
    let log = audit_log::AuditLog::builder(Service::new("pdp", "1"))
        .catalog(audit_log::Catalog::new(decision_server_events()).unwrap())
        .longest_record(4096)
        .to(Destination::writer(gate.clone()))
        .start()
        .unwrap();
    let long: Vec<_> = (0..32).map(|number| format!("{number:01000}")).collect();
    let event = answered(Effect::Permit, false).detail("advice", long.clone());
    log.logger().record(event).unwrap();
    log.shutdown(LONG);
    let record = gate.records().remove(0);
    assert_eq!(record["details"], json!({"answer": false, "index": 0}));
    assert_eq!(record["cut"], json!(["/details"]));
}

/// Checks that a search for refusals finds each record of a refusal, and no other. The
/// detail `answer` decides, or the effect if there's no answer. If the answer is
/// masked, the record must not show what it was.
#[cfg(any(feature = "ocsf", feature = "ecs", feature = "cef", feature = "leef"))]
fn refusals_are_found(format: Format, is_refusal: impl Fn(&str) -> bool) {
    let without = |effect| Event::decision(Decision::new(effect));
    for (event, refused) in [
        (answered(Effect::Permit, false), true),
        (answered(Effect::Permit, true), false),
        (answered(Effect::Deny, false), true),
        (answered(Effect::Other, false), true),
        (without(Effect::Permit), false),
        (without(Effect::Deny), true),
        (without(Effect::Indeterminate), true),
    ] {
        let line = write(Privacy::new(), format, [event]).text();
        assert_eq!(is_refusal(&line), refused, "{line}");
    }
    // With a masked answer, the effect doesn't show what the caller was told.
    for told in [true, false] {
        let masked = Privacy::new().mask("/details/answer").unwrap();
        let line = write(masked, format, [answered(Effect::Permit, told)]).text();
        let line = line.to_lowercase();
        assert!(
            !line.contains("allowed") && !line.contains("denied"),
            "{line}"
        );
        assert!(!is_refusal(&line));
    }
}

#[cfg(feature = "ocsf")]
#[test]
fn ocsf_has_what_the_caller_was_told() {
    let event = || answered(Effect::Permit, false);
    let line = written(Privacy::new(), Format::Ocsf, [event()]).remove(0);
    assert_eq!(line["unmapped"]["details"], answer_details());
    assert_eq!(
        line["actor"]["authorizations"],
        json!([{"decision": "permit"}])
    );
    refusals_are_found(Format::Ocsf, |line| line.contains("\"action_id\":2,"));
}

#[cfg(feature = "ecs")]
#[test]
fn ecs_has_what_the_caller_was_told() {
    let event = || answered(Effect::Permit, false);
    let line = written(Privacy::new(), Format::Ecs, [event()]).remove(0);
    assert_eq!(line["audit_log"]["details"], answer_details());
    assert_eq!(line["audit_log"]["decision"]["effect"], "permit");
    refusals_are_found(Format::Ecs, |line| {
        line.contains("\"type\":[\"access\",\"denied\"]")
    });
}

#[cfg(feature = "cef")]
#[test]
fn cef_has_what_the_caller_was_told() {
    let line = |event| write(Privacy::new(), Format::Cef, [event]).text();
    let details = |line: &str| {
        let (_, message) = line.split_once(" msg=").unwrap();
        serde_json::from_str::<Value>(message.trim_end()).unwrap()
    };
    assert_eq!(
        details(&line(answered(Effect::Permit, false))),
        answer_details()
    );
    refusals_are_found(Format::Cef, |line| line.contains(" act=denied "));
    // This also holds if `msg` has no room for the details.
    let advice: Vec<_> = (0..32).map(|number| format!("{number:0100}")).collect();
    let event = Event::decision(Decision::new(Effect::Permit)).detail("advice", advice);
    let line = line(event.detail("answer", false));
    assert!(
        line.contains(" act=denied ") && line.contains(r#"{"cut":["msg"]}"#),
        "{line}"
    );
}

#[cfg(feature = "leef")]
#[test]
fn leef_has_what_the_caller_was_told() {
    let line = write(
        Privacy::new(),
        Format::Leef,
        [answered(Effect::Permit, false)],
    );
    let line = line.text();
    let details = line
        .split('\t')
        .find_map(|part| part.trim_end().strip_prefix("details="));
    let details: Value = serde_json::from_str(details.unwrap()).unwrap();
    assert_eq!(details, answer_details());
    assert!(line.contains("\teffect=permit\t"), "{line}");
    refusals_are_found(Format::Leef, |line| line.contains("\tcat=denied\t"));
}

#[cfg(feature = "otlp")]
#[test]
fn otlp_has_what_the_caller_was_told() {
    use audit_log::Endpoint;
    let server = crate::server::Http::new(None, |_, _| crate::server::ok("{}"));
    let log = audit_log::AuditLog::builder(Service::new("pdp", "1"))
        .catalog(audit_log::Catalog::new(decision_server_events()).unwrap())
        .to(Destination::otlp(Endpoint::new(server.url("http"))))
        .start()
        .unwrap();
    log.logger()
        .record(answered(Effect::Permit, false))
        .unwrap();
    assert_eq!(log.shutdown(LONG).records, 0);
    let body = server.seen().remove(0).json();
    let record = &body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["body"];
    let member = |value: &Value, name: &str| {
        let members = value["kvlistValue"]["values"].as_array().unwrap();
        let found = members.iter().find(|pair| pair["key"] == name);
        found.unwrap()["value"].clone()
    };
    let details = member(record, "details");
    assert_eq!(member(&details, "answer"), json!({"boolValue": false}));
    assert_eq!(member(&details, "index"), json!({"intValue": "0"}));
    let text = |text: &str| json!({"stringValue": text});
    assert_eq!(member(&details, "decision_id"), text("7f3a"));
    let advice = json!({"arrayValue": {"values": [text("tell"), text("ask")]}});
    assert_eq!(member(&details, "advice"), advice);
}

#[test]
fn opa_has_no_line_for_other_events() {
    assert!(written(Privacy::new(), Format::Opa, [Event::new(STARTED)]).is_empty());
}

#[cfg(feature = "ocsf")]
fn all_kinds() -> Vec<Event> {
    let caller = || Party::new("service", "gateway");
    let full = Decision::new(Effect::Deny)
        .subject(Party::new("user", "alice").name("Alice"))
        .action("delete")
        .resource(Party::new("document", "42"))
        .policy("documents", Some("7".into()))
        .revision("main", "abc")
        .reason("not_owner")
        .obligation("log")
        .duration(Duration::from_micros(1500))
        .steps(12)
        .input(Arc::new(json!({"a": [1, {"b": null}]})))
        .result(Arc::new(json!({"allow": false})));
    let mut events = vec![
        Event::decision(full)
            .actor(caller())
            .address("10.0.0.1:4242")
            .target(Party::new("tenant", "t1"))
            .trace(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                    .parse()
                    .ok(),
            )
            .request_id("r-1"),
        answered(Effect::Permit, false),
        Event::decision(Decision::new(Effect::NotApplicable)),
        Event::decision(Decision::new(Effect::Indeterminate).action("read"))
            .address("not an address"),
        Event::new(LOADED).outcome(Outcome::Success),
        Event::new("no.such.type").actor(caller()).address("::1"),
    ];
    for event in decision_server_events() {
        let name = || event.name().to_owned();
        if name() != DECIDED {
            events.push(
                Event::new(name())
                    .actor(caller())
                    .address("[::1]:1")
                    .target(Party::new("policy", "p")),
            );
            events.push(
                Event::new(name())
                    .outcome(Outcome::Failure)
                    .reason("because"),
            );
        }
    }
    assert!(
        [STARTED, STOPPED, POLICY_CHANGED, DATA_CHANGED]
            .iter()
            .all(|name| {
                decision_server_events()
                    .iter()
                    .any(|event| event.name() == *name)
            })
    );
    events
}

#[cfg(feature = "ocsf")]
#[test]
fn ocsf_events_are_valid() {
    let schemas: Value =
        serde_json::from_str(include_str!("../fixtures/ocsf/schema.json")).unwrap();
    let schema = |uid: &str| {
        let mut schema = schemas["classes"][uid].clone();
        schema["$defs"] = schemas["$defs"].clone();
        schema["$schema"] = "http://json-schema.org/draft-07/schema#".into();
        jsonschema::validator_for(&schema).unwrap()
    };
    let validators = ["0", "3004", "6002", "6003"].map(|uid| (uid, schema(uid)));
    let everything = [
        "/decision/subject",
        "/decision/action",
        "/decision/resource",
        "/decision/input",
        "/decision/result",
        "/address",
    ];
    let open = everything
        .iter()
        .fold(Privacy::new(), |rules, path| rules.allow(path).unwrap());
    let mut seen = std::collections::BTreeSet::new();
    for rules in [open, Privacy::new()] {
        for event in written(rules, Format::Ocsf, all_kinds()) {
            let uid = event["class_uid"].to_string();
            let (_, validator) = validators.iter().find(|(class, _)| *class == uid).unwrap();
            let errors: Vec<_> = validator
                .iter_errors(&event)
                .map(|error| format!("{}: {error}", error.instance_path()))
                .collect();
            assert!(errors.is_empty(), "{errors:#?}\n{event:#}");
            seen.insert(uid);
        }
    }
    assert_eq!(seen.len(), 4, "{seen:?}");
}

#[cfg(feature = "ocsf")]
#[test]
fn an_ocsf_decision() {
    let allow = Privacy::new()
        .allow("/decision/subject")
        .unwrap()
        .allow("/decision/action")
        .unwrap();
    let event = written(allow, Format::Ocsf, all_kinds()).remove(0);
    assert_eq!(
        (
            &event["class_uid"],
            &event["activity_id"],
            &event["type_uid"]
        ),
        (&json!(6003), &json!(4), &json!(600_304))
    );
    assert_eq!(
        (&event["action"], &event["status_code"]),
        (&json!("Denied"), &json!("not_owner"))
    );
    assert_eq!(event["actor"]["user"]["uid"], "alice");
    assert_eq!(
        event["actor"]["application"],
        json!({"uid": "gateway", "name": "gateway", "type": "service"})
    );
    assert_eq!(
        event["actor"]["authorizations"][0]["policy"]["uid"],
        "documents"
    );
    assert_eq!(event["api"]["request"]["uid"], "r-1");
    assert_eq!(
        event["src_endpoint"],
        json!({"ip": "10.0.0.1", "port": 4242})
    );
}

#[test]
fn a_decision_that_is_masked_or_hashed_as_a_whole() {
    let event = || {
        let decision = Decision::new(Effect::Deny)
            .path("doors/allow")
            .reason("closed")
            .policy("main", Some("7".into()));
        Event::decision(decision.subject(Party::new("user", "alice")))
    };
    let masked = Privacy::new().mask("/decision").unwrap();
    let key = audit_log::HashKey::new(&[7; 32]).unwrap();
    let hashed = Privacy::new().hash("/decision").unwrap().hash_key(key);
    for (rules, begin) in [(masked, "[masked]"), (hashed, "hmac-sha256:")] {
        let record = written(rules, Format::Json, [event()]).remove(0);
        let decision = record["decision"].as_object().unwrap();
        assert_eq!(decision["effect"], "deny");
        for name in ["path", "policies", "reasons", "subject"] {
            let value = decision[name].as_str().unwrap_or_default();
            assert!(value.starts_with(begin), "{name}: {record}");
            let place = json!(format!("/decision/{name}"));
            assert!(
                record["masked"].as_array().unwrap().contains(&place),
                "{record}"
            );
        }
    }
}

#[cfg(feature = "ocsf")]
#[test]
fn targets_for_which_a_class_of_ocsf_has_no_attribute() {
    let door = |id: &'static str| Party::new("door", id);
    let own = |id: &str| json!({"kind": "door", "id": id});
    // `STARTED` and `STOPPED` are Application Lifecycle events, `LOADED` is an Entity
    // Management event, and a decision is an API Activity event.
    let line = |rules, event| written(rules, Format::Ocsf, [event]).remove(0);
    let one = |kind: &'static str| Event::new(kind).target(door("a"));
    for kind in [STARTED, STOPPED] {
        let started = line(Privacy::new(), one(kind));
        assert_eq!(started["unmapped"]["targets"], json!([own("a")]), "{kind}");
    }
    let loaded = line(Privacy::new(), one(LOADED));
    assert_eq!(loaded["entity"]["uid"], "a");
    assert_eq!(loaded["unmapped"].get("targets"), None);
    let loaded = line(Privacy::new(), one(LOADED).target(door("b")));
    assert_eq!(loaded["unmapped"]["targets"], json!([own("a"), own("b")]));
    let decided = || Event::decision(Decision::new(Effect::Deny)).target(door("a"));
    let decision = line(Privacy::new(), decided());
    assert_eq!(decision["resources"][0]["uid"], "a");
    assert_eq!(decision["unmapped"].get("targets"), None);
    // A mask or hash replaces the whole list with a text.
    for event in [one(STARTED), one(LOADED), decided()] {
        let masked = line(Privacy::new().mask("/targets").unwrap(), event);
        assert_eq!(masked["unmapped"]["targets"], "[masked]", "{masked}");
    }
}

#[test]
fn a_subject_is_not_the_input_if_an_input_was_left_out() {
    let subject = json!({"kind": "user", "id": "alice"});
    let event = |input: Value| {
        let decision = Decision::new(Effect::Deny).subject(Party::new("user", "alice"));
        Event::decision(decision.input(Arc::new(input)))
    };
    let rules = || Privacy::new().allow("/decision/subject").unwrap();
    // The settings withhold the input, or the record would be too long with it.
    let long = json!(vec!["x".repeat(1000); 200]);
    let whole = rules().allow("/decision/input").unwrap();
    for (rules, input) in [(rules(), json!({"a": 1})), (whole, long)] {
        let line = written(rules, Format::Opa, [event(input)]).remove(0);
        assert_eq!(line.get("input"), None, "{line}");
        assert_eq!(line["erased"], json!(["/input"]), "{line}");
        assert_eq!(line["audit_log"]["subject"], subject, "{line}");
    }
    // Without an input, the subject is the input, and is there once.
    let decision = Decision::new(Effect::Deny).subject(Party::new("user", "alice"));
    let line = written(rules(), Format::Opa, [Event::decision(decision)]).remove(0);
    assert_eq!(line["input"], json!({"subject": subject}));
    assert_eq!(line.get("audit_log"), None, "{line}");
}
