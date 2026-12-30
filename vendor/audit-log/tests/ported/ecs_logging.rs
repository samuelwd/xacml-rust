//! The specification of Elastic's loggers, <https://github.com/elastic/ecs-logging>,
//! commit eabe5290f66632aa3cd7b275907570b1f1d19988, `spec/spec.json`, and the fields of
//! the Elastic Common Schema, <https://github.com/elastic/ecs>, tag v9.6.0,
//! `generated/csv/fields.csv`. Copyright Elasticsearch B.V., Apache License 2.0.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use audit_log::{
    AuditLog, Catalog, Category, DATA_CHANGED, Decision, Destination, Effect, Event, EventType,
    Field, Format, LOADED, Outcome, POLICY_CHANGED, Party, Privacy, STARTED, STOPPED, Service,
    Severity, decision_server_events,
};
use serde_json::{Value, json};

use crate::common::{Gate, LONG};

/// Returns the lines of a decision, of an event of the test's own type, and of several
/// events of a decision server, with most of the data that an event can have. The last
/// line is a start event without such data.
fn lines() -> Vec<String> {
    let made = EventType::new("test.thing.make", "Thing made")
        .category(Category::Create)
        .severity(Severity::High);
    let made = made
        .field(Field::text("note", 64))
        .field(Field::integer("size"));
    let kinds = decision_server_events().into_iter().chain([made]);
    let gate = Gate::default();
    let service = Service::new("pdp", "1.2.3")
        .instance("pod-1")
        .host("node-1")
        .label("region", "eu-1");
    let rules = ["input", "result", "subject", "action", "resource"]
        .iter()
        .fold(Privacy::new(), |rules, name| {
            rules.allow(&format!("/decision/{name}")).unwrap()
        });
    let log = AuditLog::builder(service)
        .catalog(Catalog::new(kinds).unwrap())
        .privacy(rules);
    let log = log
        .to(Destination::writer(gate.clone()).format(Format::Ecs))
        .start()
        .unwrap();
    let trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        .parse()
        .ok();
    let full = |event: Event| {
        let event = event
            .actor(Party::new("certificate", "app-1").name("App one"))
            .address("192.0.2.1:4711");
        event
            .target(Party::new("policy", "p1"))
            .reason("a reason")
            .request_id("r-1")
            .trace(trace)
    };
    let decision = Decision::new(Effect::Deny)
        .path("a/b")
        .policy("p1", Some("2".into()))
        .duration(Duration::from_micros(7));
    let decision = decision
        .subject(Party::new("user", "alice"))
        .action("read")
        .resource(Party::new("doc", "1"));
    let decision = decision
        .input(Arc::new(json!({"a": [1, {"b": null}]})))
        .result(Arc::new(json!(false)));
    let made = Event::new("test.thing.make")
        .detail("note", "n")
        .detail("size", 3);
    let mut events = vec![
        full(Event::decision(decision)),
        full(made).outcome(Outcome::Failure),
    ];
    events.extend(
        [STARTED, STOPPED, LOADED, DATA_CHANGED, POLICY_CHANGED].map(|kind| full(Event::new(kind))),
    );
    events.push(Event::new(STARTED));
    events
        .into_iter()
        .for_each(|event| assert!(log.logger().record(event).is_ok()));
    log.shutdown(LONG);
    gate.text().lines().map(str::to_owned).collect()
}

#[test]
fn the_specification_of_ecs_loggers() {
    let specification: Value =
        serde_json::from_str(include_str!("../fixtures/ported/ecs-logging-spec.json")).unwrap();
    for line in lines() {
        let record: Value = serde_json::from_str(&line).unwrap();
        for (name, field) in specification["fields"].as_object().unwrap() {
            let own = record.get(name);
            let value = own.or_else(|| record.pointer(&format!("/{}", name.replace('.', "/"))));
            assert!(
                field["required"] == false || value.is_some(),
                "{name} is missing: {line}"
            );
            assert!(
                field["top_level_field"] != true || own.is_some() || value.is_none(),
                "{name} is nested"
            );
            if let Some(index) = field["index"].as_u64() {
                // The specification sets the order of these fields, so that people can
                // read the line.
                let place = |name: &str| line.find(&format!("\"{name}\":")).unwrap();
                let before = ["@timestamp", "log.level", "message"][..index as usize].iter();
                assert!(
                    before.clone().all(|other| place(other) < place(name)),
                    "{name}"
                );
            }
            let Some(value) = value else { continue };
            let fits = match field["type"].as_str().unwrap() {
                "string" => value.is_string(),
                "datetime" => value
                    .as_str()
                    .is_some_and(|text| text.len() == 27 && text.ends_with('Z')),
                "integer" => value.is_i64(),
                _ => value.is_object(),
            };
            assert!(fits, "{name}: {value}");
        }
        for name in record["labels"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, _)| name)
        {
            assert!(!name.contains(['.', '*', '\\']), "{name}");
        }
    }
}

/// Calls a function with the name and the value of each field in a document.
fn each(prefix: &str, value: &Value, known: &Value, check: &mut impl FnMut(&str, &Value)) {
    let Some(members) = value
        .as_object()
        .filter(|_| !known["fields"][prefix].is_array())
    else {
        return check(prefix, value);
    };
    for (name, value) in members {
        let name = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}.{name}")
        };
        each(&name, value, known, check);
    }
}

#[test]
fn every_field_is_one_of_ecs_with_its_type() {
    let known: Value =
        serde_json::from_str(include_str!("../fixtures/ported/ecs-fields.json")).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for line in lines() {
        let record = serde_json::from_str(&line).unwrap();
        each("", &record, &known, &mut |name, value| {
            // Data without an ECS field is under a custom name, as ECS recommends.
            if name.starts_with("audit_log.") {
                return;
            }
            let field = &known["fields"][name];
            assert!(field.is_array(), "{name} isn't a field of ECS");
            seen.insert(name.to_owned());
            let fits = |value: &Value| match field[0].as_str().unwrap() {
                "long" => value.is_i64() || value.is_u64(),
                "ip" => value
                    .as_str()
                    .is_some_and(|text| text.parse::<IpAddr>().is_ok()),
                "object" => value.is_object(),
                _ => value.is_string(),
            };
            match (field[1] == true, value.as_array()) {
                (true, Some(values)) => assert!(values.iter().all(fits), "{name}: {value}"),
                (false, None) => assert!(fits(value), "{name}: {value}"),
                _ => panic!("{name} is a list in one and not in the other: {value}"),
            }
        });
    }
    assert!(seen.len() > 25, "{seen:?}");
}
