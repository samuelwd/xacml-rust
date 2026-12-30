//! The Elastic Common Schema 9.6.0. <https://www.elastic.co/docs/reference/ecs>
//!
//! Data without a field in the schema is written under `audit_log`, a custom name as the
//! schema's guidelines recommend. The input and the result of a decision are each written
//! there as a single text. If they were objects, every request with new member names
//! would add fields to the index.

use serde_json::{Value, json};

use super::{Object, allowed, flat, id_of, ip};
use crate::record::{Record, Service};
use crate::{Category, Severity};

pub(super) fn event(record: &Record, service: &Service) -> Value {
    let decision = |name: &str| record.get(&["decision", name]);
    let own = |name: &str| record.get(&[name]).cloned();
    let (category, mut kinds) = match record.category {
        Category::Access => (Some("api"), vec!["access"]),
        Category::Create => (Some("configuration"), vec!["creation"]),
        Category::Read => (Some("configuration"), vec!["access"]),
        Category::Update => (Some("configuration"), vec!["change"]),
        Category::Delete => (Some("configuration"), vec!["deletion"]),
        Category::Start => (Some("process"), vec!["start"]),
        Category::Stop => (Some("process"), vec!["end"]),
        Category::Other => (None, vec!["info"]),
    };
    match allowed(record) {
        Some(true) => kinds.push("allowed"),
        Some(false) => kinds.push("denied"),
        None => {}
    }
    let severity = match record.severity {
        Severity::Info => 1,
        Severity::Low => 3,
        Severity::Medium => 5,
        Severity::High => 8,
    };
    let level = match record.severity {
        Severity::Info => "info",
        Severity::Low => "notice",
        Severity::Medium => "warning",
        Severity::High => "error",
    };
    let reasons = decision("reasons").and_then(Value::as_array);
    let event = Object::default()
        .set("kind", "event")
        .set_some("category", category.map(|category| json!([category])))
        .set("type", kinds)
        .set("action", record.kind.as_str())
        .set("id", record.id.to_string())
        .set("provider", service.name.as_str())
        .set("severity", severity)
        .set_some("outcome", own("outcome"))
        .set_some("reason", own("reason"))
        .set_some("code", reasons.and_then(|reasons| reasons.first()).cloned())
        .set_some("duration", decision("duration_ns").cloned());

    let caller = record.get(&["actor"]);
    let user = decision("subject").or(caller.filter(|_| record.category != Category::Access));
    let named = |party: &Value| {
        Object::default()
            .set_some("id", id_of(party).cloned())
            .set_some("name", party.get("name").cloned())
    };
    let user_id = user.and_then(id_of).cloned();
    let address = record.text(&["address"]);
    let client = address.map(|address| {
        let (ip, port) = ip(address).unzip();
        Object::default()
            .set("address", address)
            .set_some("ip", ip)
            .set_some("port", port.flatten())
    });
    let rule = decision("policies")
        .and_then(|policies| policies.get(0))
        .map(|policy| {
            Object::default()
                .set_some("id", policy.get("id").cloned())
                .set_some("version", policy.get("version").cloned())
        });

    let mut decided = Object::default();
    for name in [
        "effect",
        "action",
        "path",
        "policies",
        "reasons",
        "obligations",
        "steps",
    ] {
        decided = decided.set_some(name, decision(name).cloned());
    }
    decided = decided
        .set_some("resource", decision("resource").cloned())
        .set_some("subject", decision("subject").cloned())
        .set_some("revisions", decision("revisions").map(flat))
        .set_some("input", decision("input").map(flat))
        .set_some("result", decision("result").map(flat));
    let mut rest = Object::default().set_object("decision", decided);
    for name in [
        "actor",
        "targets",
        "details",
        "count",
        "withheld",
        "masked",
        "cut",
        "undeclared",
    ] {
        rest = rest.set_some(name, own(name));
    }

    let id = |value: Option<Value>| Object::default().set_some("id", value);
    let service_fields = Object::default()
        .set("name", service.name.as_str())
        .set("version", service.version.as_str())
        .set_object(
            "node",
            Object::default().set_some("name", service.instance.as_deref()),
        );
    let document = Object::default()
        .set("@timestamp", crate::time::rfc3339(record.time))
        // The specification of ecs-logging recommends this order and the names with a
        // dot.
        .set("log.level", level)
        .set("message", record.title.as_str())
        .set("ecs.version", "9.6.0")
        .set("event", event.0)
        .set("service", service_fields.0)
        .set_object(
            "host",
            Object::default().set_some(
                "name",
                Some(service.host.as_str()).filter(|h| !h.is_empty()),
            ),
        )
        .set_object("trace", id(own("trace_id")))
        .set_object("span", id(own("span_id")))
        .set_object(
            "http",
            Object::default().set_object("request", id(own("request_id"))),
        )
        .set_object("user", user.map(named).unwrap_or_default())
        .set_object(
            "related",
            Object::default().set_some("user", user_id.map(|id| json!([id]))),
        )
        .set_object("client", client.unwrap_or_default())
        .set_object("rule", rule.unwrap_or_default())
        .set_some(
            "labels",
            (!service.labels.is_empty()).then(|| json!(service.labels)),
        )
        .set_object("audit_log", rest);
    Value::Object(document.0)
}
