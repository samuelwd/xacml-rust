//! OCSF 1.10.0. <https://schema.ocsf.io/1.10.0>
//!
//! A decision is written as an API Activity (6003). It's the only class that has
//! the requested operation, an actor with the policies that authorized the
//! request (`actor.authorizations`), the resources, and, in the profile
//! `security_control`, whether the action was allowed. Authorize Session (3003)
//! describes the privileges of a new session, not a single request.

use serde_json::{Value, json};

use super::{Object, allowed, id_of, ip};
use crate::record::{Record, Service};
use crate::{Category, Severity};

struct Class {
    uid: u32,
    name: &'static str,
    category: u32,
    category_name: &'static str,
    activity: u32,
    activity_name: String,
}

fn class(record: &Record) -> Class {
    let api = |activity, name: &str| Class {
        uid: 6003,
        name: "API Activity",
        category: 6,
        category_name: "Application Activity",
        activity,
        activity_name: name.to_owned(),
    };
    let entity = |activity, name: &str| Class {
        uid: 3004,
        name: "Entity Management",
        category: 3,
        category_name: "Identity & Access Management",
        ..api(activity, name)
    };
    let lifecycle = |activity, name: &str| Class {
        uid: 6002,
        name: "Application Lifecycle",
        ..api(activity, name)
    };
    match record.category {
        Category::Access => {
            let action = record
                .text(&["decision", "action"])
                .unwrap_or_default()
                .to_ascii_lowercase();
            match action.as_str() {
                "create" => api(1, "Create"),
                "read" | "get" | "view" => api(2, "Read"),
                "update" | "write" | "edit" => api(3, "Update"),
                "delete" => api(4, "Delete"),
                "list" => api(5, "List"),
                _ => api(99, record.title.as_str()),
            }
        }
        Category::Create => entity(1, "Create"),
        Category::Read => entity(2, "Read"),
        Category::Update => entity(3, "Update"),
        Category::Delete => entity(4, "Delete"),
        Category::Start => lifecycle(3, "Start"),
        Category::Stop => lifecycle(4, "Stop"),
        Category::Other => Class {
            uid: 0,
            name: "Base Event",
            category: 0,
            category_name: "Uncategorized",
            activity: 99,
            activity_name: record.title.as_str().to_owned(),
        },
    }
}

pub(super) fn event(record: &Record, service: &Service) -> Value {
    let class = class(record);
    let product =
        json!({"name": service.name, "version": service.version, "vendor_name": service.vendor});
    let metadata = Object::default()
        .set("version", "1.10.0")
        .set("product", product.clone())
        .set("uid", record.id.to_string())
        .set("event_code", record.kind.as_str())
        .set_some(
            "profiles",
            (class.uid == 6003).then(|| json!(["security_control"])),
        )
        .set_some("correlation_uid", record.get(&["trace_id"]).cloned());
    let (severity, severity_name) = match record.severity {
        Severity::Info => (1, "Informational"),
        Severity::Low => (2, "Low"),
        Severity::Medium => (3, "Medium"),
        Severity::High => (4, "High"),
    };
    let (status, status_name) = match record.text(&["outcome"]) {
        Some("success") => (1, "Success"),
        Some("failure") => (2, "Failure"),
        _ => (0, "Unknown"),
    };
    let time = u64::try_from(crate::time::since_epoch(record.time).as_millis()).unwrap_or(u64::MAX);
    let event = Object::default()
        .set("metadata", metadata.0)
        .set("time", time)
        .set("class_uid", class.uid)
        .set("class_name", class.name)
        .set("category_uid", class.category)
        .set("category_name", class.category_name)
        .set("activity_id", class.activity)
        .set("activity_name", class.activity_name)
        .set("type_uid", class.uid * 100 + class.activity)
        .set("severity_id", severity)
        .set("severity", severity_name)
        .set("status_id", status)
        .set("status", status_name)
        .set("message", record.title.as_str())
        .set_some("status_code", first_reason(record))
        .set_some("status_detail", record.get(&["reason"]).cloned())
        .set_some("count", record.get(&["count"]).cloned())
        .set_object("unmapped", rest(record));
    let event = match allowed(record).filter(|_| class.uid == 6003) {
        Some(true) => event.set("action_id", 1).set("action", "Allowed"),
        Some(false) => event.set("action_id", 2).set("action", "Denied"),
        None if class.uid == 6003 => event.set("action_id", 0).set("action", "Unknown"),
        None => event,
    };
    let event = match class.uid {
        6003 => access(event, record, service),
        3004 => {
            let actor = actor(record);
            let entity = record.get(&["targets"]).and_then(|targets| targets.get(0));
            let entity = entity.map_or_else(
                || json!({"name": record.kind.as_str().split('.').take(2).collect::<Vec<_>>().join(".")}),
                |target| Value::Object(typed("type", target).0),
            );
            event
                .set("entity", entity)
                .set_object("actor", actor)
                .set_some("src_endpoint", endpoint(record))
        }
        6002 => event.set(
            "application",
            json!({"name": service.name, "product": product}),
        ),
        _ => event,
    };
    Value::Object(event.0)
}

fn first_reason(record: &Record) -> Option<Value> {
    record.get(&["decision", "reasons"])?.get(0).cloned()
}

/// Returns the `uid` and `name` of a party, and its kind in the member that `kind`
/// names.
fn typed(kind: &str, party: &Value) -> Object {
    Object::default()
        .set_some("uid", id_of(party).cloned())
        .set_some("name", party.get("name").cloned())
        .set_some(kind, party.get("kind").cloned())
}

fn endpoint(record: &Record) -> Option<Value> {
    let address = record.text(&["address"])?;
    Some(match ip(address) {
        Some((ip, port)) => Value::Object(Object::default().set("ip", ip).set_some("port", port).0),
        None => json!({"name": address}),
    })
}

/// Returns the caller as the actor, for an event that isn't a decision.
fn actor(record: &Record) -> Object {
    let Some(caller) = record.get(&["actor"]) else {
        return Object::default();
    };
    Object::default().set_object("user", typed("type", caller))
}

fn access(event: Object, record: &Record, service: &Service) -> Object {
    let decision = |name: &str| record.get(&["decision", name]);
    let effect = decision("effect").cloned();
    let policies = decision("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let mut authorizations: Vec<Value> = policies
        .map(|policy| {
            let policy = Object::default()
                .set_some("uid", policy.get("id").cloned())
                .set_some("version", policy.get("version").cloned())
                .set("is_applied", true);
            Value::Object(
                Object::default()
                    .set_some("decision", effect.clone())
                    .set_object("policy", policy)
                    .0,
            )
        })
        .collect();
    if let (true, Some(effect)) = (authorizations.is_empty(), &effect) {
        authorizations.push(json!({"decision": effect}));
    }
    let caller = record.get(&["actor"]);
    let caller_id = caller.and_then(id_of).cloned();
    let caller_id = caller_id.unwrap_or_else(|| "unknown".into());
    let mut application = caller
        .map(|caller| typed("type", caller))
        .unwrap_or_default();
    if !application.0.contains_key("name") {
        application = application.set("name", caller_id.clone());
    }
    let user = decision("subject")
        .map(|subject| typed("type", subject))
        .unwrap_or_default();
    // The class requires an actor, so the application is `unknown` if the caller
    // isn't known.
    let actor = Object::default()
        .set_object("user", user)
        .set("application", application.0)
        .set_some(
            "authorizations",
            (!authorizations.is_empty()).then_some(Value::Array(authorizations)),
        );
    let operation = decision("action")
        .or_else(|| decision("path"))
        .cloned()
        .unwrap_or_else(|| record.kind.as_str().into());
    let request = record
        .text(&["request_id"])
        .map_or_else(|| record.id.to_string(), str::to_owned);
    let api = Object::default()
        .set("operation", operation)
        .set("request", json!({"uid": request}))
        .set(
            "service",
            json!({"name": service.name, "version": service.version}),
        );
    let mut resources: Vec<Value> = decision("resource")
        .map(|party| Value::Object(typed("type", party).0))
        .into_iter()
        .collect();
    let targets = record
        .get(&["targets"])
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    resources.extend(targets.map(|party| Value::Object(typed("type", party).0)));
    let endpoint = endpoint(record).unwrap_or_else(|| json!({"svc_name": caller_id}));
    let duration = decision("duration_ns")
        .and_then(Value::as_u64)
        .map(|nanos| nanos / 1_000_000);
    event
        .set("actor", actor.0)
        .set("api", api.0)
        .set("src_endpoint", endpoint)
        .set_some(
            "resources",
            (!resources.is_empty()).then_some(Value::Array(resources)),
        )
        .set_some("duration", duration)
}

/// Returns the data that the class has no attribute for.
fn rest(record: &Record) -> Object {
    let decision = |name: &str| record.get(&["decision", name]).cloned();
    let mut rest = Object::default();
    for name in [
        "details",
        "withheld",
        "masked",
        "cut",
        "undeclared",
        "span_id",
    ] {
        rest = rest.set_some(name, record.get(&[name]).cloned());
    }
    for name in [
        "path",
        "revisions",
        "reasons",
        "obligations",
        "duration_ns",
        "steps",
        "input",
        "result",
    ] {
        rest = rest.set_some(name, decision(name));
    }
    if record.category != Category::Access {
        rest = rest.set_some("request_id", record.get(&["request_id"]).cloned());
    }
    // The most targets that the class has an attribute for: `resources`, `entity`, or none.
    let most = match record.category {
        Category::Access => usize::MAX,
        Category::Create | Category::Read | Category::Update | Category::Delete => 1,
        Category::Start | Category::Stop | Category::Other => 0,
    };
    // If the list is masked or hashed as a whole, it's a text, which no attribute takes.
    let others = record
        .get(&["targets"])
        .filter(|targets| targets.as_array().is_none_or(|list| list.len() > most));
    rest = rest.set_some("targets", others.cloned());
    // These classes have no attribute for the actor and the address.
    if matches!(
        record.category,
        Category::Start | Category::Stop | Category::Other
    ) {
        rest = rest.set_some("actor", record.get(&["actor"]).cloned());
        rest = rest.set_some("address", record.get(&["address"]).cloned());
    }
    let service = record.get(&["service"]);
    rest.set_some(
        "instance",
        service.and_then(|service| service.get("instance")).cloned(),
    )
    .set_some(
        "host",
        service.and_then(|service| service.get("host")).cloned(),
    )
    .set_some(
        "labels",
        service.and_then(|service| service.get("labels")).cloned(),
    )
}
