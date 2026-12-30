//! OPA's decision log event, as OPA 1.22.2 writes it.
//! <https://www.openpolicyagent.org/docs/management-decision-logs>

use serde_json::{Map, Value};

use super::{NOTES, Object, id_of};
use crate::record::{Record, Service};

pub(super) fn event(record: &Record, service: &Service, console: bool) -> Option<Value> {
    let decision = record.get(&["decision"])?;
    let member = |name: &str| decision.get(name).cloned();
    let mut labels = Map::new();
    labels.insert(
        "id".into(),
        service
            .instance
            .as_ref()
            .unwrap_or(&service.host)
            .as_str()
            .into(),
    );
    labels.insert("version".into(), service.version.as_str().into());
    labels.extend(
        service
            .labels
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str().into())),
    );

    // An XACML or AuthZEN request has no input document, so its subject,
    // action, and resource become the input. If the decision had an input that was
    // left out, they're in `audit_log` instead, and `erased` names the input.
    let input = if has_input(record) {
        member("input")
    } else {
        let asked = Object::default()
            .set_some("subject", member("subject"))
            .set_some("action", member("action"))
            .set_some("resource", member("resource"));
        (!asked.0.is_empty()).then_some(Value::Object(asked.0))
    };
    let result = member("result").or_else(|| match record.text(&["decision", "effect"])? {
        "permit" => Some(true.into()),
        "deny" => Some(false.into()),
        // In Rego, `undefined` means that there's no result. For `other`, the
        // result isn't known.
        "undefined" | "other" => None,
        other => Some(other.into()),
    });
    let bundles = member("revisions").and_then(|revisions| {
        let named = revisions.as_object()?.iter();
        let bundle =
            |revision: &Value| Value::Object(Object::default().set("revision", revision.clone()).0);
        Some(Value::Object(
            named
                .map(|(name, revision)| (name.clone(), bundle(revision)))
                .collect(),
        ))
    });
    let metrics = Object::default().set_some("timer_rego_query_eval_ns", member("duration_ns"));

    // The ID that the server gave the caller, which all records of a batch share. If
    // the record doesn't have it unchanged, the record's own ID is used.
    let own_id = record.id.to_string();
    let changed = ["masked", "cut"]
        .iter()
        .any(|notes| places(record, notes).any(|place| place == "/details/decision_id"));
    let given = record
        .text(&["details", "decision_id"])
        .filter(|id| !changed && !id.is_empty());
    let mut rest = rest(record);
    if given.is_some() {
        rest = rest.set("id", own_id.as_str());
    }

    let mut event = Object::default()
        .set("labels", labels)
        .set("decision_id", given.unwrap_or(&own_id))
        .set_some("trace_id", record.get(&["trace_id"]).cloned())
        .set_some("span_id", record.get(&["span_id"]).cloned())
        .set_some("bundles", bundles)
        .set_some("path", member("path"))
        .set_some("input", input)
        .set_some("result", result)
        .set_some(
            "requested_by",
            record
                .get(&["address"])
                .or_else(|| record.get(&["actor"]).and_then(id_of))
                .cloned(),
        )
        .set("timestamp", crate::time::rfc3339(record.time))
        .set_object("metrics", metrics)
        .set_some("erased", pointers(record, "withheld", &["cut"]))
        .set_some("masked", pointers(record, "masked", &[]))
        .set_object("audit_log", rest);
    if console {
        event = event
            .set("level", "info")
            .set("msg", "Decision Log")
            .set("time", crate::time::rfc3339(record.time))
            .set("type", "openpolicyagent.org/decision_logs");
    }
    Some(Value::Object(event.0))
}

/// Returns the data that OPA's event has no member for. It's written under the
/// custom name `audit_log`.
fn rest(record: &Record) -> Object {
    let own = |name: &str| record.get(&[name]).cloned();
    let mut rest = Object::default().set_some("count", own("count"));
    // The outcome `success` is left out. OPA's events also leave out usual
    // values.
    rest = rest.set_some(
        "outcome",
        own("outcome").filter(|outcome| outcome != "success"),
    );
    for name in ["actor", "targets", "reason", "request_id", "details"] {
        rest = rest.set_some(name, own(name));
    }
    let input = has_input(record);
    let decided = ["policies", "reasons", "obligations"];
    // Without an input document, these three members are the event's input.
    let asked = ["subject", "action", "resource"];
    for name in decided
        .into_iter()
        .chain(asked.into_iter().filter(|_| input))
    {
        rest = rest.set_some(name, record.get(&["decision", name]).cloned());
    }
    for name in NOTES {
        let places: Vec<Value> = places(record, name)
            .filter(|place| renamed(place, input).is_none())
            .map(Value::from)
            .collect();
        rest = rest.set_some(name, (!places.is_empty()).then_some(places));
    }
    rest
}

/// Returns whether the decision had an input document: the record has it, or lists the
/// whole document in `withheld` or `cut`.
fn has_input(record: &Record) -> bool {
    record.get(&["decision", "input"]).is_some()
        || ["withheld", "cut"]
            .iter()
            .any(|notes| places(record, notes).any(|place| place == "/decision/input"))
}

/// Returns OPA's name for a place in the record, or `None` if OPA's event has
/// no such place.
fn renamed(place: &str, has_input: bool) -> Option<String> {
    let rest = place.strip_prefix("/decision")?;
    let asked = ["/subject", "/action", "/resource"]
        .iter()
        .any(|name| rest.starts_with(name));
    match () {
        () if rest.starts_with("/input") || rest.starts_with("/result") => Some(rest.to_owned()),
        () if asked && !has_input => Some(format!("/input{rest}")),
        () => None,
    }
}

/// Returns the places below the input and the result from the given lists, with
/// OPA's names.
fn pointers(record: &Record, first: &str, more: &[&str]) -> Option<Value> {
    let input = has_input(record);
    let names = std::iter::once(first).chain(more.iter().copied());
    let found: Vec<Value> = names
        .flat_map(|name| places(record, name))
        .filter_map(|place| renamed(place, input))
        .map(Value::from)
        .collect();
    (!found.is_empty()).then_some(Value::Array(found))
}

fn places<'r>(record: &'r Record, name: &str) -> impl Iterator<Item = &'r str> {
    record
        .get(&[name])
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::tests::record;
    use crate::{Decision, Effect, Event, Privacy};

    #[test]
    fn one_line_for_many_says_so() {
        let event = Event::decision(Decision::new(Effect::Deny));
        let (mut record, service) = record(Privacy::new(), &event);
        record.fields.push(("count", 50.into()));
        let line = super::event(&record, &service, false).unwrap();
        assert_eq!(line["audit_log"], json!({"count": 50}));
    }

    #[test]
    fn a_caller_without_an_address() {
        let caller = crate::Party::new("app", "billing").name("Billing");
        let event = Event::decision(Decision::new(Effect::Deny)).actor(caller);
        let (record, service) = record(Privacy::new(), &event);
        let line = super::event(&record, &service, false).unwrap();
        assert_eq!(line["requested_by"], "billing");
        let actor = json!({"kind": "app", "id": "billing", "name": "Billing"});
        assert_eq!(line["audit_log"], json!({"actor": actor}));
    }
}
