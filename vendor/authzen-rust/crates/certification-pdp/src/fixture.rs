//! The fixture of the [certification scenario], from its sections "Required
//! Fixture" and "Required Policy Behaviour".
//!
//! [certification scenario]: https://openid.github.io/authzen/authorization-api-1_0-certification-scenario.html

use authzen_rust::{Action, Properties, Resource, Subject};
use serde_json::{Value, json};

const USERS: [&str; 2] = ["alice", "bob"];
const RECORDS: [&str; 2] = ["record-1", "record-2"];

/// Returns the property from the request, or `stored`, the value in the
/// fixture, if the request doesn't have it.
fn property(sent: &Properties, name: &str, stored: Option<&str>) -> Option<Value> {
    sent.get(name).cloned().or_else(|| stored.map(Value::from))
}

/// Applies the nine rules of the scenario to all users and records of the
/// fixture. Everything that the rules don't permit is denied.
pub fn decide(subject: &Subject, action: &Action, resource: &Resource) -> bool {
    let known = subject.r#type == "user"
        && USERS.contains(&subject.id.as_str())
        && resource.r#type == "record"
        && RECORDS.contains(&resource.id.as_str());
    if !known {
        return false;
    }
    let role = (subject.id == "bob").then_some("admin");
    let admin = property(&subject.properties, "role", role) == Some(json!("admin"));
    let status = if resource.id == "record-1" {
        "active"
    } else {
        "archived"
    };
    let archived =
        property(&resource.properties, "status", Some(status)) == Some(json!("archived"));
    let alice = subject.id == "alice";
    match action.name.as_str() {
        // Rules 1, 3, and 9.
        "read" => true,
        // Rules 5 and 6.
        "write" if archived => admin,
        // Rules 2 and 4.
        "write" => alice,
        // Rules 7 and 8.
        "delete" => alice && !archived && action.properties.get("soft") == Some(&Value::Bool(true)),
        _ => false,
    }
}

/// Returns the subjects of a type, with the properties from the request.
pub fn subjects(r#type: &str, sent: &Properties) -> Vec<Subject> {
    if r#type != "user" {
        return Vec::new();
    }
    USERS
        .map(|id| Subject::new(r#type, id).with_properties(sent.clone()))
        .to_vec()
}

/// Returns the resources of a type, with the properties from the request.
pub fn resources(r#type: &str, sent: &Properties) -> Vec<Resource> {
    if r#type != "record" {
        return Vec::new();
    }
    RECORDS
        .map(|id| Resource::new(r#type, id).with_properties(sent.clone()))
        .to_vec()
}

/// Returns all actions. The policy denies `delete` without `soft`, so no search
/// returns it.
pub fn actions() -> Vec<Action> {
    ["read", "write", "delete"].map(Action::new).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_nine_rules_hold() {
        let alice = || Subject::new("user", "alice");
        let bob = || Subject::new("user", "bob");
        let record = |n: u8| Resource::new("record", format!("record-{n}"));
        let archived = || record(2).with_property("status", "archived");
        let delete = |soft: bool| Action::new("delete").with_property("soft", soft);
        let (read, write) = (Action::new("read"), Action::new("write"));
        assert!(decide(&alice(), &read, &record(1)));
        assert!(decide(&alice(), &write, &record(1)));
        assert!(decide(&bob(), &read, &record(1)));
        assert!(!decide(&bob(), &write, &record(1)));
        assert!(!decide(&alice(), &write, &archived()));
        assert!(decide(
            &bob().with_property("role", "admin"),
            &write,
            &archived()
        ));
        assert!(decide(&alice(), &delete(true), &record(1)));
        assert!(!decide(&alice(), &delete(false), &record(1)));
        assert!(decide(&alice(), &read, &record(2)));
        // Cases that the nine rules don't name.
        assert!(!decide(&alice(), &Action::new("delete"), &record(1)));
        assert!(!decide(
            &bob().with_property("role", "clerk"),
            &write,
            &archived()
        ));
        assert!(!decide(&Subject::new("user", "carol"), &read, &record(1)));
        assert!(!decide(
            &Subject::new("service", "alice"),
            &read,
            &record(1)
        ));
        assert!(!decide(&alice(), &read, &record(3)));
    }
}
