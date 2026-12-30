//! The reference decision table: the policies and data for the server under
//! test, and functions that evaluate them.
//!
//! A server under test answers from this table, so that every case has one
//! correct response. An adapter in Rust calls [`Table::decide`] and
//! [`Table::search_page`]. An engine with its own policy language loads the
//! same file, `data/reference.json`, and follows the three rules in the
//! documentation of [`Table`].

use std::fmt;

use serde::Deserialize;
use serde_json::{Map, Value, json};

/// Policies and data, read from `data/reference.json` or
/// `data/certification.json`.
///
/// 1. If the table lists a subject, resource, or action of the request, the
///    evaluation adds each listed property that the request doesn't contain.
/// 2. The first rule in order whose `when` matches gives the decision, or the
///    error [`EvaluationFailed`]. A `when` matches if the request has exactly
///    the given value at each dotted path.
/// 3. If no rule matches, the decision is a deny.
///
/// A search evaluates each listed entity of the requested type, and returns the
/// entities for which the decision is a permit.
#[derive(Clone, Debug, Deserialize)]
pub struct Table {
    subjects: Vec<Value>,
    resources: Vec<Value>,
    actions: Vec<Value>,
    rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize)]
struct Rule {
    when: Map<String, Value>,
    answer: Answer,
    #[serde(default)]
    context: Option<Map<String, Value>>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Answer {
    Permit,
    Deny,
    Error,
}

/// The table's result for one evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    /// Whether the access is permitted.
    pub decision: bool,
    /// The decision's `context`, if the rule has one.
    pub context: Option<Map<String, Value>>,
}

/// The table's rule says that this evaluation fails, as an evaluation in a
/// policy engine can fail. The server under test must respond as it does to
/// such a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluationFailed;

impl fmt::Display for EvaluationFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the evaluation failed, as the table's rule says")
    }
}

impl std::error::Error for EvaluationFailed {}

/// The kind of entity that a search looks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Subjects (Section 8.4).
    Subject,
    /// Resources (Section 8.5).
    Resource,
    /// Actions (Section 8.6).
    Action,
}

impl Kind {
    /// Returns the name of the request member that the search looks for.
    pub fn member(self) -> &'static str {
        match self {
            Kind::Subject => "subject",
            Kind::Resource => "resource",
            Kind::Action => "action",
        }
    }
}

/// One page of a search's results.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchPage {
    /// The entities on this page, without their properties.
    pub results: Vec<Value>,
    /// The token of the next page, or an empty string if this is the last page.
    pub next_token: String,
    /// The number of results of the whole search.
    pub total: usize,
}

/// The page token doesn't belong to a page of this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownToken;

impl Table {
    /// Returns the working group's fixture together with the data that this
    /// project's own cases need.
    pub fn reference() -> Table {
        Table::parse(include_str!("../data/reference.json"))
    }

    /// Returns only the working group's fixture.
    pub fn certification() -> Table {
        Table::parse(include_str!("../data/certification.json"))
    }

    fn parse(text: &str) -> Table {
        serde_json::from_str(text).expect("the table shipped with this crate is well formed")
    }

    /// Returns the decision for the `subject`, `action`, `resource`, and
    /// `context` of a request. The caller must already have validated the
    /// request and filled in its defaults.
    pub fn decide(&self, request: &Value) -> Result<Verdict, EvaluationFailed> {
        let mut facts = request.clone();
        lend(&mut facts, Kind::Subject, &self.subjects);
        lend(&mut facts, Kind::Resource, &self.resources);
        lend(&mut facts, Kind::Action, &self.actions);
        for rule in &self.rules {
            if rule
                .when
                .iter()
                .all(|(path, value)| at(&facts, path) == Some(value))
            {
                let decision = match rule.answer {
                    Answer::Permit => true,
                    Answer::Deny => false,
                    Answer::Error => return Err(EvaluationFailed),
                };
                return Ok(Verdict {
                    decision,
                    context: rule.context.clone(),
                });
            }
        }
        Ok(Verdict {
            decision: false,
            context: None,
        })
    }

    /// Returns all entities that the request finds, in the table's order.
    /// Ignores an `id` in the member that the search looks for.
    pub fn search(&self, kind: Kind, request: &Value) -> Vec<Value> {
        let listed = match kind {
            Kind::Subject => &self.subjects,
            Kind::Resource => &self.resources,
            Kind::Action => &self.actions,
        };
        let wanted = &request[kind.member()]["type"];
        listed
            .iter()
            .filter(|entity| kind == Kind::Action || entity["type"] == *wanted)
            .filter_map(|entity| {
                let mut found = entity.clone();
                found.as_object_mut()?.remove("properties");
                let mut one = request.clone();
                one[kind.member()] = found.clone();
                matches!(self.decide(&one), Ok(Verdict { decision: true, .. })).then_some(found)
            })
            .collect()
    }

    /// Returns the page of [`Table::search`] that the request's `page` asks
    /// for. The token contains a checksum of the request, so that a changed
    /// request with the same token is rejected. The checksum doesn't protect
    /// against forged tokens.
    pub fn search_page(&self, kind: Kind, request: &Value) -> Result<SearchPage, UnknownToken> {
        let all = self.search(kind, request);
        let page = &request["page"];
        let mut same = request.clone();
        if let Some(page) = same.get_mut("page").and_then(Value::as_object_mut) {
            page.remove("token");
        }
        let sum = sum(&json!([kind.member(), same]).to_string());
        let start = match page.get("token").and_then(Value::as_str) {
            None => 0,
            Some(token) => token
                .strip_prefix(&format!("{sum:016x}-"))
                .and_then(|rest| rest.parse::<usize>().ok())
                .filter(|start| *start < all.len())
                .ok_or(UnknownToken)?,
        };
        let limit = page
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(usize::MAX, |limit| {
                usize::try_from(limit).unwrap_or(usize::MAX)
            });
        let end = start.saturating_add(limit).min(all.len());
        Ok(SearchPage {
            results: all[start..end].to_vec(),
            next_token: if end < all.len() {
                format!("{sum:016x}-{end}")
            } else {
                String::new()
            },
            total: all.len(),
        })
    }
}

/// Adds the listed properties of the request's subject, resource, or action that
/// the request doesn't contain. Other members don't matter for finding the
/// entity in the list, because a receiver must ignore unknown members (Section
/// 10.1.1).
fn lend(facts: &mut Value, kind: Kind, listed: &[Value]) {
    let Some(asked) = facts.get_mut(kind.member()).and_then(Value::as_object_mut) else {
        return;
    };
    let keys: &[&str] = match kind {
        Kind::Subject | Kind::Resource => &["type", "id"],
        Kind::Action => &["name"],
    };
    let known = listed
        .iter()
        .find(|entity| keys.iter().all(|key| entity.get(key) == asked.get(*key)));
    let Some(lent) = known.and_then(|entity| entity["properties"].as_object()) else {
        return;
    };
    let own = asked
        .entry("properties")
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(own) = own.as_object_mut() {
        for (name, value) in lent {
            own.entry(name.clone()).or_insert_with(|| value.clone());
        }
    }
}

fn at<'a>(facts: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(facts, |value, key| value.get(key))
}

/// Returns the FNV-1a hash of the text.
fn sum(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |sum, byte| {
        (sum ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(subject: Value, action: Value, resource: Value) -> Value {
        json!({"subject": subject, "action": action, "resource": resource})
    }

    fn decide(table: &Table, subject: Value, action: Value, resource: Value) -> bool {
        table
            .decide(&ask(subject, action, resource))
            .unwrap()
            .decision
    }

    /// Checks the nine decision rules in Section 4.4 of the scenario with both
    /// tables.
    #[test]
    fn the_working_groups_rules_hold() {
        let alice = json!({"type": "user", "id": "alice"});
        let bob = json!({"type": "user", "id": "bob"});
        let admin = json!({"type": "user", "id": "zoe", "properties": {"role": "admin"}});
        let one = json!({"type": "record", "id": "record-1"});
        let two = json!({"type": "record", "id": "record-2"});
        let archived =
            json!({"type": "record", "id": "record-1", "properties": {"status": "archived"}});
        let read = json!({"name": "read"});
        let write = json!({"name": "write"});
        let soft = |soft: bool| json!({"name": "delete", "properties": {"soft": soft}});
        for table in [Table::certification(), Table::reference()] {
            for (subject, action, resource, expected) in [
                (&alice, read.clone(), &one, true),
                (&alice, write.clone(), &one, true),
                (&bob, read.clone(), &one, true),
                (&bob, write.clone(), &one, false),
                (&alice, write.clone(), &archived, false),
                (&admin, write.clone(), &archived, true),
                (&alice, soft(true), &one, true),
                (&alice, soft(false), &one, false),
                (&alice, read.clone(), &two, true),
            ] {
                let got = decide(&table, subject.clone(), action.clone(), resource.clone());
                assert_eq!(got, expected, "{subject} {action} {resource}");
            }
        }
    }

    /// Section 10.1.1: unknown members must be ignored. `name` is unknown in a
    /// subject and a resource, and `type` and `id` are unknown in an action.
    #[test]
    fn unknown_members_dont_hide_the_listed_properties() {
        let alice = json!({"type": "user", "id": "alice"});
        let bob = json!({"type": "user", "id": "bob", "name": "Bob"});
        let two = json!({"type": "record", "id": "record-2", "name": "Two"});
        let write = json!({"name": "write"});
        for mut table in [Table::certification(), Table::reference()] {
            assert!(!decide(&table, alice.clone(), write.clone(), two.clone()));
            assert!(decide(&table, bob.clone(), write.clone(), two.clone()));
            table.actions = vec![json!({"name": "delete", "properties": {"soft": true}})];
            let delete = json!({"name": "delete", "type": "x", "id": "y"});
            let one = json!({"type": "record", "id": "record-1"});
            assert!(decide(&table, alice.clone(), delete, one));
        }
    }

    #[test]
    fn the_reference_holds_the_whole_fixture() {
        let (small, large) = (Table::certification(), Table::reference());
        for (small, large) in [
            (&small.subjects, &large.subjects),
            (&small.resources, &large.resources),
            (&small.actions, &large.actions),
        ] {
            assert!(small.iter().all(|entity| large.contains(entity)));
        }
        assert!(small.rules.len() < large.rules.len());
    }

    #[test]
    fn pages_cover_the_whole_and_a_changed_request_is_refused() {
        let table = Table::reference();
        let mut request = json!({
            "subject": {"type": "member", "id": "carol"},
            "action": {"name": "open"},
            "resource": {"type": "folder"},
            "page": {"limit": 10}
        });
        let mut seen = Vec::new();
        loop {
            let page = table.search_page(Kind::Resource, &request).unwrap();
            assert_eq!(page.total, 25);
            seen.extend(page.results);
            if page.next_token.is_empty() {
                break;
            }
            request["page"]["token"] = page.next_token.into();
        }
        assert_eq!(seen.len(), 25);
        request["page"]["limit"] = 9.into();
        assert_eq!(
            table.search_page(Kind::Resource, &request),
            Err(UnknownToken)
        );
    }
}
