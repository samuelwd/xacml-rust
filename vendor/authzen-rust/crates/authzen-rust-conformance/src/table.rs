//! The reference decision table: known policies and data for the server under
//! test, as plain data, and a reader of it.
//!
//! A server under test answers from this table, so that every case has one
//! right answer. An adapter in Rust calls [`Table::decide`] and
//! [`Table::search_page`]; an engine with a policy language of its own loads
//! the same file, `data/reference.json`, and reads it by the three rules in
//! [`Table`]'s description.

use std::fmt;

use serde::Deserialize;
use serde_json::{Map, Value, json};

/// Policies and data, read from `data/reference.json` or
/// `data/certification.json`.
///
/// 1. A subject, resource or action that the table lists lends the request
///    each of its properties that the request does not give.
/// 2. The rules are read in order, and the first whose `when` holds answers. A
///    `when` holds if the request has, at each dotted path, exactly the value
///    given.
/// 3. If no rule holds, the answer is a deny.
///
/// A search tries the listed entities of the type asked for, one by one, and
/// returns those whose decision is a permit.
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

/// What the table says to one evaluation.
#[derive(Clone, Debug, PartialEq)]
pub struct Verdict {
    /// Whether it is permitted.
    pub decision: bool,
    /// The decision's `context`, if the rule has one.
    pub context: Option<Map<String, Value>>,
}

/// The table's rule says that this evaluation fails, as a policy engine's own
/// evaluation may. The server under test answers as it does to such a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluationFailed;

impl fmt::Display for EvaluationFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the evaluation failed, as the table's rule says")
    }
}

impl std::error::Error for EvaluationFailed {}

/// Which entities a search looks for.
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
    /// The request's member that the search answers.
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
    /// The entities on this page.
    pub results: Vec<Value>,
    /// The token of the next page, empty if this is the last.
    pub next_token: String,
    /// How many results the whole search has.
    pub total: usize,
}

/// A page token that no answer to this same request has given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnknownToken;

impl Table {
    /// The working group's fixture and what our own cases need beside it.
    pub fn reference() -> Table {
        Table::parse(include_str!("../data/reference.json"))
    }

    /// The working group's fixture alone.
    pub fn certification() -> Table {
        Table::parse(include_str!("../data/certification.json"))
    }

    fn parse(text: &str) -> Table {
        serde_json::from_str(text).expect("the table shipped with this crate is well formed")
    }

    /// The decision on `subject`, `action`, `resource` and `context` of a
    /// request, already checked and with its defaults filled in.
    pub fn decide(&self, request: &Value) -> Result<Verdict, EvaluationFailed> {
        let mut facts = request.clone();
        self.lend(&mut facts, "subject", &self.subjects);
        self.lend(&mut facts, "resource", &self.resources);
        self.lend(&mut facts, "action", &self.actions);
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

    /// Every entity that the search's request finds, in the table's order. An
    /// `id` given for what is searched is ignored.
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

    /// One page of [`Table::search`], by the request's `page`. The token holds
    /// a sum of the request, so that it is refused with a changed one. The sum
    /// is no protection against forgery.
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

    fn lend(&self, facts: &mut Value, member: &str, listed: &[Value]) {
        let Some(asked) = facts.get_mut(member).and_then(Value::as_object_mut) else {
            return;
        };
        let known = listed.iter().find(|entity| {
            ["type", "id", "name"]
                .iter()
                .all(|key| entity.get(key) == asked.get(*key))
        });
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
}

fn at<'a>(facts: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(facts, |value, key| value.get(key))
}

/// FNV-1a.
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

    /// The nine decision rules of the scenario's Section 4.4, in both tables.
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
