//! The policies of the working group's [interop scenarios]: todo, API gateway,
//! search, and identity provider.
//!
//! [interop scenarios]: https://github.com/openid/authzen/tree/main/interop

use std::path::Path;

use authzen_rust::{Action, Resource, Subject};
use serde_json::Value;

use crate::AnyError;

struct User {
    id: String,
    manager: bool,
    department: String,
}

struct Record {
    id: String,
    department: String,
    owner: String,
}

/// The users and records of the search scenario.
pub struct Interop {
    users: Vec<User>,
    records: Vec<Record>,
}

/// The start of each user ID in the todo scenario, and the email address of the
/// user. `SHARED` is the rest of every ID. Draft 00 uses the email address as
/// the ID.
const PEOPLE: [(&str, &str); 5] = [
    ("CiRmZDA2", "rick@the-citadel.com"),
    ("CiRmZDE2", "morty@the-citadel.com"),
    ("CiRmZDI2", "summer@the-smiths.com"),
    ("CiRmZDM2", "beth@the-smiths.com"),
    ("CiRmZDQ2", "jerry@the-smiths.com"),
];
const SHARED: &str = "MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs";

/// The ID of each todo, and the email address of the user who created it.
/// Requests of draft 00 need this table, because they have the owner in a
/// member that is no longer in the specification.
const TODOS: [(&str, &str); 5] = [
    (
        "7240d0db-8ff0-41ec-98b2-34a096273b91",
        "morty@the-citadel.com",
    ),
    (
        "7240d0db-8ff0-41ec-98b2-34a096273b92",
        "rick@the-citadel.com",
    ),
    (
        "7240d0db-8ff0-41ec-98b2-34a096273b93",
        "summer@the-smiths.com",
    ),
    (
        "7240d0db-8ff0-41ec-98b2-34a096273b94",
        "beth@the-smiths.com",
    ),
    (
        "7240d0db-8ff0-41ec-98b2-34a096273b95",
        "jerry@the-smiths.com",
    ),
];

fn email(id: &str) -> Option<&'static str> {
    PEOPLE
        .iter()
        .find(|(start, email)| id == *email || id.strip_prefix(start) == Some(SHARED))
        .map(|(_, email)| *email)
}

fn todo(subject: &Subject, action: &Action, resource: &Resource) -> bool {
    let Some(who) = email(&subject.id) else {
        return false;
    };
    let rick = who.starts_with("rick@");
    let editor = rick || who.starts_with("morty@") || who.starts_with("summer@");
    match (action.name.as_str(), resource.r#type.as_str()) {
        ("can_read_user", "user") | ("can_read_todos", "todo") => true,
        ("can_create_todo", "todo") => editor,
        ("can_update_todo" | "can_delete_todo", "todo") => {
            let sent = resource.properties.get("ownerID").and_then(Value::as_str);
            let stored = || {
                TODOS
                    .iter()
                    .find(|(id, _)| *id == resource.id)
                    .map(|(_, who)| *who)
            };
            // Rick has two roles: an admin can delete any todo, and an evil
            // genius can update any todo.
            rick || (editor && sent.or_else(stored) == Some(who))
        }
        _ => false,
    }
}

fn gateway(subject: &Subject, action: &Action, resource: &Resource) -> bool {
    let Some(who) = email(&subject.id) else {
        return false;
    };
    let viewer = who.starts_with("beth@") || who.starts_with("jerry@");
    match (action.name.as_str(), resource.id.as_str()) {
        ("GET", "/users/{userId}" | "/todos") => true,
        ("POST", "/todos") | ("PUT" | "DELETE", "/todos/{todoId}") => !viewer,
        _ => false,
    }
}

impl Interop {
    /// Reads `users.json` and `records.json` of the search scenario.
    pub fn read(folder: &Path) -> Result<Interop, AnyError> {
        let read = |file: &str| -> Result<Vec<Value>, AnyError> {
            Ok(serde_json::from_slice(&std::fs::read(folder.join(file))?)?)
        };
        let text = |value: &Value, name: &str| match &value[name] {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        Ok(Interop {
            users: read("users.json")?
                .iter()
                .map(|user| User {
                    id: text(user, "id"),
                    manager: user["role"] == "manager",
                    department: text(user, "department"),
                })
                .collect(),
            records: read("records.json")?
                .iter()
                .map(|record| Record {
                    id: text(record, "id"),
                    department: text(record, "department"),
                    owner: text(record, "owner"),
                })
                .collect(),
        })
    }

    pub fn decide(&self, subject: &Subject, action: &Action, resource: &Resource) -> bool {
        match (subject.r#type.as_str(), resource.r#type.as_str()) {
            ("user", "record") => self.record(subject, action, resource),
            ("user", _) => todo(subject, action, resource),
            ("identity", "route") => gateway(subject, action, resource),
            _ => false,
        }
    }

    fn record(&self, subject: &Subject, action: &Action, resource: &Resource) -> bool {
        let user = self.users.iter().find(|user| user.id == subject.id);
        let record = self.records.iter().find(|record| record.id == resource.id);
        let (Some(user), Some(record)) = (user, record) else {
            return false;
        };
        let owner = record.owner == user.id;
        let colleague = record.department == user.department;
        match action.name.as_str() {
            "view" => owner || colleague || user.manager,
            "edit" => owner || (colleague && user.manager),
            "delete" => owner,
            _ => false,
        }
    }

    pub fn subjects(&self, r#type: &str) -> Vec<Subject> {
        let users = self.users.iter().filter(|_| r#type == "user");
        users.map(|user| Subject::new("user", &user.id)).collect()
    }

    pub fn resources(&self, r#type: &str) -> Vec<Resource> {
        let records = self.records.iter().filter(|_| r#type == "record");
        records
            .map(|record| Resource::new("record", &record.id))
            .collect()
    }

    pub fn actions(&self) -> Vec<Action> {
        ["view", "edit", "delete"].map(Action::new).to_vec()
    }
}
