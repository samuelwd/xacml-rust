//! The types of events that an application declares.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

use serde_json::Value;

use crate::{Text, secrets};

/// What an event is about. The formats for security tools derive their class,
/// category, and type from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Category {
    /// Someone was allowed or refused something: for example, an authorization
    /// decision, or a caller without a valid certificate.
    Access,
    /// Something was created.
    Create,
    /// Something was read.
    Read,
    /// Something was changed, for example a policy.
    Update,
    /// Something was deleted.
    Delete,
    /// The service started.
    Start,
    /// The service stopped.
    Stop,
    /// Anything else.
    #[default]
    Other,
}

/// The severity of an event type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
#[non_exhaustive]
pub enum Severity {
    /// Informational. Severity 6 (informational) in syslog.
    #[default]
    Info,
    /// Severity 5 (notice) in syslog.
    Low,
    /// Severity 4 (warning) in syslog.
    Medium,
    /// Severity 3 (error) in syslog.
    High,
}

impl Severity {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
        }
    }
}

/// A detail that an event of a type may have.
#[derive(Debug, Clone)]
pub struct Field {
    pub(crate) name: Text,
    pub(crate) kind: FieldKind,
    pub(crate) private: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum FieldKind {
    Text { longest: usize },
    Integer,
    Flag,
    Texts { most: usize, longest: usize },
}

impl Field {
    /// A text of at most `longest` bytes. Longer texts are cut.
    #[must_use]
    pub fn text(name: impl Into<Text>, longest: usize) -> Self {
        Field {
            name: name.into().shared(),
            kind: FieldKind::Text { longest },
            private: false,
        }
    }

    /// An integer.
    #[must_use]
    pub fn integer(name: impl Into<Text>) -> Self {
        Field {
            name: name.into().shared(),
            kind: FieldKind::Integer,
            private: false,
        }
    }

    /// A Boolean.
    #[must_use]
    pub fn flag(name: impl Into<Text>) -> Self {
        Field {
            name: name.into().shared(),
            kind: FieldKind::Flag,
            private: false,
        }
    }

    /// At most `most` texts of at most `longest` bytes each.
    #[must_use]
    pub fn texts(name: impl Into<Text>, most: usize, longest: usize) -> Self {
        Field {
            name: name.into().shared(),
            kind: FieldKind::Texts { most, longest },
            private: false,
        }
    }

    /// Leaves the value out, unless a path of
    /// [`Privacy::allow`](crate::Privacy::allow),
    /// [`Privacy::hash`](crate::Privacy::hash), or
    /// [`Privacy::mask`](crate::Privacy::mask) covers `/details/<name>`. The last two
    /// replace the value.
    #[must_use]
    pub fn private(mut self) -> Self {
        self.private = true;
        self
    }

    pub(crate) fn takes(&self, value: &Value) -> bool {
        match self.kind {
            FieldKind::Text { .. } => value.is_string(),
            FieldKind::Integer => value.is_i64() || value.is_u64(),
            FieldKind::Flag => value.is_boolean(),
            FieldKind::Texts { .. } => value
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string)),
        }
    }
}

/// A type of event: `noun.subject.verb`, its details, its category, and its severity.
#[derive(Debug, Clone)]
pub struct EventType {
    pub(crate) name: Text,
    pub(crate) title: Text,
    pub(crate) category: Category,
    pub(crate) severity: Severity,
    pub(crate) fields: Vec<Field>,
}

impl EventType {
    /// The name.
    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    pub(crate) const MOST_FIELDS: usize = 32;
    const LONGEST_FIELD: usize = 4096;

    /// A type with its name and a title for people to read, for example
    /// `policy.set.load` and `Policies loaded`.
    #[must_use]
    pub fn new(name: impl Into<Text>, title: impl Into<Text>) -> Self {
        EventType {
            name: name.into().shared(),
            title: title.into().shared(),
            category: Category::Other,
            severity: Severity::Info,
            fields: Vec::new(),
        }
    }

    /// Sets the category ([`Category::Other`] by default).
    #[must_use]
    pub fn category(mut self, category: Category) -> Self {
        self.category = category;
        self
    }

    /// Sets the severity ([`Severity::Info`] by default).
    #[must_use]
    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Adds a detail that events of this type can have.
    #[must_use]
    pub fn field(mut self, field: Field) -> Self {
        self.fields.push(field);
        self
    }

    pub(crate) fn find(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.name.as_str() == name)
    }

    fn check(&self) -> Result<(), CatalogError> {
        let error = |problem| {
            Err(CatalogError {
                event: self.name.clone(),
                problem,
            })
        };
        let segment = |part: &str| {
            part.starts_with(|c: char| c.is_ascii_lowercase())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        let (name, title) = (self.name.as_str(), self.title.as_str());
        let segments = name.split('.').count();
        if name.len() > 64 || !(3..=6).contains(&segments) || !name.split('.').all(segment) {
            return error(Problem::Name);
        }
        if title.is_empty() || title.len() > 128 || title.chars().any(char::is_control) {
            return error(Problem::Title);
        }
        if self.fields.len() > Self::MOST_FIELDS {
            return error(Problem::TooManyFields);
        }
        for (index, field) in self.fields.iter().enumerate() {
            let name = field.name.as_str();
            if name.len() > 64 || !segment(name) {
                return error(Problem::Field(field.name.clone()));
            }
            if secrets::name(name) {
                return error(Problem::Secret(field.name.clone()));
            }
            if self.fields[..index]
                .iter()
                .any(|other| other.name == field.name)
            {
                return error(Problem::Twice(field.name.clone()));
            }
            let fits = match field.kind {
                FieldKind::Text { longest } => (1..=Self::LONGEST_FIELD).contains(&longest),
                FieldKind::Texts { most, longest } => {
                    (1..=64).contains(&most) && (1..=Self::LONGEST_FIELD).contains(&longest)
                }
                FieldKind::Integer | FieldKind::Flag => true,
            };
            if !fits {
                return error(Problem::Bounds(field.name.clone()));
            }
        }
        Ok(())
    }
}

/// The types of events that an application writes.
///
/// ```
/// use audit_log::{Catalog, Category, EventType, Field};
///
/// let catalog = Catalog::new([
///     EventType::new("policy.set.load", "Policies loaded")
///         .category(Category::Update)
///         .field(Field::integer("policies"))
///         .field(Field::text("version", 64)),
/// ])?;
/// # Ok::<(), audit_log::CatalogError>(())
/// ```
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    types: HashMap<Arc<str>, Arc<EventType>>,
}

/// Why a type can't be in a [`Catalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogError {
    event: Text,
    problem: Problem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Problem {
    Name,
    Title,
    Reserved,
    Repeated,
    TooManyFields,
    Field(Text),
    Secret(Text),
    Twice(Text),
    Bounds(Text),
    OtherKind(Text),
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "event type {:?}: ", self.event.as_str())?;
        match &self.problem {
            Problem::Name => f.write_str(
                "a name is noun.subject.verb: 3 to 6 lowercase segments, 64 bytes at most",
            ),
            Problem::Title => f.write_str("a title has 1 to 128 bytes on one line"),
            Problem::Reserved => {
                f.write_str("names that begin with audit_log. are the crate's own")
            }
            Problem::Repeated => f.write_str("declared twice"),
            Problem::TooManyFields => f.write_str("a type has at most 32 fields"),
            Problem::Field(name) => write!(
                f,
                "field {:?}: a name has lowercase letters, digits, and _",
                name.as_str()
            ),
            Problem::Secret(name) => {
                write!(f, "field {:?}: this name is one of a secret", name.as_str())
            }
            Problem::Twice(name) => write!(f, "field {:?}: declared twice", name.as_str()),
            Problem::OtherKind(name) => write!(
                f,
                "field {:?}: another type declares it with another kind of value",
                name.as_str()
            ),
            Problem::Bounds(name) => write!(
                f,
                "field {:?}: a text has 1 to 4096 bytes, a list 1 to 64 texts",
                name.as_str()
            ),
        }
    }
}

impl std::error::Error for CatalogError {}

impl Catalog {
    /// Creates a catalog of these types.
    ///
    /// # Errors
    ///
    /// Returns an error if a name or a title isn't allowed, a type has more than 32
    /// fields, a field's bounds are outside the limits, or a name occurs twice: that of
    /// a type, or that of a field in the same type. Also returns an error if two types
    /// declare a field with the same name and different kinds of values. An index such
    /// as Elasticsearch's can't store different kinds of values in one field.
    pub fn new(types: impl IntoIterator<Item = EventType>) -> Result<Self, CatalogError> {
        Catalog::default().with(types)
    }

    /// Adds types to the catalog.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Catalog::new`].
    pub fn with(
        mut self,
        types: impl IntoIterator<Item = EventType>,
    ) -> Result<Self, CatalogError> {
        for event in types {
            if event.name().starts_with("audit_log.") {
                return Err(CatalogError {
                    event: event.name,
                    problem: Problem::Reserved,
                });
            }
            self.add(event)?;
        }
        Ok(self)
    }

    fn add(&mut self, event: EventType) -> Result<(), CatalogError> {
        event.check()?;
        let name = event.name.clone();
        for field in &event.fields {
            let same = |other: &Field| {
                std::mem::discriminant(&other.kind) == std::mem::discriminant(&field.kind)
            };
            let others = self
                .types
                .values()
                .filter_map(|other| other.find(field.name.as_str()));
            if !others.into_iter().all(same) {
                return Err(CatalogError {
                    event: name,
                    problem: Problem::OtherKind(field.name.clone()),
                });
            }
        }
        match self.types.insert(name.as_str().into(), Arc::new(event)) {
            None => Ok(()),
            Some(_) => Err(CatalogError {
                event: name,
                problem: Problem::Repeated,
            }),
        }
    }

    /// Adds the types of events that the log writes about itself.
    pub(crate) fn complete(mut self) -> Result<Self, CatalogError> {
        for event in own::types() {
            self.add(event)?;
        }
        Ok(self)
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Arc<EventType>> {
        self.types.get(name)
    }

    pub(crate) fn names(&self) -> HashSet<Arc<str>> {
        self.types.keys().cloned().collect()
    }

    /// Returns the fields with this name in all types, or all fields if `name` is
    /// `None`.
    pub(crate) fn fields(&self, name: Option<&str>) -> impl Iterator<Item = &Field> {
        self.types
            .values()
            .flat_map(|event| &event.fields)
            .filter(move |field| name.is_none_or(|name| field.name.as_str() == name))
    }
}

/// The types of events that the log writes about itself.
pub(crate) mod own {
    use super::{Category, EventType, Field, Severity};

    pub const DROPPED: &str = "audit_log.records.drop";
    pub const RECOVERED: &str = "audit_log.file.recover";
    pub const CHECKPOINT: &str = "audit_log.chain.checkpoint";
    pub const UNDECLARED: &str = "audit_log.type.refuse";

    pub fn types() -> [EventType; 4] {
        [
            EventType::new(DROPPED, "Audit records dropped")
                .severity(Severity::High)
                .field(Field::text("destination", 64))
                .field(Field::integer("records")),
            EventType::new(RECOVERED, "Audit log file recovered")
                .severity(Severity::Medium)
                .category(Category::Other)
                .field(Field::text("destination", 64))
                .field(Field::integer("cut_bytes"))
                .field(Field::integer("missing_records"))
                .field(Field::integer("removed_bytes"))
                .field(Field::integer("moved_bytes"))
                .field(Field::flag("last_line_changed"))
                .field(Field::integer("unsynced_records")),
            EventType::new(CHECKPOINT, "Audit log checkpoint")
                .field(Field::text("destination", 64))
                .field(Field::integer("sequence"))
                .field(Field::text("hash", 64)),
            EventType::new(UNDECLARED, "Audit event of an undeclared type")
                .severity(Severity::Medium)
                .field(Field::text("undeclared_type", 64)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(event: EventType) -> String {
        Catalog::new([event]).unwrap_err().to_string()
    }

    #[test]
    fn names_are_checked() {
        for name in [
            "policy.load",
            "Policy.set.load",
            "policy..load",
            "policy.set.load now",
            "a.b.c.d.e.f.g",
            "1a.b.c",
            "a.b.c\n",
        ] {
            assert!(
                refused(EventType::new(name, "x")).contains("noun.subject.verb"),
                "{name}"
            );
        }
        assert!(refused(EventType::new("audit_log.a.b", "x")).contains("the crate's own"));
        assert!(refused(EventType::new("a.b.c", "")).contains("title"));
    }

    #[test]
    fn fields_are_checked() {
        let event = || EventType::new("a.b.c", "x");
        assert!(refused(event().field(Field::text("client_secret", 10))).contains("secret"));
        assert!(refused(event().field(Field::text("A", 10))).contains("lowercase"));
        assert!(refused(event().field(Field::text("a", 0))).contains("4096"));
        assert!(refused(event().field(Field::texts("a", 65, 1))).contains("64 texts"));
        assert!(
            refused(event().field(Field::flag("a")).field(Field::integer("a"))).contains("twice")
        );
        let other = Catalog::new([
            event().field(Field::flag("a")),
            EventType::new("a.b.d", "x").field(Field::integer("a")),
        ]);
        assert!(other.unwrap_err().to_string().contains("another kind"));
        let twice = Catalog::new([event(), event()]).unwrap_err();
        assert!(twice.to_string().contains("declared twice"));
        assert!(Catalog::new([event()]).unwrap().complete().is_ok());
    }
}
