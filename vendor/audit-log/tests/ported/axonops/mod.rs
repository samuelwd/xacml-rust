//! Scenarios of go-audit, <https://github.com/axonops/audit>, commit
//! 01b27a0cf88d74947e104726058f648b8c7f93e6, `tests/bdd/features/*.feature`.
//! Copyright 2026 AxonOps Limited, Apache License 2.0. Each module here is a feature
//! file, and each test a scenario or an outline with its examples.
//!
//! Changed for this crate: its "standard test taxonomy" is [`catalog`], `actor_id` is
//! the actor, `outcome` is the outcome, and its metrics are the numbers of
//! [`Status`](audit_log::Status).
//!
//! Not taken over, as there's nothing here to put them to:
//!
//! - Closing twice, or from two threads (`Close is idempotent` in eight files):
//!   `shutdown` takes the log by value, so that the compiler refuses it.
//! - YAML configuration and its limits, the code generator, and the Splunk add-on:
//!   an application sets this crate up in code. Sizes out of range are clamped.
//! - Routes, filters, disabled categories, and sensitivity labels by regular
//!   expression: every destination gets every record, with the same masks.
//! - Required fields and validation modes: an event is always recorded, and what
//!   its type doesn't declare is left out and named (`undeclared`).
//! - Loki, HTTP middleware, UDP syslog, the `/raw` endpoint of Splunk, the
//!   `splunkcloud://` address, compressed rotated files, and group-readable new files.
//! - Panics of formatters and sanitizers: neither is the application's code here.

use audit_log::{
    AuditLog, Builder, Catalog, Category, Destination, Event, EventType, Field, Logger, Party,
    Service, Severity,
};

use crate::common::Gate;

mod delivery;
mod files;
mod formats;
#[cfg(feature = "http")]
mod http;
mod privacy;
#[cfg(feature = "splunk")]
mod splunk;
mod syslog;

/// The "standard test taxonomy", and one event for each severity.
fn catalog() -> Catalog {
    let user = EventType::new("test.user.create", "User created").category(Category::Create);
    let login = EventType::new("test.login.refuse", "Login refused").category(Category::Access);
    let of = |name, severity| EventType::new(name, "An event of a severity").severity(severity);
    Catalog::new([
        user.field(Field::text("marker", 4096))
            .field(Field::integer("size"))
            .field(Field::texts("roles", 8, 64)),
        login.severity(Severity::High),
        of("test.severity.info", Severity::Info),
        of("test.severity.low", Severity::Low),
        of("test.severity.medium", Severity::Medium),
        of("test.severity.high", Severity::High),
    ])
    .unwrap()
}

fn builder() -> Builder {
    AuditLog::builder(Service::new("myapp", "1.0").host("prod-01")).catalog(catalog())
}

fn auditor(destination: Destination) -> AuditLog {
    builder().to(destination).start().unwrap()
}

/// `user_create` with its required fields.
fn user_create(marker: impl Into<String>) -> Event {
    Event::new("test.user.create")
        .actor(Party::new("user", "alice"))
        .detail("marker", marker.into())
}

fn write(logger: &Logger, event: Event) {
    logger.record(event).unwrap();
}

/// The markers of a list of records, without the records of this crate's own.
fn markers<'v>(records: impl IntoIterator<Item = &'v serde_json::Value>) -> Vec<String> {
    let of = |record: &serde_json::Value| Some(record["details"]["marker"].as_str()?.to_owned());
    records.into_iter().filter_map(of).collect()
}

fn numbered(count: usize) -> Vec<String> {
    (0..count).map(|number| number.to_string()).collect()
}

/// Records that were dropped, as the records of this crate say.
fn told(gate: &Gate) -> u64 {
    let records = gate.records();
    let drops = records
        .iter()
        .filter(|record| record["type"] == "audit_log.records.drop");
    drops
        .map(|record| record["details"]["records"].as_u64().unwrap())
        .sum()
}
