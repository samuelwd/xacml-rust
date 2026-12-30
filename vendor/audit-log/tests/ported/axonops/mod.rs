//! Scenarios of go-audit, <https://github.com/axonops/audit>, commit
//! 01b27a0cf88d74947e104726058f648b8c7f93e6, `tests/bdd/features/*.feature`. Copyright
//! 2026 AxonOps Limited, Apache License 2.0. Each module here names its feature files.
//! Each test is a scenario, an outline with its examples, or several of them.
//!
//! Adapted to this crate: the "standard test taxonomy" is [`catalog`], `actor_id` is
//! the actor, `outcome` is the outcome, and the metrics are the numbers of
//! [`Status`](audit_log::Status).
//!
//! Not ported, because this crate has nothing that corresponds:
//!
//! - Closing twice, or from two threads (`Close is idempotent` in eight files):
//!   `shutdown` takes the log by value, so such code doesn't compile.
//! - YAML configuration and its limits, the code generator, and the Splunk add-on: an
//!   application configures this crate in code. Sizes out of range are clamped.
//! - Routes, filters, disabled categories, and sensitivity labels by regular
//!   expression: every destination gets every record that its format has a form for,
//!   with the same masks.
//! - Required fields and validation modes: an event is recorded even if fields are
//!   missing. Fields that its type doesn't declare are left out and listed
//!   (`undeclared`).
//! - Loki, HTTP middleware, UDP syslog, the `/raw` endpoint of Splunk, the
//!   `splunkcloud://` address, compressed rotated files, and group-readable new files.
//! - Panics of formatters and sanitizers: in this crate, neither is code of the
//!   application.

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

/// The "standard test taxonomy", and one event type for each severity.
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

/// Returns a `user_create` event of the actor `alice`, with a marker.
fn user_create(marker: impl Into<String>) -> Event {
    Event::new("test.user.create")
        .actor(Party::new("user", "alice"))
        .detail("marker", marker.into())
}

fn write(logger: &Logger, event: Event) {
    logger.record(event).unwrap();
}

/// Returns the markers in a list of records. The records about the log itself have
/// none.
fn markers<'v>(records: impl IntoIterator<Item = &'v serde_json::Value>) -> Vec<String> {
    let of = |record: &serde_json::Value| Some(record["details"]["marker"].as_str()?.to_owned());
    records.into_iter().filter_map(of).collect()
}

fn numbered(count: usize) -> Vec<String> {
    (0..count).map(|number| number.to_string()).collect()
}

/// Returns how many dropped records the drop reports count in total.
fn told(gate: &Gate) -> u64 {
    let records = gate.records();
    let drops = records
        .iter()
        .filter(|record| record["type"] == "audit_log.records.drop");
    drops
        .map(|record| record["details"]["records"].as_u64().unwrap())
        .sum()
}
