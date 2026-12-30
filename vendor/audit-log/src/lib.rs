#![cfg_attr(all(feature = "decision", feature = "ocsf", feature = "syslog-tls"), doc = include_str!("../README.md"))]
#![cfg_attr(
    not(all(feature = "decision", feature = "ocsf", feature = "syslog-tls")),
    doc = "Audit records and decision logs for Rust services. The \
           [README](https://github.com/samuelwd/audit-log-rust#readme) has an example."
)]
// Some items are only used by certain features.
#![cfg_attr(
    not(all(
        feature = "decision",
        feature = "ocsf",
        feature = "ecs",
        feature = "cef",
        feature = "leef",
        feature = "splunk",
        feature = "elasticsearch",
        feature = "otlp",
        feature = "syslog-tls"
    )),
    allow(dead_code, unused_imports)
)]

#[cfg(not(any(feature = "digests", feature = "fips", feature = "fips-aws-lc")))]
compile_error!(
    "audit-log needs the feature `digests`, which is a default one, `fips`, or `fips-aws-lc`"
);
// A build with `fips` must not contain another cryptography library, even an unused one.
#[cfg(all(feature = "fips", feature = "digests"))]
compile_error!(
    "the feature `fips` takes the place of `digests`, which brings other cryptography: \
     build audit-log with `default-features = false`"
);
#[cfg(all(feature = "fips", feature = "http"))]
compile_error!(
    "the feature `fips` can't be used with `http`, `splunk`, `elasticsearch`, or `otlp`, \
     whose TLS isn't the OpenSSL FIPS module's: choose `fips-aws-lc` instead of `fips`"
);
#[cfg(all(feature = "fips", feature = "syslog-tls"))]
compile_error!(
    "the feature `fips` can't be used with `syslog-tls`, whose TLS isn't the OpenSSL FIPS \
     module's: choose `fips-aws-lc` instead of `fips`"
);
#[cfg(all(feature = "fips-aws-lc", feature = "digests"))]
compile_error!(
    "the feature `fips-aws-lc` takes the place of `digests`, which brings other cryptography: \
     build audit-log with `default-features = false`"
);
#[cfg(all(feature = "fips-aws-lc", feature = "fips"))]
compile_error!(
    "the feature `fips-aws-lc` can't be used with `fips`: choose `fips-aws-lc` for the FIPS module \
     of AWS-LC, or `fips` for that of OpenSSL"
);
// On Windows, Apple systems, and Android, `rustls-platform-verifier` checks certificates with the
// system's own cryptography. The certificate of the module covers only Linux.
#[cfg(all(feature = "fips-aws-lc", not(target_os = "linux")))]
compile_error!("the feature `fips-aws-lc` needs Linux");

mod builder;
mod catalog;
mod chain;
#[cfg(feature = "decision")]
mod decision;
mod destination;
mod disk;
mod event;
mod file;
mod format;
#[cfg(feature = "forward")]
mod forward;
#[cfg(all(
    any(fuzzing, test),
    feature = "decision",
    feature = "ocsf",
    feature = "ecs",
    feature = "cef",
    feature = "leef",
    feature = "syslog"
))]
#[doc(hidden)]
pub mod fuzzing;
mod json;
mod log;
mod path;
mod primitives;
mod privacy;
mod record;
mod secrets;
mod sink;
mod status;
mod text;
mod time;
mod worker;

pub use builder::{Builder, StartError};
pub use catalog::{Catalog, CatalogError, Category, EventType, Field, Severity};
pub use chain::{Checkpoint, CheckpointError, Problem, Verified, VerifyError, verify};
#[cfg(feature = "decision")]
pub use decision::{
    CALLER_REFUSED, DATA_CHANGED, DECIDED, Decision, Document, Effect, LOADED, POLICY_CHANGED,
    POLICY_DELETED, STARTED, STOPPED, decision_server_events,
};
pub use destination::{Destination, Item, OnFull};
pub use event::{Event, Outcome, Party, RecordId, Trace, TraceError};
pub use file::{LogFile, Sync, rotated_files};
pub use format::Format;
#[cfg(feature = "elasticsearch")]
pub use forward::elasticsearch::Elasticsearch;
#[cfg(feature = "http")]
pub use forward::http::Endpoint;
#[cfg(feature = "splunk")]
pub use forward::splunk::Splunk;
#[cfg(feature = "syslog")]
pub use forward::syslog::Syslog;
#[cfg(feature = "forward")]
pub use forward::{Delivery, Fate, Spool, Transport};
pub use log::{AuditLog, ChainEnd, Logger, Refused, Shutdown};
pub use path::{Path, PathError};
pub use privacy::{HashKey, Privacy};
pub use record::Service;
pub use status::{DestinationStatus, LastTrouble, Status, Trouble};
pub use text::Text;
