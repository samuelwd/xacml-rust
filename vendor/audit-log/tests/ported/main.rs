//! Cases of other projects' test suites, apart from our own in `tests/it`.
//!
//! Each file names its source, commit, and licence; `NOTICE` has them together. A
//! test's name is the case's own wording. Where this crate does something else on
//! purpose, the case is kept with what happens here, and says `Differs:` and why.
//! Where a case can't be put to this crate, the file's head says so.

#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]
// What only the tests of TLS and HTTP use.
#![cfg_attr(not(feature = "http"), allow(unused_imports))]

mod axonops;
mod cefevent;
#[path = "../it/common.rs"]
#[allow(dead_code)]
mod common;
mod ecs_logging;
#[cfg(feature = "elasticsearch")]
mod falcosidekick;
mod go_syslog;
#[cfg(feature = "http")]
mod opa;
#[cfg(feature = "otlp")]
mod otlp;
#[path = "../it/server.rs"]
#[allow(dead_code)]
mod server;
#[cfg(feature = "splunk")]
mod splunk;
