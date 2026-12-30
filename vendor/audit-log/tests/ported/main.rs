//! Test cases from other projects. The crate's own tests are in `tests/it`.
//!
//! Each file names its source, commit, and license (those of `axonops` are in its
//! `mod.rs`), and `NOTICE` lists all of them. Most tests are named after the original
//! case. If this crate behaves differently on purpose, the case is kept with this
//! crate's result, and a comment that begins with `Differs:` gives the difference. The
//! head of each file names the cases that can't be applied to this crate.

#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]
// Some imports are only used by tests of TLS and HTTP.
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
