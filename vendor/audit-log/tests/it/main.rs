//! The log from the outside: files, chains, and what happens when things go wrong.

#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]
// What only the tests of TLS and HTTP use.
#![cfg_attr(not(feature = "http"), allow(unused_imports))]

#[cfg(feature = "forward")]
mod bounds;
mod chain;
mod common;
#[cfg(feature = "forward")]
mod confirm;
#[cfg(feature = "decision")]
mod decision;
mod file;
#[cfg(feature = "forward")]
mod forward;
#[cfg(feature = "http")]
mod http;
mod loss;
mod notices;
mod queue;
mod released;
// The certificates of other systems aren't files that a test can take away.
#[cfg(all(target_os = "linux", feature = "http", feature = "syslog-tls"))]
mod roots;
#[cfg(any(feature = "http", feature = "syslog"))]
#[allow(dead_code)]
mod server;
#[cfg(all(feature = "elasticsearch", feature = "otlp", feature = "splunk"))]
mod siem;
#[cfg(feature = "forward")]
mod spool;
#[cfg(feature = "forward")]
mod suspects;
#[cfg(feature = "syslog")]
mod syslog;
