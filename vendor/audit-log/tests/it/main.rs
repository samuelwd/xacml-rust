//! Tests of the public API: files, chains, and behavior after failures.

#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used)]
// Some imports are only used by tests of TLS and HTTP.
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
// The tests run `openssl`, and compare with `fips-aws-lc`, which needs Linux.
#[cfg(all(target_os = "linux", feature = "http", feature = "syslog-tls"))]
mod peers;
mod queue;
mod released;
// On other systems, the certificates aren't files that a test can hide.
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
