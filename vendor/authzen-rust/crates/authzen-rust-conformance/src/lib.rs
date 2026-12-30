//! Conformance suite for the OpenID AuthZEN Authorization API 1.0 (Final,
//! January 11, 2026).
//!
//! - [`server`] tests a server over HTTP. The server must use the policies and
//!   data of the [reference table](table::Table).
//! - [`client`] tests a client against a server that also sends invalid
//!   responses. A factory implements [`client::Connect`], and the client it
//!   creates implements [`client::Client`].
//!
//! `README.md` has examples for both, and `requirements.md` lists the
//! requirements of the specification with the cases for each.

pub mod client;
pub mod report;
pub mod server;
pub mod table;
pub mod tls;
pub mod wire;

/// Compiles and runs the examples in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
