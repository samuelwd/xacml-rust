//! Conformance suite for the OpenID AuthZEN Authorization API 1.0 (Final,
//! January 11, 2026).
//!
//! - [`server`] tests a server over HTTP. The server has to use the policies
//!   and data of the [reference table](table::Table).
//! - [`client`] tests a client through two traits, against a server that also
//!   sends wrong responses.
//!
//! `README.md` has examples for both, and `requirements.md` lists the
//! requirements of the specification with the cases for each.

pub mod client;
pub mod report;
pub mod server;
pub mod table;
pub mod tls;
pub mod wire;

/// The examples in the README, compiled and run.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
