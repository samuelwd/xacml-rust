//! [OpenID AuthZEN Authorization API 1.0][spec] for Rust: request and response
//! types, a server for PDPs, and a client for PEPs.
//!
//! | Feature | Adds |
//! |---|---|
//! | None | Types, a strict JSON parser, and metadata validation. No async runtime. |
//! | `server` | [`server`]: the HTTPS binding over your [`Pdp`](server::Pdp), as a tower `Service` |
//! | `server-fips` | The same server, with the cryptography of page tokens from an OpenSSL [FIPS module][fips]. Replaces `server` |
//! | `client` | [`client`]: an async and a [blocking](client::blocking::Client) client |
//! | `signed-metadata` | Verification of `signed_metadata` in the client |
//! | `fips` | Nothing. A build with it and `server`, `client`, or `signed-metadata` fails |
//!
//! ```
//! use authzen_rust::{EvaluationRequest, ParseErrorCode};
//!
//! let body = br#"{
//!     "subject": {"type": "user", "id": "alice"},
//!     "action": {"name": "read"},
//!     "resource": {"type": "document"}
//! }"#;
//! let error = EvaluationRequest::from_slice(body).unwrap_err();
//! assert_eq!(error.code(), ParseErrorCode::Missing);
//! assert_eq!(error.path(), "resource.id");
//! ```
//!
//! The types implement `Serialize` but not `Deserialize`: a derived
//! `Deserialize` can't reject everything that [`json::parse`] rejects.
//!
//! The crates whose types are in the API are re-exported: [`serde_json`], and
//! with `server` also `bytes`, `http`, `http_body`, and `tower_service`.
//!
//! The [guide] has examples for both sides, and the [reference] lists the
//! settings, limits, and errors.
//!
//! [spec]: https://openid.net/specs/authorization-api-1_0.html
//! [guide]: https://github.com/samuelwd/authzen-rust/blob/main/docs/guide.md
//! [fips]: https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md
//! [reference]: https://github.com/samuelwd/authzen-rust/blob/main/docs/reference.md

#![cfg_attr(docsrs, feature(doc_cfg))]

// The FIPS build may contain no other cryptography, used or not.
#[cfg(all(feature = "fips", feature = "server"))]
compile_error!(
    "the feature `fips` can't be used with `server`, whose page tokens don't use the FIPS \
     module: use `server-fips` in its place"
);
#[cfg(all(feature = "fips", feature = "client"))]
compile_error!(
    "the feature `fips` can't be used with `client` or `signed-metadata`, whose TLS and \
     signatures don't use the FIPS module"
);

mod batch;
mod error;
pub mod json;
mod metadata;
mod model;
mod read;
mod search;

#[cfg(feature = "client")]
pub mod client;
#[cfg(any(feature = "server", feature = "server-fips"))]
pub mod server;

pub use serde_json;
#[cfg(any(feature = "server", feature = "server-fips"))]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub use {bytes, http, http_body, tower_service};

pub use batch::{Evaluation, EvaluationsRequest, EvaluationsResponse, Options, Semantic};
pub use error::{ParseError, ParseErrorCode};
pub use metadata::{InvalidUrl, Metadata, PdpIdentifier, Scheme};
pub use model::{Action, Context, Decision, EvaluationRequest, Properties, Resource, Subject};
pub use search::{
    ActionSearchRequest, Api, EntityType, PageRequest, PageResponse, ResourceSearchRequest,
    SearchRequest, SearchResponse, SubjectSearchRequest,
};

/// The examples of the pages, as tests.
#[cfg(all(doctest, feature = "server", feature = "signed-metadata"))]
mod pages {
    #[doc = include_str!("../README.md")]
    mod readme {}
    #[doc = include_str!("../docs/guide.md")]
    mod guide {}
}
