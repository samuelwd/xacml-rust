//! [OpenID AuthZEN Authorization API 1.0][spec] for Rust: request and response
//! types, a server for PDPs, and a client for PEPs.
//!
//! | Feature | Adds |
//! |---|---|
//! | None | Types, a strict JSON parser, and metadata validation. No async runtime. |
//! | `server` | [`server`]: the HTTPS binding over your [`Pdp`](server::Pdp), as a tower `Service` |
//! | `server-fips` | The same server, with the cryptography of page tokens from an OpenSSL [FIPS module][fips]. Replaces `server` |
//! | `server-fips-aws-lc` | The same server, with the cryptography of page tokens from the [FIPS module][fips] of AWS-LC. Replaces `server` |
//! | `client` | [`client`]: an async and a [blocking](client::blocking::Client) client |
//! | `signed-metadata` | Verification of `signed_metadata` in the client |
//! | `fips` | No code. The build fails if this feature is combined with `server`, `client`, or `signed-metadata` |
//! | `fips-aws-lc` | `client` and `signed-metadata` use the [FIPS module][fips] of AWS-LC. Linux only. The build fails if this feature is combined with `server`, `fips`, or `server-fips` |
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
//! The crate re-exports the crates whose types are in its API: [`serde_json`], and with `server`
//! also `bytes`, `http`, `http_body`, and `tower_service`.
//!
//! The [guide] has examples for both sides, and the [reference] lists the
//! settings, limits, and errors.
//!
//! [spec]: https://openid.net/specs/authorization-api-1_0.html
//! [guide]: https://github.com/samuelwd/authzen-rust/blob/main/docs/guide.md
//! [fips]: https://github.com/samuelwd/authzen-rust/blob/main/docs/fips.md
//! [reference]: https://github.com/samuelwd/authzen-rust/blob/main/docs/reference.md

#![cfg_attr(docsrs, feature(doc_cfg))]

// A build with `fips` must not contain any other cryptography, even if nothing calls it.
#[cfg(all(feature = "fips", feature = "server"))]
compile_error!(
    "the feature `fips` can't be used with `server`, whose page tokens don't use the FIPS \
     module: use `server-fips` in its place"
);
#[cfg(all(feature = "fips", feature = "client"))]
compile_error!(
    "the feature `fips` can't be used with `client` or `signed-metadata`, whose TLS and \
     signatures don't use the OpenSSL FIPS module: use `fips-aws-lc` in place of `fips`, and \
     `server-fips-aws-lc` in place of `server-fips`"
);
#[cfg(all(feature = "fips-aws-lc", feature = "fips"))]
compile_error!(
    "the feature `fips-aws-lc` can't be used with `fips` or `server-fips`: choose the FIPS module \
     of AWS-LC or of OpenSSL"
);
#[cfg(all(feature = "fips-aws-lc", feature = "server"))]
compile_error!(
    "the feature `fips-aws-lc` can't be used with `server`, whose page tokens don't use the FIPS \
     module: use `server-fips-aws-lc` in its place"
);
#[cfg(all(feature = "fips-aws-lc", not(target_os = "linux")))]
compile_error!("the feature `fips-aws-lc` is only for Linux");

#[cfg(all(
    feature = "fips-aws-lc",
    any(feature = "client", feature = "server-fips-aws-lc")
))]
mod aws_lc;
mod batch;
mod error;
pub mod json;
mod metadata;
mod model;
mod read;
mod search;

#[cfg(feature = "client")]
pub mod client;
#[cfg(any(
    feature = "server",
    feature = "server-fips",
    feature = "server-fips-aws-lc"
))]
pub mod server;

pub use serde_json;
#[cfg(any(
    feature = "server",
    feature = "server-fips",
    feature = "server-fips-aws-lc"
))]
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

/// Compiles and runs the examples in the documentation pages.
#[cfg(all(
    doctest,
    any(feature = "server", feature = "server-fips-aws-lc"),
    feature = "signed-metadata"
))]
mod pages {
    #[doc = include_str!("../README.md")]
    mod readme {}
    #[doc = include_str!("../docs/guide.md")]
    mod guide {}
}
