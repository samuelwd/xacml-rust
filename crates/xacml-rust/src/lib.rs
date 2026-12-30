//! XACML 3.0 PDP (Policy Decision Point) engine, implementing the
//! [OASIS XACML 3.0 core specification](https://docs.oasis-open.org/xacml/3.0/xacml-3.0-core-spec-os-en.html).
//!
//! Use it from your Rust code to evaluate access requests against XACML
//! policies. You can build requests in Rust, or parse them from XACML/XML or
//! XACML/JSON.
//!
//! - [`Pdp::builder`] creates a [`PdpBuilder`], which loads policies and returns a
//!   [`LoadError`] if one is invalid.
//! - [`Pdp::decide`] evaluates a [`Request`] and returns an [`Outcome`].
//! - [`Pdp::respond`] evaluates a request for several decisions, as defined in
//!   the [Multiple Decision Profile](https://docs.oasis-open.org/xacml/3.0/multiple/v1.0/xacml-3.0-multiple-v1.0.html).
//! - [`Pdp::respond_to_xml`] evaluates a `<Request>` document, and
//!   [`Response::to_xml`] serializes the result.
//! - `Pdp::respond_to_json` and `Response::to_json` do the same for the
//!   [JSON Profile](https://docs.oasis-open.org/xacml/xacml-json-http/v1.1/os/xacml-json-http-v1.1-os.html).
//!   They need the feature `json`.
//! - [`AttributeProvider`] (PIP) resolves attributes that aren't in the request.
//! - [`PolicyProvider`] supplies policies while they load. [`PolicyFolder`] is one
//!   for a folder of files.
//! - [`ReloadablePdp`] replaces the policies while other threads evaluate requests.
//! - [`ResourceHierarchy`] resolves the children and descendants of a resource.
//! - [`CustomFunction`] and [`CustomDataType`] add functions and data types that
//!   XACML doesn't have.
//!
//! ```
//! use xacml_rust::{Pdp, Request, Value, category};
//!
//! let policy = std::fs::read_to_string("tests/data/team.xml")?;
//! let pdp = Pdp::builder().root(policy).build()?;
//!
//! let request = Request::new()
//!     .with(category::SUBJECT, "urn:example:team", [Value::string("payments")])
//!     .with(category::ACTION, "urn:oasis:names:tc:xacml:1.0:action:action-id", [Value::string("read")]);
//! let outcome = pdp.decide(&request)?;
//! assert!(outcome.is_unconditional_permit());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`Outcome::is_unconditional_permit`] returns `true` only for a `Permit` with
//! no obligations. If your policies use obligations, check
//! [`Outcome::decision`] and enforce everything in [`Outcome::obligations`].
//! Deny access if you can't.
//!
//! Treat `Deny`, `NotApplicable`, `Indeterminate`, and `Err(BudgetExceeded)` as
//! a denial. For `Indeterminate`, [`Outcome::status`] has the status code and
//! message.
//!
//! See the [guide](https://github.com/samuelwd/xacml-rust/blob/main/docs/guide.md)
//! for more examples. Section numbers in these pages refer to the XACML 3.0 core
//! specification.

#![warn(missing_docs)]

mod apply;
mod bag_index;
mod ber;
mod budget;
mod combine;
mod content;
mod context;
mod datatype;
mod error;
mod evaluate;
mod expression;
mod extension;
mod folder;
mod function;
#[cfg(test)]
mod generate;
mod guard;
mod integer;
#[cfg(feature = "json")]
mod json;
mod load;
mod model;
mod multiple;
mod names;
mod pdp;
mod places;
mod policy_index;
mod provide;
mod quick;
mod regexp;
mod reload;
mod request;
mod response;
mod temporal;
#[cfg(feature = "testing")]
#[doc(hidden)]
pub mod testing;
mod text;
mod value;
mod xml;
mod xpath;

pub use content::Content;
pub use context::{AttributeProvider, CurrentTime};
pub use datatype::DataType;
pub use error::{
    BudgetExceeded, FunctionError, InvalidValue, LoadError, LoadErrorKind, LookupError, MissingAttribute,
    PolicyDocument, Status, StatusCode,
};
pub use extension::{
    Arguments, CustomDataType, CustomFunction, CustomType, CustomValue, ExpressionType, ExpressionValue,
};
pub use folder::PolicyFolder;
pub use integer::Integer;
pub use load::BrokenReferences;
pub use model::{Combining, Effect, PolicyName};
pub use multiple::{IndividualRequest, ResourceHierarchy, Scope};
pub use names::{Rfc822Name, X500Name};
pub use pdp::{DEFAULT_BUDGET, Pdp, PdpBuilder};
pub use provide::{PolicyProvider, PolicyReference, ProvidedPolicy};
pub use reload::ReloadablePdp;
pub use request::{Attribute, Attributes, Request, category};
pub use response::{AttributeAssignment, Decision, Duty, NotOneResult, Outcome, Response};
pub use temporal::{Date, DateTime, DayTimeDuration, Time, YearMonthDuration};
pub use text::Text;
pub use value::{Value, XPathValue};
pub use xml::Limits;

/// Compiles and runs the examples of the README and the guide. The guide has
/// examples for JSON, so it's only included with the feature `json`.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
#[cfg_attr(feature = "json", doc = include_str!("../../../docs/guide.md"))]
struct WrittenExamples;
