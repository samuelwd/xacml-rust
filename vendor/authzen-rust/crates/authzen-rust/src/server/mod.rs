//! The HTTPS binding for a PDP ([section 10.1]).
//!
//! [`PdpService`] serves your [`Pdp`] as a tower [`Service`](tower_service::Service)
//! of [`http`] requests. It works with every HTTP server that accepts such a
//! service, for example axum and hyper. It needs a tokio runtime with time enabled.
//!
//! The specification requires TLS ([section 11.1]). The HTTP server, or a proxy in
//! front of it, must provide TLS.
//!
//! [section 10.1]: https://openid.net/specs/authorization-api-1_0.html#section-10.1
//! [section 11.1]: https://openid.net/specs/authorization-api-1_0.html#section-11.1

mod body;
mod builder;
mod error;
mod limits;
mod page;
mod pdp;
mod primitives;
mod service;

pub use body::Body;
pub use builder::{BuildError, PdpServiceBuilder};
pub use error::{Error, ErrorCode};
pub use limits::Limits;
pub use pdp::{Blocking, BlockingPdp, Call, Found, Pdp};
pub use service::{EvaluationErrors, PdpService};
