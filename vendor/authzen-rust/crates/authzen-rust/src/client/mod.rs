//! A client for policy enforcement points (PEPs).
//!
//! ```no_run
//! use authzen_rust::client::Client;
//! use authzen_rust::{Action, EvaluationRequest, Resource, Subject};
//!
//! # async fn example() -> Result<(), authzen_rust::client::Error> {
//! let client = Client::builder("https://pdp.example.com").bearer_token("mF_9.B5f-4.1JqM").discover().await?;
//!
//! let request = EvaluationRequest::new(
//!     Subject::new("user", "alice@example.com"),
//!     Action::new("can_read"),
//!     Resource::new("document", "123"),
//! );
//! match client.evaluate(&request).await {
//!     Ok(decision) if decision.is_permit() => { /* Read `decision.context`, then allow. */ }
//!     Ok(_) => { /* Deny. */ }
//!     Err(_error) => { /* There is no decision. Deny, and log the error. */ }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! The client doesn't retry a request, except when a pooled connection turned
//! out to be closed before any of the request was sent on it.

mod builder;
mod error;
mod pages;
#[cfg(feature = "signed-metadata")]
mod signed;
mod tls;

pub mod blocking;

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::Serialize;
use tokio::task::coop::consume_budget;

#[cfg(all(fuzzing, feature = "signed-metadata"))]
#[doc(hidden)]
pub use builder::fuzz_metadata;
pub use builder::{ClientBuilder, RequestIdCheck};
pub use error::{Error, ErrorKind};
pub use pages::Pages;
#[cfg(feature = "signed-metadata")]
#[cfg_attr(docsrs, doc(cfg(feature = "signed-metadata")))]
pub use signed::SignedMetadataKeys;

use crate::{
    Api, Decision, EvaluationRequest, EvaluationsRequest, EvaluationsResponse, Metadata,
    PdpIdentifier, Scheme, SearchRequest, SearchResponse, json,
};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// The maximum number of characters of an error body to keep.
const MAX_MESSAGE: usize = 1024;

/// A client of one PDP.
///
/// A clone is cheap, and shares the connections. Build one client and keep it.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
    /// The `X-Request-ID` for the next request. Clones share the value, so that only one of them
    /// sends it.
    request_id: Option<Arc<Mutex<Option<HeaderValue>>>>,
}

struct Inner {
    /// For `https` URLs. This client may use a proxy.
    http: reqwest::Client,
    /// For `http` URLs, which are on this machine. This client never uses a proxy.
    without_tls: reqwest::Client,
    identifier: PdpIdentifier,
    scheme: Scheme,
    origins: Vec<String>,
    headers: HeaderMap,
    token: Option<builder::TokenSource>,
    timeout: Duration,
    max_response_bytes: usize,
    request_id_check: RequestIdCheck,
    assume_default_endpoints: bool,
    metadata: Option<Metadata>,
    metadata_max_age: Option<Duration>,
}

impl fmt::Debug for Client {
    /// Shows no headers and no token.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("identifier", &self.inner.identifier)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Returns a builder for a client of the PDP with this identifier, or base URL.
    pub fn builder(identifier: impl Into<String>) -> ClientBuilder {
        ClientBuilder::new(identifier.into())
    }

    /// Returns a client that sends this `X-Request-ID` with its first request, and shares
    /// everything else with this client. Every other request has a random ID, including the second
    /// page of a search.
    ///
    /// Use a new ID for each request, and never an ID that a user chose. If two requests have the
    /// same ID, the client can't tell their responses apart: see [`RequestIdCheck`].
    ///
    /// ```no_run
    /// # async fn example(client: authzen_rust::client::Client, request: authzen_rust::EvaluationRequest) {
    /// let result = client.with_request_id("bfe9eb29-ab87-4ca3-be83-a1d5d8305716").unwrap().evaluate(&request).await;
    /// # }
    /// ```
    pub fn with_request_id(&self, id: &str) -> Result<Client, Error> {
        let visible = !id.is_empty() && id.bytes().all(|b| b.is_ascii_graphic());
        let id = HeaderValue::try_from(id).ok().filter(|_| visible);
        let id = id.ok_or_else(|| {
            Error::new(ErrorKind::Request(
                "the request ID isn't visible ASCII".into(),
            ))
        })?;
        Ok(Client {
            inner: Arc::clone(&self.inner),
            request_id: Some(Arc::new(Mutex::new(Some(id)))),
        })
    }

    /// Returns the identifier of the PDP.
    pub fn identifier(&self) -> &PdpIdentifier {
        &self.inner.identifier
    }

    /// Returns the metadata, if the client was built with [`discover`](ClientBuilder::discover).
    pub fn metadata(&self) -> Option<&Metadata> {
        self.inner.metadata.as_ref()
    }

    /// Returns how long the metadata may be used, counted from the call to
    /// [`discover`](ClientBuilder::discover). The time comes from `Cache-Control: max-age`
    /// ([section 11.9]), and is zero for `no-cache` and `no-store`. For verified `signed_metadata`,
    /// it ends at the latest when `exp` does. The maximum is one year. Returns `None` if neither
    /// gives a time, or if the client has no metadata.
    ///
    /// [section 11.9]: https://openid.net/specs/authorization-api-1_0.html#section-11.9
    pub fn metadata_max_age(&self) -> Option<Duration> {
        self.inner.metadata_max_age
    }

    /// Requests one decision ([section 6]).
    ///
    /// The result is a permit, a denial, or an error. Allow access only for a permit, and read its
    /// `context` first.
    ///
    /// [section 6]: https://openid.net/specs/authorization-api-1_0.html#section-6
    pub async fn evaluate(&self, request: &EvaluationRequest) -> Result<Decision, Error> {
        self.call(Api::Evaluation, request, Decision::from_slice)
            .await
    }

    /// Returns `true` if the PDP permits the request and the decision has no `context`, or an empty
    /// one. Returns `false` for a permit with any other context, for a denial, and for every error.
    ///
    /// If your PDP adds a context to permits, use
    /// [`evaluate`](Self::evaluate) and read it. See
    /// [`Decision::is_unconditional_permit`].
    #[must_use]
    pub async fn is_unconditional_permit(&self, request: &EvaluationRequest) -> bool {
        self.evaluate(request)
            .await
            .is_ok_and(|decision| decision.is_unconditional_permit())
    }

    /// Requests several decisions ([section 7]). The client checks the response against the
    /// request, as [`EvaluationsRequest::read_response`] describes.
    ///
    /// A request without evaluations is an error. Use [`evaluate`](Self::evaluate) for a single
    /// evaluation.
    ///
    /// [section 7]: https://openid.net/specs/authorization-api-1_0.html#section-7
    pub async fn evaluate_all(
        &self,
        request: &EvaluationsRequest,
    ) -> Result<EvaluationsResponse, Error> {
        let invalid = |why: String| Error::new(ErrorKind::Request(why));
        if request.evaluations.is_empty() {
            return Err(invalid("it has no evaluations".into()));
        }
        let resolved = request.resolve().map_err(|e| invalid(e.to_string()))?;
        if let Some(error) = resolved.into_iter().find_map(Result::err) {
            return Err(invalid(error.to_string()));
        }
        self.call(Api::Evaluations, request, |body| {
            request.read_response(body)
        })
        .await
    }

    /// Requests one page of a search ([section 8]). The type of the request determines whether it
    /// searches for subjects, resources, or actions.
    ///
    /// If [`SearchResponse::next_token`] returns a token, there is another page. To request all
    /// pages, use [`search_pages`](Self::search_pages).
    ///
    /// ```no_run
    /// use authzen_rust::{Action, EntityType, ResourceSearchRequest, Subject};
    ///
    /// # async fn example(client: authzen_rust::client::Client) -> Result<(), authzen_rust::client::Error> {
    /// let request = ResourceSearchRequest::new(
    ///     Subject::new("user", "alice@example.com"),
    ///     Action::new("can_read"),
    ///     EntityType::new("account"),
    /// );
    /// let accounts = client.search_pages(request).collect(10_000).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [section 8]: https://openid.net/specs/authorization-api-1_0.html#section-8
    pub async fn search<R: SearchRequest>(
        &self,
        request: &R,
    ) -> Result<SearchResponse<R::Item>, Error> {
        self.call(R::API, request, |body| request.read_response(body))
            .await
    }

    /// Returns the pages of a search, one after the other. The client sends the same request for
    /// each page and changes only the token, as [section 8.2] requires.
    ///
    /// [section 8.2]: https://openid.net/specs/authorization-api-1_0.html#section-8.2
    pub fn search_pages<R: SearchRequest>(&self, request: R) -> Pages<R> {
        Pages::new(self.clone(), request)
    }

    async fn call<T>(
        &self,
        api: Api,
        request: &impl Serialize,
        read: impl FnOnce(&[u8]) -> Result<T, crate::ParseError>,
    ) -> Result<T, Error> {
        let inner = &self.inner;
        let known = inner.metadata.as_ref();
        let url = match known.and_then(|metadata| metadata.endpoint(api)) {
            Some(url) => url.to_string(),
            None if known.is_none() || inner.assume_default_endpoints => {
                inner.identifier.default_endpoint(api)
            }
            None => return Err(Error::new(ErrorKind::NotOffered)),
        };
        let unwritable = |e: serde_json::Error| {
            Error::new(ErrorKind::Request("it can't be written".into())).with_source(e)
        };
        let body = serde_json::to_vec(request).map_err(unwritable)?;
        let own = self.request_id.as_ref();
        let own = own.and_then(|id| id.lock().unwrap_or_else(PoisonError::into_inner).take());
        let id = own.map_or_else(random_id, Ok)?;
        let request = inner
            .http(&url)
            .post(url)
            .headers(inner.headers.clone())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .header(X_REQUEST_ID, id.clone())
            .body(body);
        let answer = inner
            .exchange(request, Some(&id), inner.max_response_bytes)
            .await;
        let result = answer.and_then(|(body, _)| read(&body).map_err(Error::from));
        result.map_err(|e| e.of_request(id.to_str().unwrap_or_default()))
    }
}

impl Inner {
    /// Returns the HTTP client for a URL. An endpoint in the metadata can have a different scheme
    /// than the identifier.
    fn http(&self, url: &str) -> &reqwest::Client {
        if url.starts_with("https://") {
            &self.http
        } else {
            &self.without_tls
        }
    }

    /// Sends a request. Returns the body and headers of a response that has status 200, the media
    /// type `application/json`, and a request ID that `request_id_check` accepts. `id` is `None`
    /// for a request for metadata, whose response needs no ID.
    async fn exchange(
        &self,
        request: reqwest::RequestBuilder,
        id: Option<&HeaderValue>,
        max: usize,
    ) -> Result<(Vec<u8>, HeaderMap), Error> {
        // An error status and the part of its body that has arrived. They are outside the future,
        // so that a timeout during the rest of the body doesn't lose them.
        let mut refusal: Option<(u16, Vec<u8>)> = None;
        let exchange = async {
            let mut request = request;
            // Only a call to an API sends the bearer token. A request for metadata has no ID.
            if id.is_some()
                && let Some(token) = self.fresh_token().await?
            {
                request = request.header(AUTHORIZATION, token);
            }
            let mut response = request.send().await.map_err(failed)?;
            // Checks the status before the request ID, because a proxy that responds instead of the
            // PDP may send its own X-Request-ID.
            let status = response.status().as_u16();
            if response.status().is_redirection() {
                return Err(Error::new(ErrorKind::Redirect(status)));
            }
            if status != 200 {
                let (_, body) = refusal.insert((status, Vec::new()));
                while body.len() < 4 * MAX_MESSAGE
                    && let Ok(Some(chunk)) = response.chunk().await
                {
                    body.extend_from_slice(&chunk[..chunk.len().min(4 * MAX_MESSAGE)]);
                    consume_budget().await;
                }
                return Err(Error::new(ErrorKind::Status(status)));
            }
            let mut ids = response.headers().get_all(X_REQUEST_ID).iter().peekable();
            let no_id = id.is_some()
                && self.request_id_check == RequestIdCheck::Required
                && ids.peek().is_none();
            if let Some(id) = id
                && self.request_id_check != RequestIdCheck::Off
                && ids.any(|found| found != id)
            {
                return Err(Error::new(ErrorKind::OtherRequestId));
            }
            let mut types = response.headers().get_all(CONTENT_TYPE).iter();
            if !matches!((types.next(), types.next()), (Some(value), None) if json::is_json(value.as_bytes()))
            {
                return Err(Error::new(ErrorKind::ContentType));
            }
            // Checks for a missing ID last. A proxy that responds instead of the PDP usually sends
            // no ID, and an error about its media type is more helpful.
            if no_id {
                return Err(Error::new(ErrorKind::NoRequestId));
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(failed)? {
                if chunk.len() > max - body.len() {
                    return Err(Error::new(ErrorKind::ResponseTooLarge));
                }
                body.extend_from_slice(&chunk);
                // Lets the timeout end this loop even if a chunk is always ready.
                consume_budget().await;
            }
            Ok((body, std::mem::take(response.headers_mut())))
        };
        let result = tokio::time::timeout(self.timeout, exchange).await;
        if let Some((status, body)) = refusal {
            let text = String::from_utf8_lossy(&body);
            let message = text.chars().take(MAX_MESSAGE).collect();
            return Err(Error::new(ErrorKind::Status(status)).with_message(message));
        }
        result.unwrap_or_else(|_| Err(Error::new(ErrorKind::Timeout)))
    }
}

fn failed(error: reqwest::Error) -> Error {
    let kind = if error.is_connect() {
        ErrorKind::Connect
    } else if error.is_timeout() {
        ErrorKind::Timeout
    } else {
        ErrorKind::Transport
    };
    Error::new(kind).with_source(error.without_url())
}

/// Returns 128 random bits, of which 6 are replaced, as a version 4 UUID.
fn random_id() -> Result<HeaderValue, Error> {
    let mut bytes = [0; 16];
    aws_lc_rs::rand::fill(&mut bytes)
        .map_err(|e| Error::new(ErrorKind::Request(format!("no random request ID: {e}"))))?;
    bytes[6] = bytes[6] & 0x0F | 0x40;
    bytes[8] = bytes[8] & 0x3F | 0x80;
    let hex = |range: std::ops::Range<usize>| {
        bytes[range]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let id = format!(
        "{}-{}-{}-{}-{}",
        hex(0..4),
        hex(4..6),
        hex(6..8),
        hex(8..10),
        hex(10..16)
    );
    HeaderValue::try_from(id).map_err(|_| Error::new(ErrorKind::Request("no request ID".into())))
}
