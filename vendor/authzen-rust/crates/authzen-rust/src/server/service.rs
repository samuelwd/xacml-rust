//! The routes. Each `POST` request goes through these steps, and stops at the first step that
//! fails:
//!
//! 1. the path and the method (404, 405)
//! 2. a place under the limit on concurrent requests (503)
//! 3. [`Pdp::authenticate`] (401, or what the PDP returns)
//! 4. the media type (415)
//! 5. the body, within the limits on its size and time (413, 408)
//! 6. the request, parsed strictly (400)
//! 7. for a search, the page token (400) and a place under the limit on concurrent searches (503)
//! 8. the PDP's methods, in tasks with a deadline (500, or the PDP's error). In a batch, an error
//!    of one evaluation becomes a denial

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use futures_util::stream::{self, StreamExt};
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::request::Parts;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::body::Held;
use super::page::{Paged, Pager};
use super::pdp::{Found, Slot};
use super::{Body, Call, Error, ErrorCode, Limits, Pdp, body};
use crate::{
    ActionSearchRequest, Api, Decision, EvaluationRequest, EvaluationsRequest, ParseError,
    ResourceSearchRequest, Semantic, SubjectSearchRequest, json,
};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const JSON: HeaderValue = HeaderValue::from_static("application/json");

/// The AuthZEN endpoints of a [`Pdp`], as a tower
/// [`Service`](tower_service::Service).
///
/// Clones share the PDP and the limits on concurrent requests.
///
/// ```no_run
/// # use authzen_rust::server::{Call, Error, Pdp, PdpService};
/// # use authzen_rust::{Decision, EvaluationRequest};
/// # struct MyPdp;
/// # impl Pdp for MyPdp {
/// #     type Caller = ();
/// #     async fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> { Ok(()) }
/// #     async fn evaluate(&self, _: &Call<()>, _: &EvaluationRequest) -> Result<Decision, Error> {
/// #         Ok(Decision::deny())
/// #     }
/// # }
/// # async fn serve() -> Result<(), Box<dyn std::error::Error>> {
/// let service = PdpService::builder(MyPdp).identifier("https://pdp.example.com").build()?;
/// let app = axum::Router::new().fallback_service(service);
/// let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
/// axum::serve(listener, app).await?;
/// # Ok(())
/// # }
/// ```
pub struct PdpService<P> {
    pub(super) shared: Arc<Shared<P>>,
}

pub(super) struct Shared<P> {
    pub(super) pdp: Arc<P>,
    pub(super) limits: Limits,
    pub(super) pager: Pager,
    pub(super) routes: Vec<(String, Api)>,
    pub(super) metadata: Option<Document>,
    pub(super) challenge: HeaderValue,
    pub(super) requests: Arc<Semaphore>,
    /// The part of `requests` that additional threads of batches may use.
    pub(super) threads: Arc<Semaphore>,
    pub(super) searches: Arc<Semaphore>,
}

/// The metadata document, ready to send.
pub(super) struct Document {
    pub(super) path: String,
    pub(super) json: Bytes,
    pub(super) cache_control: HeaderValue,
}

impl<P> Clone for PdpService<P> {
    fn clone(&self) -> PdpService<P> {
        PdpService {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<P> fmt::Debug for PdpService<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let paths: Vec<_> = self.shared.routes.iter().map(|(path, _)| path).collect();
        f.debug_struct("PdpService")
            .field("paths", &paths)
            .field("limits", &self.shared.limits)
            .finish_non_exhaustive()
    }
}

impl<P, B> tower_service::Service<Request<B>> for PdpService<P>
where
    P: Pdp,
    B: http_body::Body + Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Body>, Infallible>> + Send>>;

    /// Always returns ready. A request over the limit receives a response with status 503.
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let shared = Arc::clone(&self.shared);
        Box::pin(async move { Ok(shared.respond(request).await) })
    }
}

/// The errors of single evaluations in a batch. The PEP receives only the HTTP status and message
/// of each error, in the `context` of a denial.
///
/// For your logs, the [`http::Response`] of a batch with at least one error has this value in its
/// extensions.
#[derive(Debug, Clone)]
pub struct EvaluationErrors(Vec<(usize, Error)>);

impl EvaluationErrors {
    /// Returns each error with the index of its evaluation in the request, in order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (usize, &Error)> {
        self.0.iter().map(|(index, error)| (*index, error))
    }
}

type Reply = Result<Response<Body>, Error>;

/// A request whose caller is authenticated.
struct Asked<P: Pdp> {
    caller: Arc<P::Caller>,
    id: Option<HeaderValue>,
    slot: Slot,
}

impl<P: Pdp> Asked<P> {
    fn call(&self, deadline: Instant) -> Call<P::Caller> {
        Call::of_request(
            Arc::clone(&self.caller),
            deadline.into_std(),
            self.id.clone(),
            self.slot.clone(),
        )
    }
}

impl<P: Pdp> Shared<P> {
    async fn respond<B>(&self, request: Request<B>) -> Response<Body>
    where
        B: http_body::Body + Send + 'static,
    {
        let (parts, body) = request.into_parts();
        // Every response returns the header unchanged (section 10.1.3).
        let ids: Vec<_> = parts
            .headers
            .get_all(X_REQUEST_ID)
            .iter()
            .cloned()
            .collect();
        // The PDP's methods run in their own tasks. This `catch_unwind` is for the PDP's other
        // code, such as the `Hash` of a caller.
        let mut held = None;
        let reply = AssertUnwindSafe(self.route(parts, body, &mut held)).catch_unwind();
        let failed = |_| Err(Error::internal("the PDP failed"));
        let mut response = match reply.await.unwrap_or_else(failed) {
            Ok(response) => response,
            Err(error) => self.error(error),
        };
        if let Some(held) = held {
            response.body().hold(held, self.limits.response_timeout);
        }
        for id in ids {
            response.headers_mut().append(X_REQUEST_ID, id);
        }
        response
    }

    /// Handles a request. Sets `held` to the values that the request keeps until its response is
    /// sent.
    async fn route<B: http_body::Body>(
        &self,
        parts: Parts,
        body: B,
        held: &mut Option<Held>,
    ) -> Reply {
        let path = parts.uri.path();
        if let Some(document) = self
            .metadata
            .as_ref()
            .filter(|document| document.path == path)
        {
            return if matches!(parts.method, Method::GET | Method::HEAD) {
                let mut response = respond(StatusCode::OK, Body::new(document.json.clone()));
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, document.cache_control.clone());
                Ok(response)
            } else {
                Ok(self.not_allowed("GET, HEAD"))
            };
        }
        let route = self.routes.iter().find(|(route, _)| route == path);
        let api = route
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "this PDP has no such API"))?
            .1;
        if parts.method != Method::POST {
            return Ok(self.not_allowed("POST"));
        }
        let (asked, body) = self.accept(parts, body, held).await?;
        match api {
            Api::Evaluation => {
                self.evaluation(&asked, EvaluationRequest::from_value(body)?)
                    .await
            }
            Api::Evaluations => {
                self.evaluations(&asked, &EvaluationsRequest::from_value(body)?)
                    .await
            }
            Api::SubjectSearch => {
                self.search(asked, SubjectSearchRequest::from_value(body)?)
                    .await
            }
            Api::ResourceSearch => {
                self.search(asked, ResourceSearchRequest::from_value(body)?)
                    .await
            }
            Api::ActionSearch => {
                self.search(asked, ActionSearchRequest::from_value(body)?)
                    .await
            }
        }
    }

    /// Performs steps 2 to 5, and parses the JSON of step 6.
    async fn accept<B: http_body::Body>(
        &self,
        mut parts: Parts,
        body: B,
        held: &mut Option<Held>,
    ) -> Result<(Asked<P>, Value), Error> {
        let slot = Slot::new(
            place(&self.requests)?,
            &self.requests,
            &self.threads,
            self.limits.concurrent_evaluations,
        );
        // Lets work that `authenticate` continues on another thread keep the request's place.
        parts.extensions.insert(slot.clone());
        let id = parts.headers.get(X_REQUEST_ID).cloned();
        let media_type = check_media_type(&parts.headers);
        let pdp = Arc::clone(&self.pdp);
        let deadline = after(self.limits.authentication_timeout);
        let caller = guarded(deadline, async move { pdp.authenticate(&parts).await }).await?;
        let caller = Arc::new(caller);
        // Sets `held` only after authentication. So a PEP without valid credentials keeps its place
        // only until its small error response is created.
        *held = Some(Held {
            _slot: slot.clone(),
            _caller: Arc::clone(&caller) as _,
        });
        media_type?;
        let read = tokio::time::timeout(
            self.limits.body_timeout,
            body::read(body, self.limits.max_body_bytes),
        );
        let late = |_| Error::new(ErrorCode::RequestTimeout, "the body didn't arrive in time");
        let bytes = read.await.map_err(late)??;
        let body = json::parse(&bytes, self.limits.max_depth, self.limits.max_values)?;
        Ok((Asked { caller, id, slot }, body))
    }

    async fn evaluation(&self, asked: &Asked<P>, request: EvaluationRequest) -> Reply {
        let deadline = after(self.limits.evaluation_timeout);
        let (pdp, call) = (Arc::clone(&self.pdp), asked.call(deadline));
        let decide = async move {
            pdp.validate(&call, &request)?;
            pdp.evaluate(&call, &request).await
        };
        reply(&guarded(deadline, decide).await?)
    }

    async fn evaluations(&self, asked: &Asked<P>, request: &EvaluationsRequest) -> Reply {
        let max = self.limits.max_evaluations;
        if request.evaluations.len() > max {
            return Err(Error::bad_request(format!(
                "evaluations has more than {max} items"
            )));
        }
        let mut requests = request.resolve()?;
        if request.evaluations.is_empty() {
            // Section 7.1: a request without evaluations gets the response of the Access Evaluation
            // API.
            return self.evaluation(asked, requests.remove(0)?).await;
        }
        let end = after(self.limits.evaluations_timeout);
        let (pdp, call) = (Arc::clone(&self.pdp), asked.call(end));
        let validate = async move {
            for (index, request) in requests.iter().enumerate() {
                let Ok(request) = request else { continue };
                pdp.validate(&call, request)
                    .map_err(|e| e.at(format_args!("evaluations[{index}]")))?;
            }
            Ok(requests)
        };
        let requests = guarded(end, validate).await?;

        let decide = async |request: Result<EvaluationRequest, ParseError>| {
            let request = request?;
            // Doesn't call the PDP after the end, because its decision wouldn't be used.
            if Instant::now() >= end {
                return Err(Error::internal("no time was left for this evaluation"));
            }
            let deadline = after(self.limits.evaluation_timeout).min(end);
            let (pdp, call) = (Arc::clone(&self.pdp), asked.call(deadline));
            guarded(deadline, async move { pdp.evaluate(&call, &request).await }).await
        };
        let semantic = request.semantic();
        let together = if semantic == Semantic::ExecuteAll {
            self.limits.concurrent_evaluations
        } else {
            1
        };
        // `buffered` returns the results in the order of the request.
        let mut results = std::pin::pin!(stream::iter(requests).map(decide).buffered(together));
        let (mut evaluations, mut errors) = (Vec::new(), Vec::new());
        while let Some(result) = results.next().await {
            let decision = result.unwrap_or_else(|error| {
                let decision = Decision::error(error.code().status(), error.message());
                errors.push((evaluations.len(), error));
                decision
            });
            let last = semantic.ends_at(&decision);
            evaluations.push(decision);
            if last {
                break;
            }
        }
        let mut response = reply(&Evaluations { evaluations })?;
        if !errors.is_empty() {
            response.extensions_mut().insert(EvaluationErrors(errors));
        }
        Ok(response)
    }

    async fn search<R: Search>(&self, asked: Asked<P>, mut request: R) -> Reply {
        // Checks the token first, so that an invalid token doesn't start a search.
        let page = self
            .pager
            .open(asked.caller.as_ref(), &mut request, &self.limits)?;
        asked.slot.searches(place(&self.searches)?);
        let deadline = after(self.limits.search_timeout);
        let (pdp, call, asked_for) = (Arc::clone(&self.pdp), asked.call(deadline), request.clone());
        let found = guarded(deadline, async move {
            asked_for.find(pdp.as_ref(), &call).await
        })
        .await?;
        reply(
            &self
                .pager
                .close(asked.caller.as_ref(), &request, &page, found)?,
        )
    }

    fn not_allowed(&self, methods: &'static str) -> Response<Body> {
        let mut response = self.error(Error::new(
            ErrorCode::MethodNotAllowed,
            format!("use {methods}"),
        ));
        response
            .headers_mut()
            .insert(ALLOW, HeaderValue::from_static(methods));
        response
    }

    fn error(&self, error: Error) -> Response<Body> {
        /// Every body must be a JSON object (section 10.1.1). `error` is the error message string
        /// that section 10.1.2 requires.
        #[derive(Serialize)]
        struct ErrorBody<'a> {
            code: &'static str,
            error: &'a str,
        }
        let code = error.code();
        let status =
            StatusCode::from_u16(code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&ErrorBody {
            code: code.as_str(),
            error: error.message(),
        });
        let mut response = respond(status, Body::new(body.unwrap_or_default()));
        let headers = response.headers_mut();
        match code {
            ErrorCode::Unauthorized => {
                headers.insert(WWW_AUTHENTICATE, self.challenge.clone());
            }
            ErrorCode::Unavailable | ErrorCode::TooManyRequests => {
                headers.insert(RETRY_AFTER, HeaderValue::from_static("1"));
            }
            _ => {}
        }
        if let Some(seconds) = error.retry_after() {
            headers.insert(RETRY_AFTER, seconds.into());
        }
        response.extensions_mut().insert(error);
        response
    }
}

/// The body of an Access Evaluations response. It has no top-level `decision` (section 7.2).
#[derive(Serialize)]
struct Evaluations {
    evaluations: Vec<Decision>,
}

/// Calls the PDP's method for each kind of search.
trait Search: Paged {
    fn find<P: Pdp>(
        &self,
        pdp: &P,
        call: &Call<P::Caller>,
    ) -> impl Future<Output = Result<Found<Self::Item>, Error>> + Send;
}

impl Search for SubjectSearchRequest {
    fn find<P: Pdp>(
        &self,
        pdp: &P,
        call: &Call<P::Caller>,
    ) -> impl Future<Output = Result<Found<Self::Item>, Error>> + Send {
        pdp.search_subjects(call, self)
    }
}

impl Search for ResourceSearchRequest {
    fn find<P: Pdp>(
        &self,
        pdp: &P,
        call: &Call<P::Caller>,
    ) -> impl Future<Output = Result<Found<Self::Item>, Error>> + Send {
        pdp.search_resources(call, self)
    }
}

impl Search for ActionSearchRequest {
    fn find<P: Pdp>(
        &self,
        pdp: &P,
        call: &Call<P::Caller>,
    ) -> impl Future<Output = Result<Found<Self::Item>, Error>> + Send {
        pdp.search_actions(call, self)
    }
}

fn place(places: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Error> {
    let full = |_| {
        Error::new(
            ErrorCode::Unavailable,
            "the PDP has too many requests at the same time",
        )
    };
    Arc::clone(places).try_acquire_owned().map_err(full)
}

/// Checks that the headers describe the body as `application/json`, in UTF-8 and not compressed.
fn check_media_type(headers: &HeaderMap) -> Result<(), Error> {
    let error = |message: &str| Err(Error::new(ErrorCode::UnsupportedMediaType, message));
    let mut values = headers.get_all(CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return error("the request needs one Content-Type header");
    };
    if !crate::json::is_json(value.as_bytes()) {
        return error("the body must be application/json");
    }
    if headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return error("the body must not be compressed");
    }
    Ok(())
}

/// Returns the time at which a timeout that starts now ends. If the clock can't represent that
/// time, returns the time in one year.
fn after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + Duration::from_secs(365 * 24 * 60 * 60))
}

/// Aborts a task when nothing waits for its result anymore, because of a timeout or because the PEP
/// closed the connection.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs work of the PDP in its own task, so that a panic can't break the connection. A panic or a
/// result after `deadline` becomes an error. Work that never yields delays that error only if the
/// runtime has no other thread free.
async fn guarded<T: Send + 'static>(
    deadline: Instant,
    work: impl Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    let mut task = AbortOnDrop(tokio::spawn(work));
    let late = || Error::internal("the PDP didn't answer in time");
    let result = tokio::time::timeout_at(deadline, &mut task.0)
        .await
        .map_err(|_| late())?;
    // `timeout_at` returns the result if it is ready at the same time as the timeout, so the
    // deadline is checked again here.
    if Instant::now() > deadline {
        return Err(late());
    }
    result.unwrap_or_else(|panic| Err(Error::internal("the PDP failed").with_source(panic)))
}

fn reply(body: &impl Serialize) -> Reply {
    let failed = |e| Error::internal("the response can't be written").with_source(e);
    Ok(respond(
        StatusCode::OK,
        Body::new(serde_json::to_vec(body).map_err(failed)?),
    ))
}

fn respond(status: StatusCode, body: Body) -> Response<Body> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, JSON);
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
