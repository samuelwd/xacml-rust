//! The traits that a PDP implements, and their parameters and results.

use std::fmt;
use std::future::Future;
use std::hash::Hash;
use std::pin::pin;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use futures_util::future::select;
use http::HeaderValue;
use http::request::Parts;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::Error;
use crate::{
    Action, ActionSearchRequest, Api, Context, Decision, EvaluationRequest, Resource,
    ResourceSearchRequest, Subject, SubjectSearchRequest,
};

/// The caller, the deadline, and the `X-Request-ID` of a request.
///
/// The request keeps its places in
/// [`max_concurrent_requests`](super::Limits::max_concurrent_requests) and
/// [`max_concurrent_searches`](super::Limits::max_concurrent_searches) until every clone is
/// dropped. If you start work that continues after the call, such as a thread, move a clone into
/// that work.
pub struct Call<C> {
    caller: Arc<C>,
    deadline: Instant,
    request_id: Option<HeaderValue>,
    slot: Option<Slot>,
}

/// The places that a request holds in the limits on concurrent requests. They become free when
/// every clone is dropped: the clones in the calls and the clone in the response.
#[derive(Clone)]
pub(super) struct Slot(Arc<Places>);

struct Places {
    _request: OwnedSemaphorePermit,
    search: OnceLock<OwnedSemaphorePermit>,
    // The semaphores below are for the threads of a request to a `Blocking` PDP. Each thread keeps
    // a place in `max_concurrent_requests` until its method returns, even after the deadline.
    /// One permit for each evaluation that may run at the same time.
    turns: Arc<Semaphore>,
    /// One permit for the place that the request itself holds. Its first thread uses that place.
    own: Arc<Semaphore>,
    /// The number of places that additional threads of all requests may use. Without this limit,
    /// these threads would take every place, because they wait in line for a free place, and a new
    /// request is rejected instead of waiting.
    more: Arc<Semaphore>,
    /// The places of all requests.
    all: Arc<Semaphore>,
}

/// The places that one thread holds.
struct Thread {
    _turn: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
    _more: Option<OwnedSemaphorePermit>,
}

impl Slot {
    /// Creates the places of a request. `place` is a permit of `all`.
    pub(super) fn new(
        place: OwnedSemaphorePermit,
        all: &Arc<Semaphore>,
        more: &Arc<Semaphore>,
        threads: usize,
    ) -> Slot {
        Slot(Arc::new(Places {
            _request: place,
            search: OnceLock::new(),
            turns: Arc::new(Semaphore::new(threads)),
            own: Arc::new(Semaphore::new(1)),
            more: Arc::clone(more),
            all: Arc::clone(all),
        }))
    }

    /// Adds the request's place in the limit on concurrent searches.
    pub(super) fn searches(&self, place: OwnedSemaphorePermit) {
        let _ = self.0.search.set(place);
    }

    /// Waits for a place for one more thread.
    async fn thread(&self) -> Result<Thread, Error> {
        let wait = async |places: &Arc<Semaphore>| {
            let closed = |e| Error::internal("no thread for the PDP").with_source(e);
            Arc::clone(places).acquire_owned().await.map_err(closed)
        };
        let places = &*self.0;
        let _turn = wait(&places.turns).await?;
        let own = pin!(async { Ok((wait(&places.own).await?, None)) });
        let other = pin!(async {
            let more = wait(&places.more).await?;
            Ok((wait(&places.all).await?, Some(more)))
        });
        // `select` polls its first argument first, so the request's own place is preferred.
        let place: Result<_, Error> = select(own, other).await.factor_first().0;
        let (_place, _more) = place?;
        Ok(Thread {
            _turn,
            _place,
            _more,
        })
    }
}

impl<C> Call<C> {
    /// Creates a call without a request ID, for the tests of your [`Pdp`].
    pub fn new(caller: C, deadline: Instant) -> Call<C> {
        Call {
            caller: Arc::new(caller),
            deadline,
            request_id: None,
            slot: None,
        }
    }

    pub(super) fn of_request(
        caller: Arc<C>,
        deadline: Instant,
        request_id: Option<HeaderValue>,
        slot: Slot,
    ) -> Call<C> {
        Call {
            caller,
            deadline,
            request_id,
            slot: Some(slot),
        }
    }

    /// Returns the caller that [`Pdp::authenticate`] returned.
    pub fn caller(&self) -> &C {
        &self.caller
    }

    /// Returns the time at which the service stops waiting. The service ignores a later result.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Returns the `X-Request-ID` of the request, if there is one and it is visible ASCII. The PEP
    /// can choose any value.
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_ref().and_then(|id| id.to_str().ok())
    }
}

impl<C> fmt::Debug for Call<C> {
    /// Doesn't show the caller, which can contain a credential.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Call")
            .field("deadline", &self.deadline)
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

impl<C> Clone for Call<C> {
    fn clone(&self) -> Call<C> {
        Call {
            caller: Arc::clone(&self.caller),
            deadline: self.deadline,
            request_id: self.request_id.clone(),
            slot: self.slot.clone(),
        }
    }
}

/// The results of a search.
#[derive(Debug, Clone, PartialEq)]
pub struct Found<T> {
    pub(super) results: Vec<T>,
    pub(super) next: Next,
    pub(super) total: Option<u64>,
    pub(super) context: Option<Context>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Next {
    /// `results` contains everything, and the service divides it into pages.
    Everything,
    /// `results` is one page, and the PDP has its own cursors. The value is the cursor of the next
    /// page.
    Page(Option<String>),
}

impl<T> Found<T> {
    /// Returns results that contain every entity that the request permits, in any order.
    ///
    /// The service sorts them by ID or name, removes duplicates, and returns the page that the PEP
    /// requested. It calls the PDP again for each page.
    pub fn all(results: impl IntoIterator<Item = T>) -> Found<T> {
        Found {
            results: results.into_iter().collect(),
            next: Next::Everything,
            total: None,
            context: None,
        }
    }

    /// Returns one page of a PDP that has its own paging: at most `page.limit` results, and the
    /// cursor of the next page, or `None` for the last page. An empty cursor counts as `None`,
    /// because an empty token marks the last page in AuthZEN ([section 8.2.2]).
    ///
    /// The PEP receives the cursor inside its token, and can decode it but not change it. The PDP
    /// receives the cursor in `page.token` of the next request.
    ///
    /// [section 8.2.2]: https://openid.net/specs/authorization-api-1_0.html#section-8.2.2
    pub fn page(results: impl IntoIterator<Item = T>, next: Option<String>) -> Found<T> {
        Found {
            results: results.into_iter().collect(),
            next: Next::Page(next.filter(|cursor| !cursor.is_empty())),
            total: None,
            context: None,
        }
    }

    /// Sets `page.total` for a [`page`](Self::page). For [`all`](Self::all), the service counts the
    /// results itself.
    #[must_use]
    pub fn with_total(mut self, total: u64) -> Found<T> {
        self.total = Some(total);
        self
    }

    /// Sets the `context` of the response.
    #[must_use]
    pub fn with_context(mut self, context: Context) -> Found<T> {
        self.context = Some(context);
        self
    }
}

const EVALUATION_ONLY: &[Api] = &[Api::Evaluation, Api::Evaluations];

/// A policy decision point.
///
/// Implement the methods with `async fn`. If your engine blocks, implement [`BlockingPdp`] instead.
/// An engine that only computes and takes well under a millisecond can run in an `async fn`.
///
/// The service runs [`authenticate`](Self::authenticate), [`evaluate`](Self::evaluate), and the
/// searches in their own tasks. [`validate`](Self::validate) runs in the task of its evaluation, or
/// for a batch in one task for all evaluations. A panic in these tasks, or a result after the
/// [deadline](Call::deadline), becomes an [`Error`], never a permit.
///
/// ```
/// use authzen_rust::server::{Call, Error, Pdp};
/// use authzen_rust::{Decision, EvaluationRequest, http};
///
/// struct Owners;
///
/// impl Pdp for Owners {
///     type Caller = String;
///
///     async fn authenticate(&self, request: &http::request::Parts) -> Result<String, Error> {
///         match request.headers.get("x-api-key").map(|key| key.as_bytes()) {
///             // Compare a hash of the key in a real PDP.
///             Some(b"example-key") => Ok("todo-app".to_string()),
///             _ => Err(Error::unauthorized()),
///         }
///     }
///
///     async fn evaluate(&self, _: &Call<String>, request: &EvaluationRequest) -> Result<Decision, Error> {
///         let owner = request.resource.properties.get("owner").and_then(|owner| owner.as_str());
///         let permitted = owner == Some(&request.subject.id);
///         Ok(Decision::from(permitted))
///     }
/// }
/// ```
pub trait Pdp: Send + Sync + 'static {
    /// The sender of a request, for example a client ID. A PDP that anyone can call uses `()`.
    ///
    /// A page token works only for the caller that it was issued to. The service compares callers
    /// by their `Hash`, so leave out values that change between the requests of one caller, such as
    /// the expiry of a token.
    type Caller: Hash + Send + Sync + 'static;

    /// Authenticates the PEP before the body is read. Return [`Error::unauthorized`] for a request
    /// without valid credentials.
    ///
    /// The credentials can be in the headers or in the extensions, where your HTTP server can put a
    /// client certificate.
    fn authenticate(
        &self,
        request: &Parts,
    ) -> impl Future<Output = Result<Self::Caller, Error>> + Send;

    /// Returns the APIs that this PDP supports. The other APIs return 404 and aren't in the
    /// metadata. The Access Evaluation API is always supported.
    ///
    /// Default: [`Api::Evaluation`] and [`Api::Evaluations`].
    fn apis(&self) -> &[Api] {
        EVALUATION_ONLY
    }

    /// Checks a request before it is evaluated, for example for the properties that your policies
    /// need. An error becomes the response to the whole request, even if it is about one evaluation
    /// of a batch.
    ///
    /// Default: accepts every request. This method must not block.
    fn validate(
        &self,
        call: &Call<Self::Caller>,
        request: &EvaluationRequest,
    ) -> Result<(), Error> {
        let _ = (call, request);
        Ok(())
    }

    /// Decides one request. For a batch, the service calls this method once for each evaluation,
    /// until the semantic ends the batch. With `execute_all`, up to
    /// [`concurrent_evaluations`](super::Limits::concurrent_evaluations) calls run at the same
    /// time. An evaluation that isn't valid, or for which no time is left, is denied without a
    /// call.
    ///
    /// For a single request, an error becomes the response. In a batch, an error becomes a denial
    /// with `context.error` ([section 7.2.1]).
    ///
    /// [section 7.2.1]: https://openid.net/specs/authorization-api-1_0.html#section-7.2.1
    fn evaluate(
        &self,
        call: &Call<Self::Caller>,
        request: &EvaluationRequest,
    ) -> impl Future<Output = Result<Decision, Error>> + Send;

    /// Finds the subjects of a type that can perform the action on the resource. If you can't find
    /// all of them, return an error instead of incomplete results.
    ///
    /// `page.limit` is the maximum number of results that the service returns on this page.
    fn search_subjects(
        &self,
        call: &Call<Self::Caller>,
        request: &SubjectSearchRequest,
    ) -> impl Future<Output = Result<Found<Subject>, Error>> + Send {
        let _ = (call, request);
        async { Err(no_search()) }
    }

    /// Finds the resources of a type on which the subject can perform the
    /// action. See [`search_subjects`](Self::search_subjects).
    fn search_resources(
        &self,
        call: &Call<Self::Caller>,
        request: &ResourceSearchRequest,
    ) -> impl Future<Output = Result<Found<Resource>, Error>> + Send {
        let _ = (call, request);
        async { Err(no_search()) }
    }

    /// Finds the actions that the subject can perform on the resource. See
    /// [`search_subjects`](Self::search_subjects).
    fn search_actions(
        &self,
        call: &Call<Self::Caller>,
        request: &ActionSearchRequest,
    ) -> impl Future<Output = Result<Found<Action>, Error>> + Send {
        let _ = (call, request);
        async { Err(no_search()) }
    }
}

fn no_search() -> Error {
    Error::not_implemented("this PDP can't answer this search")
}

/// A policy decision point whose methods block, for example on a database.
/// Wrap it in [`Blocking`] to serve it.
///
/// The methods are the same as in [`Pdp`]. All except `apis` and `validate`, which must not block,
/// run on tokio's threads for blocking work. A thread can't be stopped: a method that runs past its
/// [deadline](Call::deadline) keeps its thread until it returns. So set timeouts for everything
/// that a method waits for.
///
/// Each thread keeps a place in [`max_concurrent_requests`](super::Limits::max_concurrent_requests)
/// until its method returns, so there are never more threads than that limit. A batch has at most
/// [`concurrent_evaluations`](super::Limits::concurrent_evaluations) threads. If all of them run
/// past their deadlines, the other evaluations of the batch wait for a thread, and are denied when
/// their own deadlines pass.
///
/// ```
/// use authzen_rust::server::{Blocking, BlockingPdp, Call, Error, PdpService};
/// use authzen_rust::{Decision, EvaluationRequest, http};
///
/// struct ReadOnly;
///
/// impl BlockingPdp for ReadOnly {
///     type Caller = ();
///
///     fn authenticate(&self, _: &http::request::Parts) -> Result<(), Error> {
///         Ok(())
///     }
///
///     fn evaluate(&self, _: &Call<()>, request: &EvaluationRequest) -> Result<Decision, Error> {
///         Ok(Decision::from(request.action.name == "read"))
///     }
/// }
///
/// let service = PdpService::builder(Blocking::new(ReadOnly)).build().unwrap();
/// ```
pub trait BlockingPdp: Send + Sync + 'static {
    /// See [`Pdp::Caller`].
    type Caller: Hash + Send + Sync + 'static;

    /// See [`Pdp::authenticate`].
    fn authenticate(&self, request: &Parts) -> Result<Self::Caller, Error>;

    /// See [`Pdp::apis`].
    fn apis(&self) -> &[Api] {
        EVALUATION_ONLY
    }

    /// See [`Pdp::validate`]. Unlike the other methods, it must not block.
    fn validate(
        &self,
        call: &Call<Self::Caller>,
        request: &EvaluationRequest,
    ) -> Result<(), Error> {
        let _ = (call, request);
        Ok(())
    }

    /// See [`Pdp::evaluate`].
    fn evaluate(
        &self,
        call: &Call<Self::Caller>,
        request: &EvaluationRequest,
    ) -> Result<Decision, Error>;

    /// See [`Pdp::search_subjects`].
    fn search_subjects(
        &self,
        call: &Call<Self::Caller>,
        request: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        let _ = (call, request);
        Err(no_search())
    }

    /// See [`Pdp::search_resources`].
    fn search_resources(
        &self,
        call: &Call<Self::Caller>,
        request: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        let _ = (call, request);
        Err(no_search())
    }

    /// See [`Pdp::search_actions`].
    fn search_actions(
        &self,
        call: &Call<Self::Caller>,
        request: &ActionSearchRequest,
    ) -> Result<Found<Action>, Error> {
        let _ = (call, request);
        Err(no_search())
    }
}

/// Adapts a [`BlockingPdp`] to the [`Pdp`] trait.
#[derive(Debug)]
pub struct Blocking<P>(Arc<P>);

impl<P: BlockingPdp> Blocking<P> {
    /// Wraps a PDP.
    pub fn new(pdp: P) -> Blocking<P> {
        Blocking(Arc::new(pdp))
    }

    async fn run<R, T>(
        &self,
        call: &Call<P::Caller>,
        request: &R,
        work: impl FnOnce(&P, &Call<P::Caller>, &R) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, Error>
    where
        R: Clone + Send + 'static,
        T: Send + 'static,
    {
        let (pdp, call, request) = (Arc::clone(&self.0), call.clone(), request.clone());
        let slot = call.slot.clone();
        off_thread(slot.as_ref(), move || {
            // Checks the deadline again, because the work may have waited too long for a thread.
            if Instant::now() >= call.deadline {
                return Err(Error::internal("the PDP had no time for this request"));
            }
            work(&pdp, &call, &request)
        })
        .await
    }
}

/// Runs `work` on a blocking thread, which keeps its place in `slot` until `work` returns.
async fn off_thread<T: Send + 'static>(
    slot: Option<&Slot>,
    work: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let place = match slot {
        Some(slot) => Some(slot.thread().await?),
        None => None,
    };
    let work = move || {
        let _place = place;
        work()
    };
    // `spawn_blocking` returns an error if `work` panics or the runtime shuts down.
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(Error::internal("the PDP failed").with_source(e)))
}

impl<P: BlockingPdp> Pdp for Blocking<P> {
    type Caller = P::Caller;

    async fn authenticate(&self, request: &Parts) -> Result<P::Caller, Error> {
        // The clone of `request` includes the extension with its `Slot`, so the request keeps its
        // place while the thread runs.
        let (pdp, request) = (Arc::clone(&self.0), request.clone());
        let slot = request.extensions.get::<Slot>().cloned();
        off_thread(slot.as_ref(), move || pdp.authenticate(&request)).await
    }

    fn apis(&self) -> &[Api] {
        self.0.apis()
    }

    fn validate(&self, call: &Call<P::Caller>, request: &EvaluationRequest) -> Result<(), Error> {
        self.0.validate(call, request)
    }

    async fn evaluate(
        &self,
        call: &Call<P::Caller>,
        request: &EvaluationRequest,
    ) -> Result<Decision, Error> {
        self.run(call, request, P::evaluate).await
    }

    async fn search_subjects(
        &self,
        call: &Call<P::Caller>,
        request: &SubjectSearchRequest,
    ) -> Result<Found<Subject>, Error> {
        self.run(call, request, P::search_subjects).await
    }

    async fn search_resources(
        &self,
        call: &Call<P::Caller>,
        request: &ResourceSearchRequest,
    ) -> Result<Found<Resource>, Error> {
        self.run(call, request, P::search_resources).await
    }

    async fn search_actions(
        &self,
        call: &Call<P::Caller>,
        request: &ActionSearchRequest,
    ) -> Result<Found<Action>, Error> {
        self.run(call, request, P::search_actions).await
    }
}
