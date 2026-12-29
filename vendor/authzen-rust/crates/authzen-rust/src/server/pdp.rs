//! What a PDP implements.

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
/// [`max_concurrent_searches`](super::Limits::max_concurrent_searches) until
/// every clone is dropped. If you start work that outlives the call, such as a
/// thread, move a clone into it.
pub struct Call<C> {
    caller: Arc<C>,
    deadline: Instant,
    request_id: Option<HeaderValue>,
    slot: Option<Slot>,
}

/// The places that a request holds under the limits on concurrent requests.
/// They are free again when every clone is gone: those of the calls, and that
/// of the response.
#[derive(Clone)]
pub(super) struct Slot(Arc<Places>);

struct Places {
    _request: OwnedSemaphorePermit,
    search: OnceLock<OwnedSemaphorePermit>,
    // The threads of a request to a `Blocking` PDP. Each has a place under
    // `max_concurrent_requests` until its method returns, also after the
    // deadline.
    /// One for each evaluation that may run at the same time.
    turns: Arc<Semaphore>,
    /// The place of the request itself, for its first thread.
    own: Arc<Semaphore>,
    /// The part of all places that is for the other threads of all requests.
    /// They wait in line for a place, and a new request doesn't: without this,
    /// they would get every place.
    more: Arc<Semaphore>,
    /// The places of all requests.
    all: Arc<Semaphore>,
}

/// The places of one thread.
struct Thread {
    _turn: OwnedSemaphorePermit,
    _place: OwnedSemaphorePermit,
    _more: Option<OwnedSemaphorePermit>,
}

impl Slot {
    /// `place` is one of `all`.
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

    /// Adds the place of the one search of a request.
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
        // `select` asks for the first one first.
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
    /// A call for the tests of your [`Pdp`], without a request ID.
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

    /// The caller that [`Pdp::authenticate`] returned.
    pub fn caller(&self) -> &C {
        &self.caller
    }

    /// When the service gives up. A later answer isn't used.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// The `X-Request-ID` of the request, if it has one that is visible ASCII.
    /// The PEP chooses it freely.
    pub fn request_id(&self) -> Option<&str> {
        self.request_id.as_ref().and_then(|id| id.to_str().ok())
    }
}

impl<C> fmt::Debug for Call<C> {
    /// Shows no caller, which can have a credential.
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

/// What a search found.
#[derive(Debug, Clone, PartialEq)]
pub struct Found<T> {
    pub(super) results: Vec<T>,
    pub(super) next: Next,
    pub(super) total: Option<u64>,
    pub(super) context: Option<Context>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Next {
    /// `results` is everything: the service cuts it into pages.
    Everything,
    /// `results` is one page of the PDP's own.
    Page(Option<String>),
}

impl<T> Found<T> {
    /// Every entity that the request permits, in any order.
    ///
    /// The service sorts them by ID or name, removes duplicates, and returns
    /// the page that the PEP asked for. It calls the PDP again for each page.
    pub fn all(results: impl IntoIterator<Item = T>) -> Found<T> {
        Found {
            results: results.into_iter().collect(),
            next: Next::Everything,
            total: None,
            context: None,
        }
    }

    /// One page of a PDP that has pages of its own: at most `page.limit`
    /// results, and the cursor of the next page, or `None` on the last one. An
    /// empty cursor counts as `None`: in the responses of AuthZEN it is the end
    /// ([section 8.2.2]).
    ///
    /// The PEP gets the cursor inside its token, and can decode it there but
    /// not change it. The PDP finds it in `page.token` of the next request.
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

    /// Sets `page.total` for a [`page`](Self::page). With [`all`](Self::all)
    /// the service counts the results itself.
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
/// Implement the methods with `async fn`. If your engine blocks, implement
/// [`BlockingPdp`] instead. An engine that only computes, and that is done in
/// well under a millisecond, can do it in an `async fn`.
///
/// The service runs each method in a task of its own. A panic or an answer
/// after the [deadline](Call::deadline) becomes an [`Error`], never a permit.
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
    /// Who a request comes from, for example a client ID. A PDP that anyone
    /// can call uses `()`.
    ///
    /// A page token works only for the caller that it was issued to. Callers
    /// are compared by their `Hash`, so leave out what changes between the
    /// requests of one caller, such as the expiry of a token.
    type Caller: Hash + Send + Sync + 'static;

    /// Authenticates the PEP, before the body is read. Return
    /// [`Error::unauthorized`] for a request without valid credentials.
    ///
    /// The credentials can be in the headers, or in the extensions, where the
    /// server that you run can put a client certificate.
    fn authenticate(
        &self,
        request: &Parts,
    ) -> impl Future<Output = Result<Self::Caller, Error>> + Send;

    /// The APIs that this PDP has. The others are 404 and aren't in the
    /// metadata. The Access Evaluation API is always there.
    ///
    /// Default: [`Api::Evaluation`] and [`Api::Evaluations`].
    fn apis(&self) -> &[Api] {
        EVALUATION_ONLY
    }

    /// Checks a request before it is evaluated, for example the properties
    /// that your policies need. An error is the answer to the whole request,
    /// even if it comes from one evaluation of a batch.
    ///
    /// Default: accepts every request. It must not block.
    fn validate(
        &self,
        call: &Call<Self::Caller>,
        request: &EvaluationRequest,
    ) -> Result<(), Error> {
        let _ = (call, request);
        Ok(())
    }

    /// Decides one request. The service calls it once for each evaluation of
    /// a batch, in order, until the semantic ends the batch.
    ///
    /// An error is the answer to a single request, and a denial with
    /// `context.error` in a batch ([section 7.2.1]).
    ///
    /// [section 7.2.1]: https://openid.net/specs/authorization-api-1_0.html#section-7.2.1
    fn evaluate(
        &self,
        call: &Call<Self::Caller>,
        request: &EvaluationRequest,
    ) -> impl Future<Output = Result<Decision, Error>> + Send;

    /// Finds the subjects of a type that can perform the action on the
    /// resource. Return an error rather than a part of them.
    ///
    /// `page.limit` is the size of the page that the service will return.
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
/// The methods are those of [`Pdp`], and run on tokio's threads for blocking
/// work. A thread can't be stopped: a method that runs past its
/// [deadline](Call::deadline) keeps its thread until it returns. Set timeouts
/// on what it waits for.
///
/// Each thread has a place under
/// [`max_concurrent_requests`](super::Limits::max_concurrent_requests) until
/// its method returns, so there are never more threads than that. A batch has
/// at most [`concurrent_evaluations`](super::Limits::concurrent_evaluations)
/// threads. If all of them are past their deadline, its other evaluations wait
/// for one, and are denials when their own deadline passes.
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

/// Makes a [`Pdp`] of a [`BlockingPdp`].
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
            // The work may have waited for a thread for too long.
            if Instant::now() >= call.deadline {
                return Err(Error::internal("the PDP had no time for this request"));
            }
            work(&pdp, &call, &request)
        })
        .await
    }
}

/// Runs `work` on a thread that has a place of `slot` until it returns.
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
    // An error of `spawn_blocking` is a panic, or the end of the runtime.
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(Error::internal("the PDP failed").with_source(e)))
}

impl<P: BlockingPdp> Pdp for Blocking<P> {
    type Caller = P::Caller;

    async fn authenticate(&self, request: &Parts) -> Result<P::Caller, Error> {
        // The clone of `request` has the extension that holds its `Slot`.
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
