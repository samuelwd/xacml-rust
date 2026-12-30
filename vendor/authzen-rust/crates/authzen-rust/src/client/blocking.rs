//! A client for programs without an async runtime.
//!
//! ```no_run
//! use authzen_rust::client::{Client, blocking};
//! use authzen_rust::{Action, EvaluationRequest, Resource, Subject};
//!
//! # fn main() -> Result<(), authzen_rust::client::Error> {
//! let client = blocking::Client::build(Client::builder("https://pdp.example.com"))?;
//! let request = EvaluationRequest::new(
//!     Subject::new("user", "alice@example.com"),
//!     Action::new("can_read"),
//!     Resource::new("document", "123"),
//! );
//! let permitted = client.is_unconditional_permit(&request);
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::process;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use super::{ClientBuilder, Error, ErrorKind};
use crate::{
    Decision, EvaluationRequest, EvaluationsRequest, EvaluationsResponse, SearchRequest,
    SearchResponse,
};

/// A [`Client`](super::Client) whose methods wait for the response.
///
/// The client has its own thread, which it shares with its clones and their [`Pages`]. The
/// thread ends after the last of them is dropped. It sends the requests, and runs the function of
/// [`bearer_token_with`](ClientBuilder::bearer_token_with). While that function blocks,
/// every call waits, but at most one second longer than its
/// [timeout](ClientBuilder::timeout). To avoid this, use an async function or
/// [`spawn_blocking`](tokio::task::spawn_blocking).
///
/// After a `fork`, the new process doesn't have this thread, and each call returns an
/// [`ErrorKind::Request`]. Build the client after the fork.
///
/// The methods work on every thread except the client's own, where they return an
/// [`ErrorKind::Request`]. You can also call them in a [`BlockingPdp`](crate::server::BlockingPdp)
/// and in `spawn_blocking`. On a thread that runs async tasks, a call blocks the thread and its
/// other tasks until the response arrives or the [timeout](ClientBuilder::timeout) ends. If the PDP
/// needs the same thread to respond, the call always times out. Use the async client in async code.
#[derive(Clone)]
pub struct Client {
    inner: super::Client,
    worker: Arc<Worker>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

type Job = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The thread that does the work of a client. Its runtime also runs between calls.
/// Otherwise, the client wouldn't notice that the PDP closed a pooled connection, and
/// the next request would fail on that connection.
struct Worker {
    /// The queue of jobs. The thread ends when this sender is dropped.
    jobs: UnboundedSender<Job>,
    thread: ThreadId,
    /// The process that has the thread. A fork of the process doesn't have the thread.
    process: u32,
    /// The maximum time that a call waits for the thread.
    patience: Duration,
}

/// How much longer than the timeout a call waits. The thread enforces the timeout
/// itself, unless a function for bearer tokens blocks it.
const MARGIN: Duration = Duration::from_secs(1);

impl fmt::Debug for Worker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Worker").finish_non_exhaustive()
    }
}

impl Worker {
    /// Starts a thread for calls that take up to `timeout`.
    fn start(timeout: Duration) -> Result<Worker, Error> {
        let failed = |e| Error::configuration("no thread could be started").with_source(e);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(failed)?;
        let (jobs, mut queue) = unbounded_channel::<Job>();
        let work = async move {
            while let Some(job) = queue.recv().await {
                // Each job is a separate task, so that a panic ends only that call.
                tokio::spawn(job);
            }
        };
        let thread = thread::Builder::new()
            .name("authzen-client".to_string())
            .spawn(move || runtime.block_on(work))
            .map_err(failed)?;
        Ok(Worker {
            jobs,
            thread: thread.thread().id(),
            process: process::id(),
            patience: timeout.saturating_add(MARGIN),
        })
    }

    /// Runs `work` on the thread, and waits for its result.
    fn run<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, Error> {
        self.run_for(self.patience, work)
    }

    /// Like [`run`](Self::run), but waits at most `time`.
    fn run_for<T: Send + 'static>(
        &self,
        time: Duration,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Result<T, Error> {
        let refused = |why: &str| Err(Error::new(ErrorKind::Request(why.into())));
        if thread::current().id() == self.thread {
            return refused(
                "the function for bearer tokens can't call the client that it belongs to",
            );
        }
        if process::id() != self.process {
            return refused("this process is a fork of the one that built the client");
        }
        let (reply, result) = mpsc::sync_channel(1);
        let waits = Arc::new(());
        let caller = Arc::downgrade(&waits);
        let job = async move {
            // Skips the job if the caller has already stopped waiting.
            if caller.strong_count() > 0 {
                let _ = reply.send(work.await);
            }
        };
        // If the thread has ended, the job is dropped, and `reply` with it. The call
        // then returns an error below.
        let _ = self.jobs.send(Box::pin(job));
        let result = result.recv_timeout(time.min(self.patience));
        drop(waits);
        result.map_err(|error| match error {
            RecvTimeoutError::Timeout => Error::new(ErrorKind::Timeout),
            RecvTimeoutError::Disconnected => {
                Error::new(ErrorKind::Transport).with_source("the call panicked")
            }
        })
    }
}

impl Client {
    /// See [`ClientBuilder::build`].
    pub fn build(builder: ClientBuilder) -> Result<Client, Error> {
        let timeout = builder.timeout;
        Ok(Client {
            inner: builder.build()?,
            worker: Arc::new(Worker::start(timeout)?),
        })
    }

    /// See [`ClientBuilder::discover`].
    pub fn discover(builder: ClientBuilder) -> Result<Client, Error> {
        let worker = Worker::start(builder.timeout)?;
        let inner = worker.run(builder.discover())??;
        Ok(Client {
            inner,
            worker: Arc::new(worker),
        })
    }

    /// Returns the async client that this client uses, for its identifier and metadata.
    /// Don't send requests with the async client. The two clients share their
    /// connections, and a connection that another runtime opened stops working when
    /// that runtime ends.
    pub fn as_async(&self) -> &super::Client {
        &self.inner
    }

    /// See [`Client::with_request_id`](super::Client::with_request_id).
    pub fn with_request_id(&self, id: &str) -> Result<Client, Error> {
        Ok(Client {
            inner: self.inner.with_request_id(id)?,
            worker: Arc::clone(&self.worker),
        })
    }

    /// See [`Client::evaluate`](super::Client::evaluate).
    pub fn evaluate(&self, request: &EvaluationRequest) -> Result<Decision, Error> {
        let (client, request) = (self.inner.clone(), request.clone());
        self.worker
            .run(async move { client.evaluate(&request).await })?
    }

    /// See [`Client::is_unconditional_permit`](super::Client::is_unconditional_permit).
    #[must_use]
    pub fn is_unconditional_permit(&self, request: &EvaluationRequest) -> bool {
        self.evaluate(request)
            .is_ok_and(|decision| decision.is_unconditional_permit())
    }

    /// See [`Client::evaluate_all`](super::Client::evaluate_all).
    pub fn evaluate_all(&self, request: &EvaluationsRequest) -> Result<EvaluationsResponse, Error> {
        let (client, request) = (self.inner.clone(), request.clone());
        self.worker
            .run(async move { client.evaluate_all(&request).await })?
    }

    /// See [`Client::search`](super::Client::search).
    pub fn search<R: SearchRequest>(&self, request: &R) -> Result<SearchResponse<R::Item>, Error> {
        let (client, request) = (self.inner.clone(), request.clone());
        self.worker
            .run(async move { client.search(&request).await })?
    }

    /// See [`Client::search_pages`](super::Client::search_pages).
    pub fn search_pages<R: SearchRequest>(&self, request: R) -> Pages<R> {
        Pages {
            inner: self.inner.search_pages(request),
            worker: Arc::clone(&self.worker),
        }
    }
}

/// The pages of a search. [`Client::search_pages`] returns one.
#[derive(Debug)]
pub struct Pages<R: SearchRequest> {
    inner: super::Pages<R>,
    worker: Arc<Worker>,
}

impl<R: SearchRequest> Pages<R> {
    /// See [`Pages::with_max_pages`](super::Pages::with_max_pages).
    #[must_use]
    pub fn with_max_pages(mut self, max: usize) -> Pages<R> {
        self.inner = self.inner.with_max_pages(max);
        self
    }

    /// See [`Pages::with_max_time`](super::Pages::with_max_time).
    #[must_use]
    pub fn with_max_time(mut self, max: Duration) -> Pages<R> {
        self.inner = self.inner.with_max_time(max);
        self
    }

    /// See [`Pages::next`](super::Pages::next).
    #[expect(
        clippy::should_implement_trait,
        reason = "an iterator of results would go on after an error"
    )]
    pub fn next(&mut self) -> Result<Option<SearchResponse<R::Item>>, Error> {
        self.next_within(Duration::MAX)
    }

    fn next_within(&mut self, time: Duration) -> Result<Option<SearchResponse<R::Item>>, Error> {
        if !self.inner.more()? {
            return Ok(None);
        }
        // The state of the pages stays in `self`, so that a call that panics or times
        // out can't change it.
        let (client, request) = self.inner.call();
        let page = self
            .worker
            .run_for(time, async move { client.search(&request).await })??;
        self.inner.turn(page).map(Some)
    }

    /// See [`Pages::collect`](super::Pages::collect).
    pub fn collect(mut self, max: usize) -> Result<Vec<R::Item>, Error> {
        let (begun, time) = (Instant::now(), self.inner.time);
        let left = || time.saturating_sub(begun.elapsed());
        let mut results = Vec::new();
        while let Some(page) = self.next_within(left())? {
            results.extend(page.results);
            if results.len() > max {
                return Err(Error::new(ErrorKind::TooManyResults));
            }
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A forked process has a copy of the client, but not its thread.
    #[test]
    fn another_process_gets_an_error() {
        let mut worker = Worker::start(Duration::from_secs(60)).unwrap();
        worker.process = worker.process.wrapping_add(1);
        let error = worker.run(async {}).unwrap_err();
        assert!(matches!(error.kind(), ErrorKind::Request(why) if why.contains("fork")));
    }
}
