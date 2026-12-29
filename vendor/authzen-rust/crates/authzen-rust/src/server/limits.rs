//! What one request may cost.

use std::time::Duration;

/// The limits of a [`PdpService`](super::PdpService).
///
/// ```
/// use authzen_rust::server::Limits;
///
/// let mut limits = Limits::default();
/// limits.max_evaluations = 1_000;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// The largest body, in bytes. A larger one is 413. Default: 262,144
    /// (256 KiB).
    pub max_body_bytes: usize,
    /// The deepest nesting of arrays and objects in a body, at most
    /// [`json::DEEPEST`](crate::json::DEEPEST). Deeper is 400. Default: 64.
    pub max_depth: usize,
    /// The most JSON values in a body: objects, arrays, strings, numbers,
    /// booleans, and `null`, at every level. More is 400. Default: 10,000.
    ///
    /// It limits the memory of a parsed body, which can be more than 600
    /// bytes for each value.
    pub max_values: usize,
    /// The most evaluations in one Access Evaluations request. More is 400.
    /// Default: 100.
    pub max_evaluations: usize,
    /// How many evaluations of a request with `execute_all` run at the same
    /// time. Default: 1.
    ///
    /// With [`Blocking`](super::Blocking), each of them after the first takes a
    /// place of `max_concurrent_requests`. All batches together can take half
    /// of those places in this way.
    pub concurrent_evaluations: usize,
    /// The number of results on a page when the request has no `page.limit`.
    /// Default: 100.
    pub page_size: usize,
    /// The largest page, whatever `page.limit` is. Default: 1,000.
    pub max_page_size: usize,
    /// How long [`Pdp::authenticate`](super::Pdp::authenticate) may take. Past
    /// it is 500. Default: 5 seconds.
    pub authentication_timeout: Duration,
    /// How long the body may take to arrive. Past it is 408. Default: 5
    /// seconds.
    pub body_timeout: Duration,
    /// How long one evaluation may take. Past it is 500 for a single
    /// evaluation, and a denial for an evaluation of a batch. Default: 5
    /// seconds.
    pub evaluation_timeout: Duration,
    /// How long all evaluations of a request may take together. The ones that
    /// aren't decided by then are denials. If
    /// [`Pdp::validate`](super::Pdp::validate) isn't done with every evaluation
    /// by then, nothing is decided, and the whole request is 500. Default: 10
    /// seconds.
    pub evaluations_timeout: Duration,
    /// How long one search may take. Past it is 500. Default: 5 seconds.
    pub search_timeout: Duration,
    /// How long the PEP may take to receive the response, from the time that it
    /// is ready. Past it the connection or the HTTP/2 stream fails. Default: 30
    /// seconds, which is enough for 1 MB at 35 kB a second.
    ///
    /// Until then a response that isn't sent keeps its request's places.
    pub response_timeout: Duration,
    /// The most requests at the same time, until their responses are sent,
    /// without those for metadata. More is 503. Default: 256.
    pub max_concurrent_requests: usize,
    /// The most searches at the same time, until their responses are sent. More
    /// is 503. Default: 8.
    pub max_concurrent_searches: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_body_bytes: 256 * 1024,
            max_depth: crate::json::DEFAULT_MAX_DEPTH,
            max_values: 10_000,
            max_evaluations: 100,
            concurrent_evaluations: 1,
            page_size: 100,
            max_page_size: 1_000,
            authentication_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            evaluation_timeout: Duration::from_secs(5),
            evaluations_timeout: Duration::from_secs(10),
            search_timeout: Duration::from_secs(5),
            response_timeout: Duration::from_secs(30),
            max_concurrent_requests: 256,
            max_concurrent_searches: 8,
        }
    }
}
