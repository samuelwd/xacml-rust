//! The limits on the resources that requests can use.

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
    /// The maximum size of a body, in bytes. A larger body results in 413.
    /// Default: 262,144 (256 KiB).
    pub max_body_bytes: usize,
    /// The maximum nesting depth of arrays and objects in a body, at most
    /// [`json::DEEPEST`](crate::json::DEEPEST). Deeper nesting results in 400.
    /// Default: 64.
    pub max_depth: usize,
    /// The maximum number of JSON values in a body: objects, arrays, strings,
    /// numbers, booleans, and `null`, at every level. More values result in
    /// 400. Default: 10,000.
    ///
    /// This limits the memory of a parsed body, which can be more than 600
    /// bytes for each value.
    pub max_values: usize,
    /// The maximum number of evaluations in one Access Evaluations request.
    /// More evaluations result in 400. Default: 100.
    pub max_evaluations: usize,
    /// The number of evaluations that run at the same time in a request with
    /// `execute_all`. Default: 1.
    ///
    /// With [`Blocking`](super::Blocking), each concurrent evaluation after the
    /// first takes a place of `max_concurrent_requests`. All batches together
    /// can take up to half of those places in this way.
    pub concurrent_evaluations: usize,
    /// The maximum number of results on a page if the request has no
    /// `page.limit`. `max_page_size` applies too. Default: 100.
    pub page_size: usize,
    /// The maximum size of a page, whatever `page.limit` is. Default: 1,000.
    pub max_page_size: usize,
    /// The time limit for [`Pdp::authenticate`](super::Pdp::authenticate).
    /// Exceeding it results in 500. Default: 5 seconds.
    pub authentication_timeout: Duration,
    /// The time limit for receiving the body. Exceeding it results in 408.
    /// Default: 5 seconds.
    pub body_timeout: Duration,
    /// The time limit for one evaluation. Exceeding it results in 500 for a
    /// single evaluation, and in a denial for an evaluation of a batch.
    /// Default: 5 seconds.
    pub evaluation_timeout: Duration,
    /// The time limit for all evaluations of a request together. The
    /// evaluations that aren't decided by then are denied. If
    /// [`Pdp::validate`](super::Pdp::validate) hasn't checked every evaluation
    /// by then, nothing is decided, and the whole request results in 500.
    /// Default: 10 seconds.
    pub evaluations_timeout: Duration,
    /// The time limit for one search. Exceeding it results in 500. Default: 5
    /// seconds.
    pub search_timeout: Duration,
    /// The time limit for the PEP to receive the response, counted from when
    /// the response is ready. If the HTTP server hasn't taken the whole
    /// response by then, the connection or the HTTP/2 stream fails. Default: 30
    /// seconds, which is enough for 1 MB at 35 kB a second.
    ///
    /// Until the response is sent or this limit is exceeded, the request keeps
    /// its places in the limits below.
    pub response_timeout: Duration,
    /// The maximum number of concurrent requests. A request counts until its
    /// response is sent. Requests for metadata don't count. More requests
    /// result in 503. Default: 256.
    pub max_concurrent_requests: usize,
    /// The maximum number of concurrent searches. A search counts until its
    /// response is sent. More searches result in 503. Default: 8.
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
