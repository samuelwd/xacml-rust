//! The errors that a PDP can return.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::ParseError;

/// The kinds of [`Error`], each with an HTTP status.
///
/// The specification lists 400, 401, 403, and 500 ([section 10.1.2]). The other codes
/// are the HTTP status codes for conditions that the specification doesn't mention.
///
/// [section 10.1.2]: https://openid.net/specs/authorization-api-1_0.html#section-10.1.2
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// 400: the request isn't valid.
    BadRequest,
    /// 401: the PEP isn't authenticated.
    Unauthorized,
    /// 403: the PEP isn't allowed to use this API. This isn't a denial of the access
    /// request, which is a [`Decision`](crate::Decision).
    Forbidden,
    /// 404: there is no such path, or the PDP doesn't have this API.
    NotFound,
    /// 405: the path doesn't support this method.
    MethodNotAllowed,
    /// 408: the body didn't arrive in time.
    RequestTimeout,
    /// 413: the body is too large.
    ContentTooLarge,
    /// 415: the body isn't `application/json`.
    UnsupportedMediaType,
    /// 429: the PEP sends too many requests.
    TooManyRequests,
    /// 500: the PDP failed.
    Internal,
    /// 501: the PDP can't return complete results for this search.
    NotImplemented,
    /// 503: the PDP has reached its limit of concurrent requests or searches.
    Unavailable,
}

impl ErrorCode {
    /// Returns the HTTP status.
    pub fn status(self) -> u16 {
        match self {
            ErrorCode::BadRequest => 400,
            ErrorCode::Unauthorized => 401,
            ErrorCode::Forbidden => 403,
            ErrorCode::NotFound => 404,
            ErrorCode::MethodNotAllowed => 405,
            ErrorCode::RequestTimeout => 408,
            ErrorCode::ContentTooLarge => 413,
            ErrorCode::UnsupportedMediaType => 415,
            ErrorCode::TooManyRequests => 429,
            ErrorCode::Internal => 500,
            ErrorCode::NotImplemented => 501,
            ErrorCode::Unavailable => 503,
        }
    }

    /// Returns the `code` in the body of the response, for example `bad_request`.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::NotFound => "not_found",
            ErrorCode::MethodNotAllowed => "method_not_allowed",
            ErrorCode::RequestTimeout => "request_timeout",
            ErrorCode::ContentTooLarge => "content_too_large",
            ErrorCode::UnsupportedMediaType => "unsupported_media_type",
            ErrorCode::TooManyRequests => "too_many_requests",
            ErrorCode::Internal => "internal",
            ErrorCode::NotImplemented => "not_implemented",
            ErrorCode::Unavailable => "unavailable",
        }
    }
}

/// An error that ends a request, or one evaluation of a batch.
///
/// The PEP receives the code and the message, but not the
/// [source](std::error::Error::source), which is for your logs. Every error response has
/// its `Error` in the extensions of the [`http::Response`].
///
/// ```
/// use authzen_rust::server::{Error, ErrorCode};
///
/// let failure = std::io::Error::other("no connection to db-1.internal");
/// let error = Error::internal("the policy store isn't available").with_source(failure);
/// assert_eq!(error.code().status(), 500);
/// assert_eq!(error.to_string(), "the policy store isn't available");
/// ```
#[derive(Debug, Clone)]
pub struct Error {
    code: ErrorCode,
    message: String,
    retry_after: Option<Duration>,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
}

impl Error {
    /// Returns an error of any kind.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Error {
        Error {
            code,
            message: message.into(),
            retry_after: None,
            source: None,
        }
    }

    /// Returns an error with [`ErrorCode::BadRequest`]: this PDP doesn't accept the request.
    pub fn bad_request(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::BadRequest, message)
    }

    /// Returns an error with [`ErrorCode::Unauthorized`]: the credentials are missing or invalid.
    pub fn unauthorized() -> Error {
        Error::new(
            ErrorCode::Unauthorized,
            "the request has no valid credentials",
        )
    }

    /// Returns an error with [`ErrorCode::Forbidden`]: the PEP is authenticated, but isn't allowed
    /// to use this API.
    pub fn forbidden(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::Forbidden, message)
    }

    /// Returns an error with [`ErrorCode::Internal`]: the PDP can't decide. The PEP receives the
    /// message, so put details in the [source](Self::with_source).
    pub fn internal(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::Internal, message)
    }

    /// Returns an error with [`ErrorCode::NotImplemented`]: the PDP can't return complete results
    /// for this search.
    pub fn not_implemented(message: impl Into<String>) -> Error {
        Error::new(ErrorCode::NotImplemented, message)
    }

    /// Adds the cause of the error, which the PEP doesn't receive.
    #[must_use]
    pub fn with_source(
        mut self,
        source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
    ) -> Error {
        self.source = Some(Arc::from(source.into()));
        self
    }

    /// Sets the `Retry-After` header of the response, rounded up to seconds. For
    /// example, set the time until the PEP is below its rate limit again. By default,
    /// the header is 1 second for [`ErrorCode::TooManyRequests`] and
    /// [`ErrorCode::Unavailable`], and other errors have no header. A denial in a batch
    /// has no header.
    #[must_use]
    pub fn with_retry_after(mut self, wait: Duration) -> Error {
        self.retry_after = Some(wait);
        self
    }

    /// Returns the seconds for the `Retry-After` header, if they were set.
    pub(super) fn retry_after(&self) -> Option<u64> {
        let wait = self.retry_after?;
        let more = u64::from(wait.subsec_nanos() > 0);
        Some(wait.as_secs().saturating_add(more))
    }

    /// Returns the kind of error.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// Returns the message that the PEP receives.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Adds the location of the error before its message.
    pub(super) fn at(mut self, place: std::fmt::Arguments<'_>) -> Error {
        self.message = format!("{place}: {}", self.message);
        self
    }
}

impl From<ParseError> for Error {
    fn from(error: ParseError) -> Error {
        Error::bad_request(error.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_ref()
            .map(|source| source.as_ref() as &(dyn std::error::Error + 'static))
    }
}
